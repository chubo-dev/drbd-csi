"""Fixed real QEMU 9.1.0 launcher for one isolated blank-guest custody rehearsal (#12).

Stdlib only (Python 3.9). `run_trial` is private and meant to run inside the
trusted dedicated owner process, wired to `initial_qmp.run_owned`. It grants
historical identity and positive disposal evidence only: no CLI, storage
commands, Ready, pair, SSH or production authority. External lifetime
containment and independent live verification are still required.
"""

import os
import re
import select
import socket
import stat
import subprocess
import time
import uuid as _uuidmod
from dataclasses import dataclass

import initial_qmp

QEMU_BIN = "/usr/local/bin/qemu-system-x86_64"
LSOF = "/usr/sbin/lsof"
LSOF_TIMEOUT = 2.0
STARTUP_STEP = 0.1
FILES = ("vm.qcow2", "data.qcow2", "seed.iso")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}

_HOST = re.compile(r"csi[0-9]{1,8}\Z")
_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}\Z")


class LaunchError(Exception):
    """Refused before anything was spawned."""


@dataclass(frozen=True)
class Plan:
    """Built only by the trusted fresh provisioning supervisor, which keeps
    `dir_fd` and the three file fds open through the owner's exit."""

    directory: str
    dir_fd: int
    vm_fd: int
    data_fd: int
    seed_fd: int
    host: str
    uuid: str
    mac: str
    port: int


@dataclass(frozen=True)
class Trial:
    """disposed is True only if wait() reaped the original child AND a later
    exclusive loopback bind of the port succeeded. proc is kept on any
    uncertainty so the caller still holds the original handle."""

    identity: object
    cause: str
    exit: object
    reaped: bool
    reclaimed: bool
    disposed: bool
    pid: object
    proc: object


def _fds(plan):
    return dict(zip(FILES, (plan.vm_fd, plan.data_fd, plan.seed_fd)))


def _verify(plan):
    """Raise LaunchError unless directory and files still match the original fds."""
    d = plan.directory
    try:
        if os.path.realpath(d) != d:
            raise LaunchError("directory not canonical")
        dst = os.fstat(plan.dir_fd)
        lst = os.lstat(d)
        if (not stat.S_ISDIR(dst.st_mode) or not stat.S_ISDIR(lst.st_mode)
                or (lst.st_dev, lst.st_ino) != (dst.st_dev, dst.st_ino)):
            raise LaunchError("directory identity")
        if dst.st_uid != os.geteuid() or stat.S_IMODE(dst.st_mode) != 0o700:
            raise LaunchError("directory not private")
        seen = set()
        for name, fd in _fds(plan).items():
            fst = os.fstat(fd)
            ent = os.stat(name, dir_fd=plan.dir_fd, follow_symlinks=False)
            pth = os.lstat(os.path.join(d, name))
            ident = (fst.st_dev, fst.st_ino)
            for s in (fst, ent, pth):
                if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1
                        or (s.st_dev, s.st_ino) != ident or s.st_uid != os.geteuid()):
                    raise LaunchError("file identity: " + name)
            if fst.st_dev != dst.st_dev or ident in seen:
                raise LaunchError("file identity: " + name)
            seen.add(ident)
    except (OSError, TypeError, ValueError, OverflowError):
        raise LaunchError("plan files unavailable") from None


def _check_plan(plan):
    if type(plan) is not Plan:
        raise LaunchError("bad plan")
    d = plan.directory
    if (type(d) is not str or not os.path.isabs(d) or os.path.normpath(d) != d
            or d == "/"):
        raise LaunchError("bad directory")
    for fd in (plan.dir_fd, plan.vm_fd, plan.data_fd, plan.seed_fd):
        if type(fd) is not int or fd < 0:
            raise LaunchError("bad fd")
    if type(plan.host) is not str or not _HOST.match(plan.host):
        raise LaunchError("bad host")
    u = plan.uuid
    try:
        ok = type(u) is str and str(_uuidmod.UUID(u)) == u and _uuidmod.UUID(u).int != 0
    except ValueError:
        ok = False
    if not ok:
        raise LaunchError("bad uuid")
    m = plan.mac
    if type(m) is not str or not _MAC.match(m):
        raise LaunchError("bad mac")
    first = int(m[:2], 16)
    if first & 1 or not first & 2:
        raise LaunchError("mac not local unicast")
    if type(plan.port) is not int or not 1024 <= plan.port <= 65535:
        raise LaunchError("bad port")
    _verify(plan)


def argv(plan):
    h = plan.host
    return [QEMU_BIN, "-name", h, "-uuid", plan.uuid,
            "-machine", "pc,accel=hvf", "-cpu", "host", "-smp", "2", "-m", "1280",
            "-display", "none", "-serial", "none", "-monitor", "none", "-qmp", "stdio",
            "-drive", "file=vm.qcow2,if=none,id=os,format=qcow2",
            "-device", "virtio-blk-pci,drive=os,bootindex=1",
            "-drive", "file=data.qcow2,if=none,id=data,format=qcow2",
            "-device", "virtio-blk-pci,drive=data,serial=" + h,
            "-cdrom", "seed.iso",
            "-netdev", "user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:%d-:2222" % plan.port,
            "-device", "virtio-net-pci,romfile=,netdev=mgmt,mac=" + plan.mac]


def bind_free(port):
    """Exclusive loopback bind probe. Never listens, never sets SO_REUSE*."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def run_lsof(pid):
    """Bounded listener query for one live, unreaped child. Returns stdout
    bytes (b"" for no match) or None on any failure."""
    try:
        r = subprocess.run([LSOF, "-nP", "-a", "-p", str(pid), "-iTCP", "-sTCP:LISTEN", "-Fpn"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=ENV, cwd="/",
                           timeout=LSOF_TIMEOUT, close_fds=True)
    except Exception:
        return None
    if r.stderr:
        return None
    if r.returncode == 0:
        return r.stdout
    if r.returncode == 1 and not r.stdout:
        return b""
    return None


def listeners(out, pid):
    """Parse lsof -Fpn output. Returns list of names, or None if malformed."""
    if out is None:
        return None
    if out == b"":
        return []
    # One complete -Fpn record. A dangling descriptor might be a second
    # listener, and a missing final LF might truncate a longer port.
    record = re.fullmatch(rb"p([0-9]+)\nf(?:0|[1-9][0-9]*)\nn([!-~]+)\n", out)
    if record is None or record[1] != str(pid).encode("ascii"):
        return None
    return [record[2].decode("ascii")]


def run_trial(plan, parent_fd, deadline, *, _popen=subprocess.Popen, _lsof=run_lsof,
              _bind=bind_free):
    """Validate, probe the port, spawn the fixed QEMU through run_owned, then
    prove disposal by actual reap plus a later exclusive bind. Raises
    LaunchError only before spawning. `_popen`, `_lsof`, `_bind` are test seams."""
    _check_plan(plan)
    if not _bind(plan.port):
        raise LaunchError("port busy before spawn")
    _verify(plan)
    expected = "127.0.0.1:%d" % plan.port
    held = []
    state = {"calls": 0}

    def spawn():
        if held:
            raise RuntimeError("one-shot")
        _verify(plan)
        p = _popen(argv(plan), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                   stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                   cwd=plan.directory, env=dict(ENV))
        held.append(p)
        return p

    def pins(p):
        state["calls"] += 1
        first = state["calls"] == 1
        if not held or p is not held[0]:
            return False
        while True:
            try:
                _verify(plan)
            except LaunchError:
                return False
            if p.poll() is not None:
                return False
            names = listeners(_lsof(p.pid), p.pid)
            if p.poll() is not None:
                return False
            if names == [expected]:
                try:
                    _verify(plan)
                except LaunchError:
                    return False
                return True
            if names != [] or not first:
                return False
            left = deadline - time.monotonic()
            if left <= 0:
                return False
            if select.select([parent_fd], [], [], min(STARTUP_STEP, left))[0]:
                return False

    report = initial_qmp.run_owned(spawn, parent_fd, plan.host, plan.uuid, pins, deadline)
    proc = held[0] if held else None
    reaped = bool(report.disposed and proc is not None and proc.returncode is not None)
    reclaimed = False
    if reaped:
        try:
            reclaimed = _bind(plan.port) is True
        except Exception:
            reclaimed = False
    disposed = reaped and reclaimed
    return Trial(report.identity, report.cause, report.exit, reaped, reclaimed, disposed,
                 report.pid, None if disposed else proc)
