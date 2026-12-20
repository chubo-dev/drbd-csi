"""Minimal guardian for the disabled #12 blank-trial launcher.

Stdlib only (Python 3.9). `run_guarded` is private and meant to run as the
dedicated single-threaded trusted guardian process: default SIGCHLD, sole
wait owner of the one original QEMU child, which it keeps as its own Popen.
The fallible QMP session runs in a separate fresh Python subprocess (no fork
of this runtime) that only observes via `_Session.handshake/watch` and exact
pins and reports on a bounded status pipe. The guardian ends the child on any
fault even if the session is dead or its pins stall. Guardian death and OS
stalls remain unproven: no live caller is enabled and nothing here grants
Ready, sync, storage or production authority.
"""

import dataclasses
import json
import os
import select
import signal
import subprocess
import sys
import time
from dataclasses import dataclass

import initial_disks
import initial_launch as L
import initial_qmp

HERE = os.path.dirname(os.path.abspath(__file__))
STATUS_MAX = 64
CAUSES = frozenset(("parent-lost", "child-exit", "child-eof", "deadline", "pins", "protocol",
                    "unsolicited", "event", "greeting", "mismatch", "internal"))
_CODE = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_guardian as g; "
         "g._session_main(sys.argv[2])")


@dataclass(frozen=True)
class Guarded:
    """disposed is True only if both original children were reaped by the
    guardian's own Popen AND a later exclusive bind succeeded. procs keeps
    (qemu, session) handles on any uncertainty. pid is informational."""

    identity: object
    cause: str
    exit: object
    session_exit: object
    reaped: bool
    reclaimed: bool
    disposed: bool
    pid: object
    procs: object


def _status(buf):
    """(identity_seen, stop_cause) for a valid prefix, else None."""
    if len(buf) > STATUS_MAX:
        return None
    lines = buf.split(b"\n")
    tail = lines.pop()
    ident, stop = False, None
    for i, line in enumerate(lines):
        if line == b"identity" and i == 0:
            ident = True
        elif (line.startswith(b"stop:") and i == len(lines) - 1
              and line[5:].decode("ascii", "replace") in CAUSES):
            stop = line[5:].decode("ascii")
        else:
            return None
    if tail:
        if stop is not None:
            return None
        if not (not ident and b"identity".startswith(tail)) and not any(
                (b"stop:" + name.encode("ascii")).startswith(tail) for name in CAUSES):
            return None
    return ident, stop


class _Pipe:
    def __init__(self, fd):
        self._fd = fd

    def fileno(self):
        return self._fd


class _View:
    """What the session sees of the VM: pid for lsof and the original stdio
    fds. It never waits on or signals the VM; exit shows up as child-eof."""

    def __init__(self, pid, inp, out):
        self.pid, self.stdin, self.stdout = pid, _Pipe(inp), _Pipe(out)

    def poll(self):
        return None


def _session_main(cfg):
    """Entry of the session subprocess. cfg comes only from the guardian."""
    c = json.loads(cfg)
    st = c["status"]
    cause = "internal"
    try:
        plan = L.Plan(**c["plan"])
        base = tuple(c["base"])
        view = _View(c["pid"], c["inp"], c["out"])
        pins = L._make_pins(plan, base, c["parent"], c["deadline"], L._opened(plan), [view],
                            L.run_lsof, initial_disks.run_files, dead=lambda p: False)
        s = initial_qmp._Session(view, c["parent"], pins, c["deadline"])
        s.handshake(plan.host, plan.uuid)
        os.write(st, b"identity\n")
        s.watch()
    except initial_qmp._Stop as e:
        cause = e.cause
    except Exception:
        cause = "internal"
    try:
        os.write(st, b"stop:%s\n" % cause.encode("ascii"))
    finally:
        os._exit(0)


def _readable(fd):
    return bool(select.select([fd], [], [], 0)[0])


def run_guarded(plan, parent_fd, deadline, *, _popen=subprocess.Popen, _bind=L.bind_free,
                _session=None):
    """Validate, spawn the fixed QEMU and one session observer, monitor
    controller, deadline, status, session and child independently of pins,
    then stop both with one terminate and a bounded wait each. Raises
    LaunchError only before spawning. `_popen`, `_bind`, `_session` (argv
    prefix of the session program) are test seams."""
    base = L._check_plan(plan)
    try:
        initial_qmp._check_args(int, parent_fd, plan.host, plan.uuid, int, deadline)
    except initial_qmp.QmpError as e:
        raise L.LaunchError("qmp: %s" % e) from None
    if not _bind(plan.port):
        raise L.LaunchError("port busy before spawn")
    L._verify(plan, base)
    try:
        opened = L._opened(plan)
    except OSError:
        raise L.LaunchError("plan files unavailable") from None
    if len(opened) != 4:
        raise L.LaunchError("file identity")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise L.LaunchError("SIGCHLD disposition")
    args = L.argv(plan)
    L._verify(plan, base)
    if _readable(parent_fd):
        raise L.LaunchError("parent-lost")
    if time.monotonic() >= deadline:
        raise L.LaunchError("deadline")
    try:
        proc = _popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                      cwd=plan.directory, env=dict(L.ENV))
    except Exception:
        return Guarded(None, "spawn", None, None, False, False, False, None, None)
    if type(proc) is not subprocess.Popen:
        return Guarded(None, "spawn", None, None, False, False, False, None, (proc, None))
    sess, identity, cause = None, None, None
    status_r = status_w = None
    try:
        if proc.stdin is None or proc.stdout is None or proc.stderr is not None:
            cause = "spawn"
        elif _readable(parent_fd):
            cause = "parent-lost"
        elif time.monotonic() >= deadline:
            cause = "deadline"
        else:
            status_r, status_w = os.pipe()
            inp, out = proc.stdin.fileno(), proc.stdout.fileno()
            cfg = json.dumps({"plan": dataclasses.asdict(plan), "base": list(base),
                              "pid": proc.pid, "inp": inp, "out": out, "parent": parent_fd,
                              "status": status_w, "deadline": deadline})
            fds = (inp, out, parent_fd, status_w, plan.dir_fd, plan.vm_fd, plan.data_fd,
                   plan.seed_fd, plan.base_fd)
            cmd = list(_session) if _session is not None else [sys.executable, "-I", "-B", "-c",
                                                               _CODE, HERE]
            try:
                if _readable(parent_fd):
                    cause = "parent-lost"
                elif time.monotonic() >= deadline:
                    cause = "deadline"
                else:
                    sess = subprocess.Popen(cmd + [cfg], stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                            pass_fds=fds, close_fds=True, cwd="/",
                                            env=dict(L.ENV))
            except Exception:
                cause = "session-spawn"
            os.close(status_w)
            status_w = None
            for f in (proc.stdin, proc.stdout):
                f.close()
        if cause is None and _readable(parent_fd):
            cause = "parent-lost"
        buf = b""
        while cause is None:
            left = deadline - time.monotonic()
            if left <= 0:
                cause = "deadline"
                break
            rl = select.select([parent_fd, status_r], [], [], min(initial_qmp.TICK, left))[0]
            if parent_fd in rl:
                cause = "parent-lost"
                break
            if time.monotonic() >= deadline:
                cause = "deadline"
                break
            if status_r in rl:
                chunk = os.read(status_r, STATUS_MAX + 1)
                if not chunk:
                    cause = "session-lost"
                    break
                buf += chunk
                got = _status(buf)
                if got is None:
                    cause = "status"
                    break
                if got[0] and identity is None and proc.poll() is None:
                    identity = (plan.host, plan.uuid, "running")
                if got[1] is not None:
                    cause = got[1]
                    break
            if proc.poll() is not None:
                cause = "child-exit"
                break
            if sess.poll() is not None:
                cause = "session-lost"
                break
    except Exception:
        cause = cause or "internal"
    finally:
        code, reaped = initial_qmp._dispose(proc)
        scode, sreaped = (None, True) if sess is None else initial_qmp._dispose(sess)
        for fd in (status_r, status_w):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    # No observer was started on a pre-session abort. A failed observer
    # spawn, however, cannot provide positive evidence of its disposal.
    if sess is None and cause not in ("parent-lost", "deadline"):
        sreaped = False
    reclaimed = False
    if reaped and sreaped:
        try:
            reclaimed = _bind(plan.port) is True
        except Exception:
            reclaimed = False
    disposed = reaped and sreaped and reclaimed
    return Guarded(identity, cause, code, scode, reaped and sreaped, reclaimed, disposed,
                   proc.pid, None if disposed else (proc, sess))
