"""Owned QMP stdio identity observation for the disabled #12 blank-pair lab.

Stdlib only. `run_owned` is private: it is meant to run inside one dedicated
owner process per QEMU child, separate from the fallible controller. No live
caller is enabled and nothing here authorizes synchronization, storage or
production use. A `Report` never grants authority.
"""

import fcntl
import json
import math
import os
import re
import select
import stat
import subprocess
import time
from dataclasses import dataclass

LIMIT = 55.0        # strict upper bound on how far away the deadline may be
MAX_FRAME = 16384   # bytes per frame including CRLF
TICK = 0.1          # idle watch granularity
REAP = 5.0          # bounded wait after terminate
QEMU = {"major": 9, "minor": 1, "micro": 0}

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")


class QmpError(Exception):
    """Refused before anything was spawned."""


class _Stop(Exception):
    def __init__(self, cause):
        super().__init__(cause)
        self.cause = cause


@dataclass(frozen=True)
class Report:
    """identity: (name, uuid, "running") if observed exactly, else None.
    cause: why custody ended (always a stop, never "success").
    exit: actual returncode from wait, or None if not reaped.
    disposed: True only if wait() returned a returncode for the original child.
    pid: informational only; never authority."""

    identity: object
    cause: str
    exit: object
    disposed: bool
    pid: object

    @property
    def verified(self):
        return self.identity is not None


def _check_args(spawn, parent_fd, name, uuid, pins, deadline):
    if not callable(spawn) or not callable(pins):
        raise QmpError("spawn and pins must be callable")
    if type(parent_fd) is not int or parent_fd < 0:
        raise QmpError("bad parent_fd")
    try:
        if (not stat.S_ISFIFO(os.fstat(parent_fd).st_mode)
                or (fcntl.fcntl(parent_fd, fcntl.F_GETFL) & os.O_ACCMODE) != os.O_RDONLY):
            raise QmpError("parent_fd is not a pipe")
    except (OSError, OverflowError):
        raise QmpError("parent_fd not open") from None
    if type(name) is not str or not _NAME.match(name):
        raise QmpError("bad name")
    if type(uuid) is not str or not _UUID.match(uuid):
        raise QmpError("bad uuid")
    if type(deadline) is not float or not math.isfinite(deadline):
        raise QmpError("deadline must be a finite float")
    left = deadline - time.monotonic()
    if not 0.0 < left < LIMIT:
        raise QmpError("deadline out of range")


def _pairs(items):
    d = {}
    for k, v in items:
        if k in d:
            raise ValueError("duplicate key")
        d[k] = v
    return d


def _const(_):
    raise ValueError("nonfinite")


def _float(s):
    f = float(s)
    if not math.isfinite(f):
        raise ValueError("nonfinite")
    return f


def _parse(line):
    try:
        obj = json.loads(line.decode("utf-8"), object_pairs_hook=_pairs,
                         parse_constant=_const, parse_float=_float)
    except (ValueError, RecursionError):
        raise _Stop("protocol") from None
    if not isinstance(obj, dict):
        raise _Stop("protocol")
    if "event" in obj:
        raise _Stop("event")
    return obj


def _same(a, b):
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


def _greeting(g):
    try:
        q = g["QMP"]
        v = q["version"]
        ok = (g.keys() == {"QMP"} and type(q) is dict
              and q.keys() == {"version", "capabilities"} and type(v) is dict
              and v.keys() == {"qemu", "package"} and _same(v["qemu"], QEMU)
              and type(v["package"]) is str and len(v["package"]) <= 256
              and type(q["capabilities"]) is list
              and all(type(c) is str for c in q["capabilities"]))
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise _Stop("greeting")


class _Session:
    def __init__(self, proc, parent_fd, pins, deadline):
        self.proc, self.parent, self.pins, self.deadline = proc, parent_fd, pins, deadline
        self.inp = proc.stdin.fileno()
        self.out = proc.stdout.fileno()
        os.set_blocking(self.inp, False)
        os.set_blocking(self.out, False)
        self.rbuf = b""

    def _live(self):
        if select.select([self.parent], [], [], 0)[0]:
            raise _Stop("parent-lost")
        if self.proc.poll() is not None:
            raise _Stop("child-exit")
        if time.monotonic() >= self.deadline:
            raise _Stop("deadline")

    def check(self):
        self._live()
        try:
            ok = self.pins(self.proc)
        except Exception:
            raise _Stop("pins") from None
        if ok is not True:
            raise _Stop("pins")
        self._live()

    def _wait(self, r, w):
        self.check()
        timeout = min(TICK, self.deadline - time.monotonic())
        if timeout <= 0:
            raise _Stop("deadline")
        rl, wl, _ = select.select([self.parent] + r, w, [], timeout)
        if self.parent in rl:
            raise _Stop("parent-lost")
        self._live()
        return rl, wl

    def _read(self):
        try:
            chunk = os.read(self.out, 4096)
        except BlockingIOError:
            return None
        if not chunk:
            raise _Stop("child-eof")
        return chunk

    def send(self, obj):
        data = json.dumps(obj, separators=(",", ":")).encode("ascii") + b"\r\n"
        while data:
            rl, wl = self._wait([self.out], [self.inp])
            if self.out in rl:
                if self._read() is not None:
                    raise _Stop("unsolicited")
                continue
            if self.inp in wl:
                try:
                    data = data[os.write(self.inp, data):]
                except BlockingIOError:
                    pass
                except OSError:
                    raise _Stop("child-exit") from None

    def frame(self):
        while True:
            i = self.rbuf.find(b"\r\n")
            if i >= 0:
                line, rest = self.rbuf[:i], self.rbuf[i + 2:]
                if i + 2 > MAX_FRAME or b"\n" in line or b"\r" in line:
                    raise _Stop("protocol")
                if rest:
                    raise _Stop("unsolicited")
                self.rbuf = b""
                obj = _parse(line)
                self.check()
                return obj
            if len(self.rbuf) >= MAX_FRAME or b"\n" in self.rbuf:
                raise _Stop("protocol")
            rl, _ = self._wait([self.out], [])
            if self.out in rl:
                chunk = self._read()
                if chunk is not None:
                    self.rbuf += chunk

    def handshake(self, name, uuid):
        _greeting(self.frame())
        steps = (("qmp_capabilities", {}, "protocol"),
                 ("query-uuid", {"UUID": uuid}, "mismatch"),
                 ("query-name", {"name": name}, "mismatch"),
                 ("query-status", {"running": True, "status": "running"}, "mismatch"))
        for n, (cmd, expect, cause) in enumerate(steps, start=1):
            self.send({"execute": cmd, "id": n})
            r = self.frame()
            if r.keys() != {"return", "id"} or type(r["id"]) is not int or r["id"] != n:
                raise _Stop("protocol")
            if not _same(r["return"], expect):
                raise _Stop(cause)
        return (name, uuid, "running")

    def watch(self):
        while True:
            rl, _ = self._wait([self.out], [])
            if self.out in rl:
                chunk = self._read()
                if chunk is not None:
                    raise _Stop("event" if b'"event"' in chunk else "unsolicited")


def _dispose(proc):
    try:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(REAP)
    except Exception:
        pass
    finally:
        for f in (proc.stdin, proc.stdout):
            try:
                if f is not None:
                    f.close()
            except OSError:
                pass
    return proc.returncode, proc.returncode is not None


def run_owned(spawn, parent_fd, name, uuid, pins, deadline):
    """Launch one child via the trusted one-shot `spawn`, observe its identity
    on original stdio, hold it until loss/deadline/event/exit, then dispose of
    only that child. Always returns a Report after a spawn attempt."""
    _check_args(spawn, parent_fd, name, uuid, pins, deadline)
    if select.select([parent_fd], [], [], 0)[0]:
        return Report(None, "parent-lost", None, False, None)
    try:
        proc = spawn()
    except Exception:
        return Report(None, "spawn", None, False, None)
    if type(proc) is not subprocess.Popen:
        # Nothing we own to dispose of; uncertainty, never success.
        return Report(None, "spawn", None, False, None)
    identity, cause = None, "internal"
    try:
        if proc.stdin is None or proc.stdout is None or proc.stderr is not None:
            raise _Stop("spawn")
        s = _Session(proc, parent_fd, pins, deadline)
        identity = s.handshake(name, uuid)
        s.watch()
    except _Stop as e:
        cause = e.cause
    except Exception:
        cause = "internal"
    finally:
        code, disposed = _dispose(proc)
    return Report(identity, cause, code, disposed, proc.pid)
