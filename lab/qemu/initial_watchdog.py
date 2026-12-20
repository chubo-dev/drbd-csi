"""External watchdog for the disabled terminal controller (#12), inert peers only.

Standard library only. The supervising parent owns both original peer
handles and the parent side of one private, preconnected, unnamed (and so
nonreconnectable) AF_UNIX socket pair per peer for their whole lifetimes.
One exclusive one-shot controller subprocess is attached by its owning
handle; it receives neither monitor socket nor the watchdog side of its
control pipe. Its liveness callback (`Heartbeat`) makes a bounded roundtrip
over that dedicated pipe: 8-byte big-endian requests that must increase by
exactly one, answered by an exact echo. The parent never calls into the
controller.

One absolute monotonic deadline, strictly less than `LIMIT` seconds away, is
fixed when the `Watchdog` is constructed, before the controller starts, and
is never extended. Controller exit or EOF (including apparent terminal
success), deadline expiry, any monitor event, an identity mismatch or a
heartbeat violation quarantines both peers before any further echo.
Quarantine is sticky; there is no resume. The parent then revokes the
controller pipe, sends at most one fixed `DISPOSE` request on each channel it
still trusts, waits a bounded time for an exact `DISPOSED` plus EOF and the
original handle's exit, and reaps the controller (killing only its owning
handle after `REAP`). A missing channel, substituted identity or uncertain
disposal is reported unresolved even if its sibling exits. Nothing here
retries, reopens a channel, acts on a PID or pathname alone, or proves a
real VM identity. No QEMU adapter exists; peers are test fixtures.
"""

import math
import os
import re
import selectors
import socket
import subprocess
import time
from dataclasses import dataclass

LIMIT = 55.0  # deadline must be strictly closer than this
BEAT = 8  # heartbeat frame bytes
BEAT_BOUND = 1.0  # controller-side bound per roundtrip
DISPOSE_BOUND = 3.0  # fixed bound for acknowledgements and peer exit
REAP = 2.0  # controller reap bound before and after kill
DISPOSE = b"DISPOSE\n"
DISPOSED = b"DISPOSED\n"
_HELLO_MAX = 80
_RUN = re.compile(r"[0-9a-f]{32}\Z")
_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}\Z")


class WatchdogError(Exception):
    pass


def _fail():
    raise WatchdogError("watchdog refused")


def hello(vm):
    return b"ID " + vm.encode("ascii") + b"\n"


def _quiet(fd):
    """True when nothing (no data, no EOF) is readable right now."""
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        return not sel.select(0)


@dataclass(frozen=True)
class Manifest:
    """Immutable pair manifest: run, ordered distinct VM identities, handles, channels."""
    run: str
    vms: tuple
    procs: tuple
    chans: tuple

    def __post_init__(self):
        if (type(self.run) is not str or not _RUN.match(self.run) or not self.run.strip("0")
                or type(self.vms) is not tuple or len(self.vms) != 2
                or not all(type(v) is str and _IDENT.match(v) for v in self.vms)
                or self.vms[0] == self.vms[1]
                or type(self.procs) is not tuple or len(self.procs) != 2
                or not all(type(p) is subprocess.Popen and p.poll() is None for p in self.procs)
                or self.procs[0] is self.procs[1] or self.procs[0].pid == self.procs[1].pid
                or type(self.chans) is not tuple or len(self.chans) != 2
                or self.chans[0] is self.chans[1]):
            _fail()
        fds = set()
        for s in self.chans:
            if (type(s) is not socket.socket or s.family != socket.AF_UNIX
                    or s.type != socket.SOCK_STREAM or s.fileno() < 0 or s.get_inheritable()
                    or s.getsockname() or s.getpeername()):
                _fail()
            fds.add(s.fileno())
        if len(fds) != 2:
            _fail()


@dataclass(frozen=True)
class Report:
    reason: str  # first quarantine cause: controller, deadline, monitor, identity, heartbeat
    beats: int  # acknowledged heartbeats
    controller_rc: object  # int, or None when the controller could not be reaped
    forced: bool  # controller killed via its owning handle after REAP
    disposed: tuple  # per peer: exact ack, EOF and exit 0 within DISPOSE_BOUND
    unresolved: tuple  # peer indices not proven disposed


class Watchdog:
    def __init__(self, manifest, deadline, clock=time.monotonic):
        if type(manifest) is not Manifest or type(deadline) is not float or not callable(clock):
            _fail()
        if not 0 < deadline - clock() < LIMIT:
            _fail()
        self.m, self.deadline, self.clock = manifest, deadline, clock
        self.bad, self.reason = False, None
        self.owned = [True, True]
        self.ctl = None
        self.watched = False
        self.last = self.beats = 0
        self.buf = b""
        for s in manifest.chans:
            s.setblocking(False)
        self._hello()

    def quarantine(self, reason):
        if not self.bad:
            self.bad, self.reason = True, reason

    def _drop(self, i, reason):
        self.owned[i] = False  # never written to again
        self.quarantine(reason)

    def _hello(self):
        pending = {0: b"", 1: b""}
        with selectors.DefaultSelector() as sel:
            for i in (0, 1):
                sel.register(self.m.chans[i], selectors.EVENT_READ, i)
            while pending:
                left = self.deadline - self.clock()
                if left <= 0:
                    for i in pending:
                        self._drop(i, "monitor")
                    return
                for key, _ in sel.select(left):
                    i = key.data
                    try:
                        b = self.m.chans[i].recv(_HELLO_MAX)
                    except BlockingIOError:
                        continue
                    except OSError:
                        b = b""
                    if not b:
                        self._drop(i, "monitor")
                        sel.unregister(key.fileobj)
                        del pending[i]
                        continue
                    pending[i] += b
                    want = hello(self.m.vms[i])
                    if b"\n" in pending[i] or len(pending[i]) > _HELLO_MAX:
                        if pending[i] != want:
                            self._drop(i, "identity")  # possible substitute: untouched
                        sel.unregister(key.fileobj)
                        del pending[i]

    def attach(self, proc):
        """Bind the one exclusive controller by its owning handle, exactly once."""
        if (self.ctl is not None or self.watched or type(proc) is not subprocess.Popen
                or proc.stdin is None or proc.stdout is None or proc in self.m.procs
                or proc.pid in (p.pid for p in self.m.procs)):
            _fail()
        self.ctl = proc
        os.set_blocking(proc.stdin.fileno(), False)
        os.set_blocking(proc.stdout.fileno(), False)

    def _monitor(self, i):
        # Any event on a monitor channel before disposal is a failure; the channel
        # is no longer trusted for a disposal request.
        self._drop(i, "monitor")

    def _beat(self):
        try:
            b = os.read(self.ctl.stdout.fileno(), 2 * BEAT)
        except BlockingIOError:
            return
        except OSError:
            b = b""
        if not b:
            self.quarantine("controller")
            return
        self.buf += b
        if len(self.buf) < BEAT:
            return
        if len(self.buf) > BEAT:
            self.quarantine("heartbeat")
            return
        n = int.from_bytes(self.buf, "big")
        if n != self.last + 1:
            self.quarantine("heartbeat")
            return
        if self.ctl.poll() is not None:
            self.quarantine("controller")
            return
        for i, peer in enumerate(self.m.procs):
            if peer.poll() is not None or not _quiet(self.m.chans[i]):
                self._drop(i, "monitor")
        if self.bad or self.clock() >= self.deadline:
            self.quarantine("deadline")
            return
        try:
            if os.write(self.ctl.stdin.fileno(), self.buf) != BEAT:
                self.quarantine("heartbeat")
                return
        except OSError:
            self.quarantine("controller")
            return
        self.last, self.beats, self.buf = n, self.beats + 1, b""

    def watch(self):
        """Watch until quarantine, then dispose and reap. Returns a Report."""
        if self.watched or self.ctl is None:
            _fail()
        self.watched = True
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(self.ctl.stdout.fileno(), selectors.EVENT_READ, "c")
                for i in (0, 1):
                    if self.owned[i]:
                        sel.register(self.m.chans[i], selectors.EVENT_READ, i)
                while not self.bad:
                    left = self.deadline - self.clock()
                    if left <= 0:
                        self.quarantine("deadline")
                        break
                    ev = sel.select(min(0.05, left))
                    for key, _ in ev:  # monitors before any acknowledgement
                        if key.data != "c":
                            self._monitor(key.data)
                    for i, peer in enumerate(self.m.procs):
                        # An original peer that exited is never trusted again,
                        # even if an inherited endpoint keeps its channel open.
                        if self.owned[i] and peer.poll() is not None:
                            self._drop(i, "monitor")
                    if self.bad:
                        break
                    if self.clock() >= self.deadline:
                        self.quarantine("deadline")
                        break
                    if any(key.data == "c" for key, _ in ev):
                        self._beat()
                    if not self.bad and self.ctl.poll() is not None:
                        self.quarantine("controller")
        except BaseException:
            self.quarantine("watchdog")
            raise
        finally:
            self.quarantine("watchdog")
            try:
                self._revoke()
            finally:
                try:
                    disposed = self._dispose()
                finally:
                    rc, forced = self._reap()  # never skipped by a disposal fault
        return Report(self.reason, self.beats, rc, forced, disposed,
                      tuple(i for i in (0, 1) if not disposed[i]))

    def _revoke(self):
        for f in (self.ctl.stdin, self.ctl.stdout):
            try:
                f.close()
            except OSError:
                pass

    def _dispose(self):
        try:
            return self._dispose_open()
        finally:
            for s in self.m.chans:
                s.close()  # never reopened, even after a fault

    def _dispose_open(self):
        end = self.clock() + DISPOSE_BOUND
        acks, ok = {}, [False, False]
        for i in (0, 1):
            if not self.owned[i]:
                continue
            self.owned[i] = False  # at most one request, never retried
            try:
                # Original peer polled immediately before the send, after the
                # quiet check: an exited peer stays unresolved, never written.
                if (_quiet(self.m.chans[i]) and self.m.procs[i].poll() is None
                        and self.m.chans[i].send(DISPOSE) == len(DISPOSE)):
                    acks[i] = b""
            except OSError:
                pass
        with selectors.DefaultSelector() as sel:
            for i in acks:
                sel.register(self.m.chans[i], selectors.EVENT_READ, i)
            done = {}
            while True:
                # A sibling may withhold its reply for the whole window.
                # Observe exits independently while still draining sockets.
                for i, complete in done.items():
                    if complete and self.m.procs[i].poll() is not None:
                        ok[i] = self.m.procs[i].returncode == 0 and self.clock() < end
                        done[i] = False
                waiting = any(done.values())
                if not waiting and len(done) == len(acks):
                    break
                left = end - self.clock()
                if left <= 0:
                    break
                if len(done) == len(acks):
                    time.sleep(min(left, 0.01))
                    continue
                for key, _ in sel.select(min(left, 0.01) if waiting else left):
                    i = key.data
                    try:
                        b = self.m.chans[i].recv(len(DISPOSED) + 1)
                    except BlockingIOError:
                        continue
                    except OSError:
                        b, acks[i] = b"", None
                    if b and acks[i] is not None:
                        acks[i] += b
                        if len(acks[i]) <= len(DISPOSED):
                            continue
                    done[i] = b == b"" and acks[i] == DISPOSED
                    sel.unregister(key.fileobj)
        return tuple(ok)

    def _reap(self):
        try:
            return self.ctl.wait(REAP), False
        except subprocess.TimeoutExpired:
            pass
        try:
            self.ctl.kill()  # owning handle of the one-shot controller only
            return self.ctl.wait(REAP), True
        except Exception:
            return None, True


class Heartbeat:
    """Controller-side liveness callback. Literal True only for an exact, timely echo.

    Sticky: after any doubt (timeout, EOF, mismatch, surplus or late answer)
    it returns False forever.
    """

    def __init__(self, rfd, wfd, deadline, bound=BEAT_BOUND, clock=time.monotonic):
        # `deadline` is the parent's finite absolute monotonic deadline.
        if (type(deadline) is not float or not math.isfinite(deadline) or not callable(clock)
                or deadline - clock() >= LIMIT):
            _fail()
        self.r, self.w, self.bound, self.clock = rfd, wfd, bound, clock
        self.deadline = deadline
        os.set_blocking(rfd, False)
        os.set_blocking(wfd, False)
        self.n, self.dead = 0, False

    def __call__(self):
        if self.dead:
            return False
        try:
            self.n += 1
            msg = self.n.to_bytes(BEAT, "big")
            # Every roundtrip, including the final exact echo, is clamped to
            # both the per-call bound and the parent deadline.
            now = self.clock()
            end = min(now + self.bound, self.deadline)
            if (now >= end or not _quiet(self.r) or self.clock() >= end
                    or os.write(self.w, msg) != BEAT):
                raise OSError
            got = b""
            with selectors.DefaultSelector() as sel:
                sel.register(self.r, selectors.EVENT_READ)
                while len(got) < BEAT:
                    left = end - self.clock()
                    if left <= 0:
                        raise OSError
                    if not sel.select(left):
                        continue
                    try:
                        b = os.read(self.r, BEAT - len(got))
                    except BlockingIOError:
                        continue
                    if not b:
                        raise OSError
                    got += b
            if got != msg or not _quiet(self.r) or self.clock() >= end:
                raise OSError
            return True
        except Exception:
            self.dead = True
            return False
