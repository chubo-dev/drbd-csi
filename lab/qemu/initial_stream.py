"""Framed stdin/stdout transport for the #12 blank-pair observation probes.

Standard library only. Observation only: no init, launch or transfer is ever
named here, and there is no general command endpoint.

* `StreamPair` (trusted controller): the `stream=` of `initial_probe.Probe`.
  It drives two pre-opened binary pipe pairs, one per already authenticated,
  separately pinned guest supervisor. The lab controller owns each original
  child and its transport; StreamPair only reads and writes the given fds.
  Each `exchange` is one bounded request and one bounded response with exact
  reads and writes under StreamPair's own absolute monotonic deadline. No
  parallel reads, reconnects or retries. Any refusal poisons it and closes
  all four fds. `custody()` must return literal True before and after every
  exchange and on every `check`; it must confirm both original processes and
  exclusive controller ownership.
* `serve_stream` (disposable guest only): loops exactly its seven steps of
  `initial_probe.SCHEDULE` through the same `handle_request` as `serve_once`,
  retaining step and challenge history until exit, then waits for EOF.

Frames are a 4-byte big-endian length in 1..MAX_FRAME followed by exactly
that many bytes. Nothing beyond the current frame is read.

Watchdog responsibility (lab controller, not this module): killing and
reaping guest descendants, bounding any blocking call outside these loops,
keeping the trusted executable immutable, and quarantining guests after any
refusal. A quiet check proves only that nothing was pending at that instant;
it does not claim detection of future bytes.
"""

import math
import os
import selectors
import threading
import time

import initial_probe as ip
from initial_probe import MAX_FRAME, SCHEDULE, ProbeError

WINDOW = 60


def _fail(msg):
    raise ProbeError(msg)


def _window(deadline, clock):
    r = ip._remaining(deadline, clock)
    if not r < WINDOW:
        _fail("deadline window")
    return r


def _wait(fd, event, deadline, clock):
    with selectors.DefaultSelector() as sel:
        sel.register(fd, event)
        if not sel.select(ip._remaining(deadline, clock)):
            _fail("deadline expired")
    # Readiness may arrive just as the wait expires.
    ip._remaining(deadline, clock)


def write_exact(fd, data, deadline, clock):
    view, off = memoryview(data), 0
    while off < len(data):
        _wait(fd, selectors.EVENT_WRITE, deadline, clock)
        try:
            off += os.write(fd, view[off:])
        except BlockingIOError:
            continue
        except (OSError, ValueError):
            raise ProbeError("channel lost") from None


def read_exact(fd, n, deadline, clock):
    buf = b""
    while len(buf) < n:
        _wait(fd, selectors.EVENT_READ, deadline, clock)
        try:
            b = os.read(fd, n - len(buf))
        except BlockingIOError:
            continue
        except (OSError, ValueError):
            raise ProbeError("channel lost") from None
        if not b:
            _fail("channel lost")
        buf += b
    return buf


def write_frame(fd, payload, deadline, clock):
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_FRAME:
        _fail("frame oversized")
    write_exact(fd, len(payload).to_bytes(4, "big") + payload, deadline, clock)


def read_frame(fd, deadline, clock):
    n = int.from_bytes(read_exact(fd, 4, deadline, clock), "big")
    if not 0 < n <= MAX_FRAME:
        _fail("frame oversized")
    return read_exact(fd, n, deadline, clock)


def quiet(fd):
    """True only if no byte, EOF or error is pending on fd right now."""
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        return not sel.select(0)


def _fds_ok(pipes):
    return (type(pipes) is tuple and len(pipes) == 2
            and all(type(p) is tuple and len(p) == 2
                    and all(type(f) is int and f >= 0 for f in p) for p in pipes)
            and len({f for p in pipes for f in p}) == 4)


class StreamPair:
    """Two single-use pipe pairs: pipes[i] = (write fd to guest i, read fd from guest i)."""

    def __init__(self, pipes, custody, deadline, clock=time.monotonic):
        self._lock = threading.Lock()
        self._busy = False
        self.poisoned = False
        self.closed = False
        self.exchanges = 0
        ok = _fds_ok(pipes)
        try:  # refusal still closes every supplied int fd (single-use)
            self._fds = sorted({f for p in pipes for f in p if type(f) is int and f >= 0})
        except TypeError:
            self._fds = []
        try:
            if (not ok or not callable(custody) or type(deadline) not in (int, float)
                    or not math.isfinite(deadline) or not callable(clock)):
                _fail("stream refused")
            for f in self._fds:
                os.set_blocking(f, False)
        except BaseException:
            self.poisoned = True
            self.close()
            raise ProbeError("stream refused") from None
        self._pipes = pipes
        self._custody, self._deadline, self._clock = custody, deadline, clock

    def abort(self):
        """A higher-level refusal (including a bad challenge) ends both pipes."""
        with self._lock:
            self.poisoned = True
        self.close()

    def close(self):
        """Explicit controller closure; idempotent. Guests then see EOF."""
        with self._lock:
            self.closed = True
            if self._busy:
                # Do not let an in-flight call use a recycled descriptor.
                self.poisoned = True
                return
            fds, self._fds = self._fds, []
        for f in fds:
            try:
                os.close(f)
            except OSError:
                pass

    def _held(self):
        if self._custody() is not True:
            _fail("custody lost")
        _window(self._deadline, self._clock)
        with self._lock:
            if self.poisoned or self.closed:
                _fail("stream refused")

    def _quiet_all(self):
        self._held()
        if not all(quiet(r) for _, r in self._pipes):
            _fail("unsolicited data")
        self._held()

    def _run(self, fn):
        with self._lock:
            if self.poisoned or self._busy or self.closed:
                self.poisoned = True
                nested = self._busy
            else:
                nested = None
                self._busy = True
        if nested is not None:
            if not nested:
                self.close()
            _fail("stream refused")  # an outer holder sees poisoned and closes
        try:
            r = fn()
            with self._lock:
                if self.poisoned or self.closed:
                    _fail("stream refused")
                self._busy = False
            return r
        except BaseException:
            with self._lock:
                self.poisoned = True
                self._busy = False
            self.close()
            raise ProbeError("stream refused") from None

    def exchange(self, i, frame, guard):
        """One bounded request/response with guest i; returns the raw reply payload."""
        def go():
            if type(i) is not int or i not in (0, 1):
                _fail("stream refused")
            _window(self._deadline, self._clock)
            self._quiet_all()
            # Custody callbacks may have consumed the probe window or
            # swallowed a reentrant failure. Check both owners before I/O.
            guard()
            with self._lock:
                if self.poisoned or self.closed:
                    _fail("stream refused")
            w, r = self._pipes[i]
            write_frame(w, frame, self._deadline, self._clock)
            rep = read_frame(r, self._deadline, self._clock)
            _window(self._deadline, self._clock)  # a late reply has no authority
            if not quiet(r):
                _fail("extra data")
            self._quiet_all()
            self.exchanges += 1
            return rep
        return self._run(go)

    def check(self):
        """Custody and no unsolicited data or EOF on either stream, now."""
        def go():
            _window(self._deadline, self._clock)
            self._quiet_all()
            return True
        return self._run(go)


# ---------------------------------------------------------------- guest side

def guest_steps(node):
    return tuple(s for s, (_, n, _) in enumerate(SCHEDULE) if n == node)


def serve_stream(rfd, wfd, node, pins, deadline, clock=time.monotonic, **handler):
    """Guest: exactly the seven prescribed steps for `node`, then EOF only.

    `pins` is the guest's own trusted copy fixed at construction; it is never
    read from the stream. Any refusal raises with no reply; the controller
    then sees EOF or silence and poisons both sessions.
    """
    try:
        ip._check_trusted(*pins)
        if type(node) is not int or node not in (0, 1) or not math.isfinite(deadline):
            _fail("guest refused")
        seen = set()  # retained until exit
        for f in (rfd, wfd):
            os.set_blocking(f, False)
        for seq in guest_steps(node):
            raw = read_frame(rfd, deadline, clock)
            rep = ip.handle_request(raw, ip.expected_request(seq, *pins), seen, deadline, clock,
                                    **handler)
            write_frame(wfd, rep, deadline, clock)
        while True:
            _wait(rfd, selectors.EVENT_READ, deadline, clock)
            try:
                b = os.read(rfd, 1)
            except BlockingIOError:
                continue
            if b:
                _fail("extra data")
            return True
    except Exception:
        raise ProbeError("guest probe refused") from None
