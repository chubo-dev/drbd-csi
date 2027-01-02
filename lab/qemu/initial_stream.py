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

import fcntl
import math
import os
import selectors
import stat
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


def _pipe_end(fd, mode):
    """Refuse unless fd is a FIFO opened with exactly access `mode`. No setup yet."""
    try:
        if (not stat.S_ISFIFO(os.fstat(fd).st_mode)
                or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != mode):
            _fail("stream refused")
    except (OSError, ValueError, OverflowError):
        raise ProbeError("stream refused") from None


def _deadline_ok(deadline):
    return type(deadline) in (int, float) and math.isfinite(deadline)


class StreamPair:
    """Two single-use pipe pairs: pipes[i] = (write fd to guest i, read fd from guest i).

    Every fd must be a distinct plain nonnegative int naming a FIFO with the
    matching access direction. Ownership of all four transfers here even on
    refusal. Exactly one `initial_probe.Probe` may `claim` the pair, and only
    with this identical clock and the equal absolute deadline.
    """

    def __init__(self, pipes, custody, deadline, clock=time.monotonic):
        self._lock = threading.Lock()
        self._busy = False
        self._claimed = False
        self.poisoned = False
        self.closed = False
        self.exchanges = 0
        ok = _fds_ok(pipes)
        try:  # refusal still closes every supplied int fd (single-use)
            self._fds = sorted({f for p in pipes for f in p if type(f) is int and f >= 0})
        except TypeError:
            self._fds = []
        try:
            if (not ok or not callable(custody) or not _deadline_ok(deadline)
                    or not callable(clock)):
                _fail("stream refused")
            for w, r in pipes:  # all checked before any nonblocking setup
                _pipe_end(w, os.O_WRONLY)
                _pipe_end(r, os.O_RDONLY)
            for f in self._fds:
                os.set_blocking(f, False)
        except BaseException:
            self.poisoned = True
            self.close()
            raise ProbeError("stream refused") from None
        self._pipes = pipes
        self._custody, self._deadline, self._clock = custody, deadline, clock

    def claim(self, clock, deadline):
        """One-use binding to a single Probe; any refusal aborts the pair."""
        with self._lock:
            ok = (not self._claimed and not self.poisoned and not self.closed
                  and not self._busy and clock is self._clock
                  and type(deadline) is type(self._deadline) and deadline == self._deadline)
            self._claimed = True
        if not ok:
            self.abort()
            _fail("stream refused")
        return True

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
            if self.poisoned or self.closed or not self._claimed:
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


DETACHED_STEPS = 4  # seq 0,1 preflight; seq 2,3 the first detached binding round


def serve_stream(rfd, wfd, node, pins, deadline, clock=time.monotonic, **handler):
    """Guest: exactly the seven prescribed steps for `node`, then EOF only."""
    return _serve(rfd, wfd, node, pins, deadline, clock, False, handler)


def serve_detached(rfd, wfd, node, pins, deadline, clock=time.monotonic, **handler):
    """Guest: only seq 0..3 for `node` (one preflight, one detached binding), then EOF only.

    Same validation and EOF wait as `serve_stream`; the reduced schedule is
    fixed here and never read from the stream.
    """
    return _serve(rfd, wfd, node, pins, deadline, clock, True, handler)


def _serve(rfd, wfd, node, pins, deadline, clock, detached, handler):
    """Shared guest loop for `serve_stream` / `serve_detached`.

    `pins` is the guest's own trusted copy fixed at construction; it is never
    read from the stream. `deadline` is a separate guest-local finite absolute
    value of `clock` with under WINDOW seconds remaining (never a bool).
    `rfd`/`wfd` are borrowed: this function never closes them; the caller
    closes them and the guest process must exit immediately on any return
    or error. Any refusal raises with no reply; the controller then sees EOF
    or silence and poisons both sessions.
    """
    try:
        ip._check_trusted(*pins)
        if (type(node) is not int or node not in (0, 1) or not _deadline_ok(deadline)
                or not callable(clock) or type(detached) is not bool):
            _fail("guest refused")
        _window(deadline, clock)
        if (type(rfd) is not int or type(wfd) is not int or rfd < 0 or wfd < 0 or rfd == wfd):
            _fail("guest refused")
        _pipe_end(rfd, os.O_RDONLY)
        _pipe_end(wfd, os.O_WRONLY)
        seen = set()  # retained until exit
        for f in (rfd, wfd):
            os.set_blocking(f, False)
        steps = guest_steps(node)
        if detached:
            steps = tuple(s for s in steps if s < DETACHED_STEPS)
            if len(steps) != 2:
                _fail("guest refused")
        for seq in steps:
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


# ----------------------------------------------------------- controller side

def observe_pair(trial, plan, rdevs, digest, pipes, custody, inspect_bound, launch, observe,
                 deadline, clock):
    """Controller: own two fresh pipe pairs through preflight_lvs then start_checked.

    One StreamPair and one Probe share `clock` and the single absolute
    `deadline`. Pins come from the prepared `trial` (run, hosts, binding) plus
    the explicit independent `rdevs` and `digest`; `plan` must equal the
    trial's prepared plan. `inspect_bound(i, phase)` receives phase None
    during preflight and "detached"/"ready" in start_checked. Prerequisites
    stay with the caller: the guest supervisors are already authenticated,
    `custody` proves both original processes and exclusive ownership, and
    the external watchdog owns process kill, reaping and quarantine. Starts
    no process and authorizes no release, connect or sync. Both channels are
    closed unconditionally. Any failure poisons the pair and raises only
    ProbeError("observation refused"); there is no retry. Returns None.
    """
    _observe(trial, plan, rdevs, digest, pipes, custody, inspect_bound, (launch, observe),
             deadline, clock)


def observe_detached_pair(trial, plan, rdevs, digest, pipes, custody, inspect_bound, deadline,
                          clock):
    """Controller: preflight_lvs then one detached binding check per node, nothing more.

    Exactly four exchanges (seq 0..3). For each node, trusted
    `inspect_bound(i, "detached")` must return the exact plain seven-string
    prepared tuple before and after `probe(i, env)` with the fixed seq 2+i
    env; the trial journal and window are rechecked around each inspection.
    Never calls start_*, launch or observe; no Ready. Both channels are closed
    unconditionally. Any failure poisons the pair and the trial and raises
    only ProbeError("observation refused"). Success leaves the trial healthy
    for the caller's final supervised checks; the caller must then poison it.
    """
    _observe(trial, plan, rdevs, digest, pipes, custody, inspect_bound, None, deadline, clock)


def _plain_bound(b, want):
    return (type(b) is tuple and len(b) == 7 and all(type(x) is str for x in b)
            and type(want) is tuple and len(want) == 7 and all(type(x) is str for x in want)
            and b == want)


def _observe(trial, plan, rdevs, digest, pipes, custody, inspect_bound, full, deadline, clock,
             terminal=None):
    import initial
    sp = None
    detached = full is None
    try:
        sp = StreamPair(pipes, custody, deadline, clock)
        if type(trial) is not initial.BlankTrial or type(trial._bound) is not tuple:
            _fail("observation refused")
        # Terminal trials run only the full schedule via the private sentinel
        # (from initial_ssh.observe_terminal_ssh); ordinary trials never take it.
        mode = trial._terminal
        if type(mode) is not bool or mode is not (terminal is initial._TERMINAL):
            _fail("observation refused")
        if mode and (detached or terminal is not initial._TERMINAL):
            _fail("observation refused")
        bound, bplan = trial._bound
        if type(plan) is not str or type(bplan) is not str or plan != bplan:
            _fail("observation refused")
        if type(bound) not in (tuple, list) or type(trial.hosts) not in (tuple, list):
            _fail("observation refused")
        if detached:
            if not callable(inspect_bound):
                _fail("observation refused")
            # Consume the right to start before preflight can succeed. An
            # inspection or custody callback may itself call start_ready,
            # even if it then swallows the refusal. No starting record is
            # created and no launch callback may ever run in this mode.
            with trial._lock:
                if (trial._owner is not None or trial._preflight_called is not False
                        or trial._start_called is not False or trial._spin is not None):
                    _fail("observation refused")
                trial._start_called = True
        else:
            if type(full) is not tuple or len(full) != 2:
                _fail("observation refused")
            launch, observe = full
            if not (callable(inspect_bound) and callable(launch) and callable(observe)):
                _fail("observation refused")
        pins = (trial.run, tuple(trial.hosts), plan, tuple(bound), rdevs, digest)
        probe = ip.Probe(*pins, None, deadline, clock=clock, stream=sp)
        probe.check_window()  # refuse stale custody before the first inspection
        trial.preflight_lvs(plan, lambda i: inspect_bound(i, None), probe)
        if not detached:
            trial.start_checked(plan, rdevs, inspect_bound, probe, launch, observe,
                                _terminal=terminal)
            if not probe.done or sp.exchanges != len(SCHEDULE):
                _fail("observation refused")
        else:
            if probe.poisoned is not False or probe._seq != 2 or sp.exchanges != 2:
                _fail("observation refused")
            for i in range(2):
                want = pins[3][i]
                env = ip.expected_request(2 + i, *pins)["env"]
                for step in (0, 1):
                    trial._check()
                    probe.check_window()
                    b = inspect_bound(i, "detached")
                    trial._check()
                    probe.check_window()
                    if not _plain_bound(b, want):
                        _fail("observation refused")
                    if step == 0 and probe(i, env) is not True:
                        _fail("observation refused")
            if (probe.poisoned is not False or probe._seq != DETACHED_STEPS
                    or sp.exchanges != DETACHED_STEPS):
                _fail("observation refused")
            with trial._lock:
                if trial._start_called is not True or trial._spin is not None or trial._ready is not None:
                    _fail("observation refused")
        if probe.check_window() is not True:
            _fail("observation refused")
        trial._check()  # the final custody callback may have invalidated the trial
        # trial._check() may block on the journal past the deadline, and its
        # custody callback may swallow a reentrant failure. Re-prove the
        # original absolute window, then read the trial state under its lock
        # (never held over a callback). Nothing follows but normal close.
        if probe.check_window() is not True:
            _fail("observation refused")
        with trial._lock:
            if trial._poisoned is not False:
                _fail("observation refused")
    except BaseException:
        if sp is not None:
            sp.abort()
        if type(trial) is initial.BlankTrial:
            with trial._lock:
                trial._poisoned = True
        raise ProbeError("observation refused") from None
    finally:
        if sp is not None:
            sp.close()
