"""Paired sparse copy measurement from caller-started local child processes.

Import-only (#258). No command construction, transport, signalling by PID or
external dependencies. Single-threaded callers only; never fork while active.
"""

import fcntl
import os
import select
import stat
import subprocess
import time

import copy_measure as cm

# Fixed bound for killing and reaping own children on failure.
KILL_WAIT = 2.0


class _Fail(Exception):
    pass


def _need(ok):
    if not ok:
        raise _Fail()


def collect_processes(measurement, start_one, detached_ready, detached, intact,
                      deadline, *, on_joined=None):
    """Run `copy_measure.collect_pipes` once over two owned child processes.

    `start_one(i, argv)` is trusted and bounded. It receives the exact
    Measurement monitor argv for i = 0 then 1 and transfers exclusive
    ownership of one new `subprocess.Popen` (default SIGCHLD, sole waiter, binary
    stdout/stderr PIPE, stdin DEVNULL, no other inherited writers or
    descendants). The caller authenticates transport and owns any remote
    watchdog. Custody (`intact()` literally True), the same supervisor pid,
    the active measurement and the fixed monotonic `deadline` are checked
    around each start and before every later callback.

    After EOF on all four pipes both original processes are waited directly
    within the remaining deadline and must exit 0; their pipes are then
    closed and `detached_ready()` is called once and must return literal
    True, attesting a safe prior detach under custody (it has no effect
    here). `detached(i, argv)` runs only after both monitor reports
    validate. `on_joined` is forwarded only as a measurement notice, never
    as control or authorization.

    Failure closes transferred pipes and attempts bounded kill and reap of
    the still-live direct children through their Popen objects, poisons the
    measurement and raises a fixed MeasureError. Interrupts propagate after
    cleanup. An external watchdog must contain any uncertain cleanup.
    """
    procs = []
    out = None
    try:
        out = _run(measurement, start_one, detached_ready, detached, intact,
                   deadline, on_joined, procs)
    except Exception:
        out = None
    finally:
        if out is None:
            cm._poison(measurement)
            _cleanup(procs)
    if out is None:
        raise cm.MeasureError("measurement refused")
    return out


# Bound on one detached mapping report (a single bare line).
DETACHED_MAX = 128


def collect_children(measurement, start_one, detached_ready, start_detached,
                     intact, deadline, *, on_joined=None):
    """`collect_processes` with detached reports read from owned children.

    `start_detached(i, argv)` follows the `start_one` contract and is called
    serially, for 0 then 1, only after both monitor reports validate and
    `detached_ready()` returned literal True. Each child must close stdout
    after at most DETACHED_MAX bytes, write no stderr and exit 0 within the
    original deadline. Its pipes are closed and it is reaped before the
    report is passed to the unchanged exact validator. Any failure, including
    reentry or custody loss around spawn, cleans up that child, withholds
    later spawns and refuses the measurement. The callback contract of
    `collect_processes` is unchanged.
    """
    pid = os.getpid()
    busy = False

    def held():
        return (os.getpid() == pid and measurement._state == "busy"
                and time.monotonic() < deadline and intact() is True
                and os.getpid() == pid and measurement._state == "busy"
                and time.monotonic() < deadline)

    def detached(i, argv):
        nonlocal busy
        if busy:
            # Even a swallowed nested call on the final probe must veto success.
            cm._poison(measurement)
            raise _Fail()
        busy = True
        own = []
        ok = False
        try:
            out = _detached_one(start_detached, i, argv, held, deadline, own)
            ok = True
            return out
        except Exception:
            raise _Fail() from None
        finally:
            if not ok:
                cm._poison(measurement)
                _cleanup(own)
            busy = False

    if not callable(start_detached):
        # collect_processes then poisons and refuses through its own path.
        detached = None
    return collect_processes(measurement, start_one, detached_ready, detached,
                             intact, deadline, on_joined=on_joined)


def _detached_one(start_detached, i, argv, held, deadline, own):
    _need(held())
    p = start_detached(i, argv)
    # Own before any further check can fail.
    _need(type(p) is subprocess.Popen)
    own.append(p)
    _need(held())
    _need(p.stdin is None and not p.text_mode and p.returncode is None)
    _need(p.stdout is not None and p.stderr is not None)
    fo, fe = p.stdout.fileno(), p.stderr.fileno()
    _need(fo != fe and not os.path.samestat(os.fstat(fo), os.fstat(fe)))
    for fd in (fo, fe):
        _need(stat.S_ISFIFO(os.fstat(fd).st_mode))
        _need(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
        os.set_blocking(fd, False)
        _need(not os.get_blocking(fd))
    buf = b""
    live = {fo, fe}
    while live:
        _need(held())
        left = deadline - time.monotonic()
        _need(left > 0)
        r, _, _ = select.select(sorted(live), [], [], min(cm.WAIT, left))
        _need(held())
        for fd in r:
            _need(held())
            try:
                chunk = os.read(fd, DETACHED_MAX + 1)
            except BlockingIOError:
                continue
            _need(held())
            if fd == fe:
                _need(chunk == b"")
            elif chunk:
                buf += chunk
                _need(len(buf) <= DETACHED_MAX)
            if chunk == b"":
                live.discard(fd)
    rc = _exit_wait(p, lambda: _need(held()), deadline)
    _need(type(rc) is int and rc == 0)
    _need(held())
    p.stdout.close()
    p.stderr.close()
    _need(p.stdout.closed and p.stderr.closed)
    return (0, buf, b"")


def _exit_wait(p, check, deadline):
    # Bounded slices so custody loss after EOF is seen within cm.WAIT, not at
    # the cutoff. A slice timeout is not failure; only check() or the
    # unchanged absolute deadline refuse. Blocking wait, no busy loop.
    while True:
        check()
        left = deadline - time.monotonic()
        _need(left > 0)
        try:
            return p.wait(timeout=min(cm.WAIT, left))
        except subprocess.TimeoutExpired:
            continue


def _close(p):
    for f in (p.stdout, p.stderr, p.stdin):
        if f is not None:
            try:
                f.close()
            except Exception:
                pass


def _cleanup(procs):
    for p in procs:
        _close(p)
    for p in procs:
        try:
            if p.poll() is None:
                p.kill()
        except Exception:
            pass
    end = time.monotonic() + KILL_WAIT
    for p in procs:
        try:
            p.wait(timeout=max(0.0, end - time.monotonic()))
        except Exception:
            pass


def _run(measurement, start_one, detached_ready, detached, intact, deadline,
         on_joined, procs):
    _need(type(measurement) is cm.Measurement and measurement._state == "ready")
    _need(callable(start_one) and callable(detached_ready)
          and callable(detached) and callable(intact))
    _need(on_joined is None or callable(on_joined))
    _need(type(deadline) in (int, float) and time.monotonic() < deadline)
    pid = os.getpid()

    def held():
        return (os.getpid() == pid and time.monotonic() < deadline
                and intact() is True and os.getpid() == pid
                and time.monotonic() < deadline)

    def guard():
        measurement._guard(held)

    def start(argvs):
        fds = []
        for i in range(2):
            guard()
            p = start_one(i, argvs[i])
            # A custody check can itself fail. Transfer ownership first.
            _need(type(p) is subprocess.Popen)
            _need(all(q is not p and q.pid != p.pid for q in procs))
            procs.append(p)
            guard()
            _need(p.stdin is None and not p.text_mode and p.returncode is None)
            pair = (p.stdout.fileno(), p.stderr.fileno())
            for fd in pair:
                os.set_blocking(fd, False)
            fds.append(pair)
        return tuple(fds)

    def finish():
        _need(len(procs) == 2)
        for p in procs:
            rc = _exit_wait(p, guard, deadline)
            _need(type(rc) is int and rc == 0)
        for p in procs:
            p.stdout.close()
            p.stderr.close()
        return (0, 0)

    def det(i, argv):
        # Measurement calls this for 0 then 1 only after validating both
        # monitor reports. No callback after collect_pipes leaves busy state.
        if i == 0:
            _need(measurement._call(held, detached_ready) is True)
        return measurement._call(held, detached, i, argv)

    return cm.collect_pipes(measurement, start, finish, det, held, deadline,
                            on_joined=on_joined)
