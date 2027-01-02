"""Supervised loopback SSH children for the #12 blank-pair observation phase.

Standard library only. Observation only: this module spawns exactly two fixed
`/usr/bin/ssh` children to two independently pinned fresh loopback guests,
each running only the fixed remote command `exec /root/initial-observer`, and
hands their pipes once to `initial_stream.observe_pair`. No shell, no
logging, no pins on the stream, no retry, no change to the protocol.

Caller prerequisites (not established here): the guest observer executable
and its pins are provisioned separately; the controller has independently
verified the identity, known_hosts files and guest host keys, and that these
paths are immutable and private; `custody()` proves VM identity and
exclusion; an external watchdog owns hung calls, remote descendants and
quarantine.
"""

import os
import re
import selectors
import subprocess
import time

import initial_probe as ip
import initial_stream as st
from initial_probe import ProbeError

SSH = "/usr/bin/ssh"
REMOTE = "exec /root/initial-observer"
REMOTE_DETACHED = "exec /root/initial-detached"
REAP = 2.0  # bounded local cleanup wait per owned child
_PATH = re.compile(r"/[A-Za-z0-9._/-]+\Z")


def _fail():
    raise ProbeError("ssh observation refused")


def _pid():
    return os.getpid()


def _path_ok(p):
    if type(p) is not str or not p.isascii() or not _PATH.match(p):
        return False
    segs = p.split("/")[1:]
    return all(s and s not in (".", "..") for s in segs) and os.path.normpath(p) == p


def endpoints_ok(endpoints):
    """Exact tuple of two distinct (port, identity, known_hosts) tuples."""
    if type(endpoints) is not tuple or len(endpoints) != 2:
        return False
    for e in endpoints:
        if type(e) is not tuple or len(e) != 3:
            return False
        port, ident, known = e
        if type(port) is not int or not 1024 <= port <= 65535:
            return False
        if not (_path_ok(ident) and _path_ok(known)):
            return False
    ports = {e[0] for e in endpoints}
    paths = {p for e in endpoints for p in e[1:]}
    return len(ports) == 2 and len(paths) == 4


def argv(endpoint, remote=REMOTE):
    if type(remote) is not str or remote not in (REMOTE, REMOTE_DETACHED):
        _fail()
    return _ssh_prefix(endpoint) + (remote,)


REMOTE_TERMINAL = "exec /root/initial-terminal"


def terminal_argv(endpoint):
    """Only for initial_terminal's dedicated channel; `argv` never accepts it."""
    return _ssh_prefix(endpoint) + (REMOTE_TERMINAL,)


def _ssh_prefix(endpoint):
    port, ident, known = endpoint
    return (SSH, "-F", "/dev/null", "-T",
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
            "-o", "IdentityAgent=none",
            "-o", "ClearAllForwardings=yes",
            "-o", "ForwardAgent=no",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "UpdateHostKeys=no",
            "-o", "GlobalKnownHostsFile=/dev/null",
            "-o", "UserKnownHostsFile=" + known,
            "-o", "ControlMaster=no",
            "-o", "ControlPath=none",
            "-o", "ConnectionAttempts=1",
            "-o", "ConnectTimeout=3",
            "-i", ident, "-p", str(port), "root@127.0.0.1")


def _eof(fd, deadline, clock):
    """Exactly EOF on fd under the deadline; any trailing byte refuses."""
    os.set_blocking(fd, False)
    while True:
        st._wait(fd, selectors.EVENT_READ, deadline, clock)
        try:
            b = os.read(fd, 1)
        except BlockingIOError:
            continue
        if b:
            _fail()
        return


def observe_ssh(trial, plan, rdevs, digest, endpoints, custody, inspect_bound, launch, observe,
                deadline, clock=time.monotonic):
    """Spawn two supervised ssh children and run `observe_pair` over them once.

    Returns None. Any failure closes owned fds, kills and reaps only the owned
    local ssh children (bounded), poisons the trial and raises only
    ProbeError("ssh observation refused"). No retry.
    """
    _observe_ssh(trial, plan, rdevs, digest, endpoints, custody, inspect_bound, (launch, observe),
                 deadline, clock)


def observe_detached_ssh(trial, plan, rdevs, digest, endpoints, custody, inspect_bound, deadline,
                         clock=time.monotonic):
    """Terminal read-only paired trial: both preflights plus one detached binding check each.

    Same supervision as `observe_ssh` over the fixed remote command
    `exec /root/initial-detached`. Never launches, starts or reaches Ready.
    After the ordinary final supervised checks succeed the trial is poisoned
    anyway, so it can never start; both guests must be discarded. Returns
    None on success; any failure raises only ProbeError("ssh observation refused").
    """
    _observe_ssh(trial, plan, rdevs, digest, endpoints, custody, inspect_bound, None, deadline,
                 clock)
    # Terminal: success still forbids any future start on this trial.
    with trial._lock:
        trial._poisoned = True


TERMINAL_WINDOW = 55.0  # whole terminal sequence, one absolute deadline


def observe_terminal_ssh(trial, plan, rdevs, digest, endpoints, custody, inspect_bound, launch,
                         observe, stop, deadline, clock=time.monotonic):
    """Terminal init-pair-stop trial: the full 14-exchange schedule, then two guarded stops.

    Only for a `BlankTrial(..., terminal=True)`. Same supervision, observer
    command and SSH argv as `observe_ssh`; launch argv is
    `guest_inventory init-pair-stop --run RUN VG POOL HOST LEFT RIGHT`.
    Only after both SSH observers succeeded (exit, EOF, pid, custody,
    journal) is `trial.stop_terminal` called with the trusted `stop(i, line)`
    for node 0 then node 1 under the same custody and deadline. The trial is
    poisoned afterwards even on success. Real child channels, the external
    watchdog and uninterrupted exclusion are the caller's; nothing here runs
    live. Any failure raises only ProbeError("ssh observation refused").
    """
    import initial
    try:
        _observe_ssh(trial, plan, rdevs, digest, endpoints, custody, inspect_bound,
                     (launch, observe), deadline, clock, terminal=initial._TERMINAL, stop=stop)
    finally:
        if type(trial) is initial.BlankTrial:
            with trial._lock:
                trial._poisoned = True


def _observe_ssh(trial, plan, rdevs, digest, endpoints, custody, inspect_bound, full, deadline,
                 clock, terminal=None, stop=None):
    import initial
    remote = REMOTE if full is not None else REMOTE_DETACHED
    pid = _pid()
    procs = []
    loose = []  # dup fds owned here until transferred
    transferred = False

    def held():
        return (_pid() == pid and custody() is True and len(procs) == 2
                and all(p.poll() is None for p in procs)
                and st._window(deadline, clock) > 0)

    try:
        if (type(trial) is not initial.BlankTrial or not endpoints_ok(endpoints)
                or not callable(custody) or not callable(clock) or not st._deadline_ok(deadline)):
            _fail()
        if trial._pid != pid:
            _fail()
        mode = trial._terminal
        if type(mode) is not bool or mode is not (terminal is initial._TERMINAL):
            _fail()
        if mode and (full is None or not callable(stop)
                     or not 0 < st._window(deadline, clock) <= TERMINAL_WINDOW):
            _fail()
        trial._check()
        for ep in endpoints:
            st._window(deadline, clock)
            if (_pid() != pid or custody() is not True
                    or not all(p.poll() is None for p in procs)):
                _fail()
            st._window(deadline, clock)
            procs.append(subprocess.Popen(
                list(argv(ep, remote)), bufsize=0, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, close_fds=True))
        pipes = []
        for p in procs:
            w = os.dup(p.stdin.fileno())
            loose.append(w)
            r = os.dup(p.stdout.fileno())
            loose.append(r)
            pipes.append((w, r))
            p.stdin.close()
            p.stdin = None
        if not held():
            _fail()
        transferred, loose = True, []  # observe_pair owns these even on refusal
        if terminal is not None:
            st._observe(trial, plan, rdevs, digest, tuple(pipes), held, inspect_bound, full,
                        deadline, clock, terminal=terminal)
        elif full is not None:
            st.observe_pair(trial, plan, rdevs, digest, tuple(pipes), held, inspect_bound,
                            full[0], full[1], deadline, clock)
        else:
            st.observe_detached_pair(trial, plan, rdevs, digest, tuple(pipes), held,
                                     inspect_bound, deadline, clock)
        for p in procs:
            if p.wait(ip._remaining(deadline, clock)) != 0:
                _fail()
        for p in procs:
            _eof(p.stdout.fileno(), deadline, clock)
        if _pid() != pid or custody() is not True:
            _fail()
        st._window(deadline, clock)
        trial._check()
        # Custody may be lost during the final journal check: recheck outside the lock.
        if _pid() != pid or custody() is not True or _pid() != pid:
            _fail()
        st._window(deadline, clock)
        with trial._lock:
            if trial._poisoned is not False:
                _fail()
        if terminal is not None:
            # Both observers fully succeeded; the stops reuse the same pid,
            # custody and absolute deadline. Observer children are gone.
            def window():
                return (_pid() == pid and custody() is True
                        and st._window(deadline, clock) > 0 and _pid() == pid)
            trial.stop_terminal(plan, inspect_bound, full[1], stop, window, _terminal=terminal)
    except BaseException:
        if not transferred:
            for f in loose:
                try:
                    os.close(f)
                except OSError:
                    pass
        for p in procs:
            for f in (p.stdin, p.stdout):
                if f is not None:
                    try:
                        f.close()
                    except OSError:
                        pass
            try:
                if p.poll() is None:
                    p.kill()
                p.wait(REAP)
            except Exception:
                pass  # the external watchdog owns a child that will not reap
        if type(trial) is initial.BlankTrial:
            with trial._lock:
                trial._poisoned = True
        raise ProbeError("ssh observation refused") from None
    finally:
        for p in procs:
            if p.stdout is not None:
                try:
                    p.stdout.close()
                except OSError:
                    pass
