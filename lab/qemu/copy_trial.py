"""Bind the #10 first-copy measurement to the original prepared #12 BlankTrial.

Import-only, disabled lab experiment; live execution has not been performed.
Standard library only. Derives the Measurement from the trial's own run,
hosts, made tuples, bound reboot boot ids and plan in the same process, so no
separately supplied made, boot or agreement inputs exist. Measurement only:
a joined result grants no authorization.

Caller prerequisites (not established here): exclusive use of the trial,
a single invocation, live transport authentication, detach and custody. No
journal mutation, reopening or reconstruction, no privilege, no implicit
detach. A later legitimate starting record is left to `trial._check()`.
"""

import _thread
import math
import os
import time
import weakref

import copy_measure as cm
import copy_ssh as cs
import initial as ini
import initial_ssh as issh

# Per-process, single-threaded spent registry keyed by the trial's native
# per-trial lock, created exactly once by BlankTrial.__init__ (initial.Trial).
# Shallow aliases (copy.copy) share that lock, so they share one entry and one
# poison flag, even after the first wrapper is collected (the alias keeps the
# lock alive). Values hold no reference to the key. The lock is only used as an
# identity key: never acquired, released or modified. Assumes a trusted,
# single-threaded caller and no reconstruction (a deep copy or re-created lock
# is a different trial). No authority, never persisted or reset, never writes
# into the trial or its journal. Not thread-safe by design.
_SPENT = weakref.WeakKeyDictionary()


def _refuse():
    raise cm.MeasureError("measurement refused")


def _key(trial):
    # Exact native lock from the instance dict only; anything else fails closed.
    try:
        lock = vars(trial).get("_lock")
    except Exception:
        return None
    if type(lock) is not _thread.LockType:
        return None
    return lock


def _snapshot(trial):
    # Every field and durable pin the measurement depends on, by identity.
    return (trial.run, trial.hosts, trial._made, trial._bound, trial._bpin,
            trial._src, trial._pid, trial._blanked, trial._fid,
            trial._dpins, trial._pins, trial._disk,
            *trial._made, *trial._dpins, *trial._pins, *trial._disk)


def _derive(trial, samples):
    if type(trial) is not ini.BlankTrial or trial._poisoned:
        return None
    if trial._pid != os.getpid() or trial._src is None:
        return None
    if (not trial._blanked or len(trial._dpins) != 2 or len(trial._pins) != 4
            or type(trial._disk) is not list or len(trial._disk) != 2
            or None in trial._disk):
        return None
    made, bound, bpin = trial._made, trial._bound, trial._bpin
    if (type(made) is not list or len(made) != 2 or None in made
            or type(bound) is not tuple or len(bound) != 2 or bpin is None):
        return None
    tuples, plan = bound
    if (type(tuples) is not tuple or len(tuples) != 2 or type(plan) is not str
            or bpin[1] != "bound-v1 " + plan):
        return None
    for i in range(2):
        b = tuples[i]
        if (type(b) is not tuple or len(b) != 7 or not all(type(x) is str for x in b)
                or b[:6] != made[i] or made[i][:3] != trial._disk[i]
                or made[i][1] != trial.hosts[i]):
            return None
    trial._check()
    m = cm.Measurement(trial.run, trial.hosts, tuple(tuple(x) for x in made),
                       (tuples[0][6], tuples[1][6]), plan, samples)
    return m


def collect_trial(trial, samples, endpoints, detached_ready, intact, deadline, *,
                  on_joined=None):
    """Return the redacted comparison text or raise a fixed MeasureError."""
    return _collect(trial, samples, endpoints, detached_ready, intact, deadline,
                    on_joined, None)


def collect_pinned_trial(trial, samples, endpoints, detached_ready, intact,
                         deadline, install, *, on_joined=None):
    """Like collect_trial, but first deliver each side's independent
    copy_ssh.commands(m, i) pins through the mandatory trusted controller
    callback install(i, pins, deadline, held), side 0 then side 1, before any child
    starts. Poll held before dispatch and during transfer. The callback
    must return exactly True and is never retried. The install channel is separate from SSH_ORIGINAL_COMMAND. Live authenticated delivery
    and original identity remain external trusted prerequisites."""
    if not callable(install):
        _refuse()
    return _collect(trial, samples, endpoints, detached_ready, intact, deadline,
                    on_joined, install)


def _collect(trial, samples, endpoints, detached_ready, intact, deadline,
             on_joined, install):
    if type(trial) is not ini.BlankTrial:
        _refuse()
    key = _key(trial)
    if key is None:
        _refuse()
    state = _SPENT.get(key)
    if state is not None:
        # Replay, including a nested call from a live pair's callback: poison
        # the pending measurement and refuse before anything is spawned.
        state[0] = True
        _refuse()
    m = None
    try:
        m = _derive(trial, samples)
        if m is not None and _key(trial) is key:
            pins = _snapshot(trial)
            fields = cs._fields(m)
            # Spent before any callback or dispatch; never unspent.
            state = [False]
            _SPENT[key] = state
    except Exception:
        m = None
    if m is None or state is None:
        _refuse()

    def pinned():
        if state[0] or _key(trial) is not key:
            return False
        cur = _snapshot(trial)
        if not (len(cur) == len(pins) and all(a is b for a, b in zip(cur, pins))
                and cur == pins and cs._fields(m) == fields):
            return False
        trial._check()
        return True

    def guarded():
        try:
            return pinned() and intact() is True and pinned()
        except Exception:
            return False

    if install is not None:
        # Spent already: any failure below stops permanently, before children.
        ok = False
        try:
            ok = (issh.endpoints_ok(endpoints) and type(deadline) is float
                  and math.isfinite(deadline) and time.monotonic() < deadline)
            if ok:
                eps = (tuple(endpoints[0]), tuple(endpoints[1]))
                cmds = (cs.commands(m, 0), cs.commands(m, 1))

                def held():
                    return (guarded() and endpoints == eps
                            and time.monotonic() < deadline)

                for i in (0, 1):
                    if not held():
                        ok = False
                        break
                    if install(i, cmds[i], deadline, held) is not True:
                        ok = False
                        break
                    if not held():
                        ok = False
                        break
                ok = ok and held() and not state[0]
        except Exception:
            ok = False
        if not ok:
            state[0] = True
            _refuse()

    try:
        out = cs.collect_ssh(m, endpoints, detached_ready, guarded, deadline,
                             on_joined=on_joined)
        ok = pinned() and time.monotonic() < deadline and not state[0]
    except cm.MeasureError:
        raise
    except Exception:
        ok = False
    if not ok:
        _refuse()
    return out
