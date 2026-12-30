"""Issue 12 lab-only experiment: one durable _PairProvision driving one fresh
_PairObserver through both QMP opens, the authenticated paired scan and the
guarded provisioning callbacks.

DISABLED. Not wired to any launcher, manifest or production path. No
activation, guest operation or reboot. The independent guardian (deferred)
owns spawn, channels and disposal. A future reboot must continue inside this
same owner before the helpers are sealed. One-shot; no retries or renewals.
"""

import fcntl
import math
import os
import stat
import time

import initial_blank as B
import initial_guardian as G
import initial_pair_provision as PP
import initial_pair_session as PS
import initial_qmp

_Stop = initial_qmp._Stop


def _parent_pin(fd):
    # A closed parent fd can be reused for a different, silent pipe.
    # Require the original read end, just like the QMP owner.
    if type(fd) is not int or fd < 0:
        raise _Stop("exp-config")
    try:
        st = os.fstat(fd)
        mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
        if not stat.S_ISFIFO(st.st_mode) or mode != os.O_RDONLY or G._readable(fd):
            raise _Stop("exp-parent")
        return fd, st.st_dev, st.st_ino
    except (OSError, OverflowError, ValueError):
        raise _Stop("exp-parent") from None


class _Experiment:
    def __init__(self, directory, pairs, deadline, parent_fd):
        if (type(deadline) is not float or not math.isfinite(deadline)
                or not 0 < deadline - time.monotonic() < initial_qmp.LIMIT):
            raise _Stop("exp-config")
        self._origin = (deadline, _parent_pin(parent_fd))
        self._pid, self._deadline, self._parent = os.getpid(), deadline, parent_fd
        self._used = self._poisoned = False
        self._obs = self._pinned = None
        self._ctl = PP._PairProvision(directory, pairs)

    def _guard(self):
        if self._poisoned or os.getpid() != self._pid:
            raise _Stop("exp-custody")
        if (self._deadline, _parent_pin(self._parent)) != self._origin:
            raise _Stop("parent-lost")
        if time.monotonic() >= self._deadline:
            raise _Stop("deadline")
        self._ctl._check()  # journal, trial, pid
        obs = self._obs
        if obs is not None and (obs._deadline != self._deadline or obs._parent != self._parent):
            raise _Stop("exp-custody")

    def _poison(self):
        self._poisoned = True
        try:
            self._ctl._poison()
        except Exception:
            pass
        if type(self._obs) is PS._PairObserver:
            self._obs._poison()

    def _acquire(self, factory, run_id):
        self._guard()
        if run_id != self._ctl._run:
            raise _Stop("exp-custody")
        obs = factory(run_id, self._deadline, self._parent)
        if type(obs) is not PS._PairObserver:
            raise _Stop("exp-observer")
        self._obs = obs
        plans = obs._plans
        if (obs._used or obs._poisoned or obs._scanning or obs.reaped
                or obs._opened is not None or obs._views
                or obs._sess != [None, None] or obs._cust != [None, None]):
            raise _Stop("exp-observer")
        if type(plans) is not tuple or len(plans) != 2 or tuple(
                (getattr(p, "host", None), getattr(p, "uuid", None)) for p in plans) != self._ctl._pairs:
            raise _Stop("exp-identity")
        self._guard()
        obs._used = True
        obs._validate()
        self._guard()
        obs._open(0)
        self._guard()
        obs._open(1)
        self._guard()
        B._fresh(obs._sess[0])
        B._fresh(obs._sess[1])
        obs._all()
        self._guard()
        self._pinned = (obs, plans, tuple(obs._sess), tuple(obs._cust))
        obs._scanning = True
        return tuple((plans[i], obs._sess[i], obs._cust[i], obs._idents[i], obs._knowns[i])
                     for i in (0, 1))

    def _custody_ok(self):
        self._guard()
        obs = self._obs
        if (self._pinned is None or obs is not self._pinned[0]
                or obs._plans is not self._pinned[1]
                or (tuple(obs._sess), tuple(obs._cust)) != self._pinned[2:]):
            raise _Stop("exp-custody")
        obs._all()
        for s in obs._sess:
            if s.deadline != self._deadline or s.parent != self._parent:
                raise _Stop("exp-custody")
        self._guard()
        return True

    def run(self, factory, setup, inspect, create):
        """Inert completion returns None; no authority is returned."""
        if self._used or self._poisoned:
            # Reentry, even if swallowed, permanently fails the in-flight run.
            self._poison()
            raise _Stop("exp-reentry")
        self._used = True
        try:
            if not all(callable(f) for f in (factory, setup, inspect, create)):
                raise _Stop("exp-config")
            self._guard()
            self._ctl.run(lambda run_id: self._acquire(factory, run_id), self._custody_ok,
                          setup, inspect, create)
            obs = self._obs
            self._custody_ok()
            B._fresh(obs._sess[0])
            B._fresh(obs._sess[1])
            obs._scanning = False
            proven = obs._seal()
            obs._all()
            obs._silent()
            self._guard()
            if not proven or obs._poisoned:
                raise _Stop("exp-helpers")
            obs.reaped = True
        except BaseException:
            self._poison()
            if type(self._obs) is PS._PairObserver:
                self._obs._scanning = False
                self._obs._seal()
            raise _Stop("exp-refused") from None
