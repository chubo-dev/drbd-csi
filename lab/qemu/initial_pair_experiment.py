"""Issue 12 lab-only experiment: one durable _PairProvision driving one fresh
_PairObserver through both QMP opens, the authenticated paired scan and the
guarded provisioning callbacks, with optional sequential changed boots.

Disabled. No launcher enables the reboot path. Both original sessions
remain under the same controller and cutoff through the last observation.
No marker, authority, retry or renewal. Guest integration is untested.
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
import initial_reboot as R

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
        self._trial = self._ctl._trial
        self._changed_boots = None
        self._provision_pvs = None

    def _guard(self):
        if self._poisoned or os.getpid() != self._pid or self._ctl._trial is not self._trial:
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
        self._changed_boots = None
        self._provision_pvs = None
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
        self._channels = self._channel_ids()
        obs._scanning = True
        self._peers = tuple((plans[i], obs._sess[i], obs._cust[i], obs._idents[i], obs._knowns[i])
                            for i in (0, 1))
        return self._peers

    def _channel_ids(self):
        # Pin both before scanning. Taking a fresh snapshot at the start of
        # side 1 would silently adopt a substitution during side 0's reset.
        obs = self._obs
        return tuple((s.proc, s.pins, s.parent, s.inp, s.out, p.port, p.dir_fd,
                      p.host, p.uuid, obs._idents[i], obs._knowns[i])
                     for i, (p, s) in enumerate(zip(obs._plans, obs._sess)))

    def _custody_ok(self):
        self._guard()
        obs = self._obs
        if (self._pinned is None or obs is not self._pinned[0]
                or obs._plans is not self._pinned[1]
                or self._ctl._peers is not self._peers
                or self._channel_ids() != self._channels
                or (tuple(obs._sess), tuple(obs._cust)) != self._pinned[2:]):
            raise _Stop("exp-custody")
        obs._all()
        for s in obs._sess:
            if s.deadline != self._deadline or s.parent != self._parent:
                raise _Stop("exp-custody")
        self._guard()
        return True

    def _both_fresh(self):
        obs = self._obs
        self._custody_ok()
        B._fresh(obs._sess[0])
        B._fresh(obs._sess[1])
        self._custody_ok()

    def _changed_side(self, i, origin, seen):
        """Sequential authenticated changed boot on original peer i. Never
        authorizes storage; writes no marker; no retries."""
        obs = self._obs
        pl, s, c, ident, known = self._ctl._peers[i]
        other = obs._sess[1 - i]
        if (s is not obs._sess[i] or c is not obs._cust[i] or pl is not obs._plans[i]
                or not obs._scanning or c.sealed or c.poisoned):
            raise _Stop("exp-custody")
        def hook():
            self._custody_ok()
            if c.sealed or obs._cust[1 - i].sealed:
                raise _Stop("exp-custody")
            B._fresh(other)
            self._custody_ok()

        if getattr(s, "_hook", None) is not None or getattr(other, "_hook", None) is not None:
            raise _Stop("exp-custody")
        host, uuid = pl.host.encode("ascii"), pl.uuid.encode("ascii")
        prefix = R.initial_ssh._ssh_prefix((pl.port, ident, known))
        diag = {}
        s._hook = hook
        try:
            self._both_fresh()
            diag["phase"] = "arm"
            boot1 = R._once(s, c, prefix + (R.REMOTE_REBOOT,), host, uuid,
                            b"reboot\n", b"armed-v1", None, diag, expected_boot=origin)
            self._both_fresh()
            diag["phase"] = "reset"
            quiet = R._reset(s, diag, pl, reset_pair=True) + R.QUIET
            diag["phase"] = "revalidate"
            R._revalidate(pl, s, quiet)
            diag["phase"] = "quiet"
            while time.monotonic() < quiet:
                B._tick(s)  # any QMP byte refuses
            self._both_fresh()
            diag["phase"] = "post-ready"
            post_until = s.deadline - R.POST_MARGIN
            if time.monotonic() >= post_until:
                raise _Stop("event")
            R._ready_preboot(pl, s, post_until, diag, post=True)
            self._both_fresh()
            diag["phase"] = "identify"
            boot2 = R._once(s, c, prefix + (R.REMOTE_POSTBOOT,), host, uuid,
                            b"identify\n", b"observed-v1", boot1, diag)
            self._both_fresh()
        finally:
            s._hook = None
        if boot1 != origin or type(boot2) is not bytes or not B._BOOT.match(boot2) or boot2 in seen:
            raise _Stop("reboot-stale")
        return boot2

    def _changed(self):
        self._both_fresh()
        if any(c.outstanding or c.sealed for c in self._obs._cust):
            raise _Stop("exp-helpers")
        origins = tuple(m[2].encode("ascii") for m in self._trial._made)
        if len(set(origins)) != 2 or not all(B._BOOT.match(b) for b in origins):
            raise _Stop("exp-identity")
        changed = []
        for i in (0, 1):
            changed.append(self._changed_side(i, origins[i], origins + tuple(changed)))
        self._both_fresh()
        self._changed_boots = tuple(changed)  # internal only; future binding

    def run(self, factory, setup, inspect, create, *, reboot=False):
        """Inert completion returns None; no authority is returned."""
        if self._used or self._poisoned:
            # Reentry, even if swallowed, permanently fails the in-flight run.
            self._poison()
            raise _Stop("exp-reentry")
        self._used = True
        try:
            if type(reboot) is not bool:
                raise _Stop("exp-config")
            if not all(callable(f) for f in (factory, setup, inspect, create)):
                raise _Stop("exp-config")
            self._guard()
            self._ctl.run(lambda run_id: self._acquire(factory, run_id), self._custody_ok,
                          setup, inspect, create)
            obs = self._obs
            if reboot:
                if not obs._scanning:
                    raise _Stop("exp-custody")
                self._changed()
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
