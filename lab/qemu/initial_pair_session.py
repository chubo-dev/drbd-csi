"""Issue 12: one disabled paired observer that owns BOTH real QMP _Sessions
from handshake through the existing authenticated initial_blank._pair_scan.

Private and one-shot. Not wired to any CLI, launcher or timer; it never
launches, waits on or signals a VM, writes no storage and adds no wire
protocol. The caller (the outer guardian, deferred) prevalidates
L._check_plan on the writable originals, passes read-only observer copies,
and owns every descriptor and child. Views are acquired, never re-adopted.
Events grant no authority. Any fault, including a swallowed reentry,
poisons the controller permanently."""

import math
import os
import stat
import time

import initial_blank as B
import initial_disks
import initial_guardian as G
import initial_launch as L
import initial_qmp
import initial_reboot as R

_Stop = initial_qmp._Stop


def _ident(fd):
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino)


class _PeerSession(initial_qmp._Session):
    """A real _Session whose every check also gates on the controller and,
    for the second peer outside _pair_scan, on the first peer's freshness."""

    def __init__(self, ctl, i, *a):
        self._ctl, self._i = ctl, i
        super().__init__(*a)

    def check(self):
        ctl = self._ctl
        ctl._all()
        super().check()
        if self._i == 1 and not ctl._scanning:
            B._fresh(ctl._sess[0])
        hook = getattr(self, "_hook", None)
        if hook is not None:
            # Private changed-boot continuation only; installed while
            # ctl._scanning so the sibling freshness above cannot recurse.
            if not ctl._scanning:
                raise _Stop("pair-custody")
            hook()
        ctl._all()


class _PairObserver:
    def __init__(self, plans, bases, idents, knowns, parent, deadline, acquire, intact,
                 *, _lsof=None, _files=None, _popen=None, _make_pins=L._make_pins,
                 _verify=L._verify, _scan=B._pair_scan, _ready=R._ready_preboot,
                 _progress=None):
        # Optional validated nonblocking writer fd; lossy stage bytes only.
        self._progress = _progress if type(_progress) is int else None
        self._plans, self._bases = plans, bases
        self._idents, self._knowns = idents, knowns
        self._parent, self._deadline = parent, deadline
        self._acquire, self._intact = acquire, intact
        self._lsof = _lsof or L.run_lsof
        self._files = _files or initial_disks.run_files
        self._popen_seam = _popen
        self._make_pins, self._verify, self._scan, self._ready = (
            _make_pins, _verify, _scan, _ready)
        self._sess = [None, None]
        self._cust = [None, None]
        self._views = []
        self._opened = None
        self._scanning = False
        self._used = False
        self._poisoned = False
        self.reaped = False
        # In-memory diagnostics only: (kind, node) and the original preboot
        # cutoff. Never authority, never written anywhere but an exit code.
        self.phase = None
        self._until = None
        self._trail = None
        self.failure = 1

    def _mark(self, stage):
        """One nonblocking best-effort byte; no retry, never authority."""
        fd = self._progress
        if fd is None or type(stage) is not bytes or len(stage) != 1:
            return
        try:
            os.write(fd, stage)
        except OSError:
            pass

    # ---- gates -------------------------------------------------------
    def _poison(self):
        self.reaped = False
        self._poisoned = True
        for c in self._cust:
            if c is not None:
                c.poisoned = True

    def _external(self):
        if self._poisoned:
            raise _Stop("pair-poisoned")
        try:
            ok = self._intact()
        except Exception:
            raise _Stop("pair-custody") from None
        if ok is not True:
            raise _Stop("pair-custody")
        if self._poisoned:
            raise _Stop("pair-poisoned")

    def _plan_ok(self, i):
        plan = self._plans[i]
        try:
            self._verify(plan, self._bases[i])
            ok = L._opened(plan) == self._opened[i]
        except Exception:
            raise _Stop("pair-drift") from None
        if not ok:
            raise _Stop("pair-drift")

    def _live(self):
        if G._readable(self._parent):
            raise _Stop("parent-lost")
        if time.monotonic() >= self._deadline:
            raise _Stop("deadline")

    def _all(self):
        self._live()
        self._external()
        for i in (0, 1):
            self._plan_ok(i)
        for c in self._cust:
            if c is not None and c.poisoned:
                raise _Stop("pair-custody")
        self._live()

    def _silent(self):
        # No more blocking calls between this check and the handoff.
        for s in self._sess:
            if s is not None and (s.rbuf or G._readable(s.out)):
                raise _Stop("event")
        self._live()

    # ---- static validation ------------------------------------------
    def _validate(self):
        plans, bases = self._plans, self._bases
        if (type(plans) is not tuple or len(plans) != 2 or type(bases) is not tuple
                or len(bases) != 2 or type(self._idents) is not tuple
                or type(self._knowns) is not tuple or len(self._idents) != 2
                or len(self._knowns) != 2 or not callable(self._acquire)
                or not callable(self._intact)):
            raise _Stop("pair-config")
        if any(type(p) is not L.Plan or p.ready_port is not True for p in plans):
            raise _Stop("pair-config")
        if any(type(b) is not tuple for b in bases) or bases[0] != bases[1]:
            raise _Stop("pair-config")
        d = self._deadline
        if type(d) is not float or not math.isfinite(d) or not 0 < d - time.monotonic() < initial_qmp.LIMIT:
            raise _Stop("pair-config")
        if type(self._parent) is not int or self._parent < 0:
            raise _Stop("pair-config")
        pa, pb = plans
        for f in ("host", "port", "mac", "uuid", "directory"):
            if getattr(pa, f) == getattr(pb, f):
                raise _Stop("pair-config")
        paths = list(self._idents) + list(self._knowns)
        if not all(
                B.config_ok(self._idents[i], self._knowns[i], 0) for i in (0, 1)) or len(set(paths)) != 4:
            raise _Stop("pair-config")
        fds = [self._parent] + [getattr(p, f) for p in plans
                                for f in ("dir_fd", "vm_fd", "data_fd", "seed_fd")]
        if any(type(x) is not int or x < 0 for x in fds) or len(set(fds)) != len(fds):
            raise _Stop("pair-alias")
        try:
            if _ident(pa.base_fd) != _ident(pb.base_fd):
                raise _Stop("pair-config")
            imgs = {_ident(pa.base_fd)}
            for p in plans:
                for f in (p.vm_fd, p.data_fd, p.seed_fd):
                    imgs.add(_ident(f))
            dirs = {_ident(p.dir_fd) for p in plans}
            if len(imgs) != 7 or len(dirs) != 2:
                raise _Stop("pair-alias")
            if not stat.S_ISFIFO(os.fstat(self._parent).st_mode) and \
                    not stat.S_ISSOCK(os.fstat(self._parent).st_mode):
                raise _Stop("pair-config")
            self._opened = (L._opened(pa), L._opened(pb))
        except (OSError, TypeError, ValueError, OverflowError):
            raise _Stop("pair-config") from None
        self._all()

    def _take(self, i):
        self._all()
        self._silent()
        try:
            v = self._acquire(i)
        except Exception:
            raise _Stop("pair-acquire") from None
        self._all()
        if type(v) is not G._View or type(v.pid) is not int or v.pid <= 0:
            raise _Stop("pair-acquire")
        fds = [v.stdin.fileno(), v.stdout.fileno()]
        used = [self._parent] + [getattr(p, f) for p in self._plans
                                 for f in ("dir_fd", "vm_fd", "data_fd", "seed_fd", "base_fd")]
        for o in self._views:
            if o is v or o.pid == v.pid:
                raise _Stop("pair-alias")
            used += [o.stdin.fileno(), o.stdout.fileno()]
        if (any(type(x) is not int or x < 0 for x in fds) or fds[0] == fds[1]
                or set(fds) & set(used)):
            raise _Stop("pair-alias")
        try:
            for x in fds:
                if not stat.S_ISFIFO(os.fstat(x).st_mode):
                    raise _Stop("pair-acquire")
        except OSError:
            raise _Stop("pair-acquire") from None
        self._views.append(v)
        return v

    def _open(self, i):
        self.phase = ("acquire", i)
        plan, base, view = self._plans[i], self._bases[i], self._take(i)
        self.phase = ("handshake", i)
        custody = G._Custody(self._popen_seam) if self._popen_seam else G._Custody()
        self._cust[i] = custody
        lsof, files = self._lsof, self._files
        pins = self._make_pins(plan, base, self._parent, self._deadline, L._opened(plan),
                               [view], lambda pid: lsof(pid, _run=custody.run),
                               lambda pid, paths: files(pid, paths, _run=custody.run),
                               dead=lambda p: False)
        s = _PeerSession(self, i, view, self._parent, pins, self._deadline)
        self._sess[i] = s
        s.handshake(plan.host, plan.uuid)
        until = min(self._deadline, time.monotonic() + R.PREBOOT)
        self._until = until
        self.phase = ("ready", i)
        if self._ready is R._ready_preboot:
            self._trail = R._Trail(until)
            self._pair = {"node": i}   # per-node, in memory only, never persisted
            self._ready(plan, s, until, {"trail": self._trail, "pair": self._pair})
        else:
            self._ready(plan, s, until)
        B._fresh(s)
        self._all()
        self.phase = ("opened", i)

    # ---- entry -------------------------------------------------------
    def run(self):
        """Ordered (boot0, boot1) bytes, in memory only, or raises _Stop."""
        if self._used or self._poisoned:
            self._poison()
            raise _Stop("pair-reentry")
        self._used = True
        try:
            self._validate()
            self._open(0)
            self._mark(b"A")
            self._open(1)
            self._mark(b"B")
            B._fresh(self._sess[0])
            B._fresh(self._sess[1])
            self._all()
            peers = tuple((self._plans[i], self._sess[i], self._cust[i],
                           self._idents[i], self._knowns[i]) for i in (0, 1))

            def custody_ok():
                self._all()
                return True

            self._scanning = True
            self.phase = ("scan", None)
            if self._progress is None:
                boots = self._scan(peers, custody_ok)  # legacy two-argument seam
            else:
                boots = self._scan(peers, custody_ok, _progress=self._mark)
            self._scanning = False
            self.phase = ("cleanup", None)
            if (type(boots) is not tuple or len(boots) != 2
                    or any(type(b) is not bytes or not b for b in boots) or boots[0] == boots[1]):
                raise _Stop("pair-result")
            B._fresh(self._sess[0])
            B._fresh(self._sess[1])
            proven = self._seal()
            self._all()
            if not proven or self._poisoned:
                raise _Stop("pair-helpers")
            self._silent()
            self._mark(b"G")
            self.reaped = True
            return boots
        except BaseException as exc:
            # Classify at refusal, before helper cleanup can cross the cutoff.
            self.failure = exit_code(self, exc)
            self._poison()
            self._seal()
            self.reaped = False
            raise
        finally:
            self._scanning = False

    def _seal(self):
        ok = True
        for c in self._cust:
            if c is None:
                ok = False
                continue
            try:
                if c.seal() is not True:
                    ok = False
            except Exception:
                ok = False
        return ok and None not in self._cust


# Fixed observer exit codes (40..59 and 66..73). 0 stays the verified success, 1 the
# generic/unknown failure. Value-free, lossy and never authority.
EXIT_PARENT, EXIT_SCAN, EXIT_ACQUIRE = 40, 41, 42
_NODE_BASE = (44, 52)
# offsets: pins, handshake mismatch, readiness event, readiness mismatch
# (UUID/name/status after NIC recheck), child EOF, readiness expiry, child exit
_K_PINS, _K_HS, _K_EVENT, _K_MISMATCH, _K_EOF, _K_EXPIRY, _K_EXIT = range(7)
OBSERVER_EXITS = frozenset({EXIT_PARENT, EXIT_SCAN, EXIT_ACQUIRE}
                           | {b + k for b in _NODE_BASE for k in range(7)}
                           | {43, 51, 59} | set(range(66, 74))
                           | set(range(74, 74 + 2 * len(R.PAIR_FAULTS)))
                           | set(range(92, 104)))
# Pair-only refinement of 68/72 (after-open): 74 + 9*node + R.PAIR_FAULTS index.
_PAIR_BASE = (74, 74 + len(R.PAIR_FAULTS))
# Pair-only refinement of readiness expiry by the last validated preboot mark:
# 92 + 6*node + offset. Diagnostic only; never authority or causality.
_EXPIRY_MARKS = ("nic", "nic-checked", "port-open", "port-close",
                 "fail-partial-open", "fail-partial-close")


def _expiry_refine(trail, i):
    rows = getattr(trail, "rows", None) if trail else None
    if not rows or i not in (0, 1):
        return None
    last = rows[-1]
    if type(last) not in (tuple, list) or not last:
        return None
    m = last[0]
    if type(m) is not str or m not in _EXPIRY_MARKS:
        return None
    return 92 + 6 * i + _EXPIRY_MARKS.index(m)


def _pair_refine(obs, i):
    box = getattr(obs, "_pair", None)
    if type(box) is not dict or box.get("node") != i:
        return None
    f = box.get("fault")
    if type(f) is not str or f not in R.PAIR_FAULTS:
        return None
    return _PAIR_BASE[i] + R.PAIR_FAULTS.index(f)


def exit_code(obs, exc):
    """Map only exact known _Stop causes at a known phase; else 1. Uses the
    original preboot cutoff and the clock only; no further I/O."""
    try:
        if type(exc) is not _Stop or len(exc.args) != 1 or type(exc.args[0]) is not str:
            return 1
        cause, ph = exc.args[0], getattr(obs, "phase", None)
        if cause == "parent-lost":
            return EXIT_PARENT
        if type(ph) is not tuple or len(ph) != 2:
            return 1
        kind, i = ph
        if kind == "cleanup":
            return 43
        if cause == "pair-drift":
            return 51
        if cause == "pair-custody":
            return 59
        if kind == "scan":
            return EXIT_SCAN
        if kind == "acquire":
            return EXIT_ACQUIRE if cause == "pair-acquire" else 1
        if kind not in ("handshake", "ready") or i not in (0, 1):
            return 1
        k = None
        if cause == "pins":
            k = _K_PINS
        elif cause == "child-eof":
            k = _K_EOF
        elif cause == "child-exit":
            k = _K_EXIT
        elif kind == "handshake":
            if cause in ("greeting", "protocol", "event", "unsolicited"):
                return 69 + 4 * i
            k = _K_HS if cause == "mismatch" else None
        elif cause == "mismatch":
            k = _K_MISMATCH
        elif cause in ("event", "protocol", "unsolicited"):
            u = getattr(obs, "_until", None)
            k = _K_EXPIRY if type(u) is float and time.monotonic() >= u else _K_EVENT
            trail = getattr(obs, "_trail", None)
            if k == _K_EXPIRY:
                r = _expiry_refine(trail, i)
                if r is not None:
                    return r
            if k == _K_EVENT and trail and trail.rows:
                offset = {"nic": 0, "nic-checked": 1, "port-open": 2}.get(trail.rows[-1][0])
                if offset is not None:
                    if offset == 2 and cause == "event":
                        r = _pair_refine(obs, i)
                        if r is not None:
                            return r
                    return 66 + 4 * i + offset
        return 1 if k is None else _NODE_BASE[i] + k
    except Exception:
        return 1
