"""One-shot external Initial relay for a run-bound `init-pair-agree` pair.

Lab use only. Import from a single trusted exclusive coordinator process.
Construct `Trial(directory, (LEFT, RIGHT))` once, before provisioning either
guest, and pass `trial.run` as `--run RUN` to both guests. Call
`trial.provision(i, inspect, create)` once for node 0 then node 1, each before
that guest reboots. After both guests reboot and bind, call
`plan = trial.prepare(inspect_bound)` exactly once; it witnesses both bindings
and builds the only permitted agree2 plan. Start both `init-pair-agree`
callers with that plan only. After both `Joined` lines, call
`trial.relay(plan, identities, observe, send)` exactly once. See
initial-binding.md for the callback contract. One operation
at a time; any failure permanently poisons the trial. There is no resume,
open, retry or replay API. Errors carry no values; the plan is never printed.
"""

import os
import re
import secrets
import stat
import threading

RELAY_MAX = 512
_HOST = re.compile(r"csi[0-9]{1,16}\Z")
_RUN = re.compile(r"[0-9a-f]{32}\Z")
_BOOT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_LVM = re.compile(r"[0-9A-Za-z]{6}(-[0-9A-Za-z]{4}){5}-[0-9A-Za-z]{6}\Z")
_IDENT = re.compile(r"[\x21-\x7e]{1,256}\Z")
_fsync = os.fsync  # patched by tests only


class RelayError(Exception):
    """Fixed-message failure. Never contains plan, identity or run values."""


def _fail(msg):
    raise RelayError(msg)


def _boot_ok(b):
    return isinstance(b, str) and bool(_BOOT.match(b)) and bool(b.strip("0-"))


def _tuple_ok(t, n, i, hosts):
    """(vm_id, host, create_boot, vg, pool[, lv]) of exact shape for node i."""
    return (
        type(t) is tuple
        and len(t) == n
        and all(type(x) is str for x in t)
        and bool(_IDENT.match(t[0]))
        and t[1] == hosts[i]
        and _boot_ok(t[2])
        and all(_LVM.match(x) for x in t[3:])
    )


def _plan_ok(plan, run, hosts, made):
    if not isinstance(plan, str) or not plan.isascii() or not plan.endswith("\n"):
        return False
    body = plan[:-1]
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in body):
        return False
    f = body.split(" ")
    if len(f) != 22 or f[0] != "agree2" or f[1] != run or any(not s for s in f):
        return False
    if f[2:8] != "1 42 1 134217728 2 262056".split():
        return False
    boots, ids = [], []
    for i in range(2):
        node, host, cb, ib, vg, pool, lv = f[8 + 7 * i : 15 + 7 * i]
        if node != str(i) or host != hosts[i]:
            return False
        for b in (cb, ib):
            if not _BOOT.match(b) or not b.strip("0-"):
                return False
        if not all(_LVM.match(x) for x in (vg, pool, lv)):
            return False
        # Must equal the witnessed create on this node exactly.
        if (host, cb, vg, pool, lv) != made[i][1:]:
            return False
        boots += [cb, ib]
        ids += [vg, pool, lv]
    return len(set(boots)) == 4 and len(set(ids)) == 6


def _write_excl(name, data, dfd):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
    try:
        b = data.encode("ascii")
        if os.write(fd, b) != len(b):
            _fail("short write")
        _fsync(fd)
        return os.fstat(fd)
    finally:
        os.close(fd)


class Trial:
    def __init__(self, directory, hosts):
        if (
            not isinstance(hosts, tuple)
            or len(hosts) != 2
            or not all(isinstance(h, str) and _HOST.match(h) for h in hosts)
            or hosts[0] == hosts[1]
        ):
            _fail("invalid hosts")
        st = os.lstat(directory)
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o700
        ):
            _fail("run directory must be an owned private 0700 directory")
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            dst = os.fstat(dfd)
            if (dst.st_dev, dst.st_ino) != (st.st_dev, st.st_ino):
                _fail("run directory changed")
            run = secrets.token_hex(16)
            if not _RUN.match(run) or not run.strip("0"):
                _fail("invalid run")
            self._name = "run-" + run
            self._body = "trial-v1 %s %s %s\n" % (run, hosts[0], hosts[1])
            try:
                fst = _write_excl(self._name, self._body, dfd)
            except FileExistsError:
                _fail("run collision")
            _fsync(dfd)
        except BaseException:
            os.close(dfd)
            raise
        self._dir, self._dfd, self._dst = directory, dfd, dst
        self._fid = fst
        self._pid = os.getpid()
        self.run, self.hosts = run, hosts
        self._lock = threading.Lock()
        self._spent = False
        self._owner = None
        self._poisoned = False
        self._pins = []  # (name, body, stat) of every pre/made record
        self._pre = [None, None]
        self._made = [None, None]
        self._bound = None  # ((tuple0, tuple1), plan) once prepared
        self._bpin = None  # (name, body, stat) of the bound record

    def _enter(self, relay=False):
        with self._lock:
            if self._owner is not None or self._poisoned or self._spent:
                if self._owner == threading.get_ident():
                    self._poisoned = True
                _fail("trial busy, poisoned or spent")
            self._owner = threading.get_ident()
            if relay:
                self._spent = True

    def _leave(self, ok):
        with self._lock:
            if not ok:
                self._poisoned = True
            self._owner = None

    def provision(self, i, inspect, create):
        """Pin node i before and after its single apply-create-pair callback."""
        if isinstance(self, BlankTrial):
            self._poison("blank trial refuses provision; trial poisoned")
        self._enter()
        ok = False
        try:
            self._provision(i, inspect, create)
            ok = True
        except RelayError:
            raise
        except Exception:
            raise RelayError("provision stopped; trial poisoned, discard both guests") from None
        finally:
            self._leave(ok)

    def _pin(self, name, body):
        try:
            st = _write_excl(name, body, self._dfd)
        except FileExistsError:
            _fail("record collision")
        _fsync(self._dfd)
        self._pins.append((name, body, st))

    def _provision(self, i, inspect, create):
        if type(i) is not int or i != (0 if self._made[0] is None else 1) or self._made[i] is not None:
            _fail("provision out of order")
        self._check()
        pre = inspect(i)
        self._check()
        if not _tuple_ok(pre, 5, i, self.hosts):
            _fail("invalid inspection")
        if i == 1:
            m = self._made[0]
            if pre[0] == m[0] or pre[2] == m[2] or set(pre[3:]) & set(m[3:]) or pre[3] == pre[4]:
                _fail("duplicate identity")
        elif pre[3] == pre[4]:
            _fail("duplicate identity")
        self._pin("pre-%s-%d" % (self.run, i), "pre-v1 %s %d %s\n" % (self.run, i, " ".join(pre)))
        self._pre[i] = pre
        self._check()
        made = create(i, self.run)
        self._check()
        if not _tuple_ok(made, 6, i, self.hosts) or made[:5] != pre:
            _fail("create not witnessed")
        lv = made[5]
        if lv in pre[3:] or (i == 1 and lv in self._made[0][3:]):
            _fail("duplicate identity")
        self._pin("made-%s-%d" % (self.run, i), "made-v1 %s %d %s\n" % (self.run, i, " ".join(made)))
        self._made[i] = made
        self._check()

    def _check(self, spent=None):
        if self._poisoned:
            _fail("trial poisoned")
        if os.getpid() != self._pid:
            _fail("process changed")
        st = os.lstat(self._dir)
        if (st.st_dev, st.st_ino) != (self._dst.st_dev, self._dst.st_ino) or stat.S_IMODE(
            st.st_mode
        ) != 0o700 or st.st_uid != os.geteuid():
            _fail("run directory changed")
        if self._body != "trial-v1 %s %s %s\n" % (self.run, *self.hosts):
            _fail("trial changed")
        self._record(self._name, self._body, self._fid)
        for j, p in enumerate(self._pins):
            i, stage = divmod(j, 2)
            tag, record = ("made", self._made[i]) if stage else ("pre", self._pre[i])
            if p[1] != "%s-v1 %s %d %s\n" % (tag, self.run, i, " ".join(record)):
                _fail("provision record changed")
            self._record(*p)
        if self._bpin is not None:
            if self._bound is None or self._bpin[1] != "bound-v1 " + self._bound[1]:
                _fail("binding record changed")
            self._record(*self._bpin)
        if spent is not None:
            self._record(*spent)

    def _record(self, name, body, pinned):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=self._dfd)
        try:
            fs = os.fstat(fd)
            if (
                not os.path.samestat(fs, pinned)
                or fs.st_ctime_ns != pinned.st_ctime_ns
                or not stat.S_ISREG(fs.st_mode)
                or stat.S_IMODE(fs.st_mode) != 0o600
                or fs.st_nlink != 1
                or fs.st_uid != os.geteuid()
                or fs.st_size != len(body)
                or os.read(fd, len(body) + 1) != body.encode("ascii")
            ):
                _fail("journal changed")
        finally:
            os.close(fd)

    def prepare(self, inspect_bound):
        """Witness both rebooted bindings once and return the only agree2 plan."""
        self._enter()
        ok = False
        try:
            plan = self._prepare(inspect_bound)
            ok = True
            return plan
        except RelayError:
            raise
        except Exception:
            raise RelayError("prepare stopped; trial poisoned, discard both guests") from None
        finally:
            self._leave(ok)

    def _inspect_bound(self, inspect_bound, i):
        self._check()
        b = inspect_bound(i)
        self._check()
        if (
            type(b) is not tuple
            or len(b) != 7
            or not all(type(x) is str for x in b)
            or b[:6] != self._made[i]
            or not _boot_ok(b[6])
        ):
            _fail("binding not witnessed")
        return b

    def _prepare(self, inspect_bound):
        if self._bpin is not None or self._bound is not None:
            _fail("already prepared")
        if self._made[0] is None or self._made[1] is None or len(self._pins) != 4:
            _fail("missing create witness")
        self._check()
        bound = tuple(self._inspect_bound(inspect_bound, i) for i in range(2))
        if len({bound[0][2], bound[0][6], bound[1][2], bound[1][6]}) != 4:
            _fail("boot reused")
        plan = "agree2 %s 1 42 1 134217728 2 262056 %s\n" % (
            self.run,
            " ".join(
                "%d %s %s %s %s %s %s" % (i, b[1], b[2], b[6], b[3], b[4], b[5])
                for i, b in enumerate(bound)
            ),
        )
        if not _plan_ok(plan, self.run, self.hosts, self._made):
            _fail("invalid plan")
        if any(len(("initial-v1 %d %s" % (1 - i, plan)).encode("ascii")) > RELAY_MAX for i in range(2)):
            _fail("relay too long")
        self._check()
        name, body = "bound-" + self.run, "bound-v1 " + plan
        try:
            st = _write_excl(name, body, self._dfd)
        except FileExistsError:
            _fail("record collision")
        _fsync(self._dfd)
        self._bound, self._bpin = (bound, plan), (name, body, st)
        self._check()
        for i in range(2):
            if self._inspect_bound(inspect_bound, i) != bound[i]:
                _fail("binding changed")
        return plan

    def relay(self, plan, identities, observe, send):
        """Relay `initial-v1 PEER PLAN` once to each guest. Never retried."""
        if isinstance(self, BlankTrial):
            self._poison("blank trial refuses relay; trial poisoned")
        self._enter(relay=True)
        ok = False
        try:
            self._relay(plan, identities, observe, send)
            ok = True
        except RelayError:
            raise
        except Exception:
            raise RelayError("relay stopped; trial spent, discard both guests") from None
        finally:
            self._leave(ok)

    def _relay(self, plan, identities, observe, send):
        if self._made[0] is None or self._made[1] is None or len(self._pins) != 4:
            _fail("missing create witness")
        if self._bound is None or self._bpin is None:
            _fail("missing binding witness")
        self._check()
        bound, prepared = self._bound
        if type(plan) is not str or plan != prepared:
            _fail("plan not prepared")
        if not _plan_ok(plan, self.run, self.hosts, self._made):
            _fail("invalid plan")
        if (
            not isinstance(identities, tuple)
            or len(identities) != 2
            or not all(isinstance(x, str) and _IDENT.match(x) for x in identities)
            or identities[0] == identities[1]
        ):
            _fail("invalid identities")
        bodies = ["initial-v1 %d %s" % (1 - i, plan) for i in range(2)]
        if any(len(b.encode("ascii")) > RELAY_MAX for b in bodies):
            _fail("relay too long")
        joined = ["Joined %s %s %d\n" % (self.hosts[0], self.hosts[1], i) for i in range(2)]

        def live():
            for i in range(2):
                want = (self._made[i][0], identities[i], bound[i][6], plan, joined[i])
                if observe(i) != want:
                    _fail("peer not live or mismatched")

        live()
        self._check()
        spent = "spent-v1 %s %s %s %s" % (self.run, identities[0], identities[1], plan)
        try:
            name = "spent-" + self.run
            witness = (name, spent, _write_excl(name, spent, self._dfd))
        except FileExistsError:
            _fail("run already spent")
        _fsync(self._dfd)
        # PEER 1 to node 0 first, then PEER 0 to node 1.
        for i in range(2):
            self._check(witness)
            live()
            self._check(witness)
            if send(i, bodies[i]) is not True:
                _fail("delivery uncertain; trial spent, discard both guests")
        live()
        self._check(witness)


BLANK_SIZE = 2147483648


class BlankTrial(Trial):
    """Opt-in #12 preparation: both scratch disks witnessed blank before any VG.

    Preparation only. Construct once, then call `provision_blank(...)` exactly
    once, reboot and bind both guests, then `prepare(inspect_bound)` once.
    `provision` and `relay` always refuse and poison; this class never sends.
    """

    def __init__(self, directory, hosts, *, terminal=False):
        # Opt-in terminal init-pair-stop mode, chosen before provisioning and
        # pinned durably; never read from the wire. Strict bool only.
        if type(terminal) is not bool:
            _fail("invalid mode")
        super().__init__(directory, hosts)
        self._terminal = terminal
        self._live = None  # terminal: per-node (vm, pid, ticks, argv, boot, plan, ready)
        self._stop_called = False
        self._src = None
        self._dpins = []  # (name, body, stat) disk witnesses, node order
        self._disk = [None, None]
        self._blank_started = False
        self._blanked = False
        self._preflight_called = False
        self._preflighted = False
        self._start_called = False
        self._spin = None  # (name, body, stat) of the starting-RUN record
        self._ready = None  # validated caller identities, memory only
        try:
            name = "source-" + self.run
            body = self._source_body()
            try:
                st = _write_excl(name, body, self._dfd)
            except FileExistsError:
                _fail("record collision")
            _fsync(self._dfd)
            self._src = (name, body, st)
            self._check()
        except BaseException:
            self._poisoned = True
            os.close(self._dfd)
            raise

    def _poison(self, msg):
        with self._lock:
            self._poisoned = True
        _fail(msg)

    def _source_body(self):
        if type(self._terminal) is not bool:
            _fail("mode changed")
        tag = "source-stop-v1" if self._terminal else "source-v1"
        return "%s %s 0 %s %s\n" % (tag, self.run, self.hosts[0], self.hosts[1])

    def _check(self, spent=None):
        super()._check(spent)
        if self._src is None:
            _fail("source record missing")
        # A tampered in-memory mode no longer matches the durable pin.
        if self._src[1] != self._source_body():
            _fail("source record changed")
        self._record(*self._src)
        for i, p in enumerate(self._dpins):
            w = self._disk[i]
            if w is None or p[1] != "disk-v1 %s %d %s %d\n" % (self.run, i, " ".join(w), BLANK_SIZE):
                _fail("disk record changed")
            self._record(*p)
        if self._spin is not None:
            if self._bound is None or self._spin[1] != "starting-v1 %s %s" % (self.run, self._bound[1]):
                _fail("starting record changed")
            self._record(*self._spin)

    def provision_blank(self, inspect_disk, scan, setup, inspect, create):
        """Witness both disks blank, then set up and create node 0 then node 1."""
        self._enter()
        ok = False
        try:
            self._provision_blank(inspect_disk, scan, setup, inspect, create)
            ok = True
        except Exception:
            raise RelayError("blank provision stopped; trial poisoned, discard both guests") from None
        finally:
            self._leave(ok)

    def _ident(self, inspect_disk, i):
        self._check()
        t = inspect_disk(i)
        self._check()
        if (
            type(t) is not tuple
            or len(t) != 3
            or not all(type(x) is str for x in t)
            or not _IDENT.match(t[0])
            or t[1] != self.hosts[i]
            or not _boot_ok(t[2])
        ):
            _fail("invalid disk inspection")
        return t

    def _provision_blank(self, inspect_disk, scan, setup, inspect, create):
        if self._blank_started or any(self._made) or any(self._pre) or self._pins or self._dpins:
            _fail("blank provision already attempted")
        self._blank_started = True
        ids = (self._ident(inspect_disk, 0), self._ident(inspect_disk, 1))
        if ids[0][0] == ids[1][0] or ids[0][2] == ids[1][2]:
            _fail("duplicate identity")

        def both():
            for j in range(2):
                if self._ident(inspect_disk, j) != ids[j]:
                    _fail("identity drift")

        for i in range(2):
            both()
            s = scan(i)
            both()
            if type(s) is not str or s != "blank-v1 %s %d\n" % (self.hosts[i], BLANK_SIZE):
                _fail("disk not witnessed blank")
            name = "disk-%s-%d" % (self.run, i)
            body = "disk-v1 %s %d %s %d\n" % (self.run, i, " ".join(ids[i]), BLANK_SIZE)
            try:
                st = _write_excl(name, body, self._dfd)
            except FileExistsError:
                _fail("record collision")
            _fsync(self._dfd)
            self._disk[i] = ids[i]
            self._dpins.append((name, body, st))
            self._check()
        both()

        def wrapped_inspect(j):
            both()
            t = inspect(j)
            both()
            if type(t) is not tuple or t[:3] != ids[j]:
                _fail("inspection not witnessed")
            return t

        def wrapped_create(j, run):
            both()
            t = create(j, run)
            both()
            if type(t) is not tuple or t[:3] != ids[j]:
                _fail("create not witnessed")
            return t

        for i in range(2):
            both()
            if setup(i) is not None:
                _fail("setup not witnessed")
            both()
            self._provision(i, wrapped_inspect, wrapped_create)
            both()
        self._blanked = True

    def prepare(self, inspect_bound):
        if not self._blanked or len(self._dpins) != 2 or None in self._disk:
            self._poison("blank witnesses missing; trial poisoned")
        return super().prepare(inspect_bound)

    def _prepare(self, inspect_bound):
        self._check()
        for i in range(2):
            if self._made[i] is None or self._made[i][:3] != self._disk[i]:
                _fail("binding not witnessed")
        def checked_bound(i):
            try:
                return inspect_bound(i)
            except Exception:
                raise RelayError("binding inspection failed") from None

        plan = super()._prepare(checked_bound)
        for i in range(2):
            if self._bound[0][i][:3] != self._disk[i]:
                _fail("binding not witnessed")
        self._check()
        return plan

    def preflight_lvs(self, plan, inspect_bound, probe):
        """Run the observation-only Rust preflight once per guest, node order.

        One-shot, only after a successful `prepare`. `probe(i, env)` is
        trusted to run ONLY the ignored test
        `initialize::blank::blank_pair_preflight` inside guest i with exactly
        `env`, to require that exactly that one test ran and passed (zero
        tests is failure), and to return literal True only then. Returns
        None; nothing is persisted or reusable, and nothing is authorized.
        """
        self._enter()
        ok = False
        try:
            if self._preflight_called:
                _fail("blank preflight repeated")
            if self._bound is None or self._bpin is None or not self._blanked:
                _fail("blank preflight before prepare")
            self._preflight_called = True
            self._preflight_lvs(plan, inspect_bound, probe)
            self._preflighted = True
            ok = True
        except Exception:
            raise RelayError("blank preflight stopped; trial poisoned, discard both guests") from None
        finally:
            self._leave(ok)

    def _preflight_lvs(self, plan, inspect_bound, probe):
        self._check()
        if type(plan) is not str or plan != self._bound[1] or self._bpin[1] != "bound-v1 " + plan:
            _fail("plan differs")
        if len(self._dpins) != 2 or len(self._pins) != 4 or None in self._disk:
            _fail("witness missing")
        bound = self._bound[0]

        def both():
            for j in range(2):
                try:
                    b = self._inspect_bound(inspect_bound, j)
                except Exception:
                    raise RelayError("binding inspection failed") from None
                if b != bound[j] or b[:3] != self._disk[j]:
                    _fail("binding changed")
            self._check()

        for i in range(2):
            both()
            b = bound[i]
            env = {
                "DRBD_CSI_BLANK_PAIR": "YES",
                "DRBD_CSI_HOSTNAME": b[1],
                "DRBD_CSI_VG_UUID": b[3],
                "DRBD_CSI_POOL_UUID": b[4],
                "DRBD_CSI_LV_UUID": b[5],
                "DRBD_CSI_LEFT": self.hosts[0],
                "DRBD_CSI_RIGHT": self.hosts[1],
                "DRBD_CSI_RUN": self.run,
                "DRBD_CSI_PLAN": plan,
            }
            try:
                r = probe(i, env)
            except Exception:
                raise RelayError("blank preflight probe failed") from None
            # A swallowed reentry or any drift poisons; checked before the reply.
            self._check()
            if r is not True:
                _fail("blank preflight not witnessed")
        both()

    def start_ready(self, plan, inspect_bound, launch, observe, *, _window=None, _terminal=None):
        """Start both run-bound `init-pair-agree` callers once and witness Ready.

        One-shot, only after a successful `preflight_lvs` in this process.
        Writes `starting-RUN` before the first launch. `launch(i, argv)` is
        trusted to start exactly that guest command under continuous
        exclusion, wait for its Ready line and return a unique identity str of
        the live original process. `observe(i)` must return the exact plain
        tuple (vm_id, identity, init_boot, plan, ready_line). Returns None.
        Stops before any release, connect, relay or sync; authorizes nothing.
        See initial-binding.md for the callback contract.
        """
        self._enter()
        ok = False
        try:
            if self._start_called:
                _fail("start repeated")
            if not self._preflighted or self._bound is None or self._bpin is None or not self._blanked:
                _fail("start before preflight")
            self._start_called = True
            # A terminal trial starts only through the private sentinel
            # chain; an ordinary trial never accepts it.
            if type(self._terminal) is not bool or self._terminal is not (_terminal is _TERMINAL):
                _fail("start mode differs")
            self._start_ready(plan, inspect_bound, launch, observe, _window)
            ok = True
        except Exception:
            raise RelayError("start stopped; trial poisoned, discard both guests") from None
        finally:
            self._leave(ok)

    def _start_ready(self, plan, inspect_bound, launch, observe, window):
        def check():
            self._check()
            # Journal reads can block. Recheck the shared window afterwards,
            # including before each launch and before accepting both callers.
            if window is not None and window() is not True:
                _fail("start window closed")
            if self._poisoned:
                _fail("trial poisoned")

        check()
        if type(plan) is not str or plan != self._bound[1] or self._bpin[1] != "bound-v1 " + plan:
            _fail("plan differs")
        if not _plan_ok(plan, self.run, self.hosts, self._made):
            _fail("invalid plan")
        if len(self._dpins) != 2 or len(self._pins) != 4 or None in self._disk or self._spin is not None:
            _fail("witness missing")
        bound = self._bound[0]
        ready = ["Ready %s %s %d\n" % (self.hosts[0], self.hosts[1], i) for i in range(2)]
        verb = "init-pair-stop" if self._terminal is True else "init-pair-agree"
        argvs = [
            ("guest_inventory", verb, "--run", self.run,
             bound[i][3], bound[i][4], bound[i][1], self.hosts[0], self.hosts[1])
            for i in range(2)
        ]
        idents = []

        def both():
            for j in range(2):
                try:
                    b = self._inspect_bound(inspect_bound, j)
                except Exception:
                    raise RelayError("binding inspection failed") from None
                if b != bound[j] or b[:3] != self._disk[j] or b[:6] != self._made[j]:
                    _fail("binding changed")
            check()

        def live():
            for j in range(len(idents)):
                want = (self._made[j][0], idents[j], bound[j][6], plan, ready[j])
                check()
                try:
                    got = observe(j)
                except Exception:
                    raise RelayError("observe failed") from None
                check()
                # Exact plain types first, so no subclass __eq__ is consulted.
                if (
                    type(got) is not tuple
                    or len(got) != 5
                    or not all(type(x) is str for x in got)
                    or got != want
                ):
                    _fail("caller not ready or mismatched")

        both()
        name, body = "starting-" + self.run, "starting-v1 %s %s" % (self.run, plan)
        try:
            st = _write_excl(name, body, self._dfd)
        except FileExistsError:
            _fail("record collision")
        _fsync(self._dfd)
        self._spin = (name, body, st)
        check()
        for i in range(2):
            both()
            live()  # node 0 rechecked before the peer launch
            check()
            try:
                r = launch(i, argvs[i])
            except Exception:
                raise RelayError("launch failed") from None
            # A swallowed reentry or any drift poisons; checked before the reply.
            check()
            if type(r) is not str or not _IDENT.match(r) or r in idents:
                _fail("launch not witnessed")
            idents.append(r)
            both()
            live()
        both()
        live()
        check()
        if len(idents) != 2:
            _fail("caller missing")
        self._ready = tuple(idents)

    def start_observed(self, plan, inspect_bound, launch, observe, *, _window=None, _terminal=None):
        """Opt-in `start_ready` with guest-side process identity rechecks.

        Delegates exclusively to `start_ready`, which owns poisoning, order,
        pins and tuple validation. Trusted callbacks:
          inspect_bound(i, phase): phase is literal 'detached' until node i
            launched successfully, then 'ready'; returns today's bound tuple.
          launch(i, argv): from the exclusive supervisor of that actual guest
            child, after its Ready, returns (pid, start_ticks) plain ints.
          observe(i): returns (vm_id, init_boot, plan, ready_line,
            probe_result); probe_result is `probe_caller(pid)` run inside
            guest i, an exact (pid, start_ticks, argv_tuple).
        Process identity alone proves neither continuous exclusion nor disk
        state. Transport, executable digest and VM custody are the caller's.
        """
        hosts = self.hosts
        launched = [None, None]  # (pid, ticks, argv) per node, memory only

        def wrapped_bound(i):
            return inspect_bound(i, "ready" if launched[i] is not None else "detached")

        def wrapped_launch(i, argv):
            if type(i) is not int or i not in (0, 1) or launched[i] is not None:
                _fail("launch not witnessed")
            r = launch(i, argv)
            if not _proc_id_ok(r, 2):
                _fail("launch not witnessed")
            pid, ticks = r
            launched[i] = (pid, ticks, tuple(argv))
            return "proc-v1:%s:%s:%d:%d" % (hosts[i], self._bound[0][i][6], pid, ticks)

        def wrapped_observe(i):
            if type(i) is not int or i not in (0, 1) or launched[i] is None:
                _fail("caller not ready or mismatched")
            pid, ticks, argv = launched[i]
            got = observe(i)
            if type(got) is not tuple or len(got) != 5 or not all(type(x) is str for x in got[:4]):
                _fail("caller not ready or mismatched")
            p = got[4]
            if (
                not _proc_id_ok(p, 3)
                or type(p[2]) is not tuple
                or len(p[2]) != len(argv)
                or not all(type(x) is str for x in p[2])
                or p[0] != pid
                or p[1] != ticks
                or p[2] != argv
            ):
                _fail("caller not ready or mismatched")
            ident = "proc-v1:%s:%s:%d:%d" % (hosts[i], self._bound[0][i][6], pid, ticks)
            return (got[0], ident, got[1], got[2], got[3])

        self.start_ready(plan, wrapped_bound, wrapped_launch, wrapped_observe, _window=_window,
                         _terminal=_terminal)
        if _terminal is _TERMINAL and self._terminal is True:
            # Memory only: the exact live callers the terminal stop revalidates.
            with self._lock:
                if self._poisoned or self._ready is None or None in launched or self._live is not None:
                    self._poisoned = True
                    _fail("caller missing")
                self._live = tuple(
                    (self._made[i][0], launched[i][0], launched[i][1], launched[i][2],
                     self._bound[0][i][6], plan, "Ready %s %s %d\n" % (hosts[0], hosts[1], i))
                    for i in range(2))
        return None

    def stop_terminal(self, plan, inspect_bound, observe, stop, window, *, _terminal=None):
        """Terminal trial only: guarded sequential Stop-v1 to both Ready callers.

        Reached only through `initial_ssh.observe_terminal_ssh` after both
        authenticated observers fully succeeded. Trusted callbacks:
          inspect_bound(i, 'ready'): fresh exact prepared tuple.
          inspect_bound(i, 'stopped'): (fresh closed binding, mapped bytes)
            from an independent check of the detached LV.
          observe(i): as in start_observed, for a still-ready caller.
          stop(i, line): on the original exclusive child pipe of node i,
            writes exactly `line` (ASCII bytes) then EOF once, waits for exit
            and returns (exit_code, remaining_stdout_bytes).
          window(): literal True while custody and the deadline hold.
        Node 0 then node 1; any doubt stops before the next dispatch. The
        trial is always poisoned afterwards, even on success.
        """
        try:
            self._enter()
        except Exception:
            with self._lock:
                self._poisoned = True
            raise RelayError("terminal stop refused; trial poisoned, discard both guests") from None
        try:
            if _terminal is not _TERMINAL or self._terminal is not True:
                _fail("stop mode differs")
            if self._stop_called:
                _fail("stop repeated")
            self._stop_called = True
            if (self._live is None or self._ready is None or self._spin is None
                    or self._bound is None or not callable(window)):
                _fail("stop before ready")
            self._stop_pair(plan, inspect_bound, observe, stop, window)
        except Exception:
            raise RelayError("terminal stop refused; trial poisoned, discard both guests") from None
        finally:
            self._leave(False)  # terminal: success poisons too

    def _stop_pair(self, plan, inspect_bound, observe, stop, window):
        def check():
            self._check()
            if window() is not True:
                _fail("stop window closed")
            if self._poisoned:
                _fail("trial poisoned")

        check()
        if type(plan) is not str or plan != self._bound[1] or self._bpin[1] != "bound-v1 " + plan:
            _fail("plan differs")
        bound, live = self._bound[0], self._live

        def binding(j, phase, mapped=None):
            check()
            try:
                b = inspect_bound(j, phase)
            except Exception:
                raise RelayError("binding inspection failed") from None
            check()
            if phase == "stopped":
                if type(b) is not tuple or len(b) != 2 or type(b[1]) is not int or b[1] != mapped:
                    _fail("detached allocation changed")
                b = b[0]
            if type(b) is not tuple or len(b) != 7 or not all(type(x) is str for x in b) or b != bound[j]:
                _fail("binding changed")

        def still_ready(j):
            vm, pid, ticks, argv, boot, pl, line = live[j]
            binding(j, "ready")
            try:
                got = observe(j)
            except Exception:
                raise RelayError("observe failed") from None
            check()
            if type(got) is not tuple or len(got) != 5 or not all(type(x) is str for x in got[:4]):
                _fail("caller not ready or mismatched")
            p = got[4]
            if (
                got[:4] != (vm, boot, pl, line)
                or not _proc_id_ok(p, 3)
                or type(p[2]) is not tuple
                or len(p[2]) != len(argv)
                or not all(type(x) is str for x in p[2])
                or (p[0], p[1], p[2]) != (pid, ticks, argv)
            ):
                _fail("caller not ready or mismatched")
            binding(j, "ready")

        for i in range(2):
            for j in range(i, 2):
                still_ready(j)
            check()
            line = ("Stop-v1 %d %s" % (i, plan)).encode("ascii")
            try:
                r = stop(i, line)
            except Exception:
                raise RelayError("stop failed") from None
            # A swallowed reentry or any drift poisons; checked before the reply.
            check()
            mapped = _stopped_bytes(r)
            if mapped is None:
                _fail("stop not witnessed")
            binding(i, "stopped", mapped)
        check()

    def start_checked(self, plan, rdevs, inspect_bound, probe, launch, observe, *, _terminal=None):
        """Opt-in `start_observed` with a guest backing check at every phase.

        Delegates exclusively to `start_observed`; nothing is validated
        outside its poisoning flow, so any invalid input poisons the trial.
        `rdevs` is the exact plain tuple of two positive u64 raw st_rdev
        values, recorded by the trusted controller at detached preflight.
        Each `inspect_bound(i, phase)` call is wrapped: the trusted callback
        returns the fresh original seven-string tuple (after its own VM, PV,
        inventory, reservation, executable, user and deadline checks), which
        must equal the prepared binding exactly; then `probe(i, env)` must
        run ONLY `initialize::blank::blank_pair_binding` in guest i with
        exactly `env`, require exactly one passed test, and return literal
        True. The same probe must supply check_window() through Ready.
        Authorizes no release, connect or sync.
        """
        hosts = self.hosts

        def wrapped_bound(i, phase):
            if type(i) is not int or i not in (0, 1) or type(phase) is not str or phase not in ("detached", "ready"):
                _fail("binding changed")
            if (
                type(rdevs) is not tuple
                or len(rdevs) != 2
                or not all(type(r) is int and 1 <= r < 2 ** 64 for r in rdevs)
            ):
                _fail("invalid rdev")
            self._check()
            b = inspect_bound(i, phase)
            self._check()
            want = self._bound[0][i]
            # Exact plain types first, so no subclass __eq__ is consulted.
            if type(b) is not tuple or len(b) != 7 or not all(type(x) is str for x in b) or b != want:
                _fail("binding changed")
            env = {
                "DRBD_CSI_BLANK_PAIR": "YES",
                "DRBD_CSI_HOSTNAME": b[1],
                "DRBD_CSI_VG_UUID": b[3],
                "DRBD_CSI_POOL_UUID": b[4],
                "DRBD_CSI_LV_UUID": b[5],
                "DRBD_CSI_LEFT": hosts[0],
                "DRBD_CSI_RIGHT": hosts[1],
                "DRBD_CSI_RUN": self.run,
                "DRBD_CSI_PLAN": self._bound[1],
                "DRBD_CSI_PHASE": phase,
                "DRBD_CSI_RDEV": "%d" % rdevs[i],
            }
            self._check()
            try:
                r = probe(i, env)
            except Exception:
                raise RelayError("binding probe failed") from None
            # A swallowed reentry or any drift poisons; checked before the reply.
            self._check()
            if r is not True:
                _fail("binding probe not witnessed")
            return b

        return self.start_observed(plan, wrapped_bound, launch, observe,
                                   _window=lambda: probe.check_window(), _terminal=_terminal)


_TERMINAL = object()  # private sentinel; only initial_ssh.observe_terminal_ssh threads it
STOP_BUDGET = 134217728
_STOPPED = re.compile(rb"AfterDetach mapped_bytes=(0|[1-9][0-9]{0,19}) budget_bytes=134217728\nPairStopped\n\Z")


def _stopped_bytes(r):
    """Match the native output and the fixed 64 KiB thin chunk geometry."""
    if type(r) is not tuple or len(r) != 2 or type(r[0]) is not int or type(r[1]) is not bytes:
        return None
    m = _STOPPED.fullmatch(r[1])
    if r[0] != 0 or m is None:
        return None
    n = int(m.group(1))
    return n if 0 < n <= STOP_BUDGET and n % 65536 == 0 else None


PID_MAX = 4194304
_COMM = "guest_inventory"
_EXE = "/root/guest_inventory"
_STAT_MAX = 1024
_CMDLINE_MAX = 4096
_TICKS = re.compile(r"(0|[1-9][0-9]{0,19})\Z")


def _proc_id_ok(t, n):
    """Exact plain tuple whose first two items are a Linux pid and u64 ticks."""
    return (
        type(t) is tuple
        and len(t) == n
        and type(t[0]) is int
        and type(t[1]) is int
        and 1 <= t[0] <= PID_MAX
        and 1 <= t[1] < 2 ** 64
    )


def _proc_read(path, limit):
    """Bounded binary read; patched by tests only."""
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        out = b""
        while len(out) <= limit:
            b = os.read(fd, limit + 1 - len(out))
            if not b:
                break
            out += b
    finally:
        os.close(fd)
    return out


_proc_readlink = os.readlink  # patched by tests only


_proc_stat = os.stat  # patched by tests only


def _stat_ticks(raw, pid, limit, comm=_COMM):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        _fail("caller probe malformed")
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        raise RelayError("caller probe malformed") from None
    head = "%d (" % pid
    end = s.rfind(")")
    if not s.startswith(head) or end < len(head):
        _fail("caller probe malformed")
    if s[len(head):end] != comm:
        _fail("caller probe mismatched")
    rest = s[end + 1:]
    if not rest.startswith(" "):
        _fail("caller probe malformed")
    # The pinned guest exports exactly 52 fields and one terminal LF.
    # A truncated prefix or shifted column cannot identify the original task.
    if not rest.endswith("\n"):
        _fail("caller probe malformed")
    f = rest[1:-1].split(" ")
    if len(f) != 50 or any(not re.fullmatch(r"0|-?[1-9][0-9]{0,19}", x) for x in f[1:]):
        _fail("caller probe malformed")
    if f[0] not in ("R", "S"):
        _fail("caller probe state")
    if not _TICKS.match(f[19]):
        _fail("caller probe malformed")
    ticks = int(f[19])
    if not 1 <= ticks < 2 ** 64:
        _fail("caller probe malformed")
    return ticks


def probe_caller(pid):
    """Read-only identity of a `guest_inventory` process, INSIDE a disposable
    Linux guest only. Returns (pid, start_ticks, argv_tuple). Fixed /proc root,
    no shell, subprocess or writes; errors are fixed and carry no values."""
    return _probe(pid, _COMM, None)


def probe_fd_caller(pid, fd, want):
    """Internal: identity of a `guest_inventory` started through the verified
    private descriptor `fd` (exec via /proc/self/fd/N gives comm str(N)).
    `want` is the (st_dev, st_ino) of that original descriptor, never from the
    wire. /proc/PID/exe and the inherited /proc/PID/fd/N must both match it.
    There is no general comm allowance: probe_caller is unchanged."""
    if (type(fd) is not int or not 3 <= fd <= 1 << 20 or type(want) is not tuple
            or len(want) != 2 or not all(type(x) is int for x in want)):
        _fail("caller probe pid")

    def extra(base):
        for name in ("exe", "fd/%d" % fd):
            s = _proc_stat(base + name)
            if (s.st_dev, s.st_ino) != want:
                _fail("caller probe mismatched")

    return _probe(pid, str(fd), extra)


def _probe(pid, comm, extra):
    if type(pid) is not int or not 1 <= pid <= PID_MAX:
        _fail("caller probe pid")
    base = "/proc/%d/" % pid
    try:
        s1 = _proc_read(base + "stat", _STAT_MAX)
        exe = _proc_readlink(base + "exe")
        if extra is not None:
            extra(base)
        cmd = _proc_read(base + "cmdline", _CMDLINE_MAX)
        s2 = _proc_read(base + "stat", _STAT_MAX)
    except (OSError, ValueError):
        raise RelayError("caller probe failed") from None
    t1 = _stat_ticks(s1, pid, _STAT_MAX, comm)
    if type(exe) is not str or exe != _EXE:
        _fail("caller probe mismatched")
    if type(cmd) is not bytes or not 0 < len(cmd) <= _CMDLINE_MAX or not cmd.endswith(b"\0"):
        _fail("caller probe malformed")
    try:
        text = cmd.decode("ascii")
    except UnicodeDecodeError:
        raise RelayError("caller probe malformed") from None
    argv = tuple(text[:-1].split("\0"))
    if not all(argv):
        _fail("caller probe malformed")
    t2 = _stat_ticks(s2, pid, _STAT_MAX, comm)
    if t1 != t2:
        _fail("caller probe changed")
    return (pid, t1, argv)
