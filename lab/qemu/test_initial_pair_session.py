"""Inert tests for initial_pair_session: pipe QMP doubles through the real
handshake and readiness; pins and _verify are stubbed. One case uses the
real _pair_scan with inert local children. No VM, lsof or network."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import initial_guardian as G
import initial_launch as L
import initial_pair_session as P
import initial_qmp
import test_initial_blank as blank

_Stop = initial_qmp._Stop


def _line(obj):
    return json.dumps(obj, separators=(",", ":")).encode() + b"\r\n"


def _ready(state):
    return _line({"event": "VSERPORT_CHANGE", "data": {"id": "bootready", "open": state},
                  "timestamp": {"seconds": 1, "microseconds": 2}})


class FakeQemu(threading.Thread):
    """Answers the exact handshake, then (optionally) the ready sequence."""

    def __init__(self, plan, pid, ready=True, greet_delay=0.0):
        super().__init__(daemon=True)
        self.cr, self.cw = os.pipe()   # session -> fake
        self.orr, self.ow = os.pipe()  # fake -> session
        self.plan, self.ready, self.greet_delay = plan, ready, greet_delay
        self.view = G._View(pid, self.cw, self.orr)

    def inject(self, data):
        os.write(self.ow, data)

    def run(self):
        try:
            time.sleep(self.greet_delay)
            os.write(self.ow, _line({"QMP": {"version": {"qemu": initial_qmp.QEMU, "package": ""},
                                             "capabilities": []}}))
            ret = {1: {}, 2: {"UUID": self.plan.uuid}, 3: {"name": self.plan.host},
                   4: {"running": True, "status": "running"}}
            buf = b""
            for n in (1, 2, 3, 4):
                while b"\r\n" not in buf:
                    chunk = os.read(self.cr, 4096)
                    if not chunk:
                        return
                    buf += chunk
                req, buf = buf.split(b"\r\n", 1)
                assert json.loads(req)["id"] == n
                os.write(self.ow, _line({"return": ret[n], "id": n}))
            if self.ready:
                time.sleep(0.05)
                os.write(self.ow, _ready(True))
                time.sleep(0.05)
                os.write(self.ow, _ready(False))
        except OSError:
            pass


class PairTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.fds = []
        base = self._file("base")
        self.plans = tuple(self._plan(i, base) for i in (0, 1))
        self.pr, self.pw = os.pipe()
        self.fds += [self.pr, self.pw]
        self.fakes = [FakeQemu(self.plans[i], 4000 + i) for i in (0, 1)]
        for f in self.fakes:
            self.fds += [f.cr, f.cw, f.orr, f.ow]
        self.calls = []
        self.ok = True
        self.scan_calls = []

    def tearDown(self):
        # Close only the command writers before joining. A late fake must
        # never write into a descriptor reused by the next test.
        for f in self.fakes:
            os.close(f.cw)
            self.fds.remove(f.cw)
        for f in self.fakes:
            if f.ident is not None:
                f.join(2)
                self.assertFalse(f.is_alive())
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass
        shutil.rmtree(self.tmp)

    def _file(self, name, d=None):
        fd = os.open(os.path.join(d or self.tmp, name), os.O_CREAT | os.O_RDWR, 0o600)
        self.fds.append(fd)
        return fd

    def _plan(self, i, base):
        d = os.path.join(self.tmp, "vm%d" % i)
        os.mkdir(d, 0o700)
        dfd = os.open(d, os.O_RDONLY)
        self.fds.append(dfd)
        return L.Plan(directory=d, dir_fd=dfd, vm_fd=self._file("vm", d),
                      data_fd=self._file("data", d), seed_fd=self._file("seed", d),
                      host="h%d" % i, uuid="00000000-0000-4000-8000-00000000000%d" % i,
                      mac="52:54:00:00:00:0%d" % i, port=2200 + i, base_fd=base,
                      base_path=os.path.join(self.tmp, "base"), base_sha512="0" * 128,
                      ready_port=True)

    def acquire(self, i):
        self.calls.append(("acquire", i))
        self.fakes[i].start()
        return self.fakes[i].view

    def intact(self):
        return self.ok

    def scan(self, peers, custody_ok):
        self.scan_calls.append(peers)
        self.assertIs(custody_ok(), True)
        return (b"boot-a", b"boot-b")

    def ctl(self, deadline=5.0, **kw):
        kw.setdefault("_scan", self.scan)
        return P._PairObserver(self.plans, (("b", 1),) * 2, ("/i0", "/i1"), ("/k0", "/k1"),
                               self.pr, time.monotonic() + deadline, kw.pop("acquire", self.acquire),
                               kw.pop("intact", self.intact), _verify=lambda p, b: None,
                               _make_pins=lambda *a, **k: (lambda p: True), **kw)

    def test_success_orders_and_seals(self):
        c = self.ctl()
        self.assertEqual(c.run(), (b"boot-a", b"boot-b"))
        self.assertEqual(self.calls, [("acquire", 0), ("acquire", 1)])
        (peer0, peer1), = self.scan_calls
        self.assertIs(peer0[0], self.plans[0])
        self.assertIs(peer1[1], c._sess[1])
        self.assertEqual((peer0[3], peer1[4]), ("/i0", "/k1"))
        self.assertTrue(all(x.sealed and not x.poisoned for x in c._cust))
        self.assertIs(c.reaped, True)

    def test_real_pair_scan_on_inert_pipes(self):
        boots = (blank.BOOT, blank.BOOT2)
        calls = []

        def spawn(argv, **kwargs):
            i = len(calls)
            calls.append(argv)
            plan = self.plans[i]
            identity = f"{plan.host} {plan.uuid} {boots[i]}"
            body = blank.script(ready=f"ready-v1 {identity}\n",
                                reply=f"blank-v1 {plan.host} 2147483648\nend-v1 {identity}\n")
            return subprocess.Popen([sys.executable, "-I", "-B", "-c", body], **kwargs)

        c = self.ctl(_scan=P.B._pair_scan, _popen=spawn)
        self.assertEqual(c.run(), tuple(b.encode() for b in boots))
        self.assertEqual(len(calls), 2)
        self.assertTrue(c.reaped)
        self.assertTrue(all(x.outstanding == 0 and x.sealed for x in c._cust))

    def test_reentry_poisons(self):
        c = self.ctl()
        c.run()
        with self.assertRaises(_Stop):
            c.run()
        self.assertFalse(c.reaped)

    def test_swallowed_reentry_during_scan(self):
        def scan(peers, custody_ok):
            try:
                c.run()
            except _Stop:
                pass
            custody_ok()
            return (b"a", b"b")
        c = self.ctl(_scan=scan)
        with self.assertRaises(_Stop):
            c.run()
        self.assertTrue(all(x.sealed and x.poisoned for x in c._cust))
        self.assertFalse(c.reaped)

    def test_pid_alias_refuses_before_scan(self):
        self.fakes[1].view.pid = 4000
        with self.assertRaises(_Stop) as e:
            self.ctl().run()
        self.assertEqual(e.exception.cause, "pair-alias")
        self.assertEqual(self.scan_calls, [])

    def test_fd_alias_refuses(self):
        self.fakes[1].view.stdout._fd = self.pr
        with self.assertRaises(_Stop):
            self.ctl().run()
        self.assertEqual(self.scan_calls, [])

    def test_lost_owner_after_first(self):
        def acquire(i):
            v = self.acquire(i)
            if i == 0:
                self.ok = False
            return v
        c = self.ctl(acquire=acquire)
        with self.assertRaises(_Stop) as e:
            c.run()
        self.assertEqual(e.exception.cause, "pair-custody")
        self.assertEqual(self.calls, [("acquire", 0)])
        self.assertEqual(c._cust, [None, None])

    def test_non_literal_true_intact(self):
        with self.assertRaises(_Stop):
            self.ctl(intact=lambda: 1).run()

    def test_event_on_first_during_second(self):
        self.fakes[1].greet_delay = 0.3

        def acquire(i):
            v = self.acquire(i)
            if i == 1:
                self.fakes[0].inject(_ready(True))
            return v
        with self.assertRaises(_Stop) as e:
            self.ctl(acquire=acquire).run()
        self.assertEqual(e.exception.cause, "event")
        self.assertEqual(self.scan_calls, [])

    def test_missing_ready_times_out(self):
        self.fakes[0].ready = False
        with self.assertRaises(_Stop):
            self.ctl(deadline=0.6).run()
        self.assertEqual(self.calls, [("acquire", 0)])

    def test_bad_handshake(self):
        self.fakes[1].plan = self.plans[0]
        with self.assertRaises(_Stop) as e:
            self.ctl().run()
        self.assertEqual(e.exception.cause, "mismatch")
        self.assertEqual(self.scan_calls, [])

    def test_parent_eof(self):
        os.close(self.pw)
        self.fds.remove(self.pw)
        with self.assertRaises(_Stop) as e:
            self.ctl().run()
        self.assertEqual(e.exception.cause, "parent-lost")
        self.assertEqual(self.calls, [])

    def test_loss_inside_final_guard(self):
        def intact():
            if c._cust[1] is not None and c._cust[1].sealed:
                os.write(self.pw, b"x")
            return True
        c = self.ctl(intact=intact)
        with self.assertRaises(_Stop) as e:
            c.run()
        self.assertEqual(e.exception.cause, "parent-lost")
        self.assertFalse(c.reaped)

    def test_expiry_before_acquire(self):
        def intact():
            c._deadline = time.monotonic()
            return True
        c = self.ctl(intact=intact)
        with self.assertRaises(_Stop) as e:
            c.run()
        self.assertEqual(e.exception.cause, "deadline")
        self.assertEqual(self.calls, [])

    def test_late_drift_after_scan(self):
        def scan(peers, custody_ok):
            self.ok = False
            return (b"a", b"b")
        c = self.ctl(_scan=scan)
        with self.assertRaises(_Stop):
            c.run()
        self.assertFalse(c.reaped)

    def test_unproven_helpers(self):
        def scan(peers, custody_ok):
            peers[1][2].outstanding += 1
            return (b"a", b"b")
        c = self.ctl(_scan=scan)
        with self.assertRaises(_Stop) as e:
            c.run()
        self.assertEqual(e.exception.cause, "pair-helpers")

    def test_bad_config(self):
        for deadline in (0.0, initial_qmp.LIMIT + 1):
            with self.assertRaises(_Stop):
                self.ctl(deadline=deadline).run()
        self.plans = (self.plans[0], self.plans[0])
        with self.assertRaises(_Stop):
            self.ctl().run()
        self.assertEqual(self.calls, [])


class ExitCodeTest(unittest.TestCase):
    """Fixed observer exit codes: exact known causes at known phases only."""

    def test_map(self):
        import types
        import initial_pair_session as S
        Stop = S._Stop

        def code(phase, cause, until=None):
            return S.exit_code(types.SimpleNamespace(phase=phase, _until=until), Stop(cause))
        far, past = time.monotonic() + 60, time.monotonic() - 1
        self.assertEqual(code(("handshake", 0), "mismatch"), 45)
        self.assertEqual(code(("handshake", 1), "pins"), 52)
        self.assertEqual(code(("ready", 0), "event", far), 46)
        self.assertEqual(code(("ready", 0), "event", past), 49)
        self.assertEqual(code(("ready", 0), "mismatch", far), 47)
        self.assertEqual(code(("ready", 1), "child-eof", far), 56)
        self.assertEqual(code(("scan", None), "anything"), 41)
        self.assertEqual(code(("acquire", 1), "pair-acquire"), 42)
        self.assertEqual(code(None, "parent-lost"), 40)
        self.assertEqual(code(("ready", 0), "secret-canary"), 1)
        self.assertEqual(code(None, "mismatch"), 1)
        self.assertEqual(S.exit_code(types.SimpleNamespace(phase=("ready", 0)),
                                     RuntimeError("event")), 1)
        self.assertTrue(all(40 <= c < 60 or 66 <= c <= 103 for c in S.OBSERVER_EXITS))


def _ev(name, data=None):
    o = {"event": name, "timestamp": {"seconds": 1, "microseconds": 2}}
    if data is not None:
        o["data"] = data
    return _line(o)


class PairAfterOpenTest(PairTest):
    """Issue 12: after-open refusals refined through the real readiness parser."""
    CASES = {
        "repeat-open": _ready(True),
        "invalid-port": _ev("VSERPORT_CHANGE", {"id": "other", "open": False}),
        "nic": _ev("NIC_RX_FILTER_CHANGED", {"path": "/x"}),
        "rtc": _ev("RTC_CHANGE", {"offset": 1}),
        "reset": _ev("RESET", {"guest": True}),
        "other-event": _ev("SECRET_CANARY_EVENT"),
        "malformed": b"{secret-canary\r\n",
        "close-tail": _ready(False) + b"{}",
        "framing": b"x\rsecret-canary\r\n",
    }

    def _run(self, i, frame):
        f = self.fakes[i]
        f.ready = False
        orig = f.run

        def run():
            orig()
            try:
                time.sleep(0.05)
                os.write(f.ow, _ready(True))
                time.sleep(0.05)
                os.write(f.ow, frame)
            except OSError:
                pass
        f.run = run
        c = self.ctl()
        with self.assertRaises(_Stop):
            c.run()
        return c

    def test_each_kind_both_nodes(self):
        import initial_pair_containment as PC
        for i in (0, 1):
            for k, (name, frame) in enumerate(self.CASES.items()):
                with self.subTest(node=i, kind=name):
                    self.tearDown()
                    self.setUp()
                    c = self._run(i, frame)
                    self.assertEqual(c.failure, 74 + 9 * i + k)
                    self.assertIn(c.failure, P.OBSERVER_EXITS)
                    tok, label = PC.FAULTS[c.failure]
                    self.assertEqual(label, "observer-node%d-after-open-%s" % (i, name))
                    self.assertNotIn(b"canary", tok)
                    self.assertNotIn("canary", repr(c._pair))
                    self.assertEqual(set(c._pair), {"node", "fault"})
                    self.assertEqual(self.scan_calls, [])
                    self.assertEqual(self.calls, [("acquire", j) for j in range(i + 1)])

    def test_failed_close_with_tail_uses_line_kind(self):
        c = self._run(0, _ev("RESET", {"guest": True}) + b"x")
        self.assertEqual(c.failure, 74 + 4)

    def test_success_records_no_fault(self):
        c = self.ctl()
        c.run()
        self.assertEqual(c._pair, {"node": 1})

    def test_classifier_failure_falls_back(self):
        import initial_reboot as R
        orig = R._pair_classify

        def boom(line):
            raise RuntimeError("classifier")
        R._pair_classify = boom
        try:
            c = self._run(0, _ev("RESET"))
        finally:
            R._pair_classify = orig
        self.assertEqual(c.failure, 68)
        self.assertEqual(c._pair, {"node": 0})

    def test_stale_node0_fault_never_labels_node1(self):
        import types
        import initial_reboot as R
        tr = R._Trail(time.monotonic() + 60)
        R._mark({"trail": tr}, "port-open")
        obs = types.SimpleNamespace(phase=("ready", 1), _until=time.monotonic() + 60,
                                    _trail=tr, _pair={"node": 0, "fault": "rtc"})
        self.assertEqual(P.exit_code(obs, _Stop("event")), 72)
        obs._pair = {"node": 1, "fault": "rtc"}
        self.assertEqual(P.exit_code(obs, _Stop("event")), 83 + 3)
        self.assertEqual(P.exit_code(obs, _Stop("protocol")), 72)
        obs._pair = {"node": 1, "fault": "bogus"}
        self.assertEqual(P.exit_code(obs, _Stop("event")), 72)
        obs._until = time.monotonic() - 1
        obs._pair = {"node": 1, "fault": "rtc"}
        # Expiry is refined by the last validated mark (design: 92 + 6*node + offset).
        self.assertEqual(P.exit_code(obs, _Stop("event")), 100)


class ExpiryMilestoneTest(unittest.TestCase):
    """Issue 12: readiness expiry keeps the last validated preboot mark."""

    def _obs(self, node, marks, until):
        import types
        import initial_reboot as R
        tr = R._Trail(time.monotonic() + 60)
        for m in marks:
            R._mark({"trail": tr}, m)
        return types.SimpleNamespace(phase=("ready", node), _until=until, _trail=tr)

    def test_each_mark_both_nodes(self):
        past = time.monotonic() - 1
        marks = ("nic", "nic-checked", "port-open", "port-close",
                 "fail-partial-open", "fail-partial-close")
        for node in (0, 1):
            for k, m in enumerate(marks):
                for cause in ("event", "protocol", "unsolicited"):
                    obs = self._obs(node, ["preboot", m], past)
                    c = P.exit_code(obs, _Stop(cause))
                    self.assertEqual(c, 92 + 6 * node + k, (node, m, cause))
                    self.assertIn(c, P.OBSERVER_EXITS)

    def test_generic_fallback_and_failures(self):
        import types
        past, far = time.monotonic() - 1, time.monotonic() + 60
        for node, generic in ((0, 49), (1, 57)):
            # no milestone, unknown final mark, missing/bad trail
            self.assertEqual(P.exit_code(self._obs(node, [], past), _Stop("event")), generic)
            self.assertEqual(P.exit_code(self._obs(node, ["preboot"], past), _Stop("event")), generic)
            self.assertEqual(P.exit_code(self._obs(node, ["nic", "post-open"], past),
                                         _Stop("event")), generic)
            bad = types.SimpleNamespace(phase=("ready", node), _until=past,
                                        _trail=types.SimpleNamespace(rows=[(None,)]))
            self.assertEqual(P.exit_code(bad, _Stop("event")), generic)
            bad._trail = types.SimpleNamespace(rows="x")
            self.assertEqual(P.exit_code(bad, _Stop("event")), generic)
            # no expiry: existing non-expiry classification preserved (late NIC)
            self.assertEqual(P.exit_code(self._obs(node, ["nic"], far), _Stop("event")),
                             66 + 4 * node)
            self.assertEqual(P.exit_code(self._obs(node, ["port-close"], far),
                                         _Stop("event")), 46 + 8 * node)
            # other causes never refined
            self.assertEqual(P.exit_code(self._obs(node, ["nic"], past), _Stop("mismatch")),
                             47 + 8 * node)
            self.assertEqual(P.exit_code(self._obs(node, ["nic"], past), _Stop("bogus")), 1)
            self.assertEqual(P.exit_code(self._obs(node, ["nic"], past), _Stop("pins")),
                             44 + 8 * node)
        # wrong node / handshake phase never refined
        obs = self._obs(0, ["nic"], past)
        obs.phase = ("ready", 2)
        self.assertEqual(P.exit_code(obs, _Stop("event")), 1)
        obs.phase = ("handshake", 0)
        self.assertEqual(P.exit_code(obs, _Stop("event")), 69)


if __name__ == "__main__":
    unittest.main()
