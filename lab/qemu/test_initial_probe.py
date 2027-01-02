"""Local tests for initial_probe.py: socket pairs and deterministic fake children only.

Run: python3 -m unittest lab/qemu/test_initial_probe.py. No guest is started.
"""

import os
import socket
import sys
import threading
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import initial_probe as ip  # noqa: E402
from initial import RelayError  # noqa: E402
import test_initial as ti  # noqa: E402

DIGEST = "ab" * 32
CANARY = b"canary-child-output"


class Clock:
    def __init__(self):
        self.t = 100.0

    def __call__(self):
        return self.t


def pass_out(test):
    return ("\nrunning 1 test\ntest %s ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored;"
            " 0 measured; 3 filtered out; finished in 0.01s\n\n" % test).encode("ascii")


class FakePopen:
    """Deterministic child over real pipes; records argv/kwargs, never execs."""

    calls = []

    def __init__(self, argv, out=b"", err=b"", rc=0, hang=False, **kw):
        FakePopen.calls.append((argv, kw))
        self.rc, self.hang, self.killed = rc, hang, False
        ro, wo = os.pipe()
        re_, we = os.pipe()
        self.stdout, self.stderr = os.fdopen(ro, "rb", 0), os.fdopen(re_, "rb", 0)
        self._w = [wo, we]

        def feed():
            for fd, data in ((wo, out), (we, err)):
                try:
                    os.write(fd, data)
                except OSError:
                    pass
            if not hang:
                for fd in (wo, we):
                    os.close(fd)
                self._w = []
        threading.Thread(target=feed, daemon=True).start()

    def poll(self):
        return None if self.hang and not self.killed else self.rc

    def wait(self, timeout=None):
        return self.rc

    def kill(self):
        self.killed = True
        for fd in self._w:
            os.close(fd)
        self._w = []


def _mk(argv, script, kw):
    return FakePopen(argv, **script, **kw)


class Guest:
    """Trusted guest-side harness: its own pinned copy of the expectation."""

    def __init__(self, pins, clock, runner=None, boot=None, host=None, script=None):
        self.pins, self.clock, self.seen = pins, clock, set()
        self.runs, self.errors = [], []
        self.runner, self.boot, self.host = runner, boot, host
        self.script = script  # callable(seq) -> fake child kwargs

    def serve(self, sock, i, seq):
        exp = ip.expected_request(seq, *self.pins)
        bound = self.pins[3]

        def runner(fd, test, env, deadline, clock):
            self.runs.append((seq, test, dict(env)))
            kw = self.script(seq) if self.script else {"out": pass_out(test)}
            if kw.get("hang"):
                clock = time.monotonic
                deadline = clock() + 0.1
            return ip.run_test(fd, test, env, deadline, clock, popen=lambda a, **k: _mk(a, kw, k))

        try:
            ip.serve_once(sock, exp, self.seen, self.clock() + 50, clock=self.clock,
                          boot_id=lambda: self.boot or bound[i][6],
                          hostname=lambda: self.host or self.pins[1][i],
                          runner=self.runner or runner,
                          open_exe=lambda p, d, dl, c: os.open(os.devnull, os.O_RDONLY))
        except ip.ProbeError as e:
            self.errors.append(str(e))


def make_opener(guest, log, tamper=None):
    state = {"seq": 0}

    def opener(i, remaining):
        log.append(("open", i))
        a, b = socket.socketpair()
        seq = state["seq"]
        state["seq"] += 1
        if tamper:
            threading.Thread(target=tamper, args=(b, i, seq), daemon=True).start()
        else:
            th = threading.Thread(target=guest.serve, args=(b, i, seq), daemon=True)
            th.start()
        return a
    return opener





class Coordinator(unittest.TestCase):
    """Exact preflight_lvs then start_checked order through the real Probe.

    Borrows BlankChecked fixtures without inheriting (and rerunning) its tests.
    """

    tearDown = ti.BlankChecked.tearDown
    inspect_disk, scan, setup, inspect, create = (
        ti.BlankChecked.inspect_disk, ti.BlankChecked.scan, ti.BlankChecked.setup, ti.BlankChecked.inspect, ti.BlankChecked.create)
    go, assertPoisoned, snapshot, ib, probe = ti.BlankChecked.go, ti.BlankChecked.assertPoisoned, ti.BlankChecked.snapshot, ti.BlankChecked.ib, ti.BlankChecked.probe
    argv, launches, observe = ti.BlankChecked.argv, ti.BlankChecked.launches, ti.BlankChecked.observe
    oib, olaunch, oobserve = ti.BlankChecked.oib, ti.BlankChecked.olaunch, ti.BlankChecked.oobserve
    cprobe, start, env, binding_probes = ti.BlankChecked.cprobe, ti.BlankChecked.start, ti.BlankChecked.env, ti.BlankChecked.binding_probes

    def setUp(self):
        ti.BlankChecked.setUp(self, preflight=False)
        self.clock = Clock()
        self.pins = (self.t.run, tuple(self.t.hosts), self.plan, tuple(ti.BOUND), ti.RDEVS, DIGEST)
        self.guest = Guest(self.pins, self.clock)
        self.olog = []
        FakePopen.calls = []

    def mk(self, tamper=None, deadline=150.0):
        return ip.Probe(*self.pins, make_opener(self.guest, self.olog, tamper), deadline, clock=self.clock)

    def logged(self, p):
        def probe(i, env):
            self.log.append(("probe", i, dict(env)))
            return p(i, env)
        probe.check_window = p.check_window
        return probe

    def test_success_shape(self):
        p = self.mk()
        self.assertIsNone(self.t.preflight_lvs(self.plan, self.ib, p))
        self.log = []
        self.assertIsNone(self.start(probe=self.logged(p)))
        self.assertTrue(p.done)
        self.assertEqual(self.launches(), [0, 1])
        self.assertEqual(len(self.olog), len(ip.SCHEDULE))
        self.assertEqual([r[1] for r in self.guest.runs], [ip.PREFLIGHT] * 2 + [ip.BINDING] * 12)
        self.assertEqual(self.guest.errors, [])
        for argv, kw in FakePopen.calls:
            self.assertEqual(argv[2:], list(ip.ARGS))
            self.assertIs(kw["shell"], False)
            self.assertTrue(kw["executable"].startswith("/proc/self/fd/"))
            self.assertEqual(kw["stdin"], ip.subprocess.DEVNULL)
        for e in self.binding_probes():
            self.assertEqual(e[2], self.env(e[1], e[2]["DRBD_CSI_PHASE"]))
        # Exhausted: any further call refuses and poisons.
        with self.assertRaises(ip.ProbeError):
            p(0, self.env(0, "ready"))

    def refuse_binding(self, script_at):
        """Fail the binding call at schedule index script_at; assert no follow-up."""
        def script(seq):
            return script_at[1] if seq == script_at[0] else {"out": pass_out(ip.SCHEDULE[seq][0] == "preflight" and ip.PREFLIGHT or ip.BINDING)}
        self.guest.script = script
        p = self.mk()
        self.t.preflight_lvs(self.plan, self.ib, p)
        self.log = []
        with self.assertRaises(RelayError) as cm:
            self.start(probe=self.logged(p))
        self.assertNotIn("canary", str(cm.exception))
        self.assertTrue(p.poisoned)
        self.assertEqual(len(self.olog), script_at[0] + 1, "one bounded invocation, no retry")
        return p

    def test_child_refusals_stop_progress(self):
        b = ip.BINDING
        cases = [
            {"out": b"\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.00s\n\n"},
            {"out": pass_out(b).replace(b"0 ignored", b"1 ignored")},
            {"out": pass_out(ip.PREFLIGHT)},
            {"out": pass_out(b) + pass_out(b)},
            {"out": pass_out(b), "rc": 101},
            {"out": pass_out(b), "err": CANARY},
            {"out": CANARY * 10000},
            {"out": pass_out(b), "hang": True},
        ]
        for c in cases:
            with self.subTest(c=str(c)[:40]):
                self.tearDown()
                self.setUp()
                self.refuse_binding((2, c))
                self.assertEqual(self.launches(), [])

    def test_ready_phase_refusal_never_launches_peer(self):
        self.refuse_binding((6, {"out": b""}))  # rd round: node 0 ready
        self.assertEqual(self.launches(), [0])

    def test_foreign_boot_or_host_refused(self):
        for kw in ({"boot": "foreign-boot"}, {"host": "csi99"}):
            self.tearDown()
            self.setUp()
            for k, v in kw.items():
                setattr(self.guest, k, v)
            p = self.mk()
            self.refused_pre(p)
            self.assertEqual(self.guest.runs, [])

    def refused_pre(self, p):
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, p)
        self.assertTrue(p.poisoned)
        n = len(self.olog)
        with self.assertRaises(RelayError):
            self.start(probe=p)
        self.assertEqual(len(self.olog), n)
        self.assertEqual(self.launches(), [])

    def test_wire_refusals(self):
        good = {}
        held = []

        def replay_then(kind):
            def tamper(sock, i, seq):
                raw = b""
                while True:
                    x = sock.recv(9000)
                    if not x:
                        break
                    raw += x
                req = ip.parse_frame(raw)
                rep = {"v": 1, "kind": req["kind"], "seq": req["seq"], "challenge": req["challenge"],
                       "node": i, "run": req["run"], "phase": req["phase"], "result": "pass"}
                if kind == "stale":
                    rep["challenge"] = good.setdefault("c", "00" * 32)
                elif kind == "version":
                    rep["v"] = True
                elif kind == "seq":
                    rep["seq"] += 1
                elif kind == "extra":
                    rep["x"] = 1
                elif kind == "noncanon":
                    data = ip.canonical(rep).replace(b":", b": ", 1)
                    sock.sendall(data)
                    sock.close()
                    return
                elif kind == "dup":
                    sock.sendall(ip.canonical(rep) + ip.canonical(rep))
                    sock.close()
                    return
                elif kind == "big":
                    sock.sendall(b" " * (ip.MAX_FRAME + 10))
                    sock.close()
                    return
                elif kind == "noeof":
                    sock.sendall(ip.canonical(rep))
                    held.append(sock)  # keep open until the caller times out
                    return
                elif kind == "none":
                    sock.close()
                    return
                elif kind == "phase":
                    rep["phase"] = "ready"
                sock.sendall(ip.canonical(rep))
                sock.close()
            return tamper

        for kind in ("stale", "version", "seq", "extra", "noncanon", "dup", "big", "none", "phase", "noeof"):
            with self.subTest(kind=kind):
                self.tearDown()
                self.setUp()
                p = self.mk(replay_then(kind), deadline=self.clock.t + (0.3 if kind == "noeof" else 50))
                if kind == "noeof":
                    p._clock = time.monotonic
                    p._deadline = time.monotonic() + 0.3
                try:
                    self.refused_pre(p)
                    if kind == "noeof":
                        self.assertEqual(len(held), 1)
                finally:
                    for sock in held:
                        sock.close()

    def test_env_or_node_drift_refused_before_send(self):
        p = self.mk()
        env = ip.expected_env("preflight", self.t.run, self.t.hosts, self.plan, ti.BOUND[0], None, None)
        for bad in ((1, env), (0, dict(env, DRBD_CSI_RUN="other")), (0, dict(env, EXTRA="x")),
                    (True, env)):
            q = self.mk()
            with self.assertRaises(ip.ProbeError):
                q(*bad)
            self.assertTrue(q.poisoned)
        self.assertEqual(self.olog, [])
        self.assertTrue(p(0, env))

    def test_expiry_during_each_process_observation(self):
        for stop in range(1, 7):
            with self.subTest(stop=stop):
                self.tearDown()
                self.setUp()
                p = self.mk()
                self.t.preflight_lvs(self.plan, self.ib, p)
                calls = []

                def observe(i):
                    calls.append(i)
                    if len(calls) == stop:
                        self.clock.t = 150.0
                    return self.oobserve(i)

                with self.assertRaises(RelayError):
                    self.start(probe=p, observe=observe)
                self.assertEqual(len(calls), stop)
                self.assertEqual(self.launches(), [0] if stop <= 2 else [0, 1])
                self.assertIsNone(self.t._ready)
                self.assertTrue(p.poisoned)
                self.assertTrue(self.t._poisoned)

    def test_window_must_end_before_native_hold(self):
        for deadline in (self.clock.t + 60, float("inf"), float("nan")):
            p = self.mk(deadline=deadline)
            with self.assertRaises(ip.ProbeError):
                p(0, ip.expected_request(0, *self.pins)["env"])
            self.assertTrue(p.poisoned)
        self.assertEqual(self.olog, [])
        self.assertEqual(self.launches(), [])

    def test_expired_deadline_and_late_reply(self):
        p = self.mk(deadline=self.clock.t - 1)
        with self.assertRaises(ip.ProbeError):
            p(0, ip.expected_env("preflight", self.t.run, self.t.hosts, self.plan, ti.BOUND[0], None, None))
        self.assertEqual(self.olog, [])
        # Late: correct reply arrives after the deadline passes.
        q = self.mk(deadline=self.clock.t + 5)
        orig = self.guest.serve

        def late(sock, i, seq):
            self.clock.t += 10
            orig(sock, i, seq)
        self.guest.serve = late
        with self.assertRaises(ip.ProbeError):
            q(0, ip.expected_env("preflight", self.t.run, self.t.hosts, self.plan, ti.BOUND[0], None, None))
        self.assertTrue(q.poisoned)

    def test_reentry_refused(self):
        env = ip.expected_env("preflight", self.t.run, self.t.hosts, self.plan, ti.BOUND[0], None, None)
        holder = {}

        def reenter(sock, i, seq):
            with sock:
                req = ip.parse_frame(ip._read_eof(sock, 105, self.clock, ip.MAX_FRAME))
                try:
                    holder["p"](0, env)
                except ip.ProbeError:
                    holder["refused"] = True
                # A correct response cannot erase swallowed reentry.
                rep = {k: req[k] for k in ("v", "kind", "seq", "challenge", "node", "run", "phase")}
                sock.sendall(ip.canonical(dict(rep, result="pass")))
        p = self.mk(reenter)
        holder["p"] = p
        with self.assertRaises(ip.ProbeError):
            p(0, env)
        self.assertTrue(holder.get("refused"))
        self.assertTrue(p.poisoned)


class GuestSide(unittest.TestCase):
    def setUp(self):
        self.pins = ("run1", ti.HOSTS, "plan\n", tuple(ti.BOUND), ti.RDEVS, DIGEST)
        self.exp = ip.expected_request(0, *self.pins)

    def roundtrip(self, req_bytes, seen=None, **kw):
        a, b = socket.socketpair()
        a.sendall(req_bytes)
        a.shutdown(socket.SHUT_WR)
        ran = []
        try:
            ip.serve_once(b, self.exp, set() if seen is None else seen, 50.0, clock=lambda: 0.0,
                          boot_id=lambda: ti.BOUND[0][6], hostname=lambda: ti.HOSTS[0],
                          runner=lambda *x: ran.append(x) or True,
                          open_exe=lambda *x: os.open(os.devnull, os.O_RDONLY), **kw)
            ok = True
        except ip.ProbeError:
            ok = False
        try:
            out = a.recv(9000)
        except ConnectionResetError:
            # Linux can reset a socket closed with the entire request unread.
            # Only the deliberate pre-read executable refusal permits this.
            if ok or ran or kw.get("exe") != "/tmp/guest-tests":
                raise
            out = b""
        finally:
            a.close()
        return ok, out, ran

    def test_replay_and_foreign_requests(self):
        req = dict(self.exp, challenge="cd" * 32)
        seen = set()
        ok, out, ran = self.roundtrip(ip.canonical(req), seen)
        self.assertTrue(ok)
        self.assertEqual(ip.parse_frame(out)["result"], "pass")
        ok, out, ran = self.roundtrip(ip.canonical(req), seen)
        self.assertEqual((ok, out, ran), (False, b"", []))
        ok, out, ran = self.roundtrip(ip.canonical(dict(req, challenge="ef" * 32)), seen)
        self.assertEqual((ok, out, ran), (False, b"", []))
        for bad in (dict(req, run="other"), dict(req, seq=1), dict(req, test="x"),
                    dict(req, env=dict(req["env"], PATH="/bin")), dict(req, challenge="zz")):
            ok, out, ran = self.roundtrip(ip.canonical(bad))
            self.assertEqual((ok, out, ran), (False, b"", []))
        ok, out, ran = self.roundtrip(ip.canonical(req)[:-5])
        self.assertEqual((ok, ran), (False, []))
        ok, out, ran = self.roundtrip(ip.canonical(req), exe="/tmp/guest-tests")
        self.assertEqual((ok, ran), (False, []))

    def test_boolean_is_not_a_device_number(self):
        self.exp = ip.expected_request(2, *self.pins[:4], (1, 2), DIGEST)
        req = dict(self.exp, challenge="cd" * 32, rdev=True)
        self.assertEqual(self.roundtrip(ip.canonical(req)), (False, b"", []))

    def test_executable_digest_and_identity(self):
        # A simulated root-owned executable. No actual exec or guest paths.
        from types import SimpleNamespace
        data = b"fixture"
        digest = ip.hashlib.sha256(data).hexdigest()

        def verify(change, want=digest):
            attrs = dict(st_ino=3, st_uid=0, st_mode=0o100700, st_nlink=1, st_size=len(data),
                         st_mtime_ns=1, st_ctime_ns=1)
            with (patch.object(ip.os, "open", return_value=42) as op,
                  patch.object(ip.os, "read", side_effect=[data, b""]),
                  patch.object(ip.os, "fstat", side_effect=[
                      SimpleNamespace(**attrs), SimpleNamespace(**(attrs | change))]),
                  patch.object(ip.os, "close") as close):
                try:
                    fd = ip._open_exe(ip.GUEST_EXE, want, 105, Clock())
                except ip.ProbeError:
                    close.assert_called_once_with(42)
                    raise
                self.assertEqual(fd, 42)
                self.assertTrue(op.call_args.args[1] & os.O_NOFOLLOW)
                close.assert_not_called()

        verify({})
        with self.assertRaises(ip.ProbeError):
            verify({}, DIGEST)
        with self.assertRaises(ip.ProbeError):
            verify({"st_ctime_ns": 2})

    def test_run_test_refuses_unlisted_test(self):
        with self.assertRaises(ip.ProbeError):
            ip.run_test(0, "initialize::blank", {}, 1e9, lambda: 0.0, popen=None)


if __name__ == "__main__":
    unittest.main()
