"""Local tests for initial_stream.py over real pipes to separate child processes.

Run: python3 -m unittest lab/qemu/test_initial_stream.py. Children are this
file re-run with `python -I`; they use fake observations only. No guest, VM
or SSH is started and child output is never logged.
"""

import json
import os
import subprocess
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import initial_probe as ip  # noqa: E402
import initial_stream as st  # noqa: E402

STEPS = [(ip.SCHEDULE[s][1], s) for s in range(len(ip.SCHEDULE))]


def _pins(p):
    return (p[0], tuple(p[1]), p[2], tuple(tuple(b) for b in p[3]), tuple(p[4]), p[5])


def child_main(args):
    """Fake guest supervisor: pins fixed at spawn, framed stdin/stdout."""
    try:
        node, pins, fault = int(args[0]), _pins(json.loads(args[1])), args[2]
        kind, _, at = fault.partition(":")
        at = int(at) if at else -1
        step = {"n": 0}
        real_write, real_expected = st.write_frame, ip.expected_request

        def write(fd, payload, deadline, clock):
            n = step["n"]
            step["n"] += 1
            if n == at:
                hdr = len(payload).to_bytes(4, "big")
                if kind == "extra":
                    st.write_exact(fd, hdr + payload + hdr + payload, deadline, clock)
                    return
                if kind == "trunc":
                    st.write_exact(fd, hdr + payload[:len(payload) // 2], deadline, clock)
                    os._exit(0)
                if kind == "oversize":
                    st.write_exact(fd, (ip.MAX_FRAME + 1).to_bytes(4, "big"), deadline, clock)
                    time.sleep(5)
                    os._exit(0)
                if kind == "exit":
                    os._exit(0)
                if kind == "hang":
                    time.sleep(5)
            real_write(fd, payload, deadline, clock)

        def expected(seq, *p):
            e = real_expected(seq, *p)
            if kind == "drift" and step["n"] == at:
                e = dict(e, phase="ready" if e["phase"] != "ready" else "detached")
            return e

        st.write_frame, ip.expected_request = write, expected
        r = st.serve_stream(
            0, 1, node, pins, time.monotonic() + 50,
            boot_id=lambda: "foreign-boot" if kind == "boot" else pins[3][node][6],
            hostname=lambda: pins[1][node],
            runner=lambda fd, test, env, dl, c: not (kind == "silent" and step["n"] == at),
            open_exe=lambda p, d, dl, c: os.open(os.devnull, os.O_RDONLY))
        os._exit(0 if r is True else 2)
    except BaseException:
        os._exit(3)


if __name__ == "__main__" and sys.argv[1:2] == ["child"]:
    child_main(sys.argv[2:])

import test_initial_probe as tip  # noqa: E402
from initial import RelayError  # noqa: E402


class FrameUnit(unittest.TestCase):
    def pipe(self, data, close=True):
        r, w = os.pipe()
        os.write(w, data)
        if close:
            os.close(w)
        self.addCleanup(lambda: [os.close(f) for f in (r, w)[: 1 if close else 2]])
        os.set_blocking(r, False)
        return r

    def test_bounds(self):
        dl = time.monotonic() + 1
        good = b"x" * 10
        self.assertEqual(st.read_frame(self.pipe((10).to_bytes(4, "big") + good), dl, time.monotonic), good)
        for raw in ((0).to_bytes(4, "big"), (ip.MAX_FRAME + 1).to_bytes(4, "big"),
                    (10).to_bytes(4, "big") + b"short", b"\x00\x00"):
            with self.subTest(raw=raw[:4]), self.assertRaises(ip.ProbeError):
                st.read_frame(self.pipe(raw), dl, time.monotonic)
        with self.assertRaises(ip.ProbeError):  # silent writer: deadline, not a hang
            st.read_frame(self.pipe(b"", close=False), time.monotonic() + 0.2, time.monotonic)
        with self.assertRaises(ip.ProbeError):
            st.write_frame(1, b"x" * (ip.MAX_FRAME + 1), dl, time.monotonic)

    def test_blocked_pipe_and_expiry_at_readiness(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        os.set_blocking(w, False)
        os.set_blocking(r, False)
        ticks = iter((1, 2))
        with self.assertRaises(ip.ProbeError):
            st.write_frame(w, b"late", 2, lambda: next(ticks))
        self.assertTrue(st.quiet(r))
        with self.assertRaises(BlockingIOError):
            for _ in range(4096):
                os.write(w, b"x" * 4096)
        with self.assertRaises(ip.ProbeError):
            st.write_frame(w, b"x" * ip.MAX_FRAME, time.monotonic() + 0.1, time.monotonic)

    def test_constructor_refusals(self):
        r, w = os.pipe()
        with self.assertRaises(ip.ProbeError):
            st.StreamPair(((w, r), (w, r)), lambda: True, time.monotonic() + 5)
        for f in (r, w):  # refusal closed the supplied fds
            with self.assertRaises(OSError):
                os.fstat(f)
        with self.assertRaises(ip.ProbeError):
            st.StreamPair("x", lambda: True, 1.0)


    def test_pipe_kind_and_direction(self):
        for case in ("regular", "swapped", "bool"):
            r0, w0 = os.pipe()
            r1, w1 = os.pipe()
            reg = os.open(__file__, os.O_RDONLY)
            pipes = {"regular": ((w0, r0), (w1, reg)), "swapped": ((r0, w0), (w1, r1)),
                     "bool": ((w0, r0), (w1, True))}[case]
            with self.subTest(case=case), self.assertRaises(ip.ProbeError):
                st.StreamPair(pipes, lambda: True, time.monotonic() + 5)
            owned = {f for p in pipes for f in p if type(f) is int}
            for f in owned:  # supplied plain fds were closed on refusal
                with self.assertRaises(OSError):
                    os.fstat(f)
            for f in {r0, w0, r1, w1, reg} - owned:
                os.close(f)

    def test_claim_is_single_use_and_pinned(self):
        clock = time.monotonic
        for clk, dl_shift, twice in ((clock, 0, True), (lambda: clock(), 0, False),
                                     (clock, 1, False)):
            a, b = os.pipe()
            c, d = os.pipe()
            dl = clock() + 5
            sp = st.StreamPair(((b, a), (d, c)), lambda: True, dl, clock)
            with self.subTest(twice=twice, shift=dl_shift):
                if twice:
                    self.assertTrue(sp.claim(clock, dl))
                with self.assertRaises(ip.ProbeError):
                    sp.claim(clk, dl + dl_shift)
                self.assertTrue(sp.poisoned and sp.closed)
                self.assertEqual(sp._fds, [])


class StreamTrial(unittest.TestCase):
    def setUp(self):
        tip.Coordinator.setUp(self)
        # One real advancing controller clock for pipes, stream and probe.
        self.skew = 0.0
        self.ctl = lambda: time.monotonic() + self.skew

    def tearDown(self):
        self.reap()
        tip.Coordinator.tearDown(self)

    def reap(self):
        if getattr(self, "sp", None):
            self.sp.close()
        for p in getattr(self, "children", []):
            if p.poll() is None:
                p.kill()
            p.wait(5)
        self.children = []

    def held(self):
        return self.owner and all(p.poll() is None for p in self.children)

    def spawn(self, nodes=(0, 1), pins=None, faults=("", ""), window=30.0, custody=None):
        pipes = self.fresh(nodes, pins, faults)
        dl = self.ctl() + window
        self.sp = st.StreamPair(pipes, custody or self.held, dl, self.ctl)
        real = self.sp.exchange

        def exchange(i, frame, guard):
            self.attempts.append((i, ip.parse_frame(frame)["seq"]))
            self.at_launch.append(list(self.launches()))
            return real(i, frame, guard)
        self.sp.exchange = exchange
        return ip.Probe(*self.pins, None, dl, clock=self.ctl, stream=self.sp)

    def fresh(self, nodes=(0, 1), pins=None, faults=("", "")):
        self.children, self.attempts, self.at_launch = [], [], []
        self.owner = True
        pipes = []
        for k in range(2):
            p = subprocess.Popen(
                [sys.executable, "-I", "-B", os.path.abspath(__file__), "child", str(nodes[k]),
                 json.dumps(pins or self.pins), faults[k]],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                close_fds=True)
            pipes.append((os.dup(p.stdin.fileno()), os.dup(p.stdout.fileno())))
            p.stdin.close()
            p.stdout.close()
            p.stdin = p.stdout = None
            self.children.append(p)
        return tuple(pipes)

    def run_all(self, p):
        self.t.preflight_lvs(self.plan, self.ib, p)
        self.log = []
        return self.start(probe=self.logged(p))

    def assertCleaned(self):
        self.assertTrue(self.sp.closed)
        self.assertEqual(self.sp._fds, [])
        self.reap()

    def test_success_all_fourteen_in_order(self):
        p = self.spawn()
        self.assertIsNone(self.run_all(p))
        self.assertTrue(p.done)
        self.assertEqual(self.attempts, STEPS)
        self.assertEqual(self.sp.exchanges, 14)
        self.assertEqual(self.launches(), [0, 1])
        # Final stream stays alive until explicit controller closure.
        self.assertTrue(self.sp.check())
        self.assertTrue(all(x.poll() is None for x in self.children))
        self.sp.close()
        self.assertEqual([x.wait(5) for x in self.children], [0, 0])
        self.assertCleaned()

    def baseline(self):
        p = self.spawn()
        self.run_all(p)
        snap = list(self.at_launch)
        self.tearDown()
        self.setUp()
        return snap

    def test_fault_at_each_step_no_redelivery_or_later_launch(self):
        snap = self.baseline()
        kinds = ("silent", "extra", "trunc", "oversize", "exit", "drift", "boot")
        for s in range(len(ip.SCHEDULE)):
            kind = kinds[s % len(kinds)]
            with self.subTest(step=s, kind=kind):
                node = ip.SCHEDULE[s][1]
                faults = ["", ""]
                faults[node] = "%s:%d" % (kind, st.guest_steps(node).index(s))
                if kind == "boot":
                    faults[node] = "boot"  # refuses its first step
                    if st.guest_steps(node)[0] != s:
                        faults[node] = "silent:%d" % st.guest_steps(node).index(s)
                p = self.spawn(faults=tuple(faults))
                with self.assertRaises(RelayError) as cm:
                    self.run_all(p)
                self.assertNotIn("canary", str(cm.exception))
                self.assertTrue(p.poisoned and self.sp.poisoned)
                self.assertEqual(self.attempts, STEPS[: s + 1], "no redelivery or later step")
                self.assertEqual(self.launches(), snap[s], "no later launch")
                self.assertCleaned()
                self.tearDown()
                self.setUp()

    def refused_first(self, **kw):
        p = self.spawn(**kw)
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, p)
        self.assertTrue(p.poisoned)
        self.assertEqual(self.attempts, STEPS[:1])
        with self.assertRaises(RelayError):
            self.start(probe=p)
        self.assertEqual(self.attempts, STEPS[:1])
        self.assertEqual(self.launches(), [])
        self.assertCleaned()

    def test_swapped_stale_wrong_boot(self):
        stale = (self.pins[0] + "-stale",) + self.pins[1:]
        for kw in ({"nodes": (1, 0)}, {"pins": stale}, {"faults": ("boot", "")}):
            with self.subTest(kw=list(kw)):
                self.refused_first(**kw)
                self.tearDown()
                self.setUp()

    def test_late_reply_refused(self):
        p = self.spawn(faults=("hang:0", ""), window=1.0)
        t0 = time.monotonic()
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, p)
        self.assertLess(time.monotonic() - t0, 4)
        self.assertEqual(self.attempts, STEPS[:1])
        self.assertCleaned()

    def test_liveness_loss_after_last_reply_blocks_ready(self):
        p = self.spawn()
        real = self.sp.exchange

        def exchange(i, frame, guard):
            r = real(i, frame, guard)
            if len(self.attempts) == 14:
                self.owner = False
            return r
        self.sp.exchange = exchange
        with self.assertRaises(RelayError):
            self.run_all(p)
        self.assertEqual(self.attempts, STEPS)
        self.assertTrue(p.poisoned and self.sp.poisoned)
        self.assertCleaned()

    def test_exit_after_final_success_detected_at_check(self):
        p = self.spawn()
        self.run_all(p)
        self.children[1].kill()
        self.children[1].wait(5)
        with self.assertRaises(ip.ProbeError):
            self.sp.check()
        with self.assertRaises(ip.ProbeError):
            p.check_window()
        self.assertCleaned()

    def test_reentry_during_custody_poisons(self):
        box = {}

        def custody():
            try:
                box["sp"].check()
            except ip.ProbeError:
                pass
            return True
        p = self.spawn(custody=custody)
        box["sp"] = self.sp
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, p)
        self.assertTrue(self.sp.poisoned)
        self.assertCleaned()

    def test_custody_cannot_restart_or_outlive_probe(self):
        for fault in ("probe", "stream", "late"):
            with self.subTest(fault=fault):
                def custody():
                    if fault == "late":
                        self.skew = 1000.0  # the one controller clock passes the deadline
                    else:
                        with self.assertRaises(ip.ProbeError):
                            (p.check_window if fault == "probe" else self.sp.check)()
                    return True

                p = self.spawn(custody=custody)
                from unittest.mock import patch
                with patch.object(st, "write_frame") as send:
                    with self.assertRaises(RelayError):
                        self.t.preflight_lvs(self.plan, self.ib, p)
                    send.assert_not_called()
                self.assertTrue(p.poisoned and self.sp.poisoned)
                self.assertCleaned()
                self.tearDown()
                self.setUp()

    def test_wrong_challenge_closes_both_pipes(self):
        p = self.spawn()
        exchange = self.sp.exchange

        def forged(*args):
            reply = ip.parse_frame(exchange(*args))
            return ip.canonical(dict(reply, challenge="foreign"))

        self.sp.exchange = forged
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, p)
        self.assertTrue(p.poisoned and self.sp.poisoned)
        self.assertCleaned()

    def test_probe_stream_constructor_refusals_close_pair(self):
        bad_pins = (self.pins[0], self.pins[1], self.pins[2], self.pins[3], (0, 1), self.pins[5])
        cases = {
            "opener": lambda dl: ip.Probe(*self.pins, lambda i, r: None, dl, clock=self.ctl, stream=self.sp),
            "inf": lambda dl: ip.Probe(*self.pins, None, float("inf"), clock=self.ctl, stream=self.sp),
            "deadline": lambda dl: ip.Probe(*self.pins, None, dl + 1, clock=self.ctl, stream=self.sp),
            "clock": lambda dl: ip.Probe(*self.pins, None, dl, clock=time.monotonic, stream=self.sp),
            "pins": lambda dl: ip.Probe(*bad_pins, None, dl, clock=self.ctl, stream=self.sp),
            "repeat": lambda dl: ip.Probe(*self.pins, None, dl, clock=self.ctl, stream=self.sp),
        }
        for name, make in cases.items():
            with self.subTest(case=name):
                if name == "repeat":
                    self.spawn()
                else:
                    self.sp = st.StreamPair(self.fresh(), self.held, self.ctl() + 30, self.ctl)
                with self.assertRaises(ip.ProbeError):
                    make(self.sp._deadline)
                self.assertTrue(self.sp.poisoned)
                self.assertEqual(self.sp.exchanges, 0)
                self.assertCleaned()
        with self.assertRaises(ip.ProbeError):  # not a real StreamPair
            ip.Probe(*self.pins, None, self.ctl() + 30, clock=self.ctl, stream=object())

    def test_wide_window_refused_before_dispatch(self):
        p = self.spawn(window=200.0)
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, p)
        self.assertEqual(self.attempts, [])
        self.assertCleaned()

    # ------------------------------------------------ observe_pair wrapper

    def observe_pair(self, pipes=None, plan=..., rdevs=None, window=30.0, custody=None):
        from unittest.mock import patch
        rdevs = tip.ti.RDEVS if rdevs is None else rdevs
        pipes = pipes if pipes is not None else self.fresh()
        orig = st.StreamPair.__init__
        box = self

        def init(sp, *a, **k):
            box.sp = sp
            orig(sp, *a, **k)

        def ib(i, phase=None):
            return self.ib(i) if phase is None else self.oib(i, phase)
        real_write = st.write_frame

        def write(fd, payload, deadline, clock):
            if payload.startswith(b"{"):
                self.attempts.append(ip.parse_frame(payload)["seq"])
            return real_write(fd, payload, deadline, clock)
        with patch.object(st.StreamPair, "__init__", init), patch.object(st, "write_frame", write):
            return st.observe_pair(self.t, self.plan if plan is ... else plan, rdevs, tip.DIGEST,
                                   pipes, custody or self.held, ib, self.olaunch, self.oobserve,
                                   self.ctl() + window, self.ctl)

    def test_wrapper_success_fourteen_then_closed(self):
        self.assertIsNone(self.observe_pair())
        self.assertEqual(self.attempts, list(range(len(ip.SCHEDULE))))
        self.assertEqual(self.sp.exchanges, 14)
        self.assertEqual(self.launches(), [0, 1])
        self.assertTrue(self.sp.closed and not self.sp.poisoned)
        self.assertEqual(self.sp._fds, [])
        self.assertEqual([x.wait(5) for x in self.children], [0, 0])  # EOF after closure
        self.assertCleaned()

    def wrapper_refused(self, n_attempts, launches, **kw):
        with self.assertRaises(ip.ProbeError) as cm:
            self.observe_pair(**kw)
        self.assertEqual(str(cm.exception), "observation refused")
        self.assertTrue(self.t._poisoned)
        self.assertEqual(len(self.attempts), n_attempts, "no additional dispatch")
        self.assertEqual(self.launches(), launches)
        self.assertTrue(self.sp.poisoned and self.sp.closed)
        self.assertCleaned()

    def test_wrapper_stale_plan_and_bad_pins(self):
        for kw in ({"plan": self.plan + "x"}, {"rdevs": (0, 1)}, {"rdevs": (True, 2)}):
            with self.subTest(kw=list(kw)):
                self.wrapper_refused(0, [], **kw)
                self.tearDown()
                self.setUp()

    def test_wrapper_invalid_fd_and_expired_window(self):
        r, w = os.pipe()
        self.children, self.attempts = [], []
        with self.assertRaises(ip.ProbeError):
            self.observe_pair(pipes=((w, r), (w, r)))
        for f in (r, w):
            with self.assertRaises(OSError):
                os.fstat(f)
        for window in (120.0, -1.0):
            with self.subTest(window=window):
                self.wrapper_refused(0, [], window=window)
                self.tearDown()
                self.setUp()

    def test_wrapper_custody_lost_during_ready(self):
        def custody():
            # Holds through all fourteen replies, then lapses at the final Ready.
            return self.held() and self.sp.exchanges < 14
        self.wrapper_refused(14, [0, 1], custody=custody)

    def test_wrapper_custody_required_before_inspection(self):
        calls = []
        self.ib = lambda i: calls.append(i)
        self.wrapper_refused(0, [], custody=lambda: False)
        self.assertEqual(calls, [])

    def test_wrapper_final_journal_check_faults(self):
        # Each fault fires only during trial._check after Ready exists, i.e.
        # after all fourteen replies and both launches. All must refuse.
        for kind in ("skew", "custody", "poison"):
            with self.subTest(kind=kind):
                fired = []
                real_check = self.t._check
                t = self.t

                def check(*a, **k):
                    r = real_check(*a, **k)
                    if getattr(t, "_ready", None) and self.sp.exchanges == 14:
                        fired.append(kind)
                        if kind == "skew":
                            self.skew += 75.0  # journal read blocked past the deadline
                        elif kind == "custody":
                            self.owner = False
                    return r
                self.t._check = check

                def custody():
                    if kind == "poison" and fired:
                        try:  # reentrant failure swallowed; trial poisoned, still True
                            with t._lock:
                                t._poisoned = True
                        except Exception:
                            pass
                    return self.held()
                self.wrapper_refused(14, [0, 1], custody=custody)
                self.assertTrue(fired)
                self.tearDown()
                self.setUp()

    def test_wrapper_child_exit_mid_run(self):
        pipes = self.fresh(faults=("", "exit:2"))
        self.wrapper_refused(6, [], pipes=pipes)  # second detached round precedes launch


for _n in ("inspect_disk", "scan", "setup", "inspect", "create", "go", "assertPoisoned", "snapshot",
           "ib", "probe", "argv", "launches", "observe", "oib", "olaunch", "oobserve", "cprobe",
           "start", "env", "binding_probes", "logged", "mk"):
    setattr(StreamTrial, _n, getattr(tip.Coordinator, _n))


if __name__ == "__main__":
    unittest.main()
