"""Local tests for initial_ssh.py with Popen patched to the local test child.

Run: python3 -m unittest lab/qemu/test_initial_ssh.py. No network, guest, VM
or real ssh is started: the recorded ssh argv is replaced by this file re-run
with `python -I` as a fake guest observer (test_initial_stream.child_main).
"""

import json
import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def child(args):
    """Wrap the stream test child with post-EOF faults: trail, hang, fail."""
    import initial_stream as st
    import test_initial_stream as tis
    post = args[3] if len(args) > 3 else ""
    # The detached guest mode is fixed by the child's own argv (the stand-in
    # for /root/initial-detached), never by the controller's frames.
    real = st.serve_detached if args[4:5] == ["detached"] else st.serve_stream

    def serve(*a, **k):
        r = real(*a, **k)
        if post == "trail":
            os.write(1, b"x")
        elif post == "hang":
            time.sleep(30)
        elif post == "fail":
            return False
        return r
    st.serve_stream = serve
    tis.child_main(args[:3])


if __name__ == "__main__" and sys.argv[1:2] == ["child"]:
    child(sys.argv[2:])

import initial_probe as ip  # noqa: E402
import initial_ssh as ssh  # noqa: E402
import initial_stream as st  # noqa: E402
import test_initial_probe as tip  # noqa: E402
import test_initial_stream as tis  # noqa: E402

EP = ((2201, "/srv/lab/a/id", "/srv/lab/a/known"), (2202, "/srv/lab/b/id", "/srv/lab/b/known"))
REAL_POPEN = subprocess.Popen


class SshTrial(unittest.TestCase):
    setUp = tis.StreamTrial.setUp

    def tearDown(self):
        for p in getattr(self, "children", []):
            if p.poll() is None:
                p.kill()
            p.wait(5)
        tip.Coordinator.tearDown(self)

    def run_ssh(self, endpoints=EP, faults=("", ""), post=("", ""), fail_spawn=None,
                custody=None, after=None, window=30.0):
        self.children, self.argvs, self.kws, self.attempts = [], [], [], []
        self.owner = True
        ports = {EP[0][0]: 0, EP[1][0]: 1}

        def popen(args, **kw):
            self.argvs.append(tuple(args))
            self.kws.append(kw)
            if fail_spawn == len(self.argvs):
                raise OSError("spawn")
            k = ports[int(args[args.index("-p") + 1])]
            p = REAL_POPEN([sys.executable, "-I", "-B", os.path.abspath(__file__), "child",
                            str(k), json.dumps(self.pins), faults[k], post[k]], **kw)
            self.children.append(p)
            return p

        real_pair = st.observe_pair

        def pair(*a, **k):
            self.pipes = a[4]
            r = real_pair(*a, **k)
            if after:
                after()
            return r

        real_write = st.write_frame

        def write(fd, payload, deadline, clock):
            if payload.startswith(b"{"):
                self.attempts.append(ip.parse_frame(payload)["seq"])
            return real_write(fd, payload, deadline, clock)

        def ib(i, phase=None):
            return self.ib(i) if phase is None else self.oib(i, phase)
        with patch.object(subprocess, "Popen", popen), patch.object(st, "observe_pair", pair), \
                patch.object(st, "write_frame", write):
            return ssh.observe_ssh(self.t, self.plan, tip.ti.RDEVS, tip.DIGEST, endpoints,
                                   custody or (lambda: self.owner), ib, self.olaunch,
                                   self.oobserve, self.ctl() + window, self.ctl)

    def assertReaped(self):
        for p in self.children:
            self.assertIsNotNone(p.returncode)
            self.assertTrue(p.stdin is None or p.stdin.closed)
            self.assertTrue(p.stdout.closed)

    def refused(self, **kw):
        with self.assertRaises(ip.ProbeError) as cm:
            self.run_ssh(**kw)
        self.assertEqual(str(cm.exception), "ssh observation refused")
        self.assertTrue(cm.exception.__suppress_context__)
        self.assertTrue(self.t._poisoned)
        self.assertReaped()

    def test_success_exact_argv_and_fourteen(self):
        self.assertIsNone(self.run_ssh())
        self.assertEqual(self.attempts, list(range(len(ip.SCHEDULE))))
        self.assertEqual(len(self.attempts), 14)
        self.assertEqual(self.launches(), [0, 1])
        self.assertFalse(self.t._poisoned)
        for (port, ident, known), a, kw in zip(EP, self.argvs, self.kws):
            self.assertEqual(a, ssh.argv((port, ident, known)))
            self.assertEqual(a[:4], ("/usr/bin/ssh", "-F", "/dev/null", "-T"))
            self.assertEqual(a[-6:-2], ("-i", ident, "-p", str(port)))
            self.assertEqual(a[-2:], ("root@127.0.0.1", "exec /root/initial-observer"))
            opts = [a[i + 1] for i, x in enumerate(a) if x == "-o"]
            self.assertEqual(opts, [
                "BatchMode=yes", "IdentitiesOnly=yes", "IdentityAgent=none",
                "ClearAllForwardings=yes", "ForwardAgent=no", "StrictHostKeyChecking=yes",
                "UpdateHostKeys=no", "GlobalKnownHostsFile=/dev/null",
                "UserKnownHostsFile=" + known, "ControlMaster=no", "ControlPath=none",
                "ConnectionAttempts=1", "ConnectTimeout=3"])
            self.assertEqual(kw, {"bufsize": 0, "stdin": subprocess.PIPE,
                                  "stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL,
                                  "close_fds": True})
            self.assertNotIn("shell", kw)
        self.assertEqual([p.returncode for p in self.children], [0, 0])
        self.assertReaped()

    # ------------------------------------------------ detached terminal trial

    def run_detached(self, guest=("detached", "detached"), post=("", ""), ib=None):
        self.children, self.argvs, self.attempts, self.phases = [], [], [], []
        self.owner = True
        ports = {EP[0][0]: 0, EP[1][0]: 1}

        def popen(args, **kw):
            self.argvs.append(tuple(args))
            k = ports[int(args[args.index("-p") + 1])]
            p = REAL_POPEN([sys.executable, "-I", "-B", os.path.abspath(__file__), "child",
                            str(k), json.dumps(self.pins), "", post[k], guest[k]], **kw)
            self.children.append(p)
            return p

        real_write = st.write_frame

        def write(fd, payload, deadline, clock):
            if payload.startswith(b"{"):
                self.attempts.append(ip.parse_frame(payload)["seq"])
            return real_write(fd, payload, deadline, clock)

        def inspect(i, phase=None):
            self.phases.append((i, phase))
            if ib is not None:
                return ib(i, phase)
            return self.ib(i) if phase is None else self.oib(i, phase)

        def forbidden(*a, **k):
            raise AssertionError("launch or observe reached")
        with patch.object(subprocess, "Popen", popen), patch.object(st, "write_frame", write), \
                patch.object(st, "observe_pair", forbidden), \
                patch.object(type(self.t), "start_checked", forbidden):
            return ssh.observe_detached_ssh(self.t, self.plan, tip.ti.RDEVS, tip.DIGEST, EP,
                                            lambda: self.owner, inspect, self.ctl() + 30.0,
                                            self.ctl)

    def detached_refused(self, **kw):
        with self.assertRaises(ip.ProbeError) as cm:
            self.run_detached(**kw)
        self.assertEqual(str(cm.exception), "ssh observation refused")
        self.assertTrue(cm.exception.__suppress_context__)
        self.assertTrue(self.t._poisoned)
        self.assertReaped()

    def test_detached_success_is_terminal(self):
        self.assertIsNone(self.run_detached())
        self.assertEqual(self.attempts, [0, 1, 2, 3])
        self.assertEqual([i for i, ph in self.phases if ph == "detached"], [0, 0, 1, 1])
        self.assertNotIn("ready", [ph for _, ph in self.phases])
        self.assertEqual(self.launches(), [])
        for a in self.argvs:
            self.assertEqual(a[-2:], ("root@127.0.0.1", "exec /root/initial-detached"))
            self.assertEqual(a, ssh.argv(EP[self.argvs.index(a)], ssh.REMOTE_DETACHED))
        self.assertEqual([p.returncode for p in self.children], [0, 0])  # guests saw EOF
        self.assertTrue(self.t._poisoned)  # terminal even on success
        self.assertReaped()
        with self.assertRaises(ip.ProbeError):  # repeated call refused
            self.run_detached()

    def test_detached_inspection_cannot_reenter_start(self):
        import initial
        seen = []

        def inspect(i, phase):
            if phase is None:
                return self.ib(i)
            try:
                self.t.start_ready(self.plan, self.ib, lambda j, args: seen.append(j), self.observe)
            except initial.RelayError:
                pass
            return self.oib(i, phase)
        self.detached_refused(ib=inspect)
        self.assertEqual(seen, [])
        self.assertIsNone(self.t._spin)
        self.assertEqual(self.attempts, [0, 1])

    def test_detached_changed_binding_after_probe(self):
        calls = []

        def ib(i, phase):
            if phase is None:
                return self.ib(i)
            calls.append(i)
            b = self.oib(i, phase)
            return b[:6] + ("0" * 32,) if len(calls) == 2 else b
        self.detached_refused(ib=ib)
        self.assertEqual(self.launches(), [])

    def test_detached_bool_or_list_binding_refused(self):
        for bad in (lambda b: list(b), lambda b: b + ("x",), lambda b: (True,) + b[1:]):
            self.fresh()
            self.detached_refused(ib=lambda i, ph: self.ib(i) if ph is None else bad(self.oib(i, ph)))

    def test_detached_trailing_or_failed_guest(self):
        for post in (("trail", ""), ("", "fail")):
            self.fresh()
            self.detached_refused(post=post)

    def test_detached_mode_mismatch(self):
        for guest in (("", ""), ("detached", "")):
            self.fresh()
            self.detached_refused(guest=guest)

    def fresh(self):
        self.tearDown()
        self.setUp()

    def test_bad_endpoints_refused_before_spawn(self):
        a, b = EP
        bad = [
            None, [a, b], (a,), (a, b, a), (a, a), ((a[0],) + b[1:], b),
            ((True,) + a[1:], b), ((80,) + a[1:], b), ((70000,) + a[1:], b),
            (("2201",) + a[1:], b), ((a[0], "rel/id", a[2]), b),
            ((a[0], "/srv/../id", a[2]), b), ((a[0], "/srv/./id", a[2]), b),
            ((a[0], "/srv//id", a[2]), b), ((a[0], "//srv/id", a[2]), b),
            ((a[0], "/srv/id/", a[2]), b), ((a[0], "/srv/i d", a[2]), b),
            ((a[0], "/srv/é", a[2]), b), ((a[0], a[1], a[1]), b),
            ((a[0], b[1], a[2]), b), ([a[0], a[1], a[2]], b),
        ]
        for ep in bad:
            with self.subTest(ep=ep):
                self.refused(endpoints=ep)
                self.assertEqual(self.argvs, [])
                self.tearDown()
                self.setUp()

    def test_second_spawn_failure_cleans_first(self):
        self.refused(fail_spawn=2)
        self.assertEqual(len(self.argvs), 2)
        self.assertEqual(len(self.children), 1)
        self.assertEqual(self.attempts, [])

    def test_controller_loss(self):
        real = ssh._pid
        calls = []

        def pid():
            calls.append(1)
            return real() + (1 if len(calls) > 40 else 0)
        with patch.object(ssh, "_pid", pid):
            self.refused()
        self.assertLess(len(self.attempts), 14)

    def test_controller_loss_at_final_recheck(self):
        real = ssh._pid

        def after():
            ssh._pid = lambda: -1
        try:
            self.refused(after=after)
        finally:
            ssh._pid = real
        self.assertEqual(len(self.attempts), 14)

    def test_custody_lost_before_second_spawn(self):
        n = []

        def custody():
            n.append(1)
            return len(n) < 2
        self.refused(custody=custody)
        self.assertEqual(len(self.argvs), 1)

    def test_custody_lost_after_closure(self):
        def after():
            self.owner = False
        self.refused(after=after)
        self.assertEqual(len(self.attempts), 14)

    def test_guest_loss_mid_run(self):
        self.refused(faults=("", "exit:2"))
        self.assertLess(len(self.attempts), 14)

    def test_post_eof_faults(self):
        for post, skew in (("trail", 0.0), ("fail", 0.0), ("hang", 29.0), ("", 100.0)):
            with self.subTest(post=post, skew=skew):
                def after(skew=skew):
                    self.skew += skew
                self.refused(post=("", post), after=after)
                self.assertEqual(len(self.attempts), 14)
                self.tearDown()
                self.setUp()

    def test_custody_lost_in_final_journal_check(self):
        real = self.t._check
        state = {"closed": False}

        def after():
            state["closed"] = True

        def check(*a, **k):
            r = real(*a, **k)
            if state["closed"] and [p.poll() for p in self.children] == [0, 0]:
                self.owner = False
            return r
        with patch.object(self.t, "_check", check):
            self.refused(after=after)
        self.assertEqual(len(self.attempts), 14)
        self.assertEqual([p.returncode for p in self.children], [0, 0])

    def test_foreign_trial_pid_refused_before_spawn(self):
        with patch.object(self.t, "_pid", self.t._pid + 1):
            self.refused()
        self.assertEqual(self.argvs, [])

    def test_failed_trial_check_refused_before_spawn(self):
        def check(*a, **k):
            raise RuntimeError("journal")
        with patch.object(self.t, "_check", check):
            self.refused()
        self.assertEqual(self.argvs, [])

    def test_wide_window_refused_before_spawn(self):
        self.refused(window=120.0)
        self.assertEqual(self.argvs, [])


    def test_ordinary_trial_refuses_terminal_route(self):
        with self.assertRaises(ip.ProbeError):
            run_terminal(self)
        self.assertEqual(self.argvs, [])
        self.assertEqual(self.stops, [])
        self.assertTrue(self.t._poisoned)


# ---------------------------------------------------- terminal init-pair-stop

STOPPED = (0, b"AfterDetach mapped_bytes=65536 budget_bytes=134217728\nPairStopped\n")


def run_terminal(tc, window=30.0, stop=None, fn=None, custody=None):
    """Like SshTrial.run_ssh, through observe_terminal_ssh with a stop double."""
    tc.children, tc.argvs, tc.kws, tc.attempts, tc.stops = [], [], [], [], []
    tc.owner, tc.extra = True, 0.0
    tc.replies = getattr(tc, "replies", {})
    ports = {EP[0][0]: 0, EP[1][0]: 1}

    def popen(args, **kw):
        tc.argvs.append(tuple(args))
        tc.kws.append(kw)
        k = ports[int(args[args.index("-p") + 1])]
        drain = getattr(tc, "drain_fd", None)
        if drain is not None:  # inert drain: pass exactly this one extra fd
            kw = dict(kw, pass_fds=(drain,), close_fds=True)
        p = REAL_POPEN([sys.executable, "-I", "-B", os.path.abspath(__file__), "child",
                        str(k), json.dumps(tc.pins), "", ""], **kw)
        tc.children.append(p)
        return p

    real_write = st.write_frame

    def write(fd, payload, deadline, clock):
        if payload.startswith(b"{"):
            tc.attempts.append(ip.parse_frame(payload)["seq"])
        return real_write(fd, payload, deadline, clock)

    def ib(i, phase=None):
        b = tc.ib(i) if phase is None else tc.oib(i, phase)
        return (b, getattr(tc, "mapped", 65536)) if phase == "stopped" else b

    def dstop(i, line):
        # Only after both observers exited and were reaped.
        tc.done_before_stop = all(p.poll() is not None for p in tc.children)
        tc.stops.append((i, line))
        tc.log.append(("stop", i))
        if stop is not None:
            r = stop(i, line)
            if r is not None:
                return r
        return tc.replies.get(i, STOPPED)

    def clock():
        return tc.ctl() + tc.extra

    with patch.object(subprocess, "Popen", popen), patch.object(st, "write_frame", write):
        return (fn or ssh.observe_terminal_ssh)(
            tc.t, tc.plan, tip.ti.RDEVS, tip.DIGEST, EP, custody or (lambda: tc.owner), ib,
            tc.olaunch, tc.oobserve, dstop, clock() + window, clock)


class TerminalSsh(unittest.TestCase):
    def setUp(self):
        orig = initial.BlankTrial.__init__

        def init(s, d, h, *, terminal=True):
            orig(s, d, h, terminal=terminal)
        with patch.object(initial.BlankTrial, "__init__", init):
            tis.StreamTrial.setUp(self)
        self.assertIs(self.t._terminal, True)

    tearDown = SshTrial.tearDown
    assertReaped = SshTrial.assertReaped

    def argv(self, i):
        b = self.bound[i]
        return ("guest_inventory", "init-pair-stop", "--run", self.t.run,
                b[3], b[4], b[1], tip.ti.HOSTS[0], tip.ti.HOSTS[1])

    def line(self, i):
        return ("Stop-v1 %d %s" % (i, self.plan)).encode("ascii")

    def refused(self, n_stops, **kw):
        with self.assertRaises(ip.ProbeError) as cm:
            run_terminal(self, **kw)
        self.assertEqual(str(cm.exception), "ssh observation refused")
        self.assertTrue(self.t._poisoned)
        self.assertEqual([s[0] for s in self.stops], list(range(n_stops)))
        self.assertReaped()

    def test_fourteen_then_exact_two_stops(self):
        self.assertIsNone(run_terminal(self))
        self.assertEqual(self.attempts, list(range(14)))
        self.assertEqual([a for a in self.argvs], [ssh.argv(e) for e in EP])  # observers unchanged
        launched = [e[2] for e in self.log if e[0] == "launch"]
        self.assertEqual(launched, [self.argv(0), self.argv(1)])
        self.assertEqual(self.stops, [(0, self.line(0)), (1, self.line(1))])
        self.assertTrue(self.line(1).endswith(b"\n") and self.line(1).isascii())
        self.assertTrue(self.done_before_stop)
        # Node 0 stopped binding witnessed before node 1 is revalidated and stopped.
        tail = [e for e in self.log if e[0] == "stop" or e[0] == "observe" or e[-1] == "stopped"]
        self.assertEqual(tail[-7:], [("observe", 0), ("observe", 1), ("stop", 0),
                                     ("bound", 0, "stopped"), ("observe", 1), ("stop", 1),
                                     ("bound", 1, "stopped")])
        i0 = self.log.index(("stop", 0))
        self.assertIn(("bound", 0, "stopped"), self.log[i0:self.log.index(("stop", 1))])
        self.assertIn(("observe", 1), self.log[i0:self.log.index(("stop", 1))])
        self.assertEqual(self.log[-1], ("bound", 1, "stopped"))
        self.assertTrue(self.t._poisoned)  # terminal: success poisons
        self.assertReaped()
        with self.assertRaises(initial.RelayError):
            self.t.stop_terminal(self.plan, None, None, None, lambda: True,
                                 _terminal=initial._TERMINAL)

    def test_bad_first_reply_no_second_stop(self):
        for bad in ((1, STOPPED[1]), (0, STOPPED[1][:-12]), (0, STOPPED[1] + b"x"),
                    (0, STOPPED[1].replace(b"65536", b"065536")),
                    (0, STOPPED[1].replace(b"65536", b"134217729")),
                    (0, STOPPED[1].decode()), (False, STOPPED[1]), [0, STOPPED[1]], None):
            with self.subTest(bad=bad):
                self.tearDown()
                self.setUp()
                self.replies = {0: bad}
                self.refused(1)

    def test_independent_allocation_must_agree(self):
        self.mapped = 131072
        self.refused(1)

    def test_native_allocation_shape(self):
        for n in (0, 1, 512, 65535, 65537, 134217729):
            raw = STOPPED[1].replace(b"65536", str(n).encode("ascii"))
            self.assertIsNone(initial._stopped_bytes((0, raw)))
        raw = STOPPED[1].replace(b"65536", b"134217728")
        self.assertEqual(initial._stopped_bytes((0, raw)), 134217728)

    def test_bad_second_reply_refused(self):
        self.replies = {1: (0, b"")}
        self.refused(2)

    def test_lost_first_response(self):
        def stop(i, line):
            raise OSError("lost")
        self.refused(1, stop=stop)

    def test_second_dead_after_first_stop(self):
        def stop(i, line):
            if i == 0:
                self.pids[1] = (self.pids[1][0], self.pids[1][1] + 1)  # stale ticks
        self.refused(1, stop=stop)

    def test_stopped_binding_changed(self):
        real = self.oib

        def oib(i, phase):
            r = real(i, phase)
            return r[:6] + ("x",) if phase == "stopped" else r
        self.oib = oib
        self.refused(1)

    def test_swallowed_reentry_and_custody_and_deadline(self):
        def reenter(i, line):
            try:
                self.t.start_ready(self.plan, None, None, None)
            except Exception:
                pass

        def lose(i, line):
            self.owner = False

        def expire(i, line):
            self.extra = 1000.0
        for s in (reenter, lose, expire):
            with self.subTest(s=s.__name__):
                self.tearDown()
                self.setUp()
                self.refused(1, stop=s)

    def test_tampered_mode_refused_before_spawn(self):
        self.t._terminal = False
        self.refused(0)
        self.assertEqual(self.argvs, [])

    def test_wide_window_refused_before_spawn(self):
        self.refused(0, window=56.0)
        self.assertEqual(self.argvs, [])

    def test_ordinary_routes_refuse_terminal_trial(self):
        for fn in (lambda *a: ssh.observe_ssh(*a[:9], *a[10:]),
                   lambda *a: ssh.observe_detached_ssh(*a[:7], *a[10:])):
            self.tearDown()
            self.setUp()
            self.refused(0, fn=fn)
            self.assertEqual(self.argvs, [])
        self.tearDown()
        self.setUp()
        with self.assertRaises(initial.RelayError):
            self.t.start_ready(self.plan, None, None, None)
        self.assertTrue(self.t._poisoned)

    def test_strict_bool_mode(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            os.chmod(d, 0o700)
            for bad in (1, None, "yes"):
                with self.assertRaises(initial.RelayError):
                    initial.BlankTrial(d, tip.ti.HOSTS, terminal=bad)
            self.assertEqual(os.listdir(d), [])
            t = initial.BlankTrial(d, tip.ti.HOSTS, terminal=True)
            with open(os.path.join(d, "source-" + t.run)) as f:
                self.assertTrue(f.read().startswith("source-stop-v1 "))
            os.close(t._dfd)


import initial  # noqa: E402

_HELPERS = ("inspect_disk", "scan", "setup", "inspect", "create", "go", "assertPoisoned", "snapshot",
            "ib", "probe", "argv", "launches", "observe", "oib", "olaunch", "oobserve", "cprobe",
            "start", "env", "binding_probes", "logged", "mk")
for _n in _HELPERS:
    setattr(SshTrial, _n, getattr(tip.Coordinator, _n))
    if _n != "argv":
        setattr(TerminalSsh, _n, getattr(tip.Coordinator, _n))


if __name__ == "__main__":
    unittest.main()
