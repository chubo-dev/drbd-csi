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


for _n in ("inspect_disk", "scan", "setup", "inspect", "create", "go", "assertPoisoned", "snapshot",
           "ib", "probe", "argv", "launches", "observe", "oib", "olaunch", "oobserve", "cprobe",
           "start", "env", "binding_probes", "logged", "mk"):
    setattr(SshTrial, _n, getattr(tip.Coordinator, _n))


if __name__ == "__main__":
    unittest.main()
