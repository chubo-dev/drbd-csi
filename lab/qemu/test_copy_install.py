"""Tests for copy_install.collect and copy_guest.receive: a real prepared
temporary BlankTrial, per-side temporary private pin roots, inert local Python
pipe children standing in for ssh (running copy_guest.receive on stdin), then
pinned SSH measurement routed through dispatch_pinned to inert Kids. No SSH,
network, guest, storage or live run."""

import hashlib
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import copy_guest as cg  # noqa: E402
import copy_install as ci  # noqa: E402
import copy_measure as cm  # noqa: E402
import copy_ssh as cs  # noqa: E402
import copy_trial as ct  # noqa: E402
import copy_usage as cu  # noqa: E402
import initial as ini  # noqa: E402
import initial_ssh as issh  # noqa: E402
from test_copy_measure import HOSTS, INIT, LEFT, MADE, SAMPLES_SRC, enc  # noqa: E402
from test_copy_pinned import PinnedRouter  # noqa: E402
from test_copy_process import CopyProcess, Kids, asym  # noqa: E402
from test_copy_ssh import EPS  # noqa: E402

BOUND = tuple(MADE[i] + (INIT[i],) for i in range(2))

# Inert child: argv = here, root, selector, mode. Never touches the network.
CHILD = r"""
import sys, time
sys.path.insert(0, sys.argv[1])
import copy_guest as cg
root, sel, mode = sys.argv[2], sys.argv[3], sys.argv[4]
if mode == "unsolicited":
    sys.stdout.buffer.write(b"installed-v1\n")
    sys.exit(0)
if mode == "hang":
    time.sleep(60)
out = cg.receive(root, sel, sys.stdin.buffer)
if mode == "lost":
    sys.exit(0)
if mode == "badack":
    out = cg.install_ack(b"other run")
if mode == "extra":
    out += b"x"
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
if mode == "stderr":
    sys.stderr.buffer.write(b"e")
if mode == "exit":
    sys.exit(3)
if mode == "linger":
    sys.stdout.close()
    time.sleep(60)
"""


class InstallRouter:
    """Checks the exact ssh command and kwargs, then runs an inert child."""

    def __init__(self, tc, roots, modes):
        self.tc, self.roots, self.modes = tc, roots, modes
        self.procs = []

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd, issh._ssh_prefix(EPS[i]) + (ci.SELECTOR,))
        self.tc.assertEqual(kw, dict(
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=cs.ENV, close_fds=True, shell=False))
        self.tc.events.append(("install", i))
        mode = self.modes.get(i, "ok")
        if mode == "custody":
            self.tc.custody = False
            mode = "hang"
        p = subprocess.Popen(
            (sys.executable, "-I", "-B", "-c", CHILD, HERE, self.roots[i], cmd[-1],
             mode), **kw)
        self.procs.append(p)
        return p


class CopyInstall(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.mkdir("run")
        self.roots = (self.mkdir("guest0"), self.mkdir("guest1"))
        self.t = ini.BlankTrial(self.d, HOSTS)
        self.addCleanup(os.close, self.t._dfd)
        self.t.provision_blank(
            inspect_disk=lambda i: MADE[i][:3],
            scan=lambda i: "blank-v1 %s 2147483648\n" % HOSTS[i],
            setup=lambda i: None, inspect=lambda i: MADE[i][:5],
            create=lambda i, run: MADE[i])
        self.t.prepare(lambda i: BOUND[i])
        self.events = []
        self.custody = True

    def mkdir(self, name):
        d = os.path.join(self.tmp.name, name)
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)
        return d

    def pin(self, i):
        return os.path.join(self.roots[i], cg.PIN_FILE)

    def run_install(self, k, modes=None, timeout=5.0):
        self.addCleanup(CopyProcess.fallback, k)
        ir = InstallRouter(self, self.roots, modes or {})
        pr = PinnedRouter(self, k, self.roots)
        with mock.patch.object(ci, "_Popen", ir), \
                mock.patch.object(cs, "_Popen", pr):
            try:
                out = ci.collect(self.t, SAMPLES_SRC, EPS, k.detached_ready,
                                 lambda: self.custody,
                                 time.monotonic() + timeout)
            finally:
                for p in ir.procs:
                    self.assertIsNotNone(p.poll())  # bounded reap
        return out, ir, pr

    def refused(self, k, **kw):
        start = time.monotonic()
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_install(k, **kw)
        self.assertLess(time.monotonic() - start, 10.0)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertNotIn(self.t.run, str(cx.exception))
        self.assertFalse(any(e[0] == "child" for e in self.events))
        CopyProcess.assert_clean(self, k)

    def test_success_installs_then_monitors_and_probes(self):
        h = asym()
        k = Kids(h)
        out, ir, pr = self.run_install(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual(self.events[:2], [("install", 0), ("install", 1)])
        self.assertTrue(all(e[0] == "child" for e in self.events[2:]))
        self.assertEqual(len(self.events), 6)
        self.assertEqual(sorted(x[1][1] for x in pr.execs),
                         ["check-allocation-pair"] * 2 + ["monitor-copy"] * 2)
        m = ct._derive(self.t, SAMPLES_SRC)
        for i in (0, 1):
            with open(self.pin(i), "rb") as f:
                self.assertEqual(f.read(), cg._encode(cs.commands(m, i)))
            for c in cs.commands(m, i):
                self.assertNotIn(c, issh._ssh_prefix(EPS[i]))
        CopyProcess.assert_clean(self, k)

    def check_fail_side(self, mode, side=0, **kw):
        k = Kids(asym())
        self.refused(k, modes={side: mode}, **kw)
        self.assertEqual(self.events,
                         [("install", i) for i in range(side + 1)])
        # No replay of the spent trial.
        n = len(self.events)
        with self.assertRaises(cm.MeasureError):
            self.run_install(Kids(asym()))
        self.assertEqual(len(self.events), n)

    def test_unsolicited_fixed_ack_without_read(self):
        self.check_fail_side("unsolicited")
        self.assertFalse(os.path.exists(self.pin(0)))

    def test_interrupt_reaps_installer_and_spends_trial(self):
        for side in (0, 1):
            for interrupt in (KeyboardInterrupt, SystemExit):
                with self.subTest(side=side, interrupt=interrupt):
                    self.setUp()
                    router = InstallRouter(self, self.roots, {side: "hang"})

                    def intact():
                        if len(router.procs) > side:
                            raise interrupt
                        return True

                    try:
                        with mock.patch.object(ci, "_Popen", router), \
                                mock.patch.object(cs, "_Popen") as monitor:
                            with self.assertRaises(interrupt):
                                ci.collect(self.t, SAMPLES_SRC, EPS, None, intact,
                                           time.monotonic() + 5.0)
                            self.assertEqual(self.events,
                                             [("install", i) for i in range(side + 1)])
                            for child in router.procs:
                                self.assertIsNotNone(child.returncode)
                                for pipe in (child.stdin, child.stdout, child.stderr):
                                    self.assertTrue(pipe.closed)
                            with self.assertRaises(cm.MeasureError):
                                ci.collect(self.t, SAMPLES_SRC, EPS, None, lambda: True,
                                           time.monotonic() + 5.0)
                            self.assertEqual(len(router.procs), side + 1)
                            monitor.assert_not_called()
                    finally:
                        ci.cp._cleanup(router.procs)

    def test_trial_drift_after_spawn_before_send(self):
        real = InstallRouter.__call__

        def drift(router, cmd, **kw):
            child = real(router, cmd, **kw)
            self.t._poisoned = True
            return child

        with mock.patch.object(InstallRouter, "__call__", drift):
            self.check_fail_side("ok")
        self.assertFalse(os.path.exists(self.pin(0)))

    def test_wrong_ack(self):
        self.check_fail_side("badack")
        self.assertTrue(os.path.exists(self.pin(0)))  # left for disposal

    def test_extra_stdout(self):
        self.check_fail_side("extra", side=1)
        self.assertTrue(os.path.exists(self.pin(1)))

    def test_stderr(self):
        self.check_fail_side("stderr")

    def test_nonzero_exit(self):
        self.check_fail_side("exit")

    def test_loss_after_write(self):
        self.check_fail_side("lost")
        self.assertTrue(os.path.exists(self.pin(0)))

    def test_hang_deadline(self):
        self.check_fail_side("hang", timeout=1.5)

    def test_linger_after_eof(self):
        self.check_fail_side("linger", timeout=1.5)

    def test_custody_loss_during_install(self):
        self.check_fail_side("custody", timeout=30.0)

    def test_ambiguous_existing_pins(self):
        with open(self.pin(1), "wb") as f:
            f.write(b"x")
        os.chmod(self.pin(1), 0o600)
        self.check_fail_side("ok", side=1)

    def test_elapsed_deadline_no_spawn(self):
        k = Kids(asym())
        self.refused(k, timeout=-1.0)
        self.assertEqual(self.events, [])

    def test_custody_lost_before_spawn(self):
        self.custody = False
        self.refused(Kids(asym()))
        self.assertEqual(self.events, [])


class Receive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "g")
        os.mkdir(self.root, 0o700)
        os.chmod(self.root, 0o700)
        self.t_dir = os.path.join(self.tmp.name, "run")
        os.mkdir(self.t_dir, 0o700)
        t = ini.BlankTrial(self.t_dir, HOSTS)
        self.addCleanup(os.close, t._dfd)
        t.provision_blank(
            inspect_disk=lambda i: MADE[i][:3],
            scan=lambda i: "blank-v1 %s 2147483648\n" % HOSTS[i],
            setup=lambda i: None, inspect=lambda i: MADE[i][:5],
            create=lambda i, run: MADE[i])
        t.prepare(lambda i: BOUND[i])
        self.pins = cs.commands(ct._derive(t, SAMPLES_SRC), 0)
        self.data = cg._encode(self.pins)

    def bad(self, sel, data):
        with self.assertRaises(cg.GuestRefused) as cx:
            cg.receive(self.root, sel, io.BytesIO(data))
        self.assertEqual(str(cx.exception), "command refused")
        self.assertIsNone(cx.exception.__cause__)

    def test_ok_then_no_second_install(self):
        self.assertEqual(cg.receive(self.root, ci.SELECTOR,
                                    io.BytesIO(self.data)),
                         b"installed-v2 " + hashlib.sha256(self.data).hexdigest().encode() + b"\n")
        self.bad(ci.SELECTOR, self.data)

    def test_malformed(self):
        for sel, data in [
                ("exec /root/copy-install ", self.data),
                (self.pins[0], self.data),
                (ci.SELECTOR, b""),
                (ci.SELECTOR, self.data[:-1]),
                (ci.SELECTOR, self.data + b"x"),
                (ci.SELECTOR, self.data + b"\n"),
                (ci.SELECTOR, self.data.replace(b"\n", b"\r\n")),
                (ci.SELECTOR, (self.pins[1] + "\n" + self.pins[0]
                               + "\n").encode()),
                (ci.SELECTOR, self.data + b"a" * cg._MAX_PIN_FILE)]:
            self.bad(sel, data)
            self.assertFalse(os.path.exists(
                os.path.join(self.root, cg.PIN_FILE)))


if __name__ == "__main__":
    unittest.main()
