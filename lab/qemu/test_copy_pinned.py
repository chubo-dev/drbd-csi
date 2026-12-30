"""Tests for copy_trial.collect_pinned_trial with copy_guest pin handoff: a real
prepared temporary BlankTrial, independent per-side temporary pin roots, and
patched SSH routed through copy_guest.dispatch_pinned to inert Kids. No SSH,
network, guest, storage or live run."""

import os
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_guest as cg  # noqa: E402
import copy_measure as cm  # noqa: E402
import copy_ssh as cs  # noqa: E402
import copy_trial as ct  # noqa: E402
import copy_usage as cu  # noqa: E402
import initial as ini  # noqa: E402
import initial_ssh as issh  # noqa: E402
from test_copy_measure import HOSTS, INIT, LEFT, MADE, SAMPLES_SRC, enc  # noqa: E402
from test_copy_process import CopyProcess, Kids, asym  # noqa: E402
from test_copy_ssh import EPS  # noqa: E402

BOUND = tuple(MADE[i] + (INIT[i],) for i in range(2))


class PinnedRouter:
    """Fixed ssh prefix check; the untrusted remote command reaches the Kids
    only through dispatch_pinned against that side's own pin directory."""

    def __init__(self, tc, k, roots, tamper=None):
        self.tc, self.k, self.roots, self.tamper = tc, k, roots, tamper
        self.execs = []

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd[:-1], issh._ssh_prefix(EPS[i]))
        self.tc.events.append(("child", i))
        original = cmd[-1] if self.tamper is None else self.tamper(cmd[-1])

        def execute(argv):
            self.execs.append((i, argv))
            self.tc.assertEqual(argv[0], cg.BINARY)
            a = ("guest_inventory",) + argv[1:]
            if argv[1] == "monitor-copy":
                return self.k.start_one(i, a)
            return self.k.start_detached(i, a)
        return cg.dispatch_pinned(self.roots[i], original, execute)


class CopyPinned(unittest.TestCase):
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
        self.installed = []

    def mkdir(self, name):
        d = os.path.join(self.tmp.name, name)
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)
        return d

    def install(self, i, pins, deadline, held):
        self.events.append(("install", i))
        self.installed.append((i, pins))
        cg.install_pins(self.roots[i], pins)
        return True

    def run_pinned(self, k, install=None, tamper=None, deadline=None):
        self.addCleanup(CopyProcess.fallback, k)
        r = PinnedRouter(self, k, self.roots, tamper)
        with mock.patch.object(cs, "_Popen", r):
            out = ct.collect_pinned_trial(
                self.t, SAMPLES_SRC, EPS, k.detached_ready, lambda: True,
                time.monotonic() + 5.0 if deadline is None else deadline,
                self.install if install is None else install)
        return out, r

    def refused(self, k, **kw):
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_pinned(k, **kw)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertNotIn(self.t.run, str(cx.exception))
        CopyProcess.assert_clean(self, k)

    def test_success_install_before_children_exact_commands(self):
        h = asym()
        k = Kids(h)
        out, r = self.run_pinned(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual(self.events[:2], [("install", 0), ("install", 1)])
        self.assertTrue(all(e[0] == "child" for e in self.events[2:]))
        self.assertEqual(len(self.events), 6)
        m = ct._derive(self.t, SAMPLES_SRC)
        self.assertEqual(self.installed,
                         [(0, cs.commands(m, 0)), (1, cs.commands(m, 1))])
        self.assertEqual(sorted(x[1][1] for x in r.execs),
                         ["check-allocation-pair"] * 2 + ["monitor-copy"] * 2)
        for i in (0, 1):
            with open(os.path.join(self.roots[i], cg.PIN_FILE), "rb") as f:
                self.assertEqual(f.read(),
                                 ("%s\n%s\n" % cs.commands(m, i)).encode())
            self.assertEqual(os.stat(os.path.join(
                self.roots[i], cg.PIN_FILE)).st_mode & 0o777, 0o600)
        CopyProcess.assert_clean(self, k)

    def test_wrong_side_delivery(self):
        def swapped(i, pins, deadline, held):
            self.events.append(("install", i))
            cg.install_pins(self.roots[1 - i], pins)
            return True
        self.refused(Kids(asym()), install=swapped)

    def test_second_install_loss(self):
        def lose(i, pins, deadline, held):
            self.events.append(("install", i))
            if i == 1:
                return None
            cg.install_pins(self.roots[i], pins)
            return True
        self.refused(Kids(asym()), install=lose)
        self.assertEqual(self.events, [("install", 0), ("install", 1)])

    def test_truthy_or_raising_install_refused_without_children(self):
        for res in (1, "True", RuntimeError("secret")):
            self.setUp()

            def bad(i, pins, deadline, held, res=res):
                self.events.append(("install", i))
                if isinstance(res, Exception):
                    raise res
                return res
            self.refused(Kids(asym()), install=bad)
            self.assertEqual(self.events, [("install", 0)])

    def test_replay_and_reentry(self):
        k = Kids(asym())
        self.run_pinned(k)
        self.events.clear()
        self.refused(Kids(asym()))
        self.assertEqual(self.events, [])

    def test_reentry_from_install(self):
        def nested(i, pins, deadline, held):
            self.events.append(("install", i))
            with self.assertRaises(cm.MeasureError):
                ct.collect_pinned_trial(self.t, SAMPLES_SRC, EPS, None,
                                        lambda: True, deadline, self.install)
            return True
        self.refused(Kids(asym()), install=nested)
        self.assertEqual(self.events, [("install", 0)])

    def test_expired_or_nonfinite_deadline_before_callbacks(self):
        for dl in (time.monotonic() - 1.0, float("inf"), float("nan")):
            self.setUp()
            self.refused(Kids(asym()), deadline=dl)
            self.assertEqual(self.events, [])

    def test_tampered_original_command(self):
        self.refused(Kids(asym()), tamper=lambda c: c + " ")

    def test_invalid_pin_files(self):
        m = ct._derive(self.t, SAMPLES_SRC)
        good = cs.commands(m, 0)
        root = self.roots[0]
        path = os.path.join(root, cg.PIN_FILE)
        cases = [
            b"%s\n%s" % (good[0].encode(), good[1].encode()),
            b"%s\n%s\n\n" % (good[0].encode(), good[1].encode()),
            b"%s\n%s\n" % (good[1].encode(), good[0].encode()),
            b"%s\r\n%s\n" % (good[0].encode(), good[1].encode()),
            b"",
        ]
        for data in cases:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, data)
            os.close(fd)
            with self.assertRaises(cg.GuestRefused):
                cg.dispatch_pinned(root, good[0], lambda a: 1)
        os.unlink(path)
        cg.install_pins(root, good)
        self.assertEqual(cg.dispatch_pinned(root, good[0], lambda a: a[1]),
                         "monitor-copy")
        # Existing state is never replaced.
        with self.assertRaises(cg.GuestRefused):
            cg.install_pins(root, good)
        # Unsafe mode, extra link, symlink, missing.
        os.chmod(path, 0o644)
        with self.assertRaises(cg.GuestRefused):
            cg.dispatch_pinned(root, good[0], lambda a: 1)
        os.chmod(path, 0o600)
        link = os.path.join(self.tmp.name, "hard")
        os.link(path, link)
        with self.assertRaises(cg.GuestRefused):
            cg.dispatch_pinned(root, good[0], lambda a: 1)
        os.unlink(link)
        other = self.roots[1]
        os.symlink(path, os.path.join(other, cg.PIN_FILE))
        with self.assertRaises(cg.GuestRefused):
            cg.dispatch_pinned(other, good[0], lambda a: 1)
        os.chmod(root, 0o755)
        with self.assertRaises(cg.GuestRefused):
            cg.dispatch_pinned(root, good[0], lambda a: 1)
        with self.assertRaises(cg.GuestRefused):
            cg.install_pins(root, cs.commands(m, 1))
        os.chmod(root, 0o700)
        with self.assertRaises(cg.GuestRefused):
            cg.install_pins(root, (good[0], good[0]))

    def test_executor_error_masked(self):
        m = ct._derive(self.t, SAMPLES_SRC)
        good = cs.commands(m, 0)
        cg.install_pins(self.roots[0], good)

        def boom(argv):
            raise RuntimeError(good[1])
        with self.assertRaises(cg.GuestRefused) as cx:
            cg.dispatch_pinned(self.roots[0], good[1], boom)
        self.assertEqual(str(cx.exception), "command refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertIsNone(cx.exception.__context__)


if __name__ == "__main__":
    unittest.main()
