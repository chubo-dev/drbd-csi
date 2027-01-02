"""Tests for copy_trial.py: a real temporary BlankTrial (synthetic MADE/INIT),
actual provision_blank and prepare, inert Router and Kids with real pipes.
No SSH, network, guest or device."""

import copy
import gc
import os
import sys
import tempfile
import threading
import time
import unittest
import weakref
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_measure as cm  # noqa: E402
import copy_ssh as cs  # noqa: E402
import copy_trial as ct  # noqa: E402
import copy_usage as cu  # noqa: E402
import initial as ini  # noqa: E402
from test_copy_measure import HOSTS, INIT, LEFT, MADE, SAMPLES_SRC, enc  # noqa: E402
import test_copy_process as process  # noqa: E402
from test_copy_process import Kids, asym  # noqa: E402
from test_copy_ssh import EPS, Router  # noqa: E402

BOUND = tuple(MADE[i] + (INIT[i],) for i in range(2))


class CopyTrial(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fresh_trial()
        self.alive = True
        self.probes = []

    def fresh_trial(self):
        self.d = self.mkdir("run%d" % len(os.listdir(self.tmp.name)))
        self.t = ini.BlankTrial(self.d, HOSTS)
        self.addCleanup(os.close, self.t._dfd)

    def mkdir(self, name):
        d = os.path.join(self.tmp.name, name)
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)
        return d

    def provision(self):
        self.t.provision_blank(
            inspect_disk=lambda i: MADE[i][:3],
            scan=lambda i: "blank-v1 %s 2147483648\n" % HOSTS[i],
            setup=lambda i: None, inspect=lambda i: MADE[i][:5],
            create=lambda i, run: MADE[i])

    def ready(self):
        self.provision()
        self.t.prepare(lambda i: BOUND[i])

    def intact(self):
        self.probes.append(1)
        r = self.alive
        if isinstance(r, Exception):
            raise r
        return r() if callable(r) else r

    def run_trial(self, k, trial=None):
        self.addCleanup(process.CopyProcess.fallback, k)
        r = Router(self, k)
        with mock.patch.object(cs, "_Popen", r):
            return ct.collect_trial(self.t if trial is None else trial, SAMPLES_SRC,
                                    EPS, k.detached_ready, self.intact,
                                    time.monotonic() + 5.0), r

    def refused(self, k, trial=None):
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_trial(k, trial)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertNotIn(self.t.run, str(cx.exception))
        process.CopyProcess.assert_clean(self, k)

    def test_success_both_monitors_and_detached(self):
        self.ready()
        h = asym()
        k = Kids(h)
        # Inert monitor and detached fixtures are staged at their measured
        # phase before run_trial takes its unchanged 5s absolute deadline;
        # the fallback reaper is registered before any staging spawn. The
        # actual collect_trial call path still claims each child in order.
        process.stage(self, k, detached=True)
        out, r = self.run_trial(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual([c[0] for c in k.calls],
                         ["start", "start", "ready", "spawn", "spawn"])
        # Every staged child was claimed by the caller; none left unused.
        self.assertEqual(k.procs, k.staged["start"] + k.staged["spawn"])
        self.assertEqual(k.staged_all, k.procs)
        plan = self.t._bound[1][:-1]
        self.assertTrue(r.cmds[2][-1].endswith(plan + "'"))
        self.assertIn(INIT[1], r.cmds[3][-1])
        self.t._check()  # trial untouched, still usable by its owner
        process.CopyProcess.assert_clean(self, k)

    def test_unprepared_and_bare_trial(self):
        k = Kids(asym())
        self.refused(k)
        self.provision()
        self.refused(k)
        self.assertEqual(k.calls, [])
        bare = ini.Trial(self.mkdir("bare"), HOSTS)
        self.addCleanup(os.close, bare._dfd)
        self.refused(k, bare)
        self.assertEqual(k.calls, [])

    def test_poisoned_altered_dropped_swapped_reboot(self):
        def poison(t):
            t._poisoned = True

        def alter(t):
            p = os.path.join(self.d, t._bpin[0])
            with open(p, "a") as f:
                f.write("extra")

        def drop(t):
            t._bpin = None

        def swap(t):
            t.hosts = (t.hosts[1], t.hosts[0])

        def reboot(t):
            b = list(t._bound[0])
            b[1] = MADE[1] + (INIT[0],)
            t._bound = (tuple(b), t._bound[1])

        def made(t):
            t._made[0], t._made[1] = t._made[1], t._made[0]

        for fault in (poison, alter, drop, swap, reboot, made):
            with self.subTest(fault=fault.__name__):
                self.fresh_trial()
                self.ready()
                fault(self.t)
                k = Kids(asym())
                self.refused(k)
                self.assertEqual(k.calls, [])

    def test_unlink_between_monitor_and_detached(self):
        self.ready()
        k = Kids(asym())

        def ready():
            os.unlink(os.path.join(self.d, self.t._bpin[0]))
            return True
        k.ready_ret = ready
        self.refused(k)
        self.assertEqual(["start", "start", "ready"], [c[0] for c in k.calls])

    def test_drop_disk_pin_during_detach(self):
        self.ready()
        k = Kids(asym())

        def ready():
            self.t._dpins.pop()
            return True

        k.ready_ret = ready
        self.refused(k)
        self.assertEqual(["start", "start", "ready"], [c[0] for c in k.calls])

    def test_intact_false_or_raising(self):
        for alive in (False, OSError("/secret"), lambda: 1):
            with self.subTest(alive=alive):
                self.fresh_trial()
                self.ready()
                self.alive = alive
                self.probes = []
                k = Kids(asym())
                self.refused(k)
                self.assertEqual(len(self.probes), 1)  # no later probes
                self.assertEqual(k.calls, [])

    def test_intact_loses_custody_mid_run(self):
        self.ready()
        k = Kids(asym())
        self.alive = lambda: len(k.procs) < 2
        self.refused(k)
        self.assertNotIn("spawn", [c[0] for c in k.calls])

    def test_replay_after_success_refused_and_collectable(self):
        self.ready()
        k = Kids(asym())
        self.run_trial(k)
        self.assertEqual(len(k.calls), 5)
        k2 = Kids(asym())
        probes = len(self.probes)
        self.refused(k2)
        self.assertEqual(k2.calls, [])
        self.assertEqual(len(self.probes), probes)
        old = weakref.ref(self.t)
        self.fresh_trial()  # distinct new original trial still works
        self.ready()
        k3 = Kids(asym())
        self.run_trial(k3)
        self.assertEqual(len(k3.calls), 5)
        gc.collect()
        self.assertIsNone(old())

    def test_replay_after_partial_failure_refused(self):
        self.ready()
        k = Kids(asym())
        self.alive = lambda: len(k.procs) < 2
        self.refused(k)
        self.alive = True
        k2 = Kids(asym())
        self.refused(k2)
        self.assertEqual(k2.calls, [])

    def nested(self):
        k2 = Kids(asym())
        self.inner.append(k2)
        try:
            ct.collect_trial(self.t, SAMPLES_SRC, EPS, k2.detached_ready,
                             lambda: True, time.monotonic() + 5.0)
        except cm.MeasureError:
            pass  # swallowed: the outer run must still be poisoned
        return True

    def test_nested_reuse_swallowed_at_each_callback(self):
        for where in ("intact", "ready", "joined"):
            with self.subTest(where=where):
                self.fresh_trial()
                self.ready()
                self.inner = []
                k = Kids(asym())
                if where == "joined":
                    k = process.CopyProcess.staged(asym(), self.d)
                    k.joined_ret = self.nested
                if where == "intact":
                    self.alive = lambda: len(k.procs) < 2 or self.nested()
                else:
                    self.alive = True
                if where == "ready":
                    k.ready_ret = self.nested
                self.addCleanup(process.CopyProcess.fallback, k)
                with mock.patch.object(cs, "_Popen", Router(self, k)):
                    with self.assertRaises(cm.MeasureError) as cx:
                        ct.collect_trial(
                            self.t, SAMPLES_SRC, EPS, k.detached_ready,
                            self.intact, time.monotonic() + 5.0,
                            on_joined=k.on_joined
                            if where == "joined" else None)
                self.assertEqual(str(cx.exception), "measurement refused")
                self.assertIsNone(cx.exception.__cause__)
                self.assertTrue(self.inner)
                for k2 in self.inner:
                    self.assertEqual(k2.calls, [])
                    process.CopyProcess.assert_clean(self, k2)
                self.assertNotIn("spawn", [c[0] for c in k.calls])
                self.assertEqual(len(k.procs), 2)
                process.CopyProcess.assert_clean(self, k)

    # --- shallow aliases share the per-trial lock and hence one history ---

    def assert_untouched(self, k):
        self.assertEqual(k.calls, [])
        process.CopyProcess.assert_clean(self, k)

    def test_alias_before_and_after_original_success_refused(self):
        self.ready()
        before = copy.copy(self.t)
        self.assertIs(before._lock, self.t._lock)
        k = Kids(asym())
        self.run_trial(k)
        self.assertEqual(len(k.calls), 5)
        after = copy.copy(self.t)
        for alias in (before, after):
            probes = len(self.probes)
            k2 = Kids(asym())
            self.refused(k2, alias)
            self.assert_untouched(k2)
            self.assertEqual(len(self.probes), probes)

    def test_alias_first_then_original_refused(self):
        self.ready()
        alias = copy.copy(self.t)
        k = Kids(asym())
        self.run_trial(k, alias)
        self.assertEqual(len(k.calls), 5)
        probes = len(self.probes)
        k2 = Kids(asym())
        self.refused(k2)
        self.assert_untouched(k2)
        self.assertEqual(len(self.probes), probes)

    def test_original_collected_alias_still_refused(self):
        self.ready()
        alias = copy.copy(self.t)
        k = Kids(asym())
        self.run_trial(k)
        old = weakref.ref(self.t)
        self.t = alias
        gc.collect()
        self.assertIsNone(old())
        k2 = Kids(asym())
        self.refused(k2)
        self.assert_untouched(k2)

    def test_alias_after_failed_measurement_refused(self):
        self.ready()
        k = Kids(asym())
        self.alive = lambda: len(k.procs) < 2
        self.refused(k)
        self.alive = True
        probes = len(self.probes)
        k2 = Kids(asym())
        self.refused(k2, copy.copy(self.t))
        self.assert_untouched(k2)
        self.assertEqual(len(self.probes), probes)

    def test_swallowed_nested_alias_poisons_outer(self):
        self.ready()
        self.inner = []
        orig = self.t
        k = Kids(asym())

        def nested_alias():
            k2 = Kids(asym())
            self.inner.append(k2)
            try:
                ct.collect_trial(copy.copy(orig), SAMPLES_SRC, EPS,
                                 k2.detached_ready, lambda: True,
                                 time.monotonic() + 5.0)
            except cm.MeasureError:
                pass
            return True

        k.ready_ret = nested_alias
        self.refused(k)
        self.assertTrue(self.inner)
        for k2 in self.inner:
            self.assert_untouched(k2)
        self.assertNotIn("spawn", [c[0] for c in k.calls])

    def test_absent_or_wrong_lock_refused(self):
        self.ready()
        orig = self.t._lock
        for bad in (None, threading.RLock(), object()):
            with self.subTest(bad=type(bad).__name__):
                alias = copy.copy(self.t)
                if bad is None:
                    del alias._lock
                else:
                    alias._lock = bad
                k = Kids(asym())
                self.refused(k, alias)
                self.assert_untouched(k)
        self.assertIs(self.t._lock, orig)
        self.assertFalse(orig.locked())
        k = Kids(asym())  # refusals spent nothing: original still works
        self.run_trial(k)
        self.assertEqual(len(k.calls), 5)

    def test_lock_substituted_mid_run_refused(self):
        self.ready()
        k = Kids(asym())

        def swap():
            if len(k.procs) >= 2:
                self.t._lock = threading.Lock()
            return True

        self.alive = swap
        self.refused(k)
        self.assertNotIn("spawn", [c[0] for c in k.calls])


if __name__ == "__main__":
    unittest.main()
