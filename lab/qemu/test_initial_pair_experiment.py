"""Inert tests for initial_pair_experiment: the real _PairProvision journal,
real pipe QMP doubles (FakeQemu), the real _pair_core over blank.script pipe
children, and inert setup/inspect/create. No VM, ssh, device or live path."""

import dataclasses
import os
import subprocess
import sys
import tempfile
import time
import unittest

import initial_pair_experiment as E
import initial_pair_session as S
import initial_qmp
import test_initial_blank as blank
import test_initial_blank_pair as TP
import test_initial_pair_session as TS
from test_initial import MADE, PRE

_Stop = initial_qmp._Stop
HOSTS = ("csi42", "csi43")
UUIDS = TP.UUIDS  # same doubles as test_initial_pair_provision
BOOTS = (blank.BOOT, blank.BOOT2)


class ExperimentTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = os.path.join(tmp.name, "run")
        os.mkdir(self.d, 0o700)
        self.pr, self.pw = os.pipe()
        self.addCleanup(os.close, self.pr)
        self.addCleanup(os.close, self.pw)
        self.deadline = time.monotonic() + 20.0
        self.exp = E._Experiment(self.d, ((HOSTS[0], UUIDS[0]), (HOSTS[1], UUIDS[1])),
                                 self.deadline, self.pr)
        self.addCleanup(self._close)
        self.events, self.spawned, self.h, self.obs = [], [], None, None
        self.journal_at_factory = None
        self.tweak = lambda h, obs: None

    def _close(self):
        try:
            os.close(self.exp._ctl._trial._dfd)
        except OSError:
            pass

    def files(self):
        return sorted(n.split("-")[0] for n in os.listdir(self.d))

    def spawn(self, argv, **kw):
        i = len(self.spawned)
        self.spawned.append(i)
        plan = self.h.plans[i]
        ident = f"{plan.host} {plan.uuid} {BOOTS[i]}"
        self.assertEqual(argv[-1], "exec /root/initial-scan")
        left, right = (p.host for p in self.h.plans)
        request = f"scan-v1 {self.scan_run} {i} {left} {right} {plan.uuid} {BOOTS[i]}\n"
        body = blank.script(request=request.encode("ascii"), ready=f"ready-v1 {ident}\n",
                            reply=f"blank-v1 {plan.host} 2147483648\nend-v1 {ident}\n")
        return subprocess.Popen([sys.executable, "-I", "-B", "-c", body], **kw)

    def factory(self, run_id, deadline, parent):
        self.scan_run = run_id
        self.journal_at_factory = self.files()
        class Helper(TS.PairTest):
            def _plan(self, i, base):
                return dataclasses.replace(super()._plan(i, base), host=HOSTS[i], uuid=UUIDS[i])

        h = Helper()
        h.setUp()  # after the durable journal
        self.addCleanup(h.tearDown)
        self.h = h
        obs = S._PairObserver(h.plans, (("b", 1),) * 2, ("/i0", "/i1"), ("/k0", "/k1"),
                              parent, deadline, h.acquire, h.intact,
                              _verify=lambda p, b: None,
                              _make_pins=lambda *a, **k: (lambda p: True), _popen=self.spawn)
        self.obs = obs
        self.tweak(h, obs)
        return obs

    def ids(self, i):
        return (UUIDS[i], HOSTS[i], BOOTS[i])

    def setup(self, i, guard):
        self.events.append(("setup", i))
        guard()

    def inspect(self, i, guard):
        self.events.append(("inspect", i))
        guard()
        return self.ids(i) + PRE[i][3:]

    def create(self, i, run, guard):
        self.events.append(("create", i))
        guard()
        return self.ids(i) + MADE[i][3:]

    def go(self, **kw):
        args = dict(factory=self.factory, setup=self.setup, inspect=self.inspect, create=self.create)
        args.update(kw)
        return self.exp.run(**args)

    def refused(self, opened=True, **kw):
        with self.assertRaises(_Stop):
            self.go(**kw)
        self.assertTrue(self.exp._poisoned and self.exp._ctl._poisoned)
        self.assertTrue(self.exp._ctl._trial._poisoned)
        if self.obs is not None:
            self.assertTrue(self.obs._poisoned)
            self.assertFalse(self.obs.reaped)
            for c in self.obs._cust:
                if c is not None:
                    self.assertTrue(c.poisoned)
                    self.assertEqual(c.outstanding, 0)
        if not opened and self.h is not None:
            self.assertEqual(self.h.calls, [])

    def test_success_through_both_creates(self):
        self.assertIsNone(self.go())
        self.assertEqual(self.journal_at_factory, ["run", "source"])
        self.assertEqual(self.h.calls, [("acquire", 0), ("acquire", 1)])
        self.assertEqual(self.spawned, [0, 1])
        self.assertEqual(self.events, [(phase, i) for i in (0, 1)
                                       for phase in ("setup", "inspect", "create")])
        self.assertTrue(all(c.sealed and not c.poisoned and c.outstanding == 0
                            for c in self.obs._cust))
        self.assertTrue(self.obs.reaped and not self.obs._scanning)
        with self.assertRaises(_Stop):
            self.go()  # one-shot

    def test_constructor_rejects_bad_deadline_and_parent(self):
        pairs = ((HOSTS[0], UUIDS[0]), (HOSTS[1], UUIDS[1]))
        for dl, fd in ((time.monotonic() + initial_qmp.LIMIT + 1, self.pr),
                       (time.monotonic() + 5, self.pw),
                       (time.monotonic() - 1, self.pr), (float("inf"), self.pr),
                       (time.monotonic() + 5, -1)):
            with self.assertRaises(_Stop):
                E._Experiment(self.d, pairs, dl, fd)

    def test_deadline_extended_before_factory(self):
        self.exp._deadline += 1
        self.refused(opened=False)
        self.assertIsNone(self.h)

    def test_parent_descriptor_reused_before_dispatch(self):
        def setup(i, guard):
            os.write(self.pw, b"x")
            r, w = os.pipe()
            self.addCleanup(os.close, w)
            try:
                os.dup2(r, self.pr)
            finally:
                os.close(r)
            guard()
            self.events.append(("setup", i))
        self.refused(setup=setup)
        self.assertEqual(self.spawned, [0, 1])
        self.assertEqual(self.events, [])

    def test_missing_source_during_acquire(self):
        def tweak(h, obs):
            os.unlink(os.path.join(self.d, "source-" + self.exp._ctl._run))
        self.tweak = tweak
        self.refused(opened=False)

    def test_previously_run_observer(self):
        self.tweak = lambda h, obs: setattr(obs, "_used", True)
        self.refused(opened=False)

    def test_deadline_change(self):
        self.tweak = lambda h, obs: setattr(obs, "_deadline", self.deadline - 1.0)
        self.refused(opened=False)

    def test_substituted_identity(self):
        def tweak(h, obs):
            obs._plans = obs._plans[::-1]
        self.tweak = tweak
        self.refused(opened=False)

    def test_second_handshake_failure(self):
        def tweak(h, obs):
            h.fakes[1].plan = dataclasses.replace(h.plans[1], uuid=UUIDS[0])
        self.tweak = tweak
        self.refused()
        self.assertEqual(self.h.calls, [("acquire", 0), ("acquire", 1)])
        self.assertEqual(self.events, [])
        self.assertEqual(self.spawned, [])

    def test_parent_loss_before_effect(self):
        def setup(i, guard):
            self.events.append(("setup", i))
            os.write(self.pw, b"x")
            guard()
        self.refused(setup=setup)
        self.assertNotIn(("inspect", 0), self.events)

    def test_sibling_event_before_effect(self):
        def setup(i, guard):
            self.events.append(("setup", i))
            self.h.fakes[1 - i].inject(TS._line({"event": "STOP"}))
            guard()
        self.refused(setup=setup)
        self.assertEqual(self.events, [("setup", 0)])

    def test_swallowed_reentry(self):
        def setup(i, guard):
            self.events.append(("setup", i))
            try:
                self.go()
            except _Stop:
                pass
            guard()
        self.refused(setup=setup)
        self.assertEqual(self.events, [("setup", 0)])

    def test_guard_fails_after_second_create(self):
        def create(i, run, guard):
            r = self.create(i, run, guard)
            if i == 1:
                self.h.ok = False
            return r
        self.refused(create=create)
        self.assertIn(("create", 1), self.events)


if __name__ == "__main__":
    unittest.main()
