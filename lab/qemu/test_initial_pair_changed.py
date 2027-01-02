"""Inert tests for the opt-in changed boot continuation in
initial_pair_experiment. Real ExperimentTest harness through both opens,
scans and creates; reboot primitives are mocked. No VM, ssh or live path."""

import unittest
from unittest import mock

import initial_pair_experiment as E
import initial_reboot as R
import test_initial_pair_experiment as TE

_Stop = E._Stop
NEW = (b"0123abcd-0123-4abc-8def-0123456789ad", b"0123abcd-0123-4abc-8def-0123456789ae")


class ChangedTest(unittest.TestCase):
    _close = TE.ExperimentTest._close
    files = TE.ExperimentTest.files
    spawn = TE.ExperimentTest.spawn
    factory = TE.ExperimentTest.factory
    ids = TE.ExperimentTest.ids
    setup = TE.ExperimentTest.setup
    inspect = TE.ExperimentTest.inspect
    create = TE.ExperimentTest.create
    go = TE.ExperimentTest.go

    def setUp(self):
        TE.ExperimentTest.setUp(self)
        self.calls, self.arm_boot, self.new = [], {}, list(NEW)
        self.on_reset = lambda s: None
        for name, fn in (("_once", self.once), ("_reset", self.reset),
                         ("_revalidate", lambda pl, s, until: self.calls.append(("reval", pl.host))),
                         ("_ready_preboot", self.ready), ("QUIET", 0)):
            p = mock.patch.object(R, name, fn)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(R.initial_ssh, "_ssh_prefix", lambda t: ("ssh",))
        p.start()
        self.addCleanup(p.stop)

    def side(self, s):
        return 0 if s is self.obs._sess[0] else 1

    def once(self, s, c, argv, host, uuid, req, tag, prev, diag, *, expected_boot=None):
        s.check()
        i = self.side(s)
        if req == b"reboot\n":
            boot = self.arm_boot.get(i, TE.BOOTS[i].encode("ascii"))
            if expected_boot is None or boot != expected_boot:
                self.calls.append(("refused", i))
                raise _Stop("reboot-stale")
            self.calls.append(("arm", i))
            return boot
        self.calls.append(("identify", i))
        return self.new[i]

    def reset(self, s, diag, pl, *, reset_pair=False):
        assert reset_pair is True
        self.calls.append(("reset", self.side(s)))
        self.on_reset(s)
        s.check()
        import time
        return time.monotonic()

    def ready(self, pl, s, until, diag, *, post=False):
        assert post is True
        self.calls.append(("ready", pl.host))
        s.check()

    def test_success_order(self):
        self.assertIsNone(self.go(reboot=True))
        self.assertEqual([c for c in self.calls if c[0] in ("arm", "reset", "identify")],
                         [("arm", 0), ("reset", 0), ("identify", 0),
                          ("arm", 1), ("reset", 1), ("identify", 1)])
        self.assertEqual(self.exp._changed_boots, NEW)
        with self.assertRaises(_Stop):
            self.go(reboot=True)
        self.assertIsNone(self.exp._changed_boots)

    def test_default_inert(self):
        self.assertIsNone(self.go())
        self.assertEqual(self.calls, [])

    def test_non_bool(self):
        with self.assertRaises(_Stop):
            self.go(reboot=1)
        self.assertEqual(self.calls, [])

    def test_stale_arm_sends_nothing(self):
        self.arm_boot[1] = b"e" * 32
        with self.assertRaises(_Stop):
            self.go(reboot=True)
        self.assertIn(("refused", 1), self.calls)
        self.assertNotIn(("reset", 1), self.calls)
        self.assertIsNone(getattr(self.exp, "_changed_boots", None))

    def test_replayed_changed_boot(self):
        self.new[1] = NEW[0]
        with self.assertRaises(_Stop):
            self.go(reboot=True)
        self.assertIsNone(getattr(self.exp, "_changed_boots", None))

    def test_unchanged_boot(self):
        self.new[0] = TE.BOOTS[0].encode("ascii")
        with self.assertRaises(_Stop):
            self.go(reboot=True)
        self.assertNotIn(("arm", 1), self.calls)

    def test_sibling_input_substitution_during_reset(self):
        def replace(s):
            self.obs._sess[1].inp = s.inp
        self.on_reset = replace
        with self.assertRaises(_Stop):
            self.go(reboot=True)
        self.assertNotIn(("identify", 0), self.calls)
        self.assertIsNone(self.exp._changed_boots)

    def test_sibling_interrupt_during_reset(self):
        def poke(s):
            if self.side(s) == 0:
                self.h.fakes[1].inject(b'{"event": "RESET"}\r\n')  # sibling byte refuses
                import time
                time.sleep(0.05)
        self.on_reset = poke
        with self.assertRaises(_Stop):
            self.go(reboot=True)
        self.assertNotIn(("identify", 0), self.calls)
        self.assertNotIn(("arm", 1), self.calls)
        self.assertTrue(self.exp._poisoned)


if __name__ == "__main__":
    unittest.main()
