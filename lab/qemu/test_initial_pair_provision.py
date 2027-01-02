"""Tests for initial_pair_provision through real pipe-backed Popen doubles and
the existing BlankTrial. Inert setup/inspect/create only. No ssh, VM, device,
network or live operation."""

import os
import tempfile
import time
import types
import unittest

import initial_qmp
import initial_pair_provision as P
import test_initial_blank_pair as TP
from test_initial import MADE, PRE
from test_initial_blank import Fixture

HOSTS = ("csi42", "csi43")
UUIDS = TP.UUIDS
BOOTS = TP.BOOTS


def double(i, log, side=None, **kw):
    want = "scan-v1 @RUN@ %d %s %s %s %s\n" % (
        i if side is None else side, HOSTS[0], HOSTS[1], UUIDS[i], kw.get("boot") or BOOTS[i])
    return TP.double(i, log, request=want.encode("ascii"), **kw).replace(TP.HOSTS[i], HOSTS[i])


def diagnostic(i, log):
    """Original read-only diagnostic double (expects the bare scan line)."""
    return TP.double(i, log).replace(TP.HOSTS[i], HOSTS[i])


class ProvisionTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.d = os.path.join(tmp.name, "run")
        os.mkdir(self.d, 0o700)
        self.order = os.path.join(tmp.name, "order")
        self.events = []
        self.ctl = P._PairProvision(self.d, ((HOSTS[0], UUIDS[0]), (HOSTS[1], UUIDS[1])))
        self.addCleanup(self._close)
        self.source_before_factory = None
        self.acquired = 0
        self.run_in_body = None

    def _close(self):
        try:
            os.close(self.ctl._trial._dfd)
        except OSError:
            pass

    def files(self):
        return sorted(n.split("-")[0] for n in os.listdir(self.d))

    def scans(self):
        if not os.path.exists(self.order):
            return []
        with open(self.order) as f:
            return f.read().split()

    def acquire_with(self, bodies=None, swap=False):
        def acquire(run_id):
            self.acquired += 1
            self.source_before_factory = self.files()
            self.assertEqual(run_id, self.ctl._trial.run)
            bs = [b.replace("@RUN@", self.run_in_body or run_id)
                  for b in (bodies or [double(0, self.order), double(1, self.order)])]
            fx = [Fixture(self, bs[0]), Fixture(self, bs[1])]
            deadline = time.monotonic() + 10.0
            for i, f in enumerate(fx):
                f.s.deadline = deadline
                f.plan = types.SimpleNamespace(host=HOSTS[i], uuid=UUIDS[i],
                                               port=2222 + i, dir_fd=f.dir_fd)
            self.fx = fx
            peers = tuple((f.plan, f.s, f.custody, "/fixture/id%d" % i, "/fixture/known%d" % i)
                          for i, f in enumerate(fx))
            return peers[::-1] if swap else peers
        return acquire

    def ids(self, i):
        return (UUIDS[i], HOSTS[i], BOOTS[i])

    def setup(self, i, guard):
        self.events.append(("setup", i, list(self.scans()), self.files().count("disk")))
        guard()

    def inspect(self, i, guard):
        self.events.append(("inspect", i))
        guard()
        return self.ids(i) + PRE[i][3:]

    def create(self, i, run, guard):
        self.events.append(("create", i))
        guard()
        return self.ids(i) + MADE[i][3:]

    def go(self, acquire=None, ok=lambda: True, **kw):
        a = dict(setup=self.setup, inspect=self.inspect, create=self.create)
        a.update(kw)
        self.ctl.run(acquire or self.acquire_with(), ok, **a)

    def refused(self, **kw):
        with self.assertRaises(initial_qmp._Stop):
            self.go(**kw)
        self.assertTrue(self.ctl._poisoned)
        self.assertTrue(self.ctl._trial._poisoned)
        for f in getattr(self, "fx", ()):
            self.assertTrue(f.custody.poisoned)
            self.assertIsNone(f.marker())
            self.assertEqual(f.custody.outstanding, 0)

    def test_scan_uses_run_bound_command(self):
        self.go()
        for f in self.fx:
            self.assertEqual(f.argvs[0][0][-1], "exec /root/initial-scan")

    def test_wrong_run_request_zero_setup(self):
        self.run_in_body = "f" * 32
        self.refused()
        self.assertEqual(self.scans(), [])
        self.assertEqual(self.events, [])

    def test_side_swap_request_zero_setup(self):
        bodies = [double(0, self.order, side=1), double(1, self.order)]
        self.refused(acquire=self.acquire_with(bodies))
        self.assertEqual(self.events, [])

    def test_diagnostic_guest_refuses_bound_request(self):
        self.refused(acquire=self.acquire_with([diagnostic(0, self.order), diagnostic(1, self.order)]))
        self.assertEqual(self.scans(), [])
        self.assertEqual(self.events, [])

    def test_lost_reply_after_receipt_no_retry(self):
        # Guest recorded the scan (receipt) but the reply is lost.
        bodies = [double(0, self.order, reply=""), double(1, self.order)]
        self.refused(acquire=self.acquire_with(bodies))
        self.assertEqual(self.scans(), ["0"])
        self.assertEqual(self.events, [])
        with self.assertRaises(initial_qmp._Stop):
            self.go()
        self.assertEqual(self.acquired, 1)

    def test_success_sequence(self):
        self.go()
        self.assertEqual(self.source_before_factory, ["run", "source"])
        self.assertEqual(self.scans(), ["0", "1"])
        self.assertEqual(self.events, [
            ("setup", 0, ["0", "1"], 2), ("inspect", 0), ("create", 0),
            ("setup", 1, ["0", "1"], 2), ("inspect", 1), ("create", 1),
        ])
        self.assertEqual(self.ctl._trial._disk, [self.ids(0), self.ids(1)])
        for f in self.fx:
            self.assertEqual(len(f.argvs), 1)
            self.assertEqual(f.custody.outstanding, 0)
        with self.assertRaises(initial_qmp._Stop):
            self.go()
        self.assertEqual(self.acquired, 1)

    def test_swapped_peers_zero_scans(self):
        self.refused(acquire=self.acquire_with(swap=True))
        self.assertEqual(self.scans(), [])
        self.assertEqual(self.files(), ["run", "source"])

    def test_duplicate_boot(self):
        self.refused(acquire=self.acquire_with(
            [double(0, self.order), double(1, self.order, boot=BOOTS[0])]))
        self.assertEqual(self.scans(), [])
        self.assertEqual(self.events, [])

    def test_second_scan_exit_zero_setup(self):
        self.refused(acquire=self.acquire_with(
            [double(0, self.order), double(1, self.order, code=3)]))
        self.assertEqual(self.scans(), ["0", "1"])
        self.assertEqual(self.files(), ["disk", "run", "source"])
        self.assertEqual(self.events, [])

    def test_early_sibling_bytes(self):
        self.refused(acquire=self.acquire_with(
            [double(0, self.order), double(1, self.order, extra="x\n")]))
        self.assertEqual(self.events, [])

    def test_journal_drift_between_scans(self):
        real = self.ctl._trial._dpins

        class Tamper(list):
            def append(lst, x):
                list.append(lst, x)
                os.unlink(os.path.join(self.d, x[0]))
        self.ctl._trial._dpins = Tamper(real)
        self.refused()
        self.assertEqual(self.scans(), ["0"])
        self.assertEqual(self.events, [])

    def test_custody_loss_during_setup(self):
        state = {"ok": True}

        def setup(i, guard):
            self.events.append(("setup", i))
            state["ok"] = False
            guard()
        self.refused(ok=lambda: state["ok"], setup=setup)
        self.assertEqual(self.events, [("setup", 0)])

    def test_custody_loss_on_last_create(self):
        state = {"ok": True}

        def create(i, run, guard):
            self.events.append(("create", i))
            if i == 1:
                state["ok"] = False
                guard()
            return self.ids(i) + MADE[i][3:]
        self.refused(ok=lambda: state["ok"], create=create)
        self.assertEqual(self.events[-1], ("create", 1))

    def test_swallowed_guard_failure(self):
        state = {"ok": True}

        def setup(i, guard):
            self.events.append(("setup", i))
            state["ok"] = False
            try:
                guard()
            except Exception:
                pass
            state["ok"] = True
        self.refused(ok=lambda: state["ok"], setup=setup)
        self.assertEqual(self.events, [("setup", 0)])

    def test_lost_source_prevents_acquisition(self):
        os.unlink(os.path.join(self.d, self.ctl._trial._src[0]))
        self.refused()
        self.assertEqual(self.acquired, 0)

    def test_guard_checks_journal_before_effect(self):
        def setup(i, guard):
            os.unlink(os.path.join(self.d, self.ctl._trial._dpins[1][0]))
            guard()
            self.events.append(("effect", i))
        self.refused(setup=setup)
        self.assertEqual(self.events, [])

    def test_guard_refuses_deadline_extension(self):
        def setup(i, guard):
            for f in self.fx:
                f.s.deadline += 1.0
            guard()
            self.events.append(("effect", i))
        self.refused(setup=setup)
        self.assertEqual(self.events, [])

    def test_swallowed_reentry(self):
        def setup(i, guard):
            with self.assertRaises(initial_qmp._Stop):
                self.go()
            guard()
            self.events.append(("effect", i))
        self.refused(setup=setup)
        self.assertEqual(self.acquired, 1)
        self.assertEqual(self.events, [])

    def test_peer_changed_on_last_create(self):
        def create(i, run, guard):
            if i == 1:
                self.fx[0].plan.uuid = UUIDS[1]
            guard()
            self.events.append(("create", i))
            return self.ids(i) + MADE[i][3:]
        self.refused(create=create)
        self.assertNotIn(("create", 1), self.events)

    def test_first_witness_durable_before_second_request(self):
        # The second child checks the journal itself after receiving scan.
        name = os.path.join(self.d, "disk-%s-0" % self.ctl._run)
        want = "disk-v1 %s 0 %s 2147483648\n" % (self.ctl._run, " ".join(self.ids(0)))
        check = "with open(%r) as f: good = f.read() == %r\nif not good: sys.exit(6)\n" % (name, want)
        second = double(1, self.order).replace("with open(", check + "with open(")
        self.go(acquire=self.acquire_with([double(0, self.order), second]))
        self.assertEqual(self.scans(), ["0", "1"])

    def test_deadline_expiry(self):
        def setup(i, guard):
            self.events.append(("setup", i))
            for f in self.fx:
                f.s.deadline = time.monotonic() - 1.0
            guard()
        self.refused(setup=setup)
        self.assertEqual(self.events, [("setup", 0)])

    def test_second_attempt_after_failure(self):
        self.refused(acquire=self.acquire_with(swap=True))
        with self.assertRaises(initial_qmp._Stop):
            self.go()
        self.assertEqual(self.acquired, 1)

    def test_invalid_pairs(self):
        for bad in (None, (("csi42", "u"),), (("csi42", "u"), ("csi42", "v"))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                P._PairProvision(self.d, bad)


if __name__ == "__main__":
    unittest.main()
