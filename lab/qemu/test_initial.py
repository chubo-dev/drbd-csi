"""Tempdir tests for initial.py. Run: python3 -m unittest lab/qemu/test_initial.py"""

import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import initial  # noqa: E402
from initial import RelayError, Trial  # noqa: E402

HOSTS = ("csi42", "csi43")
IDS = ("vm-a/pid-1", "vm-b/pid-2")
B = ["%d123abcd-0123-4567-89ab-0123456789ab" % k for k in range(4)]


def lid(c):
    return "%saaaaa-bbbb-cccc-dddd-eeee-ffff-gggggg" % c


def plan_for(run, hosts=HOSTS, head="agree2 "):
    return "%s%s 1 42 1 134217728 2 262056 0 %s %s %s %s %s %s 1 %s %s %s %s %s %s\n" % (
        head, run, hosts[0], B[0], B[1], lid("a"), lid("b"), lid("c"),
        hosts[1], B[2], B[3], lid("d"), lid("e"), lid("f"),
    )


VMS = ("vm-a/disk-1", "vm-b/disk-2")
PRE = [(VMS[0], HOSTS[0], B[0], lid("a"), lid("b")), (VMS[1], HOSTS[1], B[2], lid("d"), lid("e"))]
MADE = [PRE[0] + (lid("c"),), PRE[1] + (lid("f"),)]


def inspect(i):
    return PRE[i]


def create(i, run):
    return MADE[i]


INIT = (B[1], B[3])
BOUND = [MADE[0] + (INIT[0],), MADE[1] + (INIT[1],)]


def inspect_bound(i):
    return BOUND[i]


def joined(i):
    return "Joined csi42 csi43 %d\n" % i


def provisioned(d):
    t = Trial(d, HOSTS)
    t.provision(0, inspect, create)
    t.provision(1, inspect, create)
    return t


def prepared(d):
    t = provisioned(d)
    plan = t.prepare(inspect_bound)
    return t, plan


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = os.path.join(self.tmp.name, "run")
        os.mkdir(self.d, 0o700)
        os.chmod(self.d, 0o700)
        self.t, self.plan = prepared(self.d)
        self.assertEqual(self.plan, plan_for(self.t.run))
        self.log = []

    def tearDown(self):
        os.close(self.t._dfd)
        self.tmp.cleanup()

    def observe(self, i):
        self.log.append(("observe", i))
        return (VMS[i], IDS[i], INIT[i], self.plan, joined(i))

    def send(self, i, body):
        self.log.append(("send", i, body))
        return True

    def relay(self, **kw):
        a = dict(plan=self.plan, identities=IDS, observe=self.observe, send=self.send)
        a.update(kw)
        self.t.relay(a["plan"], a["identities"], a["observe"], a["send"])

    def sends(self):
        return [e for e in self.log if e[0] == "send"]

    def spent_exists(self):
        return os.path.exists(os.path.join(self.d, "spent-" + self.t.run))


class Positive(Base):
    def test_journal_and_exact_order(self):
        run = self.t.run
        self.assertRegex(run, r"\A[0-9a-f]{32}\Z")
        j = os.path.join(self.d, "run-" + run)
        self.assertEqual(os.stat(j).st_mode & 0o777, 0o600)
        with open(j) as f:
            self.assertEqual(f.read(), "trial-v1 %s csi42 csi43\n" % run)
        self.relay()
        self.assertEqual(
            self.sends(),
            [("send", 0, "initial-v1 1 " + self.plan), ("send", 1, "initial-v1 0 " + self.plan)],
        )
        # Both live before spend, before each send and after delivery.
        self.assertEqual([e for e in self.log if e[0] == "observe"], [("observe", 0), ("observe", 1)] * 4)
        s = os.path.join(self.d, "spent-" + run)
        self.assertEqual(os.stat(s).st_mode & 0o777, 0o600)
        with open(s) as f:
            self.assertEqual(f.read(), "spent-v1 %s %s %s %s" % (run, IDS[0], IDS[1], self.plan))

    def test_spent_before_first_send(self):
        seen = []

        def send(i, body):
            seen.append(self.spent_exists())
            return True

        self.relay(send=send)
        self.assertEqual(seen, [True, True])


class Adverse(Base):
    def refuses(self, spent=None, nsends=0, **kw):
        with self.assertRaises(RelayError) as cm:
            self.relay(**kw)
        self.assertNotIn(self.t.run, str(cm.exception))
        self.assertEqual(len(self.sends()), nsends)
        if spent is not None:
            self.assertEqual(self.spent_exists(), spent)
        # Spent in memory: any further call refuses with no sends.
        n = len(self.log)
        with self.assertRaises(RelayError):
            self.relay()
        self.assertEqual(len(self.log), n)

    def test_replay(self):
        self.relay()
        self.refuses(nsends=2)

    def test_bad_plans(self):
        cases = [
            lambda r: plan_for(r).replace("agree2 %s " % r, "agree1 "),  # downgrade
            lambda r: plan_for(r).replace("agree2", "agree1", 1),
            lambda r: plan_for(r, (HOSTS[1], HOSTS[0])),  # reversed tuples
            lambda r: plan_for("1" * 32 if r != "1" * 32 else "2" * 32),
            lambda r: plan_for(r.replace(r[0], "A", 1)),
            lambda r: plan_for(r).rstrip("\n"),
            lambda r: plan_for(r) + "\n",
            lambda r: plan_for(r).replace(" ", "  ", 1),
            lambda r: plan_for(r).replace(lid("f"), lid("a")),
            lambda r: plan_for(r).replace(B[3], B[0]),
            lambda r: plan_for(r).replace(B[1], "00000000-0000-0000-0000-000000000000"),
            lambda r: plan_for(r).replace(" 0 csi42", " 1 csi42"),
            lambda r: plan_for(r).replace(" 262056 ", " " + "9" * 100 + " "),  # > 512 relay
        ]
        for k, case in enumerate(cases):
            with self.subTest(case=k):
                t, _ = prepared(self.d)
                try:
                    with self.assertRaises(RelayError):
                        t.relay(case(t.run), IDS, self.observe, self.send)
                    self.assertEqual(self.sends(), [])
                    self.assertFalse(os.path.exists(os.path.join(self.d, "spent-" + t.run)))
                finally:
                    os.close(t._dfd)

    def test_identities(self):
        self.refuses(spent=False, identities=(IDS[0], IDS[0]))

    def test_not_live_before_spend(self):
        def observe(i):
            raise OSError("gone")

        self.refuses(spent=False, observe=observe)

    def test_wrong_process_identity(self):
        self.refuses(spent=False, observe=lambda i: (VMS[i], "other", INIT[i], self.plan, joined(i)))

    def test_swapped_vm(self):
        self.refuses(spent=False, observe=lambda i: (VMS[1 - i], IDS[i], INIT[i], self.plan, joined(i)))

    def test_old_observe_tuple(self):
        self.refuses(spent=False, observe=lambda i: (VMS[i], IDS[i], self.plan, joined(i)))

    def test_wrong_live_init_boot(self):
        for boot in (INIT[1], B[0], "9" + INIT[0][1:]):
            with self.subTest(boot=boot):
                self.tearDown()
                self.setUp()
                self.refuses(spent=False, observe=lambda i, b=boot: (VMS[i], IDS[i], b, self.plan, joined(i)))

    def test_invented_boot_consistent_in_plan_and_observe(self):
        fake = "9" + INIT[0][1:]
        self.plan = self.plan.replace(INIT[0], fake)
        self.refuses(spent=False, observe=lambda i: (VMS[i], IDS[i], fake if i == 0 else INIT[i], self.plan, joined(i)))

    def test_process_drift_before_second_send(self):
        n = []

        def observe(i):
            n.append(i)
            r = self.observe(i)
            return r if len(n) <= 4 else (r[0], "drifted") + r[2:]

        self.refuses(spent=True, nsends=1, observe=observe)

    def test_bound_record_tampered_between_sends(self):
        p = os.path.join(self.d, "bound-" + self.t.run)

        def send(i, body):
            self.log.append(("send", i, body))
            os.unlink(p)
            Path(p).write_text("bound-v1 " + self.plan)
            os.chmod(p, 0o600)
            return True

        self.refuses(spent=True, nsends=1, send=send)

    def test_bound_record_replaced_before_relay(self):
        p = os.path.join(self.d, "bound-" + self.t.run)
        os.unlink(p)
        Path(p).write_text("bound-v1 " + self.plan)
        os.chmod(p, 0o600)
        self.refuses(spent=False)

    def test_old_plan_fresh_run(self):
        # Well-formed for this run but not the witnessed creates.
        for old in (lid("c"), B[0]):
            with self.subTest(old=old):
                self.tearDown()
                self.setUp()
                self.plan = plan_for(self.t.run).replace(old, old.replace(old[0], "9", 1))
                self.refuses(spent=False)

    def test_pin_tampered_between_sends(self):
        p = os.path.join(self.d, "made-%s-1" % self.t.run)

        def send(i, body):
            self.log.append(("send", i, body))
            os.chmod(p, 0o640)
            return True

        self.refuses(spent=True, nsends=1, send=send)

    def test_peer_runs_other_plan(self):
        other = self.plan.replace(B[0], "a" + B[0][1:])
        self.refuses(spent=False, observe=lambda i: (VMS[i], IDS[i], INIT[i], other, joined(i)))

    def test_stale_between_deliveries(self):
        calls = []

        def observe(i):
            calls.append(i)
            if len(calls) > 4 and i == 1:
                return ("replaced", INIT[1], self.plan, joined(1))
            return self.observe(i)

        self.refuses(spent=True, nsends=1, observe=observe)

    def test_not_live_after_delivery(self):
        n = []

        def observe(i):
            n.append(i)
            if len(n) > 6:
                raise RuntimeError
            return self.observe(i)

        self.refuses(spent=True, nsends=2, observe=observe)

    def test_lost_first_ack(self):
        for result in (False, None, 1, RuntimeError):
            with self.subTest(result=result):
                self.log.clear()
                t, self.plan = prepared(self.d)

                def send(i, body, result=result):
                    self.log.append(("send", i, body))
                    if result is RuntimeError:
                        raise TimeoutError
                    return result

                try:
                    with self.assertRaises(RelayError):
                        t.relay(self.plan, IDS, self.observe, send)
                    self.assertEqual(len(self.sends()), 1)
                    with self.assertRaises(RelayError):
                        t.relay(self.plan, IDS, self.observe, self.send)
                    self.assertEqual(len(self.sends()), 1)
                finally:
                    os.close(t._dfd)

    def test_journal_changed_missing_replaced(self):
        j = os.path.join(self.d, "run-" + self.t.run)
        for mutate in (
            lambda: Path(j).write_text("x"),
            lambda: os.unlink(j),
            lambda: (os.unlink(j), Path(j).write_text("trial-v1 %s csi42 csi43\n" % self.t.run)),
            lambda: os.chmod(j, 0o644),
        ):
            with self.subTest():
                self.tearDown()
                self.setUp()
                j = os.path.join(self.d, "run-" + self.t.run)
                mutate()
                self.refuses(spent=False)

    def test_journal_changed_between_sends(self):
        j = os.path.join(self.d, "run-" + self.t.run)

        def send(i, body):
            self.log.append(("send", i, body))
            os.chmod(j, 0o640)
            return True

        self.refuses(spent=True, nsends=1, send=send)

    def test_wrong_geometry_even_if_both_reports_match(self):
        self.plan = self.plan.replace(" 262056 ", " 262057 ")
        self.refuses(spent=False)

    def test_lost_spent_record_blocks_second_send(self):
        def send(i, body):
            self.send(i, body)
            os.unlink(os.path.join(self.d, "spent-" + self.t.run))
            return True

        self.refuses(spent=False, nsends=1, send=send)

    def test_spent_record_preexisting(self):
        with open(os.path.join(self.d, "spent-" + self.t.run), "w"):
            pass
        self.refuses(nsends=0)

    def test_fsync_failure(self):
        n = []

        def bad(fd):
            n.append(fd)
            raise OSError("eio")

        with mock.patch.object(initial, "_fsync", bad):
            self.refuses(nsends=0)
        self.assertTrue(n)

    def test_fork_pid_change(self):
        with mock.patch.object(initial.os, "getpid", return_value=-1):
            self.refuses(spent=False)


class Provision(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.d = self.tmp.name
        self.t = Trial(self.d, HOSTS)
        self.calls = []

    def tearDown(self):
        os.close(self.t._dfd)
        self.tmp.cleanup()

    def create(self, i, run):
        pre = os.path.join(self.d, "pre-%s-%d" % (run, i))
        with open(pre) as f:
            self.calls.append((i, f.read(), os.stat(pre).st_mode & 0o777))
        return MADE[i]

    def dead(self, sends=None):
        """Poisoned: no further provision callbacks and no relay sends."""
        n = len(self.calls)
        for i in (0, 1):
            with self.assertRaises(RelayError):
                self.t.provision(i, inspect, self.create)
        log = []
        with self.assertRaises(RelayError):
            self.t.prepare(lambda i: log.append(i))
        with self.assertRaises(RelayError):
            self.t.relay(plan_for(self.t.run), IDS, lambda i: log.append(i), lambda i, b: log.append(b))
        self.assertEqual((len(self.calls), log), (n, []))

    def test_pre_record_at_create_and_order(self):
        self.t.provision(0, inspect, self.create)
        self.t.provision(1, inspect, self.create)
        r = self.t.run
        self.assertEqual(
            self.calls,
            [(i, "pre-v1 %s %d %s\n" % (r, i, " ".join(PRE[i])), 0o600) for i in (0, 1)],
        )
        for i in (0, 1):
            with open(os.path.join(self.d, "made-%s-%d" % (r, i))) as f:
                self.assertEqual(f.read(), "made-v1 %s %d %s\n" % (r, i, " ".join(MADE[i])))
        with self.assertRaises(RelayError):
            self.t.provision(1, inspect, self.create)  # no second create
        self.assertEqual(len(self.calls), 2)

    def test_missing_witness(self):
        with self.assertRaises(RelayError):
            self.t.provision(1, inspect, self.create)  # out of order
        self.dead()

    def test_relay_before_second_create(self):
        self.t.provision(0, inspect, self.create)
        with self.assertRaisesRegex(RelayError, "missing create witness"):
            self.t.relay(plan_for(self.t.run), IDS, None, None)
        self.dead()

    def test_bad_results(self):
        bad = [
            lambda i, r: MADE[i][:2] + (B[1],) + MADE[i][3:],  # boot changed
            lambda i, r: (VMS[1 - i],) + MADE[i][1:],  # VM swapped
            lambda i, r: MADE[i][:5] + (MADE[i][3],),  # lv duplicates vg
            lambda i, r: None,  # uncertain
            lambda i, r: list(MADE[i]),
        ]
        for k, fn in enumerate(bad):
            with self.subTest(k=k):
                self.tearDown()
                self.setUp()
                with self.assertRaises(RelayError):
                    self.t.provision(0, inspect, fn)
                self.dead()

    def test_bad_inspections(self):
        for k, pre1 in enumerate([
            (VMS[0],) + PRE[1][1:],  # duplicate VM
            PRE[1][:2] + (B[0],) + PRE[1][3:],  # duplicate boot
            PRE[1][:3] + (lid("a"), lid("e")),  # duplicate vg
            (VMS[1], HOSTS[0]) + PRE[1][2:],  # wrong host
        ]):
            with self.subTest(k=k):
                self.tearDown()
                self.setUp()
                self.t.provision(0, inspect, self.create)
                with self.assertRaises(RelayError):
                    self.t.provision(1, lambda i: pre1, self.create)
                self.assertEqual(len(self.calls), 1)  # create never called
                self.dead()

    def test_callback_raises_after_create(self):
        def create(i, run):
            self.calls.append(i)
            raise TimeoutError

        with self.assertRaises(RelayError) as cm:
            self.t.provision(0, inspect, create)
        self.assertNotIn(self.t.run, str(cm.exception))
        self.dead()

    def test_reentrancy(self):
        def create(i, run):
            self.t.relay(plan_for(run), IDS, None, None)

        with self.assertRaises(RelayError):
            self.t.provision(0, inspect, create)
        self.dead()

    def test_suppressed_reentrancy_stops_before_create(self):
        def nested(i):
            with self.assertRaises(RelayError):
                self.t.provision(i, inspect, self.create)
            return inspect(i)

        with self.assertRaises(RelayError):
            self.t.provision(0, nested, self.create)
        self.assertEqual(self.calls, [])
        self.dead()

    def test_pre_record_tampered_during_create(self):
        def create(i, run):
            os.unlink(os.path.join(self.d, "pre-%s-0" % run))
            return MADE[i]

        with self.assertRaises(RelayError):
            self.t.provision(0, inspect, create)
        self.dead()

    def test_fsync_failure(self):
        with mock.patch.object(initial, "_fsync", mock.Mock(side_effect=OSError)):
            with self.assertRaises(RelayError):
                self.t.provision(0, inspect, self.create)
        self.assertEqual(self.calls, [])
        self.dead()


class Prepare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.chmod(self.tmp.name, 0o700)
        self.d = self.tmp.name
        self.t = provisioned(self.d)
        self.log = []

    def tearDown(self):
        os.close(self.t._dfd)
        self.tmp.cleanup()

    def bound_path(self):
        return os.path.join(self.d, "bound-" + self.t.run)

    def dead(self):
        """Poisoned: no callbacks, no record, no sends."""
        log = []
        with self.assertRaises(RelayError):
            self.t.prepare(lambda i: log.append(i) or BOUND[i])
        with self.assertRaises(RelayError):
            self.t.relay(
                plan_for(self.t.run), IDS,
                lambda i: log.append(i) or (VMS[i], IDS[i], INIT[i], plan_for(self.t.run), joined(i)),
                lambda i, b: log.append(b) or True,
            )
        self.assertEqual(log, [])

    def refuses(self, fn, record=None):
        with self.assertRaises(RelayError) as cm:
            self.t.prepare(fn)
        self.assertNotIn(self.t.run, str(cm.exception))
        if record is not None:
            self.assertEqual(os.path.exists(self.bound_path()), record)
        self.dead()

    def test_full_two_node_flow(self):
        calls = []

        def ib(i):
            calls.append(i)
            return BOUND[i]

        plan = self.t.prepare(ib)
        self.assertEqual(calls, [0, 1, 0, 1])  # witness, then reinspect after sync
        self.assertEqual(plan, plan_for(self.t.run))
        self.assertTrue(plan.endswith("\n"))
        self.assertEqual(os.stat(self.bound_path()).st_mode & 0o777, 0o600)
        self.assertEqual(Path(self.bound_path()).read_text(), "bound-v1 " + plan)
        sends = []
        self.t.relay(
            plan, IDS,
            lambda i: (VMS[i], IDS[i], INIT[i], plan, joined(i)),
            lambda i, b: sends.append((i, b)) or True,
        )
        self.assertEqual(sends, [(0, "initial-v1 1 " + plan), (1, "initial-v1 0 " + plan)])

    def test_relay_without_prepare(self):
        log = []
        with self.assertRaisesRegex(RelayError, "missing binding witness"):
            self.t.relay(plan_for(self.t.run), IDS, lambda i: log.append(i), lambda i, b: log.append(b))
        self.assertEqual(log, [])
        self.dead()

    def test_prepare_before_second_create(self):
        tmp = tempfile.TemporaryDirectory()
        try:
            os.chmod(tmp.name, 0o700)
            t = Trial(tmp.name, HOSTS)
            t.provision(0, inspect, create)
            log = []
            with self.assertRaises(RelayError):
                t.prepare(lambda i: log.append(i))
            self.assertEqual(log, [])
            with self.assertRaises(RelayError):
                t.provision(1, inspect, create)
            os.close(t._dfd)
        finally:
            tmp.cleanup()

    def test_repeated_prepare_poisons(self):
        plan = self.t.prepare(inspect_bound)
        with self.assertRaises(RelayError):
            self.t.prepare(inspect_bound)
        log = []
        with self.assertRaises(RelayError):
            self.t.relay(plan, IDS, lambda i: log.append(i), lambda i, b: log.append(b))
        self.assertEqual(log, [])

    def test_bad_bindings(self):
        other = "9" + INIT[0][1:]
        cases = [
            lambda i: None,
            lambda i: list(BOUND[i]),
            lambda i: BOUND[i][:6],  # missing init boot
            lambda i: MADE[i],
            lambda i: BOUND[i] + ("x",),
            lambda i: (VMS[1 - i],) + BOUND[i][1:],  # foreign VM
            lambda i: BOUND[i][:5] + (lid("z"),) + BOUND[i][6:],  # wrong LV
            lambda i: BOUND[i][:2] + (B[1],) + BOUND[i][3:],  # create boot substituted
            lambda i: BOUND[i][:6] + (BOUND[i][2],),  # init boot reuses create boot
            lambda i: BOUND[i][:6] + (INIT[0],),  # same init boot on both
            lambda i: BOUND[i][:6] + (B[2 - 2 * i],),  # init boot reuses peer create boot
            lambda i: BOUND[i][:6] + ("00000000-0000-0000-0000-000000000000",),
            lambda i: BOUND[i][:6] + (other.upper(),),
        ]
        for k, fn in enumerate(cases):
            with self.subTest(k=k):
                self.tearDown()
                self.setUp()
                self.refuses(fn, record=False)

    def test_binding_changes_on_reinspection(self):
        n = []

        def ib(i):
            n.append(i)
            b = BOUND[i]
            return b if len(n) <= 3 else b[:6] + ("9" + INIT[i][1:],)

        self.refuses(ib, record=True)

    def test_binding_vanishes_on_reinspection(self):
        n = []

        def ib(i):
            n.append(i)
            if len(n) > 2:
                raise OSError("gone")
            return BOUND[i]

        self.refuses(ib, record=True)

    def test_reader_exception(self):
        for exc in (OSError, TimeoutError, ValueError, KeyError):
            with self.subTest(exc=exc):
                self.tearDown()
                self.setUp()

                def ib(i, exc=exc):
                    raise exc("x")

                self.refuses(ib, record=False)

    def test_reentry(self):
        def ib(i):
            self.t.prepare(inspect_bound)
            return BOUND[i]

        self.refuses(ib, record=False)

    def test_suppressed_reentry(self):
        def ib(i):
            try:
                self.t.relay(plan_for(self.t.run), IDS, None, None)
            except RelayError:
                pass
            return BOUND[i]

        self.refuses(ib, record=False)

    def test_journal_changed_during_inspection(self):
        def ib(i):
            os.chmod(os.path.join(self.d, "made-%s-0" % self.t.run), 0o644)
            return BOUND[i]

        self.refuses(ib, record=False)

    def test_bound_record_replaced_during_reinspection(self):
        n = []

        def ib(i):
            n.append(i)
            if len(n) == 3:
                p = self.bound_path()
                body = Path(p).read_text()
                os.unlink(p)
                Path(p).write_text(body)
                os.chmod(p, 0o600)
            return BOUND[i]

        self.refuses(ib)

    def test_bound_record_preexisting(self):
        Path(self.bound_path()).write_text("")
        self.refuses(inspect_bound)

    def test_fsync_failure(self):
        with mock.patch.object(initial, "_fsync", mock.Mock(side_effect=OSError)):
            self.refuses(inspect_bound)

    def test_fork_pid_change(self):
        with mock.patch.object(initial.os, "getpid", return_value=-1):
            self.refuses(inspect_bound, record=False)

    def test_restore_everything_still_dead(self):
        def ib(i):
            raise OSError

        self.refuses(ib, record=False)
        # Callers restore consistent bindings and a forged record: still refused.
        Path(self.bound_path()).write_text("bound-v1 " + plan_for(self.t.run))
        os.chmod(self.bound_path(), 0o600)
        self.dead()


class Construction(unittest.TestCase):
    def test_directory_and_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, "d")
            os.mkdir(d, 0o755)
            os.chmod(d, 0o755)
            with self.assertRaises(RelayError):
                Trial(d, HOSTS)
            os.chmod(d, 0o700)
            link = os.path.join(tmp, "l")
            os.symlink(d, link)
            with self.assertRaises(RelayError):
                Trial(link, HOSTS)
            for h in [("csi42", "csi42"), ("csi42",), ["csi42", "csi43"], ("x1", "csi43")]:
                with self.assertRaises(RelayError):
                    Trial(d, h)
            with mock.patch.object(initial.secrets, "token_hex", return_value="ab" * 16):
                t = Trial(d, HOSTS)
                os.close(t._dfd)
                with self.assertRaises(RelayError):
                    Trial(d, HOSTS)
            with mock.patch.object(initial.secrets, "token_hex", return_value="0" * 32):
                with self.assertRaises(RelayError):
                    Trial(d, HOSTS)

    def test_concurrent_reuse(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            t, plan = prepared(tmp)
            sends, errs = [], []
            gate = threading.Barrier(8)

            def obs(i):
                return (VMS[i], IDS[i], INIT[i], plan, joined(i))

            def go():
                gate.wait()
                try:
                    t.relay(plan, IDS, obs, lambda i, b: sends.append(i) or True)
                except RelayError:
                    errs.append(1)

            th = [threading.Thread(target=go) for _ in range(8)]
            for x in th:
                x.start()
            for x in th:
                x.join()
            os.close(t._dfd)
            self.assertEqual(sorted(sends), [0, 1])
            self.assertEqual(len(errs), 7)


DISK = [PRE[0][:3], PRE[1][:3]]


def blank_line(i):
    return "blank-v1 %s 2147483648\n" % HOSTS[i]


class Blank(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = os.path.join(self.tmp.name, "run")
        os.mkdir(self.d, 0o700)
        os.chmod(self.d, 0o700)
        self.t = initial.BlankTrial(self.d, HOSTS)
        self.log = []
        self.disk = list(DISK)

    def tearDown(self):
        os.close(self.t._dfd)
        self.tmp.cleanup()

    def inspect_disk(self, i):
        self.log.append(("disk", i))
        return self.disk[i]

    def scan(self, i):
        self.log.append(("scan", i))
        return blank_line(i)

    def setup(self, i):
        self.log.append(("setup", i))

    def inspect(self, i):
        self.log.append(("inspect", i))
        return PRE[i]

    def create(self, i, run):
        self.log.append(("create", i))
        return MADE[i]

    def go(self, **kw):
        a = dict(inspect_disk=self.inspect_disk, scan=self.scan, setup=self.setup,
                 inspect=self.inspect, create=self.create)
        a.update(kw)
        self.t.provision_blank(**a)

    def calls(self, kind=None):
        return [e for e in self.log if e[0] != "disk" and (kind is None or e[0] == kind)]

    def assertPoisoned(self):
        with self.assertRaises(RelayError):
            self.t.prepare(inspect_bound)

    def files(self):
        return sorted(n.split("-")[0] for n in os.listdir(self.d))

    def test_source_record(self):
        with open(os.path.join(self.d, "source-" + self.t.run)) as f:
            self.assertEqual(f.read(), "source-v1 %s 0 csi42 csi43\n" % self.t.run)

    def test_full_order_through_prepare(self):
        self.go()
        self.assertEqual(self.calls(), [
            ("scan", 0), ("scan", 1), ("setup", 0), ("inspect", 0), ("create", 0),
            ("setup", 1), ("inspect", 1), ("create", 1),
        ])
        plan = self.t.prepare(inspect_bound)
        self.assertEqual(plan, plan_for(self.t.run))
        self.assertEqual(self.files(), ["bound", "disk", "disk", "made", "made", "pre", "pre", "run", "source"])
        with self.assertRaises(RelayError):
            self.t.provision_blank(self.inspect_disk, self.scan, self.setup, self.inspect, self.create)

    def test_late_second_scan_failure_zero_setup(self):
        def scan(i):
            self.log.append(("scan", i))
            if i == 1:
                raise OSError("nonzero")
            return blank_line(i)
        with self.assertRaises(RelayError) as cm:
            self.go(scan=scan)
        self.assertNotIn("nonzero", str(cm.exception))
        self.assertEqual(self.calls("setup"), [])
        self.assertPoisoned()

    def test_malformed_scan(self):
        for bad in ("blank-v1 csi43 2147483648\n", "blank-v1 csi42 2147483648", b"x", None):
            with self.subTest(bad=bad):
                self.tearDown(); self.setUp()
                with self.assertRaises(RelayError):
                    self.go(scan=lambda i, bad=bad: bad)
                self.assertEqual(self.calls("setup"), [])

    def test_forged_boot_and_duplicates(self):
        for d in ([(VMS[0], HOSTS[0], "0" * 8 + "-0000-0000-0000-" + "0" * 12), DISK[1]],
                  [DISK[0], (VMS[0], HOSTS[1], B[2])],
                  [DISK[0], (VMS[1], HOSTS[1], B[0])],
                  [DISK[1], DISK[0]]):
            with self.subTest(d=d):
                self.tearDown(); self.setUp()
                self.disk = d
                with self.assertRaises(RelayError):
                    self.go()
                self.assertEqual(self.calls(), [])

    def test_identity_swap_after_scan(self):
        def scan(i):
            if i == 1:
                self.disk[0] = (VMS[0], HOSTS[0], B[1])
            return blank_line(i)
        with self.assertRaises(RelayError):
            self.go(scan=scan)
        self.assertEqual(self.calls("setup"), [])

    def test_identity_drift_during_create(self):
        def create(i, run):
            self.disk[1] = (VMS[1], HOSTS[1], B[3])
            return MADE[i]
        with self.assertRaises(RelayError):
            self.go(create=create)
        self.assertEqual(self.calls("setup"), [("setup", 0)])
        self.assertPoisoned()

    def test_changed_source_pin(self):
        def setup(i):
            p = os.path.join(self.d, "source-" + self.t.run)
            os.unlink(p)
            with open(p, "w") as f:
                f.write("source-v1 %s 0 csi42 csi43\n" % self.t.run)
            os.chmod(p, 0o600)
        with self.assertRaises(RelayError):
            self.go(setup=setup)
        self.assertEqual(self.calls("inspect"), [])

    def test_changed_witness_pin(self):
        def setup(i):
            os.chmod(os.path.join(self.d, "disk-%s-1" % self.t.run), 0o644)
        with self.assertRaises(RelayError):
            self.go(setup=setup)
        self.assertEqual(self.calls("inspect"), [])
        self.assertPoisoned()

    def test_failed_setup(self):
        for bad in (True, OSError("secret")):
            with self.subTest(bad=bad):
                self.tearDown(); self.setUp()
                def setup(i, bad=bad):
                    if isinstance(bad, Exception):
                        raise bad
                    return bad
                with self.assertRaises(RelayError) as cm:
                    self.go(setup=setup)
                self.assertNotIn("secret", str(cm.exception))
                self.assertEqual(self.calls("inspect"), [])
                self.assertPoisoned()

    def test_failed_create(self):
        def create(i, run):
            if i == 1:
                raise OSError("secret")
            return MADE[i]
        with self.assertRaises(RelayError):
            self.go(create=create)
        self.assertEqual(self.calls("setup"), [("setup", 0), ("setup", 1)])
        self.assertPoisoned()

    def test_create_wrong_disk(self):
        with self.assertRaises(RelayError):
            self.go(create=lambda i, run: MADE[1 - i])
        self.assertPoisoned()

    def test_reentry(self):
        for name in ("provision_blank", "prepare", "provision", "relay"):
            with self.subTest(name=name):
                self.tearDown(); self.setUp()
                def scan(i, name=name):
                    self.log.append(("scan", i))
                    with self.assertRaises(RelayError):
                        if name == "provision_blank":
                            self.go()
                        elif name == "prepare":
                            self.t.prepare(inspect_bound)
                        elif name == "provision":
                            self.t.provision(0, inspect, create)
                        else:
                            self.t.relay("x", IDS, None, None)
                    return blank_line(i)
                with self.assertRaises(RelayError):
                    self.go(scan=scan)
                self.assertEqual(self.calls("scan"), [("scan", 0)])
                self.assertEqual(self.calls("setup"), [])

    def test_old_api_refused(self):
        sent = []
        with self.assertRaises(RelayError):
            self.t.provision(0, inspect, create)
        with self.assertRaises(RelayError):
            self.go()
        self.assertEqual(self.calls(), [])
        self.tearDown(); self.setUp()
        self.go()
        with self.assertRaises(RelayError):
            self.t.relay(plan_for(self.t.run), IDS, lambda i: None, lambda i, b: sent.append(b))
        self.assertEqual(sent, [])
        self.assertPoisoned()

    def test_base_methods_cannot_dispatch(self):
        with self.assertRaises(RelayError):
            Trial.provision(self.t, 0, self.inspect, self.create)
        self.assertEqual(self.log, [])
        self.tearDown()
        self.setUp()
        self.go()
        plan = self.t.prepare(inspect_bound)
        sent = []

        def observe(i):
            return VMS[i], IDS[i], INIT[i], plan, joined(i)

        with self.assertRaises(RelayError):
            Trial.relay(self.t, plan, IDS, observe, lambda i, b: sent.append(i) or True)
        self.assertEqual(sent, [])

    def test_callback_relay_errors_are_redacted(self):
        def fail(i):
            raise RelayError("canary")

        with self.assertRaises(RelayError) as cm:
            self.go(scan=fail)
        self.assertNotIn("canary", str(cm.exception))
        self.tearDown()
        self.setUp()
        self.go()
        with self.assertRaises(RelayError) as cm:
            self.t.prepare(fail)
        self.assertNotIn("canary", str(cm.exception))
        self.assertPoisoned()

    def test_prepare_without_blank(self):
        self.assertPoisoned()
        with self.assertRaises(RelayError):
            self.go()
        self.assertEqual(self.calls(), [])

    def test_ordinary_trial_has_no_blank_api(self):
        t = Trial(self.d, HOSTS)
        try:
            self.assertFalse(hasattr(t, "provision_blank"))
            self.assertFalse(any(n.startswith("source-" + t.run) for n in os.listdir(self.d)))
        finally:
            os.close(t._dfd)


class BlankPreflight(unittest.TestCase):
    # Reuse Blank's fixtures without re-running its tests.
    tearDown = Blank.tearDown
    inspect_disk, scan, setup, inspect, create = (
        Blank.inspect_disk, Blank.scan, Blank.setup, Blank.inspect, Blank.create)
    go, assertPoisoned = Blank.go, Blank.assertPoisoned

    def setUp(self):
        Blank.setUp(self)
        self.go()
        self.plan = self.t.prepare(inspect_bound)
        self.bound = list(BOUND)
        self.log = []
        self.before = self.snapshot()

    def snapshot(self):
        out = {}
        for n in sorted(os.listdir(self.d)):
            p = os.path.join(self.d, n)
            st = os.lstat(p)
            with open(p) as f:
                out[n] = (st.st_ino, st.st_ctime_ns, f.read())
        return out

    def ib(self, i):
        self.log.append(("bound", i))
        return self.bound[i]

    def probe(self, i, env):
        self.log.append(("probe", i, dict(env)))
        return True

    def env(self, i):
        b = BOUND[i]
        return {
            "DRBD_CSI_BLANK_PAIR": "YES", "DRBD_CSI_HOSTNAME": b[1], "DRBD_CSI_VG_UUID": b[3],
            "DRBD_CSI_POOL_UUID": b[4], "DRBD_CSI_LV_UUID": b[5], "DRBD_CSI_LEFT": HOSTS[0],
            "DRBD_CSI_RIGHT": HOSTS[1], "DRBD_CSI_RUN": self.t.run, "DRBD_CSI_PLAN": self.plan,
        }

    def probes(self):
        return [e[1] for e in self.log if e[0] == "probe"]

    def refused(self, plan=None, ib=None, probe=None):
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan if plan is None else plan, ib or self.ib, probe or self.probe)
        n = len(self.probes())
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, self.probe)
        self.assertEqual(len(self.probes()), n, "retry must not probe")
        self.assertEqual(self.snapshot(), self.before)

    def test_exact_inputs_and_order(self):
        self.assertIsNone(self.t.preflight_lvs(self.plan, self.ib, self.probe))
        b = [("bound", 0), ("bound", 1)]
        kinds = [e[:2] for e in self.log]
        self.assertEqual(kinds, b + [("probe", 0)] + b + [("probe", 1)] + b)
        envs = [e[2] for e in self.log if e[0] == "probe"]
        self.assertEqual(envs, [self.env(0), self.env(1)])
        self.assertTrue(all(len(e) == 9 for e in envs))
        self.assertEqual(self.snapshot(), self.before)
        self.refused()  # repeated call

    def test_fresh_env_per_probe(self):
        seen = []

        def probe(i, env):
            seen.append(env)
            env["DRBD_CSI_PLAN"] = "tampered\n"
            return True

        self.t.preflight_lvs(self.plan, self.ib, probe)
        self.assertIsNot(seen[0], seen[1])
        self.assertEqual(seen[1]["DRBD_CSI_RUN"], self.t.run)

    def test_plan_must_be_exact(self):
        other = self.plan.replace(lid("f"), lid("g"))
        self.assertNotEqual(other, self.plan)
        self.refused(plan=other)
        self.assertEqual(self.probes(), [])

    def test_malformed_plans(self):
        for transform in (lambda p: p.rstrip("\n"), lambda p: p + "\n", str.encode, lambda p: None):
            self.tearDown()
            self.setUp()
            bad = transform(self.plan)
            if bad is None:
                with self.assertRaises(RelayError):
                    self.t.preflight_lvs(None, self.ib, self.probe)
                self.refused()
            else:
                self.refused(plan=bad)
            self.assertEqual(self.probes(), [])

    def test_swapped_participants(self):
        swapped = plan_for(self.t.run, hosts=(HOSTS[1], HOSTS[0]))
        self.refused(plan=swapped)
        self.assertEqual(self.probes(), [])

    def test_before_prepare_refuses(self):
        self.tearDown()
        Blank.setUp(self)
        self.go()
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, inspect_bound, self.probe)
        self.assertPoisoned()

    def test_binding_drift_each_participant_and_point(self):
        for who in range(2):
            for after in range(3):  # before, between, after the two probes
                self.tearDown()
                self.setUp()
                count = [0]

                def ib(i, who=who, after=after):
                    self.log.append(("bound", i))
                    if i == who:
                        count[0] += 1
                    if i == who and count[0] > after:
                        b = list(BOUND[i])
                        b[6] = B[0] if i else B[2]
                        return tuple(b)
                    return BOUND[i]

                self.refused(ib=ib)
                self.assertEqual(self.probes(), list(range(after)))

    def test_journal_drift(self):
        def probe(i, env):
            self.log.append(("probe", i, env))
            p = os.path.join(self.d, "bound-" + self.t.run)
            body = Path(p).read_text()
            os.unlink(p)
            with open(p, "w") as f:
                f.write(body)
            os.chmod(p, 0o600)
            return True

        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, probe)
        self.assertEqual(self.probes(), [0])
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, self.probe)
        self.assertEqual(self.probes(), [0])

    def test_reply_failures(self):
        for at in range(2):
            for reply in (False, None, 1, "True", (True,), Exception("canary"), RelayError("canary")):
                self.tearDown()
                self.setUp()

                def probe(i, env, at=at, reply=reply):
                    self.log.append(("probe", i, env))
                    if i < at:
                        return True
                    if isinstance(reply, BaseException):
                        raise reply
                    return reply

                with self.assertRaises(RelayError) as cm:
                    self.t.preflight_lvs(self.plan, self.ib, probe)
                self.assertNotIn("canary", str(cm.exception))
                self.assertEqual(self.probes(), list(range(at + 1)))
                self.refused()
                self.assertEqual(self.probes(), list(range(at + 1)))

    def test_bound_callback_error(self):
        def ib(i):
            raise OSError("canary")

        self.refused(ib=ib)
        self.assertEqual(self.probes(), [])

    def test_concurrent_probe_refused_without_disrupting_owner(self):
        refused = []

        def concurrent():
            try:
                self.t.preflight_lvs(self.plan, self.ib, self.probe)
            except RelayError:
                refused.append(True)

        def probe(i, env):
            if i == 0:
                thread = threading.Thread(target=concurrent)
                thread.start()
                thread.join(5)
                self.assertFalse(thread.is_alive())
            return self.probe(i, env)

        self.t.preflight_lvs(self.plan, self.ib, probe)
        self.assertEqual(refused, [True])
        self.assertEqual(self.probes(), [0, 1])

    def test_swallowed_reentry_poisons(self):
        def probe(i, env):
            self.log.append(("probe", i, env))
            try:
                self.t.preflight_lvs(self.plan, self.ib, self.probe)
            except RelayError:
                pass
            return True

        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, probe)
        self.assertEqual(self.probes(), [0])
        self.refused()

    def test_relay_still_refused(self):
        self.t.preflight_lvs(self.plan, self.ib, self.probe)
        with self.assertRaises(RelayError):
            self.t.relay(self.plan, IDS, lambda *a: None, lambda *a: None)


PROCS = ("vm-a/pid-11", "vm-b/pid-12")


class BlankStart(unittest.TestCase):
    tearDown = Blank.tearDown
    inspect_disk, scan, setup, inspect, create = (
        Blank.inspect_disk, Blank.scan, Blank.setup, Blank.inspect, Blank.create)
    go, assertPoisoned = Blank.go, Blank.assertPoisoned
    snapshot, ib, probe = BlankPreflight.snapshot, BlankPreflight.ib, BlankPreflight.probe

    def setUp(self, preflight=True):
        Blank.setUp(self)
        self.go()
        self.plan = self.t.prepare(inspect_bound)
        self.bound = list(BOUND)
        self.log = []
        if preflight:
            self.t.preflight_lvs(self.plan, self.ib, self.probe)
        self.log = []
        self.procs = list(PROCS)
        self.started = []
        self.before = self.snapshot()

    def argv(self, i):
        b = BOUND[i]
        return ("guest_inventory", "init-pair-agree", "--run", self.t.run,
                b[3], b[4], b[1], HOSTS[0], HOSTS[1])

    def launch(self, i, argv):
        self.log.append(("launch", i, argv))
        self.assertIn("starting-" + self.t.run, os.listdir(self.d), "journal before launch")
        self.started.append(i)
        return self.procs[i]

    def observe(self, i):
        self.log.append(("observe", i))
        return (MADE[i][0], self.procs[i], INIT[i], self.plan, "Ready csi42 csi43 %d\n" % i)

    def launches(self):
        return [e[1] for e in self.log if e[0] == "launch"]

    def start(self, plan=..., ib=None, launch=None, observe=None):
        return self.t.start_ready(self.plan if plan is ... else plan, ib or self.ib,
                                  launch or self.launch, observe or self.observe)

    def refused(self, **kw):
        with self.assertRaises(RelayError) as cm:
            self.start(**kw)
        self.assertNotIn("canary", str(cm.exception))
        self.assertNotIn(self.t.run, str(cm.exception))
        n = len(self.launches())
        with self.assertRaises(RelayError):
            self.start()
        self.assertEqual(len(self.launches()), n, "retry must not launch")
        self.assertPoisoned()
        with self.assertRaises(RelayError):
            self.t.relay(self.plan, PROCS, self.observe, lambda *a: True)
        self.assertEqual(len(self.launches()), n)

    def test_exact_args_order_and_journal(self):
        self.assertIsNone(self.start())
        self.assertEqual(self.launches(), [0, 1])
        self.assertEqual([e[2] for e in self.log if e[0] == "launch"], [self.argv(0), self.argv(1)])
        kinds = [e[:2] for e in self.log]
        b = [("bound", 0), ("bound", 1)]
        o0, o1 = ("observe", 0), ("observe", 1)
        self.assertEqual(kinds, b + b + [("launch", 0)] + b + [o0] + b + [o0, ("launch", 1)]
                         + b + [o0, o1] + b + [o0, o1])
        after = self.snapshot()
        name = "starting-" + self.t.run
        self.assertEqual(set(after) - set(self.before), {name})
        self.assertEqual(after[name][2], "starting-v1 %s %s" % (self.t.run, self.plan))
        self.assertEqual(self.t._ready, PROCS)
        self.assertNotIn(self.t.run, repr(self.t._ready))
        # Once only; relay remains refused even after success.
        with self.assertRaises(RelayError):
            self.start()
        with self.assertRaises(RelayError):
            self.t.relay(self.plan, PROCS, self.observe, lambda *a: True)
        self.assertEqual(self.launches(), [0, 1])

    def test_requires_preflight(self):
        self.tearDown()
        self.setUp(preflight=False)
        self.refused()
        self.assertEqual(self.launches(), [])
        self.assertNotIn("starting-" + self.t.run, os.listdir(self.d))

    def test_failed_preflight_never_enables_start(self):
        self.tearDown()
        self.setUp(preflight=False)
        with self.assertRaises(RelayError):
            self.t.preflight_lvs(self.plan, self.ib, lambda i, env: False)
        self.refused()
        self.assertEqual(self.launches(), [])

    def test_alternate_plans(self):
        for alter in (
            lambda p: p.replace(lid("f"), lid("g")),
            lambda p: p.rstrip("\n"),
            lambda p: plan_for(self.t.run, hosts=(HOSTS[1], HOSTS[0])),
            str.encode,
            lambda p: None,
            type("S", (str,), {}),
        ):
            self.tearDown()
            self.setUp()
            self.refused(plan=alter(self.plan))
            self.assertEqual(self.launches(), [])
            self.assertEqual(self.snapshot(), self.before)

    def test_starting_record_collision_and_fsync_failure(self):
        Path(self.d, "starting-" + self.t.run).write_text("x")
        os.chmod(os.path.join(self.d, "starting-" + self.t.run), 0o600)
        self.refused()
        self.assertEqual(self.launches(), [])
        self.tearDown()
        self.setUp()
        with mock.patch.object(initial, "_fsync", side_effect=OSError("canary")):
            with self.assertRaises(RelayError):
                self.start()
        self.refused()
        self.assertEqual(self.launches(), [])

    def test_binding_drift_each_node_and_point(self):
        for who in range(2):
            for after in range(6):  # 6 inspections per node; 1st is pre-journal
                self.tearDown()
                self.setUp()
                count = [0]

                def ib(i, who=who, after=after):
                    self.log.append(("bound", i))
                    if i == who:
                        count[0] += 1
                    if i == who and count[0] > after:
                        b = list(BOUND[i])
                        b[6] = B[0] if i else B[2]  # stale boot
                        return tuple(b)
                    return BOUND[i]

                self.refused(ib=ib)
                self.assertEqual(self.launches(), list(range(after // 2)))

    def test_launch_failures_stop(self):
        for at in range(2):
            for reply in (None, 1, "", "bad ident", "x" * 257, PROCS[0] if at else None,
                          type("S", (str,), {})("vm/pid"), Exception("canary"),
                          RelayError("canary"), KeyboardInterrupt):
                self.tearDown()
                self.setUp()

                def launch(i, argv, at=at, reply=reply):
                    self.log.append(("launch", i, argv))
                    if i < at:
                        return self.procs[i]
                    if isinstance(reply, type) or isinstance(reply, BaseException):
                        raise reply
                    return reply

                if reply is KeyboardInterrupt:
                    with self.assertRaises(KeyboardInterrupt):
                        self.start(launch=launch)
                    self.assertPoisoned()
                    with self.assertRaises(RelayError):
                        self.start()
                else:
                    self.refused(launch=launch)
                self.assertEqual(self.launches(), list(range(at + 1)))
                self.assertIsNone(self.t._ready)

    def test_observe_mismatches(self):
        class Eq(str):
            def __eq__(self, o):
                return True
            __hash__ = str.__hash__

        def variants(i):
            good = list(self.observe.__func__(self, i))
            out = []
            for k, v in ((0, "vm-z"), (1, "vm-a/pid-99"), (2, B[0] if i else B[2]),
                         (3, plan_for(self.t.run).replace(lid("f"), lid("g"))),
                         (4, "Ready csi42 csi43 %d\n" % (1 - i)), (4, "Joined csi42 csi43 %d\n" % i),
                         (4, Eq("x")), (1, Eq(good[1]))):
                g = list(good)
                g[k] = v
                out.append(tuple(g))
            out += [tuple(good) + ("extra",), tuple(good[:4]), list(good), None, Exception("canary")]
            return out

        for who in range(2):
            for idx in range(len(variants(who))):
                for after in range(4 - 2 * who):  # node 0 observed 4 times, node 1 twice
                    self.tearDown()
                    self.setUp()
                    count = [0]

                    def observe(i, who=who, idx=idx, after=after):
                        self.log.append(("observe", i))
                        if i == who:
                            count[0] += 1
                            if count[0] > after:
                                bad = variants(i)[idx]
                                if isinstance(bad, BaseException):
                                    raise bad
                                return bad
                        return self.observe.__func__(self, i)

                    self.refused(observe=observe)
                    n = self.launches()
                    self.assertEqual(n, list(range(len(n))))
                    if who == 0:
                        # node 0 rechecked before any peer launch
                        self.assertLessEqual(len(n), 1 if after < 2 else 2)
                    self.assertIsNone(self.t._ready)

    def test_journal_drift_during_launch(self):
        for victim in ("bound-", "source-", "starting-"):
            self.tearDown()
            self.setUp()

            def launch(i, argv, victim=victim):
                self.log.append(("launch", i, argv))
                p = os.path.join(self.d, victim + self.t.run)
                body = Path(p).read_text()
                os.unlink(p)
                with open(p, "w") as f:
                    f.write(body)
                os.chmod(p, 0o600)
                return self.procs[i]

            self.refused(launch=launch)
            self.assertEqual(self.launches(), [0])

    def test_process_change(self):
        real = os.getpid()

        def launch(i, argv):
            self.log.append(("launch", i, argv))
            return self.procs[i]

        with mock.patch.object(initial.os, "getpid", side_effect=lambda: real + 1):
            with self.assertRaises(RelayError):
                self.start(launch=launch)
        self.assertEqual(self.launches(), [])

    def test_swallowed_reentry_poisons(self):
        def launch(i, argv):
            self.log.append(("launch", i, argv))
            try:
                self.start()
            except RelayError:
                pass
            return self.procs[i]

        self.refused(launch=launch)
        self.assertEqual(self.launches(), [0])

    def test_concurrent_start_refused_without_disrupting_owner(self):
        refused = []

        def concurrent():
            try:
                self.start()
            except RelayError:
                refused.append(True)

        def launch(i, argv):
            if i == 0:
                thread = threading.Thread(target=concurrent)
                thread.start()
                thread.join(5)
                self.assertFalse(thread.is_alive())
            return self.launch(i, argv)

        self.start(launch=launch)
        self.assertEqual(refused, [True])
        self.assertEqual(self.launches(), [0, 1])


PIDS = ((4242, 987654), (4243, 987700))


class BlankObserved(unittest.TestCase):
    """start_observed over the real BlankTrial with scripted callbacks."""

    tearDown = Blank.tearDown
    inspect_disk, scan, setup, inspect, create = (
        Blank.inspect_disk, Blank.scan, Blank.setup, Blank.inspect, Blank.create)
    go, assertPoisoned = Blank.go, Blank.assertPoisoned
    snapshot, ib, probe = BlankPreflight.snapshot, BlankPreflight.ib, BlankPreflight.probe
    argv, launches, refused = BlankStart.argv, BlankStart.launches, BlankStart.refused
    observe = BlankStart.observe  # used by refused() for the relay refusal only

    def setUp(self, preflight=True):
        BlankStart.setUp(self, preflight)
        self.pids = list(PIDS)
        self.probes = {}  # node -> list of scripted probe results, else live

    def oib(self, i, phase):
        self.log.append(("bound", i, phase))
        return self.bound[i]

    def olaunch(self, i, argv):
        self.log.append(("launch", i, argv))
        self.started.append(i)
        return self.pids[i]

    def oobserve(self, i):
        self.log.append(("observe", i))
        q = self.probes.get(i)
        p = q.pop(0) if q else self.pids[i] + (self.argv(i),)
        return (MADE[i][0], INIT[i], self.plan, "Ready csi42 csi43 %d\n" % i, p)

    def start(self, plan=..., ib=None, launch=None, observe=None):
        return self.t.start_observed(self.plan if plan is ... else plan, ib or self.oib,
                                     launch or self.olaunch, observe or self.oobserve)

    def test_exact_args_order_and_journal(self):
        self.assertIsNone(self.start())
        self.assertEqual(self.launches(), [0, 1])
        self.assertEqual([e[2] for e in self.log if e[0] == "launch"], [self.argv(0), self.argv(1)])
        kinds = [e[:3] if e[0] == "bound" else e[:2] for e in self.log]
        d, r = "detached", "ready"
        b_dd = [("bound", 0, d), ("bound", 1, d)]
        b_rd = [("bound", 0, r), ("bound", 1, d)]
        b_rr = [("bound", 0, r), ("bound", 1, r)]
        o0, o1 = ("observe", 0), ("observe", 1)
        self.assertEqual(kinds, b_dd + b_dd + [("launch", 0)] + b_rd + [o0] + b_rd
                         + [o0, ("launch", 1)] + b_rr + [o0, o1] + b_rr + [o0, o1])
        want = tuple("proc-v1:%s:%s:%d:%d" % (HOSTS[i], INIT[i], *PIDS[i]) for i in range(2))
        self.assertEqual(self.t._ready, want)
        with self.assertRaises(RelayError):
            self.start()
        self.assertEqual(self.launches(), [0, 1])

    def bad_probe_before_peer(self, p):
        self.probes[0] = [p]
        self.refused()
        self.assertEqual(self.launches(), [0], "never start peer after mismatch")

    def test_replaced_process_or_argv_drift_before_peer(self):
        argv = self.argv(0)
        S = type("S", (str,), {"__eq__": lambda s, o: True, "__hash__": str.__hash__})
        I = type("I", (int,), {})
        for p in (
            (4242, 987655, argv),               # reused pid, new ticks
            (4244, 987654, argv),               # other pid
            (4242, 987654, argv[:-1]),          # truncated argv
            (4242, 987654, argv[:2] + ("--run", "f" * 32) + argv[4:]),  # swapped run
            (4242, 987654, list(argv)),         # not a tuple
            (4242, 987654, argv[:1] + (S(argv[1]),) + argv[2:]),  # untrusted equality
            (True, 987654, argv),               # bool
            (I(4242), 987654, argv),            # int subclass
            (4242, 987654),                     # malformed
            None,
        ):
            self.tearDown()
            self.setUp()
            self.bad_probe_before_peer(p)

    def test_late_drift_at_subsequent_ready_inspection(self):
        good = PIDS[0] + (self.argv(0),)
        # node 0: before peer launch, after peer launch ok; final inspection drifts.
        self.probes[0] = [good, good, good, (4242, 987654, ("guest_inventory",))]
        self.refused()
        self.assertEqual(self.launches(), [0, 1])
        self.tearDown()
        self.setUp()
        self.probes[1] = [PIDS[1] + (self.argv(1),), (4243, 1, self.argv(1))]
        self.refused()
        self.assertEqual(self.launches(), [0, 1])

    def test_invalid_launch_results(self):
        for r in ((0, 5), (4194305, 5), (5, 0), (5, 2 ** 64), (True, 5), (5, 5.0),
                  [5, 5], (5,), "vm-a/pid-11", None):
            self.tearDown()
            self.setUp()
            self.pids[0] = r
            self.refused()
            self.assertEqual(self.launches(), [0])

    def test_lost_observation(self):
        def observe(i):
            raise OSError("canary")

        self.refused(observe=observe)
        self.assertEqual(self.launches(), [0])

    def test_reentry_poisons(self):
        def launch(i, argv):
            self.log.append(("launch", i, argv))
            try:
                self.start()
            except RelayError:
                pass
            return self.pids[i]

        self.refused(launch=launch)
        self.assertEqual(self.launches(), [0])

    def test_requires_preflight(self):
        self.tearDown()
        self.setUp(preflight=False)
        self.refused()
        self.assertEqual(self.launches(), [])


RDEVS = (264241153, 264241153)  # equal raw st_rdev across VMs is legal


class BlankChecked(unittest.TestCase):
    """start_checked over the real BlankTrial: guest binding probe per phase."""

    tearDown = Blank.tearDown
    inspect_disk, scan, setup, inspect, create = (
        Blank.inspect_disk, Blank.scan, Blank.setup, Blank.inspect, Blank.create)
    go, assertPoisoned = Blank.go, Blank.assertPoisoned
    snapshot, ib, probe = BlankPreflight.snapshot, BlankPreflight.ib, BlankPreflight.probe
    argv, launches, refused = BlankStart.argv, BlankStart.launches, BlankStart.refused
    observe = BlankStart.observe
    oib, olaunch, oobserve = BlankObserved.oib, BlankObserved.olaunch, BlankObserved.oobserve

    def setUp(self, preflight=True):
        BlankObserved.setUp(self, preflight)
        self.replies = {}  # node -> scripted probe replies, else True

    def cprobe(self, i, env):
        self.log.append(("probe", i, dict(env)))
        q = self.replies.get(i)
        return q.pop(0) if q else True

    def start(self, plan=..., rdevs=RDEVS, ib=None, probe=None, launch=None, observe=None):
        actual = probe or self.cprobe
        def checked(i, env):
            return actual(i, env)
        checked.check_window = getattr(actual, "check_window", lambda: True)
        return self.t.start_checked(self.plan if plan is ... else plan, rdevs, ib or self.oib,
                                    checked, launch or self.olaunch,
                                    observe or self.oobserve)

    def env(self, i, phase):
        b = BOUND[i]
        return {
            "DRBD_CSI_BLANK_PAIR": "YES", "DRBD_CSI_HOSTNAME": b[1], "DRBD_CSI_VG_UUID": b[3],
            "DRBD_CSI_POOL_UUID": b[4], "DRBD_CSI_LV_UUID": b[5], "DRBD_CSI_LEFT": HOSTS[0],
            "DRBD_CSI_RIGHT": HOSTS[1], "DRBD_CSI_RUN": self.t.run, "DRBD_CSI_PLAN": self.plan,
            "DRBD_CSI_PHASE": phase, "DRBD_CSI_RDEV": "%d" % RDEVS[i],
        }

    def binding_probes(self):
        return [e for e in self.log if e[0] == "probe"]

    def test_controller_traced_through_both_phases(self):
        self.assertIsNone(self.start())
        self.assertEqual(self.launches(), [0, 1])
        d, r = "detached", "ready"
        # Every bound inspection is followed by exactly one probe with its phase.
        seq = [(e[0], e[1], e[2] if e[0] == "bound" else e[2]["DRBD_CSI_PHASE"])
               for e in self.log if e[0] in ("bound", "probe")]
        pairs = list(zip(seq[0::2], seq[1::2]))
        self.assertEqual(len(seq) % 2, 0)
        for b, p in pairs:
            self.assertEqual((b[0], p[0]), ("bound", "probe"))
            self.assertEqual(b[1:], p[1:])
        phases = [b[1:] for b, _ in pairs]
        dd, rd, rr = [(0, d), (1, d)], [(0, r), (1, d)], [(0, r), (1, r)]
        self.assertEqual(phases, dd + dd + rd + rd + rr + rr)
        for e in self.binding_probes():
            self.assertEqual(e[2], self.env(e[1], e[2]["DRBD_CSI_PHASE"]))
        # Node 1 is probed detached immediately before its launch.
        k = [j for j, e in enumerate(self.log) if e[0] == "launch"][1]
        before = [e for e in self.log[:k] if e[0] == "probe"][-2:]
        self.assertEqual([(e[1], e[2]["DRBD_CSI_PHASE"]) for e in before], rd)

    def test_first_detached_mismatch_never_launches(self):
        S = type("S", (str,), {"__eq__": lambda s, o: True, "__hash__": str.__hash__})
        for reply in (False, None, 1, "True", (True,)):
            self.tearDown()
            self.setUp()
            self.replies[0] = [reply]
            self.refused()
            self.assertEqual(self.launches(), [])
        for b in (BOUND[0][:6], BOUND[0] + ("x",), list(BOUND[0]),
                  BOUND[0][:5] + ("Lv" + "f" * 30,) + BOUND[0][6:],
                  (S(BOUND[0][0]),) + BOUND[0][1:], BOUND[1]):
            self.tearDown()
            self.setUp()
            self.bound[0] = b
            self.refused()
            self.assertEqual(self.launches(), [])
            self.assertEqual(self.binding_probes(), [], "probe only after exact binding")

    def test_detached_peer_probe_failure_before_peer_launch(self):
        # node 1 detached probes: two before launch 0, then two before launch 1.
        self.replies[1] = [True, True, True, False]
        self.refused()
        self.assertEqual(self.launches(), [0], "no peer launch on mismatch")

    def test_late_ready_probe_drift(self):
        # node 0 probes: 2 detached, 2 ready before launch 1, 2 ready after; last drifts.
        self.replies[0] = [True] * 5 + [False]
        self.refused()
        self.assertEqual(self.launches(), [0, 1])

    def test_malformed_rdevs_poison_without_probe(self):
        I = type("I", (int,), {})
        for rdevs in ((0, 1), (1, 2 ** 64), (-1, 1), (1,), (1, 1, 1), [1, 1], (True, 1),
                      (I(5), 5), (1.0, 1), ("1", 1), None):
            self.tearDown()
            self.setUp()
            self.refused(rdevs=rdevs)
            self.assertEqual(self.launches(), [])
            self.assertEqual(self.binding_probes(), [])

    def test_unknown_phase_refused(self):
        # Drive the wrapper with an unknown phase via a patched delegate.
        def bad_delegate(t, plan, ib, launch, observe, *, _window, _terminal):
            self.assertIsNone(_terminal)
            return initial.BlankTrial.start_ready(t, plan, lambda i: ib(i, "attached"),
                                                  launch, observe)

        with mock.patch.object(initial.BlankTrial, "start_observed", bad_delegate):
            self.refused()
        self.assertEqual(self.launches(), [])
        self.assertEqual([e for e in self.log if e[0] in ("bound", "probe")], [])

    def test_failed_callbacks_are_redacted(self):
        def ib(i, phase):
            raise OSError("canary")

        def probe(i, env):
            raise OSError("canary")

        self.refused(ib=ib)
        self.assertEqual(self.launches(), [])
        self.tearDown()
        self.setUp()
        self.refused(probe=probe)
        self.assertEqual(self.launches(), [])

    def test_reentry_in_probe_poisons(self):
        def probe(i, env):
            self.log.append(("probe", i, dict(env)))
            try:
                self.start()
            except RelayError:
                pass
            return True

        self.refused(probe=probe)
        self.assertEqual(self.launches(), [])

    def test_plan_and_preflight_required(self):
        self.refused(plan=self.plan.replace("agree2", "agree1"))
        self.assertEqual(self.launches(), [])
        self.tearDown()
        self.setUp(preflight=False)
        self.refused()
        self.assertEqual(self.launches(), [])
        self.assertEqual(self.binding_probes(), [])


def stat_line(pid=4242, comm="guest_inventory", state="S", ticks=987654):
    f = [state] + ["0"] * 18 + [str(ticks)] + ["0"] * 30
    return ("%d (%s) %s\n" % (pid, comm, " ".join(f))).encode()


ARGV = ("guest_inventory", "init-pair-agree", "--run", "a" * 32)


class Probe(unittest.TestCase):
    def go(self, stats=None, exe="/root/guest_inventory", cmd=None, pid=4242):
        stats = list(stats or [stat_line(), stat_line()])
        cmd = cmd if cmd is not None else b"\0".join(a.encode() for a in ARGV) + b"\0"
        self.reads = []

        def read(path, limit):
            self.reads.append((path, limit))
            if isinstance(stats, Exception):
                raise stats
            if path.endswith("/stat"):
                s = stats.pop(0)
                if isinstance(s, Exception):
                    raise s
                return s
            self.assertEqual(path, "/proc/%d/cmdline" % pid)
            return cmd

        def readlink(path):
            self.assertEqual(path, "/proc/%d/exe" % pid)
            if isinstance(exe, Exception):
                raise exe
            return exe

        with mock.patch.object(initial, "_proc_read", read), \
                mock.patch.object(initial, "_proc_readlink", readlink):
            return initial.probe_caller(pid)

    def bad(self, **kw):
        with self.assertRaises(RelayError) as cm:
            self.go(**kw)
        for v in ("4242", "987654", "a" * 32, "canary"):
            self.assertNotIn(v, str(cm.exception))
        self.assertIsNone(cm.exception.__cause__)

    def test_ok(self):
        self.assertEqual(self.go(), (4242, 987654, ARGV))
        self.assertEqual(self.reads, [("/proc/4242/stat", 1024), ("/proc/4242/cmdline", 4096),
                                      ("/proc/4242/stat", 1024)])
        self.assertEqual(self.go(stats=[stat_line(state="R")] * 2)[1], 987654)

    def test_failures(self):
        for pid in (0, -1, 4194305, True, 4242.0, "4242"):
            with self.assertRaises(RelayError):
                initial.probe_caller(pid)
        self.bad(stats=[FileNotFoundError("canary")])           # missing pid
        self.bad(stats=[stat_line(), FileNotFoundError("x")])   # exited mid-read
        self.bad(exe="/root/guest_inventory (deleted)")
        self.bad(exe="/usr/bin/sh")
        self.bad(exe=PermissionError("canary"))
        self.bad(stats=[stat_line(comm="sh")] * 2)              # swapped command
        self.bad(stats=[stat_line(comm="guest_inventor")] * 2)
        self.bad(stats=[stat_line(state="Z")] * 2)              # zombie
        self.bad(stats=[stat_line(state="T")] * 2)
        self.bad(stats=[stat_line(), stat_line(ticks=987655)])  # changed mid-read
        self.bad(stats=[stat_line(pid=4243)] * 2)               # reused/other pid
        self.bad(stats=[stat_line(ticks=0)] * 2)
        self.bad(stats=[stat_line()[:40]] * 2)                   # malformed
        for invalid in (
            stat_line().split(b"987654")[0] + b"987654\n",  # complete ticks, missing tail
            stat_line().replace(b" 0 ", b" x ", 1),
            stat_line().replace(b" 0 ", b"  ", 1),
            stat_line().rstrip(b"\n"),
            stat_line() + b"\n",
        ):
            self.bad(stats=[invalid] * 2)
        self.bad(stats=[b"", b""])
        self.bad(stats=[b"x" * 1025] * 2)
        self.bad(stats=[stat_line().replace(b"987654", b"0987654")] * 2)
        self.bad(stats=[stat_line().replace(b"987654", b"\xff")] * 2)
        self.bad(cmd=b"")
        self.bad(cmd=b"guest_inventory")                         # not NUL-terminated
        self.bad(cmd=b"guest_inventory\0\0x\0")                  # empty field
        self.bad(cmd=b"guest_inventory\0\xff\0")
        self.bad(cmd=b"g" * 4096 + b"\0")
        self.bad(cmd="guest_inventory\0")


if __name__ == "__main__":
    unittest.main()
