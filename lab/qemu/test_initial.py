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


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = os.path.join(self.tmp.name, "run")
        os.mkdir(self.d, 0o700)
        os.chmod(self.d, 0o700)
        self.t = Trial(self.d, HOSTS)
        self.plan = plan_for(self.t.run)
        self.log = []

    def tearDown(self):
        os.close(self.t._dfd)
        self.tmp.cleanup()

    def observe(self, i):
        self.log.append(("observe", i))
        return (IDS[i], self.plan, "Joined csi42 csi43 %d\n" % i)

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
                t = Trial(self.d, HOSTS)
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
        self.refuses(spent=False, observe=lambda i: ("other", self.plan, "Joined csi42 csi43 %d\n" % i))

    def test_peer_runs_other_plan(self):
        other = self.plan.replace(B[0], "a" + B[0][1:])
        self.refuses(spent=False, observe=lambda i: (IDS[i], other, "Joined csi42 csi43 %d\n" % i))

    def test_stale_between_deliveries(self):
        calls = []

        def observe(i):
            calls.append(i)
            if len(calls) > 4 and i == 1:
                return ("replaced", self.plan, "Joined csi42 csi43 1\n")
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
                t = Trial(self.d, HOSTS)
                self.plan = plan_for(t.run)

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
            t = Trial(tmp, HOSTS)
            plan = plan_for(t.run)
            sends, errs = [], []
            gate = threading.Barrier(8)

            def obs(i):
                return (IDS[i], plan, "Joined csi42 csi43 %d\n" % i)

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


if __name__ == "__main__":
    unittest.main()
