"""Tests for initial_blank._pair_scan through real subprocess pipes with
inert python forced-command doubles. No ssh, VM, device or marker."""

import os
import tempfile
import time
import types
import unittest

import initial_blank as B
import initial_qmp
from test_initial_blank import Fixture

UUIDS = ("11111111-2222-3333-4444-555555555555", "66666666-7777-8888-9999-000000000000")
HOSTS = ("fixture-a", "fixture-b")
BOOTS = ("0123abcd-0123-4abc-8def-0123456789ab", "0123abcd-0123-4abc-8def-0123456789ac")


def double(i, log, boot=None, ready_sleep=0.0, extra="", code=0, reply=None,
           request=b"scan\n"):
    """Holds at ready until stdin EOF; records the scan in `log` (test-only)."""
    h, u, b = HOSTS[i], UUIDS[i], boot or BOOTS[i]
    ready = "ready-v1 %s %s %s\n" % (h, u, b)
    if reply is None:
        reply = "blank-v1 %s 2147483648\nend-v1 %s %s %s\n" % (h, h, u, b)
    return r'''
import sys, time
time.sleep(%r)
w = sys.stdout.buffer
w.write(%r.encode()); w.flush()
if %r:
    time.sleep(0.3); w.write(%r.encode()); w.flush()
data = sys.stdin.buffer.read()
if data != %r: sys.exit(4)
with open(%r, "a") as f: f.write("%d\n")
w.write(%r.encode()); w.flush()
sys.exit(%r)
''' % (ready_sleep, ready, bool(extra), extra, request, log, i, reply, code)


class PairTest(unittest.TestCase):
    def make(self, bodies=None, **kw):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.log = os.path.join(tmp.name, "order")
        bodies = bodies or [double(0, self.log), double(1, self.log)]
        fx = [Fixture(self, bodies[0]), Fixture(self, bodies[1])]
        deadline = time.monotonic() + 10.0
        for i, f in enumerate(fx):
            f.s.deadline = deadline
            f.plan = types.SimpleNamespace(host=HOSTS[i], uuid=UUIDS[i],
                                           port=2222 + i, dir_fd=f.dir_fd)
        self.fx = fx
        return tuple((f.plan, f.s, f.custody, "/fixture/id%d" % i, "/fixture/known%d" % i)
                     for i, f in enumerate(fx))

    def order(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return f.read().split()

    def refuse(self, peers, cause, ok=lambda: True):
        with self.assertRaises(initial_qmp._Stop) as cm:
            B._pair_scan(peers, ok)
        self.assertEqual(cm.exception.cause, cause)
        for f in self.fx:
            self.assertTrue(f.custody.poisoned)
            self.assertIsNone(f.marker())

    def test_success_order_and_cleanup(self):
        peers = self.make()
        self.assertEqual(B._pair_scan(peers, lambda: True),
                         (BOOTS[0].encode(), BOOTS[1].encode()))
        self.assertEqual(self.order(), ["0", "1"])
        for f in self.fx:
            self.assertEqual(len(f.argvs), 1)
            self.assertIsNone(f.marker())
            self.assertTrue(f.custody.seal())

    def test_replay_refused_even_after_success(self):
        peers = self.make()
        B._pair_scan(peers, lambda: True)
        with self.assertRaises(initial_qmp._Stop) as cm:
            B._pair_scan(peers, lambda: True)
        self.assertEqual(cm.exception.cause, "blank-replay")
        self.assertEqual(self.order(), ["0", "1"])

    def test_swallowed_reentry_stops_outer_scan(self):
        peers = self.make()
        nested = []

        def ok():
            if not nested:
                with self.assertRaises(initial_qmp._Stop) as cm:
                    B._pair_scan(peers, lambda: True)
                nested.append(cm.exception.cause)
            return True

        self.refuse(peers, "blank-custody", ok)
        self.assertEqual(nested, ["blank-replay"])
        self.assertEqual(self.order(), [])
        self.assertTrue(all(not f.argvs for f in self.fx))

    def test_duplicate_boot_zero_scans(self):
        self.make()
        log = self.log
        peers = self.make([double(0, log), double(1, log, boot=BOOTS[0])])
        self.log = log
        self.refuse(peers, "blank-duplicate")
        self.assertEqual(self.order(), [])
        for f in self.fx:
            self.assertEqual(f.custody.outstanding, 0)

    def test_late_second_identity_zero_scans(self):
        self.make()
        log = self.log
        peers = self.make([double(0, log), double(1, log, ready_sleep=3)])
        d = time.monotonic() + 0.8
        for f in self.fx:
            f.s.deadline = d
        self.log = log
        self.refuse(peers, "deadline")
        self.assertEqual(self.order(), [])

    def test_waiting_sibling_bytes_refuse_before_scans(self):
        log_peers = self.make()
        log = self.log
        peers = self.make([double(0, log, extra="x"), double(1, log, ready_sleep=1)])
        self.log = log
        self.refuse(peers, "blank-sibling")
        self.assertEqual(self.order(), [])
        del log_peers

    def test_first_exit_nonzero_prevents_second_scan(self):
        self.make()
        log = self.log
        peers = self.make([double(0, log, code=3), double(1, log)])
        self.log = log
        self.refuse(peers, "blank-exit")
        self.assertEqual(self.order(), ["0"])
        self.assertEqual(self.fx[0].custody.outstanding, 0)
        self.assertEqual(self.fx[1].custody.outstanding, 0)

    def test_dirty_reply_between_scans(self):
        self.make()
        log = self.log
        peers = self.make([double(0, log, reply="dirty\n"), double(1, log)])
        self.log = log
        self.refuse(peers, "blank-protocol")
        self.assertEqual(self.order(), ["0"])

    def test_qmp_event_on_other_side_refuses(self):
        peers = self.make()
        os.write(self.fx[1].qmp_w, b"{}\r\n")
        self.refuse(peers, "event")
        self.assertEqual(self.order(), [])

    def test_external_custody_must_be_literal_true(self):
        peers = self.make()
        self.refuse(peers, "blank-custody", ok=lambda: 1)
        self.assertEqual(self.order(), [])

    def test_custody_loss_mid_run(self):
        peers = self.make()
        # Revoke after the first child logs receipt of the complete request.
        # Callback counts vary with pipe scheduling and child startup.
        self.refuse(peers, "blank-custody", ok=lambda: not self.order())
        self.assertEqual(self.order(), ["0"])
        self.assertTrue(all(f.custody.outstanding == 0 for f in self.fx))

    def test_config_refusals(self):
        peers = self.make()
        peers[1][0].port = peers[0][0].port
        self.refuse(peers, "blank-config")
        for f in self.fx:
            self.assertEqual(f.argvs, [])

    def test_shared_key_paths_refused(self):
        a, b = self.make()
        self.refuse((a, (b[0], b[1], b[2], a[3], b[4])), "blank-config")

    def test_unequal_deadline_refused(self):
        peers = self.make()
        self.fx[1].s.deadline += 1.0
        self.refuse(peers, "blank-config")

    def test_used_custody_refused(self):
        peers = self.make()
        self.fx[0].custody.outstanding = 1
        self.refuse(peers, "blank-config")
        self.assertEqual(self.fx[0].custody.outstanding, 1)


if __name__ == "__main__":
    unittest.main()
