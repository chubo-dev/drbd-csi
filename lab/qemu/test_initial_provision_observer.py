"""Inert tests for the issue 12 changed-boot observer: fake scheduling only."""

from pathlib import Path
import io
import os
import unittest

import initial_provision_guest as P
import test_initial_provision_guest as G
from test_initial_provision_guest import BOOT, LV, LV2, POOL, PV, RUN, UUID, VG

BOOT2 = "aaaaaaaa-bbbb-4ccc-9ddd-ffffffffffff"
READY = "ready-v1 csi1 %s %%s\n" % UUID
BIND = "%s 0 csi1 csi2 %s %s %s %s %s %s\n" % (RUN, UUID, BOOT, PV, VG, POOL, LV)


class Fake(G.Fake):
    def __init__(self, root):
        super().__init__(root)
        self.scheduled, self.fail_schedule = 0, False

    def schedule_reboot(self):
        self.scheduled += 1
        if self.fail_schedule:
            raise OSError()


class Hook(io.BytesIO):
    """Applies a change after the ready line, while the request is read."""
    def __init__(self, data, fn):
        super().__init__(data)
        self.fn = fn

    def read(self, n=-1):
        if self.fn:
            self.fn()
            self.fn = None
        return super().read(n)


class O(unittest.TestCase):
    # Borrow T's setup helpers without re-running T's own tests here.
    base, priv, call, full = G.T.setUp, G.T.priv, G.T.call, G.T.full
    scan, scan_again = G.T.scan, G.T.scan_again

    def setUp(self):
        self.base()
        self.g = Fake(self.d)
        self.assertEqual(self.scan(), (True, G.SCANOK))
        ok, out = self.full()
        self.assertTrue(ok, out)
        self.mark = len(self.g.calls)

    def obs(self, mode, data):
        out = io.BytesIO()
        stdin = data if isinstance(data, io.BytesIO) else io.BytesIO(data)
        try:
            P.observe(self.g, mode, stdin, out)
            return True, out.getvalue()
        except P.Fail:
            return False, out.getvalue()

    def boot(self, b):
        Path(self.d, "proc/sys/kernel/random/boot_id").write_text(b + "\n")

    def arm(self):
        return self.obs("reboot", b"reboot\n")

    def armed(self):
        self.assertEqual(self.arm(), (True, ((READY % BOOT) + "armed-v1 csi1 %s %s\n"
                                             % (UUID, BOOT)).encode()))
        self.boot(BOOT2)

    def ok_post(self):
        return (True, ((READY % BOOT2) + "observed-v1 csi1 %s %s\n" % (UUID, BOOT2)).encode())

    def test_arm_then_observe_exact_wire(self):
        self.armed()
        self.assertEqual(self.g.scheduled, 1)
        self.assertEqual(Path(self.d, "root/initial-armed").read_text(), "armed-v1 " + BIND)
        self.assertEqual(self.obs("postboot", b"identify\n"), self.ok_post())
        self.assertEqual(self.g.scheduled, 1)
        self.assertEqual(Path(self.d, "root/initial-observe-attempt-postboot").read_text(),
                         "observe-v1 postboot " + BIND)
        # Only reporting commands; no activation or other storage effect.
        self.assertTrue(all(c in (P.PVS, P.VGS, P.LVS) for c in self.g.calls[self.mark:]))

    def test_replays_and_order_are_terminal(self):
        self.assertEqual(self.obs("postboot", b"identify\n"), (False, b""))  # same boot
        self.boot(BOOT2)
        self.assertEqual(self.obs("postboot", b"identify\n"), (False, b""))  # before arm
        self.boot(BOOT)
        self.priv("/root/initial-observe-attempt-postboot", "observe-v1 postboot " + BIND)
        self.assertEqual(self.arm(), (False, b""))  # prior post attempt
        self.assertEqual(self.g.scheduled, 0)

    def test_replay_after_arm(self):
        self.armed()
        self.boot(BOOT)
        self.assertEqual(self.arm(), (False, b""))
        self.boot(BOOT2)
        self.assertEqual(self.arm(), (False, b""))
        self.assertEqual(self.obs("postboot", b"identify\n"), self.ok_post())
        self.assertEqual(self.obs("postboot", b"identify\n"), (False, b""))
        self.assertEqual(self.g.scheduled, 1)

    def test_same_boot_post_refused(self):
        self.assertTrue(self.arm()[0])
        self.assertEqual(self.obs("postboot", b"identify\n"), (False, b""))

    def test_interrupted_arm_request_and_dispatch(self):
        self.assertEqual(self.obs("reboot", b""), (False, (READY % BOOT).encode()))
        self.assertFalse(os.path.exists(self.d + "/root/initial-armed"))
        self.assertEqual(self.arm(), (False, b""))
        self.boot(BOOT2)
        self.assertFalse(self.obs("postboot", b"identify\n")[0])  # lost arm
        self.assertEqual(self.g.scheduled, 0)

    def test_interrupted_schedule_no_ack_no_retry(self):
        self.g.fail_schedule = True
        self.assertEqual(self.arm(), (False, (READY % BOOT).encode()))
        self.assertEqual(self.arm(), (False, b""))
        self.assertEqual(self.g.scheduled, 1)

    def test_interrupted_post(self):
        self.armed()
        self.assertEqual(self.obs("postboot", b"identify"), (False, (READY % BOOT2).encode()))
        self.assertEqual(self.obs("postboot", b"identify\n"), (False, b""))

    def test_malformed_requests(self):
        for data in (b"reboot\nx", b"reboot \n", b"identify\n", b"reboot\n\n", b"x" * 600):
            self.setUp()
            self.assertFalse(self.obs("reboot", data)[0], data)
            self.assertFalse(os.path.exists(self.d + "/root/initial-armed"))
        self.assertEqual(self.g.scheduled, 0)
        self.assertFalse(self.obs("bogus", b"reboot\n")[0])

    def test_drift_between_ready_and_request(self):
        changes = (
            lambda: self.priv("/root/initial-scanned", G.SCAN.replace(BOOT, BOOT2)),
            lambda: self.boot(BOOT2),
            lambda: os.unlink(self.d + "/run/drbd-csi/lvm/lvm.conf"),
            lambda: Path(self.d, "dev/mapper/csilab-pool").write_text(""),
            lambda: os.mkdir(self.d + "/sys/block/vdb/holders/dm-0"),
            lambda: setattr(self.g, "lv", LV2),
            lambda: self.priv("/root/lifecycle/oracle", LV2 + "\n"),
            lambda: self.priv("/root/initial-plan", G.PLAN.replace(RUN, "f" * 32)),
        )
        for fn in changes:
            self.setUp()
            ok, out = self.obs("reboot", Hook(b"reboot\n", fn))
            self.assertEqual((ok, out), (False, (READY % BOOT).encode()))
            self.assertEqual(self.g.scheduled, 0)
            self.assertFalse(os.path.exists(self.d + "/root/initial-armed"))

    def test_faults_before_ready(self):
        faults = (
            lambda: Path(self.d, "proc/sys/kernel/hostname").write_text("csi2\n"),
            lambda: os.unlink(self.d + "/run/drbd-csi/lvm/lvm.conf"),
            lambda: setattr(self.g, "lv", LV2),
            lambda: self.priv("/root/lifecycle/intent.copy", G.OTHER),
            lambda: os.unlink(self.d + "/root/initial-done-inspect"),
            lambda: os.chmod(self.d + "/root/lifecycle", 0o755),
        )
        for fn in faults:
            self.setUp()
            fn()
            self.assertEqual(self.arm(), (False, b""))
            self.assertEqual(self.g.scheduled, 0)

    def test_post_requires_fresh_config_and_same_ids(self):
        self.armed()
        after_arm = len(self.g.calls)
        os.unlink(self.d + "/run/drbd-csi/lvm/lvm.conf")
        self.assertEqual(self.obs("postboot", b"identify\n"), (False, b""))
        self.assertEqual(len(self.g.calls), after_arm)

    def test_invalid_identity_never_runs_reports(self):
        for path in ("sys/class/dmi/id/product_uuid", "run/drbd-csi/lvm/lvm.conf"):
            with self.subTest(path=path):
                self.setUp()
                os.unlink(os.path.join(self.d, path))
                self.assertEqual(self.arm(), (False, b""))
                self.assertEqual(len(self.g.calls), self.mark)
                self.assertEqual(self.g.scheduled, 0)

    def test_post_substituted_lv(self):
        self.armed()
        self.g.lv = LV2
        self.assertEqual(self.obs("postboot", b"identify\n"), (False, b""))


if __name__ == "__main__":
    unittest.main()
