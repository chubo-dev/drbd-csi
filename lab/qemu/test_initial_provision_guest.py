"""Inert tests for initial_provision_guest: temporary root, fake commands only."""

from pathlib import Path
from unittest import mock
import io
import os
import shutil
import tempfile
import unittest

import initial_provision_guest as P

RUN = "0123456789abcdef0123456789abcdef"
UUID = "11111111-2222-3333-4444-555555555555"
BOOT = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
PV, VG, POOL, LV = ("PvPvPv-aaaa-bbbb-cccc-dddd-eeee-PvPvPv", "VgVgVg-aaaa-bbbb-cccc-dddd-eeee-VgVgVg",
                    "PlPlPl-aaaa-bbbb-cccc-dddd-eeee-PlPlPl", "LvLvLv-aaaa-bbbb-cccc-dddd-eeee-LvLvLv")
TAG = "drbdcsi." + "0" * 31 + "7." + "0" * 30 + "2a"
TAIL = (f"host=csi1 vg={VG} pool={POOL} "
        f"boot={BOOT} op=create name=trial size=134217728 token=7 incarnation=42 "
        "volume=1 node=0 generation=1 data=134217728 meta=1048576 extent=4194304 "
        "chunk=65536 data_reserve=67108864 meta_reserve=3145728\n")
INTENT = f"drbd-csi-intent v4 run={RUN} left=csi1 right=csi2 " + TAIL
V3 = "drbd-csi-intent v3 left=csi1 right=csi2 " + TAIL
OTHER = INTENT.replace(RUN, "f" * 32)
LV2 = "LvLvLv-ffff-bbbb-cccc-dddd-eeee-LvLvLv"
PLAN = "plan-v1 %s 0 csi1 csi2 %s\n" % (RUN, UUID)
SCAN = "scanned-v1 %s 0 csi1 csi2 %s %s\n" % (RUN, UUID, BOOT)
ATTEMPT = "attempt-v1 scan %s 0 csi1 csi2 %s %s\n" % (RUN, UUID, BOOT)
SCANREQ = ("scan-v1 %s 0 csi1 csi2 %s %s\n" % (RUN, UUID, BOOT)).encode()
CHECK = ("./guest_inventory", "check-blank", "csi1")
SCANOK = ("ready-v1 csi1 %s %s\nblank-v1 csi1 2147483648\nend-v1 csi1 %s %s\n"
          % (UUID, BOOT, UUID, BOOT)).encode()
POOLROW = "  csilab:pool:%s:%s:805306368:8388608:65536:thin-pool::\n" % (VG, POOL)
TRIALROW = "  csilab:trial:%s:%s:134217728:::thin:%s:pool\n" % (VG, LV, TAG)


def req(op, extra=""):
    return ("provision-v1 %s %s 0 csi1 csi2 %s %s%s\n" % (op, RUN, UUID, BOOT, extra)).encode()


def res(op, extra=""):
    return ("ready-v1 csi1 %s %s\nresult-v1 %s %s 0 csi1 %s %s %s %s %s%s\n"
            % (UUID, BOOT, op, RUN, UUID, BOOT, PV, VG, POOL, extra)).encode()


class Fake(P.Guest):
    def __init__(self, root):
        self.root, self.owner, self.calls = root, os.getuid(), []
        self.state, self.override = "blank", {}
        self.intent = self.observed = INTENT
        self.lv, self.created = LV, None

    def euid(self):
        return 0

    def isblk(self, path):
        return path == "/dev/vdb"

    def run(self, argv, cwd="/root"):
        self.calls.append(argv)
        if argv in self.override:
            return self.override[argv]
        s, ok = self.state, (lambda o: (0, o.encode(), b""))
        if argv == P.VGCREATE:
            self.state = "vg"
            return ok("")
        if argv == P.LVCREATE:
            self.state = "pool"
            return ok("")
        if argv[:2] == ("./guest_inventory", "apply-create-pair"):
            self.state = "trial"
            d = self.p("/root/lifecycle/")
            for n, t in (("intent", self.intent),
                         ("create-observed", "observed-v1 %s %s" % (LV, self.observed))):
                with open(d + n, "w") as f:
                    f.write(t)
                os.chmod(d + n, 0o600)
            if self.created is not None:  # lost reply after the real effect
                return self.created
            return ok("Created\n")
        if argv == P.VGCHANGE:
            self.state = "off"
            return ok("")
        if argv[0] == "lsblk":
            return ok({"MAJ:MIN": "253:16\n", "NAME": "vdb\n"}.get(argv[2], "\n"))
        if argv[0] == "wipefs" or len(argv) == 4:
            return ok("" if s == "blank" else "x\n")
        if argv[0] == "pvs":
            return ok(("  /dev/vdb:csilab:%s\n" % PV) if "pv_uuid" in argv[-1] else "  /dev/vdb:csilab\n")
        if argv == P.VGS:
            return ok("  csilab:%s:4194304\n" % VG)
        if argv == P.LVS:
            if s == "vg":
                return ok("")
            return ok(POOLROW + (TRIALROW.replace(LV, self.lv) if s in ("trial", "off") else ""))
        raise AssertionError(argv)


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        os.chmod(self.d, 0o700)
        files = {"/sys/class/dmi/id/sys_vendor": "QEMU", "/sys/class/dmi/id/product_name": "Standard PC",
                 "/sys/class/dmi/id/product_uuid": UUID, "/proc/sys/kernel/hostname": "csi1",
                 "/sys/block/vdb/serial": "csi1", "/sys/block/vdb/dev": "253:16",
                 "/sys/block/vdb/size": "4194304", "/proc/sys/kernel/random/boot_id": BOOT,
                 "/dev/mapper/control": "", "/run/drbd-csi/lvm/lvm.conf": "x",
                 "/proc/self/mountinfo": "1 0 8:1 / / rw - ext4 /dev/root rw",
                 "/proc/swaps": "Filename Type"}
        for p, v in files.items():
            os.makedirs(os.path.dirname(self.d + p), exist_ok=True)
            with open(self.d + p, "w") as f:
                f.write(v if p.endswith("/serial") else v + "\n")
        os.makedirs(self.d + "/sys/block/vdb/holders")
        os.makedirs(self.d + "/root", 0o700)
        self.priv("/root/guest_inventory", "", 0o700)
        os.chmod(self.d + "/run/drbd-csi/lvm", 0o700)
        self.priv("/run/drbd-csi/lvm/lvm.conf", P.CONFIG)
        self.priv("/root/initial-plan", PLAN)
        self.priv("/root/initial-attempt-scan", ATTEMPT)
        self.priv("/root/initial-scanned", SCAN)
        self.g = Fake(self.d)

    def priv(self, p, text, mode=0o600):
        with open(self.d + p, "w") as f:
            f.write(text)
        os.chmod(self.d + p, mode)

    def call(self, data):
        out = io.BytesIO()
        try:
            P.handle(self.g, io.BytesIO(data), out)
            return True, out.getvalue()
        except P.Fail:
            return False, out.getvalue()

    def full(self):
        self.assertEqual(self.call(req("setup")), (True, res("setup")))
        self.assertEqual(self.call(req("inspect")), (True, res("inspect")))
        return self.call(req("create", " %s %s" % (VG, POOL)))

    def scan(self, data=SCANREQ, out="blank-v1 csi1 2147483648\n"):
        for n in ("initial-attempt-scan", "initial-scanned"):
            if os.path.exists(self.d + "/root/" + n):
                os.unlink(self.d + "/root/" + n)
        self.g.override[CHECK] = (0, out.encode(), b"")
        return self.scan_again(data)

    def scan_again(self, data=SCANREQ):
        o = io.BytesIO()
        try:
            P.scan_handle(self.g, io.BytesIO(data), o)
            return True, o.getvalue()
        except P.Fail:
            return False, o.getvalue()

    def checks(self):
        return [c for c in self.g.calls if c == CHECK]

    def test_scan_persists_receipt_then_full_provision(self):
        self.assertEqual(self.scan(), (True, SCANOK))
        self.assertEqual(Path(self.d, "root/initial-attempt-scan").read_text(), ATTEMPT)
        self.assertEqual(Path(self.d, "root/initial-scanned").read_text(), SCAN)
        self.assertEqual(len(self.checks()), 1)
        self.assertEqual(self.full(), (True, res("create", " " + LV)))

    def test_scan_replay_refused_without_check(self):
        self.assertTrue(self.scan()[0])
        self.assertEqual(self.scan_again()[0], False)
        self.assertEqual(len(self.checks()), 1)

    def test_scan_bad_requests_zero_effects(self):
        for data in (SCANREQ[:-1], SCANREQ + b"x", b"scan\n", SCANREQ.replace(b" 0 ", b" 1 "),
                     SCANREQ.replace(RUN.encode(), b"f" * 32), SCANREQ.replace(BOOT.encode()[:8], b"c" * 8)):
            self.assertEqual(self.scan(data), (False, SCANOK.split(b"\n")[0] + b"\n"))
            self.assertFalse(os.path.exists(self.d + "/root/initial-attempt-scan"))
        self.assertEqual(self.checks(), [])

    def test_scan_wrong_output_keeps_attempt_no_receipt(self):
        ok, out = self.scan(out="blank-v1 csi1 1\n")
        self.assertFalse(ok)
        self.assertNotIn(b"blank-v1", out)
        self.assertTrue(os.path.exists(self.d + "/root/initial-attempt-scan"))
        self.assertFalse(os.path.exists(self.d + "/root/initial-scanned"))
        self.assertFalse(self.call(req("setup"))[0])
        self.assertFalse(self.scan_again()[0])
        self.assertEqual(len(self.checks()), 1)

    def test_scan_loss_before_fsync_receipt(self):
        # Interrupted after the attempt fsync, before the receipt: no setup, no retry.
        self.g.override[CHECK] = (0, b"blank-v1 csi1 2147483648\n", b"")
        os.unlink(self.d + "/root/initial-scanned")
        os.unlink(self.d + "/root/initial-attempt-scan")
        real = P.exclusive
        def cut(g, path, data):
            if path == "/root/initial-scanned":
                raise P.Fail()
            return real(g, path, data)
        P.exclusive = cut
        try:
            self.assertFalse(self.scan_again()[0])
        finally:
            P.exclusive = real
        self.assertFalse(self.call(req("setup"))[0])
        self.assertFalse(self.scan_again()[0])
        self.assertEqual(len(self.checks()), 1)

    def test_scan_existing_evidence_refused(self):
        for n in ("initial-attempt-setup", "initial-done-setup"):
            self.priv("/root/" + n, "x")
            self.assertEqual(self.scan()[0], False)
            os.unlink(self.d + "/root/" + n)
        os.mkdir(self.d + "/root/lifecycle", 0o700)
        self.assertEqual(self.scan()[0], False)
        self.assertEqual(self.checks(), [])

    def test_provision_requires_scan_attempt(self):
        os.unlink(self.d + "/root/initial-attempt-scan")
        self.assertFalse(self.call(req("setup"))[0])

    def test_success_exact_wire_and_commands(self):
        self.assertEqual(self.full(), (True, res("create", " " + LV)))
        effects = [c for c in self.g.calls if c[0] in ("vgcreate", "lvcreate", "vgchange", "./guest_inventory")]
        self.assertEqual(effects, [P.VGCREATE, P.LVCREATE,
                                   ("./guest_inventory", "apply-create-pair", "--run", RUN,
                                    VG, POOL, "csi1", "csi1", "csi2"),
                                   P.VGCHANGE])
        def rd(n):
            return Path(self.d, "root/lifecycle", n).read_text()
        self.assertEqual((rd("identity"), rd("boot"), rd("oracle"), rd("intent.copy")),
                         ("%s %s\n" % (VG, POOL), BOOT + "\n", LV + "\n", INTENT))

    def refused_create(self, **attrs):
        self.assertEqual(self.call(req("setup")), (True, res("setup")))
        self.assertEqual(self.call(req("inspect")), (True, res("inspect")))
        for k, v in attrs.items():
            setattr(self.g, k, v)
        ok, out = self.call(req("create", " %s %s" % (VG, POOL)))
        self.assertFalse(ok)
        self.assertNotIn(b"result-v1", out)
        self.assertNotIn(P.VGCHANGE, self.g.calls)
        root = Path(self.d, "root")
        self.assertTrue((root / "initial-attempt-create").exists())  # spent
        self.assertFalse((root / "initial-done-create").exists())
        self.assertFalse((root / "lifecycle/oracle").exists())
        self.assertFalse((root / "lifecycle/intent.copy").exists())
        # Restore a perfect guest: the spent attempt still refuses any retry.
        self.g.intent = self.g.observed = INTENT
        self.g.lv, self.g.created = LV, None
        n = len(self.g.calls)
        self.assertFalse(self.call(req("create", " %s %s" % (VG, POOL)))[0])
        self.assertFalse(any(c[0] == "./guest_inventory" for c in self.g.calls[n:]))

    def test_create_rejects_legacy_v3(self):
        self.refused_create(intent=V3, observed=V3)

    def test_create_rejects_other_run_forged_witness(self):
        self.refused_create(intent=OTHER, observed=OTHER)

    def test_create_rejects_witness_not_wrapping_intent(self):
        self.refused_create(observed=OTHER)

    def test_create_rejects_lv_swap_after_create(self):
        self.refused_create(lv=LV2)

    def test_create_rejects_lost_reply(self):
        self.refused_create(created=(255, b"", b""))

    def test_canonical_v4_and_witness_bound(self):
        f = [RUN, "0", "csi1", "csi2", UUID]
        self.assertEqual(P.canonical(f, "csi1", (VG, POOL), BOOT), INTENT)
        self.assertLessEqual(len(INTENT) + P.WITNESS_PREFIX, P.MAX)
        big = "csi" + "9" * 16
        P.canonical([RUN, "1", "csi" + "8" * 16, big, UUID], big, (VG, POOL), BOOT)
        with mock.patch.object(P, "MAX", len(INTENT) + P.WITNESS_PREFIX - 1):
            with self.assertRaises(P.Fail):
                P.canonical(f, "csi1", (VG, POOL), BOOT)

    def test_unfit_names_refused_before_ready(self):
        with mock.patch.object(P, "MAX", 100):
            self.assertEqual(self.call(req("setup")), (False, b""))
        self.assertEqual(self.g.calls, [])

    def test_replay_never_repeats_effects(self):
        self.assertTrue(self.full()[0])
        n = len(self.g.calls)
        for op, x in (("setup", ""), ("inspect", ""), ("create", " %s %s" % (VG, POOL))):
            self.assertFalse(self.call(req(op, x))[0])
        self.assertFalse(any(c[0] in ("vgcreate", "lvcreate", "./guest_inventory") for c in self.g.calls[n:]))

    def test_interrupted_attempt_is_fatal(self):
        self.g.override[P.LVCREATE] = (1, b"", b"")
        self.assertFalse(self.call(req("setup"))[0])
        del self.g.override[P.LVCREATE]
        self.g.state = "blank"
        self.assertFalse(self.call(req("setup"))[0])
        self.assertFalse(self.call(req("inspect"))[0])
        self.assertEqual(self.g.calls.count(P.VGCREATE), 1)

    def test_out_of_order(self):
        self.assertEqual(self.call(req("inspect")), (False, res("inspect").split(b"\n")[0] + b"\n"))
        self.assertFalse(self.call(req("create", " %s %s" % (VG, POOL)))[0])
        self.assertNotIn(P.VGCREATE, self.g.calls)

    def test_bad_frames(self):
        for data in (b"", req("setup")[:-1], req("setup") * 2, req("setup").replace(RUN.encode(), b"f" * 32),
                     req("setup").replace(BOOT.encode(), b"b" * 8 + BOOT[8:].encode()),
                     req("setup")[:-1] + b" x\n", b"x" * 600, req("setup").replace(b"csi1", b"csi3")):
            self.assertFalse(self.call(data)[0])
        self.assertEqual([c for c in self.g.calls if c[0] == "vgcreate"], [])

    def test_foreign_identity_and_files(self):
        for p, v in (("/sys/class/dmi/id/product_uuid", "x"), ("/proc/sys/kernel/hostname", "csi2"),
                     ("/sys/block/vdb/size", "1")):
            setUp_val = Path(self.d + p).read_text()
            with open(self.d + p, "w") as f:
                f.write(v + "\n")
            self.assertEqual(self.call(req("setup")), (False, b""))
            with open(self.d + p, "w") as f:
                f.write(setUp_val)
        os.chmod(self.d + "/root/initial-plan", 0o644)
        self.assertFalse(self.call(req("setup"))[0])

    def test_missing_or_wrong_scan_receipt(self):
        os.unlink(self.d + "/root/initial-scanned")
        self.assertFalse(self.call(req("setup"))[0])
        self.priv("/root/initial-scanned", SCAN.replace(BOOT, "c" * 8 + BOOT[8:]))
        self.assertFalse(self.call(req("setup"))[0])
        self.assertNotIn(P.VGCREATE, self.g.calls)

    def test_failed_command_with_valid_stdout(self):
        self.g.override[P.PVS] = (5, ("  /dev/vdb:csilab:%s\n" % PV).encode(), b"")
        self.assertFalse(self.call(req("setup"))[0])

    def test_wrong_pv_and_unexpected_lv(self):
        self.g.override[P.PVS] = (0, b"  /dev/vdc:csilab:" + PV.encode() + b"\n", b"")
        self.assertFalse(self.call(req("setup"))[0])
        self.setUp()
        self.assertTrue(self.call(req("setup"))[0])
        self.g.override[P.LVS] = (0, (POOLROW + POOLROW.replace(":pool:", ":extra:")).encode(), b"")
        self.assertFalse(self.call(req("inspect"))[0])

    def test_create_wrong_pins_and_witness(self):
        self.assertTrue(self.call(req("setup"))[0] and self.call(req("inspect"))[0])
        self.assertFalse(self.call(req("create", " %s %s" % (POOL, VG)))[0])
        self.assertFalse(self.call(req("create", " %s %s" % (VG, POOL)))[0])  # attempt spent

    def test_mismatched_witness_and_deactivation_failure(self):
        for bad in ("witness", "deact"):
            self.setUp()
            self.assertTrue(self.call(req("setup"))[0] and self.call(req("inspect"))[0])
            if bad == "deact":
                self.g.override[P.VGCHANGE] = (0, b"", b"err")
            else:
                self.g.override[P.LVS] = (0, (POOLROW + TRIALROW.replace(LV, PV.replace("Pv", "Qx"))).encode(), b"")
            ok, out = self.call(req("create", " %s %s" % (VG, POOL)))
            self.assertFalse(ok)
            self.assertNotIn(b"result-v1", out)
            self.assertFalse(os.path.exists(self.d + "/root/initial-done-create"))


    def test_foreign_tag_and_wrong_intent_with_matching_witness(self):
        for name, value in (("INTENT", INTENT.replace("token=7", "token=8")),
                            ("TRIALROW", TRIALROW.replace(TAG, TAG[:-1] + "b"))):
            with self.subTest(field=name), mock.patch(__name__ + "." + name, value):
                self.setUp()
                self.assertFalse(self.full()[0])
                self.assertFalse(Path(self.d, "root/lifecycle/oracle").exists())
                self.assertNotIn(P.VGCHANGE, self.g.calls)

    def test_preflight_faults(self):
        for path, data in (("/proc/swaps", "Filename Type\n/dev/vdb"),
                           ("/proc/self/mountinfo", "1 0 253:16 / / rw - x y z\n"),
                           ("/sys/block/vdb/serial", "csi1\n"),
                           ("/run/drbd-csi/lvm/lvm.conf", "foreign\n")):
            with self.subTest(path=path):
                self.setUp()
                self.priv(path, data)
                self.assertFalse(self.call(req("setup"))[0])
                self.assertFalse(self.g.calls)

    def test_prior_attempt_substitution(self):
        self.assertTrue(self.call(req("setup"))[0])
        self.priv("/root/initial-attempt-setup", "other\n")
        self.assertFalse(self.call(req("inspect"))[0])


if __name__ == "__main__":
    unittest.main()
