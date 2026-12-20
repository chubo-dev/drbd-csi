"""Mock-only tests for the read-only guards in lifecycle.sh (issue #10).

Only the block between "# BEGIN read-only guards" and "# END read-only
guards" is extracted. Every command it calls resolves to a mock in a
temporary directory; PATH contains nothing else apart from a few named
coreutils copied in by symlink. vdb_node is redefined because block-node
tests cannot be mocked through PATH. No device, host identity or LVM state
is read and no effect command exists in the test shell.
"""

import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "lifecycle.sh"
BEGIN = "# BEGIN read-only guards\n"
END = "# END read-only guards\n"
EFFECTS = ("lvextend", "lvcreate", "lvremove", "vgcreate", "mkfs", "mount",
           "rm ", "mv ", "sync")
UTILS = ("cmp", "printf")
VALID_ROW = "  /dev/vdb:csilab   "
CHECK_BLANK = ('require_output "blank-v1 $host 2147483648" '
               './guest_inventory check-blank "$host"')


def find_shell():
    busybox = shutil.which("busybox")
    if busybox:
        return [busybox, "ash"]
    for name in ("ash", "bash"):
        path = shutil.which(name)
        if path:
            return [path]
    return None


def guards():
    text = SCRIPT.read_text()
    start = text.index(BEGIN)
    end = text.index(END, start)
    return text[start + len(BEGIN):end]


class GuardBlock(unittest.TestCase):
    def test_block_has_definitions_only(self):
        block = guards()
        for effect in EFFECTS:
            self.assertNotIn(effect, block)
        # guest_inventory is only tested for presence; wipefs only probes.
        for line in block.splitlines():
            if "guest_inventory" in line and not line.startswith("#"):
                self.assertEqual(line.strip(), "[ -x ./guest_inventory ]")
            if "wipefs" in line and not line.startswith("#"):
                self.assertEqual(line.strip(),
                                 "require_empty wipefs -n --noheadings --output TYPE /dev/vdb")
        # Only assignments, comments and function bodies at top level.
        depth = 0
        for line in block.splitlines():
            if depth == 0 and line and not line.startswith("#"):
                self.assertTrue(line.endswith("() {") or line == "nl='"
                                or line == "'", line)
            depth += line.endswith("{") - (line == "}")
        self.assertEqual(depth, 0)

    def test_gate_precedes_each_effect(self):
        lines = SCRIPT.read_text().splitlines()
        for i, line in enumerate(lines):
            s = line.strip()
            if s.startswith("lvextend "):
                self.assertEqual(lines[i - 1].strip(), "guest_identity")
            if s.startswith("mkfs.ext4 "):
                self.assertEqual(lines[i - 1].strip(), "check_trial")
                self.assertEqual(lines[i - 2].strip(), "guest_identity")
        body = SCRIPT.read_text().split(END, 1)[1]
        prov, rest = body.split("\nesac\n\n", 1)
        self.assertTrue(rest.startswith("guest_identity\n"))
        expected = {
            "provision": ("768M", "8M", "create"),
            "provision-pressure": ("160M", "4M", "create-pressure"),
        }
        steps = [s.strip() for s in prov.splitlines()]
        for mode, (data, meta, action) in expected.items():
            i = steps.index(mode + ")")
            self.assertEqual(steps[i + 1:i + 9], [
                "blank_device",
                CHECK_BLANK,
                "blank_device",
                "vgcreate csilab /dev/vdb",
                "guest_identity",
                f"lvcreate --type thin-pool -L {data} --poolmetadatasize "
                f"{meta} --chunksize 64K -n pool csilab",
                f'set -- {action} "$host"',
                ";;",
            ])
        self.assertEqual(sum("vgcreate" in s for s in steps), 2)
        self.assertEqual(sum("check-blank" in s for s in steps), 2)
        self.assertNotIn("check-blank", rest)
        self.assertNotIn("vgcreate", rest)
        self.assertNotIn("--type thin-pool", rest)
        self.assertNotIn("-f", " ".join(s for s in steps if "create " in s))
        self.assertNotIn("[ \"$(", SCRIPT.read_text())


@unittest.skipIf(find_shell() is None, "no ash or bash")
class GuardBehaviour(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.work = self.tmp / "work"
        (self.work / "lifecycle").mkdir(parents=True)
        for util in UTILS:
            real = shutil.which(util)
            if real:
                os.symlink(real, self.bin / util)
        self.values = {
            "id": ("0", 0),
            "hostname": ("csi1", 0),
            "/sys/class/dmi/id/sys_vendor": ("QEMU", 0),
            "/sys/block/vdb/serial": ("csi1", 0),
            "/sys/block/vdb/dev": ("253:16", 0),
            "/sys/block/vdb/size": ("4194304", 0),
        }
        self.pvs = [(VALID_ROW, 0)]
        # Read-only probes keyed by "$*"; any other arguments fail.
        self.cmds = {
            "lsblk": {"-dnro MAJ:MIN /dev/vdb": ("253:16\n", 0),
                      "-nro NAME /dev/vdb": ("vdb\n", 0),
                      "-nro MOUNTPOINTS /dev/vdb": ("\n", 0)},
            "ls": {"-A /sys/block/vdb/holders": ("", 0)},
            "wipefs": {"-n --noheadings --output TYPE /dev/vdb": ("", 0)},
            "vgs": {"--noheadings -o vg_name": ("", 0)},
        }

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def mock(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(stat.S_IRWXU)

    def write_mocks(self):
        for name in ("id", "hostname"):
            out, rc = self.values[name]
            self.mock(name, f"printf '%s\\n' '{out}'\nexit {rc}\n")
        cases = "".join(
            f"{p}) printf '%s\\n' '{o}'; exit {r} ;;\n"
            for p, (o, r) in self.values.items() if p.startswith("/sys/"))
        real_cat = shutil.which("cat")
        self.mock("cat", f'case "$1" in\n{cases}'
                  f'/*) exit 97 ;;\n*) exec {real_cat} "$@" ;;\nesac\n')
        # One response per call; a call beyond the list fails.
        count = self.tmp / "pvs.count"
        count.write_text("0")
        body = f'n=$(read -r c < {count}; echo $c)\n'
        body += f'echo $((n + 1)) > {count}\ncase "$n" in\n'
        for i, (out, rc) in enumerate(self.pvs):
            body += f"{i}) printf '%s' '{out}'; exit {rc} ;;\n"
        body += "esac\nexit 98\n"
        self.mock("pvs", body)
        for name, table in self.cmds.items():
            cases = "".join(f"'{a}') printf '%s' '{o}'; exit {r} ;;\n"
                            for a, (o, r) in table.items())
            self.mock(name, f'case "$*" in\n{cases}esac\nexit 96\n')

    def run_shell(self, steps, uuid="u-1"):
        (self.work / "sentinel").unlink(missing_ok=True)
        self.write_mocks()
        program = ("set -eu\nset -o pipefail\nhost=csi1\n"
                   "LVM_SYSTEM_DIR=$PWD/lvm\n"
                   f"uuid='{uuid}'\n" + guards() +
                   "vdb_node() { :; }\n" + steps +
                   "\n: > sentinel\n")
        env = {"PATH": str(self.bin), "LC_ALL": "C"}
        proc = subprocess.run(find_shell() + ["-c", program],
                              cwd=self.work, env=env,
                              capture_output=True, text=True, timeout=20)
        return proc.returncode, (self.work / "sentinel").exists()

    def assert_passes(self, steps="guest_identity"):
        rc, sentinel = self.run_shell(steps)
        self.assertEqual(rc, 0)
        self.assertTrue(sentinel)

    def assert_stops(self, steps="guest_identity"):
        rc, sentinel = self.run_shell(steps)
        self.assertNotEqual(rc, 0)
        self.assertFalse(sentinel)

    # Caller-retained history guard for recover. Saved guest records are
    # written coherently; only the literal arguments vary.
    H_VG = "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-012345"
    H_POOL = "Po0l00-0000-0000-0000-0000-0000-000000"
    H_LV = "Lv0123-4567-89ab-cdef-ghij-klmn-opqrst"
    H_BOOT = "a1111111-1111-4111-8111-111111111111"
    H_NOW = "22222222-2222-4222-8222-222222222222"
    H_OTHER_BOOT = "33333333-3333-4333-8333-333333333333"
    H_OTHER_LV = "Zz0123-4567-89ab-cdef-ghij-klmn-opqrst"

    def history(self, args, saved=None, now=None):
        lc = self.work / "lifecycle"
        vg, pool, boot, lv = saved or (self.H_VG, self.H_POOL, self.H_BOOT,
                                        self.H_LV)
        (lc / "identity").write_text(f"{vg} {pool}\n")
        (lc / "boot").write_text(f"{boot}\n")
        (lc / "oracle").write_text(f"  {lv}\n")
        quoted = " ".join("'" + a + "'" for a in args)
        return self.run_shell(f"boot='{self.H_NOW if now is None else now}'\n"
                              f"retained_history {quoted}\n"
                              # Literal values retained unchanged.
                              f'[ "$rboot" = "{args[4] if len(args) > 4 else ""}" ]')

    def good(self):
        return ["recover", "csi1", self.H_VG, self.H_POOL, self.H_BOOT,
                self.H_LV]

    def test_history_matching_passes(self):
        rc, sentinel = self.history(self.good())
        self.assertEqual(rc, 0)
        self.assertTrue(sentinel)

    def assert_history_stops(self, args, **kw):
        rc, sentinel = self.history(args, **kw)
        self.assertNotEqual(rc, 0, args)
        self.assertFalse(sentinel, args)

    def test_history_arity(self):
        g = self.good()
        self.assert_history_stops(g[:2])  # old CLI
        self.assert_history_stops(g[:5])
        self.assert_history_stops(g + ["x"])
        self.assert_history_stops(["create"] + g[1:])

    def test_history_malformed_or_empty(self):
        for i, bad in [(2, ""), (3, ""), (4, ""), (5, ""),
                       (2, "bad"), (5, "bad"), (4, "bad"),
                       (4, self.H_BOOT.upper()), (5, self.H_LV + "x"),
                       (2, "aBcDeF-gHiJ-kLmN-oPqR-sTuV-wXyZ-01234;")]:
            args = self.good()
            args[i] = bad
            self.assert_history_stops(args)

    def test_history_malformed_even_when_saved_matches(self):
        for i in range(2, 6):
            args = self.good()
            args[i] = "-" + args[i][1:]
            self.assert_history_stops(args, saved=args[2:])
        self.assert_history_stops(self.good(), now="bad")
        self.assert_history_stops(self.good(), now="-" + self.H_NOW[1:])

    def test_history_switched_fields(self):
        g = self.good()
        self.assert_history_stops([g[0], g[1], g[3], g[2], g[4], g[5]])
        self.assert_history_stops([g[0], g[1], g[2], g[5], g[4], g[3]])
        self.assert_history_stops([g[0], g[1], g[2], g[3], g[5], g[4]])

    def test_history_coherent_replacement(self):
        # Guest records coherently replaced with other valid values: the
        # externally retained literals no longer match.
        self.assert_history_stops(
            self.good(), saved=(self.H_VG, self.H_POOL, self.H_OTHER_BOOT,
                                self.H_LV))
        self.assert_history_stops(
            self.good(), saved=(self.H_VG, self.H_POOL, self.H_BOOT,
                                self.H_OTHER_LV))
        self.assert_history_stops(
            self.good(), saved=(self.H_POOL, self.H_VG, self.H_BOOT,
                                self.H_LV))

    def test_history_same_boot(self):
        self.assert_history_stops(self.good(), now=self.H_BOOT)
        self.assert_history_stops(self.good(), now="")

    def test_history_missing_record(self):
        rc, _ = self.history(self.good())
        self.assertEqual(rc, 0)
        (self.work / "lifecycle" / "oracle").unlink()
        rc, sentinel = self.run_shell(
            f"boot='{self.H_NOW}'\nretained_history "
            + " ".join("'" + a + "'" for a in self.good()))
        self.assertNotEqual(rc, 0)
        self.assertFalse(sentinel)

    def test_history_precedes_recovery_and_retained_args(self):
        text = SCRIPT.read_text()
        body = text.split("recover)\n", 1)[1].split("\n    ;;\n", 1)[0]
        lines = [s.strip() for s in body.splitlines() if s.strip()]
        self.assertEqual(lines[1], 'retained_history "$@"')
        first_call = next(i for i, s in enumerate(lines)
                          if "./guest_inventory" in s)
        self.assertGreater(first_call, 1)
        for s in lines:
            if "apply-delete" in s:
                self.assertNotIn('"$vg"', s)
                self.assertNotIn('"$pool"', s)
        fmt = next(i for i, s in enumerate(lines) if s.startswith("mkfs.ext4"))
        alloc = next(i for i, s in enumerate(lines) if "check-allocation" in s)
        self.assertLess(alloc, fmt)

    def test_valid_padded_row(self):
        self.assert_passes()

    def test_valid_unpadded_row(self):
        self.pvs = [("/dev/vdb:csilab\n", 0)]
        self.assert_passes()

    def test_failure_after_matching_row(self):
        self.pvs = [(VALID_ROW, 9)]
        self.assert_stops()

    def test_bad_rows(self):
        for row in ("/dev/vdb:csilab\n\n", "", "   ", "/dev/vdb:csilab:", "/dev/vdb : csilab",
                    "/dev/vdb:csi lab", "\t/dev/vdb:csilab", "/dev/vdc:csilab",
                    "/dev/vdb:other", "/dev/vdb", "/dev/vdb:csilab\n  /dev/vdc:csilab",
                    "  /dev/vdc:x\n  /dev/vdb:csilab", "/dev/vdb:csilab\n "):
            with self.subTest(row=row):
                self.pvs = [(row, 0)]
                self.assert_stops()

    def test_identity_mismatch_or_failure(self):
        bad = {
            "id": "1", "hostname": "csi10",
            "/sys/class/dmi/id/sys_vendor": "Other",
            "/sys/block/vdb/serial": "csi2",
            "/sys/block/vdb/dev": "253:0",
            "/sys/block/vdb/size": "4194305",
        }
        for key, wrong in bad.items():
            good = self.values[key]
            for value in ((wrong, 0), (good[0], 3), ("", 0)):
                with self.subTest(key=key, value=value):
                    self.values[key] = value
                    self.assert_stops()
            self.values[key] = good

    def test_second_preflight_failure(self):
        # Boot one passes; the repeated gate fails after valid output.
        self.pvs = [(VALID_ROW, 0), (VALID_ROW, 5)]
        self.assert_stops("guest_identity\n: > first\nguest_identity")
        self.assertTrue((self.work / "first").exists())

    def test_second_preflight_wrong_row(self):
        self.pvs = [(VALID_ROW, 0), ("/dev/vdb:csilab\n/dev/vdc:csilab", 0)]
        self.assert_stops("guest_identity\nguest_identity")

    def test_second_preflight_passes(self):
        self.pvs = [(VALID_ROW, 0), ("/dev/vdb:csilab", 0)]
        self.assert_passes("guest_identity\nguest_identity")

    def test_single_line_rejects_extra_rows(self):
        for value in (("253:16\n\n", 0), ("253:16\nx", 0)):
            with self.subTest(value=value):
                self.cmds["lsblk"]["-dnro MAJ:MIN /dev/vdb"] = value
                self.blank()
                self.assert_stops("blank_device")

    # Blank preflight before vgcreate. The mocked pvs answers the blank
    # pv_name report first, then the post-vgcreate pv_row.
    def blank(self):
        lifecycle = self.work / "lifecycle"
        if lifecycle.is_dir() and not lifecycle.is_symlink():
            lifecycle.rmdir()
        (self.work / "lvm").mkdir(exist_ok=True)
        (self.work / "lvm" / "lvm.conf").write_text("devices {}\n")
        inv = self.work / "guest_inventory"
        inv.write_text("#!/bin/sh\nexit 95\n")
        inv.chmod(stat.S_IRWXU)
        self.pvs = [("", 0), (VALID_ROW, 0)]

    def test_blank_passes(self):
        for empty in ("", "\n"):
            with self.subTest(empty=empty):
                self.blank()
                self.pvs = [(empty, 0), (VALID_ROW, 0)]
                self.cmds["vgs"]["--noheadings -o vg_name"] = (empty, 0)
                self.assert_passes("blank_device\nguest_identity")

    def test_blank_probe_failures(self):
        bad = {
            ("lsblk", "-dnro MAJ:MIN /dev/vdb"): ["253:0\n", "", "\n"],
            ("lsblk", "-nro NAME /dev/vdb"): ["vdb\nvdb1\n", "vdb1\n", "",
                                              "vdb\n\n"],
            ("ls", "-A /sys/block/vdb/holders"): ["dm-0\n", "\n\n"],
            ("lsblk", "-nro MOUNTPOINTS /dev/vdb"): ["/mnt\n", "\n\n",
                                                     "\n/mnt\n"],
            ("wipefs", "-n --noheadings --output TYPE /dev/vdb"):
                ["LVM2_member\n", "dos\n", "\n\n"],
            ("vgs", "--noheadings -o vg_name"): ["  csilab\n", "\n\n"],
        }
        for (cmd, args), outputs in bad.items():
            good = self.cmds[cmd][args]
            # Wrong output, and matching output followed by failure.
            for value in [(o, 0) for o in outputs] + [(good[0], 4)]:
                with self.subTest(cmd=cmd, args=args, value=value):
                    self.cmds[cmd][args] = value
                    self.blank()
                    self.assert_stops("blank_device")
            self.cmds[cmd][args] = good

    def test_blank_identity_failures(self):
        for key, wrong in (("/sys/block/vdb/serial", "csi2"),
                           ("/sys/block/vdb/dev", "253:0"),
                           ("hostname", "csi10")):
            good = self.values[key]
            for value in ((wrong, 0), (good[0], 3)):
                with self.subTest(key=key, value=value):
                    self.values[key] = value
                    self.blank()
                    self.assert_stops("blank_device")
            self.values[key] = good

    def test_blank_existing_pv(self):
        for value in (("  /dev/vdb\n", 0), ("", 6), ("\n\n", 0)):
            with self.subTest(value=value):
                self.blank()
                self.pvs = [value]
                self.assert_stops("blank_device")

    def test_blank_lifecycle_state(self):
        self.blank()
        (self.work / "lifecycle").mkdir()
        self.assert_stops("blank_device")
        (self.work / "lifecycle").rmdir()
        os.symlink("/nonexistent", self.work / "lifecycle")
        self.assert_stops("blank_device")

    def test_blank_missing_setup(self):
        self.blank()
        (self.work / "lvm" / "lvm.conf").write_text("")
        self.assert_stops("blank_device")
        self.blank()
        (self.work / "guest_inventory").unlink()
        self.assert_stops("blank_device")

    # The caller sequence before vgcreate in both branches, with a mocked
    # guest_inventory in the work directory (no real device is touched).
    def gate(self, body):
        self.blank()
        self.pvs = [("", 0), ("", 0)]
        inv = self.work / "guest_inventory"
        inv.write_text('#!/bin/sh\n[ "$*" = "check-blank csi1" ] || exit 94\n'
                       ': >> calls\n' + body)
        inv.chmod(stat.S_IRWXU)
        return f"blank_device\n{CHECK_BLANK}\nblank_device"

    def test_check_blank_gate_passes(self):
        steps = self.gate("printf 'blank-v1 csi1 2147483648\\n'\n")
        self.assert_passes(steps)
        self.assertEqual((self.work / "calls").read_text(), "")

    def test_check_blank_gate_refusals(self):
        for body in ("printf 'blank-v1 csi1 2147483648\\n'\nexit 1\n",
                     "exit 1\n",
                     "printf 'blank-v1 csi1 2147483647\\n'\n",
                     "printf 'blank-v1 csi2 2147483648\\n'\n",
                     "printf 'blank-v1 csi1 2147483648\\nx\\n'\n",
                     "printf 'blank-v1 csi1 2147483648\\n\\n'\n",
                     ""):
            with self.subTest(body=body):
                self.assert_stops(self.gate(body))
                (self.work / "calls").unlink(missing_ok=True)

    def test_check_blank_not_run_after_failed_preflight(self):
        steps = self.gate("printf 'blank-v1 csi1 2147483648\\n'\n")
        self.cmds["ls"]["-A /sys/block/vdb/holders"] = ("dm-0\n", 0)
        self.assert_stops(steps)
        self.assertFalse((self.work / "calls").exists())

    def test_second_blank_device_after_check(self):
        steps = self.gate("printf 'blank-v1 csi1 2147483648\\n'\n")
        self.pvs = [("", 0), ("  /dev/vdb\n", 0)]
        self.assert_stops(steps)
        self.assertTrue((self.work / "calls").exists())

    def test_changed_pv_row_after_vgcreate(self):
        for row in (("/dev/vdb:other", 0), (VALID_ROW, 7),
                    ("/dev/vdb:csilab\n/dev/vdc:csilab", 0)):
            with self.subTest(row=row):
                self.blank()
                self.pvs = [("", 0), row]
                self.assert_stops("blank_device\n: > blank\nguest_identity")
                self.assertTrue((self.work / "blank").exists())
                (self.work / "blank").unlink()

    def write_marker(self, intent, marker):
        (self.work / "lifecycle" / "intent").write_bytes(intent)
        (self.work / "lifecycle" / "delete-attempt").write_bytes(marker)

    def test_marker_exact(self):
        self.write_marker(b"i v2 x\n", b"drbd-csi-delete v1 lv=u-1 i v2 x\n")
        self.assert_passes("marker_matches")

    def test_marker_rejects(self):
        intent = b"i v2 x\n"
        good = b"drbd-csi-delete v1 lv=u-1 i v2 x\n"
        for marker in (good[:20], good[:-1], good + b"\n",
                       good.replace(b"u-1", b"u-2"), good + good, b""):
            with self.subTest(marker=marker):
                self.write_marker(intent, marker)
                self.assert_stops("marker_matches")

    def test_marker_unreadable_intent(self):
        self.write_marker(b"i v2 x\n", b"drbd-csi-delete v1 lv=u-1 i v2 x\n")
        (self.work / "lifecycle" / "intent").chmod(0)
        if os.access(self.work / "lifecycle" / "intent", os.R_OK):
            self.skipTest("running with read override")
        self.assert_stops("marker_matches")

    def test_marker_missing_intent(self):
        self.write_marker(b"", b"drbd-csi-delete v1 lv=u-1 ")
        (self.work / "lifecycle" / "intent").unlink()
        self.assert_stops("marker_matches")


if __name__ == "__main__":
    unittest.main()
