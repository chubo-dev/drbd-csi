"""Issue 12 paired boot config tests. RENDERED/MOCK EVIDENCE ONLY: no Alpine
boot, reboot, DRBD binding or LV zero proof is produced here."""

import base64
import hashlib
import json
import os
import struct
import sys
import unittest
from unittest import mock

import initial_pair_boot_config as B
import initial_pair_iso as I
import initial_pair_loader as L
import initial_pair_nocloud as N
import initial_qmp
import test_initial_pair_nocloud as TN
import test_initial_pair_payload as TP

_Stop = initial_qmp._Stop
PINS = TN.PINS


def key(seed):
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes([seed]) * 32
    return "ssh-ed25519 " + base64.b64encode(blob).decode("ascii")


KEYS = (key(1), key(2))
PREREQ = ("drbd-lts-virt", "6.6.1-0-virt")  # test token only; real pairing undecided


def user_files(user):
    doc = json.loads(user[len(B.HEADER):])
    return doc, {f["path"]: (f["permissions"], base64.b64decode(f["content"]))
                 for f in doc["write_files"]}


class RenderTest(unittest.TestCase):
    def test_fixed_sole_endpoint_and_order(self):
        doc, files = user_files(B.render_user(b"wrapper", KEYS[0], PREREQ))
        self.assertEqual(doc["runcmd"], [["/bin/sh", B.SETUP]])
        self.assertEqual([f["path"] for f in doc["write_files"]],
                         [B.ENTRY, B.SSHD_CONFIG, B.KEYS, B.SUMS, B.LOCAL, B.SETUP])
        sshd = files[B.SSHD_CONFIG][1].decode()
        for line in ("Port 2222", "PasswordAuthentication no", "AllowAgentForwarding no",
                     "AllowTcpForwarding no", "DisableForwarding yes", "PermitTTY no",
                     "AuthenticationMethods publickey",
                     "ForceCommand /usr/bin/python3 /root/initial-entry"):
            self.assertIn(line + "\n", sshd)
        self.assertNotIn("Subsystem", sshd)
        self.assertEqual(sshd.count("Port "), 1)
        self.assertEqual(files[B.KEYS][1].decode(),
                         'restrict,command="/usr/bin/python3 /root/initial-entry" %s\n' % KEYS[0])
        sums = files[B.SUMS][1].decode()
        for path in (B.ENTRY, B.SSHD_CONFIG, B.KEYS):
            self.assertIn("%s  %s\n" % (hashlib.sha256(files[path][1]).hexdigest(),
                                        path.lstrip("/")), sums)
        setup = files[B.SETUP][1].decode()
        self.assertLess(setup.index("rm -f /run/initial-ready"), setup.index("apk add"))
        self.assertLess(setup.index("apk add"), setup.index("rc-update add local"))
        self.assertIn("drbd-lts-virt", setup)
        local = files[B.LOCAL][1].decode()
        order = [local.index(s) for s in ("rm -f /run/initial-ready", "uname -r", "modprobe drbd",
                                          "sha256sum -c", "sshd -t", "/usr/sbin/sshd -f",
                                          ": > /run/initial-ready")]
        self.assertEqual(order, sorted(order))
        self.assertTrue(local.startswith("#!/bin/sh\nset -eu\n"))

    def test_negative_keys(self):
        bad = [key(1) + " comment", "ssh-rsa " + key(1)[12:], key(1) + "\n",
               'command="sh" ' + key(1), key(1)[:-4] + "AAA=", "ssh-ed25519 " + "A" * 68,
               key(1).replace("A", "-", 1), b"bytes", None,
               "-----BEGIN OPENSSH PRIVATE KEY-----"]
        for k in bad:
            with self.assertRaises(_Stop):
                B.public_key(k)

    def test_negative_hostname_and_prereq(self):
        for h in ("", "Side0", "a;b", "a b", "-a", "a" * 64, "x\n", None):
            with self.assertRaises(_Stop):
                B.meta_data("r", 0, h)
        for p in (None, ("drbd", "6"), ("a b", "6.6.1-0-virt"), ("lvm2", "6.6.1-0-virt"),
                  ["drbd", "6.6.1-0-virt"], ("drbd;x", "6.6.1-0-virt")):
            with self.assertRaises(_Stop):
                B.prerequisite(p)

    def test_altered_readback_refused(self):
        user = B.render_user(b"w", KEYS[0], PREREQ)
        B.check_user(user, b"w", KEYS[0], PREREQ)
        doc = json.loads(user[len(B.HEADER):])
        doc["write_files"][1]["content"] = base64.b64encode(b"Port 22\n").decode()
        alt = B.HEADER + json.dumps(doc).encode() + b"\n"
        for data in (alt, user.replace(b"runcmd", b"bootcmd"), user + b" "):
            with self.assertRaises(_Stop):
                B.check_user(data, b"w", KEYS[0], PREREQ)
        with self.assertRaises(_Stop):
            B.check_user(user, b"w", KEYS[1], PREREQ)


class StageBootTest(TN.NoCloudTest):
    def setUp(self):
        super().setUp()
        self.prereqs = []

    def prereq(self, i, host):
        self.prereqs.append((i, host))
        return PREREQ

    def bstage(self, build=None, keys=KEYS, prereq=None, pairs=TP.PAIRS):
        return N.stage_boot(self.parent, TP.RUN, pairs, TP.SCRIPT, TP.BINARY, TP.BOOT, PINS,
                            keys, prereq or self.prereq, self.guard,
                            build or self.builder(), self.accept)

    def altered_port(self, user):
        # The daemon configuration is a base64 field in the NoCloud document.
        doc, files = user_files(user)
        config = files[B.SSHD_CONFIG][1]
        self.assertEqual(config.count(b"Port 2222\n"), 1)
        altered = config.replace(b"Port 2222\n", b"Port 2223\n")
        field = next(f for f in doc["write_files"] if f["path"] == B.SSHD_CONFIG)
        field["content"] = base64.b64encode(altered).decode("ascii")
        out = B.HEADER + json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        self.assertNotEqual(user, out)
        return out

    def test_planned_identities_and_accept(self):
        self.fresh("ok")
        self.assertEqual(self.bstage(), "accepted")
        self.assertEqual(self.prereqs, [(0, TP.PAIRS[0][0]), (1, TP.PAIRS[1][0])])
        for i, media, meta, user in self.builds:
            self.assertEqual(json.loads(meta)["local-hostname"], TP.PAIRS[i][0])
            with open(os.path.join(media, "plan"), "rb") as f:
                expected = (hashlib.sha256(f.read()).hexdigest(),) + PINS
            _, files = user_files(user)
            self.assertEqual(files[B.ENTRY][1], L.render(TP.BOOT, expected))
            self.assertIn(KEYS[i], files[B.KEYS][1].decode())

    def test_altered_config_side_swap_never_accepts(self):
        def alter(i, result):
            image, rb = result
            rb = dict(rb)
            rb["user-data"] = self.altered_port(rb["user-data"])
            return image, rb

        def swap(i, result):
            image, rb = result
            rb = dict(rb)
            rb["meta-data"] = B.meta_data(TP.RUN, i, TP.PAIRS[1 - i][0])
            return image, rb
        for k, m in enumerate((alter, swap)):
            self.fresh("m%d" % k)
            self.builds = []
            with self.assertRaises(_Stop):
                self.bstage(build=self.builder(m))
            self.assertEqual(self.accepts, [])
        self.fresh("keys")
        with self.assertRaises(_Stop):
            self.bstage(keys=(KEYS[0], KEYS[0]))
        self.fresh("hosts")
        with self.assertRaises(_Stop):
            self.bstage(pairs=(TP.PAIRS[0], (TP.PAIRS[0][0],) + tuple(TP.PAIRS[1][1:])))
        self.assertEqual(self.accepts, [])

    def test_prerequisite_failure_is_terminal_before_build(self):
        def failing(i, host):
            self.prereqs.append((i, host))
            if i == 1:
                raise RuntimeError("no")
            return PREREQ
        for k, p in enumerate((failing, lambda i, h: ("drbd", "bad"))):
            self.fresh("p%d" % k)
            self.builds = []
            with self.assertRaises(_Stop):
                self.bstage(prereq=p)
            self.assertEqual(self.accepts, [])
            self.assertEqual([b[0] for b in self.builds], [0] if k == 0 else [])
        self.assertEqual(self.prereqs, [(0, TP.PAIRS[0][0]), (1, TP.PAIRS[1][0])])

    def test_diagnostic_stage_unchanged(self):
        self.fresh("diag")
        self.assertEqual(self.stage(), "accepted")
        self.assertEqual(self.builds[0][2], N.meta_data(TP.RUN, 0))

    @unittest.skipUnless(sys.platform == "darwin" and os.path.isfile(I.TOOL),
                         "requires trusted macOS /usr/bin/bsdtar")
    def test_real_iso_boot_stage(self):
        self.fresh("iso")
        out = I.stage_boot(self.parent, TP.RUN, TP.PAIRS, TP.SCRIPT, TP.BINARY, TP.BOOT, PINS,
                           KEYS, self.prereq, self.guard, self.accept)
        self.assertEqual(out, "accepted")
        for i, (image, digest) in enumerate(self.accepts[0]):
            rb = I.parse(I._run(I.READ, image, I.TAR_MAX, self.guard))
            self.assertEqual(json.loads(rb["meta-data"])["local-hostname"], TP.PAIRS[i][0])
            _, files = user_files(rb["user-data"])
            self.assertIn("Port 2222\n", files[B.SSHD_CONFIG][1].decode())
            self.assertEqual(B.check_user(rb["user-data"], files[B.ENTRY][1], KEYS[i], PREREQ),
                             True)

    @unittest.skipUnless(sys.platform == "darwin" and os.path.isfile(I.TOOL),
                         "requires trusted macOS /usr/bin/bsdtar")
    def test_real_iso_altered_readback_refused(self):
        self.fresh("isoalt")
        real = I.parse

        def parse(blob):
            rb = real(blob)
            if "user-data" in rb:
                rb["user-data"] = self.altered_port(rb["user-data"])
            return rb
        with mock.patch.object(I, "parse", parse), self.assertRaises(_Stop):
            I.stage_boot(self.parent, TP.RUN, TP.PAIRS, TP.SCRIPT, TP.BINARY, TP.BOOT, PINS,
                         KEYS, self.prereq, self.guard, self.accept)
        self.assertEqual(self.accepts, [])


if __name__ == "__main__":
    unittest.main()
