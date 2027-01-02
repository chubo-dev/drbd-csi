"""Issue 12 paired boot config tests. RENDERED/MOCK EVIDENCE ONLY: no Alpine
boot, reboot, DRBD binding or LV zero proof is produced here."""

import base64
import hashlib
import io
import json
import os
import shlex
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
import test_initial_pair_loader as TL
import initial_pair_boot as BOOT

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
                     "ForceCommand " + B.FORCE):
            self.assertIn(line + "\n", sshd)
        self.assertNotIn("Subsystem", sshd)
        self.assertEqual(sshd.count("Port "), 1)
        self.assertEqual(files[B.KEYS][1].decode(),
                         'restrict,command="%s" %s\n' % (B.FORCE, KEYS[0]))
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

    def test_setup_installs_once_before_endpoint(self):
        _, files = user_files(B.render_user(b"wrapper", KEYS[0], PREREQ))
        setup = files[B.SETUP][1].decode()
        ordered = [setup.index(s) for s in (
            "apk add", "unset SSH_ORIGINAL_COMMAND", "/proc/self/mountinfo",
            "/bin/mount -t iso9660 -o ro,nosuid,nodev,noexec /dev/sr0 /mnt",
            B.INSTALL, "exec /bin/sh " + B.LOCAL)]
        self.assertEqual(ordered, sorted(ordered))
        self.assertNotIn(B.INSTALL, files[B.LOCAL][1].decode())
        self.assertEqual(shlex.split(B.FORCE),
                         [B.PYTHON, "-I", "-B", B.ENTRY, "route"])
        self.assertEqual(shlex.split(B.INSTALL),
                         [B.PYTHON, "-I", "-B", B.ENTRY, "install"])

    def test_generated_mount_precheck_refuses_occupied_or_unknown_tree(self):
        code = compile(shlex.split(B._mount_check())[0], "<mount-check>", "exec")
        root = "1 0 11:0 / / rw - tmpfs tmpfs rw\n"
        cases = [(root, [], False, True, True),
                 (root, ["occupied"], False, True, False),
                 (root, [], True, True, False),
                 (root, [], False, False, False),
                 (root + "2 1 11:1 / /mnt ro - iso9660 x ro\n", [], False, True, False),
                 (root + "2 1 11:1 / /mnt/child ro - tmpfs x ro\n", [], False, True, False),
                 ("", [], False, True, False), ("malformed\n", [], False, True, False)]
        for rows, names, link, directory, accepted in cases:
            with mock.patch.object(os.path, "isdir", return_value=directory), \
                    mock.patch.object(os.path, "islink", return_value=link), \
                    mock.patch.object(os, "listdir", return_value=names), \
                    mock.patch("builtins.open", return_value=io.StringIO(rows)):
                if accepted:
                    exec(code, {})
                else:
                    with self.assertRaises(AssertionError):
                        exec(code, {})

    def _rendered_checks(self):
        _, files = user_files(B.render_user(b"wrapper", KEYS[0], PREREQ))
        local = files[B.LOCAL][1].decode()
        lines = local.replace(shlex.quote(B.ENDPOINT_CHECK), "ENDPOINT_SOURCE").splitlines()
        checks = [(i, [B.ENDPOINT_CHECK if x == "ENDPOINT_SOURCE" else x for x in shlex.split(l)]) for i, l in enumerate(lines)
                  if l.startswith(B.PYTHON + " -I -B -c ")]
        return lines, checks

    def test_endpoint_checks_gate_readiness_in_rendered_order(self):
        lines, checks = self._rendered_checks()
        self.assertEqual([c[1][-1] for c in checks], ["pre", "post"])
        self.assertEqual(checks[0][1][4], checks[1][1][4])
        self.assertEqual(checks[0][1][4], B.ENDPOINT_CHECK)
        self.assertEqual(checks[0][1][:4], [B.PYTHON, "-I", "-B", "-c"])
        start = lines.index("/usr/sbin/sshd -f " + B.SSHD_CONFIG)
        ready = lines.index(": > " + B.READY)
        self.assertEqual((checks[0][0], checks[1][0], ready), (start - 1, start + 1, start + 2))
        self.assertEqual(lines[:2], ["#!/bin/sh", "set -eu"])
        self.assertIn("PidFile %s\n" % B.PIDFILE, B.SSHD)

    def test_stock_sshd_stop_and_rc_update_fail_closed(self):
        _, files = user_files(B.render_user(b"wrapper", KEYS[0], PREREQ))
        setup = files[B.SETUP][1].decode()
        self.assertNotIn("|| :", setup)
        self.assertNotIn("2>&1", setup)
        lines = setup.splitlines()
        self.assertIn("/sbin/rc-service sshd stop", lines)
        self.assertIn("[ ! -e /etc/runlevels/default/sshd ]", lines)
        self.assertIn("[ -e /etc/runlevels/default/local ]", lines)
        self.assertLess(lines.index("/sbin/rc-service sshd stop"),
                        lines.index("exec /bin/sh " + B.LOCAL))
        self.assertEqual(setup.count(B.READY), 1)  # only the initial rm

    def _run_check(self, mode, tables, pidfile=b"4242\n", exe="/usr/sbin/sshd",
                   stat_line=None, fds=None, pid_st=None, start_ticks=100,
                   argv=None):
        INO = "55501"
        files = {"/proc/net/tcp": tables[0], "/proc/net/tcp6": tables[1].replace(b"rem_address", b"remote_address", 1) if tables[1] else tables[1],
                 B.PIDFILE: pidfile,
                 "/proc/4242/stat": stat_line if stat_line is not None else
                 ("4242 (sshd) S 1" + " 0" * 17 + " %d 0 0\n" % start_ticks).encode(),
                 "/proc/stat": b"cpu 0\nbtime 1000\n"}
        fds = {"3": "socket:[%s]" % INO, "0": "/dev/null"} if fds is None else fds
        links = {"/proc/4242/exe": exe}
        links.update({"/proc/4242/fd/" + k: v for k, v in fds.items()})

        def fake_open(path, mode="r", *a, **k):
            if path not in files or files[path] is None:
                raise FileNotFoundError(path)
            return io.BytesIO(files[path])

        def fake_readlink(path):
            if path not in links:
                raise FileNotFoundError(path)
            return links[path]

        st = pid_st or os.stat_result((0o100600, 0, 0, 1, 0, 0, 5, 0, 1100, 0))
        err = io.StringIO()
        with mock.patch("builtins.open", fake_open), \
                mock.patch.object(os, "readlink", fake_readlink), \
                mock.patch.object(os, "lstat", return_value=st), \
                mock.patch.object(os.path, "lexists", return_value=True), \
                mock.patch.object(os, "listdir", return_value=list(fds)), \
                mock.patch.object(os, "sysconf", return_value=100), \
                mock.patch("time.sleep"), \
                mock.patch.object(sys, "argv", argv or ["-c", mode]), \
                mock.patch.object(sys, "stderr", err):
            try:
                exec(compile(B.ENDPOINT_CHECK, "<endpoint-check>", "exec"), {})
            except SystemExit as e:
                self.assertEqual(e.code, 1)
                self.assertEqual(err.getvalue(), "initial-endpoint-check-failed\n")
                return False
        self.assertEqual(err.getvalue(), "")
        return True

    HDR = b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

    def _row(self, addr, port, st, ino):
        return ("   0: %s:%s 00000000:0000 %s 00000000:00000000 00:00000000 00000000"
                "     0        0 %s 1 0000000000000000 100 0 0 10 0\n"
                % (addr, port, st, ino)).encode()

    def test_precheck_refuses_any_listener_or_bad_table(self):
        H, r = self.HDR, self._row
        v6 = "0" * 32
        est = r("0100007F", "0016", "01", "7")
        self.assertTrue(self._run_check("pre", (H, H)))
        self.assertTrue(self._run_check("pre", (H + est, H)))
        for tables in ((H + r("00000000", "0016", "0A", "9"), H),
                       (H, H + r(v6, "0016", "0A", "9")),
                       (None, H), (H, None), (b"", H), (b"garbage\n", H),
                       (H + b"   0: zz:0016 x 0A\n", H), (H.rstrip(b"\n"), H),
                       (H + est * 1 + b"x" * (1 << 20), H)):
            self.assertFalse(self._run_check("pre", tables), tables[:1])
        self.assertFalse(self._run_check("pre", (H, H), argv=["-c"]))
        self.assertFalse(self._run_check("other", (H, H)))

    def test_postcheck_requires_sole_listener_held_by_pidfile_sshd(self):
        H, r = self.HDR, self._row
        ok = (H + r("00000000", "08AE", "0A", "55501"), H)
        self.assertTrue(self._run_check("post", ok))
        bad_st = os.stat_result((0o100622, 0, 0, 1, 0, 0, 5, 0, 1100, 0))
        link_st = os.stat_result((0o120777, 0, 0, 1, 0, 0, 5, 0, 1100, 0))
        user_st = os.stat_result((0o100600, 0, 0, 1, 1000, 0, 5, 0, 1100, 0))
        cases = [
            dict(tables=(H, H)),
            dict(tables=(ok[0] + r("00000000", "0016", "0A", "9"), H)),
            dict(tables=(ok[0], H + r("0" * 32, "08AE", "0A", "9"))),
            dict(tables=(H + r("0100007F", "08AE", "0A", "55501"), H)),
            dict(tables=(H + r("00000000", "08AE", "0A", "0"), H)),
            dict(tables=ok, pidfile=None), dict(tables=ok, pidfile=b"abc\n"),
            dict(tables=ok, pidfile=b"4242"), dict(tables=ok, pidfile=b"04242\n"),
            dict(tables=ok, pid_st=bad_st), dict(tables=ok, pid_st=link_st),
            dict(tables=ok, pid_st=user_st),
            dict(tables=ok, exe="/usr/bin/python3"),
            dict(tables=ok, fds={"3": "socket:[999]"}),
            dict(tables=ok, fds={"3": "socket:[55501]", "4": "socket:[55501]"}),
            dict(tables=ok, stat_line=b"4242 (sshd) S 7" + b" 0" * 18 + b"\n"),
            dict(tables=ok, stat_line=b"broken\n"),
            dict(tables=ok, start_ticks=20000),  # PID reused after pidfile written
        ]
        for c in cases:
            tables = c.pop("tables")
            self.assertFalse(self._run_check("post", tables, **c), c)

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

    def test_staged_command_matches_real_wrapper_contract(self):
        self.fresh("caller")
        self.assertEqual(self.bstage(), "accepted")
        for i, media, _, user in self.builds:
            _, files = user_files(user)
            ns = TL.load(files[B.ENTRY][1])
            self.assertEqual(B.PYTHON, ns["_PYTHON"])
            self.assertEqual(ns["_MEDIA"], "/mnt/" + I.DIR.rstrip("/"))
            _, root = self.side(i)
            install = shlex.split(B.INSTALL)[3:]
            route = shlex.split(B.FORCE)[3:]
            self.assertEqual(ns["_run"](root, media, install, {}), 0)
            self.execs.clear()
            with mock.patch.object(os, "execve", self.fake_execve):
                with TL.LoaderTest.boot_error(self, ns, "Uncertain"):
                    ns["_run"](root, media, route,
                                   {"SSH_ORIGINAL_COMMAND": BOOT.EXEC[0]})
            self.assertEqual(len(self.execs), 1)
            self.assertEqual(self.execs[0][1][-1], os.path.join(root, BOOT.SCRIPT))

    def test_independent_checker_failure_gates_accept(self):
        for name in ("check_user", "check_meta"):
            self.fresh(name)
            with mock.patch.object(B, name, side_effect=_Stop("checker")) as check:
                with self.assertRaises(_Stop):
                    self.bstage()
            check.assert_called_once()
            self.assertEqual(self.accepts, [])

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
