"""Issue 12 paired boot config tests. RENDERED/MOCK EVIDENCE ONLY: no Alpine
boot, reboot, DRBD binding or LV zero proof is produced here."""

import base64
import hashlib
import io
import json
import os
import shlex
import shutil
import stat
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

import initial_pair_boot_config as B
import initial_provision_guest as P
import test_initial_provision_guest as TG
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
        order = [local.index(s) for s in ("rm -f /run/initial-ready", "uname -r",
                                          "[ ! -e /proc/drbd ]\n", "[ ! -e /sys/module/drbd ]\n",
                                          "sha256sum -c", shlex.quote(B.LVM_HELPER), "sshd -t",
                                          shlex.quote(B.SUPERVISOR))]
        self.assertEqual(order, sorted(order))
        self.assertNotIn(": > ", local)
        self.assertNotIn("/usr/sbin/sshd -f", local)
        outside = local.replace(shlex.quote(B.SUPERVISOR), "SUPERVISOR_SOURCE")
        self.assertEqual(outside.count(B.READY), 1)  # only the initial rm; supervisor creates
        self.assertTrue(local.startswith("#!/bin/sh\nset -eu\n"))
        self.assertNotIn("modprobe", local)
        self.assertNotIn("modprobe", setup)
        self.assertEqual(local.count(shlex.quote(B.LVM_HELPER)), 1)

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
        self.assertEqual(local.count(shlex.quote(B.SUPERVISOR)), 1)
        lines = local.replace(shlex.quote(B.ENDPOINT_CHECK), "ENDPOINT_SOURCE").replace(
            shlex.quote(B.SUPERVISOR), "SUPERVISOR_SOURCE").splitlines()
        checks = [(i, [B.ENDPOINT_CHECK if x == "ENDPOINT_SOURCE" else x for x in shlex.split(l)]) for i, l in enumerate(lines)
                  if l.startswith(B.PYTHON + " -I -B -c ") and "ENDPOINT_SOURCE" in l]
        return lines, checks

    def test_endpoint_checks_gate_readiness_in_rendered_order(self):
        lines, checks = self._rendered_checks()
        self.assertEqual([c[1][-1] for c in checks], ["pre"])
        self.assertEqual(checks[0][1], [B.PYTHON, "-I", "-B", "-c", B.ENDPOINT_CHECK, "pre"])
        sup = [i for i, l in enumerate(lines) if "SUPERVISOR_SOURCE" in l]
        self.assertEqual(sup, [checks[0][0] + 1])
        self.assertEqual(sup[0], len(lines) - 1)  # last: boot finishes, supervisor backgrounded
        self.assertEqual(lines[sup[0]],
                         B.PYTHON + " -I -B -c SUPERVISOR_SOURCE </dev/null &")
        self.assertEqual(lines[checks[0][0] - 1], "/usr/sbin/sshd -t -f " + B.SSHD_CONFIG)
        self.assertEqual(lines[:2], ["#!/bin/sh", "set -eu"])
        self.assertIn("PidFile %s\n" % B.PIDFILE, B.SSHD)
        self.assertTrue(B.SUPERVISOR.startswith(B.ENDPOINT_LIB))
        self.assertTrue(B.ENDPOINT_CHECK.startswith(B.ENDPOINT_LIB))
        self.assertEqual(B.SSHD_ARGV, ["/usr/sbin/sshd", "-D", "-e", "-f", B.SSHD_CONFIG])
        for banned in ("killpg", "setsid", "os.kill(", "start_new_session", "int(rd("):
            self.assertNotIn(banned, B.SUPERVISOR)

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
                 ("4242 (sshd) S 77" + " 0" * 17 + " %d 0 0\n" % start_ticks).encode(),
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
                mock.patch.object(sys, "argv", argv or (["-c", mode, "4242", "77"] if mode == "post"
                                                        else ["-c", mode])), \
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

    def test_postcheck_requires_sole_listener_held_by_explicit_original_child(self):
        H, r = self.HDR, self._row
        ok = (H + r("00000000", "08AE", "0A", "55501"), H)
        self.assertTrue(self._run_check("post", ok))
        # Pids come only from the explicit owner arguments, never the pidfile.
        for argv in (["-c", "post"], ["-c", "post", "4242"], ["-c", "post", "4242", "1"],
                     ["-c", "post", "4243", "77"], ["-c", "post", "04242", "77"],
                     ["-c", "post", "4242", "77", "x"], ["-c", "post", "4242", "4242"],
                     ["-c", "post", "٤242", "77"]):
            self.assertFalse(self._run_check("post", ok, argv=argv), argv)
        self.assertFalse(self._run_check("post", ok, pidfile=b"4243\n"))  # mismatch, no adoption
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
            dict(tables=ok, stat_line=b"4242 (sshd) S 1" + b" 0" * 18 + b"\n"),
            dict(tables=ok, stat_line=b"broken\n"),
            dict(tables=ok, stat_line=b"4242 (sshd) S 77" + b" 0" * 17 + b" x 0 0\n"),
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


def lvm_source():
    """The EXACT private-config helper source extracted from rendered local.d."""
    _, files = user_files(B.render_user(b"wrapper", KEYS[0], PREREQ))
    local = files[B.LOCAL][1].decode().replace(shlex.quote(B.LVM_HELPER), "LVM_SOURCE")
    rows = [shlex.split(l) for l in local.splitlines()
            if l.startswith(B.PYTHON + " -I -B -c ") and l.endswith("LVM_SOURCE")]
    rows = [[B.LVM_HELPER if x == "LVM_SOURCE" else x for x in r] for r in rows]
    assert len(rows) == 1 and len(rows[0]) == 5 and rows[0][:4] == [B.PYTHON, "-I", "-B", "-c"]
    return rows[0][4]


def lvm_ns(source, owner=None):
    """Define (not run) the helper; substitute only the required owner uid."""
    ns = {"__name__": "initial_lvm_helper_test"}
    exec(compile(source, "<lvm-helper>", "exec"), ns)
    assert ns["U"] == 0
    ns["U"] = os.getuid() if owner is None else owner
    return ns


def snapshot(root):
    out = {}
    for base, dirs, names in os.walk(root):
        for n in dirs + names:
            p = os.path.join(base, n)
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                body = os.readlink(p)
            elif stat.S_ISREG(st.st_mode):
                with open(p, "rb") as f:
                    body = f.read()
            else:
                body = None
            out[os.path.relpath(p, root)] = (st.st_mode, body)
    return out


class SupervisorTest(unittest.TestCase):
    """Executes the exact generated SUPERVISOR with fake /proc and fake Popen."""

    def _world(self, **kw):
        w = types.SimpleNamespace(
            calls=[], popens=[], ready=False, clock=0.0, sleeps=0, rc=None, stubborn=False,
            started=False, listen_after=0, pre_listen=False, extra=b"", exe="/usr/sbin/sshd",
            ppid=77, start=100, fds={"0": "/dev/null", "3": "socket:[55501]"},
            pidfile=b"4242\n", open_error=None, handlers={},
            row=RenderTest._row(None, "00000000", "08AE", "0A", "55501"),
            on_sleep=lambda w: None, on_ready=lambda w: None)
        for k, v in kw.items():
            setattr(w, k, v)
        return w

    def _patches(self, w, stack):
        import signal
        import subprocess
        H = RenderTest.HDR

        def fake_open(path, mode="r", *a, **k):
            if path == "/proc/net/tcp":
                live = w.pre_listen or (w.started and w.sleeps >= w.listen_after)
                d = H + (w.row + w.extra if live else b"")
            elif path == "/proc/net/tcp6":
                d = H.replace(b"rem_address", b"remote_address", 1)
            elif path == B.PIDFILE and w.started and w.pidfile is not None:
                d = w.pidfile
            elif path == "/proc/4242/stat" and w.started:
                d = ("4242 (sshd) S %d" % w.ppid + " 0" * 17 + " %d 0 0\n" % w.start).encode()
            else:
                raise FileNotFoundError(path)
            return io.BytesIO(d)

        def fake_readlink(path):
            if w.started and path == "/proc/4242/exe":
                return w.exe
            if w.started and path.startswith("/proc/4242/fd/") and path[14:] in w.fds:
                return w.fds[path[14:]]
            raise FileNotFoundError(path)

        def fake_lstat(path):
            if path == B.PIDFILE and w.started and w.pidfile is not None:
                return os.stat_result((0o100600, 0, 0, 1, 0, 0, 5, 0, 0, 0))
            raise FileNotFoundError(path)

        def fake_os_open(path, flags, mode=0o777):
            w.calls.append(("create", path, bool(flags & os.O_EXCL), bool(flags & os.O_NOFOLLOW), mode))
            if w.open_error is not None:
                raise w.open_error
            w.ready = True
            return 99

        def fake_close(fd):
            self.assertEqual(fd, 99)
            w.on_ready(w)

        def fake_unlink(path):
            w.calls.append(("unlink", path))
            if not w.ready:
                raise FileNotFoundError(path)
            w.ready = False

        def fake_sleep(x):
            w.calls.append(("sleep", x))
            w.sleeps += 1
            w.clock += x
            w.on_sleep(w)

        class FakePopen:
            def __init__(self, argv, **kw):
                w.popens.append((argv, kw))
                w.calls.append("popen")
                w.started = True
                self.pid = 4242

            def poll(self):
                return w.rc

            def terminate(self):
                w.calls.append("terminate")
                if not w.stubborn:
                    w.rc = -15

            def kill(self):
                w.calls.append("kill")
                w.rc = -9

            def wait(self, timeout=None):
                w.calls.append(("wait", timeout))
                if w.rc is None:
                    raise subprocess.TimeoutExpired("sshd", timeout)
                return w.rc

        def fake_signal(n, h):
            w.handlers[n] = h

        lib = types.SimpleNamespace(prctl=mock.Mock(return_value=0))
        w.prctl = lib.prctl
        for p in (mock.patch("builtins.open", fake_open),
                  mock.patch.object(os, "readlink", fake_readlink),
                  mock.patch.object(os, "lstat", fake_lstat),
                  mock.patch.object(os, "listdir", lambda p: list(w.fds)),
                  mock.patch.object(os, "open", fake_os_open),
                  mock.patch.object(os, "fstat", lambda fd: os.stat_result(
                      (0o100600, 0, 0, 1, 0, 0, 0, 0, 0, 0))),
                  mock.patch.object(os, "fsync", lambda fd: None),
                  mock.patch.object(os, "close", fake_close),
                  mock.patch.object(os, "unlink", fake_unlink),
                  mock.patch.object(os, "getpid", return_value=77),
                  mock.patch("time.sleep", fake_sleep),
                  mock.patch("time.monotonic", lambda: w.clock),
                  mock.patch.object(subprocess, "Popen", FakePopen),
                  mock.patch.object(signal, "signal", fake_signal),
                  mock.patch.object(signal, "pthread_sigmask", lambda how, s: set()),
                  mock.patch("ctypes.CDLL", return_value=lib),
                  mock.patch.object(sys, "argv", ["-c"])):
            stack.enter_context(p)

    def _run(self, w):
        import contextlib
        err = io.StringIO()
        with contextlib.ExitStack() as stack:
            self._patches(w, stack)
            stack.enter_context(mock.patch.object(sys, "stderr", err))
            with self.assertRaises(SystemExit) as cm:
                exec(compile(B.SUPERVISOR, "<supervisor>", "exec"), {"__name__": "__main__"})
        self.assertEqual(cm.exception.code, 1)  # never a success exit, never restart
        self.assertEqual(err.getvalue(), "initial-endpoint-supervisor-failed\n")
        self.assertFalse(w.ready)
        self.assertLessEqual(len(w.popens), 1)
        return w

    def _term_after(self, n):
        import signal

        def hook(w):
            if w.ready and sum(1 for c in w.calls if c == ("sleep", B.MONITOR_INTERVAL)) >= n:
                w.handlers[signal.SIGTERM](signal.SIGTERM, None)
        return hook

    def test_original_child_readiness_monitor_and_shutdown_cleanup(self):
        import signal
        import subprocess
        w = self._run(self._world(listen_after=3, on_sleep=self._term_after(3)))
        self.assertEqual(len(w.popens), 1)
        argv, kw = w.popens[0]
        self.assertEqual(argv, ["/usr/sbin/sshd", "-D", "-e", "-f", B.SSHD_CONFIG])
        self.assertEqual(sorted(kw), ["close_fds", "cwd", "env", "preexec_fn",
                                      "stderr", "stdin", "stdout"])
        self.assertEqual((kw["stdin"], kw["stdout"], kw["stderr"]), (subprocess.DEVNULL,) * 3)
        self.assertEqual((kw["close_fds"], kw["cwd"], kw["env"]), (True, "/", B.SSHD_ENV))
        self.assertEqual(w.calls.count(("create", B.READY, True, True, 0o600)), 1)
        i = w.calls.index(("create", B.READY, True, True, 0o600))
        self.assertEqual([c for c in w.calls[:i] if c != ("sleep", 0.1)], ["popen"])
        self.assertEqual(w.calls[i + 1:], [("sleep", 1)] * 3 + [
            ("unlink", B.READY), "terminate", ("wait", 5)])
        self.assertEqual(set(w.handlers), {signal.SIGTERM, signal.SIGINT, signal.SIGHUP})
        self.assertTrue(all(h is signal.SIG_IGN for h in w.handlers.values()))
        # Parent-death signal armed in the child before exec; lost parent -> _exit.
        with mock.patch.object(os, "getppid", return_value=77), \
                mock.patch.object(signal, "pthread_sigmask", lambda how, s: set()):
            self.assertIsNone(kw["preexec_fn"]())
        w.prctl.assert_called_once_with(1, 9, 0, 0, 0)
        for ppid, rc in ((1, 0), (77, -1)):
            w.prctl.return_value = rc
            with mock.patch.object(os, "getppid", return_value=ppid), \
                    mock.patch.object(signal, "pthread_sigmask", lambda how, s: set()), \
                    mock.patch.object(os, "_exit", side_effect=RuntimeError) as ex:
                with self.assertRaises(RuntimeError):
                    kw["preexec_fn"]()
            ex.assert_called_once_with(127)

    def _assert_disposed(self, w, ready_made, terminated=True):
        made = [c for c in w.calls if type(c) is tuple and c[0] == "create"]
        self.assertEqual(len(made), 1 if ready_made else 0)
        self.assertEqual(w.calls.count("popen"), 1)
        self.assertIn(("unlink", B.READY), w.calls)
        tail = w.calls[w.calls.index(("unlink", B.READY)) + 1:]
        self.assertEqual(tail, ["terminate", ("wait", 5)] if terminated else [("wait", 5)])

    def test_no_readiness_without_sole_original_listener_within_bound(self):
        cases = [dict(listen_after=10 ** 6), dict(exe="/usr/bin/python3"), dict(ppid=1),
                 dict(pidfile=b"4243\n"), dict(pidfile=None), dict(fds={"3": "socket:[9]"}),
                 dict(extra=RenderTest._row(None, "00000000", "0016", "0A", "9")),
                 dict(fds={"3": "socket:[55501]", "4": "socket:[55501]"})]
        for c in cases:
            w = self._run(self._world(**c))
            self._assert_disposed(w, False)
            self.assertLessEqual(w.clock, B.START_WAIT + 0.2)

    def test_listener_before_start_refuses_without_popen(self):
        w = self._run(self._world(pre_listen=True))
        self.assertEqual(w.popens, [])
        self.assertEqual(w.calls, [("unlink", B.READY)])

    def test_child_exit_before_or_after_readiness_is_reaped_never_restarted(self):
        def exit_at(n):
            def hook(w):
                if w.sleeps >= n:
                    w.rc = 0
            return hook
        w = self._run(self._world(listen_after=5, on_sleep=exit_at(2)))
        self._assert_disposed(w, False, terminated=False)
        w = self._run(self._world(on_sleep=exit_at(2)))
        self._assert_disposed(w, True, terminated=False)

    def test_substitution_after_readiness_removes_it_and_disposes_original(self):
        muts = [("exe", "/usr/bin/python3"), ("ppid", 1), ("start", 101),
                ("pidfile", b"4243\n"), ("pidfile", None), ("fds", {"3": "socket:[9]"}),
                ("row", RenderTest._row(None, "00000000", "08AE", "0A", "55502")),
                ("extra", RenderTest._row(None, "00000000", "0016", "0A", "9"))]
        for name, value in muts:
            for when in ("monitor", "post-write"):
                def hook(w, name=name, value=value):
                    setattr(w, name, value)
                if when == "monitor":
                    w = self._world(on_sleep=lambda w, h=hook: w.ready and w.sleeps >= 2 and h(w))
                else:
                    w = self._world(on_ready=hook)
                self._assert_disposed(self._run(w), True)

    def test_readiness_write_failure_and_stubborn_child(self):
        w = self._run(self._world(open_error=FileExistsError()))
        self._assert_disposed(w, True)  # attempted once, never adopted
        w = self._run(self._world(stubborn=True, on_sleep=self._term_after(1)))
        tail = w.calls[w.calls.index(("unlink", B.READY)) + 1:]
        self.assertEqual(tail, ["terminate", ("wait", 5), "kill", ("wait", 5)])

    def test_shutdown_interruption_during_start_wait(self):
        import signal

        def hook(w):
            if w.sleeps == 2:
                w.handlers[signal.SIGTERM](signal.SIGTERM, None)
        w = self._run(self._world(listen_after=10, on_sleep=hook))
        self._assert_disposed(w, False)

    def test_signal_during_start_snapshot_is_not_swallowed(self):
        import signal
        w = self._world()
        real = w.row

        def hook(w):
            if w.ready:  # regression guard: end the loop; create count then fails
                w.handlers[signal.SIGTERM](signal.SIGTERM, None)
            w.row = real  # listener would appear if the signal were swallowed
        w.on_sleep = hook
        w.row = b""
        sent = []
        orig_open = io.BytesIO

        def fire():
            if not sent and w.started:
                sent.append(1)
                w.handlers[signal.SIGTERM](signal.SIGTERM, None)
        with mock.patch.object(io, "BytesIO", lambda d: (fire(), orig_open(d))[1]):
            self._run(w)
        self.assertEqual(sent, [1])
        self._assert_disposed(w, False)


class LvmHelperTest(unittest.TestCase):
    """Executes the exact rendered helper against a temporary fake root only."""

    def setUp(self):
        self.src = lvm_source()
        self.ns = lvm_ns(self.src)
        self.root()

    def root(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)
        os.mkdir(self.d + "/run", 0o755)
        self.dir = self.d + "/run/drbd-csi"
        self.lvm = self.dir + "/lvm"
        self.conf = self.lvm + "/lvm.conf"

    def test_exact_source_embeds_provision_config(self):
        self.assertEqual(self.src, B.LVM_HELPER)
        self.assertEqual(self.ns["C"], P.CONFIG)
        self.assertEqual(B.LVM_DIR, P.ENV["LVM_SYSTEM_DIR"])
        self.assertNotIn("modprobe", self.src)
        self.assertNotIn("rmtree", self.src)
        self.assertNotIn("unlink", self.src)

    def test_fresh_install_exact_private_config(self):
        for pre in (False, True):  # absent parent is created; private parent accepted
            with self.subTest(pre=pre):
                self.root()
                if pre:
                    os.mkdir(self.dir, 0o700)
                with mock.patch.object(os, "fsync", wraps=os.fsync) as sync:
                    self.ns["main"](self.d)
                self.assertEqual(sync.call_count, 3)  # file, lvm dir, parent dir
                with open(self.conf, "rb") as f:
                    self.assertEqual(f.read(), P.CONFIG.encode("ascii"))
                for p, m in ((self.dir, 0o700), (self.lvm, 0o700), (self.conf, 0o600)):
                    st = os.lstat(p)
                    self.assertEqual((stat.S_IMODE(st.st_mode), st.st_uid), (m, os.getuid()))
                self.assertEqual(os.listdir(self.lvm), ["lvm.conf"])

    def _conflicts(self):
        d = self

        def lvm_dir():
            os.mkdir(d.dir, 0o700)
            os.mkdir(d.lvm, 0o700)

        def lvm_conf_exact():
            lvm_dir()
            with open(d.conf, "w") as f:
                f.write(P.CONFIG)
            os.chmod(d.conf, 0o600)

        def parent_symlink():
            os.mkdir(d.d + "/other", 0o700)
            os.symlink(d.d + "/other", d.dir)

        def child_symlink():
            os.mkdir(d.dir, 0o700)
            os.mkdir(d.d + "/other", 0o700)
            os.symlink(d.d + "/other", d.lvm)

        def dangling_child():
            os.mkdir(d.dir, 0o700)
            os.symlink(d.d + "/missing", d.lvm)

        def parent_mode():
            os.mkdir(d.dir, 0o700)
            os.chmod(d.dir, 0o755)

        def parent_file():
            with open(d.dir, "w") as f:
                f.write("x")

        def run_symlink():
            os.rmdir(d.d + "/run")
            os.mkdir(d.d + "/realrun", 0o755)
            os.symlink(d.d + "/realrun", d.d + "/run")

        return (lvm_dir, lvm_conf_exact, parent_symlink, child_symlink, dangling_child,
                parent_mode, parent_file, run_symlink)

    def test_conflicts_refuse_without_adoption_overwrite_or_delete(self):
        for prepare in self._conflicts():
            with self.subTest(prepare.__name__):
                self.root()
                prepare()
                before = snapshot(self.d)
                with self.assertRaises((AssertionError, OSError)):
                    self.ns["main"](self.d)
                self.assertEqual(snapshot(self.d), before)

    def test_non_root_owner_refuses(self):
        with self.assertRaises(AssertionError):
            lvm_ns(self.src, owner=os.getuid() + 1)["main"](self.d)
        self.assertEqual(os.listdir(self.d + "/run"), [])
        real = os.lstat
        for target in ("/run", "/run/drbd-csi", "/run/drbd-csi/lvm", "/run/drbd-csi/lvm/lvm.conf"):
            with self.subTest(target):
                self.root()
                path = self.d + target

                def fake(p, path=path):
                    st = real(p)
                    if p != path:
                        return st
                    return types.SimpleNamespace(st_mode=st.st_mode, st_uid=os.getuid() + 1,
                                                 st_nlink=st.st_nlink, st_size=st.st_size)
                with mock.patch.object(os, "lstat", side_effect=fake):
                    with self.assertRaises(AssertionError):
                        self.ns["main"](self.d)
                if target.startswith("/run/drbd-csi/lvm"):
                    # Partial artifacts are left for fixture disposal; never adopted.
                    self.assertTrue(os.path.isdir(self.lvm))
                    with self.assertRaises(OSError):
                        self.ns["main"](self.d)

    def test_writable_run_refuses_before_create(self):
        for mode in (0o775, 0o777):
            with self.subTest(mode=mode):
                self.root()
                os.chmod(self.d + "/run", mode)
                with self.assertRaises(AssertionError):
                    self.ns["main"](self.d)
                self.assertEqual(os.listdir(self.d + "/run"), [])

    def test_created_file_wrong_owner_or_mode_refuses(self):
        real = os.fstat
        for field in ("st_uid", "st_mode"):
            with self.subTest(field):
                self.root()

                def fake(fd, field=field):
                    st = real(fd)
                    v = {"st_mode": st.st_mode, "st_uid": st.st_uid, "st_nlink": st.st_nlink,
                         "st_size": st.st_size}
                    v[field] = os.getuid() + 1 if field == "st_uid" else st.st_mode | 0o044
                    return types.SimpleNamespace(**v)
                with mock.patch.object(os, "fstat", side_effect=fake), \
                        mock.patch.object(os, "write", wraps=os.write) as write:
                    with self.assertRaises(AssertionError):
                        self.ns["main"](self.d)
                self.assertEqual(write.call_count, 0)
                self.assertTrue(os.path.lexists(self.conf))  # not deleted automatically

    def test_write_and_sync_failures_refuse_once(self):
        real = os.write
        cases = [("short", dict(write=lambda fd, b: real(fd, b[:-1]))),
                 ("write-error", dict(write=OSError(5, "EIO"))),
                 ("file-sync", dict(fsync=OSError(5, "EIO"))),
                 ("dir-sync", dict(fsync=[None, OSError(5, "EIO")]))]
        for name, c in cases:
            with self.subTest(name):
                self.root()
                w = c.get("write", real)
                with mock.patch.object(os, "write", side_effect=w) as write, \
                        mock.patch.object(os, "fsync", side_effect=c.get("fsync")):
                    with self.assertRaises((AssertionError, OSError)):
                        self.ns["main"](self.d)
                self.assertEqual(write.call_count, 1)  # no retry
                self.assertTrue(os.path.lexists(self.conf))  # partial artifact kept
                with self.assertRaises(OSError):  # never adopted on a second run
                    self.ns["main"](self.d)

    def test_top_level_fails_closed_with_one_redacted_line(self):
        code = compile(self.src, "<lvm-helper>", "exec")
        for argv, lstat_effect in ((["-c", "extra"], AssertionError("unreached")),
                                   (["-c"], FileNotFoundError(2, "secret", "/run/secret"))):
            with self.subTest(argv=argv):
                err = io.StringIO()
                with mock.patch.object(sys, "argv", argv), \
                        mock.patch.object(sys, "stderr", err), \
                        mock.patch.object(os, "lstat", side_effect=lstat_effect) as lstat, \
                        mock.patch.object(os, "mkdir", side_effect=AssertionError("unreached")) as mkdir, \
                        mock.patch.object(os, "open", side_effect=AssertionError("unreached")):
                    with self.assertRaises(SystemExit) as cm:
                        exec(code, {"__name__": "__main__"})
                self.assertEqual(cm.exception.code, 1)
                self.assertEqual(err.getvalue(), "initial-lvm-config-failed\n")
                self.assertEqual(lstat.called, len(argv) == 1)
                self.assertFalse(mkdir.called)


class LvmCallerTest(unittest.TestCase):
    """Actual initial_provision_guest scan/setup caller on the existing Fake/T
    fixture, with its preseeded private config replaced by the rendered helper."""

    priv = TG.T.priv
    call = TG.T.call
    scan = TG.T.scan
    scan_again = TG.T.scan_again

    def setUp(self):
        TG.T.setUp(self)
        shutil.rmtree(self.d + "/run/drbd-csi")
        self.ns = lvm_ns(lvm_source())
        self.conf = self.d + "/run/drbd-csi/lvm/lvm.conf"

    def install(self):
        shutil.rmtree(self.d + "/run/drbd-csi", ignore_errors=True)
        self.ns["main"](self.d)

    def refused_before_run(self):
        self.g.calls.clear()
        self.assertEqual(self.call(TG.req("setup")), (False, b""))
        self.assertEqual(self.scan_again(), (False, b""))
        self.assertEqual(self.g.calls, [])

    def test_rendered_config_passes_actual_identity_scan_and_setup(self):
        self.install()
        self.assertEqual(P.identity(self.g, "csi1", TG.UUID), TG.BOOT)
        self.assertEqual(self.scan(), (True, TG.SCANOK))
        self.assertEqual(self.call(TG.req("setup")), (True, TG.res("setup")))

    def test_missing_config_refuses_before_any_run(self):
        self.refused_before_run()

    def test_loaded_module_refuses_actual_caller(self):
        for path, directory in (("/proc/drbd", False), ("/sys/module/drbd", True)):
            with self.subTest(path):
                self.install()
                os.makedirs(os.path.dirname(self.d + path), exist_ok=True)
                if directory:
                    os.mkdir(self.d + path)
                else:
                    open(self.d + path, "w").close()
                with self.assertRaises(P.Fail):
                    P.identity(self.g, "csi1", TG.UUID)
                self.refused_before_run()
                (os.rmdir if directory else os.unlink)(self.d + path)

    def _rewrite(self, text):
        fd = os.open(self.conf, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
        try:
            os.write(fd, text.encode("ascii"))
        finally:
            os.close(fd)

    def test_changed_or_malformed_config_refuses_before_any_run(self):
        lvm = os.path.dirname(self.conf)

        def symlinked():
            os.rename(self.conf, lvm + "/real")
            os.symlink(lvm + "/real", self.conf)
        alters = [("content", lambda: self._rewrite(P.CONFIG.replace("monitoring = 0",
                                                                     "monitoring = 1"))),
                  ("malformed", lambda: self._rewrite(P.CONFIG[:-1])),
                  ("empty", lambda: self._rewrite("")),
                  ("file-mode", lambda: os.chmod(self.conf, 0o644)),
                  ("dir-mode", lambda: os.chmod(lvm, 0o755)),
                  ("missing", lambda: os.unlink(self.conf)),
                  ("symlink", symlinked)]
        for name, alter in alters:
            with self.subTest(name):
                self.install()
                alter()
                self.refused_before_run()
        with self.subTest("provision-config-changed"):
            self.install()
            with mock.patch.object(P, "CONFIG", P.CONFIG + "# changed\n"):
                self.refused_before_run()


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
