"""Tests for initial_launch.py. No real QEMU, lsof or guest: an injected
Popen runs a Python fake QMP peer with the launcher's exact kwargs, and an
injected observer stands in for lsof. Run: python3 -m unittest test_initial_launch"""

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
THIS = os.path.abspath(__file__)
sys.path.insert(0, HERE)

import hashlib  # noqa: E402

import initial_disks as D  # noqa: E402
import initial_launch as L  # noqa: E402
import initial_qmp  # noqa: E402
from test_initial_disks import qcow2  # noqa: E402

HOST = "csi7"
UUID = "3f2c1a4e-9b7d-4c21-8e5f-0a1b2c3d4e5f"
MAC = "52:54:00:12:34:56"
C_TRUNC = 2 * D.CLUSTER  # header cluster present, tables cut off


def peer(mode, port):
    """Fake QEMU QMP peer on stdio; listens on loopback like hostfwd would."""
    if mode == "ignore-term":
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    ls = socket.socket()
    ls.bind(("127.0.0.1", int(port)))
    ls.listen(1)
    out = sys.stdout.buffer

    def send(obj):
        out.write(json.dumps(obj).encode() + b"\r\n")
        out.flush()

    send({"QMP": {"version": {"qemu": {"major": 9, "minor": 1, "micro": 0},
                              "package": ""}, "capabilities": []}})
    replies = [{}, {"UUID": UUID}, {"name": HOST}, {"running": True, "status": "running"}]
    buf = b""
    n = 0
    while n < 4:
        c = os.read(0, 4096)
        if not c:
            return
        buf += c
        while b"\r\n" in buf and n < 4:
            line, buf = buf.split(b"\r\n", 1)
            req = json.loads(line)
            send({"return": replies[n], "id": req["id"]})
            n += 1
    while os.read(0, 4096):
        pass
    time.sleep(30)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Base(unittest.TestCase):
    mode = "ok"

    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        os.chmod(self.dir, 0o700)
        self.fds = []
        self.bdir = os.path.realpath(tempfile.mkdtemp())
        self.base = os.path.join(self.bdir, "base.qcow2")
        qcow2(self.base, 1 << 30)
        with open(self.base, "rb") as f:
            self.sha = hashlib.sha512(f.read()).hexdigest()
        qcow2(os.path.join(self.dir, "vm.qcow2"), D.OVERLAY_SIZE, backing=self.base.encode())
        qcow2(os.path.join(self.dir, "data.qcow2"), D.DATA_SIZE)
        with open(os.path.join(self.dir, "seed.iso"), "wb") as f:
            f.write(b"seed")
        self.dfd = os.open(self.dir, os.O_RDONLY)
        self.fds = [os.open(os.path.join(self.dir, n), os.O_RDWR if n != "seed.iso"
                            else os.O_RDONLY) for n in L.FILES]
        self.fds.append(os.open(self.base, os.O_RDONLY))
        self.files_calls = []
        self.port = free_port()
        self.r, self.w = os.pipe()
        self.calls = []
        self.procs = []
        self.lsof_calls = 0

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait()
        for fd in [self.dfd, self.r] + self.fds + ([self.w] if self.w is not None else []):
            try:
                os.close(fd)
            except OSError:
                pass
        shutil.rmtree(self.dir, ignore_errors=True)
        shutil.rmtree(self.bdir, ignore_errors=True)

    def plan(self, **kw):
        a = dict(directory=self.dir, dir_fd=self.dfd, vm_fd=self.fds[0], data_fd=self.fds[1],
                 seed_fd=self.fds[2], host=HOST, uuid=UUID, mac=MAC, port=self.port,
                 base_fd=self.fds[3], base_path=self.base, base_sha512=self.sha)
        a.update(kw)
        return L.Plan(**a)

    def test_ready_port_argv(self):
        base = L.argv(self.plan())
        self.assertEqual(self.plan().ready_port, False)
        self.assertEqual(L.argv(self.plan(ready_port=False)), base)
        self.assertNotIn("-chardev", base)
        self.assertEqual(base[-2:][0], "-device")
        self.assertTrue(base[-1].startswith("virtio-net-pci,"))
        self.assertEqual(L.argv(self.plan(ready_port=True)), base + [
            "-chardev", "null,id=readynull",
            "-device", "virtio-serial-pci,id=readybus",
            "-device", "virtserialport,bus=readybus.0,nr=1,chardev=readynull,"
                       "id=bootready,name=org.chubo.bootready"])

    def test_ready_port_non_bool_refused(self):
        for v in (1, 0, "yes", None):
            with self.subTest(v=v):
                with self.assertRaises(L.LaunchError):
                    L.argv(self.plan(ready_port=v))
                with self.assertRaises(L.LaunchError):
                    L._check_plan(self.plan(ready_port=v))

    def opened(self, pid, access=(b"u", b"u", b"r", b"r"), extra=b""):
        out = b"p%d\n" % pid
        for i, (fd, a) in enumerate(zip(self.fds, access)):
            st = os.fstat(fd)
            out += b"f%d\na%s\ntREG\nD0x%x\ni%d\n" % (20 + i, a, st.st_dev, st.st_ino)
        return out + extra

    def good_files(self, pid, paths):
        self.files_calls.append(list(paths))
        return self.opened(pid)

    def popen(self, args, **kw):
        self.calls.append((list(args), dict(kw)))
        p = subprocess.Popen([sys.executable, THIS, "peer", self.mode, str(self.port)], **kw)
        self.procs.append(p)
        return p

    def good_lsof(self, pid):
        self.lsof_calls += 1
        return b"p%d\nf9\nn127.0.0.1:%d\n" % (pid, self.port)

    def lose_parent(self, after):
        def cut():
            time.sleep(after)
            w, self.w = self.w, None
            os.close(w)
        threading.Thread(target=cut, daemon=True).start()

    def trial(self, lsof=None, bind=L.bind_free, secs=4.0, plan=None, files=None):
        return L.run_trial(plan or self.plan(), self.r, time.monotonic() + secs,
                           _popen=self.popen, _lsof=lsof or self.good_lsof, _bind=bind,
                           _files=files or self.good_files)

    def assert_disposed(self, t):
        self.assertTrue(t.reaped and t.reclaimed and t.disposed)
        self.assertIsNone(t.proc)
        self.assertTrue(L.bind_free(self.port))


class Success(Base):
    def test_exact_argv_and_disposal(self):
        self.lose_parent(1.0)
        t = self.trial()
        self.assertEqual(t.identity, (HOST, UUID, "running"))
        self.assertEqual(t.cause, "parent-lost")
        self.assert_disposed(t)
        args, kw = self.calls[0]
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(args, [
            "/usr/local/bin/qemu-system-x86_64", "-name", HOST, "-uuid", UUID,
            "-machine", "pc,accel=hvf", "-cpu", "host", "-smp", "2", "-m", "1280",
            "-display", "none", "-serial", "none", "-monitor", "none", "-qmp", "stdio",
            "-blockdev", '{"backing":null,"driver":"qcow2","file":{"driver":"file",'
            '"filename":"%s","read-only":true},"node-name":"base","read-only":true}'
            % self.base,
            "-blockdev", '{"backing":"base","driver":"qcow2","file":{"driver":"file",'
            '"filename":"%s/vm.qcow2"},"node-name":"os"}' % self.dir,
            "-blockdev", '{"backing":null,"driver":"qcow2","file":{"driver":"file",'
            '"filename":"%s/data.qcow2"},"node-name":"data"}' % self.dir,
            "-blockdev", '{"driver":"raw","file":{"driver":"file","filename":'
            '"%s/seed.iso","read-only":true},"node-name":"seed","read-only":true}' % self.dir,
            "-device", "virtio-blk-pci,drive=os,bootindex=1",
            "-device", "virtio-blk-pci,drive=data,serial=" + HOST,
            "-device", "ide-cd,drive=seed",
            "-netdev", "user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:%d-:2222" % self.port,
            "-device", "virtio-net-pci,romfile=,netdev=mgmt,mac=" + MAC])
        self.assertEqual(kw, dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                                  cwd=self.dir, env=L.ENV))
        self.assertNotIn("pass_fds", kw)
        self.assertGreater(self.lsof_calls, 3)
        self.assertEqual(len(self.files_calls), self.lsof_calls)
        self.assertEqual(self.files_calls[0], [os.path.join(self.dir, n) for n in L.FILES]
                         + [self.base])
        for fd in [self.dfd] + self.fds:
            os.fstat(fd)  # supervisor fds untouched

    def test_startup_wait_in_first_pin(self):
        seen = []

        def lsof(pid):
            seen.append(pid)
            return b"" if len(seen) <= 3 else self.good_lsof(pid)
        self.lose_parent(1.5)
        t = self.trial(lsof=lsof)
        self.assertEqual(t.identity, (HOST, UUID, "running"))
        self.assert_disposed(t)


class Adverse(Base):
    def unverified(self, t, cause="pins"):
        self.assertIsNone(t.identity)
        self.assertEqual(t.cause, cause)

    def test_no_retry_after_pin(self):
        n = []

        def lsof(pid):
            n.append(1)
            return self.good_lsof(pid) if len(n) == 1 else b""
        t = self.trial(lsof=lsof)
        self.assertEqual(t.cause, "pins")
        self.assert_disposed(t)

    def test_extra_listener(self):
        t = self.trial(lsof=lambda pid: b"p%d\nf9\nn127.0.0.1:%d\nf10\nn127.0.0.1:5999\n"
                       % (pid, self.port))
        self.unverified(t)
        self.assert_disposed(t)

    def test_changed_listener(self):
        t = self.trial(lsof=lambda pid: b"p%d\nf9\nn*:%d\n" % (pid, self.port))
        self.unverified(t)
        self.assert_disposed(t)

    def test_wrong_pid_and_malformed(self):
        for out in (b"p1\nf9\nn127.0.0.1:%d\n", b"garbage\n", None):
            with self.subTest(out=out):
                t = self.trial(lsof=lambda pid, o=out: o if o is None else o % self.port
                               if b"%d" in o else o)
                self.unverified(t)
                self.assert_disposed(t)

    def test_missing_listener_timeout(self):
        t = self.trial(lsof=lambda pid: b"", secs=1.0)
        self.unverified(t)
        self.assert_disposed(t)

    def test_swap_during(self):
        n = []

        def lsof(pid):
            n.append(1)
            if len(n) == 3:
                os.rename(os.path.join(self.dir, "data.qcow2"), os.path.join(self.dir, "x"))
                with open(os.path.join(self.dir, "data.qcow2"), "wb") as f:
                    f.write(b"swap")
            return self.good_lsof(pid)
        t = self.trial(lsof=lsof)
        self.assertEqual(t.cause, "pins")
        self.assert_disposed(t)

    def test_opened_files_mismatch(self):
        cases = (
            lambda pid, p: self.opened(pid, access=(b"u", b"u", b"u", b"r")),
            lambda pid, p: self.opened(pid, access=(b"r", b"u", b"r", b"r")),
            lambda pid, p: self.opened(pid, extra=b"f30\nar\ntREG\nD0x1\ni99\n"),
            lambda pid, p: self.opened(pid).rsplit(b"f23", 1)[0],
            lambda pid, p: self.opened(pid + 1),
            lambda pid, p: None,
            lambda pid, p: b"garbage\n",
        )
        for files in cases:
            with self.subTest(files=files):
                t = self.trial(files=files)
                self.unverified(t)
                self.assert_disposed(t)

    def test_opened_late_mismatch(self):
        n = []

        def files(pid, p):
            n.append(1)
            return self.opened(pid) if len(n) == 1 else self.opened(pid, (b"u",) * 4)
        t = self.trial(files=files)
        self.assertEqual(t.cause, "pins")
        self.assert_disposed(t)

    def test_base_disappears_late(self):
        n = []

        def files(pid, p):
            n.append(1)
            if len(n) == 2:
                os.rename(self.base, self.base + ".gone")
            return self.opened(pid)
        t = self.trial(files=files)
        self.assertEqual(t.cause, "pins")
        self.assert_disposed(t)

    def test_parent_lost_before_spawn(self):
        w, self.w = self.w, None
        os.close(w)
        t = self.trial()
        self.assertEqual((t.cause, t.disposed, t.proc), ("parent-lost", False, None))
        self.assertEqual(self.calls, [])

    def test_port_not_reclaimed(self):
        seq = [True, False]
        self.lose_parent(1.0)
        t = self.trial(bind=lambda port: seq.pop(0))
        self.assertTrue(t.reaped)
        self.assertFalse(t.reclaimed or t.disposed)
        self.assertIs(t.proc, self.procs[0])

    def test_bind_raises_after(self):
        seq = [True]

        def bind(port):
            if seq:
                return seq.pop()
            raise OSError("x")
        self.lose_parent(1.0)
        t = self.trial(bind=bind)
        self.assertFalse(t.disposed)
        self.assertIsNotNone(t.proc)


class IgnoreTerm(Base):
    mode = "ignore-term"

    def test_uncertain_sigterm(self):
        old = initial_qmp.REAP
        initial_qmp.REAP = 0.5
        try:
            self.lose_parent(1.0)
            t = self.trial()
        finally:
            initial_qmp.REAP = old
        self.assertEqual(t.identity, (HOST, UUID, "running"))
        self.assertFalse(t.reaped or t.reclaimed or t.disposed)
        self.assertIs(t.proc, self.procs[0])
        self.assertIsNone(t.proc.poll())


class Refusals(Base):
    def refused(self, plan=None, bind=L.bind_free):
        with self.assertRaises(L.LaunchError):
            self.trial(plan=plan, bind=bind)
        self.assertEqual(self.calls, [])

    def test_bad_fields(self):
        for kw in (dict(host="csi"), dict(host="csi7x"), dict(host="node1"),
                   dict(uuid="00000000-0000-0000-0000-000000000000"), dict(uuid=UUID.upper()),
                   dict(mac="53:54:00:12:34:56"), dict(mac="50:54:00:12:34:56"),
                   dict(mac="52-54-00-12-34-56"), dict(port=80), dict(port=True),
                   dict(directory="rel"), dict(directory=self.dir + "/"),
                   dict(data_fd=self.fds[0]), dict(vm_fd=-1)):
            with self.subTest(kw=kw):
                self.refused(self.plan(**kw))

    def test_disk_custody_refusals(self):
        other = os.path.join(self.bdir, "other.qcow2")
        qcow2(other, 1 << 30)
        wfd = os.open(self.base, os.O_RDWR)
        ofd = os.open(other, os.O_RDONLY)
        self.fds += [wfd, ofd]
        for kw in (dict(base_sha512="0" * 128), dict(base_sha512=self.sha.upper()),
                   dict(base_fd=wfd), dict(base_fd=ofd), dict(base_path=other),
                   dict(base_path=self.bdir + "/./base.qcow2"), dict(base_fd=self.fds[2])):
            with self.subTest(kw=kw):
                self.refused(self.plan(**kw))

    def rewrite(self, name, size, **kw):
        qcow2(os.path.join(self.dir, name) if name != "base" else self.base, size, **kw)

    def test_header_refusals(self):
        b = self.base.encode()
        for name, size, kw in (
                ("vm.qcow2", D.OVERLAY_SIZE, dict(backing=b"/tmp/evil.qcow2")),
                ("vm.qcow2", D.OVERLAY_SIZE, dict()),
                ("vm.qcow2", D.OVERLAY_SIZE, dict(backing=b, incompat=4)),
                ("vm.qcow2", D.OVERLAY_SIZE, dict(backing=b, trunc=C_TRUNC)),
                ("vm.qcow2", D.DATA_SIZE, dict(backing=b)),
                ("data.qcow2", D.DATA_SIZE, dict(backing=b)),
                ("data.qcow2", D.DATA_SIZE, dict(nb_snap=1)),
                ("data.qcow2", D.DATA_SIZE, dict(crypt=1)),
                ("data.qcow2", D.DATA_SIZE, dict(autoclear=2))):
            with self.subTest(name=name, kw=kw):
                self.rewrite("vm.qcow2", D.OVERLAY_SIZE, backing=b)
                self.rewrite("data.qcow2", D.DATA_SIZE)
                self.rewrite(name, size, **kw)  # same inode, rewritten in place
                self.refused(self.plan())
        self.rewrite("data.qcow2", D.DATA_SIZE)
        self.setUp_base_backing()

    def setUp_base_backing(self):
        self.rewrite("vm.qcow2", D.OVERLAY_SIZE, backing=self.base.encode())
        self.rewrite("base", 1 << 30, backing=b"/tmp/x.qcow2")
        with open(self.base, "rb") as f:
            sha = hashlib.sha512(f.read()).hexdigest()
        self.refused(self.plan(base_sha512=sha))  # digest matches, base has backing

    def test_sigchld_ignored(self):
        old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            self.refused(self.plan())
        finally:
            signal.signal(signal.SIGCHLD, old)

    def test_swap_before(self):
        os.rename(os.path.join(self.dir, "seed.iso"), os.path.join(self.dir, "y"))
        with open(os.path.join(self.dir, "seed.iso"), "wb") as f:
            f.write(b"swap")
        self.refused(self.plan())

    def test_hardlink(self):
        os.link(os.path.join(self.dir, "vm.qcow2"), os.path.join(self.dir, "z"))
        self.refused(self.plan())

    def test_symlink_file(self):
        os.rename(os.path.join(self.dir, "vm.qcow2"), os.path.join(self.dir, "real"))
        os.symlink("real", os.path.join(self.dir, "vm.qcow2"))
        self.refused(self.plan())

    def test_not_private(self):
        os.chmod(self.dir, 0o750)
        self.refused(self.plan())

    def test_port_busy(self):
        s = socket.socket()
        s.bind(("127.0.0.1", self.port))
        try:
            self.refused(self.plan())
        finally:
            s.close()

    def test_swap_inside_spawn(self):
        real = initial_qmp.run_owned

        def swap(*args):
            os.rename(os.path.join(self.dir, "data.qcow2"), os.path.join(self.dir, "other"))
            return real(*args)

        with patch.object(initial_qmp, "run_owned", swap):
            t = self.trial()
        self.assertEqual((t.cause, t.identity, t.disposed), ("spawn", None, False))
        self.assertEqual(self.calls, [])

    def test_lsof_failure(self):
        good = b"p5\nf3\nn127.0.0.1:9999\n"
        for code, out, err, expected in (
                (0, good, b"", good), (0, good, b"warning", None),
                (1, b"", b"", b""), (1, good, b"", None), (2, b"", b"", None)):
            result = subprocess.CompletedProcess([], code, out, err)
            with patch.object(subprocess, "run", return_value=result):
                self.assertEqual(L.run_lsof(5), expected)
        for error in (subprocess.TimeoutExpired("lsof", 2), OSError()):
            with patch.object(subprocess, "run", side_effect=error):
                self.assertIsNone(L.run_lsof(5))

    def test_listeners_parse(self):
        self.assertEqual(L.listeners(b"", 5), [])
        self.assertEqual(L.listeners(b"p5\nf3\nn127.0.0.1:9\n", 5), ["127.0.0.1:9"])
        self.assertIsNone(L.listeners(b"p5\nf3\n", 5))
        self.assertIsNone(L.listeners(b"p6\nn127.0.0.1:9\n", 5))
        self.assertIsNone(L.listeners(None, 5))
        ok = b"p5\nf3\nn127.0.0.1:9999\n"
        for bad in (ok[:-1], ok + b"f4\n", ok.replace(b"f3\n", b""),
                    ok.replace(b"f3", b"f3\nf4"), ok + ok):
            self.assertIsNone(L.listeners(bad, 5))


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "peer":
        peer(sys.argv[2], sys.argv[3])
    else:
        unittest.main()
