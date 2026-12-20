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

import initial_launch as L  # noqa: E402
import initial_qmp  # noqa: E402

HOST = "csi7"
UUID = "3f2c1a4e-9b7d-4c21-8e5f-0a1b2c3d4e5f"
MAC = "52:54:00:12:34:56"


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
        for name in L.FILES:
            with open(os.path.join(self.dir, name), "wb") as f:
                f.write(b"dummy")
        self.dfd = os.open(self.dir, os.O_RDONLY)
        self.fds = [os.open(os.path.join(self.dir, n), os.O_RDONLY) for n in L.FILES]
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

    def plan(self, **kw):
        a = dict(directory=self.dir, dir_fd=self.dfd, vm_fd=self.fds[0], data_fd=self.fds[1],
                 seed_fd=self.fds[2], host=HOST, uuid=UUID, mac=MAC, port=self.port)
        a.update(kw)
        return L.Plan(**a)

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

    def trial(self, lsof=None, bind=L.bind_free, secs=4.0, plan=None):
        return L.run_trial(plan or self.plan(), self.r, time.monotonic() + secs,
                           _popen=self.popen, _lsof=lsof or self.good_lsof, _bind=bind)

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
            "-drive", "file=vm.qcow2,if=none,id=os,format=qcow2",
            "-device", "virtio-blk-pci,drive=os,bootindex=1",
            "-drive", "file=data.qcow2,if=none,id=data,format=qcow2",
            "-device", "virtio-blk-pci,drive=data,serial=" + HOST,
            "-cdrom", "seed.iso",
            "-netdev", "user,id=mgmt,restrict=on,hostfwd=tcp:127.0.0.1:%d-:2222" % self.port,
            "-device", "virtio-net-pci,romfile=,netdev=mgmt,mac=" + MAC])
        self.assertEqual(kw, dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                                  cwd=self.dir, env=L.ENV))
        self.assertNotIn("pass_fds", kw)
        self.assertGreater(self.lsof_calls, 3)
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
