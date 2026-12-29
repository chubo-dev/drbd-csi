"""Tests for initial_blank with real local pipes and benign scripted python
children standing in for ssh. No ssh, VM or device is touched."""

import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

import initial_blank as B
import initial_guardian as G
import initial_qmp
import initial_ssh

HOST = "fixture-a"
UUID = "11111111-2222-3333-4444-555555555555"
BOOT = "0123abcd-0123-4abc-8def-0123456789ab"
BOOT2 = "0123abcd-0123-4abc-8def-0123456789ac"
IDENT, KNOWN = "/fixture/id", "/fixture/known"
READY = "ready-v1 %s %s %s\n" % (HOST, UUID, BOOT)
REPLY = "blank-v1 %s 2147483648\nend-v1 %s %s %s\n" % (HOST, HOST, UUID, BOOT)

def script(ready=READY, reply=REPLY, err="", code=0, pre_sleep=0, extra="", expect=True):
    return r'''
import sys, time
time.sleep(%r)
w = sys.stdout.buffer
w.write(%r.encode()); w.flush()
if %r: sys.stderr.write(%r); sys.stderr.flush()
if %r: w.write(%r.encode()); w.flush()
data = sys.stdin.buffer.read() if %r else b"scan\n"
if data != b"scan\n": sys.exit(4)
w.write(%r.encode()); w.flush()
sys.exit(%r)
''' % (pre_sleep, ready, bool(err), err, bool(extra), extra, expect, reply, code)


class _Proc:
    def __init__(self, inp, out):
        self.stdin, self.stdout = inp, out

    def poll(self):
        return None


class Fixture:
    def __init__(self, tc, body, deadline=10.0, pins=lambda p: True):
        self.tmp = tempfile.TemporaryDirectory()
        tc.addCleanup(self.tmp.cleanup)
        self.dir_fd = os.open(self.tmp.name, os.O_RDONLY)
        tc.addCleanup(os.close, self.dir_fd)
        qr, self.qmp_w = os.pipe()   # VM stdout -> session
        self.vm_r, qw = os.pipe()    # session -> VM stdin
        self.par_r, self.par_w = os.pipe()
        for fd in (self.qmp_w, self.vm_r, self.par_r, self.par_w):
            tc.addCleanup(os.close, fd)
        proc = _Proc(open(qw, "wb", buffering=0), open(qr, "rb", buffering=0))
        tc.addCleanup(proc.stdin.close)
        tc.addCleanup(proc.stdout.close)
        self.s = initial_qmp._Session(proc, self.par_r, pins, time.monotonic() + deadline)
        self.argvs = []

        def popen(argv, **kw):
            self.argvs.append((list(argv), kw))
            return subprocess.Popen([sys.executable, "-I", "-c", body], **kw)

        self.custody = G._Custody(popen)
        self.plan = types.SimpleNamespace(host=HOST, uuid=UUID, port=2222, dir_fd=self.dir_fd)

    def run(self, delay=0, ident=IDENT, known=KNOWN):
        return B.inspect(self.plan, self.s, self.custody, ident, known, delay)

    def marker(self):
        p = os.path.join(self.tmp.name, B.MARKER)
        if os.path.exists(p):
            with open(p, "rb") as marker:
                return marker.read()
        return None


class InspectTest(unittest.TestCase):
    def refuse(self, f, cause, **kw):
        with self.assertRaises(initial_qmp._Stop) as cm:
            f.run(**kw)
        self.assertEqual(cm.exception.cause, cause)
        self.assertIsNone(f.marker())

    def test_success_exact_argv_and_marker(self):
        f = Fixture(self, script())
        self.assertEqual(f.run(), BOOT.encode())
        argv, kw = f.argvs[0]
        self.assertEqual(argv, list(initial_ssh._ssh_prefix((2222, IDENT, KNOWN)))
                         + ["exec /root/initial-blank"])
        self.assertEqual(kw["cwd"], "/")
        self.assertTrue(kw["close_fds"])
        self.assertEqual(len(f.argvs), 1)
        self.assertEqual(f.marker(), b"blank-v1\n")
        st = os.stat(os.path.join(f.tmp.name, B.MARKER))
        self.assertEqual(st.st_mode & 0o777, 0o600)
        self.assertTrue(f.custody.seal())

    def test_refusal_uses_guardian_protocol(self):
        f = Fixture(self, script(ready=READY.replace(BOOT, BOOT.upper())))

        def session(cfg, _inspect):
            _inspect(f.plan, f.s, f.custody)

        with patch.object(G, "_session_main", session):
            with self.assertRaises(initial_qmp._Stop) as cm:
                B.session_main("cfg", IDENT, KNOWN, 0)
        self.assertEqual(cm.exception.cause, "protocol")
        self.assertIn(cm.exception.cause, G.CAUSES)
        self.assertTrue(f.custody.seal())
        self.assertIsNone(f.marker())

    def test_delay_then_success(self):
        f = Fixture(self, script())
        t = time.monotonic()
        f.run(delay=1)
        self.assertGreaterEqual(time.monotonic() - t, 1.0)

    def test_bad_config_no_spawn(self):
        for kw in ({"delay": 31}, {"delay": -1}, {"delay": True}, {"delay": 1.0},
                   {"ident": "rel/id"}, {"known": IDENT}, {"ident": "/a/../b"}):
            f = Fixture(self, script())
            self.refuse(f, "blank-config", **kw)
            self.assertEqual(f.argvs, [])

    def test_stale_boot_host_uuid_noncanonical(self):
        cases = [script(reply=REPLY.replace(BOOT, BOOT2)),
                 script(ready=READY.replace(HOST, "fixture-b")),
                 script(ready=READY.replace(UUID, UUID.replace("1", "9"))),
                 script(ready=READY.replace(BOOT, BOOT.upper())),
                 script(ready=READY.replace(BOOT, "00000000-0000-0000-0000-000000000000")),
                 script(ready=READY.replace("\n", "\r\n")),
                 script(reply=REPLY.replace("2147483648", "2147483649"))]
        causes = ["blank-protocol", "blank-mismatch", "blank-mismatch", "blank-mismatch",
                  "blank-mismatch", "blank-mismatch", "blank-protocol"]
        for body, cause in zip(cases, causes):
            f = Fixture(self, body)
            self.refuse(f, cause)
            self.assertTrue(f.custody.seal())

    def test_early_output_and_stderr(self):
        f = Fixture(self, script(ready=READY + "x"))
        self.refuse(f, "blank-unsolicited")
        f = Fixture(self, script(extra="x", expect=False))
        self.refuse(f, "blank-unsolicited")
        f = Fixture(self, script(err="warn"))
        self.assertIn(self._cause(f), ("blank-stderr", "blank-unsolicited"))
        self.assertIsNone(f.marker())

    def _cause(self, f):
        with self.assertRaises(initial_qmp._Stop) as cm:
            f.run()
        return cm.exception.cause

    def test_truncated_oversize_nonzero(self):
        self.refuse(Fixture(self, script(reply=REPLY[:-1])), "blank-protocol")
        self.refuse(Fixture(self, script(reply=REPLY + "x")), "blank-protocol")
        self.refuse(Fixture(self, script(ready="r" * 300 + "\n")), "blank-protocol")
        self.refuse(Fixture(self, script(code=1)), "blank-exit")
        self.refuse(Fixture(self, "pass"), "blank-eof")

    def test_qmp_event_parent_loss_pins_deadline(self):
        f = Fixture(self, script(pre_sleep=0.5))
        os.write(f.qmp_w, b'{"event":"STOP"}\r\n')
        self.refuse(f, "event")
        self.assertEqual(f.argvs, [])
        f = Fixture(self, script(pre_sleep=0.5))
        os.write(f.par_w, b"x")
        self.refuse(f, "parent-lost", delay=1)
        self.assertEqual(f.argvs, [])
        f = Fixture(self, script(), pins=lambda p: False)
        self.refuse(f, "pins")
        f = Fixture(self, script(pre_sleep=5), deadline=0.5)
        self.refuse(f, "deadline")
        self.assertTrue(f.custody.seal())  # helper killed and positively reaped

    def test_rbuf_leftover_refuses(self):
        f = Fixture(self, script())
        f.s.rbuf = b"{"
        self.refuse(f, "unsolicited")
        self.assertEqual(f.argvs, [])

    def test_marker_exists_refuses(self):
        f = Fixture(self, script())
        os.close(os.open(B.MARKER, os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=f.dir_fd))
        with self.assertRaises(initial_qmp._Stop) as cm:
            f.run()
        self.assertEqual(cm.exception.cause, "blank-marker")
        self.assertEqual(f.marker(), b"")

    def test_spawn_failure_poisons(self):
        f = Fixture(self, script())

        def boom(argv, **kw):
            raise OSError("no")
        f.custody._popen = boom
        self.refuse(f, "blank-spawn")
        self.assertFalse(f.custody.seal())
        f = Fixture(self, script())
        f.custody._popen = lambda argv, **kw: object()
        self.refuse(f, "blank-spawn")
        self.assertFalse(f.custody.seal())

    def test_closed_custody_no_spawn(self):
        f = Fixture(self, script())
        f.custody.seal()
        self.refuse(f, "blank-custody")
        self.assertEqual(f.argvs, [])


if __name__ == "__main__":
    unittest.main()
