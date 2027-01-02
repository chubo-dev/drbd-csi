"""Tests for initial_blank with real local pipes and benign scripted python
children standing in for ssh. No ssh, VM or device is touched."""

import os
import select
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

def script(ready=READY, reply=REPLY, err="", code=0, pre_sleep=0, extra="", expect=True,
           request=b"scan\n"):
    return r'''
import sys, time
time.sleep(%r)
w = sys.stdout.buffer
w.write(%r.encode()); w.flush()
if %r: sys.stderr.write(%r); sys.stderr.flush()
if %r: w.write(%r.encode()); w.flush()
data = sys.stdin.buffer.read() if %r else b"scan\n"
if data != %r: sys.exit(4)
w.write(%r.encode()); w.flush()
sys.exit(%r)
''' % (pre_sleep, ready, bool(err), err, bool(extra), extra, expect, request, reply, code)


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


EV = (b'{"timestamp": {"seconds": 1735480000, "microseconds": 123456}, '
      b'"event": "NIC_RX_FILTER_CHANGED", '
      b'"data": {"path": "/machine/peripheral-anon/device[3]/virtio-backend"}}\r\n')
RESET = b'{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "RESET", "data": {"guest": true, "reason": "guest-reset"}}\r\n'


def q(cmd, n):
    return ('{"execute":"%s","id":%d}\r\n' % (cmd, n)).encode()


def ret(obj, n):
    return ('{"return": %s, "id": %d}\r\n' % (obj, n)).encode()


GOOD_REVAL = [("q", q("query-uuid", 5), ret('{"UUID": "%s"}' % UUID, 5)),
              ("q", q("query-name", 6), ret('{"name": "%s"}' % HOST, 6)),
              ("q", q("query-status", 7), ret('{"running": true, "status": "running"}', 7))]

QEMU_CHILD = r'''
import os, sys, time
for kind, a, b in %r:
    if kind == "w":
        time.sleep(b); os.write(1, a)
    else:
        line = b""
        while not line.endswith(b"\r\n"):
            c = os.read(0, 1)
            if not c:
                sys.exit(3)
            line += c
        if line != a:
            sys.exit(5)
        os.write(1, b)
time.sleep(60)
'''


class PrebootTest(unittest.TestCase):
    """Benign Python child as the QMP peer over real pipes."""

    def fixture(self, acts, body=None, deadline=10.0):
        f = Fixture(self, body or script(), deadline=deadline)
        qemu = subprocess.Popen([sys.executable, "-I", "-c", QEMU_CHILD % (acts,)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def done():
            qemu.kill()
            qemu.wait()
            qemu.stdin.close()
            qemu.stdout.close()

        self.addCleanup(done)
        f.s = initial_qmp._Session(qemu, f.par_r, lambda p: True, time.monotonic() + deadline)
        return f

    def refuse(self, f, cause, delay=2):
        with self.assertRaises(initial_qmp._Stop) as cm:
            f.run(delay=delay)
        self.assertEqual(cm.exception.cause, cause)
        self.assertEqual(f.argvs, [])  # SSH never started
        self.assertIsNone(f.marker())

    def test_split_event_revalidate_then_one_scan(self):
        f = self.fixture([("w", EV[:40], 0.2), ("w", EV[40:], 0.2)] + GOOD_REVAL)
        t = time.monotonic()
        self.assertEqual(f.run(delay=2), BOOT.encode())
        self.assertGreaterEqual(time.monotonic() - t, 2.0)  # delay not shortened
        self.assertEqual(len(f.argvs), 1)
        self.assertEqual(f.marker(), b"blank-v1\n")
        self.assertTrue(f.custody.seal())

    def test_zero_delay_no_event(self):
        f = self.fixture([])
        self.assertEqual(f.run(delay=0), BOOT.encode())
        self.assertEqual(len(f.argvs), 1)

    def test_event_with_zero_delay_refused(self):
        f = self.fixture([("w", EV, 0)])
        self.assertTrue(select.select([f.s.out], [], [], 3)[0])
        self.refuse(f, "event", delay=0)

    def test_wrong_identity(self):
        for i, bad in ((0, ret('{"UUID": "%s"}' % UUID.replace("5", "6"), 5)),
                       (1, ret('{"name": "fixture-b"}', 6)),
                       (2, ret('{"running": true, "status": "paused"}', 7))):
            acts = [("w", EV, 0.1)] + GOOD_REVAL[:i] + [("q", GOOD_REVAL[i][1], bad)]
            self.refuse(self.fixture(acts), "mismatch")

    def test_stale_or_wrong_id(self):
        for bad in (ret('{"UUID": "%s"}' % UUID, 1), ret('{"UUID": "%s"}' % UUID, 6),
                    b'{"return": {"UUID": "%s"}, "id": true}\r\n' % UUID.encode()):
            self.refuse(self.fixture([("w", EV, 0.1), ("q", q("query-uuid", 5), bad)]),
                        "protocol")

    def test_event_during_revalidation(self):
        self.refuse(self.fixture([("w", EV, 0.1), ("q", q("query-uuid", 5), EV)]), "event")
        # Coalesced or split delivery: either cause, never a spawn.
        f = self.fixture([("w", EV, 0.1), ("q", q("query-uuid", 5), GOOD_REVAL[0][2] + EV)])
        with self.assertRaises(initial_qmp._Stop) as cm:
            f.run(delay=2)
        self.assertIn(cm.exception.cause, ("event", "unsolicited"))
        self.assertEqual(f.argvs, [])

    def test_second_event(self):
        self.refuse(self.fixture([("w", EV, 0.1)] + GOOD_REVAL + [("w", EV, 0.1)]), "event")

    def test_coalesced_and_reset(self):
        self.refuse(self.fixture([("w", EV + EV, 0.1)]), "event")
        self.refuse(self.fixture([("w", RESET, 0.1)]), "event")
        self.refuse(self.fixture([("w", EV + RESET[:5], 0.1)]), "event")

    def test_partial_at_expiry(self):
        self.refuse(self.fixture([("w", EV[:-2], 0.1)]), "event", delay=1)
        self.refuse(self.fixture([("w", EV[:-1], 0.1)]), "event", delay=1)

    def test_malformed_or_foreign(self):
        p = b"/machine/peripheral-anon/device[3]/virtio-backend"
        cases = [EV.replace(b"device[3]", b"device[2]"),
                 EV.replace(b'"path"', b'"name": "net0", "path"'),
                 EV.replace(b'"event"', b'"extra": 1, "event"'),
                 EV.replace(b"NIC_RX_FILTER_CHANGED", b"nic_rx_filter_changed"),
                 EV.replace(b"123456", b"1000000"),
                 EV.replace(b"123456", b"true"),
                 EV.replace(b"1735480000", b"1735480000.0"),
                 EV.replace(b"1735480000", b"-1"),
                 EV.replace(b"1735480000", b"NaN"),
                 EV.replace(b'"data"', b'"event": "X", "data"'),
                 EV.replace(p, p + b"\\n"),
                 EV.replace(b"\r\n", b"\n\r\n"),
                 EV.replace(b"{", b"[", 1),
                 b"{" + b" " * initial_qmp.MAX_FRAME]
        for bad in cases:
            self.refuse(self.fixture([("w", bad, 0.1)]), "event")

    def test_expiry_during_event_or_revalidation(self):
        for at in ("wait", 5, 6, 7):
            with self.subTest(at=at):
                f = self.fixture([("w", EV, 0)] + GOOD_REVAL)
                self.assertTrue(select.select([f.s.out], [], [], 3)[0])
                # Advance only the boot clock. The session still has time.
                now = [0]
                wait, frame = f.s._wait, f.s.frame

                def waited(*args):
                    result = wait(*args)
                    if at == "wait":
                        now[0] = 2
                    return result

                def received():
                    reply = frame()
                    if reply["id"] == at:
                        now[0] = 2
                    return reply

                f.s._wait, f.s.frame = waited, received
                with patch.object(B, "time", types.SimpleNamespace(monotonic=lambda: now[0])):
                    self.refuse(f, "event", delay=2)

    def test_pin_loss_during_revalidation(self):
        f = self.fixture([("w", EV, 0)] + GOOD_REVAL)
        frame = f.s.frame

        def received():
            reply = frame()
            if reply["id"] == 6:
                f.s.pins = lambda p: False
            return reply

        f.s.frame = received
        self.refuse(f, "pins")


if __name__ == "__main__":
    unittest.main()
