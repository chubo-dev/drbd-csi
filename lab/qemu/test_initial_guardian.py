"""Tests for initial_guardian.py. No real QEMU or lsof: the injected Popen runs
the fake QMP peer from test_initial_launch, and the session subprocess is this
file in "session" mode with harmless fixed pin outputs or a fixed fault.
Run: python3 -m unittest test_initial_guardian"""

import json
import os
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
THIS = os.path.abspath(__file__)
sys.path.insert(0, HERE)

import initial_disks as D  # noqa: E402
import initial_guardian as G  # noqa: E402
import initial_launch as L  # noqa: E402
import initial_qmp  # noqa: E402
from test_initial_launch import Base  # noqa: E402


def session(mode, cfg):
    c = json.loads(cfg)
    p = c["plan"]
    fds = [p["vm_fd"], p["data_fd"], p["seed_fd"], p["base_fd"]]

    def lsof(pid):
        return b"p%d\nf9\nn127.0.0.1:%d\n" % (pid, p["port"])

    def files(pid, paths):
        if mode == "stall":
            time.sleep(60)
        out = b"p%d\n" % pid
        for i, (fd, a) in enumerate(zip(fds, (b"u", b"u", b"r", b"r"))):
            st = os.fstat(fd)
            out += b"f%d\na%s\ntREG\nD0x%x\ni%d\n" % (20 + i, a, st.st_dev, st.st_ino)
        return out

    if mode == "die-before":
        os._exit(3)
    if mode == "bad-status":
        os.write(c["status"], b"identity\nbogus\n")
        time.sleep(60)
    L.run_lsof, D.run_files = lsof, files
    if mode == "die-after":
        initial_qmp._Session.watch = lambda self: os._exit(4)
    G._session_main(cfg)


class Guard(Base):
    def run_g(self, smode="ok", secs=3.0, bind=L.bind_free, popen=None):
        self.started = time.monotonic()
        g = G.run_guarded(self.plan(), self.r, time.monotonic() + secs,
                          _popen=popen or self.popen, _bind=bind,
                          _session=[sys.executable, "-B", THIS, "session", smode])
        self.elapsed = time.monotonic() - self.started
        if g.procs:
            self.procs.extend(p for p in g.procs if p is not None)
        return g

    def assert_clean(self, g):
        self.assertTrue(g.reaped and g.reclaimed and g.disposed)
        self.assertIsNone(g.procs)
        self.assertIsNotNone(g.exit)
        self.assertTrue(all(p.returncode is not None for p in self.procs))
        self.assertTrue(L.bind_free(self.port))

    def test_identity_then_deadline(self):
        g = self.run_g()
        self.assertEqual(g.identity, (self.plan().host, self.plan().uuid, "running"))
        self.assertEqual(g.cause, "deadline")
        self.assert_clean(g)

    def test_session_dies_before_handshake(self):
        g = self.run_g("die-before")
        self.assertIsNone(g.identity)
        self.assertEqual(g.cause, "session-lost")
        self.assertEqual(g.session_exit, 3)
        self.assert_clean(g)

    def test_session_dies_after_handshake(self):
        g = self.run_g("die-after")
        self.assertIsNotNone(g.identity)
        self.assertEqual(g.cause, "session-lost")
        self.assertLess(self.elapsed, 2.5)
        self.assert_clean(g)

    def test_stalled_pins_past_deadline(self):
        g = self.run_g("stall", secs=1.5)
        self.assertIsNone(g.identity)
        self.assertEqual(g.cause, "deadline")
        self.assertLess(self.elapsed, 1.5 + 2 * initial_qmp.REAP)
        self.assert_clean(g)

    def test_malformed_status(self):
        g = self.run_g("bad-status")
        self.assertIsNone(g.identity)
        self.assertEqual(g.cause, "status")
        self.assert_clean(g)

    def test_controller_closed_across_spawn(self):
        def popen(args, **kw):
            p = self.popen(args, **kw)
            w, self.w = self.w, None
            os.close(w)
            return p
        g = self.run_g(popen=popen)
        self.assertEqual(g.cause, "parent-lost")
        self.assertIsNone(g.session_exit)
        self.assertIsNone(g.identity)
        self.assert_clean(g)

    def test_controller_closed_before_spawn(self):
        os.close(self.w)
        self.w = None
        with self.assertRaises(L.LaunchError):
            self.run_g()
        self.assertEqual(self.calls, [])

    def test_preflight_consumes_deadline(self):
        with patch.object(time, "monotonic", side_effect=[10.0, 11.0]):
            with self.assertRaisesRegex(L.LaunchError, "deadline"):
                G.run_guarded(self.plan(), self.r, 11.0, _popen=self.popen)
        self.assertEqual(self.calls, [])

    def test_deadline_expires_during_spawn(self):
        def slow(args, **kw):
            p = self.popen(args, **kw)
            time.sleep(0.25)
            return p
        g = self.run_g(secs=0.2, popen=slow)
        self.assertEqual(g.cause, "deadline")
        self.assertIsNone(g.session_exit)
        self.assertIsNone(g.identity)
        self.assert_clean(g)

    def test_bad_deadline_refused(self):
        with self.assertRaises(L.LaunchError):
            G.run_guarded(self.plan(), self.r, time.monotonic() + 999.0, _popen=self.popen)
        self.assertEqual(self.calls, [])

    def test_failed_reclaim(self):
        seq = [False, True]
        g = self.run_g("die-before", bind=lambda port: seq.pop())
        self.assertTrue(g.reaped)
        self.assertFalse(g.reclaimed or g.disposed)
        self.assertIsNotNone(g.procs)

    def test_status_parser(self):
        ok = [(b"", (False, None)), (b"ident", (False, None)), (b"identity\n", (True, None)),
              (b"identity\nstop:pins\n", (True, "pins")), (b"stop:deadline\n", (False, "deadline"))]
        for buf, want in ok:
            self.assertEqual(G._status(buf), want)
        for buf in (b"stop:pins\nidentity\n", b"identity\nidentity\n", b"stop:nope\n",
                    b"stop:pins\nx", b"identity\njunk", b"invalid", b"x" * 65, b"identity\r\n", b"stop:\xff\n"):
            self.assertIsNone(G._status(buf))


class GuardIgnoreTerm(Guard):
    mode = "ignore-term"

    def test_term_resistant_peer_is_uncertain(self):
        with patch.object(initial_qmp, "REAP", 0.5):
            # Before handshake the fake peer exits normally on stdin EOF.
            # After handshake its SIGTERM handler and EOF delay are active.
            g = self.run_g("die-after")
        self.assertIsNotNone(g.identity)
        self.assertFalse(g.reaped or g.disposed)
        self.assertIsNone(g.exit)
        self.assertIsNotNone(g.procs)
        self.assertIsNone(g.procs[0].returncode)

    # Inherited success-shaped tests do not apply to a TERM-resistant peer.
    test_identity_then_deadline = test_session_dies_before_handshake = None
    test_session_dies_after_handshake = test_stalled_pins_past_deadline = None
    test_malformed_status = test_controller_closed_across_spawn = None
    test_failed_reclaim = test_deadline_expires_during_spawn = None


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "session":
        session(sys.argv[2], sys.argv[3])
    else:
        unittest.main()
