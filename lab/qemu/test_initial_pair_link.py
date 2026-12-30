"""Inert tests for initial_pair_link: real helper, pipes and socketpairs;
only initial_pair_manifest.run is mocked. No devices, SSH or guests."""

import os
import select
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import initial_launch as L
import initial_pair_link as K
import initial_pair_manifest as M
from initial_pair_pressure import Pressure

PLANS = (object(), object())


def _readable(fd, wait=5.0):
    return bool(select.select([fd], [], [], wait)[0])


class LinkTest(unittest.TestCase):
    def setUp(self):
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        self.fd = self.a.fileno()
        self.calls = []

    def link(self, delta=30.0):
        return K.Link(self.fd, time.monotonic() + delta)

    def run_with(self, link, body):
        def fake(root, plans, idents, knowns, fd, deadline, pressure):
            self.calls.append((plans, fd, deadline, pressure))
            return body(fd)
        with mock.patch.object(M, "run", side_effect=fake):
            return link.run("/r", PLANS, ("i0", "i1"), ("k0", "k1"))

    def assertReaped(self, link):
        self.assertIsNotNone(link.proc)
        self.assertIsNotNone(link.proc.returncode)
        self.assertIsNone(link._life)
        self.assertIsNone(link._loss)

    def test_success_binds_loss_fd_and_returns_original(self):
        link, h, d = self.link(), object(), object()

        def body(fd):
            self.assertFalse(_readable(fd, 0.2))
            self.assertIsNone(link.proc.poll())
            return h, d
        out = self.run_with(link, body)
        self.assertIs(out[0], h)
        self.assertIs(out[1], d)
        self.assertEqual(len(self.calls), 1)
        plans, fd, deadline, pressure = self.calls[0]
        self.assertIs(plans, PLANS)
        self.assertNotEqual(fd, self.fd)
        self.assertEqual(deadline, link.deadline)
        self.assertIs(type(pressure), Pressure)
        self.assertIs(pressure, link.pressure)
        self.assertTrue(pressure.bound(PLANS, fd))
        self.assertReaped(link)
        self.assertEqual(link.proc.returncode, 0)
        with self.assertRaises(L.LaunchError):
            link.run("/r", PLANS, ("i0", "i1"), ("k0", "k1"))
        self.assertEqual(len(self.calls), 1)

    def _loss_during(self, act):
        link, h = self.link(), object()

        def body(fd):
            act(link)
            self.assertTrue(_readable(fd))
            self.assertEqual(os.read(fd, 1), b"")
            return h, object()
        with self.assertRaises(M.PairError) as cm:
            self.run_with(link, body)
        self.assertIs(cm.exception.handle, h)
        self.assertReaped(link)
        return cm.exception

    def test_transport_eof_while_blocked(self):
        self._loss_during(lambda link: self.b.close())

    def test_transport_data_while_blocked_not_consumed(self):
        self._loss_during(lambda link: self.b.send(b"x"))
        self.assertEqual(self.a.recv(4), b"x")

    def test_helper_death(self):
        e = self._loss_during(lambda link: link.proc.kill())
        self.assertEqual(e.cause, "link")

    def test_deadline(self):
        link, h = self.link(3.0), object()

        def body(fd):
            self.assertTrue(_readable(fd))
            return h, object()
        with self.assertRaises(M.PairError) as cm:
            self.run_with(link, body)
        self.assertIs(cm.exception.handle, h)
        self.assertIn(cm.exception.cause, ("deadline", "link"))
        self.assertReaped(link)

    def test_fifo_loss_and_manifest_refusal(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        with os.fdopen(w, "wb", buffering=0) as writer:
            link = K.Link(r, time.monotonic() + 10.0)

            def body(fd):
                writer.close()
                self.assertTrue(_readable(fd))
                raise L.LaunchError("refused")
            with self.assertRaisesRegex(L.LaunchError, "refused"):
                self.run_with(link, body)
            self.assertReaped(link)
            self.assertFalse(link.cleanup_uncertain)

    def test_interrupted_spawn_or_handshake(self):
        for obj, attr in ((K.subprocess, "Popen"), (K.Link, "_ready")):
            link = self.link()
            with mock.patch.object(obj, attr, side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    self.run_with(link, lambda fd: self.fail("dispatched"))
            self.assertEqual(link.cleanup_uncertain, attr == "Popen")
            if attr == "_ready":
                self.assertReaped(link)
        self.assertEqual(self.calls, [])

    def test_late_cleanup_never_returns_success(self):
        link, h = self.link(), object()
        cleanup = link._cleanup

        def late():
            bad = cleanup()
            link.deadline = time.monotonic()
            return bad
        with mock.patch.object(link, "_cleanup", late), self.assertRaises(M.PairError) as cm:
            self.run_with(link, lambda fd: (h, object()))
        self.assertIs(cm.exception.handle, h)
        self.assertEqual(cm.exception.cause, "deadline")
        self.assertReaped(link)

    def test_manifest_pair_error_and_interrupt_preserved(self):
        for exc in (M.PairError("consume", object()), KeyboardInterrupt()):
            link = self.link()

            def body(fd, exc=exc):
                raise exc
            with self.assertRaises(type(exc)) as cm:
                self.run_with(link, body)
            self.assertIs(cm.exception, exc)
            self.assertReaped(link)

    def test_cleanup_interruption_never_loses_handle(self):
        for fail in (False, True):
            link, h = self.link(), object()
            error = M.PairError("consume", h)
            cleanup = link._cleanup

            def interrupted():
                cleanup()
                raise KeyboardInterrupt()

            def body(fd):
                if fail:
                    raise error
                return h, object()
            with mock.patch.object(link, "_cleanup", interrupted), self.assertRaises(M.PairError) as cm:
                self.run_with(link, body)
            self.assertIs(cm.exception.handle, h)
            self.assertTrue(link.cleanup_uncertain)
            if fail:
                self.assertIs(cm.exception, error)
            else:
                self.assertEqual(cm.exception.cause, "cleanup")
            self.assertReaped(link)

    def test_pending_pressure_after_success(self):
        link, h = self.link(), object()

        def body(fd):
            link.pressure.pending = object()
            return h, object()
        with self.assertRaises(M.PairError) as cm:
            self.run_with(link, body)
        self.assertEqual(cm.exception.cause, "pressure")
        self.assertIs(cm.exception.handle, h)

    def test_refusals_before_spawn(self):
        cases = []
        self.b.close()
        cases.append(self.fd)  # EOF already
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        cases.append(w)  # write only
        os.write(w, b"x")
        cases.append(r)  # already readable
        tmp = tempfile.TemporaryFile()
        self.addCleanup(tmp.close)
        cases += [tmp.fileno(), 0, -1, "3"]
        for fd in cases:
            link = K.Link(fd, time.monotonic() + 30.0)
            with self.assertRaises(L.LaunchError):
                self.run_with(link, lambda fd: self.fail("dispatched"))
            self.assertIsNone(link.proc)
        self.assertEqual(self.calls, [])

    def test_bad_deadline_and_sigchld(self):
        for d in (time.monotonic() - 1, time.monotonic() + 1e9, 5):
            link = K.Link(self.fd, d)
            with self.assertRaises(L.LaunchError):
                self.run_with(link, lambda fd: self.fail("dispatched"))
            self.assertIsNone(link.proc)
        import signal
        old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            link = self.link()
            with self.assertRaises(L.LaunchError):
                self.run_with(link, lambda fd: self.fail("dispatched"))
        finally:
            signal.signal(signal.SIGCHLD, old)
        self.assertEqual(self.calls, [])

    def test_bad_handshake(self):
        link = self.link()
        with mock.patch.object(K, "READY", b"Z"):
            with self.assertRaises(L.LaunchError):
                self.run_with(link, lambda fd: self.fail("dispatched"))
        self.assertReaped(link)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
