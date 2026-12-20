"""Local tests for initial_watchdog.py: real processes, pipes and socket pairs.

Run: python3 -m unittest lab/qemu/test_initial_watchdog.py. No network, VM,
storage command or real ssh. Peers (`wpeer`) are inert monitor endpoints;
the controller (`wcontroller`) runs the actual
initial_terminal.observe_terminal_channels path through the
test_initial_terminal.TerminalChannel fixture with `Heartbeat` as its
watchdog callback.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

RUN = "ab" * 16
VMS = ("lab-vm-0", "lab-vm-1")


def wpeer(args):
    """Inert monitor endpoint: hello, then exactly one DISPOSE -> DISPOSED, EOF, exit 0."""
    fd, ident, mode = int(args[0]), args[1], args[2]
    s = socket.socket(fileno=fd)
    s.sendall(b"ID " + ident.encode("ascii") + b"\n")
    if mode == "close":
        s.close()
        time.sleep(3600)
    buf = b""
    while buf != b"DISPOSE\n":
        b = s.recv(64)
        if not b or len(buf + b) > 8:
            os._exit(4)
        buf += b
    if mode == "withhold":
        time.sleep(3600)
    s.sendall(b"DISPOSED\n")
    s.close()
    os._exit(0)


def wcontroller(args):
    mode, tempfile.tempdir = args
    r, w = os.dup(0), os.dup(1)
    null = os.open(os.devnull, os.O_RDWR)
    os.dup2(null, 0)
    os.dup2(null, 1)
    os.close(null)
    import initial_watchdog as wd
    hb = wd.Heartbeat(r, w)
    if mode == "busy":
        while hb():
            pass
        time.sleep(3600)
    if mode == "replay":
        hb()
        hb()
        hb.n -= 1  # resend request 2
        hb()
        time.sleep(3600)
    if mode == "eof":
        hb()
        os.close(w)
        time.sleep(3600)

    import initial_probe as ip
    import initial_terminal as it
    import test_initial_ssh as tis_ssh
    import test_initial_terminal as tit

    def stall():
        with open(os.path.join(tempfile.tempdir, "reached"), "x") as f:
            f.write(mode)
        time.sleep(3600)

    tc = tit.TerminalChannel("test_two_inert_children_exact_schedule")
    tc.setUp()
    real = {n: getattr(it.Channels, n) for n in ("launch", "observe", "stop", "close")}
    real_oib = tc.oib

    def launch(self, i, argv):
        if mode == "launch":
            stall()
        return real["launch"](self, i, argv)

    def observe(self, i):
        if mode == "observe":
            stall()
        return real["observe"](self, i)

    def stop(self, i, line):
        if mode == "between" and i == 1:
            stall()
        return real["stop"](self, i, line)

    def close(self):
        if mode == "cleanup":
            stall()
        return real["close"](self)

    def oib(i, phase):
        if mode == "readback" and phase == "stopped":
            stall()
        return real_oib(i, phase)

    tc.oib = oib

    def fn(t, plan, rdevs, digest, eps, custody, ib, _l, _o, _s, deadline, clock):
        return it.observe_terminal_channels(t, plan, rdevs, digest, tc.inv, eps, custody, hb,
                                            ib, deadline, clock)

    code = 2
    try:
        with patch.object(it, "_popen", tc.popen), patch.object(it, "ENABLED", True), \
                patch.object(it.Channels, "launch", launch), \
                patch.object(it.Channels, "observe", observe), \
                patch.object(it.Channels, "stop", stop), patch.object(it.Channels, "close", close):
            if tis_ssh.run_terminal(tc, window=30.0, fn=fn) is None:
                code = 0
    except ip.ProbeError:
        code = 1
    finally:
        try:
            tc.tearDown()
            tc.doCleanups()
        except Exception:
            code = 2
    os._exit(code)


if __name__ == "__main__" and sys.argv[1:2] == ["wpeer"]:
    wpeer(sys.argv[2:])
if __name__ == "__main__" and sys.argv[1:2] == ["wcontroller"]:
    wcontroller(sys.argv[2:])

import threading  # noqa: E402

import initial_watchdog as wd  # noqa: E402

SLACK = wd.DISPOSE_BOUND + 2 * wd.REAP + 2.0


class Watchdog(unittest.TestCase):
    def setUp(self):
        self.scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.kids = []
        self.addCleanup(self.reap_all)

    def reap_all(self):
        for p in self.kids:
            if p.poll() is None:
                p.kill()
            p.wait(10)
            for f in (p.stdin, p.stdout):
                if f is not None:
                    f.close()

    def peer(self, ident, mode=""):
        a, b = socket.socketpair()
        p = subprocess.Popen([sys.executable, "-I", "-B", os.path.abspath(__file__), "wpeer",
                              str(b.fileno()), ident, mode], pass_fds=(b.fileno(),),
                             close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        b.close()  # parent keeps only its own end
        self.kids.append(p)
        return p, a

    def start(self, mode, peers=("", ""), said=VMS, window=8.0, kill_after=None):
        pairs = [self.peer(said[i], peers[i]) for i in (0, 1)]
        self.peers = tuple(p for p, _ in pairs)
        m = wd.Manifest(RUN, VMS, self.peers, tuple(s for _, s in pairs))
        self.t0 = time.monotonic()
        self.window = window
        w = wd.Watchdog(m, self.t0 + window)  # deadline fixed before the controller exists
        self.ctl = subprocess.Popen([sys.executable, "-I", "-B", os.path.abspath(__file__),
                                     "wcontroller", mode, self.scratch], bufsize=0, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    close_fds=True)
        self.kids.append(self.ctl)
        w.attach(self.ctl)
        timer = None
        if kill_after is not None:
            timer = threading.Timer(kill_after, self.ctl.kill)  # owning handle only
            timer.start()
        try:
            rep = w.watch()
        finally:
            if timer is not None:
                timer.cancel()
        self.elapsed = time.monotonic() - self.t0
        self.assertIsNotNone(self.ctl.returncode)
        return rep

    def assertBlocked(self, rep):
        with open(os.path.join(self.scratch, "reached")) as f:
            self.assertEqual(f.read(), self.ctl.args[-2])
        self.assertEqual(rep.reason, "deadline")
        self.assertTrue(rep.forced)
        self.assertEqual(rep.controller_rc, -9)
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))
        self.assertEqual([p.returncode for p in self.peers], [0, 0])
        self.assertGreaterEqual(self.elapsed, self.window - 0.1)
        self.assertLess(self.elapsed, self.window + SLACK)

    def test_apparent_success_authorizes_nothing(self):
        rep = self.start("ok", window=45.0)
        self.assertEqual((rep.reason, rep.controller_rc, rep.forced), ("controller", 0, False))
        self.assertGreater(rep.beats, 0)
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))
        self.assertEqual([p.returncode for p in self.peers], [0, 0])
        self.assertLess(self.elapsed, 45.0)

    def test_blocked_in_launch(self):
        self.assertBlocked(self.start("launch", window=6.0))

    def test_blocked_in_observe(self):
        self.assertBlocked(self.start("observe", window=6.0))

    def test_blocked_in_readback_between_stops(self):
        self.assertBlocked(self.start("readback", window=6.0))

    def test_blocked_before_second_stop(self):
        self.assertBlocked(self.start("between", window=6.0))

    def test_blocked_in_final_cleanup(self):
        self.assertBlocked(self.start("cleanup", window=6.0))

    def test_controller_killed_via_handle(self):
        rep = self.start("launch", window=20.0, kill_after=3.0)
        self.assertEqual((rep.reason, rep.controller_rc, rep.forced), ("controller", -9, False))
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))
        self.assertLess(self.elapsed, 20.0)

    def test_heartbeat_eof(self):
        rep = self.start("eof")
        self.assertEqual((rep.reason, rep.beats, rep.controller_rc, rep.forced),
                         ("controller", 1, -9, True))
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))
        self.assertLess(self.elapsed, 8.0)

    def test_replayed_heartbeat(self):
        rep = self.start("replay")
        self.assertEqual((rep.reason, rep.beats, rep.controller_rc, rep.forced),
                         ("heartbeat", 2, -9, True))
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))

    def test_busy_heartbeats_do_not_extend_deadline(self):
        rep = self.start("busy", window=3.0)
        self.assertEqual((rep.reason, rep.controller_rc, rep.forced), ("deadline", -9, True))
        self.assertGreater(rep.beats, 10)
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))
        self.assertGreaterEqual(self.elapsed, 2.9)
        self.assertLess(self.elapsed, 3.0 + SLACK)

    def test_closed_peer_endpoint_unresolved_sibling_disposed(self):
        rep = self.start("launch", peers=("close", ""), window=20.0)
        self.assertEqual(rep.reason, "monitor")
        self.assertEqual((rep.disposed, rep.unresolved), ((False, True), (0,)))
        self.assertIsNone(self.peers[0].poll())  # not touched, not retried
        self.assertEqual(self.peers[1].returncode, 0)
        self.assertLess(self.elapsed, 20.0)

    def test_substituted_identity_left_untouched(self):
        rep = self.start("ok", said=("other-vm", VMS[1]))
        self.assertEqual((rep.reason, rep.beats), ("identity", 0))
        self.assertEqual((rep.disposed, rep.unresolved), ((False, True), (0,)))
        # EOF alone exits 4. A DISPOSE command would instead exit 0.
        self.assertEqual(self.peers[0].wait(2), 4)
        self.assertEqual(self.peers[1].returncode, 0)

    def test_withheld_ack_unresolved(self):
        rep = self.start("launch", peers=("withhold", ""), window=4.0)
        with open(os.path.join(self.scratch, "reached")) as f:
            self.assertEqual(f.read(), self.ctl.args[-2])
        self.assertEqual(rep.reason, "deadline")
        self.assertEqual((rep.disposed, rep.unresolved), ((False, True), (0,)))
        self.assertIsNone(self.peers[0].poll())
        self.assertEqual(self.peers[1].returncode, 0)
        self.assertLess(self.elapsed, 4.0 + SLACK)

    def test_late_exact_echo_is_terminal(self):
        # The answer becomes readable before select returns, but by the
        # time the controller can use it the roundtrip bound has passed.
        a, b = socket.socketpair()
        with a, b:
            times = iter((0., 0., 1.))
            hb = wd.Heartbeat(a.fileno(), a.fileno(), clock=lambda: next(times))
            def echo():
                b.sendall(b.recv(wd.BEAT))
            t = threading.Thread(target=echo)
            t.start()
            self.assertFalse(hb())
            t.join(2)
            self.assertFalse(t.is_alive())
            self.assertTrue(hb.dead)
            self.assertFalse(hb())

    def test_refusals(self):
        (p0, s0), (p1, s1) = self.peer(VMS[0]), self.peer(VMS[1])
        bad = [("0" * 32, VMS, (p0, p1), (s0, s1)), (RUN, (VMS[0],) * 2, (p0, p1), (s0, s1)),
               (RUN, VMS, (p0, p0), (s0, s1)), (RUN, VMS, (p0, p1), (s0, s0)),
               (RUN, list(VMS), (p0, p1), (s0, s1))]
        for args in bad:
            with self.subTest(args=args[:2]), self.assertRaises(wd.WatchdogError):
                wd.Manifest(*args)
        m = wd.Manifest(RUN, VMS, (p0, p1), (s0, s1))
        for dl in (time.monotonic() + 55.5, time.monotonic() - 1.0, 5):
            with self.assertRaises(wd.WatchdogError):
                wd.Watchdog(m, dl)
        w = wd.Watchdog(m, time.monotonic() + 5.0)
        with self.assertRaises(wd.WatchdogError):
            w.watch()  # no controller attached
        with self.assertRaises(wd.WatchdogError):
            w.attach(p0)  # a peer is never the controller
        for s in (s0, s1):
            s.close()


if __name__ == "__main__":
    unittest.main()
