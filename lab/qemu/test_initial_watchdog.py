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
    if mode == "exit":
        # Wait until Manifest has checked the live handle and Watchdog
        # has read the hello. This byte is private to the exit test.
        os._exit(0 if s.recv(1) == b"x" else 4)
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
    mode, tempfile.tempdir, dl = args[:3]
    drain_fd = int(args[3]) if len(args) > 3 else None  # optional for legacy direct tests
    deadline = float.fromhex(dl)  # the parent's own absolute monotonic deadline
    r, w = os.dup(0), os.dup(1)
    null = os.open(os.devnull, os.O_RDWR)
    os.dup2(null, 0)
    os.dup2(null, 1)
    os.close(null)
    import initial_watchdog as wd
    hb = wd.Heartbeat(r, w, deadline)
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
    if mode == "surplus" and drain_fd is not None:
        os.write(drain_fd, b"x")  # private seam: data on the drain is never success
    tc.drain_fd = drain_fd  # helpers inherit only this; heartbeat fds stay private
    if drain_fd is not None:  # private test rendezvous in the launch's fresh tmp
        tc.hold_dir, tc.hold = tempfile.tempdir, mode == "hold"
    real = {n: getattr(it.Channels, n) for n in ("launch", "observe", "stop", "close")}
    real_oib = tc.oib

    def launch(self, i, argv):
        if mode == "launch":
            stall()
        return real["launch"](self, i, argv)

    def observe(self, i):
        if mode == "observe":
            stall()
        if mode in ("die", "hold"):  # private seam: lose the controller while helpers live
            with open(os.path.join(tempfile.tempdir, "died"), "x") as f:
                f.write(str(len(tc.tprocs)))
            os._exit(9)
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

    def fn(t, plan, rdevs, digest, eps, custody, ib, _l, _o, _s, _deadline, _clock):
        # Parent deadline on the same real monotonic clock, not run_terminal's
        # synthetic later one.
        return it.observe_terminal_channels(t, plan, rdevs, digest, tc.inv, eps, custody, hb,
                                            ib, deadline, time.monotonic)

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

    def peer(self, ident, mode="", retain=False):
        a, b = socket.socketpair()
        p = subprocess.Popen([sys.executable, "-I", "-B", os.path.abspath(__file__), "wpeer",
                              str(b.fileno()), ident, mode], pass_fds=(b.fileno(),),
                             close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.kids.append(p)
        if retain:
            self.held = b  # independent inherited endpoint outliving the original peer
            self.addCleanup(b.close)
        else:
            b.close()  # parent keeps only its own end
        return p, a

    def controller(self, w, mode, deadline):
        self.ctl = subprocess.Popen([sys.executable, "-I", "-B", os.path.abspath(__file__),
                                     "wcontroller", mode, self.scratch, deadline.hex()],
                                    bufsize=0, stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                    close_fds=True)
        self.kids.append(self.ctl)
        w.attach(self.ctl)

    def start(self, mode, peers=("", ""), said=VMS, window=8.0, kill_after=None):
        pairs = [self.peer(said[i], peers[i]) for i in (0, 1)]
        self.peers = tuple(p for p, _ in pairs)
        m = wd.Manifest(RUN, VMS, self.peers, tuple(s for _, s in pairs))
        self.t0 = time.monotonic()
        self.window = window
        w = wd.Watchdog(m, self.t0 + window)  # deadline fixed before the controller exists
        self.controller(w, mode, self.t0 + window)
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
            self.assertEqual(f.read(), self.ctl.args[5])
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
            self.assertEqual(f.read(), self.ctl.args[5])
        self.assertEqual(rep.reason, "deadline")
        self.assertEqual((rep.disposed, rep.unresolved), ((False, True), (0,)))
        self.assertIsNone(self.peers[0].poll())
        self.assertEqual(self.peers[1].returncode, 0)
        self.assertLess(self.elapsed, 4.0 + SLACK)

    def echo_at(self, deadline, after):
        """Heartbeat whose clock jumps to `after` only once a complete echo was read."""
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        now, reads = [0.0], []
        real_read = os.read

        def read(fd, n):
            got = real_read(fd, n)
            if fd == a.fileno():
                reads.append(got)
                if sum(map(len, reads)) >= wd.BEAT:
                    now[0] = after
            return got
        hb = wd.Heartbeat(a.fileno(), a.fileno(), deadline, clock=lambda: now[0])
        t = threading.Thread(target=lambda: b.sendall(b.recv(wd.BEAT)))
        t.start()
        with patch.object(wd.os, "read", read):
            res = hb()
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertEqual(b"".join(reads), (1).to_bytes(wd.BEAT, "big"))  # the read happened
        return hb, res

    def test_late_exact_echo_is_terminal(self):
        hb, res = self.echo_at(10.0, wd.BEAT_BOUND)  # per-call bound reached
        self.assertFalse(res)
        self.assertTrue(hb.dead)
        self.assertFalse(hb())

    def test_echo_at_parent_deadline_before_bound_is_terminal(self):
        hb, res = self.echo_at(0.5, 0.5)  # deadline < per-call bound of 1.0
        self.assertFalse(res)
        self.assertTrue(hb.dead)

    def test_timely_echo_accepted(self):
        hb, res = self.echo_at(10.0, 0.25)
        self.assertIs(res, True)

    def test_expired_parent_deadline_never_writes(self):
        a, b = socket.socketpair()
        with a, b:
            now = [0.0]
            hb = wd.Heartbeat(a.fileno(), a.fileno(), 1.0, clock=lambda: now[0])
            now[0] = 1.0
            self.assertFalse(hb())
            self.assertTrue(hb.dead)
            now[0] = 0.0
            self.assertFalse(hb())  # sticky
            b.setblocking(False)
            with self.assertRaises(BlockingIOError):
                b.recv(64)  # nothing was written

    def test_heartbeat_deadline_refusals(self):
        a, b = socket.socketpair()
        with a, b:
            for dl in (55.0, float("inf"), float("nan"), 5, None):
                with self.subTest(dl=dl), self.assertRaises(wd.WatchdogError):
                    wd.Heartbeat(a.fileno(), a.fileno(), dl, clock=lambda: 0.0)

    def exited_with_held_endpoint(self):
        p0, s0 = self.peer(VMS[0], "exit", retain=True)
        p1, s1 = self.peer(VMS[1])
        self.peers = (p0, p1)
        m = wd.Manifest(RUN, VMS, self.peers, (s0, s1))
        w = wd.Watchdog(m, time.monotonic() + 10.0)
        self.assertFalse(w.bad)  # hello accepted before the original exits
        s0.sendall(b"x")
        self.assertEqual(p0.wait(5), 0)  # original exit synchronized
        return w

    def assertHeldUntouched(self):
        self.held.settimeout(1)
        self.assertEqual(self.held.recv(64), b"")  # EOF without DISPOSE

    def test_exited_peer_with_held_endpoint_dropped_in_watch(self):
        w = self.exited_with_held_endpoint()
        self.t0 = time.monotonic()
        self.controller(w, "launch", w.deadline)
        rep = w.watch()
        self.assertEqual(rep.reason, "monitor")
        self.assertEqual((rep.disposed, rep.unresolved), ((False, True), (0,)))
        self.assertEqual(self.peers[1].returncode, 0)
        self.assertHeldUntouched()
        self.assertLess(time.monotonic() - self.t0, 10.0)

    def test_exited_peer_with_held_endpoint_never_sent_disposal(self):
        w = self.exited_with_held_endpoint()
        self.assertEqual(w._dispose(), (False, True))  # polled right before the send
        self.assertHeldUntouched()

    def test_disposal_fault_still_reaps_controller(self):
        pairs = [self.peer(VMS[i]) for i in (0, 1)]
        self.peers = tuple(p for p, _ in pairs)
        m = wd.Manifest(RUN, VMS, self.peers, tuple(s for _, s in pairs))
        w = wd.Watchdog(m, time.monotonic() + 3.0)
        self.controller(w, "launch", w.deadline)
        with patch.object(wd.Watchdog, "_dispose_open", side_effect=RuntimeError("fault")):
            with self.assertRaises(RuntimeError):
                w.watch()
        self.assertIsNotNone(self.ctl.returncode)
        self.assertTrue(all(s.fileno() == -1 for _, s in pairs))  # channels closed anyway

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
