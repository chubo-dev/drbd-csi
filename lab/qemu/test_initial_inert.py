"""Local tests for initial_inert.py: real fixed inert launch, no VM or network.

Run: python3 -m unittest lab/qemu/test_initial_inert.py.
"""

import os
import socket
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import initial_inert as ii  # noqa: E402
import initial_watchdog as wd  # noqa: E402

SLACK = wd.DISPOSE_BOUND + 3 * wd.REAP + 2.0


class Recorder:
    """Wraps the private seams to record every owned child and socket."""

    def __init__(self, fail_at=None, say=None):
        self.kids, self.socks, self.argvs = [], [], []
        self.fail_at, self.say = fail_at, say
        self.peer_fds = []
        self.real_pair = socket.socketpair

    def popen(self, argv, **kw):
        self.argvs.append(list(argv))
        if len(self.argvs) == self.fail_at:
            raise OSError("spawn refused")
        if self.say is not None and argv[4] == "wpeer" and len(self.argvs) == 1:
            argv = argv[:6] + [self.say] + argv[7:]  # first peer announces a substitute
        p = subprocess.Popen(argv, **kw)
        self.kids.append(p)
        return p

    def pair(self, *a):
        s = self.real_pair(*a)
        self.peer_fds.append(s[1].fileno())
        self.socks += list(s)
        return s

    def run(self, window=20.0):
        with patch.object(ii, "_popen", self.popen), patch.object(socket, "socketpair", self.pair):
            return ii.run_inert(window)

    def assertClean(self, tc):
        tc.assertTrue(all(p.returncode is not None for p in self.kids))  # no leaked children
        tc.assertTrue(all(s.fileno() == -1 for s in self.socks))  # no leaked fds
        for p in self.kids:
            tc.assertTrue(all(f is None or f.closed for f in (p.stdin, p.stdout)))


class Inert(unittest.TestCase):
    def test_fixed_launch_real_observe_terminal_channels(self):
        rec, t0 = Recorder(), time.monotonic()
        rep = rec.run(45.0)
        self.assertEqual((rep.reason, rep.controller_rc, rep.forced), ("controller", 0, False))
        self.assertGreater(rep.beats, 0)
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))
        self.assertEqual([a[4:6] for a in rec.argvs],
                         [["wpeer", str(fd)] for fd in rec.peer_fds] + [["wcontroller", "ok"]])
        self.assertTrue(all(a[1:3] == ["-I", "-B"] and a[3] == ii._SCRIPT for a in rec.argvs))
        rec.assertClean(self)
        self.assertLess(time.monotonic() - t0, 45.0 + SLACK)

    def test_bad_identity_starts_no_controller(self):
        rec, t0 = Recorder(say="other-vm"), time.monotonic()
        with self.assertRaises(wd.WatchdogError):
            rec.run()
        self.assertEqual([a[4] for a in rec.argvs], ["wpeer", "wpeer"])
        rec.assertClean(self)
        self.assertLess(time.monotonic() - t0, 2 * wd.REAP + 2.0)

    def test_second_peer_spawn_failure(self):
        rec = Recorder(fail_at=2)
        with self.assertRaises(OSError):
            rec.run()
        self.assertEqual(len(rec.kids), 1)
        rec.assertClean(self)

    def test_controller_spawn_failure(self):
        rec = Recorder(fail_at=3)
        with self.assertRaises(OSError):
            rec.run()
        self.assertEqual(len(rec.kids), 2)
        rec.assertClean(self)

    def test_attach_failure(self):
        rec = Recorder()
        with patch.object(wd.Watchdog, "attach", side_effect=wd.WatchdogError("x")), \
                self.assertRaises(wd.WatchdogError):
            rec.run()
        self.assertEqual(len(rec.kids), 3)
        rec.assertClean(self)

    def run_mode(self, mode, rec=None):
        rec, dirs = rec or Recorder(), []
        real = ii.tempfile.mkdtemp

        def mkdtemp(**kw):
            dirs.append(real(**kw))
            return dirs[-1]
        self.addCleanup(lambda: [ii.shutil.rmtree(d, ignore_errors=True) for d in dirs])
        with patch.object(ii, "_MODE", mode), patch.object(ii.tempfile, "mkdtemp", mkdtemp):
            try:
                report = rec.run(45.0)
                return rec, dirs[0], report, None
            except wd.WatchdogError as e:
                return rec, dirs[0], None, e

    def test_drain_fd_passed_alone_and_parent_copy_closed(self):
        rec = Recorder()
        kws, real_popen, attach = [], rec.popen, wd.Watchdog.attach

        def record(argv, **kw):
            kws.append(kw)
            return real_popen(argv, **kw)

        def check_closed(watch, ctl):
            with self.assertRaises(OSError):
                os.fstat(int(rec.argvs[2][-1]))
            attach(watch, ctl)

        rec.popen = record
        with patch.object(wd.Watchdog, "attach", check_closed):
            _, tmp, rep, err = self.run_mode("ok", rec)
        self.assertIsNone(err)
        self.assertEqual((rep.reason, rep.controller_rc), ("controller", 0))
        # Numbers can be reused after a close. Compare each at its own launch.
        for kw, fd in zip(kws, rec.peer_fds + [int(rec.argvs[2][-1])], strict=True):
            self.assertEqual((kw["pass_fds"], kw["close_fds"]), ((fd,), True))
        self.assertFalse(os.path.exists(tmp))
        rec.assertClean(self)

    def test_controller_lost_with_writer_alive_preserves_dir(self):
        # Keep a duplicate writer alive deterministically while the real
        # controller exits mid-observation. Wait for EOF before test cleanup.
        rec, held, real_pipe = Recorder(), [], os.pipe

        def hold_pipe():
            r, w = real_pipe()
            if len(rec.kids) == 2 and not held:
                held.extend((os.dup(r), os.dup(w)))
            return r, w

        try:
            with patch.object(ii.os, "pipe", hold_pipe):
                _, tmp, rep, err = self.run_mode("die", rec)
            self.assertIsNotNone(err)
            self.assertEqual(rec.kids[2].returncode, 9)
            self.assertTrue(os.path.isfile(os.path.join(tmp, "died")))
            rec.assertClean(self)
        finally:
            if held:
                os.close(held[1])
                try:
                    self.assertTrue(ii._drained(held[0], wd.REAP))
                finally:
                    os.close(held[0])

    def test_surplus_byte_is_never_success(self):
        rec, tmp, rep, err = self.run_mode("surplus")
        self.assertIsNotNone(err)
        self.assertTrue(os.path.isdir(tmp))
        rec.assertClean(self)

    def test_parent_pipe_loss_fails_closed(self):
        rec, tmp, rep, err = self.run_mode("eof")
        self.assertIsNone(err)
        self.assertEqual((rep.reason, rep.beats, rep.controller_rc, rep.forced),
                         ("controller", 1, -9, True))
        rec.assertClean(self)

    def test_rmtree_failure_raises(self):
        with patch.object(ii.shutil, "rmtree", side_effect=OSError("busy")):
            rec, tmp, rep, err = self.run_mode("ok")
        self.assertIsNotNone(err)
        rec.assertClean(self)

    def test_drained_bounds(self):
        r, w = os.pipe()
        self.addCleanup(lambda: [os.close(f) for f in (r, w) if f is not None])
        t0 = time.monotonic()
        self.assertFalse(ii._drained(r, 0.2))  # open writer: timeout, not success
        self.assertLess(time.monotonic() - t0, 1.0)
        os.write(w, b"x")
        self.assertFalse(ii._drained(r, 0.2))  # surplus
        os.close(w)
        w = None
        os.read(r, 16)
        self.assertTrue(ii._drained(r, 0.2))  # quiet EOF
        with patch.object(time, "monotonic", side_effect=[1.0, 1.1, 1.2]):
            self.assertFalse(ii._drained(r, 0.2))  # too late even on EOF

    def test_refusals(self):
        for window in (55.0, 0.0, 5, float("nan")):
            with self.subTest(window=window), self.assertRaises(wd.WatchdogError):
                ii.run_inert(window)


if __name__ == "__main__":
    unittest.main()
