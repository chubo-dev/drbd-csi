"""Local tests for initial_inert.py: real fixed inert launch, no VM or network.

Run: python3 -m unittest lab/qemu/test_initial_inert.py.

Every launch's fresh tmp and a duplicate of the drain read end are recorded.
A retained tmp is removed by the test only after bounded quiet EOF on that
duplicate and bounded ESRCH-only absence of every helper PID recorded in a
fresh marker. PIDs are observations, never authority: no signal is sent.
"""

import contextlib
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
import test_initial_terminal as tit  # noqa: E402

SLACK = wd.DISPOSE_BOUND + 3 * wd.REAP + 2.0
QUIET = tit.HOLD + 2 * wd.REAP + 2.0  # bound for drain EOF after release
GONE = 2 * wd.REAP  # bound for ESRCH observation after drain EOF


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


def _pids(tmp, prefix):
    out = {}
    for name in sorted(os.listdir(tmp)):
        if name.startswith(prefix):
            with open(os.path.join(tmp, name)) as f:
                out[name] = int(f.read())
    return out


def _alive(pid):
    try:
        os.kill(pid, 0)  # signal 0: existence check only, nothing is sent
        return True
    except OSError:
        return False


def _gone(pid, end):
    """Bounded: True only on ESRCH before `end`. Never signals."""
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return time.monotonic() < end
        except OSError:
            return False  # e.g. EPERM: something exists, not proven absent
        if time.monotonic() >= end:
            return False
        time.sleep(0.02)


def _wait(cond, budget):
    end = time.monotonic() + budget
    while True:
        try:
            if cond():
                return time.monotonic() < end
        except ValueError:
            pass  # a marker seen between its O_EXCL create and its write
        if time.monotonic() >= end:
            return False
        time.sleep(0.02)


class Inert(unittest.TestCase):
    @contextlib.contextmanager
    def recorded(self, rec):
        """Record tmp, a drain read duplicate and the drain writer's close."""
        st = {"rec": rec, "dirs": [], "dup": None, "w": None, "closed": False,
              "reused": False, "gone": {}}
        real_mk, real_pipe, real_close = ii.tempfile.mkdtemp, ii.os.pipe, ii.os.close

        def mkdtemp(**kw):
            st["dirs"].append(real_mk(**kw))
            return st["dirs"][-1]

        def pipe():
            r, w = real_pipe()
            if len(rec.kids) == 2 and st["w"] is None:  # the drain, before the controller
                st["dup"], st["w"] = os.dup(r), w
            return r, w

        def close(fd):
            real_close(fd)
            if fd == st["w"] and not st["closed"]:  # checked at close, before any reuse
                st["closed"] = True
                try:
                    os.fstat(fd)
                    st["reused"] = True
                except OSError:
                    pass

        self.addCleanup(self.reclaim, st)  # removal inside is conditional on proof
        with patch.object(ii.tempfile, "mkdtemp", mkdtemp), \
                patch.object(ii.os, "pipe", pipe), patch.object(ii.os, "close", close):
            yield st

    def reclaim(self, st):
        """Release holds, prove quiescence with bounds, then remove; else preserve and fail."""
        if st.get("done"):
            return st["gone"]
        live = [d for d in st["dirs"] if os.path.isdir(d)]
        for d in live:
            try:
                os.close(os.open(os.path.join(d, "release"),
                                 os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            except FileExistsError:
                pass
        ok = True
        if st["dup"] is not None:
            try:
                ok = ii._drained(st["dup"], QUIET)
            finally:
                os.close(st["dup"])
                st["dup"] = None
        elif len(st["rec"].kids) > 2:
            ok = False  # a controller without a recorded drain is never proven quiet
        ok = ok and all(p.returncode is not None for p in st["rec"].kids)
        end = time.monotonic() + GONE
        for d in live:
            pids = {**_pids(d, "pid-"), **_pids(d, "leaf-")}
            for name, pid in pids.items():
                if _gone(pid, end):
                    st["gone"][name] = pid
                else:
                    ok = False
        if not ok:
            self.fail("helpers not proven quiet; preserved %r" % live)
        for d in live:
            ii.shutil.rmtree(d)
        st["dirs"], st["done"] = [], True
        return st["gone"]

    def run_mode(self, mode, rec=None):
        rec = rec or Recorder()
        with patch.object(ii, "_MODE", mode), self.recorded(rec) as st:
            self.st = st
            try:
                report = rec.run(45.0)
                return rec, st["dirs"][0], report, None
            except wd.WatchdogError as e:
                return rec, st["dirs"][0], None, e

    def test_fixed_launch_real_observe_terminal_channels(self):
        rec, t0 = Recorder(), time.monotonic()
        with self.recorded(rec) as st:
            rep = rec.run(45.0)
        self.assertEqual((rep.reason, rep.controller_rc, rep.forced), ("controller", 0, False))
        self.assertGreater(rep.beats, 0)
        self.assertEqual((rep.disposed, rep.unresolved), ((True, True), ()))
        self.assertEqual([a[4:6] for a in rec.argvs],
                         [["wpeer", str(fd)] for fd in rec.peer_fds] + [["wcontroller", "ok"]])
        self.assertTrue(all(a[1:3] == ["-I", "-B"] and a[3] == ii._SCRIPT for a in rec.argvs))
        rec.assertClean(self)
        self.assertFalse(os.path.exists(st["dirs"][0]))
        self.assertLess(time.monotonic() - t0, 45.0 + SLACK)

    def test_bad_identity_starts_no_controller(self):
        rec, t0 = Recorder(say="other-vm"), time.monotonic()
        with self.recorded(rec), self.assertRaises(wd.WatchdogError):
            rec.run()
        self.assertEqual([a[4] for a in rec.argvs], ["wpeer", "wpeer"])
        rec.assertClean(self)
        self.assertLess(time.monotonic() - t0, 2 * wd.REAP + 2.0)

    def test_second_peer_spawn_failure(self):
        rec = Recorder(fail_at=2)
        with self.recorded(rec) as st, self.assertRaises(OSError):
            rec.run()
        self.assertEqual(len(rec.kids), 1)
        self.assertIsNone(st["dup"])
        self.assertFalse(os.path.exists(st["dirs"][0]))
        rec.assertClean(self)

    def test_controller_spawn_failure(self):
        rec = Recorder(fail_at=3)
        with self.recorded(rec) as st, self.assertRaises(OSError):
            rec.run()
        self.assertEqual(len(rec.kids), 2)
        self.assertFalse(os.path.exists(st["dirs"][0]))
        self.assertEqual((st["closed"], st["reused"]), (True, False))
        rec.assertClean(self)

    def test_attach_failure(self):
        # The killed controller may orphan real tchildren holding the drain;
        # reclaim proves their exit before any test removal of tmp.
        rec = Recorder()
        with patch.object(wd.Watchdog, "attach", side_effect=wd.WatchdogError("x")), \
                self.recorded(rec) as st, self.assertRaises(wd.WatchdogError):
            rec.run()
        self.assertEqual(len(rec.kids), 3)
        rec.assertClean(self)
        self.reclaim(st)

    def test_drain_fd_passed_alone_and_parent_copy_closed(self):
        rec = Recorder()
        kws, real_popen = [], rec.popen

        def record(argv, **kw):
            kws.append(kw)
            return real_popen(argv, **kw)

        rec.popen = record
        _, tmp, rep, err = self.run_mode("ok", rec)
        self.assertIsNone(err)
        self.assertEqual((rep.reason, rep.controller_rc), ("controller", 0))
        self.assertEqual((self.st["closed"], self.st["reused"]), (True, False))
        self.assertEqual(int(rec.argvs[2][-1]), self.st["w"])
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
                    self.assertTrue(ii._drained(held[0], QUIET))
                finally:
                    os.close(held[0])

    def test_real_tchild_holds_drain_through_cleanup_veto_then_exits(self):
        rec = Recorder()
        _, tmp, rep, err = self.run_mode("hold", rec)
        st, tpids = self.st, {}
        try:
            self.assertIsNotNone(err)  # cleanup refused: a real helper still holds the drain
            self.assertEqual(rec.kids[2].returncode, 9)
            rec.assertClean(self)
            self.assertTrue(os.path.isdir(tmp))
            with open(os.path.join(tmp, "died")) as f:
                n = int(f.read())
            self.assertGreaterEqual(n, 1)
            self.assertTrue(_wait(lambda: len(_pids(tmp, "held-")) == n, wd.REAP + 2.0))
            self.assertFalse(os.path.exists(os.path.join(tmp, "release")))
            tpids = _pids(tmp, "held-")
            self.assertEqual(sorted(tpids.values()), sorted(_pids(tmp, "pid-").values()))
            self.assertTrue(all(_alive(p) for p in tpids.values()))  # alive after the veto
        finally:
            gone = self.reclaim(st)  # release, quiet EOF, ESRCH-only, then removal
        self.assertEqual(sorted(p for k, p in gone.items() if k.startswith("pid-")),
                         sorted(tpids.values()))
        self.assertEqual(len([k for k in gone if k.startswith("leaf-")]), n)
        self.assertFalse(os.path.exists(tmp))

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
        self.assertTrue(os.path.isdir(tmp))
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
