"""Inert tests for initial_pair_manifest: temp files and fake handles only."""

import json
import os
from pathlib import Path
import sys
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import initial_containment as C
import initial_launch as L
import initial_pair_manifest as M
import initial_pair_pressure as P


class _Proc(subprocess.Popen):
    def __init__(self):
        self._child_created = False


class _Handle:
    def __init__(self, script, disp=None):
        self.proc = _Proc()
        self.script = script
        self.disp = disp or C.Disposal(True, "disposed")
        self.calls = 0

    def consume(self, admit, record):
        self.calls += 1
        self.results = self.script(admit, record)
        return self.disp


def _full(admit, record):
    return [admit(0), record(0, 101), admit(1), record(1, 102)]


class RunTest(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp())
        self.root = os.path.join(self.tmp, "run")
        os.mkdir(self.root, 0o700)
        os.chmod(self.root, 0o700)
        self.plans = []
        self.dfds = []
        for i in range(2):
            d = os.path.join(self.root, "g%d" % i)
            os.mkdir(d, 0o700)
            dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
            self.dfds.append(dfd)
            self.plans.append(L.Plan(d, dfd, 3, 3, 3, "csi%d" % (i + 1),
                                     "00000000-0000-4000-8000-00000000000%d" % i,
                                     "52:54:00:00:00:0%d" % i, 2220 + i, 3,
                                     "/base/b.qcow2", "f" * 128, ready_port=True))
        self.r, self.w = os.pipe()
        self.pressure_calls = []

    def tearDown(self):
        os.close(self.r)
        os.close(self.w)
        for fd in self.dfds:
            os.close(fd)
        shutil.rmtree(self.tmp)

    def pressure(self, i, deadline):
        self.pressure_calls.append(i)
        return True

    def go(self, handle=None, plans=None, pressure=None, deadline=None, launch=None):
        h = handle or _Handle(_full)
        self.launched = []

        def _launch(*a):
            self.launched.append(a)
            return h
        return M.run(self.root, tuple(plans or self.plans), ("/a", "/b"), ("/c", "/d"), self.r,
                     deadline if deadline is not None else time.monotonic() + 20.0,
                     pressure or self.pressure, _launch=launch or _launch)

    MEMORY = (b"The system has 1024 (2 pages with a page size of 512).\n"
              b"System-wide memory free percentage: 45%\n")
    HOST = b"1\n12\n{ 11.99 4.00 3.00 }\n"

    def test_fresh_pressure_on_both_admissions(self):
        pressure = P.Pressure(tuple(self.plans), self.r)
        samples = [b"", self.MEMORY, self.HOST, b"", self.MEMORY.replace(b"45%", b"44%"), self.HOST]
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(
                P.C, "_shared_clock", return_value=True), mock.patch.object(
                pressure, "_sample", side_effect=samples) as calls:
            h = _Handle(_full)
            self.assertPost("pressure", handle=h, pressure=pressure)
            self.assertEqual(h.results, [True, True, False, False])
            self.assertEqual(calls.call_count, 6)
            for i in (0, 1):
                group = calls.call_args_list[3*i:3*i+3]
                self.assertEqual(group[0].args[1], (self.plans[i].dir_fd,))
                self.assertEqual([x.args[0] for x in group[1:]], [P._MEMORY, P._HOST])
                self.assertEqual(len({x.args[2] for x in group}), 1)
            self.assertFalse(pressure(1, time.monotonic() + 10))
            self.assertEqual(calls.call_count, 6)
        self.assertFalse(os.path.exists(os.path.join(self.root, "pid-1")))

    def test_pressure_thresholds(self):
        self.assertTrue(P._healthy(self.MEMORY, self.HOST))
        for h in (self.HOST[2:], self.HOST.replace(b"11.99", b"12.00"),
                  b"2" + self.HOST[1:], self.HOST + b"\n", b""):
            self.assertFalse(P._healthy(self.MEMORY, h))
        for pct in (b"44", b"101", b"045", b"45.5", b""):
            self.assertFalse(P._healthy(self.MEMORY.replace(b"45", pct), self.HOST))

    def test_bounded_probe_stall_noise_and_parent_loss(self):
        for code in ("import time; time.sleep(20)", "print('x'*513)",
                     "import sys; sys.exit(1)"):
            p = P.Pressure(tuple(self.plans), self.r)
            with self.assertRaises((OSError, subprocess.SubprocessError)):
                p._sample((sys.executable, "-I", "-B", "-c", code), (), time.monotonic()+0.5)
            self.assertIsNone(p.pending)
        os.write(self.w, b"x")
        with mock.patch.object(P.subprocess, "Popen") as start, self.assertRaises(OSError):
            p._sample(P._HOST, (), time.monotonic()+1)
        start.assert_not_called()

    def test_success_order_and_manifest(self):
        h, d = self.go()
        self.assertEqual(d, C.Disposal(True, "disposed"))
        self.assertEqual(h.results, [True] * 4)
        self.assertEqual(self.pressure_calls, [0, 1])
        self.assertEqual(len(self.launched), 1)
        m = json.loads(Path(self.root, M.MANIFEST).read_bytes())
        self.assertEqual(m["guests"][1]["serial"], "csi2")
        self.assertEqual(m["guests"][0]["paths"], L.paths(self.plans[0]))
        self.assertEqual(m["shutdown"], M.SHUTDOWN)
        for i, pid in ((0, 101), (1, 102)):
            p = os.path.join(self.root, "pid-%d" % i)
            self.assertEqual(Path(p).read_bytes(), b"%d\n" % pid)
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.join(self.root, M.MANIFEST)).st_mode & 0o777, 0o600)

    def assertPost(self, cause, **kw):
        with self.assertRaises(M.PairError) as cm:
            self.go(**kw)
        self.assertEqual(cm.exception.cause, cause)
        return cm.exception

    def test_wrong_order(self):
        e = self.assertPost("order", handle=_Handle(
            lambda a, r: [a(1), a(0), r(0, 1), a(1), r(1, 2)]))
        self.assertIsNotNone(e.handle)

    def test_missing_callback(self):
        self.assertPost("sequence", handle=_Handle(lambda a, r: [a(0), r(0, 5), a(1)]))

    def test_duplicate_pid(self):
        self.assertPost("pid", handle=_Handle(lambda a, r: [a(0), r(0, 7), a(1), r(1, 7)]))

    def test_pressure_denied_second_guest(self):
        h = _Handle(_full)
        self.assertPost("pressure", handle=h, pressure=lambda i, d: True if i == 0 else 1)
        self.assertFalse(os.path.exists(os.path.join(self.root, "pid-1")))

    def test_reentry_even_caught(self):
        def script(a, r):
            def p(i, d):
                try:
                    a(0)
                except Exception:
                    pass
                return True
            self._p = p
            return _full(a, r)
        self.pressure = lambda i, d: self._p(i, d)
        h = _Handle(script)
        self.assertPost("reentry", handle=h)
        self.assertEqual(h.results, [False] * 4)

    def test_pid_fsync_failure(self):
        h = _Handle(_full)
        with mock.patch.object(M.os, "fsync", side_effect=[None, None, OSError]):
            self.assertPost("record", handle=h)
        self.assertEqual(h.results, [True, False, False, False])
        self.assertEqual(self.pressure_calls, [0])

    def test_swap_after_directory_sync(self):
        path = Path(self.root, M.MANIFEST)
        sync = os.fsync
        def swapped(fd):
            sync(fd)
            if os.path.isdir(fd):
                other = Path(self.tmp, "other")
                other.write_bytes(path.read_bytes())
                other.chmod(0o600)
                other.replace(path)
        with mock.patch.object(M.os, "fsync", side_effect=swapped):
            with self.assertRaises(L.LaunchError):
                self.go()
        self.assertEqual(self.launched, [])

    def test_raced_record(self):
        def script(a, r):
            a(0)
            fd = os.open(os.path.join(self.root, "pid-0"), os.O_WRONLY | os.O_CREAT, 0o600)
            os.close(fd)
            return [r(0, 1)]
        self.assertPost("drift", handle=_Handle(script))

    def test_manifest_corruption(self):
        def script(a, r):
            with open(os.path.join(self.root, M.MANIFEST), "r+b") as f:
                f.write(b"X")
            return _full(a, r)
        self.assertPost("drift", handle=_Handle(script))

    def test_alias_link(self):
        def script(a, r):
            os.link(os.path.join(self.root, M.MANIFEST), os.path.join(self.tmp, "alias"))
            return _full(a, r)
        self.assertPost("drift", handle=_Handle(script))

    def test_late_loss(self):
        def script(a, r):
            res = _full(a, r)
            os.close(self.w)
            self.w = os.open(os.devnull, os.O_RDONLY)
            return res
        self.assertPost("final", handle=_Handle(script))

    def test_uncertain_disposal(self):
        self.assertPost("disposal", handle=_Handle(_full, C.Disposal(False, "frame")))

    def test_launch_raises_uncertain(self):
        def boom(*a):
            raise RuntimeError
        e = self.assertPost("launch-uncertain", launch=boom)
        self.assertIsNone(e.handle)
        self.assertTrue(os.path.exists(os.path.join(self.root, M.MANIFEST)))

    def test_launch_interrupt_is_uncertain_without_handle(self):
        start = mock.Mock(side_effect=KeyboardInterrupt("canary"))
        e = self.assertPost("launch-interrupted", launch=start)
        self.assertIsNone(e.handle)
        self.assertIsNone(e.__context__)
        start.assert_called_once()
        self.assertTrue(os.path.exists(os.path.join(self.root, M.MANIFEST)))

    def test_pressure_must_match_both_plans_and_parent(self):
        for plans, parent in ((tuple(reversed(self.plans)), self.r),
                              (tuple(self.plans), self.w)):
            with self.assertRaises(L.LaunchError):
                self.go(pressure=P.Pressure(plans, parent))
            self.assertEqual(self.launched, [])
        with self.assertRaisesRegex(L.LaunchError, "pressure"):
            M.run(self.root, tuple(self.plans), ("/a", "/b"), ("/c", "/d"),
                  self.r, time.monotonic() + 10, lambda *_: True)
        self.assertFalse(os.path.exists(os.path.join(self.root, M.MANIFEST)))

    def test_bad_handle(self):
        h = _Handle(_full)
        h.proc = object()
        self.assertPost("handle", handle=h)

    def test_fsync_failure_prelaunch(self):
        with mock.patch.object(M.os, "fsync", side_effect=OSError):
            with self.assertRaises(L.LaunchError):
                self.go()
        self.assertEqual(self.launched, [])

    def test_existing_manifest_refused(self):
        open(os.path.join(self.root, M.MANIFEST), "wb").close()
        with self.assertRaises(L.LaunchError):
            self.go()

    def test_symlink_root(self):
        link = os.path.join(self.tmp, "ln")
        os.symlink(self.root, link)
        self.root, real = link, self.root
        with self.assertRaises(L.LaunchError):
            self.go()
        self.root = real

    def test_malformed_inputs(self):
        p0, p1 = self.plans
        bad = [
            [p0], [p0, p0],
            [p0, L.Plan(**{**p1.__dict__, "ready_port": False})],
            [p0, L.Plan(**{**p1.__dict__, "port": p0.port})],
            [p0, L.Plan(**{**p1.__dict__, "base_sha512": "e" * 128})],
            [p0, L.Plan(**{**p1.__dict__, "directory": os.path.join(self.tmp, "x")})],
        ]
        for plans in bad:
            with self.assertRaises(L.LaunchError):
                self.go(plans=plans)
        for dl in (time.monotonic() - 1.0, time.monotonic() + 1000.0, 5):
            with self.assertRaises(L.LaunchError):
                self.go(deadline=dl)
        os.chmod(self.root, 0o755)
        with self.assertRaises(L.LaunchError):
            self.go()

    def test_parent_lost_prelaunch(self):
        os.close(self.w)
        self.w = os.open(os.devnull, os.O_RDONLY)
        with self.assertRaises(L.LaunchError):
            self.go()

    def assertClean(self, e, h):
        self.assertIs(e.handle, h)
        self.assertIsNone(e.__cause__)
        self.assertIsNone(e.__context__)
        self.assertTrue(e.__suppress_context__ or e.__context__ is None)
        self.assertEqual(h.calls, 1)
        self.assertEqual(len(self.launched), 1)

    def test_interrupt_from_pressure_retains_handle(self):
        for exc in (KeyboardInterrupt, SystemExit):
            def p(i, d, exc=exc):
                if i == 1:
                    raise exc("secret")
                return True
            h = _Handle(_full)
            e = self.assertPost("interrupted", handle=h, pressure=p)
            self.assertClean(e, h)
            self.assertNotIn("secret", str(e))
            self.assertFalse(os.path.exists(os.path.join(self.root, "pid-1")))
            for n in os.listdir(self.root):
                if not n.startswith("g"):
                    os.unlink(os.path.join(self.root, n))

    def test_interrupt_from_consume_retains_handle(self):
        def script(a, r):
            a(0)
            raise KeyboardInterrupt("secret")
        h = _Handle(script)
        e = self.assertPost("interrupted", handle=h)
        self.assertClean(e, h)

    def test_first_fault_wins_over_interrupt(self):
        def script(a, r):
            a(1)
            raise SystemExit
        h = _Handle(script)
        e = self.assertPost("order", handle=h)
        self.assertClean(e, h)

    def test_final_check_raises_retains_handle(self):
        h = _Handle(_full)
        with mock.patch.object(M._Ctl, "ok", autospec=True,
                               side_effect=[True] * 9 + [KeyboardInterrupt()]):
            e = self.assertPost("final", handle=h)
        self.assertClean(e, h)

    def test_malformed_pid(self):
        for pid in (True, 0, -1, 1 << 63, "5"):
            h = _Handle(lambda a, r, pid=pid: [a(0), r(0, pid), a(1), r(1, 9)])
            self.assertPost("pid", handle=h)
            self.assertEqual(h.results, [True, False, False, False])
            os.unlink(os.path.join(self.root, M.MANIFEST))

    def test_parent_lost_during_second_admission(self):
        def p(i, d):
            if i == 1:
                os.close(self.w)
                self.w = os.open(os.devnull, os.O_RDONLY)
            return True
        h = _Handle(_full)
        e = self.assertPost("drift", handle=h, pressure=p)
        self.assertClean(e, h)
        self.assertEqual(h.results, [True, True, False, False])
        self.assertFalse(os.path.exists(os.path.join(self.root, "pid-1")))

    def test_plan_dir_fd_substituted_prelaunch(self):
        other = os.path.join(self.tmp, "other")
        os.mkdir(other, 0o700)
        fd = os.open(other, os.O_RDONLY | os.O_DIRECTORY)
        self.dfds.append(fd)
        p0, p1 = self.plans
        plans = [p0, L.Plan(**{**p1.__dict__, "dir_fd": fd})]
        with self.assertRaises(L.LaunchError):
            self.go(plans=plans)
        self.assertEqual(self.launched, [])
        self.assertFalse(os.path.exists(os.path.join(self.root, M.MANIFEST)))

    def test_pid_dir_fsync_failure_quarantined(self):
        h = _Handle(_full)
        # manifest file+dir, pid-0 file ok, pid-0 directory fsync fails
        with mock.patch.object(M.os, "fsync", side_effect=[None, None, None, OSError]):
            e = self.assertPost("record", handle=h)
        self.assertIs(e.handle, h)
        self.assertTrue(os.path.exists(os.path.join(self.root, "pid-0")))
        self.assertEqual(self.pressure_calls, [0])


if __name__ == "__main__":
    unittest.main()
