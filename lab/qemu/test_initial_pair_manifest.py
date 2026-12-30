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
        for i in range(2):
            d = os.path.join(self.root, "g%d" % i)
            os.mkdir(d, 0o700)
            self.plans.append(L.Plan(d, 3, 3, 3, 3, "csi%d" % (i + 1),
                                     "00000000-0000-4000-8000-00000000000%d" % i,
                                     "52:54:00:00:00:0%d" % i, 2220 + i, 3,
                                     "/base/b.qcow2", "f" * 128, ready_port=True))
        self.r, self.w = os.pipe()
        self.pressure_calls = []

    def tearDown(self):
        os.close(self.r)
        os.close(self.w)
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


if __name__ == "__main__":
    unittest.main()
