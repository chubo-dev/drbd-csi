"""Local tests for initial_observer.py. Trusted fixtures only; serve is mocked.

Run: python3 -m unittest lab/qemu/test_initial_observer.py. No guest, VM, SSH,
shell or guest command is started.
"""

import os
import sys
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import initial_observer as ob  # noqa: E402
import initial_probe as ip  # noqa: E402
import initial_stream as st  # noqa: E402
import test_initial_probe as tip  # noqa: E402


class Observer(unittest.TestCase):
    def setUp(self):
        tip.Coordinator.setUp(self)
        self.path = os.path.join(self.tmp.name, "initial-pins")
        self.node = 1
        self.calls = []
        self.serve_result = True

    def tearDown(self):
        tip.Coordinator.tearDown(self)

    def obj(self, node=None):
        run, hosts, plan, bound, rdevs, digest = self.pins
        return [self.node if node is None else node, run, list(hosts), plan,
                [list(b) for b in bound], list(rdevs), digest]

    def write(self, data, mode=0o600):
        if os.path.lexists(self.path):
            os.unlink(self.path)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        os.write(fd, data)
        os.close(fd)
        os.chmod(self.path, mode)

    def run_main(self, argv=("initial-observer",), host=None, boot=None):
        node = self.node

        def serve(*a, **k):
            self.calls.append((a, k, time.monotonic()))
            return self.serve_result
        t0 = time.monotonic()
        with patch.object(ob, "PINS", self.path), patch.object(st, "serve_stream", serve), \
                patch.object(ip, "_hostname", lambda: host or self.pins[1][node]), \
                patch.object(ip, "_boot_id", lambda: boot or self.pins[3][node][6]):
            r = ob.main(list(argv))
        self.t0 = t0
        return r

    def refused(self, **kw):
        self.assertEqual(self.run_main(**kw), ob.FAIL)
        self.assertEqual(self.calls, [])

    def test_canonical_pins_reach_serve(self):
        for node in (0, 1):
            with self.subTest(node=node):
                self.node, self.calls = node, []
                self.write(ip.canonical(self.obj()))
                self.assertEqual(self.run_main(), 0)
                (a, k, _), = self.calls
                self.assertEqual(a[:4], (0, 1, node, self.pins))
                self.assertEqual(k, {})
                self.assertEqual(type(a[3][1]), tuple)
                self.assertTrue(all(type(b) is tuple for b in a[3][3]))
                self.assertEqual(type(a[3][4]), tuple)
                self.assertTrue(self.t0 + 49 <= a[4] <= time.monotonic() + 50)

    def test_detached_is_local_only(self):
        self.write(ip.canonical(self.obj()))
        with patch.object(ob, "PINS", self.path), patch.object(st, "serve_stream") as full, \
                patch.object(st, "serve_detached", return_value=True) as detached, \
                patch.object(ip, "_hostname", lambda: self.pins[1][1]), \
                patch.object(ip, "_boot_id", lambda: self.pins[3][1][6]):
            self.assertEqual(ob.main(["observer", "detached"]), ob.FAIL)
            self.assertEqual(ob.main(["observer"], _detached=1), ob.FAIL)
            self.assertEqual(ob.main(["observer"], _detached=True), 0)
            full.assert_not_called()
            self.assertEqual(detached.call_count, 1)
            self.assertEqual(detached.call_args.args[:4], (0, 1, 1, self.pins))

    def test_failed_serve(self):
        self.write(ip.canonical(self.obj()))
        for r in (False, 1, None):
            self.serve_result = r
            self.assertEqual(self.run_main(), ob.FAIL)

        def boom(*a, **k):
            raise ip.ProbeError("guest probe refused")
        with patch.object(ob, "PINS", self.path), patch.object(st, "serve_stream", boom), \
                patch.object(ip, "_hostname", lambda: self.pins[1][1]), \
                patch.object(ip, "_boot_id", lambda: self.pins[3][1][6]):
            self.assertEqual(ob.main(["initial-observer"]), ob.FAIL)

    def test_argv_refused(self):
        self.write(ip.canonical(self.obj()))
        self.refused(argv=("initial-observer", "x"))

    def test_foreign_host_or_boot(self):
        self.write(ip.canonical(self.obj()))
        self.refused(host="csi999")
        self.refused(boot="00000000-0000-4000-8000-000000000001")
        self.refused(boot=self.pins[3][0][6])

    def test_unsafe_files(self):
        good = ip.canonical(self.obj())
        self.refused()  # missing
        self.write(good, 0o644)
        self.refused()
        self.write(good, 0o400)
        self.refused()
        self.write(good)
        os.link(self.path, self.path + ".2")
        self.refused()
        os.unlink(self.path + ".2")
        os.rename(self.path, self.path + ".real")
        os.symlink(self.path + ".real", self.path)
        self.refused()
        os.unlink(self.path)
        os.mkdir(self.path)
        self.refused()
        os.rmdir(self.path)
        self.write(good + b" " * (ob.PINS_MAX + 1 - len(good)))
        self.refused()
        self.write(good)
        with patch.object(os, "geteuid", lambda: os.getuid() + 1):
            self.refused()

    def test_substituted_during_read(self):
        self.write(ip.canonical(self.obj()))
        real = os.lstat

        def lstat(p, *a, **k):
            s = real(p, *a, **k)
            return os.stat_result((s.st_mode, s.st_ino + 1) + tuple(s)[2:])
        with patch.object(os, "lstat", lstat):
            self.refused()

    def test_malformed(self):
        o = self.obj()
        bad = [b"", b"\n", b"[]\n", b"{}\n", ip.canonical(o)[:-1], b" " + ip.canonical(o),
               ip.canonical(o).replace(b",", b", ", 1), ip.canonical(o + [1]),
               ip.canonical(o[:6]), "[é]\n".encode("utf-8")]
        for k, v in ((0, 2), (0, True), (0, "1"), (1, ""), (1, "0" * 32), (1, "A" * 32),
                     (2, ["x", "y"]), (2, [o[2][0], o[2][0]]), (3, "plan\n"), (5, [1]),
                     (5, [0, 1]), (6, "0" * 63), (4, o[4][:1])):
            m = list(o)
            m[k] = v
            bad.append(ip.canonical(m))
        m = self.obj()
        m[4][1][0] = m[4][0][0]  # duplicate VM id
        bad.append(ip.canonical(m))
        m = self.obj()
        m[4][0][2] = m[4][1][2]  # create boot not matching plan
        bad.append(ip.canonical(m))
        for b in bad:
            with self.subTest(b=b):
                self.write(b)
                self.refused()

    def test_plan_boot_mismatch(self):
        for i in (0, 1):
            m = self.obj()
            m[4][i][6] = "00000000-0000-4000-8000-0000000000%02d" % (i + 7)
            self.write(ip.canonical(m))
            self.refused(boot=m[4][self.node][6])
        f = self.pins[2][:-1].split(" ")
        f[11], f[18] = f[18], f[11]
        m = self.obj()
        m[3] = " ".join(f) + "\n"
        self.write(ip.canonical(m))
        self.refused()


for _n in ("inspect_disk", "scan", "setup", "inspect", "create", "go", "snapshot", "ib", "mk"):
    if hasattr(tip.Coordinator, _n):
        setattr(Observer, _n, getattr(tip.Coordinator, _n))


if __name__ == "__main__":
    unittest.main()
