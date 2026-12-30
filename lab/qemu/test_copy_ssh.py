"""Tests for copy_ssh.py: Popen is replaced at the boundary by a router that
starts inert local Python children with real pipes. No SSH, network or guest."""

import os
import shlex
import subprocess
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_measure as cm  # noqa: E402
import copy_ssh as cs  # noqa: E402
import copy_usage as cu  # noqa: E402
import initial_ssh as issh  # noqa: E402
import test_copy_measure as fixtures  # noqa: E402
from test_copy_measure import LEFT, enc, make  # noqa: E402
from test_copy_process import CopyProcess, Kids, asym  # noqa: E402

EPS = ((2201, "/pin/id0", "/pin/kh0"), (2202, "/pin/id1", "/pin/kh1"))


class Router:
    """Checks each fixed ssh command, then routes to an inert Kids child."""

    def __init__(self, tc, k):
        self.tc, self.k, self.cmds, self.kw = tc, k, [], []

    def __call__(self, cmd, **kw):
        self.cmds.append(cmd)
        self.kw.append(kw)
        tc = self.tc
        tc.assertIs(type(cmd), tuple)
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        tc.assertEqual(cmd[:-1], issh._ssh_prefix(EPS[i]))
        words = shlex.split(cmd[-1])
        tc.assertEqual(words[:2], ["exec", "/root/guest_inventory"])
        argv = ("guest_inventory",) + tuple(words[2:])
        if words[2] == "monitor-copy":
            return self.k.start_one(i, argv)
        tc.assertEqual(words[2], "check-allocation-pair")
        return self.k.start_detached(i, argv)


class CopySsh(unittest.TestCase):
    def run_ssh(self, k, m=None, eps=EPS, deadline=5.0, joined=False):
        self.addCleanup(CopyProcess.fallback, k)
        r = Router(self, k)
        with mock.patch.object(cs, "_Popen", r):
            out = cs.collect_ssh(m or make(), eps, k.detached_ready, k.intact,
                                 time.monotonic() + deadline,
                                 on_joined=k.on_joined if joined else None)
        return out, r

    def refused(self, k, m=None, **kw):
        m = m or make()
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_ssh(k, m, **kw)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertEqual(m._state, "dead")
        CopyProcess.assert_clean(self, k)
        return m

    def test_success_order_argv_and_quoted_plan(self):
        h = asym()
        k = Kids(h)
        out, r = self.run_ssh(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual([c[0] for c in k.calls],
                         ["start", "start", "ready", "spawn", "spawn"])
        self.assertEqual([c[1] for c in k.calls if c[0] != "ready"], [0, 1, 0, 1])
        m = make()
        for n, (i, want) in enumerate([(0, m._monitor_argv(0)), (1, m._monitor_argv(1)),
                                       (0, m._pair_argv(0)), (1, m._pair_argv(1))]):
            self.assertEqual(r.cmds[n], issh._ssh_prefix(EPS[i]) + (
                "exec /root/guest_inventory " + shlex.join(want[1:]),))
            kw = r.kw[n]
            self.assertIs(kw["stdin"], subprocess.DEVNULL)
            self.assertTrue(kw["close_fds"])
            self.assertEqual(kw["env"], cs.ENV)
        # agree2 plan travels as one quoted argument.
        plan = fixtures.PLAN[:-1]
        self.assertTrue(r.cmds[2][-1].endswith(" " + shlex.quote(plan)))
        self.assertEqual(shlex.split(r.cmds[2][-1])[-1], plan)
        CopyProcess.assert_clean(self, k)

    def test_bad_endpoints_and_types(self):
        same = (EPS[0], (2202,) + EPS[0][1:])
        for eps in (same, (EPS[0], EPS[0]), list(EPS), (EPS[0],),
                    ((2201, "/pin/id0", "/pin/id0"), EPS[1]),
                    ([2201, "/pin/id0", "/pin/kh0"], EPS[1])):
            k = Kids(asym())
            self.refused(k, eps=eps)
            self.assertEqual(k.calls, [])
        k = Kids(asym())
        with self.assertRaises(cm.MeasureError):
            cs.collect_ssh(object(), EPS, k.detached_ready, k.intact,
                           time.monotonic() + 5)
        self.assertEqual(k.calls, [])

    def test_expired_deadline(self):
        k = Kids(asym())
        self.refused(k, deadline=-1.0)
        self.assertEqual(k.calls, [])

    def test_used_measurement(self):
        m = make()
        m._state = "dead"
        k = Kids(asym())
        self.refused(k, m=m)
        self.assertEqual(k.calls, [])

    def test_failed_spawn(self):
        k = Kids(asym(), fail_at=1)
        self.refused(k)
        self.assertFalse(any(c[0] in ("ready", "spawn") for c in k.calls))

    def test_failed_detached_spawn_withholds_second(self):
        k = Kids(asym())
        k.det_fail_at = 0
        self.refused(k)
        self.assertEqual(sum(c[0] == "spawn" for c in k.calls), 1)

    def test_bad_exit(self):
        k = Kids(asym(), rc=(0, 3))
        self.refused(k)
        self.assertFalse(any(c[0] == "spawn" for c in k.calls))
        k = Kids(asym())
        k.det_rc = (0, 1)
        self.refused(k)

    def test_aborted_custody(self):
        k = Kids(asym(), alive_until=1)
        self.refused(k)
        self.assertFalse(any(c[0] == "spawn" for c in k.calls))

    def test_callback_changing_pins(self):
        for attr in ("_plan", "_samples", "_made"):
            m = make()
            k = Kids(asym())

            def ready(m=m, attr=attr):
                v = getattr(m, attr)
                setattr(m, attr, v + 1 if type(v) is int else v[::-1])
                return True
            k.ready_ret = ready
            self.refused(k, m=m)
            self.assertFalse(any(c[0] == "spawn" for c in k.calls))

    def test_swapped_argv_refused(self):
        m = make()
        k = Kids(asym())
        orig = cm.Measurement._monitor_argv

        def swapped(s, i):
            # Only the measurement under test (not the snapshot) swaps.
            return orig(s, 1 - i) if s is m else orig(s, i)
        with mock.patch.object(cm.Measurement, "_monitor_argv", swapped):
            self.refused(k, m=m)
        self.assertEqual(k.calls, [])

        m = make()
        k = Kids(asym())
        orig_p = cm.Measurement._pair_argv

        def pswap(s, i):
            return orig_p(s, 1 - i) if s is m else orig_p(s, i)
        with mock.patch.object(cm.Measurement, "_pair_argv", pswap):
            self.refused(k, m=m)
        self.assertFalse(any(c[0] == "spawn" for c in k.calls))


if __name__ == "__main__":
    unittest.main()
