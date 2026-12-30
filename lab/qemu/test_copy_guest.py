"""Tests for copy_guest.py: collect_ssh is driven through the guest dispatcher
with inert local Kids children. No SSH, network, guest, storage or live run."""

import os
import shlex
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_guest as cg  # noqa: E402
import copy_measure as cm  # noqa: E402
import copy_ssh as cs  # noqa: E402
import copy_usage as cu  # noqa: E402
import initial_ssh as issh  # noqa: E402
from test_copy_measure import LEFT, enc, make  # noqa: E402
from test_copy_process import CopyProcess, Kids, asym  # noqa: E402
from test_copy_ssh import EPS  # noqa: E402


class GuestRouter:
    """Fixed ssh prefix check, then the untrusted remote command goes only
    through copy_guest.dispatch against independent controller pins."""

    def __init__(self, tc, k, tamper=None):
        self.tc, self.k, self.tamper = tc, k, tamper
        self.pins = (cs.commands(make(), 0), cs.commands(make(), 1))
        self.execs = []

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd[:-1], issh._ssh_prefix(EPS[i]))
        original = cmd[-1] if self.tamper is None else self.tamper(cmd[-1])

        def execute(argv):
            self.execs.append(argv)
            self.tc.assertEqual(argv[0], cg.BINARY)
            a = ("guest_inventory",) + argv[1:]
            if argv[1] == "monitor-copy":
                return self.k.start_one(i, a)
            return self.k.start_detached(i, a)
        return cg.dispatch(original, self.pins[i], execute)


class Calls:
    def __init__(self):
        self.seen = []

    def __call__(self, argv):
        self.seen.append(argv)
        return "ran"


class Dispatch(unittest.TestCase):
    def setUp(self):
        self.m = make()
        self.pins = cs.commands(self.m, 0)
        self.other = cs.commands(self.m, 1)

    def refused(self, original, expected=None):
        ex = Calls()
        with self.assertRaises(cg.GuestRefused) as cx:
            cg.dispatch(original, self.pins if expected is None else expected, ex)
        self.assertEqual(str(cx.exception), "command refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertIsNone(cx.exception.__context__)
        self.assertEqual(ex.seen, [])

    def test_exact_pins_execute_once_with_separate_args(self):
        for k, want in ((0, self.m._monitor_argv(0)), (1, self.m._pair_argv(0))):
            ex = Calls()
            self.assertEqual(cg.dispatch(self.pins[k], self.pins, ex), "ran")
            self.assertEqual(ex.seen, [(cg.BINARY,) + want[1:]])
            self.assertEqual(self.pins[k], cs.remote(want))

    def test_adversarial_commands(self):
        mon, pair = self.pins
        words = shlex.split(mon)
        for bad in (
                self.other[0], self.other[1],                  # wrong side
                mon + " ", mon + " --x", mon + "; reboot", mon + "\n",
                pair + " && id", " " + mon, mon.replace("exec ", "exec  "),
                "exec /root/guest_inventory '" + words[2] + "'" + mon[len(
                    "exec /root/guest_inventory " + words[2]):],  # alt quoting
                "/root/guest_inventory " + mon[len("exec /root/guest_inventory "):],
                "exec /bin/sh -c " + shlex.quote(mon),
                mon.replace("monitor-copy", "check-allocation-pair"),
                pair.replace("--run", "--run=x"), "", mon.encode(), None):
            self.refused(bad)

    def test_malformed_pin_pairs(self):
        mon, pair = self.pins
        q = shlex.quote
        bad_pairs = [
            (mon,), (mon, pair, pair), [mon, pair], (mon, mon), (pair, mon),
            (mon, self.other[1]), (self.other[0], pair),
            (mon + " x", pair), (mon, pair + " x"),
            (mon.replace(" exec", "") + "\x00", pair),
            (mon.replace("exec /root/", "exec /tmp/"), pair),
            (mon.rsplit(" ", 1)[0] + " 2", pair),
            (mon.rsplit(" ", 1)[0] + " 61", pair),
            (mon.rsplit(" ", 1)[0] + " 03", pair),
            (mon, pair.replace(q(self.m._plan[:-1]), q(self.m._plan[:-1] + " x"))),
            (mon, pair.replace(self.m._boots[0], self.m._boots[1], 1)),
            (mon, pair + "x" * cg.MAX_COMMAND),
        ]
        for exp in bad_pairs:
            for orig in (mon, pair):
                if type(exp) is tuple and orig in exp:
                    self.refused(orig, exp)
            self.refused(mon, exp)
        # Injection pinned on the controller side is refused too.
        evil = mon + "; rm -rf /"
        self.refused(evil, (evil, pair))

    def test_execute_not_callable(self):
        with self.assertRaises(cg.GuestRefused):
            cg.dispatch(self.pins[0], self.pins, None)

    def test_commands_refuses(self):
        m = make()
        for i in (2, -1, True, "0"):
            with self.assertRaises(cm.MeasureError):
                cs.commands(m, i)
        m._state = "dead"
        with self.assertRaises(cm.MeasureError):
            cs.commands(m, 0)


class Collect(unittest.TestCase):
    def run_guest(self, k, tamper=None):
        self.addCleanup(CopyProcess.fallback, k)
        r = GuestRouter(self, k, tamper)
        with mock.patch.object(cs, "_Popen", r):
            out = cs.collect_ssh(make(), EPS, k.detached_ready, k.intact,
                                 time.monotonic() + 5.0)
        return out, r

    def test_collect_through_dispatcher(self):
        h = asym()
        k = Kids(h)
        out, r = self.run_guest(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        m = make()
        self.assertEqual(r.execs, [
            (cg.BINARY,) + m._monitor_argv(0)[1:], (cg.BINARY,) + m._monitor_argv(1)[1:],
            (cg.BINARY,) + m._pair_argv(0)[1:], (cg.BINARY,) + m._pair_argv(1)[1:]])
        self.assertEqual([c[0] for c in k.calls],
                         ["start", "start", "ready", "spawn", "spawn"])
        CopyProcess.assert_clean(self, k)

    def tampered(self, tamper):
        k = Kids(asym())
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_guest(k, tamper)
        self.assertEqual(str(cx.exception), "measurement refused")
        CopyProcess.assert_clean(self, k)
        return k

    def test_tampered_monitor_never_spawns(self):
        k = self.tampered(lambda c: c + " --extra")
        self.assertFalse(any(c[0] == "start" for c in k.calls))

    def test_tampered_detached_withholds_child(self):
        def t(c):
            return c + " x" if "check-allocation-pair" in c else c
        k = self.tampered(t)
        self.assertEqual([c[0] for c in k.calls], ["start", "start", "ready"])


if __name__ == "__main__":
    unittest.main()
