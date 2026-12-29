"""Tests for the opt-in post_ready scheduling profile of initial_reboot.
Host side only: real local pipes, a benign Python QMP peer and scripted
Python children standing in for ssh (fixtures reused from
test_initial_reboot). No ssh, VM, reboot or device is touched."""

import inspect as pyinspect
import os
import time
import types
import unittest
from unittest.mock import patch

import initial_guardian as G
import initial_qmp
import initial_reboot as R
from test_initial_reboot import (
    BOOT, BOOT2, CLOSE, EV, FIRST, HOST, IDENT, KNOWN, OPEN, R2, RESET, REVAL,
    SECOND, UUID, ResetPairTest, _PairFx, _Script, vser)

POST_DELAY = 1.6   # after REVAL: lands only after the full QUIET (1s)
BASE = [("w", OPEN + CLOSE, 0.1), ("f", RESET, 0.2), ("w", R2, 0.1)] + REVAL


class _PostFx(_PairFx):
    def run(self):
        return R.inspect(self.plan, self.s, self.custody, IDENT, KNOWN,
                         reset_pair=True, post_ready=True)


@patch.object(R, "PREBOOT", 2)
@patch.object(R, "QUIET", 1)
class PostReadyTest(unittest.TestCase):
    refuse = ResetPairTest.refuse

    def fx(self, post, cls=_PostFx):
        f = cls(self, BASE + post, [FIRST, SECOND])
        f.plan.ready_port = True
        return f

    def ok(self, post):
        fx = self.fx(post)
        self.assertEqual(fx.run(), (BOOT.encode(), BOOT2.encode()))
        self.assertEqual(fx.pair_marker(), b"reboot-pair-v1\n")
        self.assertIsNone(fx.marker())
        self.assertEqual(fx.log(1), b"identify\n")
        self.assertFalse(os.path.lexists(os.path.join(fx.tmp.name, R.TRAIL)))

    def bad(self, post, cause="event"):
        fx = self.fx(post)
        self.refuse(fx, cause, spawns=1)   # armed, never identified
        self.assertEqual(fx.log(0), b"reboot\n")
        self.assertIsNone(fx.log(1))
        return fx

    def test_split_post_pair_reaches_changed_boot_marker(self):
        self.ok([("w", OPEN, POST_DELAY), ("w", CLOSE, 0.1)])

    def test_coalesced_post_pair_reaches_changed_boot_marker(self):
        self.ok([("w", OPEN + CLOSE, POST_DELAY)])

    def test_no_second_signal_refuses_without_identify(self):
        self.bad([])

    def test_byte_in_quiet_still_refuses(self):
        self.bad([("w", OPEN + CLOSE, 0.1)])

    def test_wrong_port(self):
        self.bad([("w", vser(b"true", b'"other"') + CLOSE, POST_DELAY)])

    def test_nic_not_accepted(self):
        self.bad([("w", EV, POST_DELAY), ("w", OPEN + CLOSE, 0.1)])

    def test_reset(self):
        self.bad([("w", RESET, POST_DELAY)])

    def test_close_first(self):
        self.bad([("w", CLOSE + OPEN, POST_DELAY)])

    def test_tail_after_close(self):
        self.bad([("w", OPEN + CLOSE + OPEN, POST_DELAY)])

    def test_partial_close(self):
        self.bad([("w", OPEN + CLOSE[:20], POST_DELAY)])

    def test_reused_boot_still_refuses(self):
        fx = _PostFx(self, BASE + [("w", OPEN + CLOSE, POST_DELAY)],
                     [FIRST, ResetPairTest_same_boot()])
        fx.plan.ready_port = True
        with self.assertRaises(initial_qmp._Stop):
            fx.run()
        self.assertIsNone(fx.pair_marker())
        self.assertIsNone(fx.marker())


def ResetPairTest_same_boot():
    from test_initial_reboot import ready, reply, ssh
    return ssh(1, ready(BOOT), b"identify\n", reply("observed-v1", BOOT))


class PostConfigTest(unittest.TestCase):
    def test_strict_types_and_requirements_before_io(self):
        plan = types.SimpleNamespace(host=HOST, uuid=UUID, port=2222, ready_port=True)
        s = _Script([])
        for kw in ({"post_ready": 1, "reset_pair": True},
                   {"post_ready": True, "reset_pair": False}):
            with self.subTest(kw=kw):
                with self.assertRaises(initial_qmp._Stop) as cm:
                    R._inspect(plan, s, None, IDENT, KNOWN, {}, **kw)
                self.assertEqual(cm.exception.cause, "reboot-config")
        plan.ready_port = False
        with self.assertRaises(initial_qmp._Stop) as cm:
            R._inspect(plan, s, None, IDENT, KNOWN, {}, reset_pair=True, post_ready=True)
        self.assertEqual(cm.exception.cause, "reboot-config")
        self.assertEqual(s.checks, 0)

    def test_defaults_unchanged(self):
        for f in (R.session_main, R.inspect, R._inspect):
            p = pyinspect.signature(f).parameters["post_ready"]
            self.assertIs(p.default, False)
            self.assertEqual(p.kind, p.KEYWORD_ONLY)
        self.assertEqual(R.PREBOOT, 24)
        self.assertEqual(R.QUIET, 16)

    def test_session_main_forwards_only_when_enabled(self):
        seen = {}

        def fake(cfg, _inspect=None):
            seen["obs"] = _inspect

        with patch.object(G, "_session_main", fake):
            with self.assertRaises(initial_qmp._Stop):
                R.session_main(object(), IDENT, KNOWN, reset_pair=True, post_ready=1)
            self.assertNotIn("obs", seen)
            R.session_main(object(), IDENT, KNOWN, reset_pair=True)
            with patch.object(R, "inspect") as m:
                seen["obs"]("p", "s", "c")
            m.assert_called_once_with("p", "s", "c", IDENT, KNOWN, reset_pair=True)
            R.session_main(object(), IDENT, KNOWN, reset_pair=True, post_ready=True)
            with patch.object(R, "inspect") as m:
                seen["obs"]("p", "s", "c")
            m.assert_called_once_with("p", "s", "c", IDENT, KNOWN,
                                      reset_pair=True, post_ready=True)


class PostParserTest(unittest.TestCase):
    PLAN = types.SimpleNamespace(host=HOST, uuid=UUID)

    def go(self, reads, pins=None, until=60):
        s = _Script(reads, pins)
        with patch.object(R.B, "_fresh", lambda s: None):
            R._ready_preboot(self.PLAN, s, time.monotonic() + until, {}, post=True)
        return s

    def no(self, reads, pins=None, until=60, cause="event"):
        with self.assertRaises(initial_qmp._Stop) as cm:
            self.go(reads, pins, until)
        self.assertEqual(cm.exception.cause, cause)

    def test_every_split(self):
        b = OPEN + CLOSE
        for i in range(1, len(b)):
            self.assertEqual(self.go([b[:i], b[i:]]).reads, [])

    def test_refusals(self):
        self.no([EV, OPEN + CLOSE])
        self.no([EV + OPEN + CLOSE])
        self.no([CLOSE])
        self.no([OPEN + CLOSE + b"x"])
        self.no([OPEN + RESET])
        self.no([OPEN + CLOSE], pins={1}, cause="pins")
        self.no([OPEN + CLOSE], pins={2}, cause="pins")
        self.no([OPEN + CLOSE], until=0)

    def test_non_bool_post_rejected(self):
        with self.assertRaises(initial_qmp._Stop) as cm:
            R._ready_preboot(self.PLAN, _Script([]), time.monotonic() + 60, post=1)
        self.assertEqual(cm.exception.cause, "reboot-config")

    def test_final_freshness_at_deadline_equality_refuses(self):
        plan = types.SimpleNamespace(host=HOST, uuid=UUID)
        for late, ok in ((-0.01, True), (0.0, False), (0.01, False)):
            with self.subTest(late=late):
                clock = [0.0]
                s = _Script([OPEN + CLOSE])

                def fresh(session):
                    clock[0] = 10.0 + late

                with patch.object(R.time, "monotonic", lambda: clock[0]), \
                        patch.object(R.B, "_fresh", side_effect=fresh):
                    if ok:
                        R._ready_preboot(plan, s, 10.0, {}, post=True)
                    else:
                        with self.assertRaises(initial_qmp._Stop):
                            R._ready_preboot(plan, s, 10.0, {}, post=True)


if __name__ == "__main__":
    unittest.main()
