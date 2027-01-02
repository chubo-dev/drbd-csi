"""Tests for initial_reboot with real local pipes, a benign Python QMP peer
and benign scripted Python children standing in for ssh. No ssh, VM, reboot
or device is touched."""

import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

import initial_guardian as G
import initial_qmp
import initial_reboot as R
import initial_ssh

HOST = "fixture-a"
UUID = "11111111-2222-3333-4444-555555555555"
BOOT = "0123abcd-0123-4abc-8def-0123456789ab"
BOOT2 = "0123abcd-0123-4abc-8def-0123456789ac"
IDENT, KNOWN = "/fixture/id", "/fixture/known"

EV = (b'{"timestamp": {"seconds": 1735480000, "microseconds": 123456}, '
      b'"event": "NIC_RX_FILTER_CHANGED", '
      b'"data": {"path": "/machine/peripheral-anon/device[3]/virtio-backend"}}\r\n')
RESET = (b'{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "RESET", '
         b'"data": {"guest": true, "reason": "guest-reset"}}\r\n')


def q(cmd, n):
    return ('{"execute":"%s","id":%d}\r\n' % (cmd, n)).encode()


def ret(obj, n):
    return ('{"return": %s, "id": %d}\r\n' % (obj, n)).encode()


REVAL = [("q", q("query-uuid", 8), ret('{"UUID": "%s"}' % UUID, 8)),
         ("q", q("query-name", 9), ret('{"name": "%s"}' % HOST, 9)),
         ("q", q("query-status", 10), ret('{"running": true, "status": "running"}', 10))]
RTC = (b'{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "RTC_CHANGE", '
       b'"data": {"offset": -3600, "qom-path": "/machine/unattached/device[4]/rtc"}}\r\n')
REVAL11 = [("q", q("query-uuid", 11), ret('{"UUID": "%s"}' % UUID, 11)),
           ("q", q("query-name", 12), ret('{"name": "%s"}' % HOST, 12)),
           ("q", q("query-status", 13), ret('{"running": true, "status": "running"}', 13))]

# "w": sleep then write; "f": wait for flag file, sleep, write; "q": expect line, reply.
QEMU_CHILD = r'''
import os, sys, time
for kind, a, b in %r:
    if kind == "w":
        time.sleep(b); os.write(1, a)
    elif kind == "f":
        while not os.path.exists(%r):
            time.sleep(0.01)
        time.sleep(b); os.write(1, a)
    else:
        line = b""
        while not line.endswith(b"\r\n"):
            c = os.read(0, 1)
            if not c:
                sys.exit(3)
            line += c
        if line != a:
            sys.exit(5)
        os.write(1, b)
time.sleep(60)
'''

SSH_CHILD = r'''
import sys
w = sys.stdout.buffer
w.write(%r); w.flush()
data = sys.stdin.buffer.read()
with open(%r, "ab") as f:
    f.write(data)
if data != %r:
    sys.exit(4)
w.write(%r); w.flush(); w.close()
if %r:
    open(%r, "w").close()
sys.exit(%r)
'''


def ready(boot):
    return ("ready-v1 %s %s %s\n" % (HOST, UUID, boot)).encode()


def reply(tag, boot):
    return ("%s %s %s %s\n" % (tag, HOST, UUID, boot)).encode()


class _Fx:
    def __init__(self, tc, acts, bodies, deadline=15.0):
        self.tmp = tempfile.TemporaryDirectory()
        tc.addCleanup(self.tmp.cleanup)
        self.flag = os.path.join(self.tmp.name, "flag")
        self.dir_fd = os.open(self.tmp.name, os.O_RDONLY)
        tc.addCleanup(os.close, self.dir_fd)
        self.par_r, self.par_w = os.pipe()
        tc.addCleanup(os.close, self.par_r)
        tc.addCleanup(os.close, self.par_w)
        qemu = subprocess.Popen([sys.executable, "-I", "-c", QEMU_CHILD % (acts, self.flag)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE)

        def done():
            qemu.kill()
            qemu.wait()
            qemu.stdin.close()
            qemu.stdout.close()

        tc.addCleanup(done)
        self.s = initial_qmp._Session(qemu, self.par_r, lambda p: True,
                                      time.monotonic() + deadline)
        self.bodies = [b(self) for b in bodies]
        self.argvs = []

        def popen(argv, **kw):
            body = self.bodies[len(self.argvs)]
            self.argvs.append((list(argv), kw))
            return subprocess.Popen([sys.executable, "-I", "-c", body], **kw)

        self.custody = G._Custody(popen)
        self.plan = types.SimpleNamespace(host=HOST, uuid=UUID, port=2222, dir_fd=self.dir_fd)

    def log(self, i):
        p = os.path.join(self.tmp.name, "stdin%d" % i)
        if not os.path.exists(p):
            return None
        with open(p, "rb") as f:
            return f.read()

    def marker(self):
        p = os.path.join(self.tmp.name, R.MARKER)
        if os.path.exists(p):
            with open(p, "rb") as f:
                return f.read()
        return None

    def refused(self):
        p = os.path.join(self.tmp.name, R.REFUSED)
        if not os.path.islink(p) and os.path.isfile(p):
            with open(p, "rb") as f:
                return f.read()
        return None

    def run(self):
        return R.inspect(self.plan, self.s, self.custody, IDENT, KNOWN)


def ssh(i, rd, request, rp, code=0, flag=False):
    return lambda fx: SSH_CHILD % (rd, os.path.join(fx.tmp.name, "stdin%d" % i), request,
                                   rp, flag, fx.flag, code)


FIRST = ssh(0, ready(BOOT), b"reboot\n", reply("armed-v1", BOOT), flag=True)
SECOND = ssh(1, ready(BOOT2), b"identify\n", reply("observed-v1", BOOT2))
GOOD = [("f", RESET, 0.4)] + REVAL


@patch.object(R, "PREBOOT", 1)
@patch.object(R, "QUIET", 1)
class RebootTest(unittest.TestCase):
    def refuse(self, fx, cause, spawns, diag=None, check=True):
        with self.assertRaises(initial_qmp._Stop) as cm:
            fx.run()
        self.assertEqual(cm.exception.cause, cause)
        self.assertEqual(len(fx.argvs), spawns)
        self.assertIsNone(fx.marker())
        got = fx.refused()
        if check:
            self.assertTrue(got is not None and len(got) <= 64
                            and got.startswith(b"refused-v1 ") and got.endswith(b"\n"))
        if diag is not None:
            self.assertEqual(got, diag)
            st = os.stat(os.path.join(fx.tmp.name, R.REFUSED))
            self.assertEqual(st.st_mode & 0o777, 0o600)
        return got

    def test_full_path_exact_argv_frames_and_marker(self):
        fx = _Fx(self, GOOD, [FIRST, SECOND])
        self.assertEqual(fx.run(), (BOOT.encode(), BOOT2.encode()))
        pre = list(initial_ssh._ssh_prefix((2222, IDENT, KNOWN)))
        self.assertEqual([a for a, _ in fx.argvs],
                         [pre + ["exec /root/initial-reboot"], pre + ["exec /root/initial-postboot"]])
        for _, kw in fx.argvs:
            self.assertEqual(kw["cwd"], "/")
            self.assertTrue(kw["close_fds"])
        self.assertEqual(fx.log(0), b"reboot\n")
        self.assertEqual(fx.log(1), b"identify\n")
        self.assertEqual(fx.marker(), b"reboot-v1\n")
        st = os.stat(os.path.join(fx.tmp.name, R.MARKER))
        self.assertEqual(st.st_mode & 0o777, 0o600)
        self.assertIsNone(fx.refused())
        self.assertFalse(os.path.lexists(os.path.join(fx.tmp.name, R.REFUSED)))
        self.assertTrue(fx.custody.seal())

    def test_nic_event_in_preboot_then_full_path(self):
        pre = [("w", EV, 0.2),
               ("q", q("query-uuid", 5), ret('{"UUID": "%s"}' % UUID, 5)),
               ("q", q("query-name", 6), ret('{"name": "%s"}' % HOST, 6)),
               ("q", q("query-status", 7), ret('{"running": true, "status": "running"}', 7))]
        fx = _Fx(self, pre + GOOD, [FIRST, SECOND])
        self.assertEqual(fx.run(), (BOOT.encode(), BOOT2.encode()))

    def test_unchanged_boot_no_identify(self):
        same = ssh(1, ready(BOOT), b"identify\n", reply("observed-v1", BOOT))
        fx = _Fx(self, GOOD, [FIRST, same])
        self.refuse(fx, "reboot-stale", 2)
        self.assertIn(fx.log(1), (None, b""))

    def test_reset_before_arming_no_spawn(self):
        fx = _Fx(self, [("w", RESET, 0.2)], [FIRST, SECOND])
        self.refuse(fx, "event", 0, b"refused-v1 preboot unavailable\n")

    def test_rtc_parser_exact_shape_only(self):
        R._rtc_event(RTC[:-2])
        R._rtc_event(RTC[:-2].replace(b"-3600", b"-9223372036854775808"))
        R._rtc_event(RTC[:-2].replace(b"-3600", b"9223372036854775807"))
        bad = (RTC.replace(b"-3600", b"9223372036854775808"),
               RTC.replace(b"-3600", b"-9223372036854775809"),
               RTC.replace(b"-3600", b"true"), RTC.replace(b"-3600", b"-3600.0"),
               RTC.replace(b"-3600", b'"-3600"'), RTC.replace(b"-3600", b"null"),
               RTC.replace(b"device[4]", b"device[5]"),
               RTC.replace(b'"RTC_CHANGE"', b'"RTC_CHANGEX"'),
               RTC.replace(b'"offset": -3600', b'"offset": -3600, "offset": -3600'),
               RTC.replace(b'"offset": -3600, ', b""),
               RTC.replace(b'"offset": -3600', b'"offset": -3600, "x": 1'),
               RTC.replace(b'"event"', b'"x": 1, "event"'),
               RTC.replace(b'"seconds": 1', b'"seconds": -1'),
               RTC.replace(b'"seconds": 1', b'"seconds": 1.0'),
               RTC.replace(b'"microseconds": 2', b'"microseconds": 1000000'),
               RTC.replace(b'"microseconds": 2', b'"microseconds": NaN'),
               RTC.replace(b'"timestamp"', b'"timestamp": 1, "timestamp"'),
               RESET)
        for line in bad:
            with self.subTest(line=line):
                with self.assertRaises(initial_qmp._Stop) as cm:
                    R._rtc_event(line[:-2])
                self.assertEqual(cm.exception.cause, "event")

    def test_fragmented_rtc_revalidate_then_full_path(self):
        acts = ([("f", RTC[:40], 0.4), ("w", RTC[40:], 0.1)] + REVAL11
                + [("w", RESET, 0.1)] + REVAL)
        fx = _Fx(self, acts, [FIRST, SECOND])
        self.assertEqual(fx.run(), (BOOT.encode(), BOOT2.encode()))
        pre = list(initial_ssh._ssh_prefix((2222, IDENT, KNOWN)))
        self.assertEqual([a for a, _ in fx.argvs],
                         [pre + ["exec /root/initial-reboot"], pre + ["exec /root/initial-postboot"]])
        self.assertEqual(fx.marker(), b"reboot-v1\n")
        self.assertFalse(os.path.lexists(os.path.join(fx.tmp.name, R.REFUSED)))

    def test_rtc_adverse_no_postboot(self):
        cases = (
            ([("f", RTC + RESET, 0.4)], "event", b"reset other+reset"),
            ([("f", RTC + b"\n", 0.4)], "event", None),
            ([("f", RTC.replace(b"device[4]", b"device[5]"), 0.4)], "event", b"reset other"),
            ([("f", RTC, 0.4)] + REVAL11 + [("w", RTC, 0.1)], "event", b"reset other"),
            ([("f", RTC, 0.4), ("q", q("query-uuid", 11), ret('{"UUID": "%s"}' % UUID, 8))],
             "protocol", None),
            ([("f", RTC, 0.4), ("q", q("query-uuid", 11),
                                ret('{"UUID": "%s"}' % UUID.replace("1", "9"), 11))],
             "mismatch", None),
            ([("f", RTC, 0.4)] + REVAL11[:1] + [("w", EV, 0.1)], None, None),
            ([("f", RTC, 0.4)] + REVAL11, "deadline", None),
        )
        for acts, cause, kind in cases:
            with self.subTest(acts=acts):
                fx = _Fx(self, acts, [FIRST, SECOND], deadline=5.0)
                with self.assertRaises(initial_qmp._Stop) as cm:
                    fx.run()
                if cause is not None:
                    self.assertEqual(cm.exception.cause, cause)
                if kind is not None:
                    self.assertEqual(fx.refused(), b"refused-v1 " + kind + b"\n")
                self.assertEqual(len(fx.argvs), 1)
                self.assertIsNone(fx.log(1))
                self.assertIsNone(fx.marker())

    def test_rtc_before_arm_or_in_quiet_refused(self):
        fx = _Fx(self, [("w", RTC, 0.2)], [FIRST, SECOND])
        self.refuse(fx, "event", 0)
        fx = _Fx(self, GOOD + [("w", RTC, 0.3)], [FIRST, SECOND])
        self.refuse(fx, "event", 1, b"refused-v1 quiet other\n")
        self.assertIsNone(fx.log(1))

    def test_foreign_or_false_reset_no_second_spawn(self):
        cases = ((RESET.replace(b"guest-reset", b"host-qmp-system-reset"), b"reset-host"),
                 (RESET.replace(b"true", b"false"), b"reset-guest"),
                 (RESET.replace(b', "reason": "guest-reset"', b""), b"reset-no-reason"),
                 (RESET.replace(b"guest-reset", b"watchdog"), b"reset-other"),
                 (RESET.replace(b'"RESET"', b'"SHUTDOWN"'), b"shutdown"),
                 (RESET.replace(b'"RESET"', b'"STOP"'), b"stop"),
                 (RESET.replace(b'"seconds": 1', b'"seconds": 1.0'), b"reset-other"),
                 (RESET[:-2] + b"x\r\n", b"malformed"),
                 (RESET + EV, b"reset+nic"),
                 (RESET + RESET, b"reset+reset"),
                 (RESET + EV + b'{"x', b"reset+nic+tail"),
                 (RESET + b"\n", b"reset+partial"))
        for bad, kind in cases:
            with self.subTest(bad=bad):
                fx = _Fx(self, [("f", bad, 0.4)], [FIRST, SECOND])
                self.refuse(fx, "event", 1, b"refused-v1 reset " + kind + b"\n")
                self.assertIsNone(fx.log(1))

    def test_private_canary_redacted(self):
        bad = RESET.replace(b"guest-reset", b"host-CANARY-7f3a")
        fx = _Fx(self, [("f", bad, 0.4)], [FIRST, SECOND])
        got = self.refuse(fx, "event", 1, b"refused-v1 reset reset-host\n")
        self.assertNotIn(b"CANARY", got)

    def test_partial_reset_then_deadline(self):
        fx = _Fx(self, [("f", RESET[:30], 0.4)], [FIRST, SECOND], deadline=4.0)
        self.refuse(fx, "deadline", 1, b"refused-v1 reset other\n")

    def test_second_event_in_quiet_window(self):
        for extra, kind in ((RESET, b"reset"), (EV, b"nic")):
            with self.subTest(extra=extra):
                fx = _Fx(self, GOOD + [("w", extra, 0.3)], [FIRST, SECOND])
                self.refuse(fx, "event", 1, b"refused-v1 quiet " + kind + b"\n")
                self.assertIsNone(fx.log(1))

    def test_refused_never_overwritten_and_failure_keeps_cause(self):
        def symlink(fx):
            os.symlink(os.path.join(fx.tmp.name, "target"),
                       os.path.join(fx.tmp.name, R.REFUSED))

        def existing(fx):
            with open(os.path.join(fx.tmp.name, R.REFUSED), "wb") as f:
                f.write(b"keep\n")

        def directory(fx):
            os.mkdir(os.path.join(fx.tmp.name, R.REFUSED))

        for setup in (symlink, existing, directory):
            with self.subTest(setup=setup.__name__):
                fx = _Fx(self, [("f", RESET + RESET, 0.4)], [FIRST, SECOND])
                setup(fx)
                self.refuse(fx, "event", 1, check=False)
                self.assertFalse(os.path.lexists(os.path.join(fx.tmp.name, "target")))
                if setup is directory:
                    self.assertTrue(os.path.isdir(os.path.join(fx.tmp.name, R.REFUSED)))
                if setup is existing:
                    self.assertEqual(fx.refused(), b"keep\n")
        fx = _Fx(self, [("f", RESET.replace(b"true", b"false"), 0.4)], [FIRST, SECOND])
        with patch.object(R, "_classify", side_effect=RuntimeError("diag")):
            self.refuse(fx, "event", 1, check=False)
        self.assertIsNone(fx.refused())
        self.assertIsNone(fx.log(1))

    def test_no_reset_deadline_fatal(self):
        fx = _Fx(self, [], [FIRST, SECOND], deadline=4.0)
        self.refuse(fx, "deadline", 1)

    def test_stale_revalidation_reply(self):
        bad = [("f", RESET, 0.4), ("q", q("query-uuid", 8), ret('{"UUID": "%s"}' % UUID, 5))]
        fx = _Fx(self, bad, [FIRST, SECOND])
        self.refuse(fx, "protocol", 1)

    def test_late_status_no_postboot(self):
        slow = GOOD[:-1] + [("w", b"", 1.2), GOOD[-1]]
        fx = _Fx(self, slow, [FIRST, SECOND])
        self.refuse(fx, "event", 1)
        self.assertIsNone(fx.log(1))

    def test_reset_during_first_ssh(self):
        def pending(fx):
            return FIRST(fx).replace("sys.exit(0)", "import time; time.sleep(10)")

        fx = _Fx(self, GOOD, [pending, SECOND])
        self.refuse(fx, "event", 1, b"refused-v1 arm reset\n")
        self.assertTrue(fx.custody.seal())

    def test_bad_armed_reply_or_exit(self):
        cases = (ssh(0, ready(BOOT), b"reboot\n", reply("armed-v1", BOOT2), flag=True),
                 ssh(0, ready(BOOT), b"reboot\n", reply("observed-v1", BOOT), flag=True),
                 ssh(0, ready(BOOT).replace(HOST.encode(), b"fixture-b"), b"reboot\n",
                     reply("armed-v1", BOOT), flag=True))
        causes = (("reboot-protocol", b"sent+protocol"), ("reboot-protocol", b"sent+protocol"),
                  ("reboot-mismatch", b"before+mismatch"))
        for body, (cause, kind) in zip(cases, causes):
            with self.subTest(cause=cause):
                fx = _Fx(self, GOOD, [body, SECOND])
                self.refuse(fx, cause, 1, b"refused-v1 arm " + kind + b"\n")
        fx = _Fx(self, GOOD, [ssh(0, ready(BOOT), b"reboot\n", reply("armed-v1", BOOT),
                                  code=1, flag=True), SECOND])
        self.refuse(fx, "reboot-exit", 1, b"refused-v1 arm exited+exit\n")

    def test_deadline_before_request_write(self):
        tick = R.B._tick

        def expire(s, r=(), w=()):
            if w:
                raise initial_qmp._Stop("deadline")
            return tick(s, r, w)

        fx = _Fx(self, GOOD, [FIRST, SECOND])
        with patch.object(R.B, "_tick", expire):
            self.refuse(fx, "deadline", 1, b"refused-v1 arm validated+deadline\n")
        self.assertTrue(fx.custody.seal())

    def test_unknown_cause_canary_redacted_no_retry(self):
        stop = initial_qmp._Stop("CANARY-9c1e")
        fx = _Fx(self, GOOD, [FIRST, SECOND])
        with patch.object(R, "_converse", side_effect=stop):
            got = self.refuse(fx, "CANARY-9c1e", 1, b"refused-v1 arm before+other\n")
        self.assertNotIn(b"CANARY", got)
        self.assertTrue(fx.custody.seal())

    def test_steps_reset_between_calls(self):
        same = ssh(1, ready(BOOT), b"identify\n", reply("observed-v1", BOOT))
        fx = _Fx(self, GOOD, [FIRST, same])
        self.refuse(fx, "reboot-stale", 2, b"refused-v1 identify before+stale\n")

    def test_second_exit_nonzero_no_marker(self):
        bad = ssh(1, ready(BOOT2), b"identify\n", reply("observed-v1", BOOT2), code=2)
        fx = _Fx(self, GOOD, [FIRST, bad])
        self.refuse(fx, "reboot-exit", 2, b"refused-v1 identify exited+exit\n")

    def test_marker_exists_refuses(self):
        fx = _Fx(self, GOOD, [FIRST, SECOND])
        os.close(os.open(R.MARKER, os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=fx.dir_fd))
        with self.assertRaises(initial_qmp._Stop) as cm:
            fx.run()
        self.assertEqual(cm.exception.cause, "reboot-marker")
        self.assertEqual(len(fx.argvs), 2)
        self.assertEqual(fx.refused(), b"refused-v1 marker other\n")

    def test_bad_config_no_spawn(self):
        fx = _Fx(self, [], [FIRST, SECOND])
        with self.assertRaises(initial_qmp._Stop) as cm:
            R.inspect(fx.plan, fx.s, fx.custody, IDENT, IDENT)
        self.assertEqual(cm.exception.cause, "reboot-config")
        self.assertEqual(fx.argvs, [])
        self.assertEqual(fx.refused(), b"refused-v1 preboot other\n")


def stamped(sec, us, reason=b"guest-reset", guest=b"true"):
    return (b'{"timestamp": {"seconds": %d, "microseconds": %d}, "event": "RESET", '
            b'"data": {"guest": %s, "reason": "%s"}}\r\n' % (sec, us, guest, reason))


R2 = stamped(1, 3)
PAIR = [("f", RESET, 0.4), ("w", R2, 0.1)] + REVAL


class _PairFx(_Fx):
    def run(self):
        return R.inspect(self.plan, self.s, self.custody, IDENT, KNOWN, reset_pair=True)

    def pair_marker(self):
        p = os.path.join(self.tmp.name, R.MARKER_PAIR)
        if os.path.exists(p):
            with open(p, "rb") as f:
                return f.read()
        return None


@patch.object(R, "PREBOOT", 1)
@patch.object(R, "QUIET", 1)
class ResetPairTest(unittest.TestCase):
    def ok(self, acts):
        fx = _PairFx(self, acts, [FIRST, SECOND])
        self.assertEqual(fx.run(), (BOOT.encode(), BOOT2.encode()))
        pre = list(initial_ssh._ssh_prefix((2222, IDENT, KNOWN)))
        self.assertEqual([a for a, _ in fx.argvs],
                         [pre + ["exec /root/initial-reboot"], pre + ["exec /root/initial-postboot"]])
        self.assertEqual(fx.log(0), b"reboot\n")
        self.assertEqual(fx.log(1), b"identify\n")
        self.assertEqual(fx.pair_marker(), b"reboot-pair-v1\n")
        st = os.stat(os.path.join(fx.tmp.name, R.MARKER_PAIR))
        self.assertEqual(st.st_mode & 0o777, 0o600)
        self.assertIsNone(fx.marker())
        self.assertFalse(os.path.lexists(os.path.join(fx.tmp.name, R.REFUSED)))
        self.assertFalse(os.path.lexists(os.path.join(fx.tmp.name, R.TRAIL)))
        self.assertTrue(fx.custody.seal())

    def refuse(self, fx, cause=None, spawns=1):
        with self.assertRaises(initial_qmp._Stop) as cm:
            fx.run()
        if cause is not None:
            self.assertEqual(cm.exception.cause, cause)
        self.assertEqual(len(fx.argvs), spawns)
        self.assertIsNone(fx.marker())
        if hasattr(fx, "pair_marker"):
            self.assertIsNone(fx.pair_marker())
        if spawns == 1:
            self.assertIn(fx.log(1), (None,))
        return cm.exception

    def test_two_distinct_resets_full_path(self):
        self.ok(PAIR)

    def test_guest_stamp_exactly_one_second(self):
        self.ok([("f", RESET, 0.4), ("w", stamped(2, 2), 0.1)] + REVAL)

    def test_second_frame_split_across_reads(self):
        self.ok([("f", RESET, 0.4), ("w", R2[:20], 0.1), ("w", R2[20:], 0.1)] + REVAL)

    def test_rtc_then_two_resets_exact_rechecks(self):
        self.ok([("f", RTC, 0.4)] + REVAL11 + [("w", RESET, 0.1), ("w", R2, 0.1)] + REVAL)

    def test_single_profile_still_refuses_two(self):
        fx = _Fx(self, PAIR, [FIRST, SECOND])
        self.refuse(fx)

    def test_pair_refuses_one(self):
        self.refuse(_PairFx(self, GOOD, [FIRST, SECOND]), "event")

    def test_same_stamp(self):
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", RESET, 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")

    def test_reversed_stamp(self):
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", stamped(1, 1), 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", stamped(0, 3), 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")

    def test_guest_stamp_over_one_second(self):
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", stamped(2, 3), 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")

    def test_monotonic_over_one_second(self):
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", R2, 1.4)] + REVAL,
                            [FIRST, SECOND]), "event")

    def test_partial_second_never_completes(self):
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", R2[:20], 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")

    def test_coalesced(self):
        self.ok([("f", RESET + R2, 0.4)] + REVAL)

    def test_single_profile_refuses_coalesced(self):
        self.refuse(_Fx(self, [("f", RESET + R2, 0.4)] + REVAL, [FIRST, SECOND]), "event")

    def test_coalesced_third_or_tail(self):
        for tail in (stamped(1, 4), b"{"):
            self.refuse(_PairFx(self, [("f", RESET + R2 + tail, 0.4)] + REVAL,
                                [FIRST, SECOND]), "event")

    def test_coalesced_rtc(self):
        self.refuse(_PairFx(self, [("f", RTC + RESET, 0.4)] + REVAL11 + REVAL,
                            [FIRST, SECOND]), "event")
        self.refuse(_PairFx(self, [("f", RESET + RTC, 0.4)] + REVAL11 + REVAL,
                            [FIRST, SECOND]), "event")

    def test_trailing_bytes(self):
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", R2 + b"{", 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")

    def test_third_reset(self):
        self.refuse(_PairFx(self, PAIR[:2] + [("w", stamped(1, 4), 0.1)] + REVAL,
                            [FIRST, SECOND]))

    def test_host_reset(self):
        host = stamped(1, 3, b"host-qmp-system-reset", b"false")
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", host, 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")
        self.refuse(_PairFx(self, [("f", host, 0.4), ("w", R2, 0.1)] + REVAL,
                            [FIRST, SECOND]), "event")

    def test_rtc_between(self):
        self.refuse(_PairFx(self, [("f", RESET, 0.4), ("w", RTC, 0.1), ("w", R2, 0.1)]
                            + REVAL11 + REVAL, [FIRST, SECOND]), "event")

    def test_revalidation_loss(self):
        bad = REVAL[:1] + [("q", q("query-name", 9), ret('{"name": "other"}', 9))] + REVAL[2:]
        self.refuse(_PairFx(self, PAIR[:2] + bad, [FIRST, SECOND]), "mismatch")

    def test_unchanged_boot(self):
        same = ssh(1, ready(BOOT), b"identify\n", reply("observed-v1", BOOT))
        fx = _PairFx(self, PAIR, [FIRST, same])
        self.refuse(fx, "reboot-stale", 2)
        self.assertIn(fx.log(1), (None, b""))

    def test_non_bool_rejected_before_effects(self):
        fx = _Fx(self, [], [FIRST, SECOND])
        for bad in (1, 0, None, "yes"):
            with self.assertRaises(initial_qmp._Stop) as cm:
                R.inspect(fx.plan, fx.s, fx.custody, IDENT, KNOWN, reset_pair=bad)
            self.assertEqual(cm.exception.cause, "reboot-config")
            with self.assertRaises(initial_qmp._Stop):
                R._reset(fx.s, None, fx.plan, reset_pair=bad)
        self.assertEqual(fx.argvs, [])
        self.assertIsNone(fx.refused())

    # --- refusal trail (pair profile only) ---

    def trail(self, fx):
        p = os.path.join(fx.tmp.name, R.TRAIL)
        self.assertFalse(os.path.islink(p))
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        with open(p, "rb") as f:
            data = f.read()
        data.decode("ascii")
        rows = []
        for ln in data.split(b"\n")[:-1]:
            code, e, r = ln.decode().split(" ")
            rows.append((code, int(e), int(r)))
        self.assertTrue(data.endswith(b"\n"))
        self.assertLessEqual(len(rows), R.TRAIL_MAX)
        for code, e, r in rows:
            self.assertIn(code, R._TRAIL_VOCAB)
            self.assertTrue(0 <= e <= 660 and 0 <= r <= 660)
        es = [e for _, e, _ in rows]
        rs = [r for _, _, r in rows]
        self.assertEqual(es, sorted(es))
        self.assertEqual(rs, sorted(rs, reverse=True))
        self.assertLessEqual(es[-1], 150)   # fixture deadline 15 s
        return rows

    STDERR = staticmethod(lambda text: (lambda fx: (
        "import sys, time\nsys.stderr.buffer.write(%r)\nsys.stderr.flush()\ntime.sleep(5)\n"
        % text)))

    def test_trail_early_stderr_classified_no_echo(self):
        canary = b"kex_exchange_identification: Connection reset CANARY-SECRET-77"
        fx = _PairFx(self, PAIR, [self.STDERR(canary), SECOND])
        self.refuse(fx, "reboot-stderr")
        codes = [c for c, _, _ in self.trail(fx)]
        self.assertEqual(codes, ["preboot", "arm-spawn", "stderr-kex", "fail-stderr", "reaped"])
        with open(os.path.join(fx.tmp.name, R.TRAIL), "rb") as f:
            self.assertNotIn(b"CANARY", f.read())
        self.assertEqual(fx.refused(), b"refused-v1 arm before+stderr\n")

    def test_trail_stderr_vocabulary(self):
        for text, want in ((b"Connection timed out during banner exchange", "banner-timeout"),
                           (b"kex_exchange_identification: x", "kex"),
                           (b"ssh: connect to host h port 1: refused", "connect"),
                           (b"Connection closed by h", "closed"),
                           (b"Connection reset by h", "reset"),
                           (b"Permission denied (publickey).", "denied"),
                           (b"Host key verification failed.", "host-key"),
                           (b"@@@@@@@ WARNING", "host-key"),
                           (b"Warning: Permanently added", "warning"),
                           (b"x Connection closed", "other"), (b"\xff", "other")):
            self.assertEqual(R._ssh_class(text), want)

    def test_trail_early_stdout_eof(self):
        body = lambda fx: "import os, time\nos.close(1)\ntime.sleep(5)\n"
        fx = _PairFx(self, PAIR, [body, SECOND])
        self.refuse(fx, "blank-eof")
        codes = [c for c, _, _ in self.trail(fx)]
        self.assertEqual(codes, ["preboot", "arm-spawn", "early-eof-out",
                                 "fail-blank-eof", "reaped"])

    def test_trail_late_postboot_failure_records_events_and_steps(self):
        same = ssh(1, ready(BOOT), b"identify\n", reply("observed-v1", BOOT))
        fx = _PairFx(self, PAIR, [FIRST, same])
        self.refuse(fx, "reboot-stale", 2)
        codes = [c for c, _, _ in self.trail(fx)]
        head = ["preboot", "arm-spawn", "ready", "validated", "writing", "sent", "reply"]
        self.assertEqual(codes[:7], head)
        self.assertEqual(sorted(codes[7:9]), ["eof-err", "eof-out"])
        self.assertEqual(codes[9:], ["ack", "exited", "reset-wait", "reset1", "reset2",
                                     "revalidate", "quiet", "identify", "identify-spawn",
                                     "ready", "fail-stale", "reaped"])

    def test_trail_qmp_refusal_recorded_at_inspect(self):
        fx = _PairFx(self, GOOD, [FIRST, SECOND])
        self.refuse(fx, "event")
        codes = [c for c, _, _ in self.trail(fx)]
        self.assertEqual(codes[-3:], ["reset-wait", "reset1", "fail-event"])
        self.assertNotIn("reset2", codes)

    def test_trail_no_overwrite_and_cause_preserved(self):
        fx = _PairFx(self, PAIR, [self.STDERR(b"Permission denied"), SECOND])
        p = os.path.join(fx.tmp.name, R.TRAIL)
        with open(p, "wb") as f:
            f.write(b"keep")
        self.refuse(fx, "reboot-stderr")
        with open(p, "rb") as f:
            self.assertEqual(f.read(), b"keep")

    def test_trail_failures_do_not_change_decision(self):
        def boom(*a, **k):
            raise RuntimeError("telemetry")
        fx = _PairFx(self, PAIR, [self.STDERR(b"x"), SECOND])
        with patch.object(R._Trail, "mark", boom), patch.object(R._Trail, "fail", boom):
            self.refuse(fx, "reboot-stderr")
        self.assertEqual(fx.refused(), b"refused-v1 arm before+stderr\n")
        self.assertTrue(fx.custody.seal())

    def test_trail_success_with_telemetry_errors(self):
        with patch.object(R, "_bucket", lambda x: 1 // 0):
            self.ok(PAIR)

    def test_trail_cap_and_first_failure(self):
        t = R._Trail(time.monotonic() + 100)
        for _ in range(40):
            t.mark("ready")
        t.fail("fail-stale")
        t.fail("fail-event")
        t.mark("reaped")
        self.assertEqual(len(t.rows), 32)
        self.assertEqual(t.rows[-1][0], "fail-stale")
        self.assertEqual(t.rows[0][2], 660)   # clamped remaining
        t2 = R._Trail(time.monotonic() - 5)
        t2.fail("fail-stale")
        self.assertEqual(t2.rows[0][2], 0)
        t3 = R._Trail(time.monotonic() + 10)
        t3.rows.append(("not-a-code", 1, 1))
        t3.rows.append(("ready", 999, 1))
        fx = _PairFx(self, [], [])
        R._trail_refused(fx.plan, {"trail": t3}, initial_qmp._Stop("deadline"))
        self.assertEqual([c for c, _, _ in self.trail(fx)], ["fail-deadline"])

    def test_single_profile_writes_no_trail(self):
        fx = _Fx(self, PAIR, [FIRST, SECOND])
        with self.assertRaises(initial_qmp._Stop):
            fx.run()
        self.assertFalse(os.path.lexists(os.path.join(fx.tmp.name, R.TRAIL)))


def vser(state, id_=b'"bootready"', sec=5, extra=b""):
    return (b'{"timestamp": {"seconds": %d, "microseconds": 7}, "event": "VSERPORT_CHANGE", '
            b'"data": {"id": %s, "open": %s%s}}\r\n' % (sec, id_, state, extra))


OPEN, CLOSE = vser(b"true"), vser(b"false")
REVAL5 = [("q", q("query-uuid", 5), ret('{"UUID": "%s"}' % UUID, 5)),
          ("q", q("query-name", 6), ret('{"name": "%s"}' % HOST, 6)),
          ("q", q("query-status", 7), ret('{"running": true, "status": "running"}', 7))]
READY_PAIR = [("f", RESET, 0.2), ("w", R2, 0.1)] + REVAL


@patch.object(R, "PREBOOT", 2)
@patch.object(R, "QUIET", 1)
class ReadyPortTest(unittest.TestCase):
    """ready_port=True: readiness ends preboot early; scheduling only."""
    refuse = ResetPairTest.refuse

    def fx(self, acts, pair=True):
        f = (_PairFx if pair else _Fx)(self, acts, [FIRST, SECOND])
        f.plan.ready_port = True
        return f

    def ok_ready(self, pre):
        fx = self.fx(pre + READY_PAIR)
        t0 = time.monotonic()
        self.assertEqual(fx.run(), (BOOT.encode(), BOOT2.encode()))
        self.assertEqual(fx.pair_marker(), b"reboot-pair-v1\n")
        self.assertEqual(len(fx.argvs), 2)
        return time.monotonic() - t0

    def test_split_open_close_full_path(self):
        self.ok_ready([("w", OPEN, 0.1), ("w", CLOSE, 0.1)])

    def test_coalesced_open_close_full_path_recovers_time(self):
        # preboot (2s) not waited out: arm starts right after the close.
        self.assertLess(self.ok_ready([("w", OPEN + CLOSE, 0.1)]), 2 + 1 + 1.5)

    def test_nic_before_open(self):
        self.ok_ready([("w", EV, 0.1)] + REVAL5 + [("w", OPEN + CLOSE, 0.1)])

    def bad(self, pre, cause=None, pair=True):
        fx = self.fx(pre + READY_PAIR, pair)
        self.refuse(fx, cause, spawns=0)
        self.assertIsNone(fx.log(0))

    def test_no_signal_refuses_at_deadline_zero_ssh(self):
        t0 = time.monotonic()
        self.bad([], "event")
        self.assertLess(time.monotonic() - t0, 2.5)

    def test_late_close_refuses(self):
        self.bad([("w", OPEN, 0.1), ("w", CLOSE, 2.5)], "event")

    def test_requires_pair_profile(self):
        self.bad([("w", OPEN + CLOSE, 0.1)], "reboot-config", pair=False)

    def test_refused_frames(self):
        for pre in ([("w", vser(b"true", b'"other"') + CLOSE, 0.1)],
                    [("w", vser(b"1") + CLOSE, 0.1)],
                    [("w", OPEN + vser(b"0"), 0.1)],
                    [("w", OPEN + vser(b"false", extra=b', "x": 1'), 0.1)],
                    [("w", OPEN + OPEN + CLOSE, 0.1)],
                    [("w", OPEN + CLOSE + CLOSE, 0.1)],
                    [("w", OPEN + CLOSE + b"{", 0.1)],
                    [("w", CLOSE, 0.1)],
                    [("w", OPEN, 0.1), ("w", EV, 0.1)],
                    [("w", EV + OPEN, 0.1)],
                    [("w", OPEN + CLOSE[:-2] + b"\n", 0.1)]):
            with self.subTest(pre=pre):
                self.bad(pre)

    # --- issue 12: distinguishable preboot histories (opt-in profile only) ---
    trail = ResetPairTest.trail

    def history(self, pre):
        fx = self.fx(pre)
        self.refuse(fx, "event", spawns=0)
        self.assertIsNone(fx.log(0))
        return [c for c, _, _ in self.trail(fx)]

    def test_five_preboot_histories_differ(self):
        got = {
            "silence": self.history([]),
            "nic": self.history([("w", EV, 0.1)] + REVAL5),
            "partial-open": self.history([("w", OPEN[:20], 0.1)]),
            "open": self.history([("w", OPEN, 0.1)]),
            "partial-close": self.history([("w", OPEN + CLOSE[:20], 0.1)]),
        }
        self.assertEqual(got, {
            "silence": ["preboot", "fail-event"],
            "nic": ["preboot", "nic", "nic-checked", "fail-event"],
            "partial-open": ["preboot", "fail-partial-open"],
            "open": ["preboot", "port-open", "fail-event"],
            "partial-close": ["preboot", "port-open", "fail-partial-close"],
        })

    def test_malformed_complete_frame_not_relabelled(self):
        self.assertEqual(self.history([("w", OPEN + CLOSE[:-2] + b"\n", 0.1)]),
                         ["preboot", "port-open", "fail-event"])

    def test_longest_path_to_marker_refusal_fits(self):
        fx = self.fx([("w", EV, 0.1)] + REVAL5 + [("w", OPEN + CLOSE, 0.1),
                      ("f", RTC, 0.4)] + REVAL11 + [("w", RESET, 0.1), ("w", R2, 0.1)] + REVAL)
        with open(os.path.join(fx.tmp.name, R.MARKER_PAIR), "xb") as f:
            f.write(b"x")
        with self.assertRaises(initial_qmp._Stop) as cm:
            fx.run()
        self.assertEqual(cm.exception.cause, "reboot-marker")
        self.assertEqual(len(fx.argvs), 2)
        self.assertEqual(fx.pair_marker(), b"x")
        self.assertIsNone(fx.marker())
        self.assertEqual(fx.refused(), b"refused-v1 marker other\n")
        codes = [c for c, _, _ in self.trail(fx)]
        self.assertEqual(codes[:6], ["preboot", "nic", "nic-checked", "port-open",
                                     "port-close", "arm-spawn"])
        self.assertEqual(codes[14:21], ["reset-wait", "rtc", "reset1", "reset2",
                                        "revalidate", "quiet", "identify-spawn"])
        for conversation in (codes[6:14], codes[21:29]):
            self.assertEqual(conversation[:3], ["ready", "writing", "sent"])
            self.assertCountEqual(conversation[3:6], ["reply", "eof-err", "eof-out"])
            self.assertLess(conversation.index("reply"), conversation.index("eof-out"))
            self.assertEqual(conversation[6:], ["ack", "exited"])
        self.assertEqual(codes[29:], ["marker", "fail-other"])
        self.assertLessEqual(len(codes), R.TRAIL_MAX)

    def test_ready_profile_cap_reserves_failure_and_cleanup(self):
        t = R._Trail(time.monotonic() + 100)
        t.ready = True
        for _ in range(40):
            t.mark("ready")
        self.assertEqual(len(t.rows), R.TRAIL_MAX - 2)
        t.fail("fail-stale")
        t.fail("fail-event")
        t.mark("reaped")
        t.mark("uncertain")
        t.mark("ready")
        self.assertEqual(len(t.rows), R.TRAIL_MAX)
        self.assertEqual([c for c, _, _ in t.rows[-2:]], ["fail-stale", "reaped"])
        t2 = R._Trail(time.monotonic() + 100)
        t2.ready = True
        for _ in range(40):
            t2.mark("ready")
        t2.mark("reaped")   # cleanup before any failure keeps the failure slot
        t2.fail("fail-event")
        self.assertEqual([c for c, _, _ in t2.rows[-2:]], ["reaped", "fail-event"])
        self.assertEqual(len(t2.rows), R.TRAIL_MAX)

    def test_broken_trail_keeps_refusal_and_success(self):
        def boom(*a, **k):
            raise RuntimeError("telemetry")
        with patch.object(R._Trail, "mark", boom), patch.object(R._Trail, "fail", boom):
            fx = self.fx([("w", OPEN + CLOSE[:20], 0.1)])
            self.refuse(fx, "event", spawns=0)
            self.assertIsNone(fx.log(0))
            self.ok_ready([("w", EV, 0.1)] + REVAL5 + [("w", OPEN + CLOSE, 0.1)])


class ReadyPrebootTest(unittest.TestCase):
    PLAN = types.SimpleNamespace(host=HOST, uuid=UUID)

    def go(self, reads, pins=None, until=60):
        s = _Script(reads, pins)
        with patch.object(R.B, "_fresh", lambda s: None):
            R._ready_preboot(self.PLAN, s, time.monotonic() + until)
        return s

    def test_final_pin_check_is_inside_preboot_budget(self):
        plan = types.SimpleNamespace(host=HOST, uuid=UUID, port=2222, ready_port=True)
        for elapsed in (R.PREBOOT - 0.01, R.PREBOOT, R.PREBOOT + 0.01):
            with self.subTest(elapsed=elapsed):
                clock = [0.0]
                s = _Script([OPEN + CLOSE])

                def fresh(session):
                    session.check()
                    clock[0] += elapsed

                with patch.object(R.time, "monotonic", lambda: clock[0]), \
                        patch.object(R.B, "_fresh", side_effect=fresh) as check, \
                        patch.object(R, "_once", side_effect=initial_qmp._Stop("arm")) as arm:
                    with self.assertRaises(initial_qmp._Stop) as cm:
                        R._inspect(plan, s, None, IDENT, KNOWN, {}, reset_pair=True)
                check.assert_called_once_with(s)
                self.assertEqual(cm.exception.cause, "arm" if elapsed < R.PREBOOT else "event")
                self.assertEqual(arm.call_count, int(elapsed < R.PREBOOT))

    def test_every_split(self):
        b = OPEN + CLOSE
        for i in range(1, len(b)):
            self.assertEqual(self.go([b[:i], b[i:]]).reads, [])
        for i in range(1, len(OPEN)):
            self.go([OPEN[:i], OPEN[i:] + CLOSE])

    def bad(self, reads, cause="event", **kw):
        with self.assertRaises(initial_qmp._Stop) as cm:
            self.go(reads, **kw)
        self.assertEqual(cm.exception.cause, cause)

    def test_eof_and_partial(self):
        self.bad([OPEN, CLOSE[:10]], "deadline")
        self.bad([OPEN[:10]], "deadline")

    def test_pins_lost_after_open(self):
        self.bad([OPEN + CLOSE], "pins", pins={2})

    def test_rbuf_refuses(self):
        s = _Script([OPEN + CLOSE])
        s.rbuf = b"x"
        with self.assertRaises(initial_qmp._Stop):
            R._ready_preboot(self.PLAN, s, time.monotonic() + 60)

    def test_expired_refuses(self):
        self.bad([OPEN + CLOSE], until=0)

    def test_nic_after_open(self):
        self.bad([OPEN, EV, CLOSE])


class _Script:
    """Fake session over a scripted read sequence; None = an idle wait."""

    def __init__(self, reads, pins=None):
        self.reads, self.out, self.rbuf = list(reads), 7, b""
        self.deadline = time.monotonic() + 60
        self.checks = 0
        self.pins = pins

    def check(self):
        self.checks += 1
        if self.pins is not None and self.checks in self.pins:
            raise initial_qmp._Stop("pins")

    def _wait(self, r, w):
        self.check()
        if not self.reads:
            raise initial_qmp._Stop("deadline")
        if self.reads[0] is None:
            self.reads.pop(0)
            return [], []
        return [self.out], []

    def _read(self):
        return self.reads.pop(0)


class ResetPartitionTest(unittest.TestCase):
    STREAM = RESET + R2

    def run_ok(self, reads):
        s = _Script(reads)
        R._reset(s, None, None, reset_pair=True)
        self.assertEqual(s.reads, [])
        self.assertEqual(s.rbuf, b"")

    def run_bad(self, reads, pair=True, cause="event"):
        with self.assertRaises(initial_qmp._Stop) as cm:
            R._reset(_Script(reads), None, None, reset_pair=pair)
        self.assertEqual(cm.exception.cause, cause)

    def test_every_two_read_split(self):
        b = self.STREAM
        for i in range(1, len(b)):
            self.run_ok([b[:i], b[i:]])

    def test_every_three_read_split(self):
        b = self.STREAM
        for i in range(1, len(b) - 1):
            for j in range(i + 1, len(b)):
                self.run_ok([b[:i], b[i:j], b[j:]])

    def test_splits_with_idle_waits(self):
        b = self.STREAM
        for i in (1, len(RESET) - 1, len(RESET), len(RESET) + 1, len(RESET) + 20):
            self.run_ok([b[:i], None, None, b[i:]])

    def test_check_after_each_coalesced_reset(self):
        s = _Script([self.STREAM])
        R._reset(s, None, None, reset_pair=True)
        # one _wait check plus one check per validated RESET
        self.assertEqual(s.checks, 3)
        for n in (2, 3):
            with self.assertRaises(initial_qmp._Stop) as cm:
                R._reset(_Script([self.STREAM], pins={n}), None, None, reset_pair=True)
            self.assertEqual(cm.exception.cause, "pins")

    def test_partial_second_then_timeout(self):
        self.run_bad([RESET + R2[:20]], cause="deadline")
        self.run_bad([RESET + R2[:20], None, None], cause="deadline")

    def test_partial_validation_cuts(self):
        self.run_bad([RESET + b"{\n"])
        self.run_bad([RESET + b"{\r{"])
        self.run_bad([RESET + b"{" * initial_qmp.MAX_FRAME])
        self.run_bad([RESET + R2[:-2] + b"\n\r\n"])

    def test_tail_after_second(self):
        for tail in (b"{", b"\r\n", stamped(1, 4)):
            self.run_bad([self.STREAM + tail])
            self.run_bad([RESET, R2 + tail])

    def test_bad_second_coalesced(self):
        for second in (RESET, stamped(1, 1), stamped(2, 3), RTC,
                       stamped(1, 3, b"host-qmp-system-reset", b"false")):
            self.run_bad([RESET + second])

    def test_rbuf_refused_with_carry(self):
        s = _Script([self.STREAM])
        real = s.check

        def check():
            real()
            if s.checks == 2:
                s.rbuf = b"x"
        s.check = check
        with self.assertRaises(initial_qmp._Stop) as cm:
            R._reset(s, None, None, reset_pair=True)
        self.assertEqual(cm.exception.cause, "event")

    def test_single_mode_refuses_coalesced(self):
        b = self.STREAM
        self.run_bad([b], pair=False)
        for i in (len(RESET) + 1, len(RESET) + 20):
            self.run_bad([b[:i], b[i:]], pair=False)

    def test_monotonic_gap_on_carry(self):
        for later in (1.5, -0.1):
            s = _Script([self.STREAM])
            ticks = iter([0.0, later])
            with patch.object(R.time, "monotonic", lambda: next(ticks)):
                with self.assertRaises(initial_qmp._Stop) as cm:
                    R._reset(s, None, None, reset_pair=True)
            self.assertEqual(cm.exception.cause, "event")


class SessionMainPairTest(unittest.TestCase):
    def test_wires_flag_and_rejects_non_bool(self):
        seen = {}

        def fake(cfg, _inspect=None):
            seen["obs"] = _inspect

        with patch.object(G, "_session_main", fake):
            with self.assertRaises(initial_qmp._Stop):
                R.session_main(object(), IDENT, KNOWN, reset_pair=1)
            self.assertNotIn("obs", seen)
            R.session_main(object(), IDENT, KNOWN, reset_pair=True)
        with patch.object(R, "inspect") as m:
            seen["obs"]("p", "s", "c")
        m.assert_called_once_with("p", "s", "c", IDENT, KNOWN, reset_pair=True)


class SessionMainTest(unittest.TestCase):
    def test_causes_collapse_to_protocol(self):
        seen = {}

        def fake(cfg, _inspect=None):
            seen["obs"] = _inspect

        with patch.object(G, "_session_main", fake):
            R.session_main(object(), IDENT, KNOWN)
        for cause, want in (("reboot-exit", "protocol"), ("event", "event")):
            with patch.object(R, "inspect", side_effect=initial_qmp._Stop(cause)):
                with self.assertRaises(initial_qmp._Stop) as cm:
                    seen["obs"](None, None, None)
                self.assertEqual(cm.exception.cause, want)


if __name__ == "__main__":
    unittest.main()
