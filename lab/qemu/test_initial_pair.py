"""Inert end-to-end rehearsal for issue 12: two original outer owners plus the
real (disabled, patched-on for the test) terminal controller under one
monotonic lifetime.

Run: python3 -m unittest lab/qemu/test_initial_pair.py. No network, VM,
storage command, real ssh, listener or signal by pid. Each fake guardian is
this file re-run with `python -I -B` (`guard`), bound at spawn to a canonical
digest of its terminal pins, node and plan, and reachable only over a private
socketpair end passed as the plan's vm_fd. A positive result here is
rehearsal evidence only; it never proves actual continuous exclusion.
"""

import hashlib
import json
import os
import select
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

NONCE = 16
DIG = 64  # hex sha256 echoed by a guardian


def guard(args):
    """Fake guardian: answer exact challenges, end only on one exact END."""
    import initial_containment as c
    digest, mode, cfg = args[0].encode("ascii"), args[1], json.loads(args[2])
    s, rep = cfg["plan"]["vm_fd"], cfg["report_fd"]
    end = cfg["deadline"] - 2.0  # autonomous exit well before the common expiry
    if mode == "die":
        sys.exit(1)
    n = 0
    while time.monotonic() < end:
        if not select.select([s], [], [], max(0.0, min(0.2, end - time.monotonic())))[0]:
            continue
        try:
            msg = os.read(s, 64)
        except OSError:
            sys.exit(1)
        if msg == b"END":
            if mode != "withhold":
                os.write(rep, c.GUARD_FRAME)
            os.close(rep)
            sys.exit(0)
        if len(msg) != 1 + NONCE or msg[:1] != b"C":
            sys.exit(1)
        n += 1
        if mode == "mute3" and n == 3:
            sys.exit(1)  # lost response: local exit, no reply
        echo = b"0" * DIG if mode == "cross" else digest
        os.write(s, b"A" + msg[1:] + echo)
    sys.exit(1)


if __name__ == "__main__" and sys.argv[1:2] == ["guard"]:
    guard(sys.argv[2:])

import socket  # noqa: E402
import unittest  # noqa: E402
from unittest.mock import patch  # noqa: E402

import initial_containment as C  # noqa: E402
import initial_launch as L  # noqa: E402
import initial_probe as ip  # noqa: E402
import initial_ssh as ssh  # noqa: E402
import initial_terminal as it  # noqa: E402
import test_initial_ssh as tis_ssh  # noqa: E402
import test_initial_terminal as tit  # noqa: E402

LIFE = 16.0     # common absolute expiry from start
RESERVE = 6.0   # of LIFE, reserved for ordered end, consume and cleanup
CHALLENGE = 2.0
REAL_STOP = it.Channels.stop


@unittest.skipUnless(C._shared_clock(), "shared monotonic clock required")
class Pair(unittest.TestCase):
    argv = tit.TerminalChannel.argv
    assertReaped = tit.TerminalChannel.assertReaped
    terminal_pins = tit.TerminalChannel.terminal_pins
    popen = tit.TerminalChannel.popen
    inv = tit.INV

    def setUp(self):
        tit.TerminalChannel.setUp(self)
        self.children = []
        self.expiry = time.monotonic() + LIFE
        self.op = self.expiry - RESERVE
        self.poisoned, self.order, self.challenges, self.custody_n = False, [], [], 0
        self.recs, self.ends = [], 0
        self.null = os.open(os.devnull, os.O_RDONLY)
        self.pr, self.pw = os.pipe()  # original shared parent pipe
        self.socks = [socket.socketpair() for _ in range(2)]
        self.addCleanup(self._cleanup)

    def tearDown(self):
        tit.TerminalChannel.tearDown(self)

    def _cleanup(self):
        self.revoke()
        for a, b in self.socks:
            a.close()
            b.close()
        for fd in (self.pr, self.null):
            try:
                os.close(fd)
            except OSError:
                pass

    def revoke(self):
        """Refusal: drop the parent writer, then bounded cleanup of only the
        original handles. Never sends any further operational request."""
        if self.pw is not None:
            os.close(self.pw)
            self.pw = None
        for rec in self.recs:
            if rec._reader is not None:
                rec.consume()  # parent EOF aborts at once; closes the reader
            rec.proc.wait(timeout=max(0.1, self.expiry - time.monotonic() + 1))
        self.recs = []

    def lplan(self, i):
        n = self.null
        return L.Plan(directory=os.path.join(self.mdir, "missing-%d" % i), dir_fd=n,
                      vm_fd=self.socks[i][1].fileno(), data_fd=n, seed_fd=n,
                      host="h%d" % i, uuid="u%d" % i, mac="m%d" % i, port=EP_PORT[i],
                      base_fd=n, base_path=os.path.join(self.mdir, "base-%d" % i),
                      base_sha512="0")

    def digest(self, i):
        doc = {"node": i, "plan": self.plan, "pins": self.terminal_pins(i),
               "lplan": {"host": "h%d" % i, "uuid": "u%d" % i}}
        return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":"))
                              .encode("ascii")).hexdigest()

    def start_pair(self, modes=("", "")):
        self.bound_dig = [self.digest(i) for i in range(2)]
        for i in range(2):
            seam = [sys.executable, "-I", "-B", os.path.abspath(__file__), "guard",
                    self.bound_dig[i], modes[i] or "ok"]
            self.recs.append(C._launch_observed(self.lplan(i), self.pr, self.expiry,
                                                _guardian=seam))
        for a, _ in self.socks:
            a.setblocking(False)
        self.idents = self.pinned()

    def pinned(self):
        return [C._ident(fd) for a, b in self.socks for fd in (a.fileno(), b.fileno())]

    def challenge(self, i, tag):
        """Fresh nonce, exact identity echo, bounded; False is final."""
        if not self.quiet() or not self.exchange(i):
            self.poisoned = True
            return False
        self.challenges.append((tag, i))
        return True

    def exchange(self, i):
        s = self.socks[i][0]
        nonce = os.urandom(NONCE)
        want = b"A" + nonce + self.bound_dig[i].encode("ascii")
        # Absolute deadline fixed before the challenge is sent; a complete reply
        # read at or after it is refused (equality included), however delayed.
        until = min(self.op, time.monotonic() + CHALLENGE)
        try:
            if os.write(s.fileno(), b"C" + nonce) != 1 + NONCE:
                return False
            buf = b""
            while len(buf) < len(want):
                left = until - time.monotonic()
                if left <= 0 or not select.select([s], [], [], left)[0]:
                    return False
                b = os.read(s.fileno(), len(want) - len(buf))
                if not b:
                    return False
                buf += b
                if time.monotonic() >= until:
                    return False  # veto after read
            if buf != want or not self.quiet():
                return False
            return time.monotonic() < until  # veto after quiet
        except OSError:
            return False

    def quiet(self):
        """No I/O: live original owners, pinned descriptors, current pins, deadline."""
        try:
            ok = (not self.poisoned and len(self.recs) == 2
                  and all(r.proc.poll() is None for r in self.recs)
                  and self.pinned() == self.idents
                  and not select.select([self.pr, *(a for a, _ in self.socks)], [], [], 0)[0]
                  and [self.digest(i) for i in range(2)] == self.bound_dig
                  and time.monotonic() < self.op)
        except OSError:
            ok = False
        if not ok:
            self.poisoned = True  # sticky
        return ok

    def custody(self):
        self.custody_n += 1
        return self.quiet()

    def run_pair(self, after_stop=None):
        test = self

        def stop(ch, i, line):
            if not all(test.challenge(j, "pre-stop") for j in range(2)):
                test.poisoned = True
                raise ip.ProbeError("guardian challenge")
            r = REAL_STOP(ch, i, line)
            test.order.append(i)
            if after_stop is not None:
                after_stop(i)
            if not all(test.challenge(j, "post-stop") for j in range(2)):
                test.poisoned = True
                raise ip.ProbeError("guardian challenge")
            return r

        def fn(t, plan, rdevs, digest, eps, custody, ib, _l, _o, _s, _deadline, clock):
            if abs(clock() - time.monotonic()) > 0.5:
                raise ip.ProbeError("clock")
            return it.observe_terminal_channels(t, plan, rdevs, digest, self.inv, eps, custody,
                                                lambda: self.watch, ib, self.op, clock)
        with patch.object(it, "_popen", self.popen), patch.object(it, "ENABLED", True), \
                patch.object(it.Channels, "stop", stop):
            return tis_ssh.run_terminal(self, fn=fn, custody=self.custody)

    def ready(self):
        return all(self.challenge(i, "ready") for i in range(2))

    def finish(self):
        """Orderly end once each, then both receipts and original waits."""
        self.assertEqual(self.ends, 0)
        self.assertEqual(self.order, [0, 1])
        self.assertTrue(all(self.challenge(i, "after") for i in range(2)))
        for i in range(2):
            self.assertEqual(os.write(self.socks[i][0].fileno(), b"END"), 3)
            self.ends += 1
        out = [rec.consume() for rec in self.recs]
        for rec in self.recs:
            left = self.expiry - time.monotonic()
            self.assertGreater(left, 0)
            out.append(rec.proc.wait(timeout=left))
        self.assertLess(time.monotonic(), self.expiry)
        return out

    def refused(self, spawned):
        self.assertTrue(self.poisoned or self.t._poisoned)
        self.assertEqual(len(self.tprocs), spawned)
        self.assertEqual(self.ends, 0)
        self.revoke()
        self.assertTrue(all(p.poll() is not None for p in self.tprocs + self.children))

    # ------------------------------------------------------------- positive
    def test_paired_ready_ordered_stop_two_receipts(self):
        self.start_pair()
        self.assertTrue(self.ready())
        self.assertIsNone(self.run_pair())
        self.assertTrue(self.t._poisoned)  # terminal success still poisons the trial
        self.assertEqual(self.attempts, list(range(14)))
        self.assertEqual(self.order, [0, 1])
        self.assertEqual(self.targvs, [ssh.terminal_argv(e) for e in tis_ssh.EP])
        self.assertGreater(self.custody_n, 0)
        got = self.finish()
        self.assertEqual(got, [C.Disposal(True, "disposed")] * 2 + [-9, -9])
        self.assertEqual(self.ends, 2)
        self.assertEqual([r.consume() for r in self.recs], [C.Disposal(False, "consumed")] * 2)

    # ------------------------------------------------------------- negative
    def test_crossed_identity_prevents_work(self):
        self.start_pair(("", "cross"))
        self.assertFalse(self.ready())
        self.refused(0)

    def test_guardian_death_before_ready_prevents_work(self):
        self.start_pair(("die", ""))
        self.assertFalse(self.ready())
        self.refused(0)

    def test_lost_response_after_first_stop_prevents_second(self):
        self.start_pair(("", "mute3"))
        self.assertTrue(self.ready())
        with self.assertRaises(ip.ProbeError):
            self.run_pair()
        self.assertEqual(self.order, [0])
        self.refused(2)

    def test_changed_pins_after_first_stop_prevents_second(self):
        self.start_pair()
        self.assertTrue(self.ready())

        def change(i):
            self.pin_over[1] = {"vg": "other"}
        with self.assertRaises(ip.ProbeError):
            self.run_pair(after_stop=change)
        self.assertEqual(self.order, [0])
        self.refused(2)

    def test_substituted_channel_fails_closed(self):
        self.start_pair()
        self.assertTrue(self.ready())
        a, b = socket.socketpair()
        os.dup2(a.fileno(), self.socks[1][0].fileno())
        a.close()
        b.close()
        with self.assertRaises(ip.ProbeError):
            self.run_pair()
        self.assertEqual(self.order, [])
        self.refused(0)

    def test_owner_exit_prevents_terminal_work(self):
        self.start_pair()
        self.assertTrue(self.ready())
        owner = self.recs[1].proc
        owner.kill()
        owner.wait(timeout=CHALLENGE)
        with self.assertRaises(ip.ProbeError):
            self.run_pair()
        self.refused(0)

    def test_withheld_final_proof_never_clean(self):
        self.start_pair(("", "withhold"))
        self.assertTrue(self.ready())
        self.assertIsNone(self.run_pair())
        self.assertEqual(self.order, [0, 1])
        got = self.finish()
        self.assertEqual(got[0], C.Disposal(True, "disposed"))
        self.assertFalse(got[1].disposed)
        self.assertNotEqual(got[:2], [C.Disposal(True, "disposed")] * 2)


for name in tis_ssh._HELPERS:
    setattr(Pair, name, getattr(tit.TerminalChannel, name))


EP_PORT = [tis_ssh.EP[0][0], tis_ssh.EP[1][0]]

if __name__ == "__main__":
    unittest.main()
