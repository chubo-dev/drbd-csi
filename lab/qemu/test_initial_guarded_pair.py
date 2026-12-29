"""Disabled issue-12 paired Stop rehearsal with the real guardian
(initial_guardian.run_guarded) and the real QMP _Session, using only inert
Python peers.

Run: python3 -m unittest lab/qemu/test_initial_guarded_pair.py. Each guardian
is this file re-run with `python -I -B` (`guard`); its fixed QEMU is replaced
by a loopback-only Python QMP peer (`peer`) and its session program is this
file (`session`), which performs the real _Session.handshake and then answers
challenges over a private control socket. File and listener pins are
SYNTHETIC (lsof/file listings fabricated from the observer fds). This is
rehearsal evidence only: no simultaneous-stall proof, no independent VM
identity, no live custody and no full copy proof.
"""

import dataclasses
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
THIS = os.path.abspath(__file__)

NONCE = 16
UUID8 = "7a1d2c3b-4e5f-4a6b-9c8d-1e2f3a4b5c6d"
MAC8 = "52:54:00:12:34:57"


def _peer_argv(host, uuid, port):
    return [sys.executable, "-I", "-B", THIS, "peer", host, uuid, str(int(port))]


def guard(args):
    """Real guardian child with test seams; never calls real QEMU."""
    import initial_containment as C
    import initial_guardian as g
    digest, mode, cfg_json = args[0], args[1], args[2]
    cfg = json.loads(cfg_json)
    g.CAUSES = g.CAUSES | {"orderly"}
    orig = g.run_guarded
    plan_doc = cfg["plan"]

    def fake(argv, **kw):
        return subprocess.Popen(_peer_argv(plan_doc["host"], plan_doc["uuid"],
                                           plan_doc["port"]), **kw)

    prefix = [sys.executable, "-I", "-B", THIS, "session", mode, digest]

    def wrapped(plan, parent_fd, deadline):
        res = orig(plan, parent_fd, deadline, _popen=fake, _session=prefix,
                   _control_fd=cfg["control_fd"])
        if mode == "withhold":
            raise ValueError("withheld proof")
        if not (res.historical_handshake is True and res.cause == "orderly"):
            raise ValueError("not an orderly guarded end")
        return res
    g.run_guarded = wrapped
    sys.exit(C._guardian_main(cfg_json))


def peer(args):
    signal.alarm(16)
    import test_initial_launch as tl
    tl.HOST, tl.UUID = args[0], args[1]
    tl.peer("ok", args[2])


def session(args):
    import initial_guardian as g
    import initial_qmp as q
    mode, digest, cfg_json = args[0], args[1].encode("ascii"), args[-1]
    cfg = json.loads(cfg_json)
    p = cfg["plan"]
    obs = [p["vm_fd"], p["data_fd"], p["seed_fd"], p["base_fd"]]
    ctl = cfg["control"]
    state = {"watching": False, "n": 0, "last": None}

    def lsof(pid, _run=None):
        return b"p%d\nf9\nn127.0.0.1:%d\n" % (pid, int(p["port"]))

    def files(pid, paths, _run=None):
        out = b"p%d\n" % pid
        for i, (fd, a) in enumerate(zip(obs, (b"u", b"u", b"r", b"r"))):
            st = os.fstat(fd)
            ino = st.st_ino + (1 if mode == "fmis" and state["watching"] else 0)
            out += b"f%d\na%s\ntREG\nD0x%x\ni%d\n" % (20 + i, a, st.st_dev, ino)
        return out

    def exact(self, n):
        buf = b""
        while len(buf) < n:
            rl, _ = self._wait([self.out, ctl], [])
            if self.out in rl or self.rbuf:
                raise q._Stop("protocol")
            if ctl not in rl:
                continue
            try:
                b = os.read(ctl, n - len(buf))
            except OSError:
                raise q._Stop("protocol") from None
            if not b:
                raise q._Stop("protocol")
            buf += b
        return buf

    def quiet_qmp(self):
        if self.rbuf or g._readable(self.out):
            raise q._Stop("protocol")

    def watch(self):
        state["watching"] = True
        os.set_blocking(ctl, False)
        while True:
            if self.rbuf:
                raise q._Stop("protocol")
            head = exact(self, 1)
            if head == b"E":
                if exact(self, 2) != b"ND":
                    raise q._Stop("protocol")
                self.check()
                quiet_qmp(self)
                if mode == "noend" or g._readable(ctl):
                    raise q._Stop("protocol")
                raise q._Stop("orderly")
            if head != b"C":
                raise q._Stop("protocol")
            nonce = exact(self, NONCE)
            self.check()
            quiet_qmp(self)
            if time.monotonic() >= self.deadline:
                raise q._Stop("protocol")
            state["n"] += 1
            sent = nonce
            if mode == "lost3" and state["n"] == 3:
                raise q._Stop("protocol")
            if mode == "stale3" and state["n"] == 3:
                sent = state["last"]
            state["last"] = nonce
            echo = b"0" * len(digest) if mode == "cross" else digest
            msg = b"A" + sent + echo
            try:
                if os.write(ctl, msg) != len(msg):
                    raise q._Stop("protocol")
            except OSError:
                raise q._Stop("protocol") from None
    q._Session.watch = watch
    g._session_main(cfg_json, _lsof=lsof, _files=files)


if __name__ == "__main__" and sys.argv[1:2] in (["guard"], ["peer"], ["session"]):
    {"guard": guard, "peer": peer, "session": session}[sys.argv[1]](sys.argv[2:])
    sys.exit(0)

from unittest.mock import patch  # noqa: E402

import initial_containment as C  # noqa: E402
import initial_guardian as G  # noqa: E402
import initial_launch as L  # noqa: E402
import initial_probe as ip  # noqa: E402
import test_initial_launch as tl  # noqa: E402
import test_initial_pair as tip  # noqa: E402


class GuardedPair(tip.Pair):
    # Inherited fake-guardian tests do not apply to the real guardian.
    test_paired_ready_ordered_stop_two_receipts = None
    test_crossed_identity_prevents_work = None
    test_guardian_death_before_ready_prevents_work = None
    test_lost_response_after_first_stop_prevents_second = None
    test_changed_pins_after_first_stop_prevents_second = None

    def setUp(self):
        self.fx = []
        for _ in range(2):
            fx = tl.Base("setUp")
            fx.setUp()
            self.addCleanup(fx.tearDown)
            self.fx.append(fx)
        self.lplans = [self.fx[0].plan(),
                       self.fx[1].plan(host="csi8", uuid=UUID8, mac=MAC8)]
        super().setUp()
        self.stops = []
        self.assertNotEqual(self.lplans[0].port, self.lplans[1].port)

    def revoke(self):
        """Revoke both originals even if one consume/wait fails."""
        if self.pw is not None:
            os.close(self.pw)
            self.pw = None
        recs, self.recs, err = self.recs, [], None
        for rec in recs:
            try:
                if rec._reader is not None:
                    rec.consume()
                rec.proc.wait(timeout=max(0.1, self.expiry - time.monotonic() + 1))
            except Exception as e:
                err = err or e
        if err is not None:
            raise err

    def digest(self, i):
        doc = {"node": i, "lplan": dataclasses.asdict(self.lplans[i]), "plan": self.plan,
               "pins": self.terminal_pins(i)}
        return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":"))
                              .encode("ascii")).hexdigest()

    def start_pair(self, modes=("", "")):
        self.bound_dig = [self.digest(i) for i in range(2)]
        for i in range(2):
            seam = [sys.executable, "-I", "-B", THIS, "guard", self.bound_dig[i],
                    modes[i] or "ok"]
            b = self.socks[i][1]
            self.recs.append(C._launch_observed(self.lplans[i], self.pr, self.expiry,
                                                _guardian=seam, _control_fd=b.fileno()))
            b.close()  # controller drops its copy after each launch
        for a, _ in self.socks:
            a.setblocking(False)
        self.idents = self.pinned()

    def pinned(self):
        return [C._ident(a.fileno()) for a, _ in self.socks]

    def run_pair(self, after_stop=None):
        real = tip.REAL_STOP

        def counted(ch, i, line):
            self.stops.append((i, len(self.attempts)))
            return real(ch, i, line)
        with patch.object(tip, "REAL_STOP", counted):
            return super().run_pair(after_stop)

    # ------------------------------------------------------------- positive
    def test_guarded_ready_ordered_stop_two_receipts(self):
        self.start_pair()
        self.assertTrue(self.ready())
        self.assertIsNone(self.run_pair())
        self.assertTrue(self.t._poisoned)
        self.assertEqual(self.attempts, list(range(14)))
        self.assertEqual(self.order, [0, 1])
        self.assertEqual([i for i, _ in self.stops], [0, 1])
        self.assertEqual(self.stops, [(0, 14), (1, 14)])
        self.assertGreater(self.custody_n, 0)
        got = self.finish()
        self.assertEqual(got, [C.Disposal(True, "disposed")] * 2 + [-9, -9])
        self.assertEqual(self.ends, 2)
        self.assertEqual([r.consume() for r in self.recs], [C.Disposal(False, "consumed")] * 2)

    # ------------------------------------------------------------- negative
    def test_crossed_identity_before_ready(self):
        self.start_pair(("", "cross"))
        self.assertFalse(self.ready())
        self.refused(0)

    def test_stale_nonce_after_first_stop_prevents_second(self):
        self.start_pair(("", "stale3"))
        self.assertTrue(self.ready())
        with self.assertRaises(ip.ProbeError):
            self.run_pair()
        self.assertEqual(self.order, [0])
        self.assertEqual([i for i, _ in self.stops], [0])
        self.refused(2)

    def test_lost_control_after_first_stop_prevents_second(self):
        self.start_pair(("lost3", ""))
        self.assertTrue(self.ready())
        with self.assertRaises(ip.ProbeError):
            self.run_pair()
        self.assertEqual(self.stops, [(0, 14)])
        self.refused(2)

    def test_missing_orderly_end_has_no_clean_receipt(self):
        self.start_pair(("", "noend"))
        self.assertTrue(self.ready())
        self.assertIsNone(self.run_pair())
        self.assertTrue(all(self.challenge(i, "after") for i in range(2)))
        for i in range(2):
            self.assertEqual(os.write(self.socks[i][0].fileno(), b"END"), 3)
        out = [rec.consume() for rec in self.recs]
        self.assertEqual(out[0], C.Disposal(True, "disposed"))
        self.assertFalse(out[1].disposed)
        self.revoke()

    def test_fresh_file_mismatch_after_handshake(self):
        self.start_pair(("fmis", ""))
        self.assertFalse(self.ready())
        self.refused(0)

    # ------------------------------------------- delayed challenge (fake clock)
    def _late_at(self, target):
        """Run the pair with exchange number `target` (0-based, within
        run_pair) seeing its clock jump to exactly its challenge deadline once
        the complete reply has been read, while the operation stays valid.
        Run_pair exchanges: 0,1 pre-Stop0; 2,3 post-Stop0; 4,5 pre-Stop1;
        6,7 post-Stop1."""
        real_exchange, real_time, real_os = self.exchange, tip.time, tip.os
        n, hits = [0], []

        def exchange(i):
            k, n[0] = n[0], n[0] + 1
            if k != target:
                return real_exchange(i)
            want = 1 + NONCE + len(self.bound_dig[i])
            st = {"t0": None, "got": 0}

            class Clock:
                def __getattr__(self, name):
                    return getattr(real_time, name)

                def monotonic(self):
                    if st["t0"] is None:
                        st["t0"] = real_time.monotonic()
                        self.until = min(test.op, st["t0"] + tip.CHALLENGE)
                        test.assertLess(self.until, test.op)
                    return self.until if st["got"] >= want else st["t0"]

            class Os:
                def __getattr__(self, name):
                    return getattr(real_os, name)

                def read(self, fd, size):
                    b = real_os.read(fd, size)
                    st["got"] += len(b)
                    return b
            with patch.object(tip, "time", Clock()), patch.object(tip, "os", Os()):
                ok = real_exchange(i)
            hits.append((i, ok, st["got"] >= want))
            return ok
        test = self
        self.start_pair()
        self.assertTrue(self.ready())
        with patch.object(self, "exchange", exchange):
            with self.assertRaises(ip.ProbeError):
                self.run_pair()
        self.assertEqual(len(hits), 1)
        self.assertFalse(hits[0][1])   # vetoed ...
        self.assertTrue(hits[0][2])    # ... although the full echo arrived
        self.assertTrue(self.poisoned)
        self.assertFalse(self.quiet())  # sticky
        return hits[0][0]

    def test_late_challenge_before_second_stop_participant0(self):
        self.assertEqual(self._late_at(4), 0)
        self.assertEqual(self.order, [0])
        self.assertEqual([i for i, _ in self.stops], [0])
        self.refused(2)

    def test_late_challenge_before_second_stop_participant1(self):
        self.assertEqual(self._late_at(5), 1)
        self.assertEqual(self.order, [0])
        self.assertEqual([i for i, _ in self.stops], [0])
        self.refused(2)

    def test_late_challenge_after_second_stop_participant0(self):
        self.assertEqual(self._late_at(6), 0)
        self.assertEqual(self.order, [0, 1])  # both happened, no success
        self.assertEqual([i for i, _ in self.stops], [0, 1])
        self.refused(2)

    def test_late_challenge_after_second_stop_participant1(self):
        self.assertEqual(self._late_at(7), 1)
        self.assertEqual(self.order, [0, 1])
        self.assertEqual([i for i, _ in self.stops], [0, 1])
        self.refused(2)

    # --------------------------------------------- seam rejection before spawn
    def _no_spawn(self):
        return patch.object(C.subprocess, "Popen",
                            side_effect=AssertionError("spawned"))

    def test_empty_guardian_seam_rejected_without_control(self):
        with self._no_spawn():
            for seam in ([], ()):
                with self.assertRaises(L.LaunchError):
                    C._launch_observed(self.lplans[0], self.pr, self.expiry, _guardian=seam)

    def test_bad_control_seams_rejected_before_spawn(self):
        seam = [sys.executable, "-c", "pass"]
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        cases = [dict(_control_fd=self.socks[0][1].fileno()),  # control without guardian
                 dict(_guardian=seam, _control_fd=2),            # fd < 3
                 dict(_guardian=seam, _control_fd=self.lplans[0].vm_fd),  # colliding
                 dict(_guardian=seam, _control_fd=r)]            # not a socket
        with self._no_spawn():
            for kw in cases:
                with self.subTest(kw=kw), self.assertRaises(L.LaunchError):
                    C._launch_observed(self.lplans[0], self.pr, self.expiry, **kw)

    def test_empty_session_seam_rejected_before_spawn(self):
        def popen(*a, **k):
            raise AssertionError("spawned")
        for seam in ([], ()):
            with self.assertRaises(L.LaunchError):
                G.run_guarded(self.lplans[0], self.pr, self.expiry, _popen=popen,
                              _bind=lambda p: True, _session=seam)
