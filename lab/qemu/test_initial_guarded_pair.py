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

Issue 12 ordered manifest: before either launch the controller builds one
immutable ordered two-node manifest (canonical QEMU UUID as vm_id, host, MAC,
QMP port, directory and file paths, fstat (device, inode) of directory,
overlay, data, seed and base, base digest; never fd numbers or credentials),
joined to the exact terminal pins and validated with initial_terminal.derive.
Each session recomputes its own local part from its observer plan and fresh
fstats and answers sha256 over (nonce, ordinal, local, manifest digest); the
controller verifies it for this node. Limitations: the session cannot observe
guest boot over QMP (boot is bound only via the terminal channel pins); no
real boot authority, no simultaneous-stall proof, no copy proof.
"""

import dataclasses
import fcntl
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import uuid as uuidlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
THIS = os.path.abspath(__file__)

NONCE = 16
UUID8 = "7a1d2c3b-4e5f-4a6b-9c8d-1e2f3a4b5c6d"
MAC8 = "52:54:00:12:34:57"
MAX_ENC = 16384
STAT_FDS = ("dir_fd", "vm_fd", "data_fd", "seed_fd", "base_fd")


def encode(doc):
    """The single shared immutable encoding: bounded canonical ASCII JSON."""
    b = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                   allow_nan=False).encode("ascii")
    if len(b) > MAX_ENC or any(c < 0x20 or c > 0x7e for c in b):
        raise ValueError("encoding")
    return b


def local_of(p):
    """One node's local part from a plan dict and the actual fstats of its
    descriptors. Descriptor numbers themselves are never included."""
    import initial_launch as L
    st = [os.fstat(p[k]) for k in STAT_FDS]
    return {"vm_id": p["uuid"], "host": p["host"], "mac": p["mac"], "qmp_port": int(p["port"]),
            "directory": p["directory"],
            "files": [os.path.join(p["directory"], n) for n in L.FILES],
            "base_path": p["base_path"], "base_sha512": p["base_sha512"],
            "stat": [[s.st_dev, s.st_ino] for s in st]}


def proof(nonce, node, local, mdig):
    return hashlib.sha256(b"issue12-pair-v1\0" + nonce + bytes([node]) + encode(local)
                          + mdig.encode("ascii")).hexdigest().encode("ascii")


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
    mode, man, cfg_json = args[0], bytes.fromhex(args[1]), args[-1]
    rows = json.loads(man.decode("ascii"))["nodes"]
    mdig = hashlib.sha256(man).hexdigest()
    cfg = json.loads(cfg_json)
    p = cfg["plan"]

    def mine():
        """Own ordinal and local part, computed only from the guardian plan
        and fresh fstats; exactly one manifest row must match."""
        try:
            loc = local_of(p)
        except (OSError, KeyError, ValueError):
            raise q._Stop("protocol") from None
        hit = [k for k, r in enumerate(rows) if r["local"] == loc]
        if len(hit) != 1 or rows[hit[0]]["ordinal"] != hit[0]:
            raise q._Stop("protocol")
        return hit[0], loc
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
        mine()  # after the exact handshake, before any challenge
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
            node, loc = mine()  # after each fresh listener and file check
            state["n"] += 1
            sent = nonce
            if mode == "lost3" and state["n"] == 3:
                raise q._Stop("protocol")
            if mode == "eof1" and state["n"] == 1:
                import socket
                s = socket.socket(fileno=os.dup(ctl))
                os.write(ctl, b"A")
                s.shutdown(socket.SHUT_WR)
                s.close()
                raise q._Stop("protocol")
            if mode == "slow1" and state["n"] == 1:
                time.sleep(2.4)  # beyond the controller's CHALLENGE bound
            if mode == "stale3" and state["n"] == 3:
                sent = state["last"]
            state["last"] = nonce
            if mode == "cross":  # substituted local plan under the same parent digest
                node = 1 - node
                loc = rows[node]["local"]
            msg = b"A" + sent + proof(sent, node, loc, mdig)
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
import test_initial_ssh as tis_ssh  # noqa: E402
import initial_terminal as it  # noqa: E402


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
        super().setUp()
        self.stops = []
        # Coherent fixture: the launch hosts are the terminal's ordered hosts.
        self.hosts = tuple(self.terminal_pins(i)["host"] for i in range(2))
        self.lplans = self.good_plans()
        self.assertNotEqual(self.lplans[0].port, self.lplans[1].port)

    def good_plans(self):
        return [self.fx[0].plan(host=self.hosts[0]),
                self.fx[1].plan(host=self.hosts[1], uuid=UUID8, mac=MAC8)]

    def _ctl(self):
        """Controller-held pins: original endpoint pair, approved boots, made
        identities, terminal plan, inventory digest."""
        return encode({"eps": [list(e) for e in tis_ssh.EP],
                       "boot": [self.bound[i][6] for i in range(2)],
                       "made": repr(self.t._made), "plan": self.plan, "inv": self.inv})

    def manifest(self):
        """The ordered two-node manifest; ValueError on any incoherence."""
        if self._ctl() != self.ctl_pin:
            raise ValueError("controller pins")
        tps = [self.terminal_pins(i) for i in range(2)]
        locs = [local_of(dataclasses.asdict(p)) for p in self.lplans]
        hosts = tuple(loc["host"] for loc in locs)
        nodes = []
        for i, (loc, tp) in enumerate(zip(locs, tps)):
            v = loc["vm_id"]
            if type(v) is not str or str(uuidlib.UUID(v)) != v:
                raise ValueError("uuid")
            try:
                it.derive(i, tp)
            except ip.ProbeError:
                raise ValueError("terminal pins") from None
            if ((tp["run"], tp["plan"], tp["sha256"]) != (self.t.run, self.plan, self.inv)
                    or (tp["left"], tp["right"]) != hosts or tp["host"] != hosts[i]
                    or tp["port"] != tis_ssh.EP[i][0] or tp["boot"] != self.bound[i][6]
                    or tp["vm"] != self.t._made[i][0]):
                raise ValueError("terminal join")
            nodes.append({"ordinal": i, "local": loc,
                          "terminal": {k: tp[k] for k in ("vm", "host", "port", "boot")}})
        for k in ("vm_id", "host", "mac", "qmp_port", "directory", "base_sha512"):
            if k != "base_sha512" and locs[0][k] == locs[1][k]:
                raise ValueError("duplicate " + k)
        if set(locs[0]["files"]) & set(locs[1]["files"]):
            raise ValueError("duplicate path")
        own = [tuple(s) for loc in locs for s in loc["stat"][:4]]
        if len(set(own)) != 8:
            raise ValueError("duplicate inode")
        bases = [tuple(loc["stat"][4]) for loc in locs]
        for p in self.lplans:  # base is only ever read-only
            if fcntl.fcntl(p.base_fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
                raise ValueError("base access")
        if set(bases) & set(own):
            raise ValueError("base aliases a writable file")
        same = [locs[0][k] == locs[1][k] for k in ("base_path", "base_sha512")]
        if (bases[0] == bases[1]) != all(same) or (bases[0] != bases[1] and same[0]):
            raise ValueError("base sharing")
        return {"v": 1, "run": self.t.run, "plan": self.plan, "inv": self.inv,
                "ctl": self.ctl_pin.decode("ascii"), "nodes": nodes}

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
        """Fresh manifest digest, recomputed on every quiet(); '' if incoherent."""
        try:
            return hashlib.sha256(encode(self.manifest())).hexdigest()
        except Exception:
            return ""

    def start_pair(self, modes=("", "")):
        # Refuse before any launch on any incoherence (raises).
        self.ctl_pin = self._ctl()
        self.man = encode(self.manifest())
        self.mdig = hashlib.sha256(self.man).hexdigest()
        self.bound_dig = [self.mdig, self.mdig]
        for i in range(2):
            seam = [sys.executable, "-I", "-B", THIS, "guard", self.man.hex(),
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

    def exchange(self, i):
        """As Pair.exchange (one-shot, bounded, veto after read and quiet), but
        the reply must be this node's session-side proof for this nonce."""
        s = self.socks[i][0]
        nonce = tip.os.urandom(NONCE)
        try:
            loc = json.loads(self.man.decode("ascii"))["nodes"][i]["local"]
            want = b"A" + nonce + proof(nonce, i, loc, self.mdig)
        except Exception:
            return False
        until = min(self.op, tip.time.monotonic() + tip.CHALLENGE)
        try:
            if tip.os.write(s.fileno(), b"C" + nonce) != 1 + NONCE:
                return False
            buf = b""
            while len(buf) < len(want):
                left = until - tip.time.monotonic()
                if left <= 0 or not tip.select.select([s], [], [], left)[0]:
                    return False
                b = tip.os.read(s.fileno(), len(want) - len(buf))
                if not b:
                    return False
                buf += b
                if tip.time.monotonic() >= until:
                    return False
            if buf != want or not self.quiet():
                return False
            return tip.time.monotonic() < until
        except OSError:
            return False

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

    # ------------------------------------------- issue 12 ordered manifest
    def _refuse_before_launch(self, plans=None, over=None):
        self.lplans = plans if plans is not None else self.good_plans()
        self.pin_over = over or {}
        with self._no_spawn():
            with self.assertRaises(ValueError):
                self.start_pair()
        self.assertEqual(self.recs, [])

    def test_reversed_plans_refused_before_launch(self):
        self._refuse_before_launch(self.good_plans()[::-1])

    def test_crossed_fields_refused_before_launch(self):
        f0, f1, h = self.fx[0], self.fx[1], self.hosts
        p0 = self.good_plans()[0]
        other_boot = self.bound[1][6]
        cases = {
            "host": [f0.plan(host=h[1]), f1.plan(host=h[0], uuid=UUID8, mac=MAC8)],
            "dup-host": [p0, f1.plan(host=h[0], uuid=UUID8, mac=MAC8)],
            "dup-uuid": [p0, f1.plan(host=h[1], mac=MAC8)],
            "uuid-case": [p0, f1.plan(host=h[1], uuid=UUID8.upper(), mac=MAC8)],
            "dup-mac": [p0, f1.plan(host=h[1], uuid=UUID8)],
            "port": [p0, f1.plan(host=h[1], uuid=UUID8, mac=MAC8, port=p0.port)],
            "path": [p0, f1.plan(host=h[1], uuid=UUID8, mac=MAC8, directory=f0.dir)],
            "inode": [p0, f1.plan(host=h[1], uuid=UUID8, mac=MAC8, vm_fd=f0.fds[0])],
            "base": [p0, f1.plan(host=h[1], uuid=UUID8, mac=MAC8, base_fd=f0.fds[3])],
        }
        for name, plans in cases.items():
            with self.subTest(name):
                self._refuse_before_launch(plans)
        for name, over in {"endpoint": {1: {"port": tis_ssh.EP[0][0]}},
                           "boot": {0: {"boot": other_boot}},
                           "terminal-host": {0: {"host": h[1]}}}.items():
            with self.subTest(name):
                self._refuse_before_launch(over=over)

    def test_substituted_plan_after_ready_refused(self):
        self.start_pair()
        self.assertTrue(self.ready())
        self.lplans[1] = self.fx[1].plan(host=self.hosts[1], uuid=UUID8, mac=MAC8,
                                         port=self.lplans[1].port + 1)
        self.assertFalse(self.challenge(0, "pre-stop"))
        self.assertFalse(self.quiet())  # sticky
        self.lplans = self.good_plans()
        self.assertFalse(self.quiet())  # still sticky after restoring
        self.refused(0)

    def test_session_eof_before_ready(self):
        self.start_pair(("eof1", ""))
        self.assertFalse(self.ready())
        self.refused(0)

    def test_session_late_reply_before_ready(self):
        self.start_pair(("", "slow1"))
        self.assertFalse(self.ready())
        self.assertFalse(self.quiet())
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
