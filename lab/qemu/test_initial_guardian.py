"""Tests for initial_guardian.py. No real QEMU or lsof: the injected Popen runs
the fake QMP peer from test_initial_launch, and the session subprocess is this
file in "session" mode with harmless fixed pin outputs or a fixed fault.
Run: python3 -m unittest test_initial_guardian"""

import fcntl
import json
import os
import signal
import stat
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
THIS = os.path.abspath(__file__)
sys.path.insert(0, HERE)

import initial_disks as D  # noqa: E402
import initial_guardian as G  # noqa: E402
import initial_launch as L  # noqa: E402
import initial_qmp  # noqa: E402
from test_initial_launch import Base  # noqa: E402


def session(mode, cfg, extra=()):
    c = json.loads(cfg)
    p = c["plan"]
    fds = [p["vm_fd"], p["data_fd"], p["seed_fd"], p["base_fd"]]

    def helper(out, _run, hang):
        # A harmless fake direct helper run through the session's custody
        # runner (real Popen, never lsof).
        # Every pin check launches two processes. Repeated interpreter
        # startup can exhaust the handshake budget before the injected
        # fault. Keep real child waits and the original time limits.
        argv = ([sys.executable, "-I", "-c", "import time; time.sleep(60)"] if hang
                else ["/usr/bin/printf", "%s", out.decode("ascii")])
        if _run is None:
            return out
        r, o, e = _run(argv, {}, 0.5 if hang else 5.0)
        return o if r == 0 and not e else None

    def lsof(pid, _run=None):
        return helper(b"p%d\nf9\nn127.0.0.1:%d\n" % (pid, p["port"]), _run,
                      mode == "hang-lsof")

    def files(pid, paths, _run=None):
        if mode == "stall":
            time.sleep(60)
        out = b"p%d\n" % pid
        for i, (fd, a) in enumerate(zip(fds, (b"u", b"u", b"r", b"r"))):
            st = os.fstat(fd)
            out += b"f%d\na%s\ntREG\nD0x%x\ni%d\n" % (20 + i, a, st.st_dev, st.st_ino)
        return helper(out, _run, mode == "hang-files")

    def failing_popen(*a, **kw):
        raise OSError("injected helper spawn failure")

    if mode == "zero-no-proof":
        os.write(c["status"], b"identity\nstop:deadline\n")
        os._exit(0)
    if mode == "proof-garbage":
        os.write(c["status"], b"stop:deadline\nclean\njunk\n")
        os._exit(0)
    if mode == "proof-nonzero":
        os.write(c["status"], b"stop:deadline\nclean\n")
        os._exit(5)
    if mode == "proof-no-eof":
        os.write(c["status"], b"stop:deadline\nclean\n")
        time.sleep(60)

    if mode == "fdprobe":
        # Report every inherited descriptor's access mode and identity.
        seen = {}
        for fd in range(256):
            try:
                fl = fcntl.fcntl(fd, fcntl.F_GETFL)
                st = os.fstat(fd)
            except OSError:
                continue
            seen[fd] = [fl & os.O_ACCMODE, stat.S_ISREG(st.st_mode), st.st_dev, st.st_ino]
        with open(extra[0], "w") as f:
            json.dump({"seen": seen, "plan": p}, f)
        os._exit(0)
    if mode in ("ignore-term", "ignore-term-stall"):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        if mode == "ignore-term":
            time.sleep(60)
        mode = "stall"
    if mode == "die-before":
        os._exit(3)
    if mode == "bad-status":
        os.write(c["status"], b"identity\nbogus\n")
        time.sleep(60)
    if mode == "die-after":
        initial_qmp._Session.watch = lambda self: os._exit(4)
    if mode == "mismatch-after":
        def watch(self):
            raise initial_qmp._Stop("mismatch")
        initial_qmp._Session.watch = watch
    G._session_main(cfg, _lsof=lsof, _files=files,
                    _popen=failing_popen if mode == "spawn-fail" else subprocess.Popen)


def open_fds():
    out = set()
    for fd in range(256):
        try:
            os.fstat(fd)
            out.add(fd)
        except OSError:
            pass
    return out


class Guard(Base):
    def run_g(self, smode="ok", secs=3.0, bind=L.bind_free, popen=None, extra=()):
        self.started = time.monotonic()
        g = G.run_guarded(self.plan(), self.r, time.monotonic() + secs,
                          _popen=popen or self.popen, _bind=bind,
                          _session=[sys.executable, "-B", THIS, "session", smode] + list(extra))
        self.elapsed = time.monotonic() - self.started
        if g.procs:
            self.procs.extend(p for p in g.procs if p is not None)
        return g

    def assert_clean(self, g):
        self.assertTrue(g.reaped and g.reclaimed and g.disposed)
        self.assertIsNone(g.procs)
        self.assertIsNotNone(g.exit)
        self.assertTrue(all(p.returncode is not None for p in self.procs))
        self.assertTrue(L.bind_free(self.port))

    def assert_quarantine(self, g):
        # No positive proof that the session's direct helpers were reaped:
        # never reclaimed or disposed, handles kept, no post-spawn bind.
        self.assertFalse(g.reclaimed or g.disposed)
        self.assertIsNotNone(g.procs)

    def test_proven_clean_after_both_helpers_reaped(self):
        binds = []

        def bind(port):
            binds.append(port)
            return L.bind_free(port)
        g = self.run_g(secs=1.5, bind=bind)
        self.assertEqual(g.cause, "deadline")
        self.assertEqual(g.session_exit, 0)
        self.assertEqual(len(binds), 2)
        self.assert_clean(g)

    def test_unproven_sessions_quarantine_without_post_bind(self):
        for smode in ("zero-no-proof", "proof-garbage", "proof-nonzero", "proof-no-eof",
                      "spawn-fail", "hang-lsof", "hang-files"):
            with self.subTest(smode=smode):
                binds = []

                def bind(port):
                    binds.append(port)
                    return L.bind_free(port)
                with patch.object(initial_qmp, "REAP", 0.6):
                    g = self.run_g(smode, secs=2.5, bind=bind)
                self.assert_quarantine(g)
                self.assertEqual(len(binds), 1)  # pre-spawn probe only
                self.assertLess(self.elapsed, 2.5 + 0.6 + 1.0)

    def test_custody_seal_and_poison(self):
        ok = [sys.executable, "-I", "-c", "print('x')"]
        c = G._Custody()
        self.assertEqual(c.run(ok, {}, 5.0)[0], 0)
        self.assertEqual(c.outstanding, 0)
        self.assertIs(c.seal(), True)
        calls = []
        c._popen = lambda *a, **kw: calls.append(a)
        with self.assertRaises(RuntimeError):
            c.run(ok, {}, 5.0)
        self.assertEqual(calls, [])  # no spawn once sealed
        # Spawn failure: outstanding marked before Popen, proof poisoned.
        c = G._Custody(_popen=lambda *a, **kw: (_ for _ in ()).throw(OSError("x")))
        with self.assertRaises(OSError):
            c.run(ok, {}, 5.0)
        self.assertEqual(c.outstanding, 1)
        self.assertIs(c.seal(), False)
        # Timeout: bounded direct cleanup, still poisoned, no later spawn.
        c = G._Custody()
        with self.assertRaises(subprocess.TimeoutExpired):
            c.run([sys.executable, "-I", "-c", "import time; time.sleep(60)"], {}, 0.3)
        self.assertTrue(c.poisoned)
        self.assertIs(c.seal(), False)
        # Lost wait after communicate.
        c = G._Custody()

        def boom(self, timeout=None):
            raise OSError("lost wait")
        with patch.object(subprocess.Popen, "wait", boom):
            with self.assertRaises(OSError):
                c.run(ok, {}, 5.0)
        self.assertIs(c.seal(), False)
        # Non-Popen handle is ambiguous.
        c = G._Custody(_popen=lambda *a, **kw: object())
        with self.assertRaises(RuntimeError):
            c.run(ok, {}, 5.0)
        self.assertIs(c.seal(), False)

    def test_runner_reuses_fixed_argv_and_parsers(self):
        seen = []

        def run(argv, env, timeout):
            seen.append((argv, env, timeout))
            return 0, b"p5\nf3\nn127.0.0.1:9999\n", b""
        self.assertEqual(L.run_lsof(5, _run=run), b"p5\nf3\nn127.0.0.1:9999\n")
        self.assertEqual(seen[0][0][0], L.LSOF)
        self.assertEqual(seen[0][1], dict(L.ENV))
        self.assertEqual(seen[0][2], L.LSOF_TIMEOUT)
        self.assertIsNone(L.run_lsof(5, _run=lambda *a: (0, b"x", b"warn")))
        self.assertIsNone(D.run_files(5, ["/a"], _run=lambda *a: (1, b"", b"")))
        self.assertIsNone(D.run_files(5, ["/a"], _run=lambda *a: (0, b"x" * (D.LSOF_MAX + 1),
                                                                   b"")))

    def test_identity_then_deadline(self):
        before = open_fds()
        g = self.run_g()
        self.assertIs(g.historical_handshake, True)
        self.assertFalse(hasattr(g, "identity"))
        self.assertEqual(g.cause, "deadline")
        self.assert_clean(g)
        self.assertEqual(open_fds(), before)  # observer copies closed

    def test_identity_then_mismatch(self):
        g = self.run_g("mismatch-after")
        self.assertIs(g.historical_handshake, True)
        self.assertEqual(g.cause, "mismatch")
        self.assertLess(self.elapsed, 2.5)
        self.assert_clean(g)

    def test_session_sees_only_readonly_pins(self):
        out = os.path.join(self.bdir, "probe.json")
        orig = {}
        for fd in self.fds:
            st = os.fstat(fd)
            orig[fd] = (st.st_dev, st.st_ino)
        writable = [fd for fd in self.fds
                    if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY]
        self.assertTrue(writable)  # the fixture really holds writable originals
        g = self.run_g("fdprobe", extra=[out])
        self.assertEqual(g.cause, "session-lost")
        self.assert_quarantine(g)  # exit 0 without the CLEAN proof frame
        with open(out) as f:
            rep = json.load(f)
        os.unlink(out)
        seen = {int(k): v for k, v in rep["seen"].items()}
        p = rep["plan"]
        pins = [p["vm_fd"], p["data_fd"], p["seed_fd"], p["base_fd"]]
        for fd in writable:
            self.assertNotIn(fd, seen)
        self.assertNotIn(self.fds[3], pins)
        self.assertTrue(set(pins).isdisjoint(self.fds))
        self.assertEqual(p["dir_fd"], self.dfd)
        self.assertIn(self.dfd, seen)
        idents = set(orig.values())
        got = set()
        for fd in pins:
            acc, reg, dev, ino = seen[fd]
            self.assertEqual(acc, os.O_RDONLY)
            self.assertTrue(reg)
            got.add((dev, ino))
        self.assertEqual(got, idents)
        for fd, (acc, reg, dev, ino) in seen.items():
            if reg:  # every inherited regular file is a read-only pin
                self.assertIn(fd, pins)
                self.assertEqual(acc, os.O_RDONLY)
        # pins, dir, stdio, qemu stdin/stdout, parent, status: nothing else
        self.assertLessEqual(len(seen), 3 + 4 + 1 + 4)

    def test_observer_refuses_swap_symlink_mode_partial(self):
        plan = self.plan()
        before = open_fds()
        vm = os.path.join(self.dir, L.FILES[0])
        seed = os.path.join(self.dir, L.FILES[2])
        cases = []

        def swap():
            os.rename(vm, vm + ".old")
            with open(vm, "wb") as f:
                f.write(b"x")
            return lambda: os.replace(vm + ".old", vm)

        def link():
            os.rename(seed, seed + ".old")
            os.symlink(seed + ".old", seed)
            return lambda: (os.unlink(seed), os.replace(seed + ".old", seed))

        cases = [swap, link]
        for case in cases:
            undo = case()
            try:
                with self.assertRaises(L.LaunchError):
                    G._observer(plan)
            finally:
                undo()
            self.assertEqual(open_fds(), before)
        real_open = os.open
        calls = []

        def partial(*a, **kw):
            calls.append(a)
            if len(calls) == 3:
                raise OSError("injected")
            return real_open(*a, **kw)
        with patch.object(G.os, "open", partial):
            with self.assertRaises(L.LaunchError):
                G._observer(plan)
        self.assertEqual(len(calls), 3)
        self.assertEqual(open_fds(), before)
        real_fcntl = fcntl.fcntl
        with patch.object(G.fcntl, "fcntl",
                          lambda fd, op, *a: os.O_RDWR if op == fcntl.F_GETFL
                          else real_fcntl(fd, op, *a)):
            with self.assertRaises(L.LaunchError):
                G._observer(plan)
        self.assertEqual(open_fds(), before)
        obs = G._observer(plan)  # restored state is accepted
        try:
            self.assertEqual(L._opened(obs), L._opened(plan))
        finally:
            G._close_all((obs.vm_fd, obs.data_fd, obs.seed_fd, obs.base_fd))
        self.assertEqual(open_fds(), before)

    def test_observer_failure_refuses_before_spawn(self):
        before = open_fds()
        with patch.object(G, "_observer", side_effect=L.LaunchError("observer identity")):
            with self.assertRaises(L.LaunchError):
                self.run_g()
        self.assertEqual(self.calls, [])
        self.assertEqual(open_fds(), before)

    def test_session_dies_before_handshake(self):
        g = self.run_g("die-before")
        self.assertIs(g.historical_handshake, False)
        self.assertEqual(g.cause, "session-lost")
        self.assertEqual(g.session_exit, 3)
        self.assert_quarantine(g)

    def test_session_dies_after_handshake(self):
        g = self.run_g("die-after")
        self.assertIs(g.historical_handshake, True)
        self.assertEqual(g.cause, "session-lost")
        self.assertLess(self.elapsed, 2.5)
        self.assert_quarantine(g)

    def test_stalled_pins_past_deadline(self):
        g = self.run_g("stall", secs=1.5)
        self.assertIs(g.historical_handshake, False)
        self.assertEqual(g.cause, "deadline")
        self.assertLess(self.elapsed, 1.5 + 2 * initial_qmp.REAP)
        self.assert_quarantine(g)

    def test_malformed_status(self):
        g = self.run_g("bad-status")
        self.assertIs(g.historical_handshake, False)
        self.assertEqual(g.cause, "status")
        self.assert_quarantine(g)

    def test_controller_closed_across_spawn(self):
        def popen(args, **kw):
            p = self.popen(args, **kw)
            w, self.w = self.w, None
            os.close(w)
            return p
        g = self.run_g(popen=popen)
        self.assertEqual(g.cause, "parent-lost")
        self.assertIsNone(g.session_exit)
        self.assertIs(g.historical_handshake, False)
        self.assert_clean(g)

    def test_controller_closed_before_spawn(self):
        os.close(self.w)
        self.w = None
        with self.assertRaises(L.LaunchError):
            self.run_g()
        self.assertEqual(self.calls, [])

    def test_preflight_consumes_deadline(self):
        with patch.object(time, "monotonic", side_effect=[10.0, 11.0]):
            with self.assertRaisesRegex(L.LaunchError, "deadline"):
                G.run_guarded(self.plan(), self.r, 11.0, _popen=self.popen)
        self.assertEqual(self.calls, [])

    def test_deadline_expires_during_spawn(self):
        def slow(args, **kw):
            p = self.popen(args, **kw)
            time.sleep(0.25)
            return p
        g = self.run_g(secs=0.2, popen=slow)
        self.assertEqual(g.cause, "deadline")
        self.assertIsNone(g.session_exit)
        self.assertIs(g.historical_handshake, False)
        self.assert_clean(g)

    def test_bad_deadline_refused(self):
        with self.assertRaises(L.LaunchError):
            G.run_guarded(self.plan(), self.r, time.monotonic() + 999.0, _popen=self.popen)
        self.assertEqual(self.calls, [])

    def test_failed_reclaim(self):
        seq = [False, True]
        g = self.run_g(secs=1.5, bind=lambda port: seq.pop())
        self.assertTrue(g.reaped)
        self.assertFalse(g.reclaimed or g.disposed)
        self.assertIsNotNone(g.procs)

    def test_status_parser(self):
        ok = [(b"", (False, None)), (b"ident", (False, None)), (b"identity\n", (True, None)),
              (b"identity\nstop:pins\n", (True, "pins")), (b"stop:deadline\n", (False, "deadline"))]
        for buf, want in ok:
            self.assertEqual(G._status(buf), want)
        for buf in (b"stop:pins\nidentity\n", b"identity\nidentity\n", b"stop:nope\n",
                    b"stop:pins\nx", b"identity\njunk", b"invalid", b"x" * 65, b"identity\r\n", b"stop:\xff\n"):
            self.assertIsNone(G._status(buf))
        for buf in (b"stop:pins\nclean\n", b"identity\nstop:deadline\nclean\n"):
            self.assertIsNotNone(G._status(buf))
            self.assertTrue(G._proven(buf))
        self.assertEqual(G._status(b"stop:pins\ncl"), (False, "pins"))
        for buf in (b"stop:pins\n", b"identity\nstop:pins\ncl", b"clean\n",
                    b"identity\nclean\n", b"stop:pins\nclean\nx", b"stop:pins\nclean\nclean\n",
                    b"stop:pins\nstop:pins\nclean\n"):
            self.assertFalse(G._proven(buf))


class GuardIgnoreTerm(Guard):
    mode = "ignore-term"

    def test_term_resistant_peer_is_killed(self):
        # Replaces the old "uncertain after TERM" test: the resistant direct
        # child is now killed via its original Popen within the budget.
        with patch.object(initial_qmp, "REAP", 0.5):
            g = self.run_g("die-after")
        self.assertIs(g.historical_handshake, True)
        self.assertLess(self.elapsed, 3.0 + 0.5 + 1.0)
        self.assertEqual(g.exit, -signal.SIGKILL)
        self.assert_quarantine(g)  # session died without the CLEAN proof

    def test_both_resist_term_shared_budget(self):
        with patch.object(initial_qmp, "REAP", 0.6):
            g = self.run_g("ignore-term-stall", secs=1.0)
        self.assertEqual(g.cause, "deadline")
        self.assertEqual(g.session_exit, -signal.SIGKILL)
        self.assertIsNotNone(g.exit)
        self.assertEqual(len(self.calls), 1)  # no second QEMU spawn on expiry
        # One shared budget, not one per child.
        self.assertLess(self.elapsed, 1.0 + 0.6 + 0.5)
        self.assert_quarantine(g)  # stalled observer was killed: no proof

    def test_missing_reap_keeps_handles(self):
        with patch.object(initial_qmp, "REAP", 0.6), \
                patch.object(subprocess.Popen, "kill", lambda self: None):
            g = self.run_g("ignore-term-stall", secs=1.0)
        self.assertLess(self.elapsed, 1.0 + 0.6 + 0.5)
        self.assertFalse(g.reaped or g.reclaimed or g.disposed)
        self.assertIsNone(g.exit)
        self.assertIsNone(g.session_exit)
        self.assertIsNotNone(g.procs)
        self.assertTrue(all(p.returncode is None for p in g.procs))

    def test_failed_wait_is_uncertain(self):
        def boom(self, timeout=None):
            raise OSError("injected")
        with patch.object(initial_qmp, "REAP", 0.4), \
                patch.object(subprocess.Popen, "wait", boom), \
                patch.object(subprocess.Popen, "poll", lambda self: None):
            g = self.run_g("ignore-term-stall", secs=0.8)
        self.assertLess(self.elapsed, 0.8 + 0.4 + 0.5)
        self.assertFalse(g.reaped or g.reclaimed or g.disposed)
        self.assertIsNotNone(g.procs)
        self.assertTrue(all(p.returncode is None for p in g.procs))

    # Inherited success-shaped tests do not apply to a TERM-resistant peer.
    test_identity_then_deadline = test_session_dies_before_handshake = None
    test_session_dies_after_handshake = test_stalled_pins_past_deadline = None
    test_malformed_status = test_controller_closed_across_spawn = None
    test_failed_reclaim = test_deadline_expires_during_spawn = None
    test_identity_then_mismatch = test_session_sees_only_readonly_pins = None
    test_proven_clean_after_both_helpers_reaped = None
    test_unproven_sessions_quarantine_without_post_bind = None


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "session":
        session(sys.argv[2], sys.argv[-1], sys.argv[3:-1])
    else:
        unittest.main()
