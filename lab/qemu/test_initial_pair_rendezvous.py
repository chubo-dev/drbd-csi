"""Inert cross-process tests for initial_pair_rendezvous: the guardian runs
here, the original controller is a real subprocess running the real
_Experiment.run. No VM, ssh, disk, network service or live path."""

import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import initial_pair_rendezvous as R
import initial_qmp

_Stop = initial_qmp._Stop
HERE = os.path.dirname(os.path.abspath(__file__))
HOSTS = ("csi42", "csi43")
UUIDS = ("u0", "u1")
SCRIPT = ("import sys; sys.path.insert(0, %r); import test_initial_pair_rendezvous as T; "
          "T._child(*sys.argv[1:])" % HERE)


def _child(mode, directory, h0, u0, h1, u1, parent, deadline, sock, flag):
    parent, sock, deadline = int(parent), int(sock), float(deadline)
    pairs = ((h0, u0), (h1, u1))
    if mode.startswith("raw:"):
        os.write(sock, bytes.fromhex(mode[4:]))
        time.sleep(0.2)
        sys.exit(0)  # then EOF
    inert = lambda *a: None

    def blocked(run_id, dl, p):
        open(flag, "w").close()
        while True:  # indefinitely blocked, no descendants, ignores parent
            time.sleep(1)

    def crash(run_id, dl, p):
        os._exit(3)

    if mode == "fixture":
        import test_initial_pair_experiment as TE
        t = TE.ExperimentTest("factory")  # reuse inert fixture methods, not setUp
        t.d, t.events, t.spawned, t.h, t.obs = directory, [], [], None, None
        t.journal_at_factory, t.tweak = None, (lambda h, obs: None)
        try:
            R._run(directory, pairs, parent, deadline, sock,
                   t.factory, t.setup, t.inspect, t.create)
        finally:
            t.doCleanups()
        sys.exit(0)
    factory = {"block": blocked, "crash": crash}[mode]
    R._run(directory, pairs, parent, deadline, sock, factory, inert, inert, inert)


class RendezvousTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.d = os.path.join(tmp.name, "run")
        os.mkdir(self.d, 0o700)
        self.flag = os.path.join(tmp.name, "flag")
        self.pr, self.pw = os.pipe()
        self.addCleanup(os.close, self.pr)
        self.addCleanup(self._close_pw)
        self.procs = []

    def _close_pw(self):
        if self.pw is not None:
            os.close(self.pw)
            self.pw = None

    def start_for(self, mode, deadline, pairs=None):
        pairs = pairs or ((HOSTS[0], UUIDS[0]), (HOSTS[1], UUIDS[1]))

        def start(fd):
            p = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", SCRIPT, mode, self.d,
                 pairs[0][0], pairs[0][1], pairs[1][0], pairs[1][1],
                 str(self.pr), repr(deadline), str(fd), self.flag],
                pass_fds=(fd, self.pr), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.procs.append(p)
            return p
        return start

    def refused(self, mode, span=20.0, after=None):
        deadline = time.monotonic() + span
        with self.assertRaises(_Stop):
            if after is not None:
                t = threading.Timer(*after)
                t.start()
                self.addCleanup(t.cancel)
            R._supervise(self.d, ((HOSTS[0], UUIDS[0]), (HOSTS[1], UUIDS[1])),
                         self.pr, deadline, self.start_for(mode, deadline))
        self.assertLess(time.monotonic(), deadline)
        self.assertEqual(len(self.procs), 1)
        self.assertIsNotNone(self.procs[0].returncode)  # reaped
        return deadline

    def wait_flag(self, then):
        def go():
            for _ in range(200):
                if os.path.exists(self.flag):
                    return then()
                time.sleep(0.05)
        return go

    def test_parent_loss_during_blocked_factory_reaps(self):
        self.refused("block", after=(0.05, self.wait_flag(self._close_pw)))
        self.assertTrue(os.path.exists(self.flag))  # reached factory inside exp.run
        self.assertLess(self.procs[0].returncode, 0)  # killed, no cooperation

    def test_deadline_during_blocked_factory_reaps(self):
        self.refused("block", span=4.5)
        self.assertTrue(os.path.exists(self.flag))
        self.assertLess(self.procs[0].returncode, 0)

    def test_record_changed_during_wait(self):
        def swap():
            src = [n for n in os.listdir(self.d) if n.startswith("source-")][0]
            p = os.path.join(self.d, src)
            with open(p) as f:
                body = f.read()
            os.unlink(p)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, body.encode())
            os.close(fd)
        self.refused("block", after=(0.05, self.wait_flag(swap)))

    def test_child_crash(self):
        self.refused("crash")
        self.assertNotEqual(self.procs[0].returncode, 0)  # 3, or killed if EOF seen first

    def test_missing_records(self):
        self.refused("raw:" + ("ab" * 16).encode().hex())

    def test_pipelined_bytes(self):
        self.refused("raw:" + ("ab" * 16 + "x").encode().hex())

    def test_bad_run(self):
        self.refused("raw:" + ("AB" * 16).encode().hex())

    def test_early_eof(self):
        self.refused("raw:" + b"ab".hex())

    def test_nonempty_directory_refused_before_child(self):
        open(os.path.join(self.d, "x"), "w").close()
        with self.assertRaises(_Stop):
            R._supervise(self.d, ((HOSTS[0], UUIDS[0]), (HOSTS[1], UUIDS[1])),
                         self.pr, time.monotonic() + 10.0, self.start_for("block", 0.0))
        self.assertEqual(self.procs, [])

    def test_different_uuid_deadline_or_parent_never_reaches_factory(self):
        pairs = tuple(zip(HOSTS, UUIDS))
        for mode in ("uuid", "deadline", "parent"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root:
                self.d = os.path.join(root, "run")
                os.mkdir(self.d, 0o700)
                deadline = time.monotonic() + 8.0
                child_pairs = tuple(zip(HOSTS, reversed(UUIDS))) if mode == "uuid" else pairs
                child_dl = deadline + 1 if mode == "deadline" else deadline
                original = self.pr
                if mode == "parent":
                    self.pr, writer = os.pipe()
                    self.addCleanup(os.close, writer)
                    self.addCleanup(os.close, self.pr)
                try:
                    with self.assertRaises(_Stop):
                        R._supervise(self.d, pairs, original, deadline,
                                     self.start_for("block", child_dl, child_pairs))
                finally:
                    self.pr = original
                self.assertEqual(len(os.listdir(self.d)), 2)
                self.assertFalse(os.path.exists(self.flag))
                self.assertIsNotNone(self.procs[-1].returncode)

    def test_deadline_bounds(self):
        for span in (1.5, 56.0):
            with self.assertRaises(_Stop):
                R._supervise(self.d, ((HOSTS[0], UUIDS[0]), (HOSTS[1], UUIDS[1])),
                             self.pr, time.monotonic() + span, lambda fd: None)
        self.assertEqual(self.procs, [])

    def test_inert_fixture_completion(self):
        import test_initial_blank_pair as TP
        pairs = ((HOSTS[0], TP.UUIDS[0]), (HOSTS[1], TP.UUIDS[1]))
        deadline = time.monotonic() + 20.0
        run = R._supervise(self.d, pairs, self.pr, deadline,
                           self.start_for("fixture", deadline, pairs))
        self.assertRegex(run, r"\A[0-9a-f]{32}\Z")
        self.assertEqual(self.procs[0].returncode, 0)


if __name__ == "__main__":
    unittest.main()
