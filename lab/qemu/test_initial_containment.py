"""Tests for the disabled #12 containment rehearsal. Bounded fake
subprocesses only: no QEMU, ssh, devices or storage. Every helper process
exits on its own within HELPER_LIFE seconds, so an EOF before then proves the
group cutoff reached it."""

import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import initial_containment as C  # noqa: E402
import initial_launch as L  # noqa: E402

HELPER_LIFE = 20
BOUND = 8.0

FAKE = r'''
import json, os, signal, subprocess, sys, time
mode, cfg = sys.argv[1], json.loads(sys.argv[2])
w = cfg["plan"]["vm_fd"]
h = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(%d)"
subprocess.Popen([sys.executable, "-I", "-c", h % HELPER_LIFE], pass_fds=(w,),
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL)
os.write(w, b"R")
if mode == "abrupt":
    os._exit(1)
if mode == "normal":
    sys.exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(HELPER_LIFE)
'''.replace("HELPER_LIFE", str(HELPER_LIFE))

WRAP = r'''
import json, os, subprocess, sys
sys.path.insert(0, sys.argv[1])
import initial_containment as c
w = int(sys.argv[2])
subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(3)"], pass_fds=(w,),
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL)
os.write(w, b"R")
sys.exit(c._owner_main("{}"))
'''


def _read_until(r, want_eof, until):
    """Read r until 'R' seen (want_eof False) or EOF (True); False on timeout."""
    while True:
        left = until - time.monotonic()
        if left <= 0:
            return False
        if not select.select([r], [], [], left)[0]:
            return False
        b = os.read(r, 64)
        if want_eof and b == b"":
            return True
        if not want_eof and b"R" in b:
            return True
        if b == b"":
            return False


class Contain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fake = os.path.join(self.tmp, "fake.py")
        with open(self.fake, "w") as f:
            f.write(FAKE)
        self.null = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(os.close, self.null)
        self.r, self.w = os.pipe()
        self.pr, self.pw = os.pipe()
        self.open = {self.r, self.w, self.pr, self.pw}
        self.addCleanup(self._close)
        self.pgid = os.getpgid(0)

    def _close(self):
        for fd in self.open:
            try:
                os.close(fd)
            except OSError:
                pass

    def _drop(self, fd):
        os.close(fd)
        self.open.discard(fd)

    def plan(self, vm_fd=None):
        n = self.null
        return L.Plan(directory=os.path.join(self.tmp, "missing"), dir_fd=n,
                      vm_fd=self.w if vm_fd is None else vm_fd, data_fd=n, seed_fd=n,
                      host="h", uuid="u", mac="m", port=1, base_fd=n,
                      base_path=os.path.join(self.tmp, "base"), base_sha512="0")

    def start(self, mode, deadline=None, guardian=True):
        d = time.monotonic() + BOUND if deadline is None else deadline
        seam = [sys.executable, "-I", "-B", self.fake, mode] if guardian else None
        p = C.run_contained(self.plan(), self.pr, d, _guardian=seam)
        self._drop(self.w)
        return p

    def contained(self, p, ready=True, before_eof=None):
        until = time.monotonic() + BOUND
        if ready:
            self.assertTrue(_read_until(self.r, False, until), "no ready")
        if before_eof:
            before_eof()
        self.assertTrue(_read_until(self.r, True, until), "helper outlived cutoff")
        p.wait(timeout=BOUND)
        self.assertEqual(os.getpgid(0), self.pgid)  # caller unaffected

    def test_abrupt_exit_before_report_cuts_group(self):
        self.contained(self.start("abrupt"))

    def test_normal_exit_with_leftover_helper_cuts_group(self):
        self.contained(self.start("normal"))

    def test_stalled_guardian_hits_deadline(self):
        self.contained(self.start("stall", deadline=time.monotonic() + 1.0))

    def test_parent_loss_cuts_group(self):
        p = self.start("stall")
        self.contained(p, before_eof=lambda: self._drop(self.pw))

    def test_refuses_expired_deadline_and_lost_parent_before_launch(self):
        with self.assertRaises(L.LaunchError):
            C.run_contained(self.plan(), self.pr, time.monotonic() - 1)
        self._drop(self.pw)
        with self.assertRaises(L.LaunchError):
            C.run_contained(self.plan(), self.pr, time.monotonic() + BOUND)

    def test_refuses_write_end_and_bad_inputs(self):
        d = time.monotonic() + BOUND
        for args in ((self.plan(), self.pw, d), (object(), self.pr, d),
                     (self.plan(), self.pr, float("inf")), (self.plan(), self.pr, True)):
            with self.assertRaises(L.LaunchError):
                C.run_contained(*args)

    def test_failed_setsid_never_signals(self):
        # Wrapper is already a session leader, so its os.setsid() fails.
        wrap = os.path.join(self.tmp, "wrap.py")
        with open(wrap, "w") as f:
            f.write(WRAP)
        p = subprocess.Popen([sys.executable, "-I", "-B", wrap, HERE, str(self.w)],
                             pass_fds=(self.w,), start_new_session=True, cwd="/", env={},
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        self._drop(self.w)
        until = time.monotonic() + BOUND
        self.assertTrue(_read_until(self.r, False, until))
        self.assertEqual(p.wait(timeout=BOUND), 3)
        # Sibling in the inherited group must survive (no group signal).
        self.assertFalse(select.select([self.r], [], [], 1.0)[0])
        self.assertTrue(_read_until(self.r, True, until))

    def test_mismatched_session_returns_without_signal(self):
        self.assertEqual(C._owner_main("{}", _session=lambda: False), 3)

    def test_real_run_guarded_refuses_invalid_plan(self):
        cfg = json.dumps({"plan": __import__("dataclasses").asdict(self.plan()),
                          "parent_fd": self.pr, "deadline": time.monotonic() + BOUND})
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_containment as c; "
                "sys.exit(c._guardian_main(sys.argv[2]))")
        p = subprocess.run([sys.executable, "-I", "-B", "-c", code, HERE, cfg],
                           pass_fds=(self.null, self.w, self.pr), cwd="/", env={},
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=BOUND)
        self.assertEqual(p.returncode, 2)

    def test_real_guardian_path_is_contained(self):
        p = self.start(None, guardian=False)
        self.contained(p, ready=False)


if __name__ == "__main__":
    unittest.main()
