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
from unittest import mock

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

# Owner under test with one scripted fault (argv: HERE, mode, cfg).
OWNER_WRAP = r'''
import sys, time
sys.path.insert(0, sys.argv[1])
import initial_containment as c
mode = sys.argv[2]
if mode == "stall":
    c._owner_wait = lambda *a: time.sleep(HELPER_LIFE)
elif mode == "nowatch":
    c._WATCH = "import sys"
elif mode == "armexit":
    c._WATCH = "import json, os, sys; os.write(json.loads(sys.argv[2])['arm_fd'], b'A')"
sys.exit(c._owner_main(sys.argv[3]))
'''.replace("HELPER_LIFE", str(HELPER_LIFE))

# Runs only as leader of its own isolated session (start_new_session=True),
# so even a faulty watcher could only signal that isolated group.
# argv: HERE, mode (wrong|inherited|inner), w
WATCH_WRAP = r'''
import json, os, subprocess, sys, time
sys.path.insert(0, sys.argv[1])
import initial_containment as c
mode, w = sys.argv[2], int(sys.argv[3])
dn = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def watch(leader):
    pr, pw = os.pipe(); lr, lw = os.pipe(); ar, aw = os.pipe()
    cfg = json.dumps({"parent_fd": pr, "live_fd": lr, "arm_fd": aw, "leader": leader,
                      "deadline": time.monotonic() + 5})
    p = subprocess.Popen([sys.executable, "-I", "-B", "-c", c._WATCH, sys.argv[1], cfg],
                         pass_fds=(pr, lr, aw), cwd="/", env={}, **dn)
    os.close(aw)
    code = p.wait(timeout=8)
    return 0 if code == 3 and os.read(ar, 1) == b"" else 1

if mode == "inner":
    sys.exit(watch(os.getpid()))  # parent matches, but SID/PGID belong to outer
subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(6)"],
                 pass_fds=(w,), **dn)
os.write(w, b"R")
if mode == "wrong":
    sys.exit(watch(os.getppid()))
sys.exit(subprocess.run([sys.executable, "-I", "-B", sys.argv[0], sys.argv[1], "inner",
                         str(w)], pass_fds=(w,), timeout=10, **dn).returncode)
'''


# Guardian seam for the observed chain: the real _guardian_main with
# run_guarded replaced by a fixed result (argv: HERE, mode, cfg). It also
# leaves one inert helper in the group to prove the cutoff still happens.
FAKE_GUARD = r'''
import json, os, signal, subprocess, sys, time
sys.path.insert(0, sys.argv[1])
import initial_containment as c
import initial_guardian as g
mode, cfg_json = sys.argv[2], sys.argv[3]
cfg = json.loads(cfg_json)
w, rep = cfg["plan"]["vm_fd"], cfg["report_fd"]
h = "import time; time.sleep(HELPER_LIFE)"
subprocess.Popen([sys.executable, "-I", "-c", h], pass_fds=(w,),
                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL)
os.write(w, b"R")
ok = g.Guarded(False, "stopped", 0, 0, True, True, True, 1, None)
bad = g.Guarded(False, "stopped", 0, 0, True, True, False, 1, (None, None))
if mode == "garbage":
    os.write(rep, c.GUARD_FRAME + b"x"); sys.exit(0)
if mode == "die":
    os.kill(os.getpid(), signal.SIGKILL)
if mode == "retain":
    subprocess.Popen([sys.executable, "-I", "-c", h], pass_fds=(rep,),
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)
    os.write(rep, c.GUARD_FRAME); sys.exit(0)
g.run_guarded = lambda *a, **k: bad if mode == "uncertain" else ok
code = c._guardian_main(cfg_json)
if mode == "stall":
    time.sleep(HELPER_LIFE)
sys.exit(7 if mode == "nonzero" else code)
'''.replace("HELPER_LIFE", str(HELPER_LIFE))


def _read_all(r, until):
    """Read r to EOF; return the bytes, or None on timeout."""
    out = b""
    while True:
        left = until - time.monotonic()
        if left <= 0 or not select.select([r], [], [], left)[0]:
            return None
        b = os.read(r, 64)
        if b == b"":
            return out
        out += b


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


class Clock(unittest.TestCase):
    def test_per_process_origin_refused_before_spawn(self):
        with mock.patch.object(sys, "platform", "darwin"), mock.patch.object(
                sys, "version_info", (3, 9, 6)), mock.patch.object(subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(L.LaunchError, "shared monotonic"):
                C.run_contained(None, -1, time.monotonic() + 1)
            session = mock.Mock()
            self.assertEqual(C._owner_main("{}", _session=session), 3)
            session.assert_not_called()
            spawn.assert_not_called()


class _Fixture(unittest.TestCase):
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
        try:
            if ready:
                self.assertTrue(_read_until(self.r, False, until), "no ready")
            if before_eof:
                before_eof()
            self.assertTrue(_read_until(self.r, True, until), "helper outlived cutoff")
        finally:
            p.wait(timeout=BOUND)
        self.assertEqual(os.getpgid(0), self.pgid)  # caller unaffected


@unittest.skipUnless(C._shared_clock(), "macOS containment requires Python 3.10+")
class Contain(_Fixture):
    def test_abrupt_exit_before_report_cuts_group(self):
        self.contained(self.start("abrupt"))

    def test_normal_exit_with_leftover_helper_cuts_group(self):
        self.contained(self.start("normal"))

    def test_stalled_guardian_hits_deadline(self):
        # Allow startup under load while still requiring EOF strictly
        # before BOUND and well before the inert helper exits by itself.
        self.contained(self.start("stall", deadline=time.monotonic() + 3.0))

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

    def owner(self, mode, deadline):
        """Start OWNER_WRAP as a plain child (its setsid makes a fresh session)."""
        plan = self.plan()
        fds = sorted({self.pr} | {getattr(plan, f) for f in C._FIELDS})
        cfg = json.dumps({"plan": __import__("dataclasses").asdict(plan),
                          "parent_fd": self.pr, "deadline": deadline, "fds": fds,
                          "guardian": [sys.executable, "-I", "-B", self.fake, "stall"]})
        wrap = os.path.join(self.tmp, "owner.py")
        with open(wrap, "w") as f:
            f.write(OWNER_WRAP)
        p = subprocess.Popen([sys.executable, "-I", "-B", wrap, HERE, mode, cfg],
                             pass_fds=fds, cwd="/", env={}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._drop(self.w)
        return p

    def test_owner_death_cuts_group_before_deadline(self):
        # Deadline beyond BOUND: EOF within BOUND comes from the watcher.
        p = self.start("stall", deadline=time.monotonic() + HELPER_LIFE - 5)
        self.contained(p, before_eof=lambda: p.kill())  # original Popen handle only

    def test_stalled_owner_hits_watcher_deadline(self):
        p = self.owner("stall", time.monotonic() + 1.5)
        self.contained(p)

    def test_unavailable_watcher_means_no_guardian(self):
        p = self.owner("nowatch", time.monotonic() + BOUND)
        self.assertEqual(_read_all(self.r, time.monotonic() + BOUND), b"")
        p.wait(timeout=BOUND)
        self.assertEqual(os.getpgid(0), self.pgid)

    def test_watcher_loss_after_arming_cuts_group(self):
        p = self.owner("armexit", time.monotonic() + HELPER_LIFE - 5)
        self.assertIsNotNone(_read_all(self.r, time.monotonic() + BOUND))
        p.wait(timeout=BOUND)
        self.assertEqual(os.getpgid(0), self.pgid)

    def _watch_refuses(self, mode):
        wrap = os.path.join(self.tmp, "watch.py")
        with open(wrap, "w") as f:
            f.write(WATCH_WRAP)
        p = subprocess.Popen([sys.executable, "-I", "-B", wrap, HERE, mode, str(self.w)],
                             pass_fds=(self.w,), start_new_session=True, cwd="/", env={},
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        self._drop(self.w)
        until = time.monotonic() + BOUND
        self.assertTrue(_read_until(self.r, False, until))
        p.wait(timeout=BOUND)
        # Sibling in the isolated group must survive: no watcher signal.
        self.assertFalse(select.select([self.r], [], [], 1.0)[0])
        self.assertTrue(_read_until(self.r, True, until))
        self.assertEqual(p.returncode, 0)  # informational: refused, never armed

    def test_watcher_refuses_mismatched_leader(self):
        self._watch_refuses("wrong")

    def test_watcher_refuses_inherited_group(self):
        self._watch_refuses("inherited")

    def test_real_guardian_path_is_contained(self):
        p = self.start(None, guardian=False)
        self.contained(p, ready=False)


@unittest.skipUnless(C._shared_clock(), "macOS containment requires Python 3.10+")
class Observed(_Fixture):
    def observe(self, mode, deadline=None):
        guard = os.path.join(self.tmp, "guard.py")
        with open(guard, "w") as f:
            f.write(FAKE_GUARD)
        d = time.monotonic() + BOUND if deadline is None else deadline
        rec = C._launch_observed(self.plan(), self.pr, d,
                                 _guardian=[sys.executable, "-I", "-B", guard, HERE, mode])
        return rec

    def outcome(self, mode, deadline=None, before=None):
        rec = self.observe(mode, deadline)
        if before:
            before()
        start = time.monotonic()
        got = rec.consume()
        self._drop(self.w)  # retain every plan descriptor through consume
        self.assertLess(time.monotonic() - start, BOUND + 1)
        self.assertTrue(_read_until(self.r, True, time.monotonic() + BOUND),
                        "helper outlived cutoff")
        rec.proc.wait(timeout=BOUND)
        self.assertEqual(os.getpgid(0), self.pgid)
        self.assertEqual(rec.consume(), C.Disposal(False, "consumed"))
        return got

    def test_disposed_guardian_yields_one_positive_receipt(self):
        self.assertEqual(self.outcome("ok"), C.Disposal(True, "disposed"))

    def test_substitute_receipt_cannot_hide_uncertainty(self):
        rec = self.observe("uncertain")
        r, w = os.pipe()
        try:
            os.dup2(r, rec._reader)
            self.open.add(rec._reader)
            os.write(w, C.OWNER_FRAME)
        finally:
            os.close(r)
            os.close(w)
        self.assertEqual(rec.consume(), C.Disposal(False, "reader"))
        self._drop(self.w)
        rec.proc.wait(timeout=BOUND)
        self.assertTrue(_read_until(self.r, True, time.monotonic() + BOUND))

    def test_cutoff_failure_refused_even_with_frame(self):
        rec = self.observe("ok")
        rec.proc.wait(timeout=BOUND)
        with mock.patch.object(rec.proc, "wait", return_value=4):
            self.assertEqual(rec.consume(), C.Disposal(False, "owner-status"))

    def test_uncertain_guardian_is_negative(self):
        self.assertFalse(self.outcome("uncertain").disposed)

    def test_guardian_death_is_negative(self):
        self.assertFalse(self.outcome("die").disposed)

    def test_frame_then_garbage_is_negative(self):
        self.assertFalse(self.outcome("garbage").disposed)

    def test_frame_then_nonzero_is_negative(self):
        self.assertFalse(self.outcome("nonzero").disposed)

    def test_retained_writer_is_negative(self):
        self.assertFalse(self.outcome("retain", time.monotonic() + 2.0).disposed)

    def test_stalled_guardian_is_negative(self):
        self.assertFalse(self.outcome("stall", time.monotonic() + 2.0).disposed)

    def test_plan_fd_substitution_is_negative(self):
        other = os.open(self.fake, os.O_RDONLY)
        self.addCleanup(os.close, other)
        got = self.outcome("ok", before=lambda: os.dup2(other, self.null))
        self.assertEqual(got, C.Disposal(False, "plan-fd"))

    def test_parent_loss_is_negative(self):
        self.assertFalse(self.outcome("ok", before=lambda: self._drop(self.pw)).disposed)

    def test_non_default_sigchld_refused_before_launch(self):
        with mock.patch.object(C.signal, "getsignal", return_value=C.signal.SIG_IGN), \
                mock.patch.object(subprocess, "Popen") as spawn:
            with self.assertRaisesRegex(L.LaunchError, "SIGCHLD"):
                C.run_observed(self.plan(), self.pr, time.monotonic() + BOUND)
            spawn.assert_not_called()

    def test_public_observed_path_has_no_seam(self):
        with self.assertRaises(TypeError):
            C.run_observed(self.plan(), self.pr, time.monotonic() + BOUND, _guardian=[])


if __name__ == "__main__":
    unittest.main()
