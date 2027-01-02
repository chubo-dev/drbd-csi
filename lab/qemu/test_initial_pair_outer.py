"""Inert cross-process tests for initial_pair_outer: caller -> unchanged
initial_containment owner/watcher -> fixed guardian entry (real _supervise)
-> one real controller (test_initial_pair_rendezvous._child). Private
temporary directories only; no VM, ssh, QEMU, device or network."""

import fcntl
import json
import os
import tempfile
import time
import unittest

import initial_pair_outer as O
import initial_qmp
import test_initial_pair_rendezvous as TR
from test_initial_blank_pair import UUIDS

_Stop = initial_qmp._Stop
PAIRS = ((TR.HOSTS[0], UUIDS[0]), (TR.HOSTS[1], UUIDS[1]))


def _controller(mode, directory, h0, u0, h1, u1, parent, deadline, sock, flag, lock):
    """Trusted fixed test controller. Holds a private exclusive lock released
    by the kernel only when this process is gone, then runs the real _child."""
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    TR._child(mode, directory, h0, u0, h1, u1, parent, deadline, sock, flag)


class _Fault:
    """Test-only select shim for R: once the controller is blocked at its
    factory (flag exists) the guardian exits abruptly or stalls forever."""

    def __init__(self, real, flag, fault):
        self._real, self._flag, self._fault = real, flag, fault

    def __getattr__(self, name):
        return getattr(self._real, name)

    def select(self, *a):
        if os.path.exists(self._flag + ".inject"):
            open(self._flag + ".fault", "x").close()
            if self._fault == "exit":
                os._exit(9)
            while True:
                time.sleep(1)
        return self._real.select(*a)


class OuterTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.d = os.path.join(tmp.name, "run")
        os.mkdir(self.d, 0o700)
        self.flag = os.path.join(tmp.name, "flag")
        self.lock = os.path.join(tmp.name, "lock")
        self.pr, self.pw = os.pipe()
        self.addCleanup(os.close, self.pr)
        self.owner = None
        self.addCleanup(self._teardown)

    def _close_pw(self):
        if self.pw is not None:
            os.close(self.pw)
            self.pw = None

    def _teardown(self):
        self._close_pw()  # parent loss: the armed watcher/owner cut off
        if self.owner is not None and self.owner.poll() is None:
            self.owner.wait(timeout=10)

    def seam(self, mode, fault=None):
        return {"mode": mode, "flag": self.flag, "lock": self.lock, "fault": fault}

    def launch(self, mode, span=20.0, fault=None):
        deadline = time.monotonic() + span
        self.owner = O._launch(self.d, PAIRS, self.pr, deadline, _seam=self.seam(mode, fault))
        return deadline

    def wait_for(self, cond, deadline):
        while time.monotonic() < deadline:
            if cond():
                return True
            time.sleep(0.05)
        return False

    def lock_free(self):
        fd = os.open(self.lock, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False
        finally:
            os.close(fd)

    def assert_controller_gone(self, deadline):
        # Proof is the kernel-released private lock, not owner status or pid.
        self.assertTrue(self.wait_for(self.lock_free, deadline + 3))

    def blocked(self, span=20.0, fault=None):
        deadline = self.launch("block", span, fault)
        self.assertTrue(self.wait_for(lambda: os.path.exists(self.flag), deadline))
        self.assertFalse(self.lock_free())  # real controller blocked at factory
        if fault is not None:
            # Release the fault only after witnessing the controller lock.
            open(self.flag + ".inject", "x").close()
            self.assertTrue(self.wait_for(lambda: os.path.exists(self.flag + ".fault"), deadline))
        return deadline

    # Positive inert completion through all four processes.
    def test_fixture_completes_through_both_creates(self):
        deadline = self.launch("fixture")
        done = self.flag + ".done"
        self.assertTrue(self.wait_for(lambda: os.path.exists(done), deadline))
        self.assert_controller_gone(deadline)
        names = sorted(n.split("-")[0] for n in os.listdir(self.d))
        self.assertEqual(names, ["disk", "disk", "made", "made", "pre", "pre", "run", "source"])
        self.owner.wait(timeout=max(0.1, deadline + 3 - time.monotonic()))

    # Failures while the real controller blocks at its factory.
    def test_guardian_abrupt_exit_cuts_off_controller(self):
        deadline = self.blocked(fault="exit")
        self.assert_controller_gone(deadline)
        self.assertLess(time.monotonic(), deadline)

    def test_guardian_stall_with_parent_loss_cuts_off_controller(self):
        deadline = self.blocked(fault="stall")
        self.assertFalse(self.lock_free())
        self._close_pw()
        self.assert_controller_gone(deadline)
        self.assertLess(time.monotonic(), deadline)

    def test_guardian_stall_until_deadline_cutoff(self):
        deadline = self.blocked(span=6.0, fault="stall")
        self.assert_controller_gone(deadline)

    def test_parent_loss_while_blocked(self):
        deadline = self.blocked()
        self._close_pw()
        self.assert_controller_gone(deadline)
        self.assertLess(time.monotonic(), deadline)

    # Refusals before any spawn.
    def refused(self, *args, **kw):
        with self.assertRaises(_Stop):
            O._launch(*args, **kw)
        self.assertFalse(os.path.exists(self.flag))
        self.assertFalse(os.path.exists(self.lock))

    def test_refuses_invalid_inputs(self):
        ok = time.monotonic() + 20.0
        seam = self.seam("block")
        self.refused(self.d, PAIRS, self.pr, ok)  # no seam: no enabled path
        self.refused(self.d, PAIRS, self.pr, ok, _seam=dict(seam, mode="sh -c true"))
        self.refused(self.d, PAIRS, self.pr, ok, _seam=dict(seam, fault="other"))
        self.refused(self.d, PAIRS, self.pr, ok, _seam=dict(seam, extra=1))
        self.refused("run", PAIRS, self.pr, ok, _seam=seam)
        self.refused(self.d, (PAIRS[0], PAIRS[0]), self.pr, ok, _seam=seam)
        self.refused(self.d, PAIRS, self.pw, ok, _seam=seam)
        self.refused(self.d, PAIRS, 2, ok, _seam=seam)
        self.refused(self.d, PAIRS, self.pr, time.monotonic() - 1.0, _seam=seam)
        self.refused(self.d, PAIRS, self.pr, time.monotonic() + 1.0, _seam=seam)
        self.refused(self.d, PAIRS, self.pr, time.monotonic() + 60.0, _seam=seam)
        self.refused(self.d, PAIRS, self.pr, 20, _seam=seam)

    def test_refuses_lost_parent(self):
        self._close_pw()
        self.refused(self.d, PAIRS, self.pr, time.monotonic() + 20.0, _seam=self.seam("block"))

    def test_guardian_entry_refuses_changed_inputs(self):
        deadline = time.monotonic() + 20.0
        base = {"parent_fd": self.pr, "deadline": deadline, "directory": self.d,
                "pairs": [list(p) for p in PAIRS], "pin": [self.pr, 0, 0],
                "seam": self.seam("block")}
        self.assertEqual(O._guardian_entry(json.dumps(base)), 6)  # changed pin
        r2, w2 = os.pipe()
        self.addCleanup(os.close, r2)
        self.addCleanup(os.close, w2)
        real = list(O.E._parent_pin(self.pr))
        for bad in ({"pin": list(O.E._parent_pin(r2))}, {"deadline": deadline + 60.0},
                    {"seam": None}, {"pairs": [list(PAIRS[0])] * 2}):
            self.assertEqual(O._guardian_entry(json.dumps({**base, "pin": real, **bad})), 6)
        self.assertFalse(os.path.exists(self.flag))
        self.assertFalse(os.path.exists(self.lock))


if __name__ == "__main__":
    unittest.main()
