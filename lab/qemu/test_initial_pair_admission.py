"""Private in-process and outer-chain tests. No VM, SSH, devices or network."""
import fcntl
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace
import unittest

import initial_pair_manifest as M
import test_initial_pair_exchange as TX
import test_initial_pair_session as TS


def _double(host, uuid, lock):
    """Fixed inert QMP peer. No extra pipes or children. Hold lock until exit."""
    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    os.write(fd, str(os.getpid()).encode())
    peer = SimpleNamespace(plan=SimpleNamespace(host=host, uuid=uuid),
                           cr=0, ow=1, ready=True, greet_delay=0.)
    TS.FakeQemu.run(peer)
    # Keep both pipe ends live until guardian cleanup, including controller EOF.
    time.sleep(30)


class AdmissionTest(unittest.TestCase):
    setUp = TX.ExchangeOuterTest.setUp
    _close_pw = TX.ExchangeOuterTest._close_pw
    _teardown = TX.ExchangeOuterTest._teardown
    seam = TX.ExchangeOuterTest.seam
    launch = TX.ExchangeOuterTest.launch
    wait_for = TX.ExchangeOuterTest.wait_for
    lock_free = TX.ExchangeOuterTest.lock_free
    assert_controller_gone = TX.ExchangeOuterTest.assert_controller_gone

    def _trial(self, fault=None, loss=False):
        deadline = self.launch("admission", span=12., fault=fault)
        if loss:
            self.assertTrue(self.wait_for(lambda: os.path.exists(self.flag + ".paused"), deadline))
            self._close_pw()
        self.owner.wait(timeout=max(0.1, deadline + 2 - time.monotonic()))
        self.assert_controller_gone(deadline)
        self.assertLess(time.monotonic(), deadline)
        if fault and fault not in ("early-eof", "second-loss"):
            self.assertFalse(list(Path(self.d).glob("made-*")))
        self.assertEqual(os.path.exists(self.flag + ".done"), fault is None)
        roots = list(Path(self.tmp).glob("*/pair"))
        self.assertEqual(len(roots), 1)
        root = roots[0]
        self.assertEqual(json.loads((root / M.MANIFEST).read_bytes())["deadline"], deadline)
        for lock in Path(self.tmp).glob("flag.child*"):
            def released():
                with lock.open("rb") as f:
                    try:
                        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        return True
                    except BlockingIOError:
                        return False
            self.assertTrue(self.wait_for(released, deadline + 2))
        return root

    def test_real_handles_through_both_creates(self):
        root = self._trial()
        pids = []
        for i in range(2):
            pid = int((root / M._pid_name(i)).read_text())
            self.assertEqual(pid, int(Path(self.flag + ".child" + str(i)).read_text()))
            pids.append(pid)
        self.assertNotEqual(*pids)
        self.assertEqual(len(list(Path(self.d).glob("made-*"))), 2)

    def test_veto_second(self):
        root = self._trial("pressure")
        self.assertTrue((root / M._pid_name(0)).exists())
        self.assertFalse((root / M._pid_name(1)).exists())
        self.assertFalse(list(Path(self.d).glob("made-*")))

    def test_first_pid_record_collision(self):
        root = self._trial("record")
        self.assertEqual((root / M._pid_name(0)).read_bytes(), b"")
        self.assertFalse((root / M._pid_name(1)).exists())

    def test_no_pipeline(self):
        self.assertFalse(list(self._trial("pipeline").glob("pid-*")))

    def test_duplicate_after_first_open(self):
        self.assertEqual(len(list(self._trial("duplicate").glob("pid-*"))), 1)

    def test_port_veto_after_first_open(self):
        self.assertEqual(len(list(self._trial("busy").glob("pid-*"))), 1)

    def test_sibling_exit(self):
        self.assertFalse((self._trial("sibling") / M._pid_name(1)).exists())

    def test_drift(self):
        self.assertFalse((self._trial("drift") / M._pid_name(1)).exists())

    def test_eof_without_finish(self):
        self.assertEqual(len(list(self._trial("early-eof").glob("pid-*"))), 2)

    def test_spawn_loss(self):
        self.assertFalse((self._trial("spawn-loss", True) / M._pid_name(1)).exists())

    def test_first_pid_loss(self):
        self.assertEqual(len(list(self._trial("first-loss", True).glob("pid-*"))), 1)

    def test_second_pid_loss(self):
        self.assertEqual(len(list(self._trial("second-loss", True).glob("pid-*"))), 2)


if __name__ == "__main__":
    unittest.main()
