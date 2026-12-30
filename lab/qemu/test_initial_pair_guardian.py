"""Inert tests for initial_pair_guardian.run_pair: real subprocess pipes and
socketpair, a fake observer executable and inert sleeping children. No QEMU,
no storage, no network."""

import os
import shutil
import subprocess
import sys
import tempfile
import time
import types
import unittest

import initial_launch as L
import initial_pair_guardian as PG

FAKE = r'''
import json, os, sys, time, select
mode, cfg_fd = sys.argv[1], int(sys.argv[2])
c = json.loads(os.read(cfg_fd, 65536))
ch = c["chan"]
def req(b):
    os.write(ch, b)
    got = b""
    while len(got) < 8:
        if not select.select([ch], [], [], 10)[0]:
            os._exit(3)
        x = os.read(ch, 8 - len(got))
        if not x:
            os._exit(4)
        got += x
if mode == "pipeline":
    os.write(ch, b"01K"); time.sleep(30)
if mode == "order":
    os.write(ch, b"1"); time.sleep(30)
if mode == "stall":
    time.sleep(60)
req(b"0")
if mode == "after0":
    time.sleep(60)
req(b"1")
if mode == "exit1":
    os._exit(1)
os.write(ch, b"KK" if mode == "trailing" else b"K")
if mode == "noeof":
    time.sleep(60)
os._exit(0)
'''


def _sleeper(argv, **kw):
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], **kw)


@unittest.skipUnless(PG.C._shared_clock(), "shared monotonic clock required")
class RunPairTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.script = os.path.join(self.tmp, "fake.py")
        with open(self.script, "w") as f:
            f.write(FAKE)
        self.pr, self.pw = os.pipe()
        self.fds = [self.pr]
        self.plans = tuple(self._plan(i) for i in (0, 1))
        self.calls, self.spawned = [], []

    def tearDown(self):
        for fd in self.fds + [self.pw]:
            try:
                os.close(fd)
            except OSError:
                pass
        for p in self.spawned:
            if p.poll() is None:
                p.kill()
                p.wait()
        shutil.rmtree(self.tmp)

    def _fd(self):
        fd = os.open(os.devnull, os.O_RDONLY)
        self.fds.append(fd)
        return fd

    def _plan(self, i):
        d = os.path.join(self.tmp, "vm%d" % i)
        os.mkdir(d)
        return types.SimpleNamespace(
            directory=d, dir_fd=self._fd(), vm_fd=self._fd(), data_fd=self._fd(),
            seed_fd=self._fd(), base_fd=self._fd(), host="lab-%d" % i,
            uuid="00000000-0000-4000-8000-00000000000%d" % (i + 1), port=40000 + i)

    def _obs(self, p):
        return types.SimpleNamespace(**dict(vars(p), vm_fd=os.open(os.devnull, os.O_RDONLY),
                                            data_fd=os.open(os.devnull, os.O_RDONLY),
                                            seed_fd=os.open(os.devnull, os.O_RDONLY),
                                            base_fd=os.open(os.devnull, os.O_RDONLY)))

    def _popen(self, argv, **kw):
        self.calls.append(("spawn", len(self.spawned)))
        p = _sleeper(argv, **kw)
        self.spawned.append(p)
        return p

    def run_mode(self, mode, admit=None, record=None, bind=None, deadline=8.0, popen=None):
        def adm(i):
            self.calls.append(("admit", i))
            return True if admit is None else admit(i)

        def rec(i, pid):
            self.calls.append(("record", i, pid))
            return True if record is None else record(i)

        return PG.run_pair(
            self.plans, ("/x/i0", "/x/i1"), ("/x/k0", "/x/k1"), self.pr,
            time.monotonic() + deadline, adm, rec, _popen=popen or self._popen,
            _bind=bind or (lambda port: True), _session=[sys.executable, "-I", self.script, mode],
            _check=lambda p: ("b",), _verify=lambda p, b: None, _opened=lambda p: (1,),
            _obs=self._obs, _argv=lambda p: ["fixed"])

    def assertFailed(self, r, started=None):
        self.assertFalse(r.disposed)
        self.assertNotEqual(r.cause, "done")
        self.assertTrue(r.reaped)
        self.assertIsNotNone(r.procs)
        if started is not None:
            self.assertEqual(len(self.spawned), started)
        for p in self.spawned:
            self.assertIsNotNone(p.returncode)

    def test_success_order_and_disposal(self):
        r = self.run_mode("ok")
        self.assertEqual(r.cause, "done")
        self.assertTrue(r.observed and r.reaped and r.reclaimed and r.disposed)
        self.assertIsNone(r.procs)
        pids = [p.pid for p in self.spawned]
        self.assertEqual(self.calls, [("admit", 0), ("spawn", 0), ("record", 0, pids[0]),
                                      ("admit", 1), ("spawn", 1), ("record", 1, pids[1])])
        self.assertEqual(r.exits[2], 0)

    def test_out_of_order(self):
        self.assertFailed(self.run_mode("order"), started=0)

    def test_stalled_observer_hits_deadline(self):
        r = self.run_mode("stall", deadline=1.0)
        self.assertEqual(r.cause, "deadline")
        self.assertFailed(r, started=0)

    def test_stall_after_first_kills_child(self):
        r = self.run_mode("after0", deadline=1.5)
        self.assertFailed(r, started=1)

    def test_parent_loss(self):
        os.close(self.pw)
        r = self.run_mode("ok")
        self.assertEqual(r.cause, "parent-lost")
        self.assertFailed(r, started=0)

    def test_parent_loss_during_run(self):
        def admit(i):
            if i == 1:
                os.close(self.pw)
            return True
        r = self.run_mode("ok", admit=admit)
        self.assertFailed(r, started=1)

    def test_pipelined_requests(self):
        self.assertFailed(self.run_mode("pipeline"), started=0)

    def test_first_child_lost_during_second_admission(self):
        def admit(i):
            if i == 1:
                self.spawned[0].terminate()
                self.spawned[0].wait(timeout=2)
            return True
        self.assertFailed(self.run_mode("ok", admit=admit), started=1)

    def test_child_death(self):
        def popen(argv, **kw):
            p = subprocess.Popen([sys.executable, "-c", "pass"], **kw)
            self.spawned.append(p)
            p.wait()
            return p
        self.assertFailed(self.run_mode("after0", popen=popen, deadline=3.0), started=1)

    def test_record_failure(self):
        self.assertFailed(self.run_mode("ok", record=lambda i: i != 0), started=1)

    def test_second_admission_failure(self):
        r = self.run_mode("ok", admit=lambda i: i == 0)
        self.assertEqual(r.cause, "admit")
        self.assertFailed(r, started=1)

    def test_admit_must_be_literal_true(self):
        self.assertFailed(self.run_mode("ok", admit=lambda i: 1), started=0)

    def test_trailing_bytes(self):
        self.assertFailed(self.run_mode("trailing"), started=2)

    def test_missing_eof(self):
        r = self.run_mode("noeof", deadline=1.5)
        self.assertFalse(r.observed)
        self.assertFailed(r, started=2)

    def test_observer_nonzero_exit(self):
        self.assertFailed(self.run_mode("exit1"), started=2)

    def test_bind_failure_after(self):
        state = {"n": 0}

        def bind(port):
            state["n"] += 1
            return state["n"] <= 4  # pre-spawn checks and per-spawn checks only
        r = self.run_mode("ok", bind=bind)
        self.assertFalse(r.reclaimed or r.disposed)
        self.assertIsNotNone(r.procs)

    def test_bind_busy_before_spawn(self):
        with self.assertRaises(L.LaunchError):
            self.run_mode("ok", bind=lambda port: False)
        self.assertEqual(self.spawned, [])


# The session entry reads the real inherited config and uses the real pair
# observer. Substitute only lsof pins and local scripted children for SSH.
SESSION = r"""
import sys, subprocess
sys.path.insert(0, sys.argv[1])
import initial_pair_guardian as pg
import initial_pair_session as ps
import test_initial_blank as blank
import initial_ssh
initial_ssh.SSH = "/inert/no-ssh"
original = ps._PairObserver

def observer(plans, *args, **opts):
    calls = iter(zip(plans, (blank.BOOT, blank.BOOT2)))
    def spawn(argv, **kwargs):
        p, boot = next(calls)
        assert argv[0] == initial_ssh.SSH and argv[-1] == ps.B.REMOTE_BLANK
        identity = f"{p.host} {p.uuid} {boot}"
        body = blank.script(ready=f"ready-v1 {identity}\n",
                            reply=f"blank-v1 {p.host} 2147483648\nend-v1 {identity}\n")
        return subprocess.Popen([sys.executable, "-I", "-B", "-c", body], **kwargs)
    return original(plans, *args, **opts, _popen=spawn, _make_pins=lambda *a, **k: lambda p: True)

ps._PairObserver = observer
pg._observer_main(int(sys.argv[2]))
"""

PEER = r"""
import sys, time, types
sys.path.insert(0, sys.argv[1])
from test_initial_pair_session import FakeQemu
p = types.SimpleNamespace(uuid=sys.argv[2], host=sys.argv[3])
fake = FakeQemu(p, 1)
fake.cr, fake.ow = 0, 1
fake.run()
time.sleep(30)
"""


@unittest.skipUnless(PG.C._shared_clock(), "shared monotonic clock required")
class IntegratedTest(unittest.TestCase):
    def test_paired_config_and_scan(self):
        import test_initial_launch as launch

        a, b = launch.Base(), launch.Base()
        for fixture in (a, b):
            fixture.setUp()
            self.addCleanup(fixture.tearDown)
        # Both sets of dummy headers must point at the same dummy base.
        launch.qcow2(os.path.join(b.dir, "vm.qcow2"), launch.D.OVERLAY_SIZE,
                     backing=os.fsencode(a.base))
        plans = (a.plan(ready_port=True),
                 b.plan(ready_port=True, base_path=a.base, base_fd=a.fds[3],
                        base_sha512=a.sha, host="csi8", mac="52:54:00:12:34:57",
                        uuid="3f2c1a4e-9b7d-4c21-8e5f-0a1b2c3d4e60",
                        port=1024 if a.port != 1024 else 1025))
        events = []
        cmd = [sys.executable, "-I", "-B", "-c"]
        def popen(argv, **kw):
            p = plans[len(a.procs)]
            self.assertEqual(argv, L.argv(p))
            child = subprocess.Popen(cmd + [PEER, PG.HERE, p.uuid, p.host], **kw)
            a.procs.append(child)
            return child
        result = PG.run_pair(
            plans, ("/i0", "/i1"), ("/k0", "/k1"), a.r, time.monotonic() + 10,
            lambda i: events.append(("admit", i)) is None,
            lambda i, pid: events.append((i, pid)) is None,
            _popen=popen, _bind=lambda port: True, _session=cmd + [SESSION, PG.HERE])
        self.assertTrue(result.disposed, result.cause)
        self.assertEqual(events, [("admit", 0), (0, a.procs[0].pid),
                                  ("admit", 1), (1, a.procs[1].pid)])
        self.assertEqual(result.exits[2], 0)


if __name__ == "__main__":
    unittest.main()
