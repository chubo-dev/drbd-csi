"""Local tests for initial_qmp.py: real pipes and subprocesses, fake QMP peers.

Run: python3 -m unittest lab/qemu/test_initial_qmp.py. No QEMU, network,
SSH or storage. `peer` is a short-lived Python fake QMP endpoint; `owner`
runs run_owned in a dedicated process whose parent pipe's only writer is a
separate writer process.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
THIS = os.path.abspath(__file__)
sys.path.insert(0, HERE)

import initial_qmp  # noqa: E402

NAME = "lab-vm-0"
UUID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
GREET = {"QMP": {"version": {"qemu": {"micro": 0, "minor": 1, "major": 9},
                             "package": "v9.1.0"}, "capabilities": ["oob"]}}


def peer(mode, marker):
    out, inp = sys.stdout.buffer, sys.stdin.buffer

    def raw(b):
        out.write(b)
        out.flush()

    def send(obj):
        raw(json.dumps(obj).encode() + (b"\n" if mode == "lf" else b"\r\n"))

    if mode == "hang":
        time.sleep(12)
        return
    if mode == "partial":
        raw(json.dumps(GREET).encode()[:20])
        time.sleep(12)
        return
    if mode == "badver":
        GREET["QMP"]["version"]["qemu"]["minor"] = 2
    send(GREET)
    replies = {"qmp_capabilities": {}, "query-uuid": {"UUID": UUID},
               "query-name": {"name": NAME},
               "query-status": {"running": True, "status": "running"}}
    while True:
        line = inp.readline()
        if not line:
            os._exit(3)
        req = json.loads(line)
        n, cmd = req["id"], req["execute"]
        ret = replies[cmd]
        if cmd == "qmp_capabilities":
            if mode == "event_mid":
                send({"event": "STOP", "timestamp": {"seconds": 1, "microseconds": 0}})
                continue  # no second frame racing the event
            if mode == "big":
                ret = {"pad": "x" * initial_qmp.MAX_FRAME}
        if cmd == "query-uuid":
            if mode == "nan":
                raw(b'{"return":{"UUID":NaN},"id":2}\r\n')
                continue
            if mode == "stale":
                n = 1
        if cmd == "query-name":
            if mode == "dup":
                raw(b'{"return":{"name":"lab-vm-0","name":"lab-vm-0"},"id":3}\r\n')
                continue
            if mode == "wrongname":
                ret = {"name": "lab-vm-1"}
            if mode == "exitmid":
                os._exit(0)
        if cmd == "query-status":
            if mode == "paused":
                ret = {"running": False, "status": "paused"}
            if mode == "late":
                time.sleep(3)
        if mode == "extra" and cmd == "qmp_capabilities":
            raw(b'{"return":{},"id":1}\r\n' * 2)
            continue
        send({"return": ret, "id": n})
        if cmd == "query-status":
            break
    open(marker, "w").close()
    if mode == "event":
        time.sleep(0.2)
        send({"event": "SHUTDOWN", "timestamp": {"seconds": 1, "microseconds": 0}})
    if mode == "exit":
        time.sleep(0.25)
        os._exit(0)
    time.sleep(12)


def owner(mode, fd, secs, pins, marker):
    calls = [0]

    def pin(proc):
        calls[0] += 1
        if pins == "truthy":
            return 1
        if pins == "flip":
            return calls[0] < 4
        return True

    def spawn():
        return subprocess.Popen([sys.executable, THIS, "peer", mode, marker],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, bufsize=0, close_fds=True)

    r = initial_qmp.run_owned(spawn, int(fd), NAME, UUID, pin,
                              time.monotonic() + float(secs))
    sys.stdout.write(json.dumps({"identity": r.identity, "cause": r.cause,
                                 "exit": r.exit, "disposed": r.disposed, "pid": r.pid}))


def _gone(pid, bound=3.0):
    end = time.monotonic() + bound
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)  # existence probe only
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


class Owned(unittest.TestCase):
    def run_owner(self, mode, pins="true", secs=3.0, cut=None):
        d = tempfile.mkdtemp()
        marker = os.path.join(d, "verified")
        r, w = os.pipe()
        own = subprocess.Popen([sys.executable, THIS, "owner", mode, str(r), str(secs),
                                pins, marker], pass_fds=(r,), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE)
        os.close(r)
        writer = subprocess.Popen([sys.executable, "-c", "import sys; sys.stdin.read()"],
                                  stdin=subprocess.PIPE, pass_fds=(w,))
        os.close(w)
        try:
            if cut == "marker":
                end = time.monotonic() + secs
                while not os.path.exists(marker) and time.monotonic() < end:
                    time.sleep(0.02)
                self.assertTrue(os.path.exists(marker))
                time.sleep(0.3)
            elif cut == "now":
                time.sleep(0.5)
            if cut:
                writer.stdin.close()
                self.assertEqual(writer.wait(5), 0)  # actual writer exit
            out = own.communicate(timeout=secs + initial_qmp.REAP + 5)[0]
        finally:
            if writer.poll() is None:
                writer.stdin.close()
                writer.wait(5)
            if own.poll() is None:
                # The owner may still be cleaning up after a failed assertion.
                own.communicate(timeout=secs + initial_qmp.REAP + 5)
            if os.path.exists(marker):
                os.unlink(marker)
            os.rmdir(d)
        rep = json.loads(out)
        self.assertIsNotNone(rep["pid"])
        self.assertTrue(rep["disposed"])
        self.assertIsNotNone(rep["exit"])
        self.assertTrue(_gone(rep["pid"]), "orphan peer remains")
        return rep

    def test_parent_lost_after_verified(self):
        rep = self.run_owner("ok", cut="marker")
        self.assertEqual(rep["identity"], [NAME, UUID, "running"])
        self.assertEqual(rep["cause"], "parent-lost")
        self.assertEqual(rep["exit"], -15)

    def test_parent_lost_mid_frame(self):
        rep = self.run_owner("partial", cut="now")
        self.assertIsNone(rep["identity"])
        self.assertEqual(rep["cause"], "parent-lost")

    def test_event_after_verified(self):
        rep = self.run_owner("event")
        self.assertEqual(rep["identity"], [NAME, UUID, "running"])
        self.assertEqual(rep["cause"], "event")

    def test_child_exit_after_verified(self):
        rep = self.run_owner("exit")
        self.assertEqual(rep["identity"], [NAME, UUID, "running"])
        self.assertIn(rep["cause"], ("child-eof", "child-exit"))
        self.assertEqual(rep["exit"], 0)

    def test_hang_deadline(self):
        rep = self.run_owner("hang", secs=1.0)
        self.assertEqual((rep["identity"], rep["cause"]), (None, "deadline"))

    def test_late_reply_deadline(self):
        rep = self.run_owner("late", secs=1.5)
        self.assertEqual((rep["identity"], rep["cause"]), (None, "deadline"))

    def test_adverse(self):
        cases = {"badver": ("greeting",), "dup": ("protocol",), "nan": ("protocol",),
                 "big": ("protocol",), "lf": ("protocol",), "stale": ("protocol",),
                 "extra": ("unsolicited",), "event_mid": ("event",),
                 "paused": ("mismatch",), "wrongname": ("mismatch",),
                 "exitmid": ("child-eof", "child-exit")}
        for mode, causes in cases.items():
            with self.subTest(mode=mode):
                rep = self.run_owner(mode)
                self.assertIsNone(rep["identity"])
                self.assertIn(rep["cause"], causes)

    def test_pins_change(self):
        rep = self.run_owner("ok", pins="flip")
        self.assertIsNone(rep["identity"])
        self.assertEqual(rep["cause"], "pins")

    def test_pins_not_literal_true(self):
        rep = self.run_owner("ok", pins="truthy")
        self.assertEqual((rep["identity"], rep["cause"]), (None, "pins"))


class Refusals(unittest.TestCase):
    def setUp(self):
        self.r, self.w = os.pipe()
        self.spawned = []

    def tearDown(self):
        for fd in (self.r, self.w):
            try:
                os.close(fd)
            except OSError:
                pass

    def spawn(self):
        self.spawned.append(1)
        raise AssertionError("must not spawn")

    def call(self, **kw):
        a = dict(spawn=self.spawn, parent_fd=self.r, name=NAME, uuid=UUID,
                 pins=lambda p: True, deadline=time.monotonic() + 2.0)
        a.update(kw)
        return initial_qmp.run_owned(**a)

    def test_bad_args(self):
        now = time.monotonic()
        for kw in ({"deadline": now - 1.0}, {"deadline": now + 60.0},
                   {"deadline": float("inf")}, {"deadline": 5},
                   {"name": "bad name"}, {"uuid": UUID.upper()},
                   {"parent_fd": self.w}, {"parent_fd": True}, {"parent_fd": 10**6}):
            with self.subTest(kw=kw), self.assertRaises(initial_qmp.QmpError):
                self.call(**kw)
        self.assertEqual(self.spawned, [])

    def test_parent_already_lost(self):
        os.close(self.w)
        rep = self.call()
        self.assertEqual(rep.cause, "parent-lost")
        self.assertFalse(rep.verified or rep.disposed)
        self.assertEqual(self.spawned, [])

    def test_loss_during_final_frame_check(self):
        from types import SimpleNamespace
        for cause in ("deadline", "child-exit", "parent-lost"):
            with self.subTest(cause=cause):
                session = object.__new__(initial_qmp._Session)
                session.parent = self.r
                session.proc = SimpleNamespace(poll=lambda: None)
                session.deadline = time.monotonic() + 2.0
                session.rbuf = b'{"id":4,"return":{"running":true,"status":"running"}}\r\n'

                def lost(proc):
                    if cause == "deadline":
                        session.deadline = time.monotonic()
                    elif cause == "child-exit":
                        proc.poll = lambda: 0
                    else:
                        os.write(self.w, b"!")
                    return True

                session.pins = lost
                with self.assertRaises(initial_qmp._Stop) as err:
                    session.frame()
                self.assertEqual(err.exception.cause, cause)

    def test_spawn_failure(self):
        def bad():
            raise OSError("no")
        rep = self.call(spawn=bad)
        self.assertEqual((rep.cause, rep.disposed, rep.verified), ("spawn", False, False))

    def test_spawn_not_popen(self):
        rep = self.call(spawn=lambda: object())
        self.assertEqual((rep.cause, rep.disposed), ("spawn", False))


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "peer":
        peer(*sys.argv[2:4])
    elif len(sys.argv) > 1 and sys.argv[1] == "owner":
        owner(*sys.argv[2:7])
    else:
        unittest.main()
