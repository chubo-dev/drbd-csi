"""Local tests for initial_terminal.py: two inert children over real pipes.

Run: python3 -m unittest lab/qemu/test_initial_terminal.py. No network, VM,
storage command or real ssh. The observer side is the actual
test_initial_ssh terminal fixture; the dedicated channel's Popen seam is
replaced by this file re-run with `python -I` as the guest fixed-purpose
supervisor (`tchild`), which itself spawns one inert caller (`inert`).
"""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

TICKS = 4242
STOP_OUT = b"AfterDetach mapped_bytes=65536 budget_bytes=134217728\nPairStopped\n"


def inert(args):
    """Inert stand-in for guest_inventory: Ready, quiet, exact Stop-v1 + EOF."""
    ready, line, mode = bytes.fromhex(args[0]), bytes.fromhex(args[1]), args[2]
    os.write(1, ready + (b"x" if mode == "early" else b""))
    buf = b""
    while True:
        b = os.read(0, 4096)
        if not b:
            break
        buf += b
    if buf != line:
        sys.exit(3)
    os.write(1, STOP_OUT)
    sys.exit(0)


def tchild(args):
    import initial_terminal as it
    k, pins, mdir, mode = int(args[0]), json.loads(args[1]), args[2], args[3]
    _, ready = it.derive(k, pins)
    line = ("Stop-v1 %d %s" % (k, pins["plan"])).encode("ascii")
    rec = {}

    def marker():
        fd = os.open(os.path.join(mdir, "run-%s-%d" % (pins["run"], k)),
                     os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.fsync(fd)
        os.close(fd)
        return True

    def spawn(argv):
        rec["argv"] = argv
        rec["p"] = subprocess.Popen(
            [sys.executable, "-I", "-B", os.path.abspath(__file__), "inert",
             ready.encode().hex(), line.hex(), mode], bufsize=0, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, cwd="/",
            env=dict(it._LVM_ENV))
        return rec["p"]

    def probe(pid):
        rec["probes"] = rec.get("probes", 0) + 1
        ticks = TICKS + int(mode == "stale" and rec["probes"] > 2)
        return (pid, ticks, rec["argv"]) if pid == rec["p"].pid else None

    try:
        it.serve_terminal(0, 1, k, pins, time.monotonic() + 50, time.monotonic, spawn, probe,
                          marker)
    except Exception:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__" and sys.argv[1:2] == ["inert"]:
    inert(sys.argv[2:])
if __name__ == "__main__" and sys.argv[1:2] == ["tchild"]:
    tchild(sys.argv[2:])

import initial_probe as ip  # noqa: E402
import initial_ssh as ssh  # noqa: E402
import initial_stream as st  # noqa: E402
import initial_terminal as it  # noqa: E402
import test_initial_probe as tip  # noqa: E402
import test_initial_ssh as tis_ssh  # noqa: E402

EP = tis_ssh.EP


class TerminalChannel(unittest.TestCase):
    # Reuse the actual terminal observer fixture without re-running its tests.
    argv = tis_ssh.TerminalSsh.argv
    assertReaped = tis_ssh.TerminalSsh.assertReaped

    def setUp(self):
        tis_ssh.TerminalSsh.setUp(self)
        self.mdir = self.enterContext(tempfile.TemporaryDirectory())
        self.tprocs, self.targvs, self.modes = [], [], {}
        self.watch = True
        self.pin_over = {}

    def tearDown(self):
        for p in self.tprocs:
            if p.poll() is None:
                p.kill()
                p.wait()
        tis_ssh.TerminalSsh.tearDown(self)

    def terminal_pins(self, i):
        b = self.bound[i]
        d = {"run": self.t.run, "plan": self.plan, "boot": b[6], "port": EP[i][0],
             "vm": self.t._made[i][0], "vg": b[3], "pool": b[4], "host": b[1],
             "left": tip.ti.HOSTS[0], "right": tip.ti.HOSTS[1], "sha256": "ab" * 32}
        d.update(self.pin_over.get(i, {}))
        return d

    def popen(self, args, **kw):
        self.targvs.append(tuple(args))
        k = {EP[0][0]: 0, EP[1][0]: 1}[int(args[args.index("-p") + 1])]
        p = tis_ssh.REAL_POPEN([sys.executable, "-I", "-B", os.path.abspath(__file__), "tchild",
                                str(k), json.dumps(self.terminal_pins(k)), self.mdir,
                                self.modes.get(k, "")], **kw)
        self.tprocs.append(p)
        return p

    def run_channels(self, window=30.0):
        def fn(t, plan, rdevs, digest, eps, custody, ib, _l, _o, _s, deadline, clock):
            return it.observe_terminal_channels(t, plan, rdevs, digest, eps, custody,
                                                lambda: self.watch, ib, deadline, clock)
        with patch.object(it, "_popen", self.popen), patch.object(it, "ENABLED", True):
            return tis_ssh.run_terminal(self, window=window, fn=fn)

    def refused_ch(self, spawned, **kw):
        with self.assertRaises(ip.ProbeError) as cm:
            self.run_channels(**kw)
        self.assertEqual(str(cm.exception), "terminal channel refused")
        self.assertTrue(self.t._poisoned)
        self.assertEqual(len(self.tprocs), spawned)
        self.assertTrue(all(p.poll() is not None for p in self.tprocs + self.children))

    def test_two_inert_children_exact_schedule(self):
        self.assertIsNone(self.run_channels())
        self.assertEqual(self.attempts, list(range(14)))  # observer frames, channel unseen
        self.assertEqual(self.argvs, [ssh.argv(e) for e in EP])  # observers unchanged
        self.assertEqual(self.targvs, [ssh.terminal_argv(e) for e in EP])
        self.assertTrue(all(a[-1] == "exec /root/initial-terminal" for a in self.targvs))
        self.assertEqual([p.returncode for p in self.tprocs], [0, 0])
        self.assertEqual(sorted(os.listdir(self.mdir)),
                         ["run-%s-%d" % (self.t.run, i) for i in range(2)])
        self.assertTrue(self.t._poisoned)  # terminal: success poisons too
        self.assertTrue(all(p.poll() is not None for p in self.tprocs + self.children))

    def test_disabled_refuses_before_any_spawn(self):
        def fn(t, plan, rdevs, digest, eps, custody, ib, _l, _o, _s, deadline, clock):
            return it.observe_terminal_channels(t, plan, rdevs, digest, eps, custody,
                                                lambda: True, ib, deadline, clock)
        with patch.object(it, "_popen", self.popen), self.assertRaises(ip.ProbeError):
            tis_ssh.run_terminal(self, fn=fn)
        self.assertEqual((self.tprocs, self.children), ([], []))
        self.assertTrue(self.t._poisoned)

    def test_no_watchdog_refuses(self):
        self.watch = False
        self.refused_ch(0)
        self.assertEqual(self.children, [])

    def test_window_not_below_55_refuses(self):
        self.refused_ch(0, window=55.5)  # fixture clock may advance; stay clear of 55

    def test_early_output_poisons_before_peer(self):
        self.modes = {0: "early"}
        self.refused_ch(1)

    def test_late_early_output_on_peer_poisons(self):
        self.modes = {1: "early"}
        self.refused_ch(2)
        self.assertIsNotNone(self.tprocs[0].returncode)

    def test_stale_ticks_refuse_before_peer(self):
        self.modes = {0: "stale"}
        self.refused_ch(1)

    def test_replayed_launch_reply_refused(self):
        saved = []
        read = it._read_frame

        def replay(*args):
            saved.append(read(*args))
            return saved[0]

        with patch.object(it, "_read_frame", replay):
            self.refused_ch(1)
        self.assertEqual(len(saved), 2)

    def test_changed_stop_reply_prevents_other_stop(self):
        read = it._read_frame
        stops = []

        def change(*args):
            rep = ip.parse_frame(read(*args))
            if rep["op"] == "stop":
                stops.append(rep["node"])
                rep["node"] = False  # False == 0 in Python, distinct on wire
            return ip.canonical(rep)

        with patch.object(it, "_read_frame", change):
            self.refused_ch(2)
        self.assertEqual(stops, [0])

    def test_wrong_pin_argv_refused(self):
        self.pin_over = {0: {"vg": tip.ti.lid("z")}}
        self.refused_ch(1)
        self.assertEqual(os.listdir(self.mdir), [])

    def test_crossed_boot_refused(self):
        self.pin_over = {1: {"boot": self.bound[0][6] + "x"}}
        self.refused_ch(2)

    def test_marker_one_shot(self):
        open(os.path.join(self.mdir, "run-%s-0" % self.t.run), "w").close()
        self.refused_ch(1)

    def test_ordinary_argv_still_refuses_terminal(self):
        with self.assertRaises(ip.ProbeError):
            ssh.argv(EP[0], ssh.REMOTE_TERMINAL)


for name in tis_ssh._HELPERS:
    setattr(TerminalChannel, name, getattr(tis_ssh.TerminalSsh, name))


class GuestFrames(unittest.TestCase):
    PINS = {"run": "a" * 32, "plan": tip.ti.plan_for("a" * 32), "boot": tip.ti.B[1],
            "port": 2201, "vm": "vm", "vg": tip.ti.lid("a"), "pool": tip.ti.lid("b"),
            "host": "csi42", "left": "csi42", "right": "csi43", "sha256": "ab" * 32}

    def req(self, idx=0, ch="0" * 32, op="launch", **kw):
        d = {k: self.PINS[k] for k in ("run", "plan", "boot", "port")}
        d.update(v=it.V, op=op, node=0, chan="1" * 32, idx=idx, ch=ch, arg=None)
        d.update(kw)
        return ip.canonical(d)

    def serve(self, *frames):
        r, w = os.pipe()
        ro, wo = os.pipe()
        spawned = []
        try:
            for f in frames:
                os.write(w, len(f).to_bytes(4, "big") + f)
            with self.assertRaises(ip.ProbeError):
                it.serve_terminal(r, wo, 0, dict(self.PINS), time.monotonic() + 5,
                                  time.monotonic, lambda a: spawned.append(a),
                                  lambda p: None, lambda: True)
            self.assertTrue(st.quiet(ro))  # no reply after refusal
        finally:
            for f in (r, w, ro, wo):
                os.close(f)
        return spawned

    def test_first_request_must_be_index_zero_launch(self):
        self.assertEqual(self.serve(self.req(idx=False)), [])
        self.assertEqual(self.serve(self.req(node=False)), [])
        self.assertEqual(self.serve(self.req(idx=1)), [])
        self.assertEqual(self.serve(self.req(op="observe")), [])

    def test_wire_argv_or_path_refused(self):
        self.assertEqual(self.serve(self.req(arg=["sh", "-c", "x"])), [])
        self.assertEqual(self.serve(self.req(arg="/bin/sh")), [])

    def test_identity_mismatch_refused(self):
        for k, v in (("run", "r2"), ("plan", "p2"), ("boot", "b2"), ("port", 2202), ("node", 1)):
            self.assertEqual(self.serve(self.req(**{k: v})), [])

    def test_bad_challenge_refused(self):
        self.assertEqual(self.serve(self.req(ch="short")), [])

    def test_pins_must_validate(self):
        with self.assertRaises(ip.ProbeError):
            it.derive(0, dict(self.PINS, sha256="x"))


if __name__ == "__main__":
    unittest.main()
