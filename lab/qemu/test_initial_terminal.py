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
INV = "cd" * 32  # terminal inventory digest, distinct from the observer digest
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
    drain = (int(args[4]),) if len(args) > 4 else ()  # inert drain write end, kept to exit
    # Private test-only rendezvous dir (the inert launch's fresh tmp) and hold flag.
    hdir, hold = (args[5], args[6] == "1") if len(args) > 6 else (None, False)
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
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True, pass_fds=drain,
            cwd="/",
            env=dict(it._LVM_ENV))
        return rec["p"]

    def probe(pid):
        rec["probes"] = rec.get("probes", 0) + 1
        ticks = TICKS + int(mode == "stale" and rec["probes"] > 2)
        return (pid, ticks, rec["argv"]) if pid == rec["p"].pid else None

    def note(name, pid):  # fresh (O_EXCL) marker; a PID observation, never authority
        fd = os.open(os.path.join(hdir, name), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, str(pid).encode("ascii"))
        finally:
            os.close(fd)

    rc = 0
    try:
        if hdir is not None:
            note("pid-%d" % k, os.getpid())
        it.serve_terminal(0, 1, k, pins, time.monotonic() + 50, time.monotonic, spawn, probe,
                          marker)
    except Exception:
        rc = 1
    if hdir is not None:
        try:
            if "p" in rec:
                note("leaf-%d" % k, rec["p"].pid)
            if hold:  # serve_terminal has unwound; keep the drain writer for a bounded hold
                note("held-%d" % k, os.getpid())
                end = time.monotonic() + HOLD
                while (not os.path.exists(os.path.join(hdir, "release"))
                       and time.monotonic() < end):
                    time.sleep(0.05)
        except OSError:
            rc = 1
    sys.exit(rc)


HOLD = 30.0  # bound on the private test hold of a real tchild after unwinding


if __name__ == "__main__" and sys.argv[1:2] == ["inert"]:
    inert(sys.argv[2:])
if __name__ == "__main__" and sys.argv[1:2] == ["tchild"]:
    tchild(sys.argv[2:])

import threading  # noqa: E402

import initial as ti_mod  # noqa: E402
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
             "left": tip.ti.HOSTS[0], "right": tip.ti.HOSTS[1], "sha256": INV}
        d.update(self.pin_over.get(i, {}))
        return d

    inv = INV

    def popen(self, args, **kw):
        self.targvs.append(tuple(args))
        k = {EP[0][0]: 0, EP[1][0]: 1}[int(args[args.index("-p") + 1])]
        extra = ()
        drain = getattr(self, "drain_fd", None)
        if drain is not None:  # inert drain: pass only this fd, and its number to tchild
            kw = dict(kw, pass_fds=(drain,), close_fds=True)
            extra = (str(drain),)
            hdir = getattr(self, "hold_dir", None)
            if hdir is not None:  # private inert test rendezvous; never passed to the leaf
                extra += (hdir, "1" if getattr(self, "hold", False) else "0")
        p = tis_ssh.REAL_POPEN([sys.executable, "-I", "-B", os.path.abspath(__file__), "tchild",
                                str(k), json.dumps(self.terminal_pins(k)), self.mdir,
                                self.modes.get(k, ""), *extra], **kw)
        self.tprocs.append(p)
        return p

    def run_channels(self, window=30.0):
        def fn(t, plan, rdevs, digest, eps, custody, ib, _l, _o, _s, deadline, clock):
            self.obs_digest = digest
            return it.observe_terminal_channels(t, plan, rdevs, digest, self.inv, eps, custody,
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
            return it.observe_terminal_channels(t, plan, rdevs, digest, INV, eps, custody,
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

    def test_mutated_valid_inventory_digest_refused_before_marker(self):
        self.inv = "ef" * 32  # valid, nonzero, unequal: only the header pin differs
        self.refused_ch(1)
        self.assertEqual(os.listdir(self.mdir), [])

    def test_zero_or_equal_or_malformed_digest_refused_before_any_child(self):
        for inv in ("0" * 64, "CD" * 32, "cd" * 31, None, tip.DIGEST):
            with self.subTest(inv=inv):
                self.inv = inv
                self.refused_ch(0)
                self.assertEqual(self.children, [])

    def test_wrong_vm_pin_leaves_no_marker(self):
        self.pin_over = {0: {"vm": "other-vm"}}
        self.refused_ch(1)
        self.assertEqual(os.listdir(self.mdir), [])

    def test_ordinary_argv_still_refuses_terminal(self):
        with self.assertRaises(ip.ProbeError):
            ssh.argv(EP[0], ssh.REMOTE_TERMINAL)


for name in tis_ssh._HELPERS:
    setattr(TerminalChannel, name, getattr(tis_ssh.TerminalSsh, name))


class GuestEntry(unittest.TestCase):
    """Real temporary-file loader/spend of initial_terminal_guest, inert child only."""
    terminal_pins = TerminalChannel.terminal_pins

    def setUp(self):
        import initial_terminal_guest as tg
        self.tg = tg
        TerminalChannel.setUp(self)
        self.root = os.path.join(self.mdir, "root")
        os.mkdir(self.root, 0o700)
        self.tp = self.terminal_pins(0)
        self.put("terminal-pins", ip.canonical([0, self.tp]))
        self.put("initial-pins", ip.canonical([0] + [list(x) if type(x) is tuple else x
                                                      for x in self.pins]))
        self.put("guest_inventory", b"inert", 0o700)
        self.kws, self.probes, self.procs = [], [], []
        self.fsync_fail = False
        self.tick_shift = 0

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            p.wait()
        TerminalChannel.tearDown(self)

    def put(self, name, data, mode=0o600):
        path = os.path.join(self.root, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        os.write(fd, data)
        os.close(fd)
        os.chmod(path, mode)

    def make_guest(self):
        argv, ready = it.derive(0, self.tp)
        line = ("Stop-v1 0 %s" % self.tp["plan"]).encode("ascii")

        def open_exe(path, digest, dl, clock):  # unprivileged stand-in for ip._open_exe
            if digest != INV:
                raise ip.ProbeError("executable foreign")
            return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)

        def popen(args, **kw):
            self.kws.append((tuple(args), kw))
            kw = dict(kw, executable=None, pass_fds=())
            p = subprocess.Popen([sys.executable, "-I", "-B", os.path.abspath(__file__), "inert",
                                  ready.encode().hex(), line.hex(), ""], **kw)
            self.procs.append(p)
            return p

        def probe(pid, fd, want):
            self.probes.append((fd, want))
            n = len(self.probes)
            return (pid, TICKS + (self.tick_shift if n > 2 else 0), argv)

        def fsync(fd):
            if self.fsync_fail:
                raise OSError("sync")
            os.fsync(fd)

        b = self.bound[0]
        return self.tg.Guest(root=self.root, uid=os.geteuid(), hostname=lambda: b[1],
                             boot_id=lambda: b[6], open_exe=open_exe, popen=popen,
                             probe=probe, fsync=fsync)

    def drive(self, g, pin=None):
        r, self.w = os.pipe()
        ro, wo = os.pipe()
        out, dl = [], time.monotonic() + 20

        def run():
            try:
                out.append(self.tg.serve(g, r, wo, dl))
            except Exception:
                out.append(False)
            finally:
                os.close(wo)
                os.close(r)

        th = threading.Thread(target=run)
        th.start()
        line = "Stop-v1 0 %s" % self.tp["plan"]
        try:
            for idx, op in enumerate(it._ops(0)):
                req = {k: self.tp[k] for k in ("run", "plan", "boot", "port")}
                req.update(v=it.V, op=op, node=0, pin=pin or it.pin_of(0, self.tp),
                           chan="1" * 32, idx=idx, ch="%032x" % (idx + 1),
                           arg=line if op == "stop" else None)
                st.write_frame(self.w, ip.canonical(req), dl, time.monotonic)
                ip.parse_frame(st.read_frame(ro, dl, time.monotonic))
        except Exception:
            pass
        finally:
            if self.w is not None:
                os.close(self.w)
                self.w = None
            th.join(25)
            os.close(ro)
        return out[0]

    def spent(self):
        return os.path.join(self.root, "terminal-spent")

    def test_validated_launch_observations_and_stop(self):
        g = self.make_guest()
        self.assertTrue(self.drive(g))
        with open(self.spent(), "rb") as f:
            self.assertEqual(f.read(), ip.canonical([0, self.tp]))
        self.assertEqual(os.stat(self.spent()).st_mode & 0o777, 0o600)
        (args, kw), = self.kws
        self.assertEqual(args, it.derive(0, self.tp)[0])
        self.assertEqual(kw["executable"], "/proc/self/fd/%d" % self.probes[0][0])
        self.assertEqual((kw["pass_fds"], kw["shell"], kw["cwd"], kw["env"]),
                         ((self.probes[0][0],), False, "/", it._LVM_ENV))
        self.assertTrue(all(pair == self.probes[0] for pair in self.probes))
        self.assertFalse(self.drive(g))  # one use: no reentry

    def test_mutated_header_pin_leaves_no_marker(self):
        self.assertFalse(self.drive(self.make_guest(), pin=it.pin_of(0, dict(self.tp, sha256="ef" * 32))))
        self.assertFalse(os.path.exists(self.spent()))
        self.assertEqual(self.kws, [])

    def test_prior_marker_refused(self):
        self.put("terminal-spent", b"old")
        self.assertFalse(self.drive(self.make_guest()))
        self.assertEqual(self.kws, [])
        with open(self.spent(), "rb") as f:
            self.assertEqual(f.read(), b"old")

    def test_failed_sync_is_final_without_spawn(self):
        self.fsync_fail = True
        self.assertFalse(self.drive(self.make_guest()))
        self.assertTrue(os.path.exists(self.spent()))
        self.assertEqual(self.kws, [])

    def test_same_bytes_replacement_during_directory_sync_is_final(self):
        g = self.make_guest()
        sync = g.fsync

        def swap(fd):
            sync(fd)
            if fd == g.dirfd:
                os.rename(self.spent(), self.spent() + ".original")
                self.put("terminal-spent", g.traw)

        g.fsync = swap
        self.assertFalse(self.drive(g))
        self.assertTrue(os.path.exists(self.spent() + ".original"))
        self.assertEqual(self.kws, [])
        self.assertTrue(g.poisoned)
        self.assertIsNone(g.exe)
        self.assertIsNone(g.dirfd)

    def test_stale_ticks_poison(self):
        self.tick_shift = 1
        self.assertFalse(self.drive(self.make_guest()))
        self.assertTrue(all(p.poll() is not None for p in self.procs))

    def test_wrong_executable_digest_before_marker(self):
        os.unlink(os.path.join(self.root, "terminal-pins"))
        self.tp = dict(self.tp, sha256="ef" * 32)
        self.put("terminal-pins", ip.canonical([0, self.tp]))
        self.assertFalse(self.drive(self.make_guest()))
        self.assertFalse(os.path.exists(self.spent()))

    def test_vm_mismatch_with_observer_pins(self):
        os.unlink(os.path.join(self.root, "terminal-pins"))
        self.tp = dict(self.tp, vm="other-vm")
        self.put("terminal-pins", ip.canonical([0, self.tp]))
        self.assertFalse(self.drive(self.make_guest()))
        self.assertEqual((os.path.exists(self.spent()), self.kws), (False, []))

    def test_symlink_and_hard_link_pins_refused(self):
        p = os.path.join(self.root, "terminal-pins")
        os.link(p, os.path.join(self.mdir, "extra"))
        self.assertFalse(self.drive(self.make_guest()))
        os.unlink(os.path.join(self.mdir, "extra"))
        os.rename(p, os.path.join(self.root, "real"))
        os.symlink("real", p)
        self.assertFalse(self.drive(self.make_guest()))
        self.assertEqual(self.kws, [])

    def test_swapped_pin_inode_after_load_refused(self):
        g = self.make_guest()
        real = g.marker

        def swap():
            p = os.path.join(self.root, "terminal-pins")
            os.rename(p, p + ".old")
            self.put("terminal-pins", ip.canonical([0, self.tp]))
            return real()

        g.marker = swap
        self.assertFalse(self.drive(g))
        self.assertEqual(self.kws, [])

    def test_disabled_entrypoint(self):
        self.assertEqual(self.tg.main(["initial-terminal"]), self.tg.FAIL)

    def assert_closed_no_launch(self, g, spent):
        self.assertEqual(self.kws, [])
        self.assertEqual(os.path.exists(self.spent()), spent)
        self.assertTrue(g.poisoned)
        self.assertIsNone(g.exe)
        self.assertIsNone(g.dirfd)

    def inject_in_last_check(self, g, seam, act):
        """Run `act` inside Guest.check called from Guest.<seam>, i.e. after
        serve_terminal's own quiet check, just before O_EXCL or Popen."""
        real_seam, real_check, armed = getattr(g, seam), g.check, []

        def check():
            real_check()
            if armed and not armed[1:]:
                armed.append(True)
                act()

        def wrapped(*a):
            armed.append(True)
            return real_seam(*a)

        g.check = check
        setattr(g, seam, wrapped)

    def surplus(self):
        os.write(self.w, b"x")

    def eof(self):
        w, self.w = self.w, None
        os.close(w)

    def test_surplus_or_eof_before_marker_does_not_spend(self):
        for act in (self.surplus, self.eof):
            with self.subTest(act=act.__name__):
                g = self.make_guest()
                self.inject_in_last_check(g, "marker", act)
                self.assertFalse(self.drive(g))
                self.assert_closed_no_launch(g, spent=False)

    def test_surplus_before_spawn_does_not_launch(self):
        g = self.make_guest()
        self.inject_in_last_check(g, "spawn", self.surplus)
        self.assertFalse(self.drive(g))
        self.assert_closed_no_launch(g, spent=True)

    def test_same_length_edit_during_executable_verification_refused(self):
        g = self.make_guest()
        real = g.open_exe
        path = os.path.join(self.root, "guest_inventory")

        def edit(*a):
            s = os.stat(path)
            fd = os.open(path, os.O_WRONLY)
            os.write(fd, b"INERT")  # same inode, same length
            os.close(fd)
            os.utime(path, ns=(s.st_atime_ns, s.st_mtime_ns + 10**9))
            return real(*a)

        g.open_exe = edit
        self.assertFalse(self.drive(g))
        self.assert_closed_no_launch(g, spent=False)

    def test_unrelated_directory_entry_during_file_sync_is_final(self):
        g = self.make_guest()
        sync = g.fsync

        def intrude(fd):
            sync(fd)
            if fd != g.dirfd:
                s = os.stat(self.root)
                self.put("unrelated", b"x")
                os.utime(self.root, ns=(s.st_atime_ns, s.st_mtime_ns + 10**9))

        g.fsync = intrude
        self.assertFalse(self.drive(g))
        self.assert_closed_no_launch(g, spent=True)

    def test_same_bytes_replacement_during_file_sync_is_final(self):
        g = self.make_guest()
        sync = g.fsync

        def swap(fd):
            sync(fd)
            if fd != g.dirfd:
                os.rename(self.spent(), os.path.join(self.mdir, "moved"))
                self.put("terminal-spent", g.traw)

        g.fsync = swap
        self.assertFalse(self.drive(g))
        self.assert_closed_no_launch(g, spent=True)


for name in tis_ssh._HELPERS:
    setattr(GuestEntry, name, getattr(tis_ssh.TerminalSsh, name))


class FdProbe(unittest.TestCase):
    def fake(self, comm, ino=7, fdino=7):
        stat = ("1 (%s) S" % comm) + " 0" * 18 + " %d" % TICKS + " 0" * 30 + "\n"
        reads = {"/proc/1/stat": stat.encode(), "/proc/1/cmdline": b"guest_inventory\0x\0"}
        stats = {"/proc/1/exe": ino, "/proc/1/fd/5": fdino}
        return (patch.object(ti_mod, "_proc_read", lambda p, n: reads[p]),
                patch.object(ti_mod, "_proc_readlink", lambda p: ti_mod._EXE),
                patch.object(ti_mod, "_proc_stat",
                             lambda p: os.stat_result((0, stats[p], 9) + (0,) * 7)))

    def call(self, comm, **kw):
        a, b, c = self.fake(comm, **kw)
        with a, b, c:
            return ti_mod.probe_fd_caller(1, 5, (9, 7))

    def test_exact_numeric_comm_and_inodes(self):
        self.assertEqual(self.call("5"), (1, TICKS, ("guest_inventory", "x")))
        for comm, kw in (("guest_inventory", {}), ("6", {}), ("5", {"ino": 8}),
                         ("5", {"fdino": 8})):
            with self.subTest(comm=comm, kw=kw), self.assertRaises(ti_mod.RelayError):
                self.call(comm, **kw)

    def test_ordinary_probe_keeps_no_numeric_allowance(self):
        a, b, c = self.fake("5")
        with a, b, c, self.assertRaises(ti_mod.RelayError):
            ti_mod.probe_caller(1)


class GuestFrames(unittest.TestCase):
    PINS = {"run": "a" * 32, "plan": tip.ti.plan_for("a" * 32), "boot": tip.ti.B[1],
            "port": 2201, "vm": "vm", "vg": tip.ti.lid("a"), "pool": tip.ti.lid("b"),
            "host": "csi42", "left": "csi42", "right": "csi43", "sha256": "ab" * 32}

    def req(self, idx=0, ch="0" * 32, op="launch", **kw):
        d = {k: self.PINS[k] for k in ("run", "plan", "boot", "port")}
        d.update(v=it.V, op=op, node=0, chan="1" * 32, idx=idx, ch=ch, arg=None,
                 pin=it.pin_of(0, self.PINS))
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
