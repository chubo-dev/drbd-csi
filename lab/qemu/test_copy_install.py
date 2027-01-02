"""Tests for copy_install.collect and copy_guest.receive: a real prepared
temporary BlankTrial, per-side temporary private pin roots, inert local Python
pipe children standing in for ssh (running copy_guest.receive on stdin), then
pinned SSH measurement routed through dispatch_pinned to inert Kids. No SSH,
network, guest, storage or live run."""

import hashlib
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import copy_bound as cb  # noqa: E402
import copy_guest as cg  # noqa: E402
import copy_install as ci  # noqa: E402
import copy_measure as cm  # noqa: E402
import copy_ssh as cs  # noqa: E402
import copy_trial as ct  # noqa: E402
import copy_usage as cu  # noqa: E402
import initial as ini  # noqa: E402
import initial_observer as cob  # noqa: E402
import initial_probe as ip  # noqa: E402
import initial_ssh as issh  # noqa: E402
from test_copy_measure import HOSTS, INIT, LEFT, MADE, SAMPLES_SRC, enc  # noqa: E402
from test_copy_pinned import PinnedRouter  # noqa: E402
from test_copy_process import (  # noqa: E402
    CopyProcess, Kids, asym, await_ack, reap, stage)
from test_copy_ssh import EPS  # noqa: E402

BOUND = tuple(MADE[i] + (INIT[i],) for i in range(2))

# Exact kwargs copy_install._run passes to _Popen; a prestarted installer is
# only equivalent to a dispatch-time spawn if dispatch asserts these.
INSTALL_KW = dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                  stderr=subprocess.PIPE, env=cs.ENV, close_fds=True,
                  shell=False)

# Fixture preamble for prestarted installers: pop the trailing ready and gate
# fds, import the guest module (interpreter startup and import are the load
# that must stay outside the measured deadline), ack ready, then block inert
# on the gate. Only a released gate byte proceeds to the unchanged body; EOF
# (fixture teardown) exits without touching stdin, stdout or the root.
GATE = r"""
import os, sys
_gate, _ready = int(sys.argv.pop()), int(sys.argv.pop())
sys.path.insert(0, sys.argv[1])
import %s
os.write(_ready, b"1"); os.close(_ready)
if os.read(_gate, 1) != b"1":
    os._exit(0)
os.close(_gate)
"""


class Staged:
    """Installer children prestarted before the collector deadline, each
    acked ready after import and held inert on a gate until its dispatch."""

    def __init__(self):
        self.procs, self.gates, self.all = {}, {}, []

    def start(self, tc, argvs, body, module, cutoff=5.0):
        # Cleanup registered BEFORE the first spawn; any partial start,
        # missing/broken ack or interrupt reaps everything staged so far.
        tc.addCleanup(self.close)
        script = GATE % module + body
        end = time.monotonic() + cutoff
        readies = []
        try:
            for i in sorted(argvs):
                r, w = os.pipe()
                readies.append(r)
                try:
                    gr, gw = os.pipe()
                except BaseException:
                    os.close(w)
                    raise
                self.gates[i] = gw
                try:
                    p = subprocess.Popen(
                        (sys.executable, "-I", "-B", "-c", script) + argvs[i]
                        + (str(w), str(gr)), pass_fds=(w, gr), **INSTALL_KW)
                finally:
                    os.close(w)
                    os.close(gr)
                self.all.append(p)
                self.procs[i] = p
            for r in readies:
                await_ack(r, end)
        except BaseException:
            self.close()
            raise
        finally:
            for r in readies:
                os.close(r)

    def release(self, tc, i, kw):
        """Dispatch: require the production kwargs, then open side i's gate."""
        tc.assertEqual(kw, INSTALL_KW)
        p = self.procs.pop(i)
        gw = self.gates.pop(i)
        try:
            os.write(gw, b"1")
        finally:
            os.close(gw)
        return p

    def close(self):
        self.procs = {}
        gates, self.gates = self.gates, {}
        for gw in gates.values():
            os.close(gw)
        reap(self.all)

# Inert child: argv = here, root, selector, mode. Never touches the network.
CHILD = r"""
import sys, time
sys.path.insert(0, sys.argv[1])
import copy_guest as cg
root, sel, mode = sys.argv[2], sys.argv[3], sys.argv[4]
if mode == "unsolicited":
    sys.stdout.buffer.write(b"installed-v1\n")
    sys.exit(0)
if mode == "hang":
    time.sleep(60)
out = cg.receive(root, sel, sys.stdin.buffer)
if mode == "lost":
    sys.exit(0)
if mode == "badack":
    out = cg.install_ack(b"other run")
if mode == "extra":
    out += b"x"
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
if mode == "stderr":
    sys.stderr.buffer.write(b"e")
if mode == "exit":
    sys.exit(3)
if mode == "linger":
    sys.stdout.close()
    time.sleep(60)
"""


# Inert route child: argv = here, root, selector, run, side, h0, h1, boot,
# vg, pool, lv. The expected tuple comes from the test, never from stdin.
ROUTE_CHILD = r"""
import sys
sys.path.insert(0, sys.argv[1])
import copy_guest as cg
a = sys.argv
exp = (a[4], int(a[5]), (a[6], a[7]), a[8], a[9], a[10], a[11])
out = cg.route(a[2], a[3], sys.stdin.buffer, exp, None)
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
"""


def expected_for(t, i):
    """Independent expected tuple from the test fixture, not the pins."""
    return (t.run, i, HOSTS, INIT[i]) + MADE[i][3:6]


class RouteInstallRouter:
    """Install half of the single route: inert child calls cg.route."""

    def __init__(self, tc, roots, expected):
        self.tc, self.roots, self.expected = tc, roots, expected
        self.procs = []

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd, issh._ssh_prefix(EPS[i]) + (ci.SELECTOR,))
        self.tc.events.append(("install", i))
        run, side, hosts, boot, vg, pool, lv = self.expected(i)
        p = subprocess.Popen(
            (sys.executable, "-I", "-B", "-c", ROUTE_CHILD, HERE, self.roots[i],
             cmd[-1], run, str(side), hosts[0], hosts[1], boot, vg, pool, lv),
            **kw)
        self.procs.append(p)
        return p


class RoutePinnedRouter(PinnedRouter):
    """Command half of the same route, with that side's expected tuple."""

    def __init__(self, tc, k, roots, expected):
        super().__init__(tc, k, roots)
        self.expected = expected

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd[:-1], issh._ssh_prefix(EPS[i]))
        self.tc.events.append(("child", i))

        def execute(argv):
            self.execs.append((i, argv))
            a = ("guest_inventory",) + argv[1:]
            if argv[1] == "monitor-copy":
                return self.k.start_one(i, a)
            return self.k.start_detached(i, a)
        return cg.route(self.roots[i], cmd[-1], None, self.expected(i), execute)


class InstallRouter:
    """Checks the exact ssh command and kwargs, then runs an inert child."""

    def __init__(self, tc, roots, modes, staged=None):
        self.tc, self.roots, self.modes = tc, roots, modes
        self.staged = staged
        self.procs = []

    @staticmethod
    def child_mode(mode):
        return "hang" if mode == "custody" else mode

    def stage(self):
        """Prestart both sides' installers (selector fixed by ci.SELECTOR)
        before the deadline; dispatch only opens the gate."""
        self.staged = Staged()
        self.staged.start(self.tc, {
            i: (HERE, self.roots[i], ci.SELECTOR,
                self.child_mode(self.modes.get(i, "ok"))) for i in (0, 1)},
            CHILD, "copy_guest")

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd, issh._ssh_prefix(EPS[i]) + (ci.SELECTOR,))
        self.tc.assertEqual(kw, INSTALL_KW)
        self.tc.events.append(("install", i))
        mode = self.modes.get(i, "ok")
        if mode == "custody":
            self.tc.custody = False  # lost at the actual dispatch
        if self.staged is not None:
            p = self.staged.release(self.tc, i, kw)
        else:
            p = subprocess.Popen(
                (sys.executable, "-I", "-B", "-c", CHILD, HERE, self.roots[i],
                 cmd[-1], self.child_mode(mode)), **kw)
        self.procs.append(p)
        return p


class CopyInstall(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.d = self.mkdir("run")
        self.roots = (self.mkdir("guest0"), self.mkdir("guest1"))
        self.t = ini.BlankTrial(self.d, HOSTS)
        self.addCleanup(os.close, self.t._dfd)
        self.t.provision_blank(
            inspect_disk=lambda i: MADE[i][:3],
            scan=lambda i: "blank-v1 %s 2147483648\n" % HOSTS[i],
            setup=lambda i: None, inspect=lambda i: MADE[i][:5],
            create=lambda i, run: MADE[i])
        self.plan = self.t.prepare(lambda i: BOUND[i])
        self.events = []
        self.custody = True

    def mkdir(self, name):
        d = os.path.join(self.tmp.name, name)
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)
        return d

    def pin(self, i):
        return os.path.join(self.roots[i], cg.PIN_FILE)

    def run_install(self, k, modes=None, timeout=5.0):
        self.addCleanup(CopyProcess.fallback, k)
        ir = InstallRouter(self, self.roots, modes or {})
        # Installer interpreter startup happens here, outside the deadline;
        # the real receive/ack/exit path still runs inside it after dispatch.
        ir.stage()
        pr = PinnedRouter(self, k, self.roots)
        with mock.patch.object(ci, "_Popen", ir), \
                mock.patch.object(cs, "_Popen", pr):
            try:
                out = ci.collect(self.t, SAMPLES_SRC, EPS, k.detached_ready,
                                 lambda: self.custody,
                                 time.monotonic() + timeout)
            finally:
                for p in ir.procs:
                    self.assertIsNotNone(p.poll())  # bounded reap
        return out, ir, pr

    def refused(self, k, **kw):
        start = time.monotonic()
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_install(k, **kw)
        self.assertLess(time.monotonic() - start, 10.0)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertNotIn(self.t.run, str(cx.exception))
        self.assertFalse(any(e[0] == "child" for e in self.events))
        CopyProcess.assert_clean(self, k)

    def test_success_installs_then_monitors_and_probes(self):
        h = asym()
        k = Kids(h)
        # Monitor and detached fixtures staged at their target phase before
        # the unchanged 5s deadline (fallback reaper registered first).
        stage(self, k, detached=True)
        out, ir, pr = self.run_install(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual(self.events[:2], [("install", 0), ("install", 1)])
        self.assertTrue(all(e[0] == "child" for e in self.events[2:]))
        self.assertEqual(len(self.events), 6)
        self.assertEqual(sorted(x[1][1] for x in pr.execs),
                         ["check-allocation-pair"] * 2 + ["monitor-copy"] * 2)
        m = ct._derive(self.t, SAMPLES_SRC)
        for i in (0, 1):
            with open(self.pin(i), "rb") as f:
                self.assertEqual(f.read(), cg._encode(cs.commands(m, i)))
            for c in cs.commands(m, i):
                self.assertNotIn(c, issh._ssh_prefix(EPS[i]))
        CopyProcess.assert_clean(self, k)

    def check_fail_side(self, mode, side=0, **kw):
        k = Kids(asym())
        self.refused(k, modes={side: mode}, **kw)
        self.assertEqual(self.events,
                         [("install", i) for i in range(side + 1)])
        # No replay of the spent trial.
        n = len(self.events)
        with self.assertRaises(cm.MeasureError):
            self.run_install(Kids(asym()))
        self.assertEqual(len(self.events), n)

    def test_unsolicited_fixed_ack_without_read(self):
        self.check_fail_side("unsolicited")
        self.assertFalse(os.path.exists(self.pin(0)))

    def test_interrupt_reaps_installer_and_spends_trial(self):
        for side in (0, 1):
            for interrupt in (KeyboardInterrupt, SystemExit):
                with self.subTest(side=side, interrupt=interrupt):
                    self.setUp()
                    router = InstallRouter(self, self.roots, {side: "hang"})

                    def intact():
                        if len(router.procs) > side:
                            raise interrupt
                        return True

                    try:
                        with mock.patch.object(ci, "_Popen", router), \
                                mock.patch.object(cs, "_Popen") as monitor:
                            with self.assertRaises(interrupt):
                                ci.collect(self.t, SAMPLES_SRC, EPS, None, intact,
                                           time.monotonic() + 5.0)
                            self.assertEqual(self.events,
                                             [("install", i) for i in range(side + 1)])
                            for child in router.procs:
                                self.assertIsNotNone(child.returncode)
                                for pipe in (child.stdin, child.stdout, child.stderr):
                                    self.assertTrue(pipe.closed)
                            with self.assertRaises(cm.MeasureError):
                                ci.collect(self.t, SAMPLES_SRC, EPS, None, lambda: True,
                                           time.monotonic() + 5.0)
                            self.assertEqual(len(router.procs), side + 1)
                            monitor.assert_not_called()
                    finally:
                        ci.cp._cleanup(router.procs)

    def test_trial_drift_after_spawn_before_send(self):
        real = InstallRouter.__call__

        def drift(router, cmd, **kw):
            child = real(router, cmd, **kw)
            self.t._poisoned = True
            return child

        with mock.patch.object(InstallRouter, "__call__", drift):
            self.check_fail_side("ok")
        self.assertFalse(os.path.exists(self.pin(0)))

    def test_wrong_ack(self):
        self.check_fail_side("badack")
        self.assertTrue(os.path.exists(self.pin(0)))  # left for disposal

    def test_extra_stdout(self):
        self.check_fail_side("extra", side=1)
        self.assertTrue(os.path.exists(self.pin(1)))

    def test_stderr(self):
        self.check_fail_side("stderr")

    def test_nonzero_exit(self):
        self.check_fail_side("exit")

    def test_loss_after_write(self):
        self.check_fail_side("lost")
        self.assertTrue(os.path.exists(self.pin(0)))

    def test_hang_deadline(self):
        self.check_fail_side("hang", timeout=1.5)

    def test_linger_after_eof(self):
        self.check_fail_side("linger", timeout=1.5)

    def test_custody_loss_during_install(self):
        self.check_fail_side("custody", timeout=30.0)

    def test_ambiguous_existing_pins(self):
        with open(self.pin(1), "wb") as f:
            f.write(b"x")
        os.chmod(self.pin(1), 0o600)
        self.check_fail_side("ok", side=1)

    def test_elapsed_deadline_no_spawn(self):
        k = Kids(asym())
        self.refused(k, timeout=-1.0)
        self.assertEqual(self.events, [])

    def test_custody_lost_before_spawn(self):
        self.custody = False
        self.refused(Kids(asym()))
        self.assertEqual(self.events, [])


class Receive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "g")
        os.mkdir(self.root, 0o700)
        os.chmod(self.root, 0o700)
        self.t_dir = os.path.join(self.tmp.name, "run")
        os.mkdir(self.t_dir, 0o700)
        t = ini.BlankTrial(self.t_dir, HOSTS)
        self.addCleanup(os.close, t._dfd)
        t.provision_blank(
            inspect_disk=lambda i: MADE[i][:3],
            scan=lambda i: "blank-v1 %s 2147483648\n" % HOSTS[i],
            setup=lambda i: None, inspect=lambda i: MADE[i][:5],
            create=lambda i, run: MADE[i])
        t.prepare(lambda i: BOUND[i])
        self.pins = cs.commands(ct._derive(t, SAMPLES_SRC), 0)
        self.data = cg._encode(self.pins)

    def bad(self, sel, data):
        with self.assertRaises(cg.GuestRefused) as cx:
            cg.receive(self.root, sel, io.BytesIO(data))
        self.assertEqual(str(cx.exception), "command refused")
        self.assertIsNone(cx.exception.__cause__)

    def test_ok_then_no_second_install(self):
        self.assertEqual(cg.receive(self.root, ci.SELECTOR,
                                    io.BytesIO(self.data)),
                         b"installed-v2 " + hashlib.sha256(self.data).hexdigest().encode() + b"\n")
        self.bad(ci.SELECTOR, self.data)

    def test_malformed(self):
        for sel, data in [
                ("exec /root/copy-install ", self.data),
                (self.pins[0], self.data),
                (ci.SELECTOR, b""),
                (ci.SELECTOR, self.data[:-1]),
                (ci.SELECTOR, self.data + b"x"),
                (ci.SELECTOR, self.data + b"\n"),
                (ci.SELECTOR, self.data.replace(b"\n", b"\r\n")),
                (ci.SELECTOR, (self.pins[1] + "\n" + self.pins[0]
                               + "\n").encode()),
                (ci.SELECTOR, self.data + b"a" * cg._MAX_PIN_FILE)]:
            self.bad(sel, data)
            self.assertFalse(os.path.exists(
                os.path.join(self.root, cg.PIN_FILE)))


class CopyRoute(unittest.TestCase):
    """Install and both measured calls through ONE route per side."""

    setUp, mkdir, pin = CopyInstall.setUp, CopyInstall.mkdir, CopyInstall.pin

    def run_route(self, k, inst_exp=None, cmd_exp=None, timeout=5.0):
        self.addCleanup(CopyProcess.fallback, k)
        good = lambda i: expected_for(self.t, i)  # noqa: E731
        ir = RouteInstallRouter(self, self.roots, inst_exp or good)
        pr = self.pr = RoutePinnedRouter(self, k, self.roots, cmd_exp or good)
        with mock.patch.object(ci, "_Popen", ir), \
                mock.patch.object(cs, "_Popen", pr):
            try:
                out = ci.collect(self.t, SAMPLES_SRC, EPS, k.detached_ready,
                                 lambda: self.custody,
                                 time.monotonic() + timeout)
            finally:
                for p in ir.procs:
                    self.assertIsNotNone(p.poll())
        return out, ir, pr

    def test_route_success_both_sides(self):
        h = asym()
        k = Kids(h)
        out, ir, pr = self.run_route(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual(self.events[:2], [("install", 0), ("install", 1)])
        self.assertEqual(sorted(x[1][1] for x in pr.execs),
                         ["check-allocation-pair"] * 2 + ["monitor-copy"] * 2)
        m = ct._derive(self.t, SAMPLES_SRC)
        for i in (0, 1):
            pins = cs.commands(m, i)
            with open(self.pin(i), "rb") as f:
                self.assertEqual(f.read(), cg._encode(pins))
            pair = cg._words(pins[1])
            run, side, hosts, boot, vg, pool, lv = expected_for(self.t, i)
            self.assertEqual(pair[2:10], [run, vg, pool, hosts[side],
                                          hosts[0], hosts[1], lv, boot])
            self.assertTrue(cg._bound(pins, expected_for(self.t, i)))
            self.assertFalse(cg._bound(pins, expected_for(self.t, 1 - i)))
        CopyProcess.assert_clean(self, k)

    def check_install_refused(self, inst_exp):
        k = Kids(asym())
        start = time.monotonic()
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_route(k, inst_exp=inst_exp)
        self.assertLess(time.monotonic() - start, 10.0)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertFalse(any(e[0] == "child" for e in self.events))
        self.assertFalse(os.path.exists(self.pin(0)))  # before pin creation
        CopyProcess.assert_clean(self, k)

    def test_route_swapped_side_refused_before_pin(self):
        self.check_install_refused(lambda i: expected_for(self.t, 1 - i))

    def test_route_stale_boot_refused(self):
        self.check_install_refused(
            lambda i: expected_for(self.t, i)[:3] + (MADE[i][2],)
            + expected_for(self.t, i)[4:])

    def test_route_renamed_host_refused(self):
        self.check_install_refused(
            lambda i: expected_for(self.t, i)[:2] + (("csi1", HOSTS[1]),)
            + expected_for(self.t, i)[3:])

    def test_route_dispatch_rechecks_pins(self):
        k = Kids(asym())
        changed = lambda i: expected_for(self.t, i)[:6] + (MADE[1 - i][5],)  # noqa: E731,E501
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_route(k, cmd_exp=changed)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertTrue(os.path.exists(self.pin(0)))
        self.assertEqual(self.pr.execs, [])
        CopyProcess.assert_clean(self, k)


# Inert copy_bound child: argv = here, root, selector, pins, host, boot, mode.
# Identity comes from injected callbacks; nothing from stdin or the network.
BOUND_CHILD = r"""
import sys
sys.path.insert(0, sys.argv[1])
import copy_bound as cb
a = sys.argv
cb.PINS = a[4]
calls = []
def boot():
    calls.append(1)
    if a[7] == "drift" and len(calls) > 1:
        return "12345678-1234-1234-1234-123456789abc"
    return a[6]
out = cb.route(a[2], a[3], sys.stdin.buffer, None,
               hostname=lambda: a[5], boot_id=boot)
sys.stdout.buffer.write(out)
sys.stdout.buffer.flush()
"""

OTHER_BOOT = "12345678-1234-1234-1234-123456789abc"


def observer_obj(t, plan, i, bound=BOUND):
    """Independent #12 initial-pins object for guest i."""
    return [i, t.run, list(HOSTS), plan, [list(b) for b in bound],
            [11 + i, 21 + i], "a" * 64]


def write_pins(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(ip.canonical(obj))
    os.chmod(path, 0o600)


def mark(tc, label, i):
    """Record a phase timestamp for the bound-caller budget split."""
    marks = getattr(tc, "marks", None)
    if marks is not None:
        marks.append((label, i, time.monotonic()))


class BoundInstallRouter:
    def __init__(self, tc, roots, pins, modes):
        self.tc, self.roots, self.pins, self.modes = tc, roots, pins, modes
        self.staged = None
        self.procs = []

    def argv(self, i, sel):
        return (HERE, self.roots[i], sel, self.pins[i], HOSTS[i], INIT[i],
                self.modes.get(i, "ok"))

    def stage(self):
        """Prestart both bound installers before the deadline. Pins paths
        are fixed argv; the child reads them only after its gate opens."""
        self.staged = Staged()
        self.staged.start(self.tc, {i: self.argv(i, ci.SELECTOR)
                                    for i in (0, 1)}, BOUND_CHILD, "copy_bound")

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd, issh._ssh_prefix(EPS[i]) + (ci.SELECTOR,))
        self.tc.events.append(("install", i))
        mark(self.tc, "install-spawn", i)
        if self.staged is not None:
            p = self.staged.release(self.tc, i, kw)
        else:
            p = subprocess.Popen(
                (sys.executable, "-I", "-B", "-c", BOUND_CHILD)
                + self.argv(i, cmd[-1]), **kw)
        self.procs.append(p)
        return p


class BoundPinnedRouter(PinnedRouter):
    def __init__(self, tc, k, roots, pins, before=None):
        super().__init__(tc, k, roots)
        self.pins, self.before = pins, before
        self.idcalls = [0, 0]

    def __call__(self, cmd, **kw):
        i = [e[0] for e in EPS].index(int(cmd[cmd.index("-p") + 1]))
        self.tc.assertEqual(cmd[:-1], issh._ssh_prefix(EPS[i]))
        self.tc.events.append(("child", i))
        mark(self.tc, "route", i)
        if self.before is not None:
            self.before(i)

        def execute(argv):
            self.execs.append((i, argv))
            mark(self.tc, "exec-" + argv[1], i)
            a = ("guest_inventory",) + argv[1:]
            if argv[1] == "monitor-copy":
                return self.k.start_one(i, a)
            return self.k.start_detached(i, a)

        def host():
            self.idcalls[i] += 1
            return HOSTS[i]
        with mock.patch.object(cb, "PINS", self.pins[i]):
            return cb.route(self.roots[i], cmd[-1], None, execute,
                            hostname=host, boot_id=lambda: INIT[i])


class CopyBoundRoute(unittest.TestCase):
    """Install and both measured calls via copy_bound.route per side, with
    expected derived only from real temporary observer initial-pins."""

    mkdir, pin = CopyInstall.mkdir, CopyInstall.pin

    def setUp(self):
        CopyInstall.setUp(self)
        self.opins = []
        for i in (0, 1):
            p = os.path.join(self.mkdir("obs%d" % i), "initial-pins")
            write_pins(p, observer_obj(self.t, self.plan, i))
            self.opins.append(p)
        self.marks = []

    def run_bound(self, k, modes=None, before=None, timeout=5.0):
        self.addCleanup(CopyProcess.fallback, k)
        ir = BoundInstallRouter(self, self.roots, self.opins, modes or {})
        # Independent installer reaper: runs even if the poll assertion
        # below fails; never replaces that assertion.
        self.addCleanup(reap, ir.procs)
        # Installer interpreter startup and import staged outside the
        # budget; receive, observer checks, pin write and ack stay inside.
        ir.stage()
        pr = self.pr = BoundPinnedRouter(self, k, self.roots, self.opins, before)
        with mock.patch.object(ci, "_Popen", ir), \
                mock.patch.object(cs, "_Popen", pr):
            try:
                self.t0 = time.monotonic()
                return ci.collect(self.t, SAMPLES_SRC, EPS, k.detached_ready,
                                  lambda: self.custody, self.t0 + timeout)
            finally:
                for p in ir.procs:
                    self.assertIsNotNone(p.poll())

    def refused(self, k, **kw):
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_bound(k, **kw)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        CopyProcess.assert_clean(self, k)

    def test_bound_success_revalidates_each_command(self):
        # The inert monitor and detached fixtures are staged at their target
        # phase before the unchanged 5s budget starts; the real installer
        # children and every route/guard step stay inside it. On refusal,
        # fail with the phase split instead of raising the budget.
        h = asym()
        k = Kids(h)
        s0 = time.monotonic()
        # Fallback reaper registered before any staging spawn.
        stage(self, k, detached=True)
        staged = time.monotonic() - s0
        try:
            out = self.run_bound(k)
        except cm.MeasureError:
            split = ", ".join("%s[%d]=%.3f" % (lb, i, t - self.t0)
                              for lb, i, t in self.marks)
            self.fail("bound budget refused at %.3f (staging %.3f outside): %s"
                      % (time.monotonic() - self.t0, staged, split))
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual(sorted(x[1][1] for x in self.pr.execs),
                         ["check-allocation-pair"] * 2 + ["monitor-copy"] * 2)
        # Per command: one live check before route plus one guard recheck.
        self.assertEqual(self.pr.idcalls, [4, 4])
        m = ct._derive(self.t, SAMPLES_SRC)
        for i in (0, 1):
            raw = cob._read_pins(self.opins[i])
            prefix = b"observer-v1 " + hashlib.sha256(raw).hexdigest().encode() + b"\n"
            with open(self.pin(i), "rb") as f:
                self.assertEqual(f.read(), prefix + cg._encode(cs.commands(m, i)))
            self.assertIsNone(cg._load(self.roots[i]))
        CopyProcess.assert_clean(self, k)

    def test_stale_peer_boot_refused_before_pin(self):
        # Valid observer pins, local identity intact, peer old boot changed.
        for i in (0, 1):
            p = 1 - i
            b = [list(x) for x in BOUND]
            old = b[p][2]
            b[p][2] = OTHER_BOOT
            plan = self.plan.replace(old, OTHER_BOOT)
            self.assertNotEqual(plan, self.plan)
            obj = observer_obj(self.t, plan, i, tuple(tuple(x) for x in b))
            os.unlink(self.opins[i])
            write_pins(self.opins[i], obj)
            with open(self.opins[i], "rb") as f:
                self.assertEqual(cob._parse(f.read())[0], i)
        self.refused(Kids(asym()))
        self.assertFalse(any(e[0] == "child" for e in self.events))
        self.assertFalse(os.path.exists(self.pin(0)))
        self.assertFalse(os.path.exists(self.pin(1)))

    def test_crossed_observer_pins_refused(self):
        self.opins.reverse()
        self.refused(Kids(asym()))
        self.assertFalse(os.path.exists(self.pin(0)))

    def test_identity_drift_after_stdin_refused(self):
        self.refused(Kids(asym()), modes={0: "drift"})
        self.assertFalse(any(e[0] == "child" for e in self.events))
        self.assertFalse(os.path.exists(self.pin(0)))

    def test_lost_observer_pins_second_side(self):
        def before(i):
            if i == 1 and os.path.exists(self.opins[1]):
                os.unlink(self.opins[1])
        self.refused(Kids(asym()), before=before)
        self.assertTrue(os.path.exists(self.pin(1)))
        self.assertFalse(any(e[0] == 1 for e in self.pr.execs))

    def test_changed_observer_pins_refused(self):
        def before(i):
            os.unlink(self.opins[i])
            obj = observer_obj(self.t, self.plan, i)
            obj[6] = "b" * 64
            write_pins(self.opins[i], obj)
        self.refused(Kids(asym()), before=before)
        self.assertEqual(self.pr.execs, [])

    def test_device_substitution_after_monitors(self):
        calls = [0, 0]

        def before(i):
            calls[i] += 1
            if calls[i] == 2:
                obj = observer_obj(self.t, self.plan, i)
                obj[5][0] += 100
                os.unlink(self.opins[i])
                write_pins(self.opins[i], obj)

        self.refused(Kids(asym()), before=before)
        self.assertEqual([a[1] for _, a in self.pr.execs], ["monitor-copy"] * 2)

    def test_malformed_observer_pins_refused(self):
        os.unlink(self.opins[0])
        write_pins(self.opins[0], ["x"])
        self.refused(Kids(asym()))
        self.assertFalse(os.path.exists(self.pin(0)))


class RouteUnit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.roots = []
        for n in ("g0", "g1"):
            d = os.path.join(self.tmp.name, n)
            os.mkdir(d, 0o700)
            os.chmod(d, 0o700)
            self.roots.append(d)
        self.d = os.path.join(self.tmp.name, "run")
        os.mkdir(self.d, 0o700)
        self.t = ini.BlankTrial(self.d, HOSTS)
        self.addCleanup(os.close, self.t._dfd)
        self.t.provision_blank(
            inspect_disk=lambda i: MADE[i][:3],
            scan=lambda i: "blank-v1 %s 2147483648\n" % HOSTS[i],
            setup=lambda i: None, inspect=lambda i: MADE[i][:5],
            create=lambda i, run: MADE[i])
        self.t.prepare(lambda i: BOUND[i])
        m = ct._derive(self.t, SAMPLES_SRC)
        self.pins = [cs.commands(m, i) for i in (0, 1)]
        self.calls = []

    def ex(self, argv):
        self.calls.append(argv)
        return "ran"

    def refuse(self, *a):
        with self.assertRaises(cg.GuestRefused) as cx:
            cg.route(*a)
        self.assertEqual(str(cx.exception), "command refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertEqual(self.calls, [])

    def test_crossed_valid_install_refused(self):
        data = cg._encode(self.pins[1])
        self.refuse(self.roots[0], cg.INSTALL_SELECTOR, io.BytesIO(data),
                    expected_for(self.t, 0), self.ex)
        self.assertFalse(os.path.exists(os.path.join(self.roots[0], cg.PIN_FILE)))

    def test_exact_types_and_selector(self):
        good = expected_for(self.t, 0)
        data = cg._encode(self.pins[0])
        bad = [good[:1] + (True,) + good[2:], good[:2] + (list(HOSTS),) + good[3:],
               good[:-1], list(good)]
        for e in bad:
            self.refuse(self.roots[0], cg.INSTALL_SELECTOR, io.BytesIO(data),
                        e, self.ex)
        self.refuse(self.roots[0], cg.INSTALL_SELECTOR + " ", io.BytesIO(data),
                    good, self.ex)
        self.assertFalse(os.path.exists(os.path.join(self.roots[0], cg.PIN_FILE)))

    def test_stream_failure_and_no_install_fallback(self):
        class Boom:
            def read(self, n):
                raise RuntimeError("x")
        good = expected_for(self.t, 0)
        self.refuse(self.roots[0], cg.INSTALL_SELECTOR, Boom(), good, self.ex)
        # No pins yet: a pinned command must not fall back to installing.
        self.refuse(self.roots[0], self.pins[0][0],
                    io.BytesIO(cg._encode(self.pins[0])), good, self.ex)
        self.assertFalse(os.path.exists(os.path.join(self.roots[0], cg.PIN_FILE)))

    def test_install_then_dispatch_once_and_terminal(self):
        good = expected_for(self.t, 0)
        data = cg._encode(self.pins[0])
        ack = cg.route(self.roots[0], cg.INSTALL_SELECTOR, io.BytesIO(data),
                       good, self.ex)
        self.assertEqual(ack, cg.install_ack(data))
        self.assertEqual(cg.route(self.roots[0], self.pins[0][1], None, good,
                                  self.ex), "ran")
        self.assertEqual(len(self.calls), 1)
        self.calls = []
        # Reinstall is terminal; swapped identity and changed fields refuse.
        self.refuse(self.roots[0], cg.INSTALL_SELECTOR, io.BytesIO(data),
                    good, self.ex)
        self.refuse(self.roots[0], self.pins[0][0], None,
                    expected_for(self.t, 1), self.ex)
        self.refuse(self.roots[0], self.pins[0][0], None,
                    good[:4] + (MADE[0][4], MADE[0][3], MADE[0][5]), self.ex)
        self.refuse(self.roots[0], self.pins[1][0], None, good, self.ex)


class BoundRouteUnit(RouteUnit):
    """Adverse in-process cases through the actual copy_bound.route."""

    def setUp(self):
        super().setUp()
        self.plan = cg._words(self.pins[0][1])[-1] + "\n"
        self.opath = os.path.join(self.tmp.name, "initial-pins")
        write_pins(self.opath, observer_obj(self.t, self.plan, 0))
        with open(self.opath, "rb") as f:
            self.raw = f.read()
        p = mock.patch.object(cb, "PINS", self.opath)
        p.start()
        self.addCleanup(p.stop)
        self.pinfile = os.path.join(self.roots[0], cg.PIN_FILE)

    def croute(self, original, stream=None, execute=None):
        return cb.route(self.roots[0], original, stream, execute or self.ex,
                        hostname=lambda: HOSTS[0], boot_id=lambda: INIT[0])

    def crefuse(self, original, stream=None, execute=None):
        with self.assertRaises(cg.GuestRefused) as cx:
            self.croute(original, stream, execute)
        self.assertEqual(str(cx.exception), "command refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertEqual(self.calls, [])

    def plant(self, data):
        fd = os.open(self.pinfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(self.pinfile, 0o600)

    def install(self):
        data = cg._encode(self.pins[0])
        return self.croute(cg.INSTALL_SELECTOR, io.BytesIO(data)), data

    def test_bound_install_then_dispatch(self):
        ack, data = self.install()
        self.assertEqual(ack, cg.install_ack(data))
        self.assertEqual(self.croute(self.pins[0][1]), "ran")
        self.assertEqual(len(self.calls), 1)

    def test_older_unprefixed_pins_refused(self):
        self.plant(cg._encode(self.pins[0]))
        self.crefuse(self.pins[0][0])
        self.crefuse(self.pins[0][1])

    def test_altered_pair_with_correct_prefix_refused(self):
        # Keep the command pair canonical and internally consistent while
        # changing only the remote LV in its agreement. Local validation must
        # pass so this reaches the independent observer-plan binding.
        changed = self.pins[0][1].replace(MADE[1][5], MADE[1][5].replace("F", "G"))
        self.assertNotEqual(changed, self.pins[0][1])
        bad = (self.pins[0][0], changed)
        encoded = cg._encode(bad)
        self.assertIsNotNone(encoded)
        self.plant(cg._record_prefix(self.raw) + encoded)
        self.crefuse(self.pins[0][0])
        self.crefuse(changed)

    def test_other_observer_hash_refused(self):
        self.plant(cg._record_prefix(self.raw + b" ") + cg._encode(self.pins[0]))
        self.crefuse(self.pins[0][0])
        self.crefuse(self.pins[0][1])

    def test_observer_mutation_during_blocked_read_refused(self):
        tc = self

        class Mutating(io.BytesIO):
            done = False

            def read(self, *a):
                if not Mutating.done:
                    Mutating.done = True
                    os.unlink(tc.opath)
                    write_pins(tc.opath, observer_obj(tc.t, tc.plan, 0)[:-1]
                               + ["b" * 64])
                return super().read(*a)

        self.crefuse(cg.INSTALL_SELECTOR,
                     Mutating(cg._encode(self.pins[0])))
        self.assertTrue(Mutating.done)
        self.assertFalse(os.path.exists(self.pinfile))

    def test_lost_ack_then_reinstall_preserves_original(self):
        self.install()  # ack lost in transit
        with open(self.pinfile, "rb") as f:
            before = f.read()
        self.crefuse(cg.INSTALL_SELECTOR,
                     io.BytesIO(cg._encode(self.pins[0])))
        with open(self.pinfile, "rb") as f:
            self.assertEqual(f.read(), before)

    def test_executor_exception_unchained_no_retry(self):
        self.install()
        n = []

        def boom(argv):
            n.append(argv)
            raise RuntimeError("secret-free")

        with self.assertRaises(cg.GuestRefused) as cx:
            self.croute(self.pins[0][1], execute=boom)
        self.assertIsNone(cx.exception.__cause__)
        self.assertTrue(cx.exception.__suppress_context__
                        or cx.exception.__context__ is None)
        self.assertEqual(len(n), 1)

    def test_direct_dispatch_executor_exception(self):
        n = []

        def boom(argv):
            n.append(argv)
            raise OSError()

        with self.assertRaises(cg.GuestRefused) as cx:
            cg.dispatch(self.pins[0][0], self.pins[0], boom)
        self.assertEqual(str(cx.exception), "command refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertIsNone(cx.exception.__context__)
        self.assertEqual(len(n), 1)

    def test_legacy_dispatch_of_observer_bound_pins_refused(self):
        self.install()
        with self.assertRaises(cg.GuestRefused) as cx:
            cg.dispatch_pinned(self.roots[0], self.pins[0][0], self.ex)
        self.assertIsNone(cx.exception.__cause__)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
