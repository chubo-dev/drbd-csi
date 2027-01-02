"""Tests for copy_process.py with real inert host Python children (no guest)."""

import fcntl
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_measure as cm  # noqa: E402
import copy_process as cp  # noqa: E402
import copy_usage as cu  # noqa: E402
import test_copy_measure as fixtures
from test_copy_measure import (  # noqa: E402
    Harness, HOSTS, LEFT, MADE, MiB, E, enc, lvm, make, side)

# Inert child: write head, optionally wait for a gate file, write tail,
# then optional stderr, optional hang after closing pipes, exit code.
CHILD = r"""
import os, sys, time
head, tail, err, delay, rc, mode, gate = sys.argv[1:8]
ack = sys.argv[8] if len(sys.argv) > 8 else ""
def acked():
    # Fixture phase barrier: target phase reached (pipes at EOF, or about
    # to exit). One byte then close. No effect without an ack fd.
    if ack:
        os.write(int(ack), b"1"); os.close(int(ack))
o = sys.stdout.buffer
o.write(bytes.fromhex(head)); o.flush()
if gate:
    end = time.monotonic() + 5
    while not os.path.exists(gate) and time.monotonic() < end:
        time.sleep(0.01)
o.write(bytes.fromhex(tail)); o.flush()
if mode == "early":
    os.close(1)
if mode == "open":
    time.sleep(60)
if mode == "late":
    os.close(1); os.close(2); acked(); time.sleep(float(delay)); os._exit(int(rc))
time.sleep(float(delay))
if err:
    sys.stderr.buffer.write(bytes.fromhex(err)); sys.stderr.flush()
if mode == "hang":
    os.close(1); os.close(2); acked(); time.sleep(60)
acked()
os._exit(int(rc))
"""
# Modes: "early" closes stdout before delayed stderr; "open" hangs with both
# pipes open (never acks); "hang" hangs after EOF on both pipes; "late"
# closes both pipes then exits with rc after delay.


def await_ack(fd, end):
    """Wait for one fixture ack byte on fd until the absolute end. Timeout,
    EOF or a wrong byte fails the test; never blocks past end."""
    while True:
        left = end - time.monotonic()
        if left <= 0:
            raise AssertionError("fixture ack timed out")
        r, _, _ = select.select([fd], [], [], left)
        if r:
            if os.read(fd, 1) != b"1":
                raise AssertionError("fixture ack broken")
            return


def reap(procs):
    """Close every fixture pipe, kill each live child, then reap all.
    Idempotent; a reap timeout on one child does not skip the others."""
    for p in procs:
        for f in (p.stdin, p.stdout, p.stderr):
            if f is not None:
                f.close()
    for p in procs:
        if p.poll() is None:
            subprocess.Popen.kill(p)
    late = None
    for p in procs:
        try:
            p.wait(timeout=cp.KILL_WAIT)
        except subprocess.TimeoutExpired as e:
            late = late or e
    if late is not None:
        raise late


def stage(tc, k, **kw):
    """Register the independent fallback reaper BEFORE any staging spawn,
    then run the phase barrier; callers must not call k.prestart directly."""
    tc.addCleanup(CopyProcess.fallback, k)
    k.prestart(**kw)


def asym():
    return Harness(tgt=side(0, [("Joined", 0), ("SyncTarget", 500), ("Established", E)]
                            + [("Established", E)] * 3,
                            [(0, 0), (0, 64 * 1024)] + [(128 * MiB, 128 * MiB)] * 4,
                            [(MiB, MiB)] * 6))


class Kids:
    def __init__(self, h, heads=None, err=("", ""), delay=(0, 0), rc=(0, 0),
                 mode=("", ""), gate=None, fail_at=None, alive_until=None,
                 ready=True, stdin=subprocess.DEVNULL):
        mons = (enc(h.src[:-1]), enc(h.tgt[:-1]))
        self.heads = heads or (mons, (b"", b""))
        self.h, self.err, self.delay, self.rc = h, err, delay, rc
        self.mode, self.gate, self.fail_at = mode, gate, fail_at
        self.alive_until, self.ready_ret, self.stdin = alive_until, ready, stdin
        self.calls, self.procs, self.joined_ret = [], [], True
        self.dprocs = []
        self.lose_on_wait = None
        self.lost_at = None
        # Children spawned by prestart(), keyed by call kind, and every
        # staged child (claimed or not) for the fallback reaper.
        self.staged, self.staged_all = {}, []

    def _track(self, p):
        # Deterministic post-EOF custody loss: the first exit wait on
        # procs[lose_on_wait] (only reached after EOF) marks custody lost
        # and records that boundary for timing.
        if len(self.procs) - 1 == self.lose_on_wait:
            orig = p.wait

            def wait(timeout=None):
                if self.lost_at is None:
                    self.lost_at = time.monotonic()
                self.alive_until = 0
                return orig(timeout=timeout)
            p.wait = wait

    def _popen(self, args, ack_w=None):
        kw = {} if ack_w is None else {"pass_fds": (ack_w,)}
        return subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", CHILD, *args,
             "" if ack_w is None else str(ack_w)],
            stdin=self.stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            close_fds=True, **kw)

    def _monitor_args(self, i):
        return (self.heads[0][i].hex(), self.heads[1][i].hex(), self.err[i],
                str(self.delay[i]), str(self.rc[i]), self.mode[i], self.gate or "")

    def _detached_args(self, i):
        out = self.det_out[i]
        if out is None:
            out = enc([(self.h.src, self.h.tgt)[i][-1]])
        return (out.hex(), "", self.det_err[i], str(self.det_delay[i]),
                str(self.det_rc[i]), self.det_mode[i], "")

    def prestart(self, cutoff=5.0, detached=False):
        """Fixture phase barrier before the collector deadline starts: spawn
        the inert children and wait, within one fixed cutoff, until each
        acknowledges its target phase. Interpreter startup then no longer
        consumes the deadline under test. A missing or broken ack fails the
        test; staged children stay recorded for the fallback reaper. Not for
        gated children (they cannot reach their phase before on_joined)."""
        assert not self.gate
        end = time.monotonic() + cutoff
        kinds = [("start", self._monitor_args)]
        if detached:
            kinds.append(("spawn", self._detached_args))
        fds = []
        try:
            for kind, args in kinds:
                got = []
                for i in (0, 1):
                    r, w = os.pipe()
                    fds.append(r)
                    try:
                        p = self._popen(args(i), w)
                    finally:
                        os.close(w)
                    self.staged_all.append(p)
                    got.append(p)
                self.staged[kind] = got
            for r in fds:
                await_ack(r, end)
        except BaseException:
            # Partial spawn, missing/broken ack or interrupt: kill and reap
            # every child staged so far before propagating, so no child
            # outlives a failed phase barrier even without a test cleanup.
            self.staged = {}
            reap(self.staged_all)
            raise
        finally:
            for r in fds:
                os.close(r)

    def start_one(self, i, argv):
        self.calls.append(("start", i, argv))
        if self.fail_at == i:
            raise OSError("spawn failed /secret")
        st = self.staged.get("start")
        p = st[i] if st else self._popen(self._monitor_args(i))
        self.procs.append(p)
        self._track(p)
        return p

    def intact(self):
        if self.alive_until is None:
            return True
        return len(self.procs) < self.alive_until

    def detached_ready(self):
        self.calls.append(("ready",))
        r = self.ready_ret
        return r() if callable(r) else r

    def detached(self, i, argv):
        self.calls.append(("detached", i, argv))
        return self.h.detached(i, argv)

    # Detached children: same inert CHILD, reporting the last validated
    # line (or an override in det_out[i]); det_err/det_rc/det_mode/det_delay
    # shape failures. Spawn order is recorded in calls and dprocs.
    det_out, det_err, det_rc = (None, None), ("", ""), (0, 0)
    det_mode, det_delay, det_fail_at, det_lost_at = ("", ""), (0, 0), None, None

    def start_detached(self, i, argv):
        self.calls.append(("spawn", i, argv))
        if self.det_fail_at == i:
            raise OSError("spawn failed /secret")
        if self.det_lost_at == i:
            self.alive_until = 0
        st = self.staged.get("spawn")
        p = st[i] if st else self._popen(self._detached_args(i))
        self.procs.append(p)
        self.dprocs.append(p)
        self._track(p)
        return p

    def on_joined(self):
        self.calls.append(("joined",))
        if self.gate:
            open(self.gate, "w").close()
        r = self.joined_ret
        return r() if callable(r) else r


def alias_stderr(tc, start):
    """Fault injection. Give the collector stdout twice, stdout first."""
    def substitute(i, argv):
        p = start(i, argv)
        if i == 0:
            tc.addCleanup(p.stderr.close)
            fd = p.stdout.fileno()
            p.stderr = os.fdopen(fcntl.fcntl(fd, fcntl.F_DUPFD, fd + 1), "rb")
        return p
    return substitute


class CopyProcess(unittest.TestCase):
    def run_kids(self, k, m=None, deadline=5.0, joined=False):
        # Independent fallback: runs after the test body (and assert_clean),
        # so it never masks a cleanup failure in the code under test.
        self.addCleanup(self.fallback, k)
        self.deadline_at = time.monotonic() + deadline
        return cp.collect_processes(
            m or make(), k.start_one, k.detached_ready, k.detached, k.intact,
            self.deadline_at, on_joined=k.on_joined if joined else None)

    @staticmethod
    def fallback(k):
        procs = [p for p in k.procs if type(p) is subprocess.Popen]
        procs += [p for p in getattr(k, "staged_all", ()) if p not in procs]
        reap(procs)

    def assert_clean(self, k):
        for p in k.procs:
            self.assertIsNotNone(p.returncode)
            self.assertTrue(p.stdout.closed and p.stderr.closed)

    def refused(self, k, deadline=5.0, joined=False, ready_calls=0):
        m = make()
        t0 = time.monotonic()
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_kids(k, m, deadline, joined)
        self.refused_at = time.monotonic()
        self.assertLess(self.refused_at - t0, deadline + cp.KILL_WAIT + 1)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertIsNone(cx.exception.__context__)
        self.assertEqual(m._state, "dead")
        self.assertFalse(any(c[0] == "detached" for c in k.calls))
        self.assertEqual(sum(c[0] == "ready" for c in k.calls), ready_calls)
        self.assert_clean(k)
        return m

    def test_monitor_aliased_stderr(self):
        k = Kids(asym(), err=("78", ""))
        k.start_one = alias_stderr(self, k.start_one)
        self.refused(k)

    def test_asymmetric_peaks_argv_and_order(self):
        h = asym()
        k = Kids(h)
        out = self.run_kids(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertIn(f"detached_mapped={128 * MiB}", out.splitlines()[1])
        self.assertEqual(k.calls[0], ("start", 0, (
            "guest_inventory", "monitor-copy", lvm("A"), lvm("B"), HOSTS[0], "6")))
        self.assertEqual(k.calls[1], ("start", 1, (
            "guest_inventory", "monitor-copy", lvm("D"), lvm("E"), HOSTS[1], "6")))
        self.assertEqual([c[0] for c in k.calls],
                         ["start", "start", "ready", "detached", "detached"])
        self.assertEqual([c[1] for c in k.calls[3:]], [0, 1])
        for i in range(2):
            self.assertEqual(k.calls[3 + i][2], (
                "guest_inventory", "check-allocation-pair", "--run", fixtures.RUN,
                MADE[i][3], MADE[i][4], HOSTS[i], HOSTS[0], HOSTS[1], MADE[i][5],
                fixtures.INIT[i], fixtures.PLAN[:-1]))
        self.assertEqual([p.returncode for p in k.procs], [0, 0])
        self.assert_clean(k)

    def test_joined_notice_forwarded(self):
        h = fixtures.CopyMeasure.same_count()
        s, t = enc(h.src[:-1]), enc(h.tgt[:-1])
        cut = lambda b: len(b.splitlines(True)[0])  # noqa: E731
        with tempfile.TemporaryDirectory() as d:
            k = Kids(h, heads=((s[:cut(s)], t[:cut(t)]), (s[cut(s):], t[cut(t):])),
                     gate=os.path.join(d, "go"))
            out = self.run_kids(k, joined=True)
        self.assertEqual(out, make().collect(h.observe, h.detached, h.intact))
        self.assertEqual([c[0] for c in k.calls],
                         ["start", "start", "joined", "ready", "detached", "detached"])
        self.assert_clean(k)

    def test_replay_refused_without_start(self):
        h = asym()
        m = make()
        self.run_kids(Kids(h), m)
        k = Kids(h)
        with self.assertRaises(cm.MeasureError):
            self.run_kids(k, m)
        self.assertEqual(k.calls, [])

    def test_second_spawn_fails(self):
        k = Kids(asym(), fail_at=1, mode=("hang", ""))
        self.refused(k)
        self.assertEqual(len(k.procs), 1)

    def test_custody_lost_after_first(self):
        k = Kids(asym(), alive_until=1)
        self.refused(k)
        self.assertEqual(len(k.procs), 1)
        self.assertEqual(len([c for c in k.calls if c[0] == "start"]), 1)

    def test_interrupt_after_second_transfer(self):
        k = Kids(asym(), mode=("hang", "hang"))
        m = make()

        def custody():
            if len(k.procs) == 2:
                raise KeyboardInterrupt
            return True

        k.intact = custody
        with self.assertRaises(KeyboardInterrupt):
            self.run_kids(k, m)
        self.assertEqual(m._state, "dead")
        self.assertEqual([x[0] for x in k.calls], ["start", "start"])
        self.assert_clean(k)

    def test_stdin_pipe_refused_and_reaped(self):
        k = Kids(asym(), stdin=subprocess.PIPE)
        self.refused(k)
        self.assertTrue(k.procs[0].stdin.closed)

    def test_nonzero_after_valid_output(self):
        self.refused(Kids(asym(), rc=(0, 3)))

    def test_delayed_stderr(self):
        self.refused(Kids(asym(), delay=(0, 0.3), err=("", b"late".hex())))

    def test_eof_but_hung_child_hits_deadline(self):
        # Both children are staged at their target phase first (child 0
        # about to exit 0, child 1 hung after EOF), so interpreter startup
        # cannot consume the unextended 2s deadline. Refusal must come from
        # that deadline in the exit wait on child 1, which is then killed.
        k = Kids(asym(), mode=("", "hang"))
        stage(self, k)
        t0 = time.monotonic()
        self.refused(k, deadline=2.0)
        self.assertGreaterEqual(self.refused_at - t0, 2.0)
        self.assertEqual([p.returncode for p in k.procs], [0, -signal.SIGKILL])

    def test_custody_lost_in_exit_wait_refuses_promptly(self):
        # Pipes at EOF, child live, custody lost during the exit wait:
        # refuse within slices, not at the 5s cutoff; no detached_ready.
        # Children are staged first and promptness is timed from the actual
        # custody-loss boundary (first exit wait on the hung child), not
        # from process start.
        for i in (0, 1):
            with self.subTest(i=i):
                k = Kids(asym(), mode=tuple("hang" if j == i else ""
                                            for j in (0, 1)))
                k.lose_on_wait = i
                stage(self, k)
                self.refused(k, deadline=5.0)
                self.assertIsNotNone(k.lost_at)
                self.assertLess(k.lost_at, self.deadline_at)
                # Refused by the custody check, not the overall deadline.
                self.assertLess(self.refused_at, self.deadline_at)
                self.assertLess(self.refused_at - k.lost_at, 2.5)
                self.assertEqual(k.procs[i].returncode, -signal.SIGKILL)

    def test_startup_crossing_deadline_fails_closed(self):
        # Real spawn inside the deadline; the start then crosses the fixed
        # cutoff. Refuse before the second start and reap the owned child.
        k = Kids(asym(), mode=("hang", "hang"))
        start = k.start_one

        def slow(i, argv):
            p = start(i, argv)
            time.sleep(1.0 + cm.WAIT)
            return p
        k.start_one = slow
        self.refused(k, deadline=1.0)
        self.assertEqual(len(k.procs), 1)
        self.assertEqual(k.procs[0].returncode, -signal.SIGKILL)

    def test_fixture_ack_missing_is_bounded(self):
        # Adverse handshake: a child that never reaches its phase ("open")
        # fails staging at the cutoff instead of blocking; fallback reaps.
        k = Kids(asym(), mode=("open", ""))
        t0 = time.monotonic()
        with self.assertRaisesRegex(AssertionError, "fixture ack timed out"):
            stage(self, k, cutoff=0.5)
        self.assertLess(time.monotonic() - t0, 0.5 + cp.KILL_WAIT + 1)
        self.assertEqual(len(k.staged_all), 2)
        self.assertEqual(k.staged, {})
        # Reaped by prestart itself before the assertion propagated.
        for p in k.staged_all:
            self.assertIsNotNone(p.returncode)
            self.assertTrue(p.stdout.closed and p.stderr.closed)

    def test_partial_prestart_reaps_staged_children(self):
        # Adverse staging: the third real spawn (first detached) fails or is
        # interrupted after two monitor children are live. Every staged child
        # is killed/reaped and every ack pipe closed before propagation.
        for exc in (OSError("spawn failed"), KeyboardInterrupt()):
            with self.subTest(exc=type(exc).__name__):
                k = Kids(asym(), mode=("hang", "hang"))
                orig = k._popen

                def popen(args, ack_w=None):
                    if len(k.staged_all) == 2:
                        raise exc
                    return orig(args, ack_w)
                k._popen = popen
                before = set(os.listdir("/dev/fd"))
                with self.assertRaises(type(exc)):
                    stage(self, k, detached=True)
                after = set(os.listdir("/dev/fd"))
                self.assertEqual(len(k.staged_all), 2)
                self.assertEqual(k.staged, {})
                for p in k.staged_all:
                    self.assertIsNotNone(p.returncode)
                    self.assertTrue(p.stdout.closed and p.stderr.closed)
                # No ack pipe end or child pipe left open by staging.
                self.assertLessEqual(after, before)

    def test_fixture_ack_broken(self):
        # Adverse handshake: a real child that dies without acking, and a
        # wrong ack byte, both fail rather than pass as acknowledged.
        r, w = os.pipe()
        try:
            p = subprocess.Popen([sys.executable, "-I", "-c", "import os; os._exit(0)"],
                                 pass_fds=(w,), close_fds=True)
            os.close(w)
            w = None
            self.addCleanup(p.wait, cp.KILL_WAIT)
            with self.assertRaisesRegex(AssertionError, "fixture ack broken"):
                await_ack(r, time.monotonic() + 5.0)
        finally:
            os.close(r)
            if w is not None:
                os.close(w)
        r, w = os.pipe()
        try:
            os.write(w, b"0")
            with self.assertRaisesRegex(AssertionError, "fixture ack broken"):
                await_ack(r, time.monotonic() + 5.0)
        finally:
            os.close(r)
            os.close(w)

    def test_delayed_zero_exit_crosses_slices(self):
        d = 3 * cm.WAIT
        k = Kids(asym(), mode=("late", "late"), delay=(d, d))
        self.run_kids(k)
        self.assertEqual([c[0] for c in k.calls][-3:],
                         ["ready", "detached", "detached"])
        self.assertEqual([p.returncode for p in k.procs], [0, 0])
        self.assert_clean(k)

    def test_open_pipes_hit_deadline(self):
        k = Kids(asym(), mode=("", "open"))
        self.refused(k, deadline=1.0)
        self.assertEqual(k.procs[1].returncode, -signal.SIGKILL)

    def test_stdout_eof_before_delayed_stderr(self):
        self.refused(Kids(asym(), mode=("", "early"), delay=(0, 0.3),
                          err=("", b"late".hex())))

    def test_eof_before_joined(self):
        # No first sample on either pipe. EOF must never trigger the notice.
        k = Kids(asym(), heads=((b"", b""), (b"", b"")))
        self.refused(k, joined=True)
        self.assertNotIn(("joined",), k.calls)

    def test_joined_raises(self):
        def boom():
            raise RuntimeError("joined /secret")
        with tempfile.TemporaryDirectory() as d:
            k = self.staged(fixtures.CopyMeasure.same_count(), d)
            k.joined_ret = boom
            self.refused(k, joined=True)
        self.assertEqual(sum(c[0] == "joined" for c in k.calls), 1)

    def test_detached_ready_raises(self):
        def boom():
            raise RuntimeError("ready /secret")
        k = Kids(asym(), ready=boom)
        # Both monitors must have exited before the deadline starts so the
        # ready callback (the injection target) is reached under load.
        stage(self, k)
        self.assertEqual(len(k.staged["start"]), 2)
        self.refused(k, ready_calls=1)
        self.assertEqual([c[0] for c in k.calls], ["start", "start", "ready"])
        self.assertEqual([p.returncode for p in k.procs], [0, 0])

    def test_interrupt_in_detached(self):
        k = Kids(asym())
        m = make()

        def det(i, argv):
            k.calls.append(("detached", i, argv))
            raise KeyboardInterrupt
        k.detached = det
        with self.assertRaises(KeyboardInterrupt):
            self.run_kids(k, m)
        self.assertEqual(m._state, "dead")
        self.assertEqual([c[0] for c in k.calls],
                         ["start", "start", "ready", "detached"])
        self.assert_clean(k)

    def test_start_returns_non_popen(self):
        k = Kids(asym())
        real = k.start_one

        def start(i, argv):
            if i == 0:
                return real(i, argv)
            k.calls.append(("start", i, argv))
            return object()
        k.start_one = start
        self.refused(k)
        self.assertEqual([c[1] for c in k.calls], [0, 1])
        self.assertEqual(len(k.procs), 1)

    def test_start_returns_same_popen(self):
        # Avoid a race between BrokenPipe and kill on the refused transfer.
        k = Kids(asym(), heads=((b"", b""), (b"", b"")), mode=("hang", ""))
        real = k.start_one

        def start(i, argv):
            if i == 0:
                return real(i, argv)
            k.calls.append(("start", i, argv))
            return k.procs[0]
        k.start_one = start
        self.refused(k)
        self.assertEqual(len(k.procs), 1)
        self.assertEqual(k.procs[0].returncode, -signal.SIGKILL)

    def test_start_returns_text_mode(self):
        k = Kids(asym(), mode=("hang", ""))

        def start(i, argv):
            k.calls.append(("start", i, argv))
            p = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, close_fds=True, text=True)
            k.procs.append(p)
            return p
        k.start_one = start
        self.refused(k)
        self.assertEqual(len(k.procs), 1)
        self.assertEqual(k.procs[0].returncode, -signal.SIGKILL)

    @staticmethod
    def staged(h, d):
        s, t = enc(h.src[:-1]), enc(h.tgt[:-1])
        a, b = len(s.splitlines(True)[0]), len(t.splitlines(True)[0])
        return Kids(h, heads=((s[:a], t[:b]), (s[a:], t[b:])),
                    gate=os.path.join(d, "go"))

    def test_joined_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            k = self.staged(fixtures.CopyMeasure.same_count(), d)
            k.joined_ret = False
            self.refused(k, joined=True)
        self.assertEqual(sum(c[0] == "joined" for c in k.calls), 1)

    def test_joined_reentry(self):
        h = fixtures.CopyMeasure.same_count()
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        k = self.staged(h, d.name)
        holder = {}

        def reenter():
            inner = Kids(h)
            holder["inner"] = inner
            try:
                self.run_kids(inner, holder["m"])
            except cm.MeasureError:
                holder["refused"] = True
            holder["state"] = holder["m"]._state
            return True
        k.joined_ret = reenter
        m = make()
        holder["m"] = m
        with self.assertRaises(cm.MeasureError):
            self.run_kids(k, m, joined=True)
        self.assertTrue(holder.get("refused"))
        self.assertEqual(holder["inner"].calls, [])
        self.assertEqual(holder["state"], "dead")  # poisoned on reentry
        self.assertEqual(m._state, "dead")
        self.assertFalse(any(c[0] in ("ready", "detached") for c in k.calls))
        self.assert_clean(k)
        late = Kids(h)
        with self.assertRaises(cm.MeasureError):
            self.run_kids(late, m)
        self.assertEqual(late.calls, [])

    def test_malformed_monitor_report(self):
        h = asym()
        bad = (enc(h.src[:-1]), enc(h.tgt[:-1])[:-1] + b"x\n")
        self.refused(Kids(h, heads=(bad, (b"", b""))))

    def test_malformed_detached_report(self):
        for bad in (0, 1):
            with self.subTest(index=bad):
                h = asym()
                h.det[bad] = (0, b"bad\n", b"")
                k = Kids(h)
                m = make()
                with self.assertRaises(cm.MeasureError) as cx:
                    self.run_kids(k, m)
                self.assertEqual(str(cx.exception), "measurement refused")
                self.assertIsNone(cx.exception.__cause__)
                self.assertIsNone(cx.exception.__context__)
                self.assertEqual(
                    [c[0] for c in k.calls],
                    ["start", "start", "ready"] + ["detached"] * (bad + 1))
                self.assertEqual([c[1] for c in k.calls if c[0] == "detached"],
                                 list(range(bad + 1)))
                self.assertEqual(m._state, "dead")
                self.assertEqual([p.returncode for p in k.procs], [0, 0])
                self.assert_clean(k)

    def test_detached_ready_failures(self):
        for r in (False, 1, "True", None):
            with self.subTest(r=r):
                self.refused(Kids(asym(), ready=r), ready_calls=1)


class CopyChildren(unittest.TestCase):
    """collect_children: detached reports from owned inert children."""

    def run_kids(self, k, m=None, deadline=5.0):
        self.addCleanup(CopyProcess.fallback, k)
        self.deadline_at = time.monotonic() + deadline
        return cp.collect_children(
            m or make(), k.start_one, k.detached_ready, k.start_detached,
            k.intact, self.deadline_at)

    def assert_clean(self, k):
        for p in k.procs:
            self.assertIsNotNone(p.returncode)
            self.assertTrue(p.stdout.closed and p.stderr.closed)

    def kinds(self, k):
        return [c[0] for c in k.calls]

    def refused(self, k, spawns, deadline=5.0):
        m = make()
        t0 = time.monotonic()
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_kids(k, m, deadline)
        self.refused_at = time.monotonic()
        self.assertLess(self.refused_at - t0, deadline + 2 * cp.KILL_WAIT + 1)
        self.assertEqual(str(cx.exception), "measurement refused")
        self.assertIsNone(cx.exception.__cause__)
        self.assertIsNone(cx.exception.__context__)
        self.assertEqual(m._state, "dead")
        self.assertEqual(self.kinds(k),
                         ["start", "start", "ready"] + ["spawn"] * spawns)
        self.assertEqual([c[1] for c in k.calls[3:]], list(range(spawns)))
        self.assertEqual([p.returncode for p in k.procs[:2]], [0, 0])
        self.assert_clean(k)
        return k

    def test_success_matches_callback_path(self):
        h = asym()
        k = Kids(h)
        out = self.run_kids(k)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        ref = Kids(asym())
        self.addCleanup(CopyProcess.fallback, ref)
        self.assertEqual(out, cp.collect_processes(
            make(), ref.start_one, ref.detached_ready, ref.detached,
            ref.intact, time.monotonic() + 5))
        self.assertEqual(self.kinds(k),
                         ["start", "start", "ready", "spawn", "spawn"])
        self.assertEqual([c[1] for c in k.calls[3:]], [0, 1])
        for i in range(2):
            self.assertEqual(k.calls[3 + i][2], (
                "guest_inventory", "check-allocation-pair", "--run", fixtures.RUN,
                MADE[i][3], MADE[i][4], HOSTS[i], HOSTS[0], HOSTS[1], MADE[i][5],
                fixtures.INIT[i], fixtures.PLAN[:-1]))
        self.assertEqual(len(k.dprocs), 2)
        self.assertEqual([p.returncode for p in k.procs], [0, 0, 0, 0])
        self.assert_clean(k)

    def test_node0_failures_withhold_node1(self):
        cases = [
            dict(det_err=("6f6f", "")),                  # stderr after stdout
            dict(det_rc=(3, 0)),                          # nonzero exit
            dict(det_out=(b"x" * (cp.DETACHED_MAX + 1), None)),  # overlong
            dict(det_out=(b"bad mapping\n", None)),       # malformed
        ]
        for kw in cases:
            with self.subTest(kw=sorted(kw)):
                k = Kids(asym())
                for a, v in kw.items():
                    setattr(k, a, v)
                self.refused(k, spawns=1)

    def test_node1_failures_withhold_result(self):
        cases = [dict(det_err=("", "6f6f")), dict(det_rc=(0, 1)),
                 dict(det_out=(None, b"y" * (cp.DETACHED_MAX + 1))),
                 dict(det_out=(None, b"bad\n"))]
        for kw in cases:
            with self.subTest(kw=sorted(kw)):
                k = Kids(asym())
                for a, v in kw.items():
                    setattr(k, a, v)
                self.refused(k, spawns=2)

    def test_deadline_hung_and_open(self):
        for i in (0, 1):
            for mode in ("hang", "open"):
                with self.subTest(i=i, mode=mode):
                    k = Kids(asym())
                    k.det_mode = tuple(mode if j == i else "" for j in (0, 1))
                    self.refused(k, spawns=i + 1, deadline=3.0)

    def test_custody_lost_in_detached_exit_wait(self):
        # Probe 0 loss withholds probe 1; probe 1 loss (last child) refuses.
        # Monitor and detached children are staged at their phase first, and
        # promptness is timed from the actual custody-loss boundary (first
        # exit wait on the hung probe), not from interpreter startup.
        for i in (0, 1):
            with self.subTest(i=i):
                k = Kids(asym())
                k.det_mode = tuple("hang" if j == i else "" for j in (0, 1))
                k.lose_on_wait = 2 + i
                stage(self, k, detached=True)
                self.refused(k, spawns=i + 1, deadline=5.0)
                self.assertIsNotNone(k.lost_at)
                self.assertLess(k.lost_at, self.deadline_at)
                # Refused by the custody check, not the overall deadline.
                self.assertLess(self.refused_at, self.deadline_at)
                self.assertLess(self.refused_at - k.lost_at, 2.5)
                self.assertEqual(len(k.dprocs), i + 1)
                self.assertEqual(k.dprocs[i].returncode, -signal.SIGKILL)

    def test_detached_delayed_zero_exit_crosses_slices(self):
        h = asym()
        k = Kids(h)
        k.det_mode, k.det_delay = ("late", "late"), (3 * cm.WAIT, 3 * cm.WAIT)
        self.assertEqual(self.run_kids(k),
                         cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual([p.returncode for p in k.procs], [0, 0, 0, 0])
        self.assert_clean(k)

    def test_spawn_raises_redacted(self):
        for i in (0, 1):
            with self.subTest(i=i):
                k = Kids(asym())
                k.det_fail_at = i
                self.refused(k, spawns=i + 1)
                self.assertEqual(len(k.dprocs), i)

    def test_custody_lost_on_spawn_reaps(self):
        for i in (0, 1):
            with self.subTest(i=i):
                k = Kids(asym())
                k.det_lost_at = i
                self.refused(k, spawns=i + 1)
                self.assertEqual(len(k.dprocs), i + 1)

    def test_spawn_returns_non_popen(self):
        k = Kids(asym())
        k.start_detached = lambda i, argv: (
            k.calls.append(("spawn", i, argv)), object())[1]
        self.refused(k, spawns=1)

    def test_detached_aliased_stderr(self):
        k = Kids(asym())
        k.det_err = ("78", "")
        k.start_detached = alias_stderr(self, k.start_detached)
        self.refused(k, spawns=1)

    def test_regular_file_instead_of_pipe(self):
        for which in ("stdout", "stderr"):
            with self.subTest(which=which):
                k = Kids(asym())
                orig = k.start_detached

                def substitute(i, argv):
                    p = orig(i, argv)
                    stream = getattr(p, which)
                    with stream:
                        data = stream.read()
                    f = tempfile.TemporaryFile()
                    setattr(p, which, f)
                    f.write(data)
                    f.seek(0)
                    return p

                k.start_detached = substitute
                self.refused(k, spawns=1)

    def test_reentry_refused(self):
        for probe in (0, 1):
            with self.subTest(probe=probe):
                self.check_reentry(probe)

    def check_reentry(self, probe):
        k = Kids(asym())
        holder = {}
        orig = k.start_detached

        def nested(i, argv):
            p = orig(i, argv)
            if i != probe:
                return p
            try:
                holder["inner"] = holder["det"](i, argv)
            except Exception as e:  # noqa: BLE001
                holder["err"] = type(e).__name__
            return p

        k.start_detached = nested
        # Capture the wrapper by intercepting collect_processes' detached arg.
        real_cp = cp.collect_processes

        def capture(m, s, r, det, it, dl, on_joined=None):
            holder["det"] = det
            return real_cp(m, s, r, det, it, dl, on_joined=on_joined)
        cp.collect_processes = capture
        try:
            self.refused(k, spawns=probe + 1)
        finally:
            cp.collect_processes = real_cp
        self.assertNotIn("inner", holder)
        self.assertEqual(holder.get("err"), "_Fail")

    def test_ready_false_spawns_nothing(self):
        self.refused(Kids(asym(), ready=False), spawns=0)

    def test_non_callable_start_detached(self):
        k = Kids(asym())
        m = make()
        with self.assertRaises(cm.MeasureError):
            cp.collect_children(m, k.start_one, k.detached_ready, None,
                                k.intact, time.monotonic() + 5)
        self.addCleanup(CopyProcess.fallback, k)
        self.assertEqual(m._state, "dead")
        self.assertEqual(k.calls, [])


if __name__ == "__main__":
    unittest.main()
