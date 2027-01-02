"""Tests for copy_measure.py with injected callbacks (stdlib only, no execution)."""

import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_measure as cm  # noqa: E402
import copy_usage as cu  # noqa: E402
from test_copy_usage import (  # noqa: E402
    CHUNK, E, HELD_DT, MiB, held_tgt, side, src_side, tgt_side)

RUN = "0123456789abcdef0123456789abcdef"
HOSTS = ("csi12345678", "csi87654321")
LEFT = HOSTS[0]


def lvm(c):
    return "-".join([c * 6] + [c * 4] * 5 + [c * 6])


def boot(c):
    return f"{c * 8}-{c * 4}-{c * 4}-{c * 4}-{c * 12}"


MADE = (("vm-a", HOSTS[0], boot("1"), lvm("A"), lvm("B"), lvm("C")),
        ("vm-b", HOSTS[1], boot("2"), lvm("D"), lvm("E"), lvm("F")))
INIT = (boot("3"), boot("4"))
PLAN = " ".join(
    ["agree2", RUN, "1 42 1 134217728 2 262056"]
    + [f"{i} {MADE[i][1]} {MADE[i][2]} {INIT[i]} {MADE[i][3]} {MADE[i][4]} {MADE[i][5]}"
       for i in range(2)]) + "\n"
SAMPLES_SRC = 6


def enc(lines):
    return ("\n".join(lines) + "\n").encode()


class Harness:
    def __init__(self, src=None, tgt=None):
        self.src = src if src is not None else src_side()
        self.tgt = tgt if tgt is not None else tgt_side()
        self.calls = []
        self.alive = True
        self.mon = None
        self.det = {}

    def observe(self, argvs):
        self.calls.append(("observe", argvs))
        if self.mon is not None:
            return self.mon
        return ((0, enc(self.src[:-1]), b""), (0, enc(self.tgt[:-1]), b""))

    def detached(self, i, argv):
        self.calls.append(("detached", i, argv))
        if i in self.det:
            return self.det[i]
        return (0, enc([(self.src, self.tgt)[i][-1]]), b"")

    def intact(self):
        return self.alive


def make(samples=SAMPLES_SRC, **kw):
    args = dict(run=RUN, hosts=HOSTS, made=MADE, init_boots=INIT, plan=PLAN,
                samples=samples)
    args.update(kw)
    return cm.Measurement(**args)


class CopyMeasure(unittest.TestCase):
    def refuse(self, m, h):
        with self.assertRaises(cm.MeasureError) as cx:
            m.collect(h.observe, h.detached, h.intact)
        self.assertIsNone(cx.exception.__cause__)
        for v in (PLAN, RUN, LEFT):
            self.assertNotIn(v.strip(), str(cx.exception))
        # Permanently poisoned: no further dispatch.
        n = len(h.calls)
        with self.assertRaises(cm.MeasureError):
            m.collect(h.observe, h.detached, h.intact)
        self.assertEqual(len(h.calls), n)

    @staticmethod
    def same_count():
        return Harness(src=src_side(), tgt=side(
            0, [("Joined", 0), ("SyncTarget", 1), ("SyncTarget", 2), ("Established", E),
                ("Established", E), ("Established", E)],
            [(0, 0)] * 6, [(MiB, MiB)] * 6))

    def test_full_and_exact_argv(self):
        h = Harness(tgt=side(0, [("Joined", 0), ("SyncTarget", 500), ("Established", E)]
                             + [("Established", E)] * 3,
                             [(0, 0), (0, 64 * 1024)] + [(128 * MiB, 128 * MiB)] * 4,
                             [(MiB, MiB)] * 6))
        out = make().collect(h.observe, h.detached, h.intact)
        expect = cu.compare(enc(h.src + h.tgt), LEFT)
        self.assertEqual(out, expect)
        self.assertIn(f"detached_mapped={128 * MiB}", out.splitlines()[1])
        self.assertEqual(h.calls[0], ("observe", (
            ("guest_inventory", "monitor-copy", lvm("A"), lvm("B"), HOSTS[0], "6"),
            ("guest_inventory", "monitor-copy", lvm("D"), lvm("E"), HOSTS[1], "6"))))
        for i in range(2):
            self.assertEqual(h.calls[1 + i], ("detached", i, (
                "guest_inventory", "check-allocation-pair", "--run", RUN,
                MADE[i][3], MADE[i][4], HOSTS[i], HOSTS[0], HOSTS[1], MADE[i][5],
                INIT[i], PLAN[:-1])))
        self.assertEqual(len(h.calls), 3)

    def test_held_free_space_boundary(self):
        h = Harness(src=src_side(dt=256 * MiB), tgt=held_tgt())
        out = make().collect(h.observe, h.detached, h.intact)
        self.assertEqual(out, cu.compare(enc(h.src + h.tgt), LEFT))
        self.assertEqual(len(h.calls), 3)

    def test_held_insufficient_refused_before_detached(self):
        low = [(CHUNK, CHUNK)] * 6
        cases = (
            (src_side(dt=256 * MiB - CHUNK), held_tgt()),
            (src_side(), held_tgt(dt=HELD_DT - CHUNK)),
            (src_side(), tgt_side(dt=128 * MiB)),
            (src_side(), held_tgt(dt=HELD_DT - CHUNK, lvm=[(CHUNK, MiB)] * 6,
                                  data=low[:5] + [(CHUNK, 128 * MiB)])),
            (src_side(), held_tgt(data=low, lvm=[(CHUNK, MiB)] * 5
                                  + [(CHUNK, 4 * MiB + 4096)])),
        )
        for src, tgt in cases:
            h = Harness(src=src, tgt=tgt)
            self.refuse(make(), h)
            self.assertEqual([c[0] for c in h.calls], ["observe"])

    def test_last_joined_dip_cannot_hide_copy_growth(self):
        phases = [("Joined", 0), ("Joined", 0), ("SyncTarget", 1),
                  ("Established", E), ("Established", E), ("Established", E)]
        for extra in (0, 4096):
            # Lifetime starts at 2 MiB. The copy starts at 1 MiB and
            # peaks on the post guard of the first Established sample.
            high = (2 * MiB, 2 * MiB)
            meta = [high, (MiB, MiB), high, (2 * MiB, 2 * MiB + extra), high, high]
            h = Harness(tgt=side(0, phases, [(CHUNK, CHUNK)] * 6, meta))
            if extra:
                self.refuse(make(), h)
                self.assertEqual([c[0] for c in h.calls], ["observe"])
            else:
                result = make().collect(h.observe, h.detached, h.intact)
                self.assertIn("window_meta_growth=1048576", result)
                self.assertEqual(len(h.calls), 3)

    def test_sparse(self):
        h = self.same_count()
        out = make().collect(h.observe, h.detached, h.intact)
        self.assertIn("detached_mapped=0", out.splitlines()[1])

    def test_bad_parameters(self):
        z = "0" * 32
        bad = [dict(run=z), dict(run=RUN.upper()), dict(hosts=(HOSTS[0], HOSTS[0])),
               dict(hosts=HOSTS[::-1]), dict(hosts=list(HOSTS)),
               dict(made=(MADE[0], MADE[0])), dict(made=MADE[::-1]),
               dict(made=(MADE[0], ("vm-a",) + MADE[1][1:])),
               dict(init_boots=INIT[::-1]), dict(init_boots=(INIT[0], INIT[0])),
               dict(init_boots=(INIT[0], boot("5"))),
               dict(plan=PLAN[:-1]), dict(plan=PLAN.replace(RUN, "f" * 32)),
               dict(samples=2), dict(samples=61), dict(samples=True), dict(samples="6")]
        for kw in bad:
            with self.assertRaises(cm.MeasureError, msg=str(kw.keys())):
                make(**kw)

    def test_sample_count_mismatch(self):
        h = Harness()  # target has 4 samples, source 6
        self.refuse(make(), h)
        self.assertEqual([c[0] for c in h.calls], ["observe"])
        h = self.same_count()
        self.refuse(make(samples=5), h)

    def test_wrong_direction_and_left(self):
        h = self.same_count()
        h.src, h.tgt = h.tgt, h.src
        self.refuse(make(), h)
        self.assertEqual(len(h.calls), 1)
        h = self.same_count()
        h.src = [x.replace(f" copy {LEFT} ", f" copy {HOSTS[1]} ") for x in h.src]
        self.refuse(make(), h)

    def test_failed_or_noisy_monitor(self):
        good = self.same_count()
        a, b = good.observe(None)
        for mon in ((a, (1, b[1], b"")), (a, (0, b[1], b"warn")), (a, (False, b[1], b"")),
                    (a, (0, b[1].decode(), b"")), (a,), (a, b, b), [a, b],
                    (a, (0, b[1], b"", 0)), (a, (0, b[1] + b"x" * cu.MAX_INPUT, b"")),
                    (a, (0, b[1][:-1], b""))):
            h = self.same_count()
            h.mon = mon
            self.refuse(make(), h)
            self.assertEqual(len(h.calls), 1)

    def test_missing_summary_not_synthesized(self):
        h = self.same_count()
        h.mon = ((0, enc(h.src[:-2]), b""), (0, enc(h.tgt[:-1]), b""))
        self.refuse(make(), h)
        self.assertEqual(len(h.calls), 1)

    def test_malformed_first_mapping_stops_second(self):
        for r in ((0, b"mapped_bytes=1 budget_bytes=134217728\n", b""),
                  (0, b"mapped_bytes=0 budget_bytes=134217728\n", b""),
                  (0, b"", b""), (2, b"", b""), (0, b"x\n", b"err")):
            h = self.same_count()
            h.det[0] = r
            self.refuse(make(), h)
            self.assertEqual([c[0] for c in h.calls], ["observe", "detached"])

    def test_raised_callback(self):
        h = self.same_count()

        def boom(*a):
            h.calls.append("boom")
            raise RuntimeError(PLAN)
        self.refuse(make(), type("H", (), dict(
            observe=staticmethod(boom), detached=h.detached, intact=h.intact,
            calls=h.calls))())
        self.assertEqual(h.calls, ["boom"])

    def test_late_custody_loss(self):
        for at in range(1, 4):
            h = self.same_count()
            orig = h.detached if at > 1 else h.observe
            seen = []

            def wrap(*a, orig=orig, at=at):
                seen.append(1)
                r = orig(*a)
                if len(h.calls) == at:
                    h.alive = False
                return r
            if at == 1:
                h.observe = wrap
            else:
                h.detached = wrap
            self.refuse(make(), h)
            self.assertEqual(len(h.calls), at)

    def test_intact_must_be_literal_true(self):
        h = self.same_count()
        h.alive = 1
        self.refuse(make(), h)
        self.assertEqual(h.calls, [])

    def test_intact_failure_is_opaque(self):
        h = self.same_count()

        def lost():
            raise RuntimeError(PLAN)

        h.intact = lost
        self.refuse(make(), h)
        self.assertEqual(h.calls, [])

    def test_reentry_at_every_custody_check(self):
        control = self.same_count()
        checks = []
        make().collect(control.observe, control.detached, lambda: checks.append(1) is None)
        self.assertTrue(checks)
        for at in range(len(checks)):
            h, m, seen = self.same_count(), make(), []

            def reenter():
                if len(seen) == at:
                    with self.assertRaises(cm.MeasureError):
                        m.collect(h.observe, h.detached, h.intact)
                seen.append(1)
                return True

            h.intact = reenter
            self.refuse(m, h)
            self.assertEqual(len(seen), at + 1)

    def test_swallowed_reentry_and_replay(self):
        m = make()
        h = self.same_count()
        inner = h.observe

        def reenter(argvs):
            try:
                m.collect(h.observe, h.detached, h.intact)
            except cm.MeasureError:
                pass
            return inner(argvs)
        h.observe = reenter
        self.refuse(m, h)
        self.assertEqual([c[0] for c in h.calls], ["observe"])
        # Replay after success is refused without dispatch.
        m = make()
        h = self.same_count()
        m.collect(h.observe, h.detached, h.intact)
        n = len(h.calls)
        with self.assertRaises(cm.MeasureError):
            m.collect(h.observe, h.detached, h.intact)
        self.assertEqual(len(h.calls), n)


class Pipes:
    """Real os.pipe pairs with bounded test-only writer threads (no processes)."""

    def __init__(self, payloads, status=(0, 0), gate=False, timeout=3.0):
        # payloads: [(out0, err0), (out1, err1)]; None means a silent writer.
        self.status = status
        self.calls = []
        self.alive = True
        self.done0 = threading.Event()
        self.pairs, self.threads, self.wends = [], [], []
        for i, pair in enumerate(payloads):
            ends = []
            for j, data in enumerate(pair):
                r, w = os.pipe()
                os.set_blocking(r, False)
                ends.append(r)
                self.wends.append(w)
                if data is not None:
                    after = self.done0 if (gate and i == 1) else None
                    sig = self.done0 if (gate and (i, j) == (0, 0)) else None
                    t = threading.Thread(target=self.write, daemon=True,
                                         args=(w, data, after, sig))
                    self.threads.append(t)
            self.pairs.append(tuple(ends))
        self.fds = tuple(self.pairs)
        self.closed_w = set()
        self.lock = threading.Lock()
        self.timeout = timeout

    def write(self, w, data, after, sig):
        try:
            if after is not None and not after.wait(self.timeout):
                return
            for k in range(0, len(data), 7):  # fragmented
                os.write(w, data[k:k + 7])
        except OSError:
            pass
        finally:
            if sig is not None:
                sig.set()
            self.close_w(w)

    def close_w(self, w):
        with self.lock:
            if w not in self.closed_w:
                self.closed_w.add(w)
                os.close(w)

    def start(self, argvs):
        self.calls.append(("start", argvs))
        for t in self.threads:
            t.start()
        return self.fds

    def finish(self):
        self.calls.append(("finish",))
        return self.status

    def detached(self, i, argv):
        self.calls.append(("detached", i))
        return self.det(i)

    def intact(self):
        return self.alive

    def cleanup(self):
        # Controller duty: close read ends (unblocks writers), join, close rest.
        for p in self.pairs:
            for r in p:
                os.close(r)
        for t in self.threads:
            if t.ident is not None:
                t.join(self.timeout)
        for w in self.wends:
            self.close_w(w)
        return all(not t.is_alive() for t in self.threads)


class CopyMeasurePipes(unittest.TestCase):
    def run_pipes(self, p, h, deadline=5.0):
        p.det = lambda i: h.detached(i, None)
        try:
            return cm.collect_pipes(make(), p.start, p.finish, p.detached,
                                    p.intact, time.monotonic() + deadline)
        finally:
            self.assertTrue(p.cleanup())

    def payloads(self, h):
        return [(enc(h.src[:-1]), b""), (enc(h.tgt[:-1]), b"")]

    def refused(self, p, h, deadline=5.0):
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_pipes(p, h, deadline)
        self.assertIsNone(cx.exception.__cause__)
        self.assertIsNone(cx.exception.__context__)
        self.assertNotIn(("detached", 0), p.calls)

    def test_sparse_fragmented_and_gated(self):
        h = CopyMeasure.same_count()
        p = Pipes(self.payloads(h), gate=True)
        out = self.run_pipes(p, h)
        self.assertEqual(out, make().collect(h.observe, h.detached, h.intact))
        self.assertIn("detached_mapped=0", out.splitlines()[1])
        self.assertEqual([c[0] for c in p.calls],
                         ["start", "finish", "detached", "detached"])

    def test_silent_peer_times_out(self):
        h = CopyMeasure.same_count()
        pl = self.payloads(h)
        p = Pipes([pl[0], (None, b"")])
        t0 = time.monotonic()
        self.refused(p, h, deadline=0.5)
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertNotIn(("finish",), p.calls)

    def test_stderr_refused(self):
        h = CopyMeasure.same_count()
        pl = self.payloads(h)
        self.refused(Pipes([pl[0], (pl[1][0], b"x")]), h)

    def test_oversize_refused(self):
        h = CopyMeasure.same_count()
        big = b"a" * (cu.MAX_INPUT + 1)
        self.refused(Pipes([(big, b""), self.payloads(h)[1]]), h)

    def test_wrong_order_refused(self):
        h = CopyMeasure.same_count()
        pl = self.payloads(h)
        self.refused(Pipes([pl[1], pl[0]]), h)

    def test_premature_eof_refused(self):
        h = CopyMeasure.same_count()
        pl = self.payloads(h)
        self.refused(Pipes([(pl[0][0][:-20], b""), pl[1]]), h)

    def test_bad_status_refused(self):
        h = CopyMeasure.same_count()
        for st in ((0, 1), (False, 0), (0,), [0, 0], (0, 0, 0)):
            p = Pipes(self.payloads(h), status=st)
            self.refused(p, h)
            self.assertIn(("finish",), p.calls)

    def test_custody_loss_refused(self):
        h = CopyMeasure.same_count()
        p = Pipes(self.payloads(h))
        p.alive = 1
        self.refused(p, h)
        self.assertEqual(p.calls, [])

    def test_alias_and_blocking_fd_refused(self):
        h = CopyMeasure.same_count()
        p = Pipes(self.payloads(h))
        real = p.fds
        p.fds = ((real[0][0], real[0][0]), real[1])
        self.refused(p, h)
        p = Pipes(self.payloads(h))
        os.set_blocking(p.fds[1][1], True)
        self.refused(p, h)

    def test_reentry_and_bad_deadline(self):
        h = CopyMeasure.same_count()
        p = Pipes(self.payloads(h))
        m = make()
        p.det = lambda i: h.detached(i, None)
        try:
            for dl in (float("inf"), True, None, time.monotonic() - 1):
                with self.assertRaises(cm.MeasureError):
                    cm.collect_pipes(make(), p.start, p.finish, p.detached,
                                     p.intact, dl)
            self.assertEqual(p.calls, [])
            m._state = "busy"
            with self.assertRaises(cm.MeasureError):
                cm.collect_pipes(m, p.start, p.finish, p.detached, p.intact,
                                 time.monotonic() + 5)
            self.assertEqual(p.calls, [])
            self.assertEqual(m._state, "dead")
        finally:
            self.assertTrue(p.cleanup())

    def test_caught_reentry_during_final_custody_check(self):
        h = CopyMeasure.same_count()
        p = Pipes(self.payloads(h))
        m = make()
        seen = []

        def intact():
            seen.append(m._state)
            if len(h.calls) == 2:
                with self.assertRaises(cm.MeasureError):
                    m.collect(h.observe, h.detached, h.intact)
            return True

        try:
            with self.assertRaises(cm.MeasureError):
                cm.collect_pipes(m, p.start, p.finish, h.detached, intact, time.monotonic() + 5)
            self.assertEqual(len(h.calls), 2)
            self.assertEqual(set(seen), {"busy"})
            self.assertEqual(m._state, "dead")
        finally:
            self.assertTrue(p.cleanup())

    def test_detached_after_deadline_refused(self):
        h = CopyMeasure.same_count()
        p = Pipes(self.payloads(h))

        def slow(i):
            time.sleep(0.6)
            return h.detached(i, None)
        try:
            with self.assertRaises(cm.MeasureError):
                cm.collect_pipes(make(), p.start, p.finish,
                                 lambda i, a: (p.calls.append(("det", i)), slow(i))[1],
                                 p.intact, time.monotonic() + 0.5)
            self.assertEqual([c for c in p.calls if c[0] == "det"], [("det", 0)])
        finally:
            self.assertTrue(p.cleanup())


class Staged(Pipes):
    """Writers send `head`, then withhold `tail` until the notice (go).

    Order of heads/tails: out0, err0, out1, err1. A tail of None closes
    right after the head without waiting.
    """

    def __init__(self, heads, tails, ret=True, timeout=3.0):
        super().__init__([(None, None), (None, None)], timeout=timeout)
        self.go = threading.Event()
        self.ret = ret
        for w, head, tail in zip(self.wends, heads, tails):
            self.threads.append(threading.Thread(
                target=self.stage, daemon=True, args=(w, head, tail)))

    def stage(self, w, head, tail):
        try:
            for k in range(0, len(head), 7):  # fragmented
                os.write(w, head[k:k + 7])
            if tail is not None and self.go.wait(self.timeout):
                for k in range(0, len(tail), 7):
                    os.write(w, tail[k:k + 7])
        except OSError:
            pass
        finally:
            self.close_w(w)

    def on_joined(self, *args):
        self.calls.append(("joined",) + args)
        self.go.set()
        r = self.ret
        return r() if callable(r) else r


class CopyMeasureJoinedNotice(unittest.TestCase):
    def run_staged(self, p, h, deadline=5.0, m=None):
        p.det = lambda i: h.detached(i, None)
        try:
            return cm.collect_pipes(m or make(), p.start, p.finish, p.detached,
                                    p.intact, time.monotonic() + deadline,
                                    on_joined=p.on_joined)
        finally:
            # On refusal no notice wakes the staged writers. Release them
            # before joining so their wait cannot race the join timeout.
            p.go.set()
            self.assertTrue(p.cleanup())

    def refused(self, p, h, deadline=5.0, notices=0):
        m = make()
        with self.assertRaises(cm.MeasureError) as cx:
            self.run_staged(p, h, deadline, m)
        self.assertIsNone(cx.exception.__cause__)
        self.assertIsNone(cx.exception.__context__)
        self.assertEqual(sum(c[0] == "joined" for c in p.calls), notices)
        if notices == 0:
            self.assertNotIn(("finish",), p.calls)
        self.assertFalse(any(c[0] == "detached" for c in p.calls))
        self.assertEqual(m._state, "dead")

    @staticmethod
    def split(h, k0=1, k1=1):
        s, t = enc(h.src[:-1]), enc(h.tgt[:-1])
        cut = lambda b, k: len(b"".join(b.splitlines(True)[:k]))  # noqa: E731
        a, b = cut(s, k0), cut(t, k1)
        return [s[:a], b"", t[:b], b""], [s[a:], b"", t[b:], b""]

    def test_one_notice_then_final_peaks(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        p = Staged(heads, tails)
        out = self.run_staged(p, h)
        self.assertEqual(out, make().collect(h.observe, h.detached, h.intact))
        self.assertEqual([c[0] for c in p.calls],
                         ["start", "joined", "finish", "detached", "detached"])
        self.assertEqual(p.calls[1], ("joined",))

    def test_fragmented_baseline_never_notifies(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        heads[2] = heads[2][:-1]  # pending partial row on target
        self.refused(Staged(heads, tails, timeout=1.0), h, deadline=0.5)

    def _preloaded(self, heads, tails):
        # Make every head readable before the first select. Separate writer
        # threads could otherwise deliver the offending bytes after notice.
        p = Staged([b""] * 4, tails, timeout=1.0)
        for fd, head in zip(p.wends, heads):
            self.assertLessEqual(len(head), 1024)
            self.assertEqual(os.write(fd, head), len(head))
        return p

    def test_early_active_refused(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h, 1, 2)  # target Joined then SyncTarget
        self.refused(self._preloaded(heads, tails), h, deadline=1.0)

    def test_wrong_peer_refused(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        heads[0], heads[2] = heads[2], heads[0]
        self.refused(Staged(heads, tails, timeout=1.0), h, deadline=1.0)

    def test_changed_geometry_refused(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        heads[0] = heads[0].replace(b"meta_total=8388608", b"meta_total=4194304")
        self.refused(Staged(heads, tails, timeout=1.0), h, deadline=1.0)

    def test_stderr_before_notice_refused(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        heads[3] = b"x"
        self.refused(self._preloaded(heads, tails), h, deadline=1.0)

    def test_premature_eof_refused(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        heads[2], tails[2] = heads[2][:-1], None
        self.refused(Staged(heads, tails, timeout=1.0), h, deadline=1.0)

    def test_false_or_throwing_callback_refused(self):
        def boom():
            raise RuntimeError("x")
        for ret in (False, 1, None, boom):
            with self.subTest(ret=ret):
                h = CopyMeasure.same_count()
                heads, tails = self.split(h)
                self.refused(Staged(heads, tails, ret=ret), h, notices=1)

    def test_late_callback_refused(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        p = Staged(heads, tails)

        def late():
            p.alive = False
            return True
        p.ret = late
        self.refused(p, h, notices=1)

    def test_caught_reentry_poisons(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        p = Staged(heads, tails)
        m = make()

        def reenter():
            try:
                m.collect(h.observe, h.detached, h.intact)
            except cm.MeasureError:
                pass
            return True
        p.ret = reenter
        with self.assertRaises(cm.MeasureError):
            self.run_staged(p, h, m=m)
        self.assertEqual(m._state, "dead")
        self.assertFalse(any(c[0] == "detached" for c in p.calls))

    def test_later_drift_refused(self):
        h = CopyMeasure.same_count()
        heads, tails = self.split(h)
        tails[2] = b"".join(tails[2].splitlines(True)[:-1])
        self.refused(Staged(heads, tails), h, notices=1)

    def test_default_and_keyword_only(self):
        # Default path is covered by CopyMeasurePipes; the notice is keyword-only.
        with self.assertRaises(TypeError):
            cm.collect_pipes(make(), *(lambda *a: None,) * 4,
                             time.monotonic() + 5, lambda: True)
        with self.assertRaises(cm.MeasureError):
            cm.collect_pipes(make(), *(lambda *a: None,) * 4,
                             time.monotonic() + 5, on_joined=1)


if __name__ == "__main__":
    unittest.main()
