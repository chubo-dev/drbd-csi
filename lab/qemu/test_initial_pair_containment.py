"""Inert tests for initial_pair_containment: real owner/watcher two-hop path,
fake bounded pair guardian via the private seam. No QEMU, no signals by PID."""
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import initial_containment as C  # noqa: E402
import initial_launch as L  # noqa: E402
import initial_pair_containment as P  # noqa: E402
import initial_qmp  # noqa: E402

BOUND = min(8.0, initial_qmp.LIMIT * 0.9)

FAKE = r'''
import os, sys, time
sys.path.insert(0, sys.argv[1])
import initial_pair_containment as p
from initial_pair_guardian import Paired
mode = sys.argv[2]

def run(plans, idents, knowns, parent, deadline, admit, record):
    if mode == "pipeline":
        import json
        os.write(json.loads(sys.argv[-1])["control_fd"], b"A0R0")
        return None
    if mode == "stall":
        time.sleep(60)
    ok = admit(0) and record(0, 4242 if mode != "zero" else 0)
    if mode == "missing":
        ok = ok and admit(1)
    elif mode == "dup":
        ok = ok and admit(1) and record(1, 4242)
    else:
        ok = ok and admit(1) and record(1, 4343)
    exits = (0, 0, 0) if mode != "uncertain" else (0, None, 0)
    return Paired(cause="done", observed=True, disposed=bool(ok),
                                 reaped=True, reclaimed=True, procs=None, exits=exits)

sys.exit(p._pair_guardian_main(sys.argv[-1], _run=run))
'''


@unittest.skipUnless(C._shared_clock(), "shared monotonic clock required")
class PairContainment(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.fake = os.path.join(self.tmp, "fake.py")
        with open(self.fake, "w") as f:
            f.write(FAKE)
        self.fds = []
        self.pr, self.pw = os.pipe()
        self.fds += [self.pr, self.pw]
        self.base = self.null()
        self.addCleanup(self._close)

    def _close(self):
        for fd in self.fds:
            try:
                os.close(fd)
            except OSError:
                pass

    def null(self):
        fd = os.open(os.devnull, os.O_RDONLY)
        self.fds.append(fd)
        return fd

    def plan(self, port):
        return L.Plan(directory=os.path.join(self.tmp, "missing"), dir_fd=self.null(),
                      vm_fd=self.null(), data_fd=self.null(), seed_fd=self.null(),
                      host="h", uuid="u%d" % port, mac="m", port=port, base_fd=self.base,
                      base_path=os.path.join(self.tmp, "base"), base_sha512="0")

    def start(self, mode, plans=None, deadline=None):
        d = time.monotonic() + BOUND if deadline is None else deadline
        plans = plans or (self.plan(1), self.plan(2))
        seam = [sys.executable, "-I", "-B", self.fake, P.HERE, mode]
        return P._launch(plans, ("/i0", "/i1"), ("/k0", "/k1"), self.pr, d, _guardian=seam), plans

    def finish(self, h, admit=lambda i: True, record=lambda i, pid: True):
        try:
            return h.consume(admit, record)
        finally:
            if h.proc.poll() is None:
                h.proc.wait(timeout=BOUND + 5)

    def test_success_disposes_once(self):
        h, _ = self.start("ok")
        seen = []
        d = self.finish(h, lambda i: seen.append(("A", i)) or True,
                        lambda i, pid: seen.append(("R", i, pid)) or True)
        self.assertEqual(d, C.Disposal(True, "disposed"))
        self.assertEqual(seen, [("A", 0), ("R", 0, 4242), ("A", 1), ("R", 1, 4343)])
        self.assertEqual(h.consume(None, None).disposed, False)

    def test_callback_rejection_and_truthy_non_true(self):
        for rec in (lambda i, pid: False, lambda i, pid: 1, lambda i, pid: 1 / 0):
            h, _ = self.start("ok")
            self.assertEqual(self.finish(h, record=rec), C.Disposal(False, "callback"))

    def test_malformed_protocol(self):
        for mode, cause in (("missing", "protocol"), ("dup", "pid"), ("zero", "protocol")):
            h, _ = self.start(mode)
            self.assertEqual(self.finish(h).cause, cause, mode)

    def test_pipelined_request_never_admitted(self):
        h, _ = self.start("pipeline")
        seen = []
        self.assertFalse(self.finish(h, admit=lambda i: seen.append(i) is None).disposed)
        self.assertEqual(seen, [])

    def test_uncertain_result_never_disposes(self):
        h, _ = self.start("uncertain")
        self.assertFalse(self.finish(h).disposed)

    def test_stalled_guardian_hits_deadline(self):
        h, _ = self.start("stall", deadline=time.monotonic() + 1.0)
        self.assertFalse(self.finish(h).disposed)

    def lose_parent(self):
        # Remove from cleanup first so a reused fd number is never closed twice.
        self.fds.remove(self.pw)
        os.close(self.pw)

    def test_parent_lost(self):
        h, _ = self.start("stall")
        self.lose_parent()
        self.assertFalse(self.finish(h).disposed)

    def test_interrupt_retires_fds_once(self):
        for exc in (KeyboardInterrupt, SystemExit):
            h, _ = self.start("ok")
            ctl, reader, progress = h._ctl, h._obs._reader, h._prog
            seen = []

            def admit(i, exc=exc):
                if i == 1:
                    raise exc("secret")
                return True
            with self.assertRaises(exc):
                self.finish(h, admit=admit, record=lambda i, pid: seen.append(i) is None)
            self.assertEqual(seen, [0])
            self.assertIsNone(h._ctl)
            self.assertIsNone(h._obs._reader)
            self.assertTrue(h._obs._used)
            for fd in (ctl, reader, progress):
                with self.assertRaises(OSError):
                    os.fstat(fd)
            self.assertEqual(h.consume(lambda i: True, lambda i, pid: True),
                             C.Disposal(False, "consumed"))
            self.assertIsNotNone(h.proc.poll())

    def test_no_second_guest_after_refusal(self):
        h, _ = self.start("ok")
        seen = []
        d = self.finish(h, admit=lambda i: i == 0,
                        record=lambda i, pid: seen.append(i) is None)
        self.assertEqual(d, C.Disposal(False, "callback"))
        self.assertEqual(seen, [0])

    def test_second_plan_identity_drift(self):
        h, plans = self.start("ok")
        r, w = os.pipe()
        self.fds += [r, w]

        def admit(i):
            if i == 1:
                os.dup2(r, plans[1].vm_fd)  # swap the second plan's pinned fd
            return True
        self.assertEqual(self.finish(h, admit=admit), C.Disposal(False, "plan-fd"))

    def test_reentry_even_caught(self):
        h, _ = self.start("ok")

        def admit(i):
            try:
                h.consume(admit, lambda i, pid: True)
            except Exception:
                pass
            return True
        seen = []
        result = self.finish(h, admit=admit, record=lambda *a: seen.append(a) is None)
        self.assertEqual(result, C.Disposal(False, "reentry"))
        self.assertEqual(seen, [])

    def test_spawn_failure_closes_both_pipes(self):
        from unittest.mock import patch
        pipe, ends = os.pipe, []

        def track():
            pair = pipe()
            ends.extend(pair)
            return pair

        with patch.object(P.os, "pipe", track), patch.object(
                P.subprocess, "Popen", side_effect=OSError("spawn")):
            with self.assertRaisesRegex(OSError, "spawn"):
                self.start("ok")
        self.assertEqual(len(ends), 4)
        for fd in ends:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_refused_before_spawn(self):
        a, b = self.plan(1), self.plan(2)
        alias = L.Plan(**{**a.__dict__, "vm_fd": b.vm_fd})
        for plans, d in (((a, b), time.monotonic() + BOUND + initial_qmp.LIMIT),
                         ((a, b), int(time.monotonic() + 2)),
                         ((a, b), time.monotonic() - 1),
                         ((a,), time.monotonic() + BOUND),
                         ((alias, b), time.monotonic() + BOUND)):
            with self.assertRaises(L.LaunchError):
                P._launch(plans, ("/i0", "/i1"), ("/k0", "/k1"), self.pr, d, _guardian=["x"])
        self.lose_parent()
        with self.assertRaises(L.LaunchError):
            P._launch((a, b), ("/i0", "/i1"), ("/k0", "/k1"), self.pr, time.monotonic() + BOUND, _guardian=["x"])



# Exercise the real owner, watcher, pair guardian, observer and scan protocol.
# Substitute scripted peers, SSH responders and host observations only.
INTEGRATED = r"""
import subprocess, sys
sys.path.insert(0, sys.argv[1])
import initial_pair_containment as pc
import initial_pair_guardian as pg
from test_initial_pair_guardian import PEER, SESSION

real_pair = pg.run_pair

def run(plans, *args, **opts):
    cmd = [sys.executable, "-I", "-B", "-c"]
    peers = iter(plans)
    def spawn(argv, **kwargs):
        p = next(peers)
        if argv != pg.L.argv(p):
            raise ValueError()
        return subprocess.Popen(cmd + [PEER, pg.HERE, p.uuid, p.host], **kwargs)
    return real_pair(plans, *args, **opts, _popen=spawn, _bind=lambda port: True,
                     _session=cmd + [SESSION, pg.HERE])

pg.run_pair = run
sys.exit(pc._pair_guardian_main(sys.argv[-1]))
"""


@unittest.skipUnless(C._shared_clock(), "shared monotonic clock required")
class PairedScan(unittest.TestCase):
    def test_contained_scan(self):
        self.exercise(INTEGRATED, None, 2)

    def test_first_and_second_handshake_failure(self):
        for i in (0, 1):
            with self.subTest(i=i):
                src = INTEGRATED.replace("p.uuid, p.host",
                    f"('CANARY' if p is plans[{i}] else p.uuid), p.host")
                self.exercise(src, "observer-node%d-handshake" % i, i + 1,
                              "opened-0" if i else None)

    def test_scan_failure(self):
        src = INTEGRATED.replace("def run(plans,",
            'SESSION = SESSION.replace("blank-v1", "CANARY")\ndef run(plans,')
        self.exercise(src, "observer-scan", 2, "authenticated-1")

    def test_cutoff_between_scans(self):
        # The group deadline can kill the observer before it reports a fault.
        # Stall immediately after the first successful scan, before the next.
        inject = """
mark = original._mark
def stall(self, stage):
    mark(self, stage)
    if stage == b"E":
        import time
        time.sleep(60)
original._mark = stall
"""
        src = INTEGRATED.replace("def run(plans,",
            "SESSION = SESSION.replace('def observer(', " + repr(inject) +
            " + 'def observer(')\ndef run(plans,")
        self.exercise(src, None, 2, "scanned-0", cutoff=True)

    def exercise(self, source, fault, count, progress=None, *, cutoff=False):
        import test_initial_launch as launch

        a, b = launch.Base(), launch.Base()
        for fixture in (a, b):
            fixture.setUp()
            self.addCleanup(fixture.tearDown)
        launch.qcow2(os.path.join(b.dir, "vm.qcow2"), launch.D.OVERLAY_SIZE,
                     backing=os.fsencode(a.base))
        plans = (a.plan(ready_port=True),
                 b.plan(ready_port=True, base_path=a.base, base_fd=a.fds[3],
                        base_sha512=a.sha, host="csi8", mac="52:54:00:12:34:57",
                        uuid="3f2c1a4e-9b7d-4c21-8e5f-0a1b2c3d4e60",
                        port=1024 if a.port != 1024 else 1025))
        events = []
        seam = [sys.executable, "-I", "-B", "-c", source, P.HERE]
        h = P._launch(plans, ("/i0", "/i1"), ("/k0", "/k1"), a.r,
                      time.monotonic() + (8 if cutoff else 15), _guardian=seam)
        reader = h._prog
        try:
            result = h.consume(lambda i: events.append(("A", i)) is None,
                               lambda i, pid: events.append(("R", i)) is None)
        finally:
            h.proc.wait(timeout=18)
        self.assertEqual(h.detail, fault)
        self.assertEqual(h.progress, progress)
        self.assertIsNone(h._prog)
        with self.assertRaises(OSError):
            os.fstat(reader)
        if cutoff:
            self.assertFalse(result.disposed)
        else:
            self.assertEqual(result, C.Disposal(False, "protocol") if fault
                             else C.Disposal(True, "disposed"))
        self.assertEqual(events, [("A", 0), ("R", 0), ("A", 1), ("R", 1)][:2 * count])
        self.assertFalse(h.consume(None, None).disposed)


class FaultLabelTest(unittest.TestCase):
    """Refusal labels: fixed map, exact token + EOF only, never success."""

    def _pair(self, payload, close=True):
        import socket
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        if payload:
            a.sendall(payload)
        if close:
            a.shutdown(socket.SHUT_WR)
        b.setblocking(False)
        return b.fileno()

    def test_map_fixed_and_unique(self):
        toks = [t for t, _ in P.FAULTS.values()]
        self.assertEqual(len(toks), len(set(toks)))
        self.assertTrue(all(len(t) == 2 and t[:1] == b"!" for t in toks))
        self.assertTrue(all(40 <= c <= 103 for c in P.FAULTS))
        self.assertFalse(set(toks) & set(P.STEPS))

    def test_after_open_refinements_mapped(self):
        import initial_pair_session as S
        import initial_reboot as R
        self.assertEqual(P._PAIR_FAULTS, R.PAIR_FAULTS)
        for n in (0, 1):
            for k, name in enumerate(R.PAIR_FAULTS):
                c = 74 + 9 * n + k
                self.assertIn(c, S.OBSERVER_EXITS)
                tok, label = P.FAULTS[c]
                self.assertEqual(label, "observer-node%d-after-open-%s" % (n, name))
                self.assertEqual(P._TOKENS[tok], label)
        # existing mappings preserved
        self.assertEqual(P.FAULTS[68], (b"!q", "observer-node0-after-open"))
        self.assertEqual(P.FAULTS[72], (b"!u", "observer-node1-after-open"))
        self.assertTrue(set(range(40, 60)) | set(range(66, 104)) >= set(S.OBSERVER_EXITS))

    def test_expiry_refinements_mapped(self):
        import initial_pair_session as S
        import initial_pair_guardian as G
        names = ("nic", "nic-checked", "open", "close", "partial-open", "partial-close")
        old = {t for c, (t, _) in P.FAULTS.items() if c < 92}
        for n in (0, 1):
            for k, name in enumerate(names):
                c = 92 + 6 * n + k
                self.assertIn(c, S.OBSERVER_EXITS)
                tok, label = P.FAULTS[c]
                self.assertNotIn(tok, old)
                self.assertEqual(label, "observer-node%d-expiry-%s" % (n, name))
                self.assertEqual(P._TOKENS[tok], label)
                res = G.Paired("observer-exit", False, (0, 0, c), True, False, False, None)
                self.assertEqual(P._fault_code(res, G), c)
                self.assertEqual(P._read_token(self._pair(b""), tok), label)
                self.assertIsNone(P._read_token(self._pair(b"x"), tok))
        self.assertEqual(len(S._EXPIRY_MARKS), len(names))
        self.assertIsNone(P._fault_code(
            G.Paired("observer-exit", False, (0, 0, 104), True, False, False, None), G))

    def test_after_open_refinement_through_guardian_gate(self):
        import initial_pair_guardian as G
        for c in (74, 82, 83, 91):
            res = G.Paired("observer-exit", False, (0, 0, c), True, False, False, None)
            self.assertEqual(P._fault_code(res, G), c)
            self.assertEqual(P._read_token(self._pair(b""), P.FAULTS[c][0]), P.FAULTS[c][1])
        res = G.Paired("observer-exit", False, (0, 0, 86), True, False, True, None)
        self.assertIsNone(P._fault_code(res, G))

    def test_exact_token_then_eof(self):
        fd = self._pair(b"")
        self.assertEqual(P._read_token(fd, b"!P"), "guardian-pins")

    def test_unknown_trailing_incomplete_refused(self):
        self.assertIsNone(P._read_token(self._pair(b""), b"!?"))
        self.assertIsNone(P._read_token(self._pair(b"x"), b"!P"))
        self.assertEqual(P._read_token(self._pair(b"", close=False), b"!P"), "guardian-pins")

    def test_eof_never_success_on_data(self):
        dl = time.monotonic() + 2
        self.assertIs(P._eof(self._pair(b""), dl, self._pair(b"", False)), True)
        self.assertEqual(P._eof(self._pair(b"!P!X"), dl, self._pair(b"", False)), b"!P!")

    def test_fault_code_gates(self):
        import initial_pair_guardian as G

        def paired(cause, exits, reaped=True, disposed=False):
            return G.Paired(cause, False, exits, reaped, False, disposed, None)
        self.assertEqual(P._fault_code(paired("observer-lost", (-15, None, 47)), G), 47)
        self.assertEqual(P._fault_code(paired("gate", (-15, None, 42)), G), 65)
        self.assertEqual(P._fault_code(paired("pins", (0, 0, 1)), G), 61)
        self.assertEqual(P._fault_code(paired("observer-exit", (0, 0, 45)), G), 45)
        self.assertEqual(P._fault_code(paired("observer-lost", (0, 0, 53)), G), 53)
        self.assertIsNone(P._fault_code(paired("observer-exit", (0, 0, 1)), G))
        self.assertIsNone(P._fault_code(paired("observer-exit", (0, 0, 61)), G))
        self.assertIsNone(P._fault_code(paired("internal", (0, 0, 45)), G))
        self.assertIsNone(P._fault_code(paired("parent-lost", (0, 0, 40)), G))
        self.assertIsNone(P._fault_code(paired("pins", (0, 0, 1), reaped=False), G))
        self.assertIsNone(P._fault_code(paired("done", (0, 0, 0), disposed=True), G))
        self.assertIsNone(P._fault_code(object(), G))


class _FakeObs:
    proc = None


class ProgressTest(unittest.TestCase):
    def test_writer_requires_unique_nonblocking_pipe(self):
        import initial_pair_guardian as G
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        self.assertFalse(G._progress_ok(w, ()))
        os.set_blocking(w, False)
        os.set_blocking(r, False)
        self.assertFalse(G._progress_ok(r, ()))
        self.assertFalse(G._progress_ok(w, (w,)))
        self.assertTrue(G._progress_ok(w, (r,)))

    def test_labels_exact_prefix_only(self):
        self.assertEqual(P._progress_label(b"A"), "opened-0")
        self.assertEqual(P._progress_label(b"ABCD"), "authenticated-1")
        self.assertEqual(P._progress_label(b"ABCDE"), "scanned-0")
        self.assertEqual(P._progress_label(b"ABCDEFG"), "sealed")
        for bad in (b"", b"B", b"AC", b"ABCDEFGA", b"ABCDEFGH", b"\x00", None, "A"):
            self.assertIsNone(P._progress_label(bad))

    def _handle(self, data, close_writer=True):
        r, w = os.pipe()
        os.set_blocking(r, False)
        if data:
            os.write(w, data)
        if close_writer:
            os.close(w)
            w = None
        h = P.PairLaunch(_FakeObs(), None, None, _prog=(r, C._ident(r)))
        return h, r, w

    def _closed(self, fd):
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_refusal_reads_once_and_closes(self):
        h, r, _ = self._handle(b"ABCDE")
        h._retire_progress(True)
        self.assertEqual(h.progress, "scanned-0")
        self._closed(r)
        h._retire_progress(True)  # exactly once
        self.assertEqual(h.progress, "scanned-0")

    def test_success_never_exposes(self):
        h, r, _ = self._handle(b"ABCDEFG")
        h._retire_progress(False)
        self.assertIsNone(h.progress)
        self._closed(r)

    def test_malformed_eof_and_eagain(self):
        for data, close in ((b"ABX", True), (b"", True), (b"", False), (b"ABCDEFGA", True)):
            h, r, w = self._handle(data, close)
            h._retire_progress(True)  # EAGAIN with live writer must not block
            self.assertIsNone(h.progress)
            self._closed(r)
            if w is not None:
                os.close(w)

    def test_recycled_fd_not_closed(self):
        h, r, _ = self._handle(b"A")
        h._prog_id = ("other",)
        h._retire_progress(True)
        self.assertIsNone(h.progress)
        os.fstat(r)  # still open: not ours to close
        os.close(r)

    def test_no_progress_pipe_is_noop(self):
        h = P.PairLaunch(_FakeObs(), None, None)
        h._retire_progress(True)
        self.assertIsNone(h.progress)


if __name__ == "__main__":
    unittest.main()
