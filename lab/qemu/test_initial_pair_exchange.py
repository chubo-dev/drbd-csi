"""Inert tests for initial_pair_exchange: real socketpairs in-process for the
wire contract, and the real outer chain (O._launch -> containment owner ->
fixed guardian entry with real _supervise -> original controller running the
real _Experiment) for the one-shot transfer. Private temporary dirs, regular
files, FakeQemu/inert children only. No VM, disk, network or ssh."""

import array
import errno
import fcntl
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import initial_guardian as G
import initial_launch as L
import initial_pair_exchange as X
import initial_pair_rendezvous as R
import initial_pair_seed as S
import initial_qmp
import test_initial_pair_outer as TO

_Stop = initial_qmp._Stop
PAIRS = TO.PAIRS
RUN = "1" * R.RUNLEN


def _make(flag, fault, run_id, pairs, guard, *, nested=False):
    """Test-only factory of the ORIGINAL inert plans (writable originals kept
    by the guardian). Under fault "stall" it blocks before creating anything.
    Both initial-plans are staged and verified (S.stage) before any file."""
    if fault == "stall":
        open(flag + ".xstall", "x").close()
        while True:
            time.sleep(1)
    staging = os.path.realpath(tempfile.mkdtemp(dir=os.path.dirname(flag)))
    return S.stage(staging, run_id, pairs, guard,
                   lambda seeds: _build(flag, pairs, seeds, nested))


def _build(flag, pairs, seeds, nested):
    root = os.path.realpath(tempfile.mkdtemp(dir=os.path.dirname(flag)))
    fds = []
    try:
        base_path = os.path.join(root, "base")
        fds.append(os.open(base_path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600))
        if nested:
            root = os.path.join(root, "pair")
            os.mkdir(root, 0o700)
        plans = []
        for i, (host, uuid) in enumerate(pairs):
            d = os.path.join(root, "vm%d" % i)
            os.mkdir(d, 0o700)
            dfd = os.open(d, os.O_RDONLY | os.O_CLOEXEC)
            fds.append(dfd)
            files = {}
            # seed first, populated from the staged plan, before data exists
            for name in (L.FILES[2], L.FILES[0], L.FILES[1]):
                files[name] = os.open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC,
                                      0o600, dir_fd=dfd)
                fds.append(files[name])
                if name == L.FILES[2]:
                    data = seeds[i]
                    if os.write(files[name], data) != len(data):
                        raise _Stop("seed-write")
                    os.fsync(files[name])
            files = [files[n] for n in L.FILES]
            plans.append(L.Plan(directory=d, dir_fd=dfd, vm_fd=files[0], data_fd=files[1],
                                seed_fd=files[2], host=host, uuid=uuid,
                                mac="52:54:00:00:00:0%d" % i, port=2200 + i, base_fd=fds[0],
                                base_path=base_path, base_sha512="0" * 128, ready_port=True))
        return tuple(plans), fds
    except BaseException:
        G._close_all(fds)
        raise


def _controller(directory, h0, u0, h1, u1, parent, deadline, sock, flag, lock, xsock, *extra):
    """Fixed trusted exchange controller: private lock, then the real R._run
    whose ORIGINAL factory receives the plans once and drives the fixture."""
    import test_initial_pair_experiment as TE
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    parent, sock, xsock, deadline = int(parent), int(sock), int(xsock), float(deadline)
    pairs = ((h0, u0), (h1, u1))
    t = TE.ExperimentTest("factory")
    t.d, t.events, t.spawned, t.h, t.obs = directory, [], [], None, None
    t.journal_at_factory, t.tweak = None, (lambda h, obs: None)
    held = []
    link = None
    if extra:
        from initial_pair_admission import _Client
        link = _Client(parent, deadline, extra[0], extra[1:])

    def factory(run_id, dl, p):
        open(flag, "w").close()
        plans, fds = X._receive(xsock, run_id, pairs, parent, deadline)
        held.extend(fds)
        os.close(xsock)

        pins = tuple(X._pin(f) for f in fds)

        def verify(plan, _base):
            if tuple(X._pin(f) for f in fds) != pins:
                raise _Stop("xc-drift")
            if not os.path.samestat(os.lstat(plan.base_path), os.fstat(plan.base_fd)):
                raise _Stop("xc-drift")
            L._verify_dir(plan, tuple(pins[4][:2]))

        class Helper(TE.TS.PairTest):
            def _plan(self, i, base):
                return plans[i]

        if link:
            # No local FakeQemu or unobserved handles in this controller.
            from types import SimpleNamespace
            h = SimpleNamespace(plans=plans, acquire=link.acquire, intact=link.intact)
        else:
            h = Helper()
            h.setUp()
            t.addCleanup(h.tearDown)
        t.scan_run = run_id
        t.h = h
        t.obs = TE.S._PairObserver(h.plans, (("b", 1),) * 2, ("/i0", "/i1"), ("/k0", "/k1"),
                                   p, dl, h.acquire, h.intact,
                                   _verify=verify,
                                   _make_pins=lambda *a, **k: (lambda pl: True),
                                   _popen=t.spawn)
        return t.obs

    try:
        R._run(directory, pairs, parent, deadline, sock, factory, t.setup, t.inspect, t.create)
        if link:
            link.finish()
    finally:
        if link:
            link.close()
        t.doCleanups()
        G._close_all(held)  # retained through R._run, then closed
    sys.exit(0)


def _open_fds():
    return set(int(n) for n in os.listdir("/dev/fd"))


def _payload(plans, run):
    fds, rows = [], []
    for plan in plans:
        fds.append(os.open(plan.directory, X._DIRRO))
        obs = G._observer(plan)
        fds += [obs.vm_fd, obs.data_fd, obs.seed_fd, obs.base_fd]
        rows.append([getattr(plan, f) for f in X._FIELDS])
    return fds, {"run": run, "plans": rows, "pins": [X._pin(fd) for fd in fds]}


class WireTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.flag = os.path.join(os.path.realpath(tmp.name), "flag")
        self.pr, self.pw = os.pipe()
        self.addCleanup(os.close, self.pr)
        self.addCleanup(self._close_pw)
        self.deadline = time.monotonic() + 10.0
        self.a, self.b = socket.socketpair()
        self.addCleanup(self.a.close)
        self.addCleanup(self.b.close)
        self.plans, self.orig = _make(self.flag, None, RUN, PAIRS, lambda: None)
        self.addCleanup(G._close_all, self.orig)
        self.before = _open_fds()

    def _close_pw(self):
        if self.pw is not None:
            os.close(self.pw)
            self.pw = None

    def receive(self, run=RUN):
        return X._receive(self.b.fileno(), run, PAIRS, self.pr, self.deadline)

    def refuse(self, code, run=RUN):
        with self.assertRaises(_Stop) as cm:
            self.receive(run)
        self.assertEqual(cm.exception.args[0], code)
        self.assertLessEqual(_open_fds(), self.before)  # every received fd closed

    def send(self, fds, body, marker=X.MARKER, extra=None):
        def go():
            self.a.recv(R.RUNLEN + 1)
            self.a.sendmsg([marker], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", fds))])
            if extra is not None:
                self.a.sendmsg([body[:1]], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                             array.array("i", extra))])
                body_rest = body[1:]
            else:
                body_rest = body
            try:
                self.a.sendall(body_rest)
                self.a.shutdown(socket.SHUT_WR)
            except BrokenPipeError:
                pass  # the receiver can refuse before draining oversized input
        th = threading.Thread(target=go, daemon=True)
        th.start()
        self.addCleanup(th.join, 2)

    def valid(self, mutate=lambda fds, meta: None):
        fds, meta = _payload(self.plans, RUN)
        self.addCleanup(G._close_all, fds)
        mutate(fds, meta)
        self.before = _open_fds()
        return fds, X._canon(meta)

    def test_producer_round_trip(self):
        prod = X._Producer(self.a, PAIRS, self.pr, self.deadline, lambda r, p, g: (self.plans, []))
        prod.begin(RUN)
        plans, fds = self.receive()
        try:
            prod.join(2)
            self.assertTrue(prod.ok)
            for got, want in zip(plans, self.plans):
                self.assertEqual((got.host, got.uuid, got.directory), (want.host, want.uuid,
                                                                      want.directory))
                for fd in (got.dir_fd, got.vm_fd, got.data_fd, got.seed_fd, got.base_fd):
                    self.assertEqual(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE, os.O_RDONLY)
                    self.assertFalse(os.get_inheritable(fd))
        finally:
            G._close_all(fds)
        with self.assertRaises(_Stop):
            prod.begin(RUN)  # one-shot

    def test_producer_seeds_both_sides_from_verified_run(self):
        calls = []

        def make(run_id, pairs, guard):
            calls.append(run_id)
            self.assertIs(guard, prod._guard)
            return _make(self.flag, None, run_id, pairs, guard)

        prod = X._Producer(self.a, PAIRS, self.pr, self.deadline, make)
        prod.begin(RUN)
        plans, fds = self.receive()
        try:
            prod.join(2)
            self.assertTrue(prod.ok)
            self.assertEqual(calls, [RUN])
            for got, want in zip(plans, S.lines(RUN, PAIRS)):
                self.assertEqual(os.pread(got.seed_fd, 4096, 0), want)
        finally:
            G._close_all(fds)
            prod.retire()

    def test_foreign_run_never_reaches_factory(self):
        calls = []
        prod = X._Producer(self.a, PAIRS, self.pr, self.deadline,
                           lambda r, p, g: calls.append(r))
        prod.begin(RUN)
        self.refuse("xc-rights", run="2" * R.RUNLEN)
        prod.join(2)
        self.assertFalse(prod.ok)
        self.assertEqual(calls, [])

    def test_foreign_run_refused_by_producer(self):
        prod = X._Producer(self.a, PAIRS, self.pr, self.deadline, lambda r, p, g: (self.plans, []))
        prod.begin(RUN)
        self.refuse("xc-rights", run="2" * R.RUNLEN)
        prod.join(2)
        self.assertFalse(prod.ok)

    def test_rejection_during_request_never_reads_rights(self):
        for method, code in (("sendall", errno.EPIPE), ("shutdown", errno.ENOTCONN)):
            with self.subTest(method=method), \
                    mock.patch.object(socket.socket, method, side_effect=OSError(code, "closed")) as fail, \
                    mock.patch.object(X, "_recv") as receive:
                self.refuse("xc-rights", run="2" * R.RUNLEN)
                fail.assert_called_once()
                receive.assert_not_called()

    def test_foreign_run_in_metadata(self):
        self.send(*self.valid(lambda f, m: m.update(run="2" * R.RUNLEN)))
        self.refuse("xc-meta")

    def test_short_rights(self):
        fds, body = self.valid()
        self.send(fds[:9], body)
        self.refuse("xc-rights")

    def test_oversized_rights(self):
        fds, body = self.valid()
        self.send(fds + [fds[0]], body)  # eleven: collect and close all
        self.refuse("xc-rights")

    def test_truncation_flag_with_exact_count(self):
        real = X._recv

        def truncated(*args):
            data, anc, flags, addr = real(*args)
            return data, anc, flags | socket.MSG_CTRUNC, addr

        self.send(*self.valid())
        with mock.patch.object(X, "_recv", truncated):
            self.refuse("xc-rights")

    def test_wrong_marker(self):
        self.send(*self.valid(), marker=b"Q")
        self.refuse("xc-rights")

    def test_extra_rights_on_metadata(self):
        fds, body = self.valid()
        self.send(fds, body, extra=[fds[0]])
        self.refuse("xc-rights")

    def test_oversized_metadata(self):
        fds, body = self.valid()
        self.send(fds, body + b" " * X.MAXMETA)
        self.refuse("xc-meta")

    def test_non_canonical_metadata(self):
        fds, body = self.valid()
        self.send(fds, json.dumps(json.loads(body), indent=1).encode())
        self.refuse("xc-meta")

    def test_writable_fd(self):
        def swap(fds, meta):
            os.close(fds[1])
            fds[1] = os.dup(self.plans[0].vm_fd)  # writable dup: never accepted
        self.send(*self.valid(swap))
        self.refuse("xc-identity")

    def test_reordered_fds(self):
        def swap(fds, meta):
            fds[1], fds[2] = fds[2], fds[1]
        self.send(*self.valid(swap))
        self.refuse("xc-identity")

    def test_changed_inode(self):
        fds, body = self.valid()
        name = os.path.join(self.plans[1].directory, L.FILES[0])
        os.unlink(name)
        os.close(os.open(name, os.O_CREAT | os.O_RDWR, 0o600))
        self.send(fds, body)
        self.refuse("xc-identity")

    def test_parent_loss_before_transfer(self):
        self._close_pw()
        self.refuse("xc-parent")

    def test_stall_hits_deadline(self):
        self.deadline = time.monotonic() + R.MARGIN + 0.3
        self.refuse("xc-deadline")


class ExchangeOuterTest(unittest.TestCase):
    setUp = TO.OuterTest.setUp
    _close_pw = TO.OuterTest._close_pw
    _teardown = TO.OuterTest._teardown
    seam = TO.OuterTest.seam
    launch = TO.OuterTest.launch
    wait_for = TO.OuterTest.wait_for
    lock_free = TO.OuterTest.lock_free
    assert_controller_gone = TO.OuterTest.assert_controller_gone

    def test_exchange_drives_both_creates(self):
        deadline = self.launch("exchange")
        self.assertTrue(self.wait_for(lambda: os.path.exists(self.flag + ".done"), deadline))
        self.assert_controller_gone(deadline)
        names = sorted(n.split("-")[0] for n in os.listdir(self.d))
        self.assertEqual(names, ["disk", "disk", "made", "made", "pre", "pre", "run", "source"])
        self.owner.wait(timeout=max(0.1, deadline + 3 - time.monotonic()))

    def test_blocked_exchange_parent_loss_kills_controller(self):
        deadline = self.launch("exchange", fault="stall")
        self.assertTrue(self.wait_for(lambda: os.path.exists(self.flag + ".xstall"), deadline))
        self.assertTrue(self.wait_for(lambda: os.path.exists(self.flag), deadline))
        self.assertFalse(self.lock_free())  # original controller waiting in its factory
        self._close_pw()
        self.assert_controller_gone(deadline)
        self.assertLess(time.monotonic(), deadline)
        self.assertFalse(os.path.exists(self.flag + ".done"))
        self.assertFalse(any(n.startswith("made") for n in os.listdir(self.d)))


if __name__ == "__main__":
    unittest.main()
