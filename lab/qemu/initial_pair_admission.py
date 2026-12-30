"""Private, disabled paired admission rehearsal. Only inert Python children.

The guardian owns the original plans and all Popen handles. The original
controller receives only pipe ends and a single-use socket. Its real QMP
handshake and ready checks precede each subsequent request. No listener,
image, pressure, credentials, guest or storage authority is established.
"""
import os
import select
import signal
import socket
import subprocess
import sys
import time

import initial_guardian as G
import initial_launch as L
import initial_pair_exchange as X
import initial_pair_manifest as M
import initial_qmp

_Stop = initial_qmp._Stop
_HERE = os.path.dirname(os.path.abspath(__file__))
_DOUBLE = ("import sys; sys.path.insert(0, sys.argv[1]); "
           "import test_initial_pair_admission as T; T._double(*sys.argv[2:])")
_REQUESTS = (b"A", b"B")
_FINISH = b"F"
FAULTS = (None, "pressure", "busy", "record", "sibling", "pipeline", "drift",
          "spawn-loss", "first-loss", "second-loss", "early-eof", "duplicate")


class _Client:
    """Used only by the single-threaded controller after plan transfer."""
    def __init__(self, parent, deadline, fault, fds):
        chan, a, b, c, d = map(int, fds)
        self.sock = socket.socket(fileno=chan)
        self.views = ((a, b), (c, d))
        self.guard = X._Guard(parent, deadline)
        self.step = 0
        self.fault = fault

    def intact(self):
        self.guard()
        return not G._readable(self.sock.fileno())

    def acquire(self, i):
        if type(i) is not int or i != self.step or i >= 2 or not self.intact():
            raise _Stop("admission-order")
        self.step += 1
        request = _REQUESTS[0 if self.fault == "duplicate" else i]
        self.sock.sendall(b"AB" if self.fault == "pipeline" else request)
        buf = b""
        while len(buf) < 8:
            if self.guard.wait(self.sock):
                chunk = self.sock.recv(9 - len(buf))
                if not chunk:
                    raise _Stop("admission-eof")
                buf += chunk
        if len(buf) != 8 or not self.intact():
            raise _Stop("admission-reply")
        return G._View(int.from_bytes(buf, "big"), *self.views[i])

    def finish(self):
        if self.step != 2 or not self.intact():
            raise _Stop("admission-order")
        if self.fault != "early-eof":
            self.sock.sendall(_FINISH)
        self.sock.shutdown(socket.SHUT_WR)

    def close(self):
        self.sock.close()
        G._close_all([fd for view in self.views for fd in view])


class _Admission:
    """Construct before controller spawn. Only the producer thread serves."""
    def __init__(self, parent, deadline, seam):
        self.guard = X._Guard(parent, deadline)
        self.fault, self.flag = seam["fault"], seam["flag"]
        self.procs, self.views, self.children = [], [], []
        self.sock, self.peer = socket.socketpair()
        try:
            for _ in range(2):
                cr, cw = os.pipe()
                self.children.append([cr])
                self.views.append(cw)
                rr, rw = os.pipe()
                self.children[-1].append(rw)
                self.views.append(rr)
        except BaseException:
            self.close()
            raise

    def pass_fds(self):
        return (self.peer.fileno(), *self.views)

    def drop_views(self):
        self.peer.close()
        G._close_all(self.views)
        self.views.clear()

    def close(self):
        self.drop_views()
        self.sock.close()
        for ends in self.children:
            G._close_all(ends)
            ends.clear()

    @staticmethod
    def _identity(plan):
        return tuple(X._pin(fd) for fd in (plan.dir_fd, plan.vm_fd, plan.data_fd,
                                            plan.seed_fd, plan.base_fd))

    def _check(self, quiet=False):
        self.guard()
        if not self.ctl.ok() or self.ctl.fault:
            raise _Stop("admission-drift")
        for plan, opened in zip(self.ctl.plans, self.opened):
            if (not os.path.samestat(os.lstat(plan.base_path), os.fstat(plan.base_fd))
                    or self._identity(plan) != opened):
                raise _Stop("admission-pins")
            L._verify_dir(plan, tuple(X._pin(plan.base_fd)[:2]))
        if any(p.poll() is not None for p in self.procs):
            raise _Stop("admission-exit")
        self.guard()
        if quiet and G._readable(self.sock.fileno()):
            raise _Stop("admission-pipeline")

    def _expect(self, token):
        while True:
            self._check()
            if self.guard.wait(self.sock):
                if self.sock.recv(2) != token:
                    raise _Stop("admission-order")
                return

    def _pause(self):
        # Test-only barrier for parent-loss schedules, inside the original cutoff.
        open(self.flag + ".paused", "x").close()
        while not select.select([self.guard.parent], [], [], min(.05, X._left(self.guard.deadline)))[0]:
            pass

    def _start(self, i):
        self._expect(_REQUESTS[i])
        self._check(quiet=True)
        if not self.ctl.admit(i) or (i == 1 and self.fault == "busy"):
            raise _Stop("admission-veto")
        if i == 1 and self.fault == "sibling":
            # The first side completed its handshake. Stop it just before
            # the last gate for the second launch.
            self.procs[0].kill()
            self.procs[0].wait(timeout=X._left(self.guard.deadline))
        plan = self.ctl.plans[i]
        cr, rw = self.children[i]
        cmd = [sys.executable, "-I", "-B", "-c", _DOUBLE, _HERE, plan.host,
               plan.uuid, self.flag + ".child" + str(i)]
        self._check(quiet=True)
        p = subprocess.Popen(cmd, stdin=cr, stdout=rw, stderr=subprocess.DEVNULL,
                             cwd="/", env={}, close_fds=True)
        self.procs.append(p)
        G._close_all(self.children[i])
        self.children[i].clear()
        # Even a late loss must reach record. Its veto cannot release the handle.
        if self.fault == "spawn-loss":
            self._pause()
        if self.fault == "record":
            open(os.path.join(self.ctl.root, M._pid_name(i)), "x").close()
        if not self.ctl.record(i, p.pid):
            raise _Stop("admission-record")
        if self.fault == "drift":
            os.unlink(L.paths(plan)[0])
        self._check(quiet=True)
        if self.sock.send(p.pid.to_bytes(8, "big")) != 8:
            raise _Stop("admission-reply")
        if self.fault == ("first-loss", "second-loss")[i]:
            self._pause()
        self._check()

    def serve(self, plans):
        rfd = None
        try:
            root = os.path.dirname(plans[0].directory)
            M._check_plans(root, plans)
            rfd = os.open(root, X._DIRRO)
            self.opened = tuple(self._identity(p) for p in plans)
            dl = self.guard.deadline
            self.ctl = M._Ctl(root, rfd, plans, self.guard.parent, dl,
                               lambda i, d: d == dl and not (i == 1 and self.fault == "pressure"))
            self._check()
            self.ctl.files[M.MANIFEST] = M._write_excl(rfd, M.MANIFEST, M._manifest(root, plans, dl))
            self._start(0)
            self._start(1)
            self._expect(_FINISH)
            self._expect(b"")
            self._check()
        finally:
            self.sock.close()
            if rfd is not None:
                os.close(rfd)
            try:
                for p in self.procs:
                    if p.poll() is None:
                        p.kill()
                for p in self.procs:
                    p.wait(timeout=max(0., self.guard.deadline - time.monotonic()))
            finally:
                self.close()
        if any(p.returncode != -signal.SIGKILL for p in self.procs):
            raise _Stop("admission-exit")
        self.guard()
