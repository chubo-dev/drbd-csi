"""Disabled single-use host caller for initial_pair_manifest.run.

Bridges a borrowed, silent SSH stdin duplicate (transport_fd) into the
paired read-only scan's parent pipe. A fresh isolated helper holds the only
writer of a new loss pipe and exits (closing it) on transport EOF, data or
error, on controller disappearance, on the deadline or on any fault. There
is no heartbeat: a silent partition is bounded only by the deadline. Import
only. Calling run reaches the real paired QEMU and SSH path. No live
approval. The caller must exclusively retain the transport, plans, helper
and owner handles. A failed cleanup requires quarantine, never a retry.
"""

import fcntl
import os
import select
import signal
import stat
import subprocess
import sys
import time

import initial_containment as C
import initial_launch as L
import initial_pair_manifest as M
import initial_qmp
from initial_pair_pressure import Pressure

READY = b"R"
REAP = 2.0
_HELPER = (
    "import os,select,sys,time\n"
    "t,l,w=map(int,sys.argv[1:4]);d=float(sys.argv[4])\n"
    "try:\n"
    " if time.monotonic()<d and not select.select([t,l],[],[],0)[0]:\n"
    "  os.write(w,b'R')\n"
    "  while True:\n"
    "   r=d-time.monotonic()\n"
    "   if r<=0 or select.select([t,l],[],[],min(r,1.0))[0]:break\n"
    "finally:\n"
    " os.close(w)\n")


class Link:
    """Link(transport_fd, deadline).run(root, plans, idents, knowns).

    On every exception inspect cleanup_uncertain, proc, pressure.pending
    (if pressure exists) and any PairError.handle before departing. Quarantine
    any uncertainty, including an interrupted spawn without a handle. Never
    infer owner disposal from helper cleanup. Only the local helper may need
    bounded reap after expiry. This cannot extend QMP or yield success.
    """

    def __init__(self, transport_fd, deadline):
        self.transport, self.deadline = transport_fd, deadline
        self.proc = None
        self.pressure = None
        self._used = False
        self.cleanup_uncertain = True
        self._spawning = False

    def _check(self):
        t, d = self.transport, self.deadline
        if not C._shared_clock():
            raise L.LaunchError("clock")
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            raise L.LaunchError("sigchld")
        if type(d) is not float:
            raise L.LaunchError("deadline")
        now = time.monotonic()
        if not now < d < now + initial_qmp.LIMIT:
            raise L.LaunchError("deadline")
        if type(t) is not int or t < 3:
            raise L.LaunchError("transport")
        try:
            mode = os.fstat(t).st_mode
            acc = fcntl.fcntl(t, fcntl.F_GETFL) & os.O_ACCMODE
        except (OSError, ValueError, OverflowError):
            raise L.LaunchError("transport")
        ok = acc == os.O_RDONLY and (stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode)) \
            or acc == os.O_RDWR and stat.S_ISSOCK(mode)
        if not ok or C._lost(t):
            raise L.LaunchError("transport")

    def _ready(self, loss):
        until = min(self.deadline, time.monotonic() + C.ARM_BOUND)
        try:
            left = until - time.monotonic()
            if left <= 0 or not select.select([loss], [], [], left)[0] \
                    or os.read(loss, 1) != READY:
                raise L.LaunchError("ready")
        except (OSError, ValueError):
            raise L.LaunchError("ready")
        if C._lost(loss) or self.proc.poll() is not None:
            raise L.LaunchError("ready")

    def _body(self, root, plans, idents, knowns):
        self._check()
        try:
            life_r, self._life = os.pipe()
        except OSError:
            raise L.LaunchError("pipe")
        try:
            self._loss, loss_w = os.pipe()
        except OSError:
            os.close(life_r)
            raise L.LaunchError("pipe")
        try:
            self._spawning = True
            self.proc = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", _HELPER, str(self.transport),
                 str(life_r), str(loss_w), repr(self.deadline)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env={}, close_fds=True,
                pass_fds=(self.transport, life_r, loss_w))
            self._spawning = False
        except (OSError, ValueError, subprocess.SubprocessError):
            raise L.LaunchError("helper")
        finally:
            try:
                os.close(life_r)
            finally:
                os.close(loss_w)
        self._ready(self._loss)
        self._check()
        self.pressure = Pressure(plans, self._loss)
        handle, disp = M.run(root, plans, idents, knowns, self._loss,
                             self.deadline, self.pressure)
        cause = None
        try:
            if C._lost(self.transport):
                cause = "transport"
            elif C._lost(self._loss) or self.proc.poll() is not None:
                cause = "link"
            elif self.pressure.pending is not None:
                cause = "pressure"
            elif not time.monotonic() < self.deadline:
                cause = "deadline"
        except BaseException:
            cause = "final"
        if cause is not None:
            raise M.PairError(cause, handle)
        return handle, disp

    def _cleanup(self):
        """Close our fds and reap the helper. Return True if anything failed."""
        bad = self._spawning
        for name in ("_life", "_loss"):
            fd = getattr(self, name, None)
            setattr(self, name, None)
            if fd is not None:
                try:
                    os.close(fd)
                except BaseException:
                    bad = True
        proc = self.proc
        if proc is not None:
            try:
                proc.wait(min(REAP, max(0.0, self.deadline - time.monotonic())))
                return bad or proc.returncode != 0
            except BaseException:
                pass
            try:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(REAP)  # Failure only. Reap even after deadline.
            except BaseException:
                pass  # Keep the original Popen available for quarantine.
            bad = True
        return bad

    def run(self, root, plans, idents, knowns):
        if self._used:
            raise L.LaunchError("used")
        self._used = True
        self._life = self._loss = None
        try:
            result = self._body(root, plans, idents, knowns)
        finally:
            # Even an interrupted cleanup cannot replace a manifest error.
            try:
                self.cleanup_uncertain = self._cleanup()
            except BaseException:
                self.cleanup_uncertain = True
        cause = None
        try:
            if self.cleanup_uncertain:
                cause = "cleanup"
            elif C._lost(self.transport):
                cause = "transport"
            elif not time.monotonic() < self.deadline:
                cause = "deadline"
        except BaseException:
            cause = "final"
        if cause:
            raise M.PairError(cause, result[0])
        return result
