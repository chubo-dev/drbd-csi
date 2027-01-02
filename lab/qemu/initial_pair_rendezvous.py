"""Issue 12 lab-only pre-creation rendezvous between an independent guardian
and the one original controller that owns the single _Experiment.

DISABLED. Import-only: no launcher, manifest or production wiring. The
guardian never calls the (possibly blocking) factory. The controller sends its
fixed run id before the factory; the guardian verifies the durable run- and
source- records relative to its own pinned directory fd, acknowledges once,
then keeps checking pins, parent and deadline until the controller finishes.
On any failure it closes the channel and kills/reaps only the original Popen
inside the reserved margin. No adoption, retries, renewal or numeric signals.
Deferred: outer watcher, plan FD exchange, integrated time profile, VM
accounting.
"""

import hashlib
import json
import os
import select
import socket
import stat
import subprocess
import time

import initial
import initial_pair_experiment as E
import initial_qmp

_Stop = initial_qmp._Stop
LIMIT = 55.0     # deadline must be closer than this
MARGIN = 2.0     # cleanup reserved inside the deadline
TICK = 0.05      # maximum check interval
ACK = b"A"
RUNLEN = 32


def _ack(run, pairs, parent_pin, deadline, pid, directory):
    # Both trusted processes must agree on the original bindings. The
    # digest detects configuration drift, not a dishonest peer. The private
    # inherited socket, never this value, identifies the channel.
    fields = (run, pairs, parent_pin, deadline.hex(), pid,
              directory.st_dev, directory.st_ino)
    return ACK + hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode("ascii")).digest()


def _done(run):
    return b"done-v1 " + run.encode("ascii") + b"\n"


def _bodies(run, pairs):
    h0, h1 = pairs[0][0], pairs[1][0]
    return (("run-" + run, "trial-v1 %s %s %s\n" % (run, h0, h1)),
            ("source-" + run, "source-v1 %s 0 %s %s\n" % (run, h0, h1)))


def _check_pairs(pairs):
    if (type(pairs) is not tuple or len(pairs) != 2
            or any(type(p) is not tuple or len(p) != 2
                   or not all(type(x) is str and x and x.isprintable() and " " not in x
                              for x in p) for p in pairs)
            or pairs[0][0] == pairs[1][0] or pairs[0][1] == pairs[1][1]):
        raise _Stop("rv-config")


def _check_deadline(deadline):
    if type(deadline) is not float or not 0 < deadline - time.monotonic() < LIMIT:
        raise _Stop("rv-config")
    if deadline - MARGIN <= time.monotonic():
        raise _Stop("rv-config")


def _record(dfd, name, body, pinned=None):
    """Strict stat/content check as initial.Trial._record; returns the pin."""
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        fs = os.fstat(fd)
        if (not stat.S_ISREG(fs.st_mode)
                or stat.S_IMODE(fs.st_mode) != 0o600
                or fs.st_nlink != 1
                or fs.st_uid != os.geteuid()
                or fs.st_size != len(body)
                or (pinned is not None and (not os.path.samestat(fs, pinned)
                                            or fs.st_ctime_ns != pinned.st_ctime_ns))
                or os.read(fd, len(body) + 1) != body.encode("ascii")):
            raise _Stop("rv-journal")
        return fs
    finally:
        os.close(fd)


class _Guardian:
    def __init__(self, directory, pairs, parent_fd, deadline):
        _check_pairs(pairs)
        _check_deadline(deadline)
        self._origin = E._parent_pin(parent_fd)
        self._parent, self._deadline = parent_fd, deadline
        self._stop = deadline - MARGIN
        self._pairs = pairs
        st = os.lstat(directory)
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o700):
            raise _Stop("rv-dir")
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            dst = os.fstat(dfd)
            if (dst.st_dev, dst.st_ino) != (st.st_dev, st.st_ino) or os.listdir(dfd):
                raise _Stop("rv-dir")
        except BaseException:
            os.close(dfd)
            raise
        self._dir, self._dfd, self._dst = directory, dfd, dst
        self._pins = None

    def _guard(self):
        if E._parent_pin(self._parent) != self._origin:
            raise _Stop("parent-lost")
        if time.monotonic() >= self._stop:
            raise _Stop("deadline")
        st = os.lstat(self._dir)
        if ((st.st_dev, st.st_ino) != (self._dst.st_dev, self._dst.st_ino)
                or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.geteuid()):
            raise _Stop("rv-dir")
        for name, body, pin in self._pins or ():
            _record(self._dfd, name, body, pin)

    def _verify(self, run):
        if not initial._RUN.match(run) or not run.strip("0"):
            raise _Stop("rv-protocol")
        recs = _bodies(run, self._pairs)
        if sorted(os.listdir(self._dfd)) != sorted(n for n, _ in recs):
            raise _Stop("rv-journal")
        self._pins = tuple((n, b, _record(self._dfd, n, b)) for n, b in recs)
        self._guard()

    def _wait(self, sock):
        self._guard()
        r = select.select([sock, self._parent], [], [],
                          max(0.0, min(TICK, self._stop - time.monotonic())))[0]
        self._guard()
        return sock in r

    def _serve(self, sock, proc, after_ack=None):
        buf = b""
        while len(buf) < RUNLEN:
            if self._wait(sock):
                chunk = sock.recv(RUNLEN + 1 - len(buf))
                if not chunk:
                    raise _Stop("rv-eof")
                buf += chunk
        if len(buf) != RUNLEN:
            raise _Stop("rv-pipelined")
        try:
            run = buf.decode("ascii")
        except UnicodeDecodeError:
            raise _Stop("rv-protocol") from None
        self._verify(run)
        if select.select([sock], [], [], 0)[0]:
            raise _Stop("rv-pipelined")  # extra bytes or EOF before ack
        ack = _ack(run, self._pairs, self._origin, self._deadline, proc.pid, self._dst)
        self._guard()
        if proc.poll() is not None or sock.send(ack) != len(ack):
            raise _Stop("rv-protocol")
        self._guard()
        if after_ack is not None:
            after_ack(run)  # private test seam: once, after ACK and guard
        marker, buf = _done(run), b""
        while True:
            if self._wait(sock):
                chunk = sock.recv(len(marker) + 1)
                if not chunk:
                    break
                buf += chunk
                if not marker.startswith(buf):
                    raise _Stop("rv-protocol")
        if buf != marker:
            raise _Stop("rv-eof")
        while proc.poll() is None:
            self._wait(sock)  # sock at EOF stays readable; still bounded by TICK guards
            time.sleep(min(TICK, max(0.0, self._stop - time.monotonic())))
        if proc.returncode != 0:
            raise _Stop("rv-exit")
        self._guard()
        return run

    def close(self):
        try:
            os.close(self._dfd)
        except OSError:
            pass


def _reap(proc, deadline):
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        raise _Stop("rv-unreaped") from None


def _supervise(directory, pairs, parent_fd, deadline, start, _after_ack=None):
    """Trusted guardian. start(child_socket_fd) must return the sole original
    direct subprocess.Popen controller inheriting only that socket and the same
    parent read fd. Returns the verified run id on clean completion.
    _after_ack: private disabled test seam, called once with the verified run
    id after the ACK was sent; it must not block the guard loop."""
    if not callable(start) or (_after_ack is not None and not callable(_after_ack)):
        raise _Stop("rv-config")
    g = _Guardian(directory, pairs, parent_fd, deadline)
    proc = None
    try:
        mine, theirs = socket.socketpair()
        try:
            try:
                g._guard()
                proc = start(theirs.fileno())
            finally:
                theirs.close()
            if type(proc) is not subprocess.Popen:
                raise _Stop("rv-start")
            return g._serve(mine, proc, _after_ack)
        except BaseException:
            mine.close()
            if type(proc) is subprocess.Popen:
                _reap(proc, deadline)
            raise
        finally:
            mine.close()
    finally:
        g.close()


def _run(directory, pairs, parent_fd, deadline, socket_fd, factory, setup, inspect, create):
    """Original controller. Exactly one _Experiment; the rendezvous happens
    inside exp.run immediately before the factory."""
    sock = socket.socket(fileno=socket_fd)
    try:
        _check_deadline(deadline)
        _check_pairs(pairs)
        exp = E._Experiment(directory, pairs, deadline, parent_fd)
        sent = []

        def gated(run_id, dl, parent):
            if sent or run_id != exp._ctl._run:
                raise _Stop("rv-protocol")
            sent.append(run_id)
            exp._guard()
            sock.sendall(run_id.encode("ascii"))
            got = b""
            ack = _ack(run_id, pairs, E._parent_pin(parent_fd), deadline, os.getpid(),
                       exp._ctl._trial._dst)
            while len(got) < len(ack):
                exp._guard()
                if time.monotonic() >= deadline - MARGIN:
                    raise _Stop("deadline")
                r = select.select([sock, parent_fd], [], [],
                                  max(0.0, min(TICK, deadline - MARGIN - time.monotonic())))[0]
                if sock in r:
                    part = sock.recv(len(ack) + 1 - len(got))
                    if not part:
                        raise _Stop("rv-eof")
                    got += part
            if got != ack:
                raise _Stop("rv-protocol")
            exp._guard()
            if select.select([sock], [], [], 0)[0]:
                raise _Stop("rv-protocol")
            exp._guard()  # journal again before the trusted factory
            if time.monotonic() >= deadline - MARGIN:
                raise _Stop("deadline")
            return factory(run_id, dl, parent)

        exp.run(gated, setup, inspect, create)
        if not sent:
            raise _Stop("rv-protocol")
        sock.sendall(_done(sent[0]))
    finally:
        sock.close()
