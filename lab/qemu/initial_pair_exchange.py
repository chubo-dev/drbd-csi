"""Issue 12 lab-only one-shot plan exchange (DISABLED private test seam).

The trusted guardian, after the rendezvous ACK, runs one bounded producer
thread that answers exactly one request (run frame + half-close) from the
ORIGINAL controller's factory with one marker byte carrying a single
SCM_RIGHTS of ten read-only fds, per side: dir, vm, data, seed, base. The
fds are a pinned RO directory reopen and initial_guardian._observer RO
reopens, never dups of writable fds. Then strict canonical JSON metadata
(<= MAXMETA) and EOF. Fd numbers are never trusted: identity is the guardian
fstat pins (dev, ino, mode, uid) plus local path rechecks. No disk/header
verification claim, no live authority, no new signals.
"""

import array
import fcntl
import json
import os
import select
import socket
import stat
import threading
import time
import warnings

import initial_guardian as G
import initial_launch as L
import initial_pair_experiment as E
import initial_pair_rendezvous as R
import initial_qmp

_Stop = initial_qmp._Stop
MARKER = b"P"
NFDS = 10
MAXMETA = 16384
_FIELDS = ("directory", "host", "uuid", "mac", "port", "base_path", "base_sha512", "ready_port")
_DIRRO = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
          | getattr(os, "O_CLOEXEC", 0))
_ITEM = array.array("i").itemsize
# Darwin can install descriptors beyond those reported on MSG_CTRUNC.
# Leave room for the entire control message, even on a refusal. Only the
# trusted, fixed producer may send here. A truncated channel is fatal to
# this one-shot process, never followed by a spawn or a second transfer.
_ANC = 65536


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _pin(fd):
    st = os.fstat(fd)
    return [st.st_dev, st.st_ino, st.st_mode, st.st_uid]


def _left(deadline):
    left = deadline - R.MARGIN - time.monotonic()
    if left <= 0:
        raise _Stop("xc-deadline")
    return left


class _Guard:
    """Parent pin + loss check plus the one absolute deadline (never reset)."""

    def __init__(self, parent_fd, deadline):
        self.parent, self.deadline = parent_fd, deadline
        try:
            self.pin = E._parent_pin(parent_fd)
        except _Stop:
            raise _Stop("xc-parent") from None

    def __call__(self):
        _left(self.deadline)
        if select.select([self.parent], [], [], 0)[0] or E._parent_pin(self.parent) != self.pin:
            raise _Stop("xc-parent")

    def wait(self, sock):
        self()
        r = select.select([sock, self.parent], [], [],
                          max(0.0, min(R.TICK, _left(self.deadline))))[0]
        self()
        return sock in r


def _close_all(fds):
    G._close_all(fds)


# ---------------------------------------------------------------- producer

class _Producer(threading.Thread):
    """Guardian-side bounded producer. make(run_id, pairs, guard) is the
    test-only factory (seeding via initial_pair_seed.stage) returning
    (plans, retained_original_fds); originals stay owned here until
    retire() after the controller was reaped."""

    def __init__(self, sock, pairs, parent_fd, deadline, make, serve=None):
        super().__init__(daemon=True)
        if serve is not None and not callable(serve):
            raise _Stop("xc-config")
        self._sock, self._pairs, self._make, self._serve = sock, pairs, make, serve
        self._guard = _Guard(parent_fd, deadline)
        self._run_id, self.ok, self.error, self.retained = None, False, None, []
        self._lock = threading.Lock()
        self._retired = self._finished = False

    def begin(self, run_id):
        """after-ACK callback: start once, never waits for the factory."""
        if self._run_id is not None:
            raise _Stop("xc-protocol")
        self._run_id = run_id
        self.start()

    def run(self):
        try:
            self._produce()
            self.ok = True
        except BaseException as e:  # reported via ok/error; never re-raised in thread
            self.error = e
        finally:
            self._sock.close()
            with self._lock:
                self._finished = True
                if self._retired:
                    _close_all(self.retained)
                    self.retained = []

    def _produce(self):
        want, buf = self._run_id.encode("ascii"), b""
        while True:
            if self._guard.wait(self._sock):
                chunk = _plain(self._sock, len(want) + 1 - len(buf))
                if not chunk:
                    break
                buf += chunk
                if not want.startswith(buf):
                    raise _Stop("xc-request")
        if buf != want:
            raise _Stop("xc-request")
        self._guard()
        # Verified run (exact request + EOF), ordered pairs and the one guard:
        # the trusted factory seeds both initial-plans before any disk.
        plans, retained = self._make(self._run_id, self._pairs, self._guard)
        with self._lock:
            if self._retired:
                _close_all(retained)
                raise _Stop("xc-retired")
            self.retained = list(retained)
        sent = []
        try:
            self._guard()
            meta = {"run": self._run_id, "plans": [], "pins": []}
            for plan in plans:
                dfd = os.open(plan.directory, _DIRRO)
                sent.append(dfd)
                if _pin(dfd)[:2] != _pin(plan.dir_fd)[:2]:
                    raise _Stop("xc-identity")
                obs = G._observer(plan)
                sent += [obs.vm_fd, obs.data_fd, obs.seed_fd, obs.base_fd]
                meta["plans"].append([getattr(plan, f) for f in _FIELDS])
            if len(sent) != NFDS:
                raise _Stop("xc-identity")
            meta["pins"] = [_pin(fd) for fd in sent]
            body = _canon(meta)
            if len(body) > MAXMETA:
                raise _Stop("xc-meta")
            self._guard()
            self._sock.settimeout(_left(self._guard.deadline))
            if self._sock.sendmsg([MARKER], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                               array.array("i", sent))]) != 1:
                raise _Stop("xc-send")
            self._guard()
            self._sock.settimeout(_left(self._guard.deadline))
            self._sock.sendall(body)
            self._sock.shutdown(socket.SHUT_WR)
            self._guard()
        finally:
            _close_all(sent)  # copies only; originals stay retained
        if self._serve is not None:
            # Serve on a separate channel with retained originals. The
            # controller requests only after checking all received rights.
            self._guard()
            self._serve(plans)

    def retire(self):
        with self._lock:
            self._retired = True
            if self._finished:
                _close_all(self.retained)
                self.retained = []


# ---------------------------------------------------------------- receiver

def _collect(ancdata, into):
    """Collect ALL returned rights first; return False on anything foreign."""
    clean = True
    for level, kind, data in ancdata:
        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
            fds = array.array("i")
            fds.frombytes(data[:len(data) - len(data) % _ITEM])
            into.extend(fds)
            if len(data) % _ITEM:
                clean = False
        else:
            clean = False
    for fd in into:
        try:
            os.set_inheritable(fd, False)
        except OSError:
            clean = False
    return clean


def _recv(sock, size, anc):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)  # Darwin truncated cmsg
        return sock.recvmsg(size, anc)


def _plain(sock, size):
    chunk, anc, flags, _ = _recv(sock, size, _ANC)
    extra = []
    try:
        _collect(anc, extra)
        if anc or flags & (socket.MSG_CTRUNC | getattr(socket, "MSG_TRUNC", 0)):
            raise _Stop("xc-rights")
        return chunk
    finally:
        _close_all(extra)


def _receive(sock_fd, run_id, pairs, parent_fd, deadline):
    """Controller factory side. Single-threaded, before any spawn. Returns two
    Plans over received RO fds plus the list of those fds (caller closes after
    R._run). Closes everything on any refusal."""
    guard = _Guard(parent_fd, deadline)
    sock = socket.socket(fileno=os.dup(sock_fd))
    got = []
    try:
        guard()
        sock.settimeout(_left(deadline))
        try:
            sock.sendall(run_id.encode("ascii"))
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            # The producer may reject the run and close before our half-close.
            # No rights can be accepted after an incomplete request.
            raise _Stop("xc-rights") from None
        sock.setblocking(True)
        while not guard.wait(sock):
            pass
        # A stream may coalesce the marker with the first JSON byte.
        msg, anc, flags, _ = _recv(sock, 1, _ANC)
        clean = _collect(anc, got)
        if (not clean or flags & (socket.MSG_CTRUNC | getattr(socket, "MSG_TRUNC", 0))
                or msg != MARKER or len(anc) != 1 or len(got) != NFDS):
            raise _Stop("xc-rights")
        body = b""
        while True:
            if not guard.wait(sock):
                continue
            chunk = _plain(sock, MAXMETA + 1 - len(body))
            if not chunk:
                break
            body += chunk
            if len(body) > MAXMETA:
                raise _Stop("xc-meta")
        guard()
        plans = _validate(body, got, run_id, pairs)
        guard()
        return plans, got
    except BaseException:
        _close_all(got)
        raise
    finally:
        sock.close()


def _validate(body, fds, run_id, pairs):
    try:
        meta = json.loads(body.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise _Stop("xc-meta") from None
    if (type(meta) is not dict or set(meta) != {"run", "plans", "pins"} or _canon(meta) != body
            or meta["run"] != run_id or type(meta["plans"]) is not list or len(meta["plans"]) != 2
            or type(meta["pins"]) is not list or len(meta["pins"]) != NFDS):
        raise _Stop("xc-meta")
    for fd, pin in zip(fds, meta["pins"]):
        if (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                or type(pin) is not list or any(type(n) is not int for n in pin)
                or _pin(fd) != pin):
            raise _Stop("xc-identity")
    plans = []
    for i, row in enumerate(meta["plans"]):
        if type(row) is not list or len(row) != len(_FIELDS):
            raise _Stop("xc-meta")
        kw = dict(zip(_FIELDS, row))
        if (any(type(kw[k]) is not str for k in _FIELDS if k not in ("port", "ready_port"))
                or (kw["host"], kw["uuid"]) != tuple(pairs[i])
                or type(kw["port"]) is not int or not 1024 <= kw["port"] <= 65535
                or kw["ready_port"] is not True or not L._MAC.fullmatch(kw["mac"])
                or int(kw["mac"][:2], 16) & 3 != 2
                or len(kw["base_sha512"]) != 128
                or any(c not in "0123456789abcdef" for c in kw["base_sha512"])
                or not os.path.isabs(kw["base_path"])):
            raise _Stop("xc-identity")
        part = fds[5 * i:5 * i + 5]
        modes = [os.fstat(fd).st_mode for fd in part]
        if not stat.S_ISDIR(modes[0]) or not all(stat.S_ISREG(m) for m in modes[1:]):
            raise _Stop("xc-identity")
        plans.append(L.Plan(dir_fd=part[0], vm_fd=part[1], data_fd=part[2], seed_fd=part[3],
                            base_fd=part[4], **kw))
    a, b = plans
    if (a.mac == b.mac or a.port == b.port or a.base_sha512 != b.base_sha512
            or meta["pins"][4] != meta["pins"][9] or a.base_path != b.base_path
            or a.directory == b.directory or meta["pins"][0][:2] == meta["pins"][5][:2]):
        raise _Stop("xc-identity")
    try:
        bst = os.lstat(a.base_path)
    except OSError:
        raise _Stop("xc-identity") from None
    if not stat.S_ISREG(bst.st_mode) or [bst.st_dev, bst.st_ino] != meta["pins"][4][:2]:
        raise _Stop("xc-identity")
    for plan in plans:
        try:
            L._verify_dir(plan, (bst.st_dev, bst.st_ino))
            obs = G._observer(plan)  # independent RO recheck, then dropped
        except L.LaunchError:
            raise _Stop("xc-identity") from None
        _close_all([obs.vm_fd, obs.data_fd, obs.seed_fd, obs.base_fd])
    return tuple(plans)
