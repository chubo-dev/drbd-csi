"""One-shot external Initial relay for a run-bound `init-pair-agree` pair.

Lab use only. Import from a single trusted exclusive coordinator process.
Construct `Trial(directory, (LEFT, RIGHT))` once, before provisioning either
guest, and pass `trial.run` as `--run RUN` to both guests. After both
`Joined` lines, call `trial.relay(plan, identities, observe, send)` exactly
once. There is no resume, open, retry or replay API. Errors carry no values;
the plan is never printed.
"""

import os
import re
import secrets
import stat
import threading

RELAY_MAX = 512
_HOST = re.compile(r"csi[0-9]{1,16}\Z")
_RUN = re.compile(r"[0-9a-f]{32}\Z")
_BOOT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_LVM = re.compile(r"[0-9A-Za-z]{6}(-[0-9A-Za-z]{4}){5}-[0-9A-Za-z]{6}\Z")
_IDENT = re.compile(r"[\x21-\x7e]{1,256}\Z")
_fsync = os.fsync  # patched by tests only


class RelayError(Exception):
    """Fixed-message failure. Never contains plan, identity or run values."""


def _fail(msg):
    raise RelayError(msg)


def _plan_ok(plan, run, hosts):
    if not isinstance(plan, str) or not plan.isascii() or not plan.endswith("\n"):
        return False
    body = plan[:-1]
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in body):
        return False
    f = body.split(" ")
    if len(f) != 22 or f[0] != "agree2" or f[1] != run or any(not s for s in f):
        return False
    if f[2:8] != "1 42 1 134217728 2 262056".split():
        return False
    boots, ids = [], []
    for i in range(2):
        node, host, cb, ib, vg, pool, lv = f[8 + 7 * i : 15 + 7 * i]
        if node != str(i) or host != hosts[i]:
            return False
        for b in (cb, ib):
            if not _BOOT.match(b) or not b.strip("0-"):
                return False
        if not all(_LVM.match(x) for x in (vg, pool, lv)):
            return False
        boots += [cb, ib]
        ids += [vg, pool, lv]
    return len(set(boots)) == 4 and len(set(ids)) == 6


def _write_excl(name, data, dfd):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dfd)
    try:
        b = data.encode("ascii")
        if os.write(fd, b) != len(b):
            _fail("short write")
        _fsync(fd)
        return os.fstat(fd)
    finally:
        os.close(fd)


class Trial:
    def __init__(self, directory, hosts):
        if (
            not isinstance(hosts, tuple)
            or len(hosts) != 2
            or not all(isinstance(h, str) and _HOST.match(h) for h in hosts)
            or hosts[0] == hosts[1]
        ):
            _fail("invalid hosts")
        st = os.lstat(directory)
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o700
        ):
            _fail("run directory must be an owned private 0700 directory")
        dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            dst = os.fstat(dfd)
            if (dst.st_dev, dst.st_ino) != (st.st_dev, st.st_ino):
                _fail("run directory changed")
            run = secrets.token_hex(16)
            if not _RUN.match(run) or not run.strip("0"):
                _fail("invalid run")
            self._name = "run-" + run
            self._body = "trial-v1 %s %s %s\n" % (run, hosts[0], hosts[1])
            try:
                fst = _write_excl(self._name, self._body, dfd)
            except FileExistsError:
                _fail("run collision")
            _fsync(dfd)
        except BaseException:
            os.close(dfd)
            raise
        self._dir, self._dfd, self._dst = directory, dfd, dst
        self._fid = fst
        self._pid = os.getpid()
        self.run, self.hosts = run, hosts
        self._lock = threading.Lock()
        self._spent = False

    def _check(self, spent=None):
        if os.getpid() != self._pid:
            _fail("process changed")
        st = os.lstat(self._dir)
        if (st.st_dev, st.st_ino) != (self._dst.st_dev, self._dst.st_ino) or stat.S_IMODE(
            st.st_mode
        ) != 0o700 or st.st_uid != os.geteuid():
            _fail("run directory changed")
        if self._body != "trial-v1 %s %s %s\n" % (self.run, *self.hosts):
            _fail("trial changed")
        self._record(self._name, self._body, self._fid)
        if spent is not None:
            self._record(*spent)

    def _record(self, name, body, pinned):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(name, flags, dir_fd=self._dfd)
        try:
            fs = os.fstat(fd)
            if (
                not os.path.samestat(fs, pinned)
                or fs.st_ctime_ns != pinned.st_ctime_ns
                or not stat.S_ISREG(fs.st_mode)
                or stat.S_IMODE(fs.st_mode) != 0o600
                or fs.st_nlink != 1
                or fs.st_uid != os.geteuid()
                or fs.st_size != len(body)
                or os.read(fd, len(body) + 1) != body.encode("ascii")
            ):
                _fail("journal changed")
        finally:
            os.close(fd)

    def relay(self, plan, identities, observe, send):
        """Relay `initial-v1 PEER PLAN` once to each guest. Never retried."""
        with self._lock:
            if self._spent:
                _fail("relay already spent")
            self._spent = True
        try:
            self._relay(plan, identities, observe, send)
        except RelayError:
            raise
        except Exception:
            raise RelayError("relay stopped; trial spent, discard both guests") from None

    def _relay(self, plan, identities, observe, send):
        self._check()
        if not _plan_ok(plan, self.run, self.hosts):
            _fail("invalid plan")
        if (
            not isinstance(identities, tuple)
            or len(identities) != 2
            or not all(isinstance(x, str) and _IDENT.match(x) for x in identities)
            or identities[0] == identities[1]
        ):
            _fail("invalid identities")
        bodies = ["initial-v1 %d %s" % (1 - i, plan) for i in range(2)]
        if any(len(b.encode("ascii")) > RELAY_MAX for b in bodies):
            _fail("relay too long")
        joined = ["Joined %s %s %d\n" % (self.hosts[0], self.hosts[1], i) for i in range(2)]

        def live():
            for i in range(2):
                if observe(i) != (identities[i], plan, joined[i]):
                    _fail("peer not live or mismatched")

        live()
        spent = "spent-v1 %s %s %s %s" % (self.run, identities[0], identities[1], plan)
        try:
            name = "spent-" + self.run
            witness = (name, spent, _write_excl(name, spent, self._dfd))
        except FileExistsError:
            _fail("run already spent")
        _fsync(self._dfd)
        # PEER 1 to node 0 first, then PEER 0 to node 1.
        for i in range(2):
            self._check(witness)
            live()
            self._check(witness)
            if send(i, bodies[i]) is not True:
                _fail("delivery uncertain; trial spent, discard both guests")
        live()
        self._check(witness)
