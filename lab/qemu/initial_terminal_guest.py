#!/usr/bin/python3 -I
"""Guest entrypoint behind `initial_terminal.serve_terminal` (#12). DISABLED.

Installed privately as /root/initial-terminal and run only as the fixed SSH
remote command `exec /root/initial-terminal` under `python3 -I`. No
arguments, fixed /root imports. Refuses while `initial_terminal.ENABLED` is
False. One use per process; fd 0 must be a read FIFO and fd 1 a write FIFO.
One absolute 50 s deadline. Every failure exits with the fixed status FAIL
and writes nothing.

Local inputs only, through one pinned private root directory fd (0700, uid 0):
  terminal-pins   canonical([node, pins]), 1..8192 bytes, regular, 1 link, 0600
  initial-pins    the independent observer pins (initial_observer._parse)
  guest_inventory verified once through initial_probe._open_exe; FD kept
  terminal-spent  created exclusively after the exact launch request, holding
                  the terminal-pins bytes; file then directory synced. Never
                  removed, rewritten or retried.
Every pin, the marker, the directory identity, boot, hostname and the
executable descriptor are revalidated before spawn and on every probe. Own
marker creation may change only the directory timestamps.
"""

import json
import os
import stat
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.append("/root")  # after stdlib: /root cannot shadow stdlib modules

import initial  # noqa: E402
import initial_observer as io  # noqa: E402
import initial_probe as ip  # noqa: E402
import initial_stream as st  # noqa: E402
import initial_terminal as it  # noqa: E402

ROOT = "/root"
TPINS, OPINS, SPENT, EXE = "terminal-pins", "initial-pins", "terminal-spent", "guest_inventory"
PINS_MAX = 8192
FAIL = 3
LIFETIME = 50.0
_FILE = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_size", "st_mtime_ns",
         "st_ctime_ns")
_DIR = ("st_dev", "st_ino", "st_mode", "st_uid")  # timestamps may change by our own spend
_TS = ("st_mtime_ns", "st_ctime_ns")
_used = False


def _fail():
    raise ValueError


def _id(s, keys=_FILE):
    return tuple(getattr(s, k) for k in keys)


class Guest:
    """One-use loader, spender and launcher. Seams exist for unprivileged
    tests only; the entrypoint uses the defaults."""

    def __init__(self, root=ROOT, uid=0, hostname=ip._hostname, boot_id=ip._boot_id,
                 open_exe=ip._open_exe, popen=subprocess.Popen, probe=initial.probe_fd_caller,
                 fsync=os.fsync):
        self.root, self.uid, self.hostname, self.boot_id = root, uid, hostname, boot_id
        self.open_exe, self.popen, self.probe_fd, self.fsync = open_exe, popen, probe, fsync
        self.dirfd = self.exe = self.spent = self.dirt = self.proc = self.rfd = None
        self.spending = False
        self.poisoned = False

    # ---------------------------------------------------------------- reads
    def _dir(self):
        s = os.fstat(self.dirfd)
        if (not stat.S_ISDIR(s.st_mode) or s.st_uid != self.uid
                or stat.S_IMODE(s.st_mode) != 0o700):
            _fail()
        if _id(os.lstat(self.root), _DIR) != _id(s, _DIR):
            _fail()
        return s

    def _read(self, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                     dir_fd=self.dirfd)
        try:
            a = os.fstat(fd)
            if (not stat.S_ISREG(a.st_mode) or a.st_nlink != 1 or a.st_uid != self.uid
                    or stat.S_IMODE(a.st_mode) != 0o600 or not 1 <= a.st_size <= PINS_MAX):
                _fail()
            buf = b""
            while True:
                b = os.read(fd, PINS_MAX + 1 - len(buf))
                if not b:
                    break
                buf += b
                if len(buf) > PINS_MAX:
                    _fail()
            if len(buf) != a.st_size or _id(os.fstat(fd)) != _id(a):
                _fail()
        finally:
            os.close(fd)
        if _id(os.stat(name, dir_fd=self.dirfd, follow_symlinks=False)) != _id(a):
            _fail()
        return buf, _id(a)

    # ----------------------------------------------------------------- load
    def load(self, deadline, clock):
        if self.poisoned or self.dirfd is not None:
            _fail()
        self.deadline, self.clock = deadline, clock
        self.dirfd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        d = self._dir()
        self.dir0, self.dirt = _id(d, _DIR), _id(d, _TS)
        self.traw, self.tid = self._read(TPINS)
        self.oraw, self.oid = self._read(OPINS)
        obj = json.loads(self.traw.decode("ascii"))
        if type(obj) is not list or len(obj) != 2 or ip.canonical(obj) != self.traw:
            _fail()
        node, pins = obj
        onode, (run, hosts, plan, bound, _rdevs, odigest) = io._parse(self.oraw)
        self.argv, _ = it.derive(node, pins)
        b = bound[node] if node == onode else None
        if (b is None or pins["run"] != run or pins["plan"] != plan
                or (pins["left"], pins["right"]) != tuple(hosts)
                or (pins["vm"], pins["host"], pins["vg"], pins["pool"], pins["boot"])
                != (b[0], b[1], b[3], b[4], b[6])
                or not it._digests_ok(odigest, pins["sha256"])):
            _fail()
        self.node, self.pins = node, pins
        if self.hostname() != pins["host"] or self.boot_id() != pins["boot"]:
            _fail()
        # Pin the executable BEFORE verification: any edit during open_exe
        # (even same inode, same length) changes mtime/ctime and refuses.
        self.exe_id = _id(os.stat(EXE, dir_fd=self.dirfd, follow_symlinks=False))
        fd = self.open_exe(os.path.join(self.root, EXE), pins["sha256"], deadline, clock)
        if type(fd) is not int or fd < 3:
            _fail()
        self.exe = fd  # serve's finally closes it, even on mismatch below
        if (_id(os.fstat(fd)) != self.exe_id
                or _id(os.stat(EXE, dir_fd=self.dirfd, follow_symlinks=False)) != self.exe_id):
            _fail()
        self.check()
        return node, pins

    # ---------------------------------------------------------------- check
    def check(self):
        try:
            if self.poisoned or self.exe is None:
                _fail()
            st._window(self.deadline, self.clock)
            d = self._dir()
            if _id(d, _DIR) != self.dir0:
                _fail()
            if self.dirt is not None and _id(d, _TS) != self.dirt:
                _fail()  # only our own spend (window below) may move timestamps
            if self._read(TPINS) != (self.traw, self.tid) or self._read(OPINS) != (self.oraw, self.oid):
                _fail()
            if (_id(os.fstat(self.exe)) != self.exe_id
                    or _id(os.stat(EXE, dir_fd=self.dirfd, follow_symlinks=False)) != self.exe_id):
                _fail()
            if self.spending:
                if self.spent is None or self._read(SPENT) != (self.traw, self.spent):
                    _fail()
            else:
                try:
                    os.stat(SPENT, dir_fd=self.dirfd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    _fail()  # prior marker
            if self.hostname() != self.pins["host"] or self.boot_id() != self.pins["boot"]:
                _fail()
            st._window(self.deadline, self.clock)
        except BaseException:
            self.poisoned = True
            raise ip.ProbeError("terminal channel refused") from None

    def _quiet(self):
        try:
            if getattr(self, "rfd", None) is None or not st.quiet(self.rfd):
                _fail()
        except BaseException:
            self.poisoned = True
            raise ip.ProbeError("terminal channel refused") from None

    # ---------------------------------------------------------------- spend
    def marker(self):
        if self.spending:
            self.poisoned = True
            _fail()
        self.check()
        self._quiet()  # queued input or EOF: refuse without spending
        self.spending = True  # final from here on, even if nothing starts
        self.dirt = None
        try:
            fd = os.open(SPENT, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=self.dirfd)
            try:
                # Pin the directory timestamps our own creation produced,
                # before any write or sync; later moves mean another entry.
                dirt = _id(self._dir(), _TS)
                n = 0
                while n < len(self.traw):
                    w = os.write(fd, self.traw[n:])
                    if w <= 0:
                        _fail()
                    n += w
                # Pin the inode we wrote, before either sync. Reading the
                # path alone could accept a replacement with identical bytes.
                created = _id(os.fstat(fd))
                self.fsync(fd)
                if _id(os.fstat(fd)) != created:
                    _fail()
                self.fsync(self.dirfd)
                # fd stays open until the path and both syncs are validated.
                raw, spent = self._read(SPENT)
                if (spent != created or raw != self.traw or _id(os.fstat(fd)) != created
                        or _id(self._dir(), _TS) != dirt):
                    _fail()
            finally:
                os.close(fd)
            self.spent, self.dirt = spent, dirt
        except BaseException:
            self.poisoned = True
            raise
        self.check()
        return True

    # ---------------------------------------------------------------- spawn
    def spawn(self, argv):
        self.check()
        if not self.spending or argv != self.argv or getattr(self, "proc", None) is not None:
            self.poisoned = True
            _fail()
        self._quiet()  # queued input: never launch
        self.proc = self.popen(list(argv), executable="/proc/self/fd/%d" % self.exe,
                               pass_fds=(self.exe,), shell=False, close_fds=True, cwd="/",
                               env=dict(it._LVM_ENV), bufsize=0, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return self.proc

    def probe(self, pid):
        self.check()
        s = os.fstat(self.exe)
        got = self.probe_fd(pid, self.exe, (s.st_dev, s.st_ino))
        self.check()
        return got


def serve(g, rfd, wfd, deadline, clock=time.monotonic):
    """Load, then serve exactly one terminal session. True only on success."""
    st._pipe_end(rfd, os.O_RDONLY)
    st._pipe_end(wfd, os.O_WRONLY)
    g.rfd = rfd  # original read pipe, rechecked just before spend and spawn
    try:
        node, pins = g.load(deadline, clock)
        return it.serve_terminal(rfd, wfd, node, pins, deadline, clock, g.spawn, g.probe,
                                 g.marker, g.check) is True
    finally:
        g.poisoned = True
        for attr in ("exe", "dirfd"):
            fd = getattr(g, attr)
            if fd is not None:
                setattr(g, attr, None)
                os.close(fd)


def main(argv=None):
    global _used
    deadline = time.monotonic() + LIFETIME
    try:
        if _used or it.ENABLED is not True or (sys.argv if argv is None else argv)[1:]:
            return FAIL
        _used = True
        return 0 if serve(Guest(), 0, 1, deadline) is True else FAIL
    except BaseException:
        return FAIL


if __name__ == "__main__":
    os._exit(main())
