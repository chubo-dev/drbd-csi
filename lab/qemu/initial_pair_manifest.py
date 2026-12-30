"""Issue 12: durable paired manifest and admit/record wiring (disabled).

Private, inert, no CLI and no live caller. `run` persists one exclusive
manifest under a pinned run directory, then calls the sibling
`initial_pair_containment.launch` exactly once and wires its strictly ordered
admit/record callbacks (A0, R0, A1, R1) so each guest is admitted and recorded
under the same controller. It never signals, deletes, retries or acts on a
numeric PID; every post-launch failure keeps the handle for the caller's reap.
"""

import fcntl
import json
import os
import stat
import subprocess
import time

import initial_blank as B
import initial_containment as C
import initial_launch as L
import initial_qmp

MANIFEST = "manifest.json"
VERSION = 1
SHUTDOWN = {"owner": "group-watcher", "uncertain": "quarantine", "numeric-pid": "never"}
_ORDER = (("A", 0), ("R", 0), ("A", 1), ("R", 1))
_O_EXCL = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


class PairError(Exception):
    """Post-launch failure. `handle` (possibly None) is retained for reap."""

    def __init__(self, cause, handle):
        super().__init__(cause)
        self.cause = cause
        self.handle = handle


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _pid_name(i):
    return "pid-%d" % i


def _manifest(root, plans, deadline):
    guests = []
    for i, p in enumerate(plans):
        guests.append({"index": i, "host": p.host, "serial": p.host, "uuid": p.uuid,
                       "mac": p.mac, "port": p.port, "directory": p.directory,
                       "paths": L.paths(p), "pid_record": os.path.join(root, _pid_name(i))})
    return _canon({"version": VERSION, "root": root, "guests": guests,
                   "deadline": deadline, "shutdown": SHUTDOWN})


def _write_excl(rfd, name, data):
    """Exclusive 0600 create, full write, fsync file then directory."""
    fd = os.open(name, _O_EXCL, 0o600, dir_fd=rfd)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.fsync(fd)
        pin = _file_pin(os.fstat(fd), len(data))
    finally:
        os.close(fd)
    os.fsync(rfd)
    return pin, data


def _file_pin(st, length):
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
            or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600
            or st.st_size != length):
        raise OSError("record identity")
    return st.st_dev, st.st_ino, st.st_ctime_ns, st.st_mtime_ns


def _rid(st):
    return (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))


def _check_plans(root, plans):
    if type(plans) is not tuple or len(plans) != 2:
        raise L.LaunchError("plans")
    for p in plans:
        if type(p) is not L.Plan or p.ready_port is not True:
            raise L.LaunchError("plan")
        if type(p.directory) is not str or os.path.dirname(p.directory) != root \
                or os.path.realpath(p.directory) != p.directory:
            raise L.LaunchError("plan-dir")
    a, b = plans
    for f in ("directory", "host", "port", "mac", "uuid"):
        if getattr(a, f) == getattr(b, f):
            raise L.LaunchError("not-distinct")
    if a.base_path != b.base_path or a.base_sha512 != b.base_sha512:
        raise L.LaunchError("backing")


class _Ctl:
    def __init__(self, root, rfd, plans, parent_fd, deadline, pressure):
        self.root, self.rfd, self.plans = root, rfd, plans
        self.parent, self.deadline, self.pressure = parent_fd, deadline, pressure
        self.rid = _rid(os.fstat(rfd))
        self.dirs = {os.path.basename(p.directory):
                     _rid(os.stat(os.path.basename(p.directory), dir_fd=rfd,
                                  follow_symlinks=False)) for p in plans}
        self.files = {}
        self.step = 0
        self.busy = False
        self.fault = None
        self.pids = []

    def _matches(self, name, pin, data):
        def current():
            return _file_pin(os.stat(name, dir_fd=self.rfd, follow_symlinks=False), len(data))
        if current() != pin:
            return False
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=self.rfd)
        try:
            return (_file_pin(os.fstat(fd), len(data)) == pin
                    and os.read(fd, len(data) + 1) == data
                    and _file_pin(os.fstat(fd), len(data)) == pin and current() == pin)
        finally:
            os.close(fd)

    def ok(self):
        try:
            if C._lost(self.parent) or not time.monotonic() < self.deadline:
                return False
            st = os.stat(self.root, follow_symlinks=False)
            fst = os.fstat(self.rfd)
            if _rid(st) != self.rid or _rid(fst) != self.rid \
                    or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.geteuid():
                return False
            if set(os.listdir(self.rfd)) != set(self.dirs) | set(self.files):
                return False
            for n, ident in self.dirs.items():
                entry = os.stat(n, dir_fd=self.rfd, follow_symlinks=False)
                if (not stat.S_ISDIR(entry.st_mode) or _rid(entry) != ident
                        or stat.S_IMODE(entry.st_mode) != 0o700 or entry.st_uid != os.geteuid()):
                    return False
            for n, (pin, data) in self.files.items():
                if not self._matches(n, pin, data):
                    return False
            return not C._lost(self.parent) and time.monotonic() < self.deadline
        except (OSError, ValueError):
            return False

    def _enter(self, kind, i):
        if self.busy:
            self.fault = "reentry"
            return False
        if (self.fault is not None or type(i) is not int or self.step >= len(_ORDER)
                or _ORDER[self.step] != (kind, i)):
            self.fault = self.fault or "order"
            return False
        self.busy = True
        return True

    def admit(self, i):
        if not self._enter("A", i):
            return False
        try:
            if not self.ok():
                self.fault = "drift"
                return False
            try:
                granted = self.pressure(i, self.deadline)
            except Exception:
                granted = None
            if self.fault is not None:
                return False
            if granted is not True:
                self.fault = "pressure"
                return False
            if not self.ok():
                self.fault = "drift"
                return False
            if self.fault is not None:
                return False
            self.step += 1
            return True
        except Exception:
            self.fault = self.fault or "admit"
            return False
        finally:
            self.busy = False

    def record(self, i, pid):
        if not self._enter("R", i):
            return False
        try:
            if type(pid) is not int or not 0 < pid < 1 << 63 or pid in self.pids:
                self.fault = "pid"
                return False
            if not self.ok():
                self.fault = "drift"
                return False
            name, data = _pid_name(i), b"%d\n" % pid
            try:
                self.files[name] = _write_excl(self.rfd, name, data)
            except OSError:
                self.fault = "record"
                return False
            if not self.ok():
                self.fault = "drift"
                return False
            self.pids.append(pid)
            if self.fault is not None:
                return False
            self.step += 1
            return True
        except Exception:
            self.fault = self.fault or "record"
            return False
        finally:
            self.busy = False


def run(root, plans, idents, knowns, parent_fd, deadline, pressure, *, _launch=None):
    """Return (handle, Disposal) only for the full A0,R0,A1,R1 sequence and an
    exact disposed success. LaunchError before launch; PairError after."""
    if type(root) is not str or not os.path.isabs(root) or os.path.realpath(root) != root:
        raise L.LaunchError("root")
    _check_plans(root, plans)
    if (type(idents) is not tuple or type(knowns) is not tuple
            or len(idents) != 2 or len(knowns) != 2
            or not all(B.config_ok(idents[i], knowns[i], 0) for i in (0, 1))
            or len(set(idents + knowns)) != 4):
        raise L.LaunchError("pins")
    if not callable(pressure):
        raise L.LaunchError("pressure")
    if type(deadline) is not float:
        raise L.LaunchError("deadline")
    now = time.monotonic()
    if not now < deadline < now + initial_qmp.LIMIT:
        raise L.LaunchError("deadline")
    try:
        if type(parent_fd) is not int or \
                fcntl.fcntl(parent_fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY \
                or C._lost(parent_fd):
            raise L.LaunchError("parent")
    except (OSError, ValueError):
        raise L.LaunchError("parent")
    if _launch is None:
        try:
            import initial_pair_containment as PC
        except ImportError:
            raise L.LaunchError("launcher")
        _launch = PC.launch
    try:
        rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise L.LaunchError("root")
    try:
        try:
            st = os.fstat(rfd)
            if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 \
                    or st.st_uid != os.geteuid() \
                    or _rid(os.stat(root, follow_symlinks=False)) != _rid(st):
                raise L.LaunchError("root")
            ctl = _Ctl(root, rfd, plans, parent_fd, deadline, pressure)
            if set(os.listdir(rfd)) != set(ctl.dirs):
                raise L.LaunchError("root-contents")
            data = _manifest(root, plans, deadline)
            ctl.files[MANIFEST] = _write_excl(rfd, MANIFEST, data)
        except OSError:
            raise L.LaunchError("manifest")
        if not ctl.ok():
            raise L.LaunchError("drift")
        try:
            handle = _launch(plans, idents, knowns, parent_fd, deadline)
        except Exception:
            raise PairError("launch-uncertain", None)
        if not isinstance(getattr(handle, "proc", None), subprocess.Popen) \
                or not callable(getattr(handle, "consume", None)):
            raise PairError("handle", handle)
        try:
            disp = handle.consume(ctl.admit, ctl.record)
        except Exception:
            raise PairError("consume", handle)
        if ctl.fault is not None:
            raise PairError(ctl.fault, handle)
        if ctl.step != len(_ORDER):
            raise PairError("sequence", handle)
        if type(disp) is not C.Disposal or disp.disposed is not True \
                or disp.cause != "disposed":
            raise PairError("disposal", handle)
        if ctl.busy or not ctl.ok():
            raise PairError("final", handle)
        return handle, disp
    finally:
        os.close(rfd)
