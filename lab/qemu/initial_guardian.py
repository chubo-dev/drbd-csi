"""Minimal guardian for the disabled #12 blank-trial launcher.

Stdlib only (Python 3.9). `run_guarded` is private and meant to run as the
dedicated single-threaded trusted guardian process: default SIGCHLD, sole
wait owner of the one original QEMU child, which it keeps as its own Popen.
The fallible QMP session runs in a separate fresh Python subprocess (no fork
of this runtime) that only observes via `_Session.handshake/watch` and exact
pins and reports on a bounded status pipe. The guardian ends the child on any
fault even if the session is dead or its pins stall. Guardian death and OS
stalls remain unproven: no live caller is enabled and nothing here grants
Ready, sync, storage or production authority.
"""

import dataclasses
import fcntl
import json
import os
import select
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass

import initial_disks
import initial_launch as L
import initial_qmp

HERE = os.path.dirname(os.path.abspath(__file__))
STATUS_MAX = 64
CAUSES = frozenset(("parent-lost", "child-exit", "child-eof", "deadline", "pins", "protocol",
                    "unsolicited", "event", "greeting", "mismatch", "internal"))
_CODE = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_guardian as g; "
         "g._session_main(sys.argv[2])")


@dataclass(frozen=True)
class Guarded:
    """disposed is True only if both original children were reaped by the
    guardian's own Popen AND a later exclusive bind succeeded. procs keeps
    (qemu, session) handles on any uncertainty. pid is informational.
    historical_handshake only records that a handshake was once reported
    while the child was unreaped; it is never a current identity."""

    historical_handshake: bool
    cause: str
    exit: object
    session_exit: object
    reaped: bool
    reclaimed: bool
    disposed: bool
    pid: object
    procs: object


CLEAN = b"clean"


def _status(buf):
    """(identity_seen, stop_cause) for a valid prefix, else None. The only
    line allowed after stop is the single terminal CLEAN proof frame."""
    if len(buf) > STATUS_MAX:
        return None
    lines = buf.split(b"\n")
    tail = lines.pop()
    ident, stop, clean = False, None, False
    for i, line in enumerate(lines):
        if line == b"identity" and i == 0:
            ident = True
        elif (line.startswith(b"stop:") and stop is None
              and i >= len(lines) - 2 and line[5:].decode("ascii", "replace") in CAUSES):
            stop = line[5:].decode("ascii")
        elif line == CLEAN and stop is not None and not clean and i == len(lines) - 1:
            clean = True
        else:
            return None
    if stop is not None and not clean and lines and lines[-1] != b"stop:" + stop.encode():
        return None
    if tail:
        if stop is not None:
            if clean or not CLEAN.startswith(tail):
                return None
            return ident, stop
        if not (not ident and b"identity".startswith(tail)) and not any(
                (b"stop:" + name.encode("ascii")).startswith(tail) for name in CAUSES):
            return None
    return ident, stop


class _Pipe:
    def __init__(self, fd):
        self._fd = fd

    def fileno(self):
        return self._fd


class _View:
    """What the session sees of the VM: pid for lsof and the original stdio
    fds. It never waits on or signals the VM; exit shows up as child-eof."""

    def __init__(self, pid, inp, out):
        self.pid, self.stdin, self.stdout = pid, _Pipe(inp), _Pipe(out)

    def poll(self):
        return None


def _proven(buf):
    """True only for an exact whole valid stream ending in the CLEAN frame."""
    return _status(buf) is not None and buf.endswith(b"\n" + CLEAN + b"\n")


def _end_helper(p, timeout):
    """Best effort bounded cleanup of one direct helper via its original
    Popen. Never restores proof."""
    try:
        if p.returncode is None:
            p.kill()
    except Exception:
        pass
    try:
        p.wait(timeout)
    except BaseException:
        pass
    for f in (p.stdin, p.stdout, p.stderr):
        try:
            if f is not None:
                f.close()
        except Exception:
            pass


class _Custody:
    """Session-local custody of the external lsof helpers. The session is
    single-threaded with default SIGCHLD and is the sole waiter of each
    helper's original Popen. A helper is outstanding from BEFORE its spawn
    until a positive wait; any spawn, timeout or wait ambiguity permanently
    poisons the proof. Once sealed (or poisoned) no helper is spawned."""

    def __init__(self, _popen=subprocess.Popen):
        self._popen = _popen
        self.outstanding = 0
        self.poisoned = False
        self.sealed = False

    def run(self, argv, env, timeout):
        if self.sealed or self.poisoned:
            raise RuntimeError("custody closed")
        self.outstanding += 1
        try:
            p = self._popen(list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, close_fds=True, cwd="/", env=env)
        except BaseException:
            self.poisoned = True
            raise
        if not isinstance(p, subprocess.Popen):
            self.poisoned = True
            raise RuntimeError("helper handle")
        try:
            out, err = p.communicate(timeout=timeout)
            code = p.wait(timeout)
        except BaseException:
            self.poisoned = True
            _end_helper(p, timeout)
            raise
        if type(code) is not int or p.returncode != code:
            self.poisoned = True
            _end_helper(p, timeout)
            raise RuntimeError("helper wait")
        self.outstanding -= 1
        return code, out, err

    def seal(self):
        """Forbid further helpers; True only if every helper was positively
        reaped and nothing poisoned the proof."""
        self.sealed = True
        return not self.poisoned and self.outstanding == 0


def _session_main(cfg, _lsof=None, _files=None, _popen=subprocess.Popen, _inspect=None):
    """Entry of the session subprocess. cfg comes only from the guardian.
    `_lsof`, `_files` (accepting `_run=`) and `_popen` are test seams.
    `_inspect` (private, initial_blank only) runs once after the identity
    line and before watch as _inspect(plan, s, custody)."""
    c = json.loads(cfg)
    st = c["status"]
    cause = "internal"
    custody = _Custody(_popen)
    lsof = _lsof or L.run_lsof
    files = _files or initial_disks.run_files
    try:
        plan = L.Plan(**c["plan"])
        base = tuple(c["base"])
        view = _View(c["pid"], c["inp"], c["out"])
        pins = L._make_pins(plan, base, c["parent"], c["deadline"], L._opened(plan), [view],
                            lambda pid: lsof(pid, _run=custody.run),
                            lambda pid, paths: files(pid, paths, _run=custody.run),
                            dead=lambda p: False)
        s = initial_qmp._Session(view, c["parent"], pins, c["deadline"])
        s.handshake(plan.host, plan.uuid)
        os.write(st, b"identity\n")
        if _inspect is not None:
            _inspect(plan, s, custody)
        s.watch()
    except initial_qmp._Stop as e:
        cause = e.cause
    except Exception:
        cause = "internal"
    try:
        try:
            proven = custody.seal() is True
        except BaseException:
            proven = False
        frame = b"stop:%s\n" % cause.encode("ascii")
        if proven:
            frame += CLEAN + b"\n"
        os.write(st, frame)
    finally:
        os._exit(0)


def _readable(fd):
    return bool(select.select([fd], [], [], 0)[0])


_RO = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)


def _close_all(fds):
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


def _observer(plan):
    """A copy of plan whose four file fds are independently opened read-only
    regular files with the same (dev, ino) as the originals. Run files are
    opened relative to the pinned dir_fd. Never dups a writable fd. Raises
    LaunchError and closes every temporary fd on any refusal."""
    got = []
    try:
        specs = [(name, plan.dir_fd, fd) for name, fd in L._fds(plan).items()]
        specs.append((plan.base_path, None, plan.base_fd))
        for name, dfd, orig in specs:
            want = os.fstat(orig)
            fd = os.open(name, _RO, dir_fd=dfd) if dfd is not None else os.open(name, _RO)
            got.append(fd)
            st = os.fstat(fd)
            if (fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                    or not stat.S_ISREG(st.st_mode) or not stat.S_ISREG(want.st_mode)
                    or (st.st_dev, st.st_ino) != (want.st_dev, want.st_ino)):
                raise L.LaunchError("observer identity")
        if len(got) != 4:
            raise L.LaunchError("observer identity")
        return dataclasses.replace(plan, vm_fd=got[0], data_fd=got[1], seed_fd=got[2],
                                   base_fd=got[3])
    except L.LaunchError:
        _close_all(got)
        raise
    except Exception:
        _close_all(got)
        raise L.LaunchError("observer unavailable") from None


def _wait_until(p, until):
    try:
        p.wait(max(0.0, until - time.monotonic()))
    except Exception:
        pass


def _stop_both(procs, natural=(), drain=None):
    """Stop the direct children under one monotonic REAP budget: original
    Popen terminate, wait half, then Popen.kill only for a still unreaped
    child (this process is the sole waiter), wait the rest. Never signals a
    numeric pid. Children in `natural` (the observer) are not terminated
    first: `drain(soft)` gives them a bounded chance to report and exit on
    their own within the same budget; on stall they are killed. Returns
    [(returncode, reaped)] in order; None entries are reported as
    (None, True) (never started)."""
    reap = initial_qmp.REAP
    end = time.monotonic() + reap
    soft = end - reap / 2.0
    live = [p for p in procs if p is not None]
    for p in live:
        if any(p is n for n in natural):
            continue
        try:
            if p.poll() is None:
                p.terminate()
        except Exception:
            pass
    if drain is not None:
        try:
            drain(soft)
        except Exception:
            pass
    for p in live:
        _wait_until(p, soft)
    for p in live:
        try:
            if p.returncode is None and p.poll() is None:
                p.kill()
        except Exception:
            pass
    for p in live:
        _wait_until(p, end)
    out = []
    for p in procs:
        if p is None:
            out.append((None, True))
            continue
        for f in (p.stdin, p.stdout):
            try:
                if f is not None:
                    f.close()
            except OSError:
                pass
        out.append((p.returncode, p.returncode is not None))
    return out


def run_guarded(plan, parent_fd, deadline, *, _popen=subprocess.Popen, _bind=L.bind_free,
                _session=None, _control_fd=None):
    """`_control_fd` (test seam, only with `_session`): a socket passed only to
    the session child, never to QEMU/peer or helpers; this guardian closes its
    own copy right after the session spawn attempt.
    Validate, spawn the fixed QEMU and one session observer, monitor
    controller, deadline, status, session and child independently of pins,
    then stop both via _stop_both under one shared REAP budget. The
    session only receives the read-only observer copies from _observer. Raises
    LaunchError only before spawning. `_popen`, `_bind`, `_session` (argv
    prefix of the session program) are test seams."""
    if _session is not None and not _session:
        raise L.LaunchError("empty session seam")  # None keeps the default path
    base = L._check_plan(plan)
    try:
        initial_qmp._check_args(int, parent_fd, plan.host, plan.uuid, int, deadline)
    except initial_qmp.QmpError as e:
        raise L.LaunchError("qmp: %s" % e) from None
    if _control_fd is not None:
        if not _session or type(_control_fd) is not int or _control_fd < 3 \
                or _control_fd in (parent_fd, plan.dir_fd, plan.vm_fd, plan.data_fd,
                                   plan.seed_fd, plan.base_fd):
            raise L.LaunchError("bad control seam")
        try:
            if not stat.S_ISSOCK(os.fstat(_control_fd).st_mode):
                raise L.LaunchError("bad control seam")
        except OSError:
            raise L.LaunchError("bad control seam") from None
    if not _bind(plan.port):
        raise L.LaunchError("port busy before spawn")
    L._verify(plan, base)
    try:
        opened = L._opened(plan)
    except OSError:
        raise L.LaunchError("plan files unavailable") from None
    if len(opened) != 4:
        raise L.LaunchError("file identity")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise L.LaunchError("SIGCHLD disposition")
    args = L.argv(plan)
    L._verify(plan, base)
    obs = _observer(plan)
    try:
        return _guard(plan, obs, base, opened, args, parent_fd, deadline, _popen, _bind,
                      _session, _control_fd)
    finally:
        _close_all((obs.vm_fd, obs.data_fd, obs.seed_fd, obs.base_fd))


def _guard(plan, obs, base, opened, args, parent_fd, deadline, _popen, _bind, _session,
           _control_fd=None):
    """Body of run_guarded. plan keeps the original pinned handles in this
    trusted owner; only obs (read-only copies) reaches the session."""
    L._verify(plan, base)
    L._verify(obs, base)
    try:
        same = L._opened(obs) == opened
    except OSError:
        same = False
    if not same:
        raise L.LaunchError("observer identity")
    L._verify(plan, base)
    if _readable(parent_fd):
        raise L.LaunchError("parent-lost")
    if time.monotonic() >= deadline:
        raise L.LaunchError("deadline")
    try:
        proc = _popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.DEVNULL, bufsize=0, close_fds=True,
                      cwd=plan.directory, env=dict(L.ENV))
    except Exception:
        return Guarded(False, "spawn", None, None, False, False, False, None, None)
    if type(proc) is not subprocess.Popen:
        return Guarded(False, "spawn", None, None, False, False, False, None, (proc, None))
    sess, handshake, cause, pre_refused = None, False, None, False
    status_r = status_w = None
    buf = b""
    stream = {"eof": False, "bad": False}
    try:
        if proc.stdin is None or proc.stdout is None or proc.stderr is not None:
            cause = "spawn"
        elif _readable(parent_fd):
            cause = "parent-lost"
        elif time.monotonic() >= deadline:
            cause = "deadline"
        else:
            status_r, status_w = os.pipe()
            inp, out = proc.stdin.fileno(), proc.stdout.fileno()
            cfg = json.dumps({"plan": dataclasses.asdict(obs), "base": list(base),
                              "pid": proc.pid, "inp": inp, "out": out, "parent": parent_fd,
                              "status": status_w, "deadline": deadline,
                              **({"control": _control_fd} if _control_fd is not None
                                 else {})})
            # Only read-only pins, the needed pipes and the directory. The
            # writable originals stay in this trusted owner.
            fds = (inp, out, parent_fd, status_w, obs.dir_fd, obs.vm_fd, obs.data_fd,
                   obs.seed_fd, obs.base_fd)
            if _control_fd is not None:
                fds = fds + (_control_fd,)
            cmd = list(_session) if _session is not None else [sys.executable, "-I", "-B", "-c",
                                                               _CODE, HERE]
            try:
                L._verify(plan, base)
                L._verify(obs, base)
                if _readable(parent_fd):
                    cause = "parent-lost"
                elif time.monotonic() >= deadline:
                    cause = "deadline"
                else:
                    sess = subprocess.Popen(cmd + [cfg], stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                            pass_fds=fds, close_fds=True, cwd="/",
                                            env=dict(L.ENV))
            except L.LaunchError:
                cause, pre_refused = "pins", True
            except Exception:
                cause = "session-spawn"
            if _control_fd is not None:
                # Validated socket handed to run_guarded; only the session
                # keeps a copy from here on.
                try:
                    os.close(_control_fd)
                except OSError:
                    pass
            if sess is not None and cause is None:
                try:
                    L._verify(plan, base)
                    L._verify(obs, base)
                except L.LaunchError:
                    cause = "pins"
            os.close(status_w)
            status_w = None
            for f in (proc.stdin, proc.stdout):
                f.close()
        if cause is None and _readable(parent_fd):
            cause = "parent-lost"
        while cause is None:
            left = deadline - time.monotonic()
            if left <= 0:
                cause = "deadline"
                break
            rl = select.select([parent_fd, status_r], [], [], min(initial_qmp.TICK, left))[0]
            if parent_fd in rl:
                cause = "parent-lost"
                break
            if time.monotonic() >= deadline:
                cause = "deadline"
                break
            if status_r in rl:
                chunk = os.read(status_r, STATUS_MAX + 1)
                if not chunk:
                    stream["eof"] = True
                    cause = "session-lost"
                    break
                buf += chunk
                got = _status(buf)
                if got is None:
                    cause = "status"
                    break
                if got[0] and not handshake and proc.poll() is None:
                    handshake = True
                if got[1] is not None:
                    cause = got[1]
                    break
            if proc.poll() is not None:
                cause = "child-exit"
                break
            if sess.poll() is not None:
                cause = "session-lost"
                break
    except Exception:
        cause = cause or "internal"
    finally:
        if _status(buf) is None:
            stream["bad"] = True

        def drain(until):
            # Bounded, never blocks on EOF: select with the remaining budget.
            nonlocal buf
            while status_r is not None and not stream["eof"] and not stream["bad"]:
                left = max(0.0, until - time.monotonic())
                try:
                    if not select.select([status_r], [], [], left)[0]:
                        if left <= 0:
                            return
                        continue
                    chunk = os.read(status_r, STATUS_MAX + 1)
                except Exception:
                    stream["bad"] = True
                    return
                if not chunk:
                    stream["eof"] = True
                    return
                buf += chunk
                if _status(buf) is None:
                    stream["bad"] = True

        natural = (sess,) if sess is not None and status_r is not None else ()
        (code, reaped), (scode, sreaped) = _stop_both(
            (proc, sess), natural=natural, drain=drain if natural else None)
        if natural:
            try:
                drain(time.monotonic())  # one final non-blocking poll
            except Exception:
                stream["bad"] = True
        for fd in (status_r, status_w):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
    # No observer was started on a pre-session abort. A failed observer
    # spawn, however, cannot provide positive evidence of its disposal.
    # A verify refusal before the session spawn likewise started nothing.
    if sess is None and cause not in ("parent-lost", "deadline") and not pre_refused:
        sreaped = False
    # A started observer must positively prove that both of its direct lsof
    # helpers were reaped: exact whole stream ending in the CLEAN frame, EOF,
    # and exit 0 on our own reap. Otherwise quarantine without post-bind.
    proof = sess is None or (sreaped and scode == 0 and stream["eof"] and not stream["bad"]
                             and _proven(buf))
    reclaimed = False
    if reaped and sreaped and proof:
        try:
            reclaimed = _bind(plan.port) is True
        except Exception:
            reclaimed = False
    disposed = reaped and sreaped and proof and reclaimed
    return Guarded(handshake, cause, code, scode, reaped and sreaped, reclaimed, disposed,
                   proc.pid, None if disposed else (proc, sess))
