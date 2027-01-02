"""Disabled #12 blank-trial rehearsal: contain run_guarded and its helpers.

Requires a process-wide common monotonic clock origin (Python 3.10+ on
macOS, where 3.9 subtracts a separate start time in each interpreter).
The owner and watcher must use the caller's original absolute deadline.
`run_contained` starts one fresh isolated outer
owner interpreter. The owner creates its own fresh session with os.setsid(),
requires SID == PGID == own pid and default SIGCHLD, and only then launches
exactly one fresh guardian child (initial_guardian.run_guarded) inside that
private group. On every guardian exit (normal or abrupt), spawn failure,
exception, parent loss or deadline the owner rechecks leadership and calls
os.killpg(0, SIGKILL) on its own group, itself included. Nothing signals a
numeric PID or an external group, and the caller never signals.

Owner loss: after the fresh session is verified and before the guardian is
spawned, the owner starts exactly one watcher (fresh -I -B interpreter, same
group, cwd /, empty env, devnull) and passes it only the caller's parent read
fd, the read end of a private liveness pipe and the write end of an armed
pipe. The owner alone holds the close-on-exec liveness writer and never
passes it on. The watcher verifies live parent == expected leader, SID ==
PGID == that leader and not itself, default SIGCHLD, live pipes and a finite
future deadline, and only then writes one armed byte (keeping the armed
writer open so the owner can detect its loss). Before verified arming the
watcher never signals. The owner requires the armed byte within a bounded
handshake, then rechecks its leadership, the watcher's original Popen, the
armed pipe, the controller and remaining time before spawning the guardian,
and cuts off on watcher loss throughout. The armed watcher selects on the
liveness pipe and controller up to the absolute monotonic deadline (which
also covers guardian spawn stalls); on EOF/data, deadline, leader loss or
exception it rechecks its own SID and PGID against the verified leader and
then calls os.killpg(0, SIGKILL) from inside the group. Some environments
can spare the parent when a child signals its group. The owner therefore
arms its own default-action real timer before the guardian spawn. This is
a backstop for a stalled owner, not evidence that the whole group exited.

Limits (unproven, documented, not handled):
- Only trusted foreground members that do not leave the group (no setsid,
  setpgid or double-fork into another session) are contained.
- Cutoff is asynchronous: members may act between owner loss and the
  watcher's signal (up to one TICK plus scheduling delay). Late actions are
  not synchronously prevented.
- A fork child of the owner briefly inherits the liveness writer until exec;
  a stall there delays EOF until the deadline.
- If the owner is lost before the watcher is armed, or the watcher itself is
  killed from outside together with the owner (concurrent losses), the group
  may stay uncut until its members exit on their own.
- The caller only gets the original owner Popen for bounded independent
  observation.
- The owner's exit status, including -SIGKILL, is not proof that any helper
  was disposed. No ready, Ready, Stop, sync or storage authority is
  exported. No live caller is enabled.

Observed launch (run_observed): custody of cleanup only. Two hops: the
guardian writes GUARD_FRAME on a fresh private pipe only when run_guarded
returned Guarded with disposed, reaped and reclaimed True and procs None;
the owner alone reads it, requires exact bytes + EOF and its own reap of the
guardian with exit 0, rechecks leadership, default SIGCHLD, the original
watcher Popen, the armed pipe, the controller and the shared deadline, then
writes OWNER_FRAME on a fresh caller pipe it alone holds (non-inheritable,
never in pass_fds), and still cuts off its group. The caller consumes the
receipt once, bounded by the same deadline: exact frame + EOF, original
owner reaped with SIGKILL, live parent, plan descriptors unchanged
by fstat identity. Anything else is negative; the caller keeps `proc`.
Residual trust/stall assumptions: run_guarded's Guarded is trusted as
reported (inner guards unchanged); a guardian descendant that inherited the
report writer (only possible if run_guarded passes it) stalls the report
until the deadline (negative, never positive); a fork child of the owner or
guardian holds the writers until exec; a stalled owner past its frame write
is only ended by its timer or watcher; the disposal is historical at the
moment of consume and grants no ongoing identity. The dedicated caller
must retain exclusive control of its descriptor table and child waits.
The identity checks detect persistent substitutions, not concurrent
close/reopen races or reuse of the same inode.
"""

import dataclasses
import fcntl
import json
import math
import os
import select
import signal
import stat
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TICK = 0.05
_OWNER = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_containment as c; "
          "sys.exit(c._owner_main(sys.argv[2]))")
_GUARD = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_containment as c; "
          "sys.exit(c._guardian_main(sys.argv[2]))")
_WATCH = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_containment as c; "
          "sys.exit(c._watcher_main(sys.argv[2]))")
ARM_BOUND = 5.0
_FIELDS = ("dir_fd", "vm_fd", "data_fd", "seed_fd", "base_fd")


def _shared_clock():
    return sys.platform != "darwin" or sys.version_info >= (3, 10)


def _lost(fd):
    """Readable (EOF, data or error) parent pipe counts as loss."""
    try:
        return bool(select.select([fd], [], [], 0)[0])
    except (OSError, ValueError):
        return True


def run_contained(plan, parent_fd, deadline, *, _guardian=None):
    """Start the isolated outer owner and return its original Popen only for
    bounded observation. Raises LaunchError before launch on a bad plan type,
    non-read-only parent fd, invalid/expired deadline or lost parent.
    `_guardian` (argv prefix; the JSON config is appended) is a private test
    seam replacing the guardian program with a bounded fake."""
    fds, cfg = _prepare(plan, parent_fd, deadline, _guardian)
    return subprocess.Popen([sys.executable, "-I", "-B", "-c", _OWNER, HERE, json.dumps(cfg)],
                            pass_fds=fds, close_fds=True, cwd="/", env={},
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


# Observed launch (custody of cleanup only; never Ready/Stop/sync authority).
GUARD_FRAME = b"DRBD12-GUARDIAN-DISPOSED-v1\n"
OWNER_FRAME = b"DRBD12-OWNER-CUSTODY-DISPOSED-v1\n"


@dataclasses.dataclass(frozen=True)
class Disposal:
    """disposed True only for one exact owner frame + EOF, the original owner
    reaped with SIGKILL, live parent, unchanged plan descriptors and
    time before the shared deadline. It is not Ready/Stop/sync authority."""
    disposed: bool
    cause: str


def _ident(fd):
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))


def _read_frame(fd, frame, deadline, abort=(), alive=lambda: True):
    """True only if fd yields exactly `frame` then EOF before the absolute
    monotonic deadline, no abort fd turns readable and alive() holds."""
    buf = b""
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not alive():
            return False
        try:
            ready = select.select([fd] + list(abort), [], [], min(TICK, left))[0]
        except (OSError, ValueError):
            return False
        if any(a in ready for a in abort):
            return False
        if fd not in ready:
            continue
        try:
            chunk = os.read(fd, len(frame) + 1)
        except OSError:
            return False
        if chunk == b"":
            return buf == frame
        buf += chunk
        if len(buf) > len(frame) or not frame.startswith(buf):
            return False


class ObservedLaunch:
    """Single-use receipt. `proc` is the original owner Popen and stays
    available to the caller on every outcome; the caller is its only waiter."""

    def __init__(self, proc, reader, reader_id, plan, parent_fd, deadline, idents):
        self.proc = proc
        self._reader = reader
        self._reader_id = reader_id
        self._plan = plan
        self._parent = parent_fd
        self._deadline = deadline
        self._idents = idents
        self._used = False

    def _fds(self):
        return [self._parent] + [getattr(self._plan, f) for f in _FIELDS]

    def _owns_reader(self, fd):
        try:
            return (_ident(fd) == self._reader_id
                    and fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY)
        except OSError:
            return False

    def consume(self):
        if self._used:
            return Disposal(False, "consumed")
        self._used = True
        r, self._reader = self._reader, None
        try:
            if not self._owns_reader(r):
                return Disposal(False, "reader")
            if not _read_frame(r, OWNER_FRAME, self._deadline, (self._parent,)):
                return Disposal(False, "frame")
            if not self._owns_reader(r):
                return Disposal(False, "reader")
        finally:
            if self._owns_reader(r):
                os.close(r)
        left = self._deadline - time.monotonic()
        if left <= 0:
            return Disposal(False, "deadline")
        try:
            code = self.proc.wait(timeout=left)
        except subprocess.TimeoutExpired:
            return Disposal(False, "owner-unreaped")
        # _cutoff can exit 4 when killpg failed. Never accept that path.
        if code != -signal.SIGKILL:
            return Disposal(False, "owner-status")
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            return Disposal(False, "sigchld")
        if _lost(self._parent):
            return Disposal(False, "parent-lost")
        try:
            if [_ident(fd) for fd in self._fds()] != self._idents:
                return Disposal(False, "plan-fd")
        except OSError:
            return Disposal(False, "plan-fd")
        if time.monotonic() >= self._deadline:
            return Disposal(False, "deadline")
        return Disposal(True, "disposed")


def run_observed(plan, parent_fd, deadline):
    """Like run_contained with the real guardian only, but returns a
    single-use ObservedLaunch receipt. No test seam on this path."""
    return _launch_observed(plan, parent_fd, deadline)


def _launch_observed(plan, parent_fd, deadline, _guardian=None, _control_fd=None):
    """`_control_fd` (test seam, only with a custom `_guardian`): a distinct
    socket fd passed through the owner to the guardian only. The owner closes
    its copy after spawning the guardian; the caller keeps and closes its own
    copy after launch. It is never part of the receipt's pinned identities."""
    import initial_launch as L
    if _guardian is not None and not _guardian:
        raise L.LaunchError("empty guardian seam")  # None keeps the default path
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise L.LaunchError("default SIGCHLD required")
    fds, cfg = _prepare(plan, parent_fd, deadline, _guardian)
    try:
        idents = [_ident(fd) for fd in [parent_fd] + [getattr(plan, f) for f in _FIELDS]]
    except OSError:
        raise L.LaunchError("plan fd unavailable") from None
    if _control_fd is not None:
        if not _guardian or type(_control_fd) is not int or _control_fd < 3 \
                or _control_fd in fds:
            raise L.LaunchError("bad control seam")
        try:
            if not stat.S_ISSOCK(os.fstat(_control_fd).st_mode):
                raise L.LaunchError("bad control seam")
        except OSError:
            raise L.LaunchError("bad control seam") from None
        # Plan fds (and idents) stay the original ones; only the pass list grows.
        cfg["control_fd"] = _control_fd
        fds = sorted(set(fds) | {_control_fd})
        cfg["fds"] = fds
    r, w = os.pipe()  # fresh, non-inheritable; only the owner gets w
    try:
        reader_id = _ident(r)
        cfg["receipt_fd"] = w
        proc = subprocess.Popen([sys.executable, "-I", "-B", "-c", _OWNER, HERE,
                                 json.dumps(cfg)],
                                pass_fds=sorted(set(fds) | {w}), close_fds=True, cwd="/",
                                env={}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except BaseException:
        os.close(r)
        raise
    finally:
        os.close(w)
    return ObservedLaunch(proc, r, reader_id, plan, parent_fd, deadline, idents)


def _prepare(plan, parent_fd, deadline, _guardian):
    import initial_launch as L
    if not _shared_clock():
        raise L.LaunchError("shared monotonic clock required")
    if type(plan) is not L.Plan:
        raise L.LaunchError("bad plan")
    if type(parent_fd) is not int or parent_fd < 0:
        raise L.LaunchError("bad parent fd")
    if type(deadline) not in (int, float) or not math.isfinite(deadline):
        raise L.LaunchError("bad deadline")
    try:
        mode = fcntl.fcntl(parent_fd, fcntl.F_GETFL) & os.O_ACCMODE
    except OSError:
        raise L.LaunchError("parent fd unavailable") from None
    if mode != os.O_RDONLY:
        raise L.LaunchError("parent fd not read-only")
    if _guardian is not None and (type(_guardian) not in (list, tuple)
                                  or not all(type(a) is str for a in _guardian)):
        raise L.LaunchError("bad guardian seam")
    fds = sorted({parent_fd} | {getattr(plan, f) for f in _FIELDS})
    cfg = {"plan": dataclasses.asdict(plan), "parent_fd": parent_fd,
           "deadline": deadline, "fds": fds,
           "guardian": list(_guardian) if _guardian is not None else None}
    if time.monotonic() >= deadline:
        raise L.LaunchError("deadline expired before launch")
    if _lost(parent_fd):
        raise L.LaunchError("parent lost before launch")
    return fds, cfg


def _leads():
    pid = os.getpid()
    return os.getsid(0) == pid and os.getpgid(0) == pid


def _fresh_session():
    """True only if this process just created its own session and leads it."""
    try:
        os.setsid()
    except OSError:
        return False
    try:
        return _leads() and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
    except OSError:
        return False


def _cutoff():
    """Kill this process's own freshly created group, itself included."""
    try:
        if _leads():
            os.killpg(0, signal.SIGKILL)
    except OSError:
        pass
    os._exit(4)


def _owner_main(cfg_json, *, _session=_fresh_session):
    """Outer owner body. Returns 3 without any signal if a fresh session
    could not be created or verified; otherwise never returns normally."""
    if not _shared_clock() or not _session():
        return 3
    try:
        cfg = json.loads(cfg_json)
        parent, deadline = cfg["parent_fd"], cfg["deadline"]
        receipt = cfg.get("receipt_fd")
        if receipt is not None:
            # Owner alone holds the receipt writer: never inherited onward.
            os.set_inheritable(receipt, False)
            if not (stat.S_ISFIFO(os.fstat(receipt).st_mode)
                    and fcntl.fcntl(receipt, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY):
                return 5
        if time.monotonic() >= deadline or _lost(parent):
            return 5
        watcher, arm_r, live_w = _arm_watcher(parent, deadline)
        if watcher is None:
            return 5
        if not (_leads() and watcher.poll() is None and not _lost(arm_r)
                and not _lost(parent) and time.monotonic() < deadline):
            return 5
        # Run only in this freshly isolated owner. A process-local alarm
        # can end the owner even when it stalls inside Popen or select.
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGALRM})
        left = deadline - time.monotonic()
        if left <= 0:
            return 5
        signal.setitimer(signal.ITIMER_REAL, max(left, 0.001))
        if (time.monotonic() >= deadline or _lost(parent) or _lost(arm_r)
                or watcher.poll() is not None or not _leads()):
            return 5
        head = cfg["guardian"] or [sys.executable, "-I", "-B", "-c", _GUARD, HERE]
        gcfg, gfds, g_r = cfg_json, cfg["fds"], None
        if receipt is not None:
            # Fresh private guardian stream; only the guardian gets g_w.
            g_r, g_w = os.pipe()
            gcfg = json.dumps({**{k: v for k, v in cfg.items() if k != "receipt_fd"},
                               "report_fd": g_w})
            gfds = sorted(set(cfg["fds"]) | {g_w})
        # live_w, arm_r, receipt and g_r are non-inheritable and not in pass_fds.
        try:
            guard = subprocess.Popen(list(head) + [gcfg], pass_fds=gfds,
                                     close_fds=True, cwd="/", env={},
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        finally:
            if g_r is not None:
                os.close(g_w)
            # Test-only control end: the guardian holds its own copy now.
            # Inherited at this exact number via pass_fds, so it cannot be
            # an unrelated or reused descriptor here.
            if cfg.get("control_fd") is not None:
                try:
                    os.close(cfg["control_fd"])
                except OSError:
                    pass
        _owner_wait(guard, watcher, parent, arm_r, deadline)
        if receipt is not None:
            _owner_report(guard, watcher, parent, arm_r, g_r, receipt, deadline)
        return 5
    finally:
        _cutoff()


def _arm_watcher(parent, deadline):
    """Start the single watcher and wait (bounded) for its armed byte.
    Returns (Popen, armed read fd, liveness write fd) or (None, None, None).
    The liveness writer stays open in the owner until it exits."""
    live_r, live_w = os.pipe()
    arm_r, arm_w = os.pipe()
    try:
        wcfg = json.dumps({"parent_fd": parent, "live_fd": live_r, "arm_fd": arm_w,
                           "leader": os.getpid(), "deadline": deadline})
        watcher = subprocess.Popen([sys.executable, "-I", "-B", "-c", _WATCH, HERE, wcfg],
                                   pass_fds=(parent, live_r, arm_w), close_fds=True,
                                   cwd="/", env={}, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        os.close(live_r)
        os.close(arm_w)
    left = min(deadline, time.monotonic() + ARM_BOUND) - time.monotonic()
    got = b""
    if left > 0 and select.select([arm_r], [], [], left)[0]:
        got = os.read(arm_r, 2)
    if got != b"A":
        return None, None, None
    return watcher, arm_r, live_w


def _owner_wait(guard, watcher, parent, arm_r, deadline):
    """Return on guardian exit, watcher loss (exit or armed pipe readable),
    controller loss or deadline."""
    while guard.poll() is None and watcher.poll() is None:
        left = deadline - time.monotonic()
        if left <= 0:
            return
        if select.select([parent, arm_r], [], [], min(TICK, left))[0]:
            return


def _owner_report(guard, watcher, parent, arm_r, g_r, receipt, deadline):
    """Forward OWNER_FRAME only after: exact GUARD_FRAME + EOF on the private
    stream, the guardian reaped by this owner with exit 0, and at this point
    leadership, default SIGCHLD, the original watcher handle, the armed
    channel, the controller and the shared deadline all rechecked. Otherwise
    write nothing. The caller still sees the unconditional cutoff after."""
    def alive():
        return watcher.poll() is None and _leads()
    if not _read_frame(g_r, GUARD_FRAME, deadline, (parent, arm_r), alive):
        return
    left = deadline - time.monotonic()
    if left <= 0:
        return
    try:
        if guard.wait(timeout=left) != 0:
            return
    except subprocess.TimeoutExpired:
        return
    if not (_leads() and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
            and watcher.poll() is None and not _lost(arm_r) and not _lost(parent)
            and time.monotonic() < deadline):
        return
    os.write(receipt, OWNER_FRAME)  # < PIPE_BUF: atomic on a pipe


def _watcher_main(cfg_json):
    """Independent watcher. Returns 3 without any signal unless every arming
    check passes; once armed it never returns normally."""
    try:
        cfg = json.loads(cfg_json)
        parent, live, arm = cfg["parent_fd"], cfg["live_fd"], cfg["arm_fd"]
        leader, deadline = cfg["leader"], cfg["deadline"]
        ok = (_shared_clock() and type(leader) is int and leader > 1 and leader != os.getpid()
              and os.getppid() == leader
              and os.getsid(0) == leader and os.getpgid(0) == leader
              and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL
              and type(deadline) in (int, float) and math.isfinite(deadline)
              and time.monotonic() < deadline
              and not _lost(live) and not _lost(parent))
        if ok:
            os.fstat(arm)
            os.write(arm, b"A")
    except Exception:
        return 3
    if not ok:
        return 3
    try:
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or os.getppid() != leader:
                break
            if select.select([live, parent], [], [], min(TICK, left))[0]:
                break
    except BaseException:
        pass
    finally:
        try:
            if os.getsid(0) == leader and os.getpgid(0) == leader:
                os.killpg(0, signal.SIGKILL)
        except BaseException:
            pass
        os._exit(4)


def _guardian_main(cfg_json):
    """Fresh guardian child: rebuild the plan and call run_guarded. Exit code
    is informational only (2 = refused before spawn). With a report_fd
    (observed launch) it returns nonzero on any uncertainty and writes the
    single GUARD_FRAME only for a fully disposed Guarded with no procs."""
    import initial_guardian as g
    import initial_launch as L
    cfg = json.loads(cfg_json)
    rep = cfg.get("report_fd")
    if rep is None:
        try:
            g.run_guarded(L.Plan(**cfg["plan"]), cfg["parent_fd"], cfg["deadline"])
        except L.LaunchError:
            return 2
        return 0
    try:
        os.set_inheritable(rep, False)  # never reaches run_guarded's helpers
        res = g.run_guarded(L.Plan(**cfg["plan"]), cfg["parent_fd"], cfg["deadline"])
    except L.LaunchError:
        return 2
    except Exception:
        return 1
    if not (type(res) is g.Guarded and res.disposed is True and res.reaped is True
            and res.reclaimed is True and res.procs is None):
        return 1
    try:
        if os.write(rep, GUARD_FRAME) != len(GUARD_FRAME):
            return 1
        os.close(rep)
    except OSError:
        return 1
    return 0
