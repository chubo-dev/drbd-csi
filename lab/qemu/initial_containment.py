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
  was disposed. No positive result, disposed, ready, Ready, Stop, sync or
  storage authority is exported. No live caller is enabled.
"""

import dataclasses
import fcntl
import json
import math
import os
import select
import signal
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
    cfg = json.dumps({"plan": dataclasses.asdict(plan), "parent_fd": parent_fd,
                      "deadline": deadline, "fds": fds,
                      "guardian": list(_guardian) if _guardian is not None else None})
    if time.monotonic() >= deadline:
        raise L.LaunchError("deadline expired before launch")
    if _lost(parent_fd):
        raise L.LaunchError("parent lost before launch")
    return subprocess.Popen([sys.executable, "-I", "-B", "-c", _OWNER, HERE, cfg],
                            pass_fds=fds, close_fds=True, cwd="/", env={},
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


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
        # live_w and arm_r are non-inheritable and not in pass_fds.
        guard = subprocess.Popen(list(head) + [cfg_json], pass_fds=cfg["fds"],
                                 close_fds=True, cwd="/", env={},
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        _owner_wait(guard, watcher, parent, arm_r, deadline)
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
    is informational only (2 = refused before spawn)."""
    import initial_guardian as g
    import initial_launch as L
    cfg = json.loads(cfg_json)
    try:
        g.run_guarded(L.Plan(**cfg["plan"]), cfg["parent_fd"], cfg["deadline"])
    except L.LaunchError:
        return 2
    return 0
