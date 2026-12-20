"""Disabled #12 blank-trial rehearsal: contain run_guarded and its helpers.

Stdlib only (Python 3.9). `run_contained` starts one fresh isolated outer
owner interpreter. The owner creates its own fresh session with os.setsid(),
requires SID == PGID == own pid and default SIGCHLD, and only then launches
exactly one fresh guardian child (initial_guardian.run_guarded) inside that
private group. On every guardian exit (normal or abrupt), spawn failure,
exception, parent loss or deadline the owner rechecks leadership and calls
os.killpg(0, SIGKILL) on its own group, itself included. Nothing signals a
numeric PID or an external group, and the caller never signals.

Limits (unproven, documented, not handled):
- Only trusted foreground members that do not leave the group (no setsid,
  setpgid or double-fork into another session) are contained.
- Death or stall of the outer owner itself (including SIGKILL from outside or
  a stall inside spawn) leaves the group uncut; the caller only gets the
  original owner Popen for bounded independent observation.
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
_FIELDS = ("dir_fd", "vm_fd", "data_fd", "seed_fd", "base_fd")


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
    if not _session():
        return 3
    try:
        cfg = json.loads(cfg_json)
        parent, deadline = cfg["parent_fd"], cfg["deadline"]
        if time.monotonic() >= deadline or _lost(parent):
            return 5
        head = cfg["guardian"] or [sys.executable, "-I", "-B", "-c", _GUARD, HERE]
        guard = subprocess.Popen(list(head) + [cfg_json], pass_fds=cfg["fds"],
                                 close_fds=True, cwd="/", env={},
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        while guard.poll() is None:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            if select.select([parent], [], [], min(TICK, left))[0]:
                break
        return 5
    finally:
        _cutoff()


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
