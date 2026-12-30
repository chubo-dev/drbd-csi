"""Issue 12 lab-only outer containment of the pre-creation rendezvous.

DISABLED. Import-only: no launcher, manifest or production wiring. The
private _launch starts the unchanged initial_containment owner (fresh
session, armed watcher, own-group cutoff on every exit or loss) with the
guardian replaced by this module's fixed entry, which drives the real
initial_pair_rendezvous._supervise. The sole direct controller inherits only
the same parent read fd and the private socket. A controller is started
only through the private inert test seam (fixed trusted test module and
whitelisted fixture modes); without the seam the entry refuses, so there is
no enabled path. One absolute deadline (< LIMIT) is used throughout, never
renewed. The caller only receives the original owner Popen for bounded
observation. No receipt, disposal claim, VM or storage authority: the
owner's status, including -SIGKILL, proves nothing.
"""

import json
import os
import signal
import subprocess
import sys
import time

import initial_containment as C
import initial_pair_experiment as E
import initial_pair_rendezvous as R
import initial_qmp

_Stop = initial_qmp._Stop
HERE = os.path.dirname(os.path.abspath(__file__))
_ENTRY = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_pair_outer as o; "
          "sys.exit(o._guardian_entry(sys.argv[2]))")
# Fixed trusted test controller; never a user command or executable.
_CTL = ("import sys; sys.path.insert(0, sys.argv[1]); import test_initial_pair_outer as T; "
        "T._controller(*sys.argv[2:])")
# Fixed trusted exchange test controller (whitelisted "exchange" mode only).
_XCTL = ("import sys; sys.path.insert(0, sys.argv[1]); import test_initial_pair_exchange as T; "
         "T._controller(*sys.argv[2:])")
_MODES = ("fixture", "block", "exchange")
_FAULTS = (None, "exit", "stall")


def _check_seam(seam):
    if (type(seam) is not dict or set(seam) != {"mode", "flag", "lock", "fault"}
            or seam["mode"] not in _MODES or seam["fault"] not in _FAULTS
            or not all(type(seam[k]) is str and os.path.isabs(seam[k]) for k in ("flag", "lock"))):
        raise _Stop("outer-seam")


def _check_common(directory, pairs, parent_fd, deadline, seam):
    if not C._shared_clock() or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise _Stop("outer-env")
    if type(directory) is not str or not os.path.isabs(directory):
        raise _Stop("outer-config")
    if type(parent_fd) is not int or parent_fd < 3:
        raise _Stop("outer-parent")
    R._check_pairs(pairs)
    R._check_deadline(deadline)
    _check_seam(seam)
    return list(E._parent_pin(parent_fd))


def _launch(directory, pairs, parent_fd, deadline, *, _seam=None):
    """Validate everything before spawning, then start the unchanged outer
    owner. Returns the original owner Popen only; the caller keeps it."""
    pin = _check_common(directory, pairs, parent_fd, deadline, _seam)
    cfg = {"parent_fd": parent_fd, "deadline": deadline, "fds": [parent_fd],
           "guardian": [sys.executable, "-I", "-B", "-c", _ENTRY, HERE],
           "directory": directory, "pairs": [list(p) for p in pairs],
           "pin": pin, "seam": _seam}
    R._check_deadline(deadline)  # immutable deadline, rechecked at spawn
    return subprocess.Popen([sys.executable, "-I", "-B", "-c", C._OWNER, C.HERE, json.dumps(cfg)],
                            pass_fds=(parent_fd,), close_fds=True, cwd="/", env={},
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)


def _guardian_entry(cfg_json):
    """Fixed guardian program. Revalidates the pinned parent and all inputs,
    then runs the real _supervise. 0 on verified completion, 6 on refusal."""
    try:
        cfg = json.loads(cfg_json)
        pairs = tuple(tuple(p) for p in cfg["pairs"]) if type(cfg.get("pairs")) is list else None
        directory, parent, deadline, seam = (cfg["directory"], cfg["parent_fd"],
                                             cfg["deadline"], cfg.get("seam"))
        if _check_common(directory, pairs, parent, deadline, seam) != cfg["pin"]:
            raise _Stop("outer-parent")
        if seam["mode"] == "exchange":
            if seam["fault"] == "exit":
                raise _Stop("outer-seam")
            return _exchange_entry(directory, pairs, parent, deadline, seam)
        if seam["fault"] is not None:
            from test_initial_pair_outer import _Fault
            R.select = _Fault(R.select, seam["flag"], seam["fault"])

        def start(fd):
            return subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", _CTL, HERE, seam["mode"], directory,
                 pairs[0][0], pairs[0][1], pairs[1][0], pairs[1][1],
                 str(parent), repr(deadline), str(fd), seam["flag"], seam["lock"]],
                pass_fds=(fd, parent), close_fds=True, cwd="/", env={},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL)

        R._supervise(directory, pairs, parent, deadline, start)
        # Private test observation only. The guardian has verified the
        # exact done frame, EOF and controller exit at this point.
        open(seam["flag"] + ".done", "x").close()
        return 0
    except (_Stop, KeyError, TypeError, ValueError, OSError):
        return 6


def _exchange_entry(directory, pairs, parent, deadline, seam):
    """Private exchange fixture: a separate socketpair whose child end is the
    only extra fd passed; a bounded producer thread started after the ACK.
    Done only after clean producer completion AND original supervision."""
    import functools
    import socket
    import initial_pair_exchange as X
    import test_initial_pair_exchange as TX
    make = functools.partial(TX._make, seam["flag"], seam["fault"])
    xa, xb = socket.socketpair()
    prod = None
    try:
        prod = X._Producer(xa, pairs, parent, deadline, make)

        def start(fd):
            try:
                return subprocess.Popen(
                    [sys.executable, "-I", "-B", "-c", _XCTL, HERE, directory,
                     pairs[0][0], pairs[0][1], pairs[1][0], pairs[1][1],
                     str(parent), repr(deadline), str(fd), seam["flag"], seam["lock"],
                     str(xb.fileno())],
                    pass_fds=(fd, parent, xb.fileno()), close_fds=True, cwd="/", env={},
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
            finally:
                xb.close()  # close the extra child end promptly

        R._supervise(directory, pairs, parent, deadline, start, _after_ack=prod.begin)
        prod.join(max(0.0, deadline - R.MARGIN - time.monotonic()))
        if prod.is_alive() or not prod.ok:
            raise _Stop("xc-producer")
        open(seam["flag"] + ".done", "x").close()
        return 0
    finally:
        xb.close()
        if prod is None or not prod.is_alive():
            xa.close()
        if prod is not None:
            prod.retire()  # controller reaped (or guardian failing) by now
