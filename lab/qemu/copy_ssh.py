"""Pinned loopback SSH transport for the #10 first-copy measurement (lab only).

Import-only, disabled experiment; live execution has not been performed.
Standard library only. Drives `copy_process.collect_children` exactly once,
spawning `/usr/bin/ssh` children (strict policy from `initial_ssh._ssh_prefix`)
whose single remote command is `exec /root/guest_inventory` followed by the
POSIX-quoted arguments of the exact Measurement argv. Never accepts command
text, a launcher or an executable. No shell locally, no logging, no retries.

Caller prerequisites (not established here): the original trusted controller
owns custody, independently verified immutable identity/known_hosts paths,
transport authentication, the external watchdog, detach and cleanup. This
module grants and claims no authority.
"""

import shlex
import subprocess

import copy_measure as cm
import copy_process as cp
import initial_ssh as issh

REMOTE_TOOL = "/root/guest_inventory"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
_Popen = subprocess.Popen  # test seam; must yield a real subprocess.Popen


def _refuse():
    raise cm.MeasureError("measurement refused")


def _fields(m):
    return (m._run, m._hosts, m._made, m._boots, m._plan, m._samples)


def remote(argv):
    """Render one exact argv tuple as the single remote command string."""
    if (type(argv) is not tuple or len(argv) < 2
            or not all(type(a) is str for a in argv) or argv[0] != cm.TOOL):
        _refuse()
    return "exec " + REMOTE_TOOL + " " + shlex.join(argv[1:])


def commands(m, i):
    """Canonical (monitor, pair) remote command pins for side i of a ready
    Measurement; the same renderer collect_ssh sends. Grants no authority."""
    if (type(m) is not cm.Measurement or m._state != "ready"
            or type(i) is not int or i not in (0, 1)):
        _refuse()
    try:
        snap = cm.Measurement(*_fields(m))
    except cm.MeasureError:
        _refuse()
    return (remote(snap._monitor_argv(i)), remote(snap._pair_argv(i)))


def collect_ssh(measurement, endpoints, detached_ready, intact, deadline, *,
                on_joined=None):
    """Return the redacted comparison text or raise a fixed MeasureError."""
    ok = False
    try:
        ok = (type(measurement) is cm.Measurement
              and measurement._state == "ready"
              and issh.endpoints_ok(endpoints)
              and type(deadline) is float)
        if ok:
            pins = _fields(measurement)
            # Independent validated snapshot from the original fields.
            snap = cm.Measurement(*pins)
            mon = (snap._monitor_argv(0), snap._monitor_argv(1))
            pair = (snap._pair_argv(0), snap._pair_argv(1))
            cmds = (commands(snap, 0), commands(snap, 1))
            eps = (tuple(endpoints[0]), tuple(endpoints[1]))
    except Exception:
        ok = False
    if not ok:
        if type(measurement) is cm.Measurement:
            cm._poison(measurement)
        _refuse()

    def pinned():
        cur = _fields(measurement)
        return (len(cur) == len(pins)
                and all(a is b for a, b in zip(cur, pins)) and cur == pins
                and _fields(snap) == pins and endpoints == eps)

    def spawn(i, argv, want, k):
        if not pinned() or type(i) is not int or i not in (0, 1):
            raise cp._Fail()
        if type(argv) is not tuple or argv != want[i]:
            raise cp._Fail()
        cmd = issh._ssh_prefix(eps[i]) + (cmds[i][k],)
        p = _Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, close_fds=True, env=dict(ENV))
        # Returned unconditionally so collect_children owns it; its next
        # custody check (guarded) re-verifies the pins and cleans up.
        return p

    def start_one(i, argv):
        return spawn(i, argv, mon, 0)

    def start_detached(i, argv):
        return spawn(i, argv, pair, 1)

    def guarded():
        return pinned() and intact() is True and pinned()

    return cp.collect_children(measurement, start_one, detached_ready,
                               start_detached, guarded, deadline,
                               on_joined=on_joined)
