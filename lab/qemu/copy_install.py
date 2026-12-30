"""Pinned SSH pin-file install caller for the #10 first-copy measurement (lab only).

Import-only, disabled experiment; live execution has not been performed.
Standard library only. `collect` drives `copy_trial.collect_pinned_trial` with
a private install callback that, for side 0 then side 1, spawns one
`/usr/bin/ssh` child over the same pinned endpoint (strict policy from
`initial_ssh._ssh_prefix`, unchanged) whose single remote command is the
constant selector `exec /root/copy-install`. The canonical pin bytes travel
only on stdin through EOF, never in the command. Success requires exactly the
fixed ack on stdout then EOF, empty stderr and exit zero. Pipes are bounded and
nonblocking; custody and the original absolute monotonic deadline are polled
throughout. Any uncertainty fails closed with bounded local child cleanup and
no retry; partial pins remain for disposal.

Caller prerequisites (not established here): a singular trusted controller,
per-side independently verified authenticated identity and an immutable
private guest root, forced routing of the selector to copy_guest.receive, and
the external watchdog. This module grants and claims no authority.
"""

import math
import os
import select
import subprocess
import time

import copy_guest as cg
import copy_measure as cm
import copy_process as cp
import copy_ssh as cs
import copy_trial as ct
import initial_ssh as issh

SELECTOR = cg.INSTALL_SELECTOR
ACK = cg.INSTALL_ACK
_Popen = subprocess.Popen  # test seam; must yield a real subprocess.Popen


class _Fail(Exception):
    pass


def _need(cond):
    if not cond:
        raise _Fail()


def _run(cmd, data, check, deadline):
    p = None
    try:
        check()
        p = _Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                   stderr=subprocess.PIPE, env=dict(cs.ENV), close_fds=True,
                   shell=False)
        _need(isinstance(p, subprocess.Popen))
        fds = {p.stdin.fileno(): "in", p.stdout.fileno(): "out",
               p.stderr.fileno(): "err"}
        for fd in fds:
            os.set_blocking(fd, False)
        view = memoryview(data)
        out = b""
        win = p.stdin.fileno()
        rds = [p.stdout.fileno(), p.stderr.fileno()]
        while win is not None or rds:
            check()
            left = deadline - time.monotonic()
            _need(left > 0)
            r, w, _ = select.select(rds, [] if win is None else [win], [],
                                    min(cm.WAIT, left))
            check()
            # The receiver cannot acknowledge before consuming stdin to EOF.
            _need(win is None or not r)
            if w:
                n = os.write(win, view[:4096])
                _need(n > 0)
                view = view[n:]
                if not view:
                    p.stdin.close()
                    win = None
            for fd in r:
                chunk = os.read(fd, len(ACK) + 1)
                if not chunk:
                    rds.remove(fd)
                    continue
                _need(fds[fd] == "out")  # any stderr byte refuses
                out += chunk
                _need(len(out) <= len(ACK) and ACK.startswith(out))
        _need(out == ACK)
        _need(cp._exit_wait(p, check, deadline) == 0)
        check()
        cp._close(p)
        return True
    except Exception:
        if p is not None:
            cp._cleanup([p])
        return False


def collect(trial, samples, endpoints, detached_ready, intact, deadline, *,
            on_joined=None):
    """Return the redacted comparison text or raise a fixed MeasureError."""
    try:
        eps = (tuple(endpoints[0]), tuple(endpoints[1]))
    except Exception:
        eps = None
    used = set()

    def check():
        _need(type(deadline) is float and math.isfinite(deadline)
              and time.monotonic() < deadline)
        _need(intact() is True and time.monotonic() < deadline)

    def install(i, pins, dl):
        try:
            if (eps is None or not issh.endpoints_ok(eps) or endpoints != eps
                    or dl is not deadline or type(i) is not int
                    or i not in (0, 1) or i in used or used != set(range(i))):
                return False
            used.add(i)
            check()
            data = cg._encode(pins)
            if data is None:
                return False
            cmd = issh._ssh_prefix(eps[i]) + (SELECTOR,)
            return _run(cmd, data, check, deadline) is True
        except Exception:
            return False

    return ct.collect_pinned_trial(trial, samples, endpoints, detached_ready,
                                   intact, deadline, install,
                                   on_joined=on_joined)
