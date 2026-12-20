"""Fixed inert launch for the external watchdog (#12). Inert test children only.

Standard library only. `run_inert` takes no executable, path, handle or
callback: it launches exactly this tree's `test_initial_watchdog.py` as two
`wpeer` monitor endpoints and then one `wcontroller ok` (with `-I -B`), wires
them to a fresh `Watchdog` and returns its `Report`. It never adopts existing
processes or descriptors. Every original `Popen` and socket is held from
creation; on any path every channel is closed, the controller pipe revoked
and each child reaped within a bound, killed only through its own handle if
needed. Disposal requests go only to channels the `Watchdog` still trusts.
Nothing is retried. A cleanup failure raises; a `Report` grants no authority
and proves no VM identity, exclusion or synchronization.
"""

import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import initial_watchdog as wd

_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_initial_watchdog.py")
_popen = subprocess.Popen  # private launch seam, mocked only in tests
START = wd.BEAT_BOUND  # budget that must remain before the controller starts


def _argv(*args):
    return [sys.executable, "-I", "-B", _SCRIPT, *args]


def _ids():
    run = secrets.token_hex(16)
    if not run.strip("0"):
        wd._fail()
    tag = secrets.token_hex(4)
    return run, ("inert-%s-0" % tag, "inert-%s-1" % tag)


def run_inert(window=30.0):
    """Launch the fixed inert pair and controller; watch until disposal. Returns a Report."""
    if type(window) is not float or not 0 < window < wd.LIMIT:
        wd._fail()
    deadline = time.monotonic() + window
    run, vms = _ids()
    tmp = tempfile.mkdtemp(prefix="inert-")  # private (0700), fresh
    procs, socks, ctl, watched = [], [], None, False
    try:
        for vm in vms:
            a, b = socket.socketpair()
            socks += [a, b]
            procs.append(_popen(_argv("wpeer", str(b.fileno()), vm, ""),
                                pass_fds=(b.fileno(),), close_fds=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL))
            b.close()  # parent keeps only its own end
        m = wd.Manifest(run, vms, tuple(procs), (socks[0], socks[2]))
        w = wd.Watchdog(m, deadline)
        if (w.bad or not all(w.owned) or any(p.poll() is not None for p in procs)
                or not all(wd._quiet(s) for s in m.chans)
                or deadline - time.monotonic() <= START):
            wd._fail()  # no controller; cleanup below closes and reaps by handle
        ctl = _popen(_argv("wcontroller", "ok", tmp, deadline.hex()), bufsize=0,
                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL, close_fds=True)
        w.attach(ctl)
        watched = True
        return w.watch()
    finally:
        _cleanup(procs, socks, ctl, tmp, watched)


def _cleanup(procs, socks, ctl, tmp, watched):
    """Bounded: close every channel, revoke, reap each owned child, kill via handle."""
    failed = False
    for s in socks:
        try:
            s.close()
        except OSError:
            failed = True
    if ctl is not None:
        for f in (ctl.stdin, ctl.stdout):
            try:
                if f is not None:
                    f.close()
            except OSError:
                failed = True
    # After watch() the peers already had DISPOSE_BOUND; otherwise give one REAP.
    for p in ([ctl] if ctl is not None else []) + procs:
        try:
            p.wait(0 if watched else wd.REAP)
            continue
        except subprocess.TimeoutExpired:
            pass
        except OSError:
            failed = True
        try:
            p.kill()  # newly launched inert child, owning handle only
            p.wait(wd.REAP)
        except Exception:
            failed = True
    shutil.rmtree(tmp)
    if failed:
        raise wd.WatchdogError("inert cleanup uncertain")
