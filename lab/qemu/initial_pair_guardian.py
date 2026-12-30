"""Issue 12: disabled outer guardian for the paired observer.

Private, inert, no live caller. `run_pair` must run as the dedicated trusted
single-threaded guardian (default SIGCHLD): it is the sole waiter of three
direct children, the observer subprocess and two sequentially launched QEMU
children, each kept as its own original Popen. The observer (fresh
`python -I -B`, real `_PairObserver`) only receives read-only pin copies,
directory fds, the parent read pipe, the controller ends of two preallocated
QMP pipe pairs and one private socketpair end; its config arrives on a private
inherited pipe, never argv. The guardian enforces parent loss, deadline,
observer exit and both children's liveness at TICK even if the observer
stalls, and always stops everything via G._stop_both.

Protocol on the socketpair (fixed bytes only): observer -> b"0" then b"1"
(ordered acquire requests), finally b"K" once after a successful run, then
EOF and exit 0. Guardian -> 8 byte big-endian pid per request. Anything else
is a fault. Boots never cross the channel.

Unproven: admit/record and the local spawn are assumed bounded; an external
watchdog/containment is still required for guardian death or OS stalls.
"""

import dataclasses
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass

import initial_containment as C
import initial_guardian as G
import initial_launch as L
import initial_qmp

HERE = os.path.dirname(os.path.abspath(__file__))
REQ = (b"0", b"1")
OK = b"K"
PIDLEN = 8
_CODE = ("import sys; sys.path.insert(0, sys.argv[1]); import initial_pair_guardian as g; "
         "g._observer_main(int(sys.argv[2]))")


@dataclass(frozen=True)
class Paired:
    """observed: exact OK frame then EOF, no trailing bytes, observer exit 0.
    reaped: every started direct child reaped by its original Popen.
    disposed: observed AND both QEMU children started and reaped AND both
    ports exclusively bindable after AND final pins AND parent unbroken.
    procs keeps original handles (qemu0, qemu1, observer) on any doubt."""

    cause: str
    observed: bool
    exits: tuple
    reaped: bool
    reclaimed: bool
    disposed: bool
    procs: object


def _asdict(p):
    return dataclasses.asdict(p) if dataclasses.is_dataclass(p) else dict(vars(p))


def _progress_ok(fd, others):
    """Diagnostic writer: int >= 3, distinct from every protocol fd, a FIFO
    opened write-only and nonblocking. Anything else is simply not used."""
    import fcntl
    import stat
    if type(fd) is not int or fd < 3 or fd in set(o for o in others if type(o) is int):
        return False
    try:
        fl = fcntl.fcntl(fd, fcntl.F_GETFL)
        return (stat.S_ISFIFO(os.fstat(fd).st_mode) and fl & os.O_ACCMODE == os.O_WRONLY
                and bool(fl & os.O_NONBLOCK))
    except OSError:
        return False


def _observer_main(cfg_fd):
    """Entry of the observer subprocess; config only from the private pipe."""
    code = 1
    try:
        import initial_pair_session as P
        raw = b""
        while len(raw) <= 1 << 16:
            chunk = os.read(cfg_fd, 4096)
            if not chunk:
                break
            raw += chunk
        os.close(cfg_fd)
        c = json.loads(raw)
        chan, parent, deadline = c["chan"], c["parent"], c["deadline"]
        plans = tuple(L.Plan(**p) for p in c["plans"])
        views = c["views"]
        prog = c.get("progress")
        if not _progress_ok(prog, [cfg_fd, chan, parent] + [x for v in views for x in v]
                            + [p.get(f) for p in c["plans"] for f in
                               ("dir_fd", "vm_fd", "data_fd", "seed_fd", "base_fd")]):
            prog = None  # diagnostic loss only; protocol unchanged

        def acquire(i):
            os.write(chan, REQ[i])
            got = b""
            while len(got) < PIDLEN:
                left = deadline - time.monotonic()
                if left <= 0 or select.select([parent, chan], [], [], left)[0] != [chan]:
                    raise RuntimeError("acquire")
                b = os.read(chan, PIDLEN - len(got))
                if not b:
                    raise RuntimeError("acquire")
                got += b
            return G._View(int.from_bytes(got, "big"), views[i][0], views[i][1])

        def intact():
            return (not G._readable(chan) and not G._readable(parent)
                    and time.monotonic() < deadline)

        obs = P._PairObserver(plans, tuple(tuple(b) for b in c["bases"]), tuple(c["idents"]),
                              tuple(c["knowns"]), parent, deadline, acquire, intact,
                              _progress=prog)
        try:
            obs.run()
        except Exception:
            if type(obs.failure) is int and obs.failure in P.OBSERVER_EXITS:
                code = obs.failure
            raise
        if obs.reaped is True:
            os.write(chan, OK)
            code = 0
    except BaseException:
        if code == 0:
            code = 1
    finally:
        os._exit(code)


def _gate(parent_fd, deadline):
    if G._readable(parent_fd):
        return "parent-lost"
    if time.monotonic() >= deadline:
        return "deadline"
    return None


def run_pair(plans, idents, knowns, parent_fd, deadline, admit, record, *,
             _popen=subprocess.Popen, _bind=L.bind_free, _session=None,
             _check=L._check_plan, _verify=L._verify, _opened=L._opened,
             _obs=G._observer, _argv=L.argv, _progress=None):
    """Raises LaunchError only before any spawn; otherwise returns Paired.
    `_session` is the observer argv prefix (config fd appended); the rest
    are test seams."""
    if type(plans) is not tuple or len(plans) != 2 or not callable(admit) \
            or not callable(record) or (_session is not None and not _session):
        raise L.LaunchError("pair config")
    if not C._shared_clock():
        raise L.LaunchError("shared clock required")
    if type(deadline) is not float or not 0 < deadline - time.monotonic() < initial_qmp.LIMIT:
        raise L.LaunchError("deadline")
    bases = tuple(_check(p) for p in plans)
    for p in plans:
        try:
            initial_qmp._check_args(int, parent_fd, p.host, p.uuid, int, deadline)
        except initial_qmp.QmpError as e:
            raise L.LaunchError("qmp: %s" % e) from None
    if plans[0].port == plans[1].port or not all(_bind(p.port) is True for p in plans):
        raise L.LaunchError("port busy before spawn")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise L.LaunchError("SIGCHLD disposition")
    try:
        opened = tuple(_opened(p) for p in plans)
    except OSError:
        raise L.LaunchError("plan files unavailable") from None
    obs, owned = [], []
    try:
        for p in plans:
            o = _obs(p)
            obs.append(o)
            owned += [o.vm_fd, o.data_fd, o.seed_fd, o.base_fd]
        for i in (0, 1):
            _verify(plans[i], bases[i])
            _verify(obs[i], bases[i])
            if _opened(obs[i]) != opened[i]:
                raise L.LaunchError("observer identity")
        return _guard(plans, tuple(obs), bases, opened, idents, knowns, parent_fd, deadline,
                      admit, record, _popen, _bind, _session, _verify, _opened, _argv,
                      _progress)
    except OSError:
        raise L.LaunchError("observer identity") from None
    finally:
        G._close_all(owned)


def _guard(plans, obs, bases, opened, idents, knowns, parent_fd, deadline, admit, record,
           _popen, _bind, _session, _verify, _opened, _argv, _progress=None):
    child_ends, ctl_ends, extra = [], [], []
    gs, os_ = socket.socketpair()
    chan = gs.fileno()
    try:
        for _ in (0, 1):
            in_r, in_w = os.pipe()
            child_ends.append([in_r])
            ctl_ends.append([in_w])
            out_r, out_w = os.pipe()
            child_ends[-1].append(out_w)
            ctl_ends[-1].append(out_r)
        cfg_r, cfg_w = os.pipe()
        extra = [cfg_r, cfg_w]
    except BaseException:
        G._close_all([fd for v in child_ends + ctl_ends for fd in v])
        os_.close()
        gs.close()
        raise
    procs = [None, None]
    observer = None
    cause, ok, eof, bad = None, False, False, False
    nxt = 0

    def pins_ok():
        for i in (0, 1):
            _verify(plans[i], bases[i])
            _verify(obs[i], bases[i])
            if _opened(plans[i]) != opened[i] or _opened(obs[i]) != opened[i]:
                return False
        return True

    def lost():
        return _gate(parent_fd, deadline) or any(
            p is not None and p.poll() is not None for p in procs)

    def interrupted():
        # No pipelining. A second request before this reply, EOF, or
        # death of any already-started peer invalidates this acquisition.
        return lost() or observer.poll() is not None or G._readable(chan)

    def serve(i):
        # One ordered request: admit -> pins/port -> spawn -> record -> reply.
        if interrupted() or admit(i) is not True:
            return "admit"
        if interrupted() or not pins_ok() or _bind(plans[i].port) is not True:
            return "pins"
        if interrupted():
            return "gate"
        try:
            p = _popen(_argv(plans[i]), stdin=child_ends[i][0], stdout=child_ends[i][1],
                       stderr=subprocess.DEVNULL, close_fds=True, cwd=plans[i].directory,
                       env=dict(L.ENV))
        except Exception:
            return "spawn"
        finally:
            G._close_all(child_ends[i])
            child_ends[i] = []
        procs[i] = p
        if type(p) is not subprocess.Popen:
            return "spawn"
        if record(i, p.pid) is not True:
            return "record"
        if interrupted() or not pins_ok() or interrupted():
            return "gate"
        try:
            if gs.send(p.pid.to_bytes(PIDLEN, "big")) != PIDLEN:
                return "protocol"
        except OSError:
            return "protocol"
        return None

    try:
        own = [parent_fd, cfg_r, cfg_w, os_.fileno(), chan] + [x for v in ctl_ends + child_ends
                                                               for x in v]
        for o in tuple(obs) + tuple(plans):
            own += [getattr(o, f, None) for f in ("dir_fd", "vm_fd", "data_fd", "seed_fd",
                                                  "base_fd")]
        prog = _progress if _progress_ok(_progress, own) else None
        body = {"plans": [_asdict(o) for o in obs], "bases": [list(b) for b in bases],
                "idents": list(idents), "knowns": list(knowns), "parent": parent_fd,
                "deadline": deadline, "chan": os_.fileno(), "views": ctl_ends}
        if prog is not None:
            body["progress"] = prog  # private; observer only, never QEMU or SSH
        cfg = json.dumps(body).encode()
        os.set_blocking(cfg_w, False)
        if len(cfg) >= 1 << 16 or os.write(cfg_w, cfg) != len(cfg):
            raise ValueError("config")
        os.close(cfg_w)
        extra.remove(cfg_w)
        gs.setblocking(False)
        fds = [parent_fd, cfg_r, os_.fileno()] + [x for v in ctl_ends for x in v]
        for o in obs:
            fds += [o.dir_fd, o.vm_fd, o.data_fd, o.seed_fd, o.base_fd]
        if prog is not None:
            fds.append(prog)
        cmd = list(_session) if _session is not None else [sys.executable, "-I", "-B", "-c",
                                                           _CODE, HERE]
        cause = _gate(parent_fd, deadline)
        if cause is None and not pins_ok():
            cause = "pins"
        if cause is None:
            cause = _gate(parent_fd, deadline)
        if cause is None:
            try:
                observer = subprocess.Popen(cmd + [str(cfg_r)], stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                            pass_fds=fds, close_fds=True, cwd="/",
                                            env=dict(L.ENV))
            except Exception:
                cause = "observer-spawn"
        G._close_all(extra + [x for v in ctl_ends for x in v])
        extra, ctl_ends = [], []
        os_.close()
        while cause is None:
            left = deadline - time.monotonic()
            if left <= 0:
                cause = "deadline"
                break
            rl = select.select([parent_fd, chan], [], [], min(initial_qmp.TICK, left))[0]
            cause = _gate(parent_fd, deadline)
            if cause:
                break
            if any(p is not None and p.poll() is not None for p in procs):
                cause = "child-exit"
                break
            if chan in rl:
                try:
                    data = gs.recv(16)
                except BlockingIOError:
                    data = None
                if data == b"":
                    eof = True
                    cause = "done" if ok else "observer-lost"
                    break
                if data is not None:
                    if nxt < 2 and data == REQ[nxt]:
                        cause = serve(nxt)
                        nxt += 1
                    elif not ok and nxt == 2 and data == OK:
                        ok = True
                    else:
                        bad, cause = True, "protocol"
                    if cause:
                        break
            if cause is None and observer.poll() is not None and not ok:
                cause = "observer-exit"
    except BaseException:
        cause = cause or "internal"
    finally:
        if os_.fileno() >= 0:
            os_.close()
        G._close_all(extra + [x for v in ctl_ends for x in v] + [x for v in child_ends for x in v])

    def drain(until):
        nonlocal eof, bad
        while not eof and not bad:
            left = max(0.0, until - time.monotonic())
            try:
                if not select.select([chan], [], [], left)[0]:
                    return
                data = gs.recv(16)
            except BlockingIOError:
                continue
            except OSError:
                bad = True
                return
            if data == b"":
                eof = True
            else:
                bad = True

    all3 = [procs[0], procs[1], observer]
    # Notify even a blocked acquire before waiting for helper cleanup.
    if not eof:
        try:
            gs.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    res = G._stop_both(all3, natural=(observer,), drain=drain if observer else None)
    try:
        gs.close()
    except OSError:
        pass
    reaped = all(r for _, r in res)
    obs_rc = res[2][0] if observer is not None else None
    observed = cause == "done" and ok and eof and not bad and obs_rc == 0
    started = all(p is not None for p in procs)
    reclaimed = final = False
    try:
        reclaimed = started and reaped and all(_bind(p.port) is True for p in plans)
        final = pins_ok() and not G._readable(parent_fd)
    except Exception:
        final = False
    disposed = observed and started and reaped and reclaimed and final
    if cause == "done" and not disposed:
        cause = "unproven"
    return Paired(cause or "internal", observed, tuple(rc for rc, _ in res), reaped,
                  reclaimed, disposed, None if disposed else tuple(all3))
