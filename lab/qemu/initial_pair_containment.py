"""Private paired containment for #12's disabled read-only scan (inert).

Reuses initial_containment's owner/watcher/report/cutoff unchanged: the owner
runs a dedicated pair guardian entry that calls initial_pair_guardian.run_pair.
The trusted admit/record callbacks stay in the caller; the guardian reaches
them only through a private socketpair passed solely through the owner.
Fixed request order: A0, R0+pid(8 bytes BE), A1, R1+pid; one OK byte each,
sent only after the callback returned literally True. No CLI; import only.
"""
import dataclasses
import fcntl
import json
import os
import select
import socket
import stat
import subprocess
import sys
import time

import initial_containment as C

HERE = C.HERE
OK = b"K"
PIDLEN = 8
STEPS = (b"A0", b"R0", b"A1", b"R1")

# Best-effort, lossy, untrusted refusal labels: one invalid two-byte control
# frame per fixed code. Never a step, never authority, never success.
_NODE_FAULTS = ("pins", "handshake", "ready-event", "ready-mismatch",
                "child-eof", "ready-expiry", "child-exit")
FAULTS = {
    40: (b"!L", "observer-parent-lost"),
    41: (b"!S", "observer-scan"),
    42: (b"!Q", "observer-acquire"),
    43: (b"!B", "observer-scan-cleanup"),
    51: (b"!D", "observer-plan-drift"),
    59: (b"!C", "observer-custody"),
    60: (b"!X", "guardian-child-exit"),
    61: (b"!P", "guardian-pins"),
    62: (b"!N", "guardian-observer-spawn"),
    63: (b"!G", "guardian-deadline"),
    64: (b"!F", "guardian-spawn"),
    65: (b"!A", "guardian-gate"),
}
for _n, _base, _tag in ((0, 44, b"abcdefg"), (1, 52, b"hijklmn")):
    for _k, _name in enumerate(_NODE_FAULTS):
        FAULTS[_base + _k] = (b"!" + _tag[_k:_k + 1], "observer-node%d-%s" % (_n, _name))
for _n, _tag in enumerate((b"opqr", b"stuv")):
    for _k, _name in enumerate(("nic-check", "after-nic", "after-open", "handshake-frame")):
        FAULTS[66 + 4 * _n + _k] = (b"!" + _tag[_k:_k + 1], "observer-node%d-%s" % (_n, _name))
# Pair-only refinement of after-open (68/72): 74 + 9*node + kind index; must
# match initial_reboot.PAIR_FAULTS order.
_PAIR_FAULTS = ("repeat-open", "invalid-port", "nic", "rtc", "reset",
                "other-event", "malformed", "close-tail", "framing")
for _n, _tag in enumerate((b"012345678", b"EHIJKMORT")):
    for _k, _name in enumerate(_PAIR_FAULTS):
        FAULTS[74 + 9 * _n + _k] = (b"!" + _tag[_k:_k + 1],
                                    "observer-node%d-after-open-%s" % (_n, _name))
# Pair-only refinement of ready-expiry by last validated preboot mark:
# 92 + 6*node + offset; must match initial_pair_session._EXPIRY_MARKS order.
_EXPIRY_MARKS = ("nic", "nic-checked", "open", "close", "partial-open", "partial-close")
for _n, _tag in enumerate((b"wxyz9U", b"VWYZ#$")):
    for _k, _name in enumerate(_EXPIRY_MARKS):
        FAULTS[92 + 6 * _n + _k] = (b"!" + _tag[_k:_k + 1],
                                    "observer-node%d-expiry-%s" % (_n, _name))
del _n, _base, _tag, _k, _name
_TOKENS = {tok: label for tok, label in FAULTS.values()}
_GUARD_CODES = {"child-exit": 60, "pins": 61, "observer-spawn": 62,
                "deadline": 63, "spawn": 64, "gate": 65}  # parent loss: never send


def _fault_code(res, guardian):
    """Fixed code for an irrevocable refusal with a real reaped Paired
    result and an exact known cause; otherwise None (send nothing)."""
    try:
        if type(res) is not guardian.Paired or res.reaped is not True or res.disposed is not False:
            return None
        ex = res.exits
        # _stop_both reports None for a child never started. In particular
        # a first boot failure precedes the second acquisition.
        if (type(ex) is not tuple or len(ex) != 3
                or any(e is not None and type(e) is not int for e in ex)):
            return None
        code = _GUARD_CODES.get(res.cause)
        if code is None and res.cause in ("observer-lost", "observer-exit") \
                and ex[2] in FAULTS and ex[2] not in _GUARD_CODES.values():
            code = ex[2]
        return code if code in FAULTS else None
    except Exception:
        return None


def _read_token(fd, head):
    """Classify the refused prefix only. Suppress known trailing data.
    Do not race a future close or wait for EOF. Even an exact prefix
    irrevocably abandons the receipt and cannot authorize a callback."""
    label = _TOKENS.get(head)
    if label is None:
        return None
    try:
        return label if os.read(fd, 1) == b"" else None
    except BlockingIOError:
        return label
    except OSError:
        return None
_PAIR_GUARD = ("import sys; sys.path.insert(0, sys.argv[1]); "
               "import initial_pair_containment as p; sys.exit(p._pair_guardian_main(sys.argv[2]))")


def _wait_fd(fd, deadline, parent, write=False):
    """True when fd is ready before the absolute deadline and parent intact."""
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or (parent is not None and C._lost(parent)):
            return False
        try:
            r, w, _ = select.select([] if write else [fd] + ([parent] if parent is not None else []),
                                    [fd] if write else [], [], min(C.TICK, left))
        except (OSError, ValueError):
            return False
        if parent is not None and parent in r:
            return False
        if fd in (w if write else r):
            return True


def _read_exact(fd, n, deadline, parent):
    """Exactly n bytes, or None on EOF/error/deadline/parent loss."""
    buf = b""
    while len(buf) < n:
        if not _wait_fd(fd, deadline, parent):
            return None
        try:
            chunk = os.read(fd, n - len(buf))
        except BlockingIOError:
            continue
        except OSError:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def _write_all(fd, data, deadline, parent):
    while data:
        if not _wait_fd(fd, deadline, parent, write=True):
            return False
        try:
            n = os.write(fd, data)
        except BlockingIOError:
            continue
        except OSError:
            return False
        data = data[n:]
    return True


def _eof(fd, deadline, parent):
    """True only for a clean EOF with no trailing byte. Otherwise False, or
    the (at most 3) trailing bytes read; never success."""
    if not _wait_fd(fd, deadline, parent):
        return False
    try:
        got = os.read(fd, 3)
    except OSError:
        return False
    return True if got == b"" else got


def _pin_fds(plans, parent_fd):
    """All pin fds >=3; distinct except the shared backing base_fd."""
    import initial_launch as L
    seen = {parent_fd}
    bases = set()
    if parent_fd < 3:
        raise L.LaunchError("fd alias")
    for p in plans:
        for f in C._FIELDS:
            fd = getattr(p, f)
            if type(fd) is not int or fd < 3:
                raise L.LaunchError("fd alias")
            if f == "base_fd" and fd in bases:
                continue
            if fd in seen:
                raise L.LaunchError("fd alias")
            seen.add(fd)
            if f == "base_fd":
                bases.add(fd)
    return sorted(seen)


class _PairObserved(C.ObservedLaunch):
    """ObservedLaunch whose pinned identities cover the parent AND both plans."""

    def __init__(self, proc, reader, reader_id, plans, parent_fd, deadline, idents):
        super().__init__(proc, reader, reader_id, plans[0], parent_fd, deadline, idents)
        self._plans = plans

    def _fds(self):
        return [self._parent] + [getattr(p, f) for p in self._plans for f in C._FIELDS]


PROGRESS = b"ABCDEFG"
PROGRESS_LABELS = ("opened-0", "opened-1", "authenticated-0", "authenticated-1",
                   "scanned-0", "scanned-1", "sealed")


def _progress_label(raw):
    """Fixed label for a nonempty exact prefix of PROGRESS, else None.
    Untrusted and possibly stale or truncated; never proof of anything."""
    if type(raw) is not bytes or not 0 < len(raw) <= len(PROGRESS) \
            or PROGRESS[:len(raw)] != raw:
        return None
    return PROGRESS_LABELS[len(raw) - 1]


class PairLaunch:
    """Single-use handle. `proc` is the original owner Popen; the caller is
    its only waiter on every outcome."""

    def __init__(self, observed, ctl, ctl_id, *, _prog=None):
        self.proc = observed.proc
        self._obs = observed
        self._ctl = ctl
        self._ctl_id = ctl_id
        self._prog, self._prog_id = _prog if _prog is not None else (None, None)
        self._used = False
        self._reentered = False
        self.detail = None  # optional fixed label; lossy, untrusted, refusal only
        self.progress = None  # fixed stage label; stale/truncated, refusal only

    def _retire_progress(self, read):
        """Retire the pinned diagnostic reader exactly once. With `read`, one
        nonblocking read of at most 8 bytes; never waits for EOF."""
        fd, self._prog = self._prog, None
        if fd is None:
            return
        try:
            if C._ident(fd) != self._prog_id:
                return  # possibly recycled: never read or close
        except OSError:
            return
        try:
            if read:
                try:
                    if not os.get_blocking(fd):
                        self.progress = _progress_label(os.read(fd, 8))
                except OSError:
                    pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _close_ctl(self):
        c, self._ctl = self._ctl, None
        if c is not None:
            try:
                if C._ident(c) == self._ctl_id:
                    os.close(c)
            except OSError:
                pass

    def _abandon(self, cause):
        self._close_ctl()
        r, self._obs._reader = self._obs._reader, None
        self._obs._used = True
        if r is not None and self._obs._owns_reader(r):
            try:
                os.close(r)
            except OSError:
                pass
        return C.Disposal(False, cause)

    def _check(self):
        o = self._obs
        if self._reentered:
            return "reentry"
        if time.monotonic() >= o._deadline or C._lost(o._parent):
            return "deadline"
        try:
            if [C._ident(fd) for fd in o._fds()] != o._idents:
                return "plan-fd"
            if C._ident(self._ctl) != self._ctl_id or not o._owns_reader(o._reader):
                return "control"
        except OSError:
            return "control"
        # The guardian must be waiting for this ack. No EOF or pipelining.
        if C._lost(self._ctl):
            return "protocol"
        return None

    def _serve(self, admit, record):
        o = self._obs
        dl, parent, ctl = o._deadline, o._parent, self._ctl
        try:
            if C._ident(ctl) != self._ctl_id:
                return "control"
        except OSError:
            return "control"
        pids = set()
        for step in STEPS:
            head = _read_exact(ctl, 2, dl, parent)
            if head != step:
                if head is not None:
                    self.detail = _read_token(ctl, head)
                return "protocol"
            i = int(step[1:2])
            pid = None
            if step[:1] == b"R":
                raw = _read_exact(ctl, PIDLEN, dl, parent)
                if raw is None:
                    return "protocol"
                pid = int.from_bytes(raw, "big")
                if not 0 < pid < 1 << 63 or pid in pids:
                    return "pid"
                pids.add(pid)
            cause = self._check()
            if cause:
                return cause
            ok = admit(i) if pid is None else record(i, pid)
            if ok is not True:
                return "callback"
            cause = self._check()
            if cause:
                return cause
            if not _write_all(ctl, OK, dl, parent):
                return "protocol"
        tail = _eof(ctl, dl, parent)
        if tail is not True:
            if type(tail) is bytes and len(tail) == 2:
                self.detail = _read_token(ctl, tail)
            return "protocol"
        return None

    def consume(self, admit, record):
        if self._used:
            self._reentered = True  # poisons an active consume even if caught
            return C.Disposal(False, "consumed")
        self._used, self._reentered = True, False
        result = None
        try:
            result = self._consume(admit, record)
            return result
        finally:
            # Only the outermost call owns the reader. Never report progress
            # after success or let a nested consume retire it prematurely.
            self._retire_progress(result is not None and result.disposed is False)

    def _consume(self, admit, record):
        if not (callable(admit) and callable(record)):
            return self._abandon("callback")
        try:
            cause = self._serve(admit, record)
        except Exception:
            cause = "callback"
        except BaseException:
            # Interrupted service: retire owned receipt and control fds once,
            # never ACK further or report success, then let it propagate.
            try:
                self._abandon("interrupted")
            except BaseException:
                pass  # The first interruption remains the reason to quarantine.
            raise
        if cause is None and self._reentered:
            cause = "reentry"
        if cause is not None:
            return self._abandon(cause)
        self._close_ctl()
        return self._obs.consume()


def launch(plans, idents, knowns, parent_fd, deadline):
    """Real paired guardian only; returns a single-use PairLaunch."""
    return _launch(plans, idents, knowns, parent_fd, deadline)


def _launch(plans, idents, knowns, parent_fd, deadline, _guardian=None):
    import initial_launch as L
    import initial_qmp
    if _guardian is not None and (type(_guardian) not in (list, tuple) or not _guardian
                                  or not all(type(a) is str for a in _guardian)):
        raise L.LaunchError("bad guardian seam")
    if type(plans) is not tuple or len(plans) != 2:
        raise L.LaunchError("pair config")
    if type(deadline) is not float or not 0 < deadline - time.monotonic() < initial_qmp.LIMIT:
        raise L.LaunchError("deadline")
    if C.signal.getsignal(C.signal.SIGCHLD) != C.signal.SIG_DFL:
        raise L.LaunchError("default SIGCHLD required")
    import initial_blank as B
    if (type(idents) is not tuple or type(knowns) is not tuple
            or len(idents) != 2 or len(knowns) != 2
            or not all(B.config_ok(idents[i], knowns[i], 0) for i in (0, 1))
            or len(set(idents + knowns)) != 4):
        raise L.LaunchError("pair paths")
    for p in plans:
        C._prepare(p, parent_fd, deadline, None)  # shared clock, parent, plan, deadline
    fds = _pin_fds(plans, parent_fd)
    try:
        pins = [C._ident(fd) for fd in [parent_fd] + [getattr(p, f) for p in plans
                                                       for f in C._FIELDS]]
    except OSError:
        raise L.LaunchError("plan fd unavailable") from None
    try:
        cfg = {"plans": [dataclasses.asdict(p) for p in plans], "idents": idents,
               "knowns": knowns, "parent_fd": parent_fd, "deadline": deadline,
               "guardian": list(_guardian or [sys.executable, "-I", "-B", "-c",
                                              _PAIR_GUARD, HERE])}
        json.dumps(cfg)
    except (TypeError, ValueError):
        raise L.LaunchError("pair config") from None
    ctl, g_ctl = socket.socketpair()
    ctl_fd, g_fd = ctl.detach(), g_ctl.detach()
    r = w = pr = pw = None
    try:
        os.set_blocking(ctl_fd, False)
        if g_fd < 3 or g_fd in fds:
            raise L.LaunchError("bad control fd")
        cfg["control_fd"] = g_fd
        ctl_id = C._ident(ctl_fd)
        r, w = os.pipe()
        reader_id = C._ident(r)
        cfg["receipt_fd"] = w
        # Separate anonymous diagnostic pipe, created only here; never
        # caller-specified. Fail closed on any alias.
        pr, pw = os.pipe()
        os.set_blocking(pr, False)
        os.set_blocking(pw, False)
        if pw < 3 or pw in fds or len({pw, pr, g_fd, ctl_fd, r, w, parent_fd}) != 7:
            raise L.LaunchError("bad progress fd")
        prog_id = C._ident(pr)
        cfg["progress_fd"] = pw
        cfg["fds"] = sorted(set(fds) | {g_fd, pw})
        if time.monotonic() >= deadline or C._lost(parent_fd):
            raise L.LaunchError("deadline or parent before launch")
        proc = subprocess.Popen([sys.executable, "-I", "-B", "-c", C._OWNER, HERE,
                                 json.dumps(cfg)],
                                pass_fds=sorted(set(cfg["fds"]) | {w}), close_fds=True,
                                cwd="/", env={}, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except BaseException:
        for fd in (ctl_fd, r, pr):
            if fd is not None:
                os.close(fd)
        raise
    finally:
        os.close(g_fd)
        for fd in (w, pw):
            if fd is not None:
                os.close(fd)
    obs = _PairObserved(proc, r, reader_id, plans, parent_fd, deadline, pins)
    return PairLaunch(obs, ctl_fd, ctl_id, _prog=(pr, prog_id))


def _proxies(ctl, deadline, parent):
    """Guardian-side admit/record: strict order, ack byte must be exactly OK."""
    state = {"n": 0, "dead": False, "busy": False}

    def ask(step, extra):
        if state["dead"] or state["busy"] or state["n"] >= len(STEPS) \
                or STEPS[state["n"]] != step:
            state["dead"] = True
            return False
        state["busy"] = True
        try:
            ok = (_write_all(ctl, step + extra, deadline, parent)
                  and _read_exact(ctl, 1, deadline, parent) == OK)
        except Exception:
            ok = False
        state["busy"] = False
        if not ok or state["dead"]:
            state["dead"] = True
            return False
        state["n"] += 1
        return True

    def admit(i):
        if type(i) is not int or i not in (0, 1):
            state["dead"] = True
            return False
        return ask(b"A%d" % i, b"")

    def record(i, pid):
        if not (type(i) is int and i in (0, 1) and type(pid) is int and 0 < pid < 1 << 63):
            state["dead"] = True
            return False
        return ask(b"R%d" % i, pid.to_bytes(PIDLEN, "big"))

    return admit, record, state


def _pair_guardian_main(cfg_json, *, _run=None):
    """Dedicated pair guardian. Writes GUARD_FRAME only for an exact fully
    disposed Paired; `_run` is a private test seam for run_pair."""
    import initial_launch as L
    cfg = json.loads(cfg_json)
    rep, ctl = cfg.get("report_fd"), cfg.get("control_fd")
    if type(rep) is not int or type(ctl) is not int:
        return 2
    try:
        os.set_inheritable(rep, False)
        os.set_inheritable(ctl, False)
        if not (stat.S_ISSOCK(os.fstat(ctl).st_mode) and stat.S_ISFIFO(os.fstat(rep).st_mode)
                and fcntl.fcntl(rep, fcntl.F_GETFL) & os.O_ACCMODE == os.O_WRONLY):
            return 2
        os.set_blocking(ctl, False)
    except OSError:
        return 2
    parent, deadline = cfg["parent_fd"], cfg["deadline"]
    admit, record, state = _proxies(ctl, deadline, parent)
    try:
        import initial_pair_guardian as G
        plans = tuple(L.Plan(**p) for p in cfg["plans"])
        if _run is None:
            # Real path only: private diagnostic writer, else plain loss.
            prog = cfg.get("progress_fd")
            if not G._progress_ok(prog, [rep, ctl, parent] + [getattr(p, f) for p in plans
                                                             for f in C._FIELDS]):
                prog = None
            res = G.run_pair(plans, tuple(cfg["idents"]), tuple(cfg["knowns"]),
                             parent, deadline, admit, record, _progress=prog)
        else:
            res = _run(plans, tuple(cfg["idents"]), tuple(cfg["knowns"]),
                       parent, deadline, admit, record)
        code = _fault_code(res, G)
        if code is not None and not state["dead"] and not state["busy"] and not C._lost(parent):
            # Irrevocable refusal: one nonblocking best-effort invalid frame,
            # no wait or retry, and this path always exits failure.
            try:
                os.write(ctl, FAULTS[code][0])
            except OSError:
                pass
            return 1
    except L.LaunchError:
        return 2
    except Exception:
        return 1
    finally:
        try:
            os.close(ctl)  # EOF tells the caller the protocol is over
        except OSError:
            pass
    if state["n"] != len(STEPS) or state["dead"]:
        return 1
    if type(res) is not G.Paired:
        return 1
    exits = res.exits
    if not (res.cause == "done" and res.observed is True
            and res.disposed is True and res.reaped is True and res.reclaimed is True
            and res.procs is None and type(exits) is tuple and len(exits) == 3
            and all(type(e) is int for e in exits) and exits[2] == 0):
        return 1
    try:
        if os.write(rep, C.GUARD_FRAME) != len(C.GUARD_FRAME):
            return 1
        os.close(rep)
    except OSError:
        return 1
    return 0
