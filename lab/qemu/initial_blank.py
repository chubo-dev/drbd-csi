"""One authenticated, read-only guest_inventory check-blank (issue 12).

Runs inside the dedicated QMP observer session (G.run_guarded `_session`)
after the handshake and identity line, before watch. Exactly one SSH to the
guest forced command, no retry. On an exact blank reply it writes the
historical marker `blank.result`; it is never authority or usable until a
separate proof of cleanup. Python 3.9 stdlib only.
"""

import json
import math
import os
import re
import select
import subprocess
import time
import weakref

import initial_guardian as G
import initial_launch as L
import initial_qmp
import initial_ssh

REMOTE_BLANK = "exec /root/initial-blank"
SIZE = b"2147483648"
MARKER = "blank.result"
MARKER_DATA = b"blank-v1\n"
MAX_DELAY = 30
MAX_LINE = 256
REAP = 2.0
_BOOT = re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
_Stop = initial_qmp._Stop


def session_main(cfg, ident, known, delay):
    """Dedicated session subprocess entry; never returns."""
    def observe(plan, s, custody):
        try:
            inspect(plan, s, custody, ident, known, delay)
        except _Stop as exc:
            # Keep detailed SSH failures local. The guardian accepts a closed
            # set of causes and still requires an independent clean frame.
            if exc.cause.startswith("blank-"):
                raise _Stop("protocol") from None
            raise

    G._session_main(cfg, _inspect=observe)


def config_ok(ident, known, delay):
    return (initial_ssh._path_ok(ident) and initial_ssh._path_ok(known) and ident != known
            and type(delay) is int and 0 <= delay <= MAX_DELAY)


def _tick(s, r=(), w=()):
    """One bounded wait under the ongoing checks; any QMP byte (incl EOF),
    leftover rbuf, parent loss, pin failure or deadline refuses."""
    if s.rbuf:
        raise _Stop("unsolicited")
    rl, wl = s._wait([s.out] + list(r), list(w))
    if s.out in rl:
        raise _Stop("event")
    return rl, wl


def _fresh(s):
    if s.rbuf:
        raise _Stop("unsolicited")
    s.check()
    if select.select([s.out], [], [], 0)[0]:
        raise _Stop("event")


def _preboot(plan, s, until):
    """The existing bounded boot delay, plus at most one exact
    NIC_RX_FILTER_CHANGED (seen on real QEMU 9.1.0 for this fixed argv).

    The event is treated only as invalidation: it proves neither endpoint
    nor MAC and grants no SSH. It is followed by a fresh exact UUID, name
    and running-status query sequence (ids 5..7) on the same stdio. This
    relies on the original QEMU with its single immutable NIC, the trusted
    seed, pinned host key and fixed plan, with no external QMP control.
    The delay is never extended; the absolute deadline, custody, parent and
    pins stay enforced by s._wait/s.check. Any other byte, a second event,
    a partial frame at expiry or any leftover refuses before SSH."""
    if s.rbuf:
        raise _Stop("unsolicited")
    seen = False
    buf = b""
    while time.monotonic() < until:
        rl, _ = s._wait([s.out], [])
        if s.out not in rl:
            continue
        if seen or time.monotonic() >= until:
            raise _Stop("event")
        chunk = s._read()
        if chunk is None:
            continue
        buf += chunk
        i = buf.find(b"\r\n")
        if i < 0:
            if (len(buf) >= initial_qmp.MAX_FRAME or b"\n" in buf
                    or b"\r" in buf[:-1]):
                raise _Stop("event")
            continue
        line, rest = buf[:i], buf[i + 2:]
        if rest or i + 2 > initial_qmp.MAX_FRAME or b"\r" in line or b"\n" in line:
            raise _Stop("event")
        buf = b""
        _nic_event(line)
        s.check()
        _revalidate(plan, s, until)
        seen = True
    if buf or s.rbuf:
        raise _Stop("event")


_NIC_PATH = "/machine/peripheral-anon/device[3]/virtio-backend"


def _nic_event(line):
    try:
        obj = json.loads(line.decode("utf-8"), object_pairs_hook=initial_qmp._pairs,
                         parse_constant=initial_qmp._const, parse_float=initial_qmp._float)
    except (ValueError, RecursionError):
        raise _Stop("event") from None
    try:
        d, t = obj["data"], obj["timestamp"]
        ok = (type(obj) is dict and obj.keys() == {"event", "data", "timestamp"}
              and type(obj["event"]) is str and obj["event"] == "NIC_RX_FILTER_CHANGED"
              and type(d) is dict and d.keys() == {"path"}
              and type(d["path"]) is str and d["path"] == _NIC_PATH
              and type(t) is dict and t.keys() == {"seconds", "microseconds"}
              and type(t["seconds"]) is int and t["seconds"] >= 0
              and type(t["microseconds"]) is int and 0 <= t["microseconds"] <= 999999)
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise _Stop("event")


def _revalidate(plan, s, until):
    steps = ((5, "query-uuid", {"UUID": plan.uuid}),
             (6, "query-name", {"name": plan.host}),
             (7, "query-status", {"running": True, "status": "running"}))
    for n, cmd, expect in steps:
        _fresh(s)
        if time.monotonic() >= until:
            raise _Stop("event")
        s.send({"execute": cmd, "id": n})
        r = s.frame()
        if r.keys() != {"return", "id"} or type(r["id"]) is not int or r["id"] != n:
            raise _Stop("protocol")
        if not initial_qmp._same(r["return"], expect):
            raise _Stop("mismatch")
        _fresh(s)
        if time.monotonic() >= until:
            raise _Stop("event")


def inspect(plan, s, custody, ident, known, delay):
    if not config_ok(ident, known, delay) or type(plan.port) is not int:
        raise _Stop("blank-config")
    host, uuid = plan.host.encode("ascii"), plan.uuid.encode("ascii")
    argv = initial_ssh._ssh_prefix((plan.port, ident, known)) + (REMOTE_BLANK,)
    until = time.monotonic() + delay
    _preboot(plan, s, until)
    _fresh(s)
    if custody.sealed or custody.poisoned:
        raise _Stop("blank-custody")
    custody.outstanding += 1
    try:
        p = custody._popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, close_fds=True, cwd="/", env=dict(L.ENV))
    except BaseException:
        custody.poisoned = True
        raise _Stop("blank-spawn") from None
    if not isinstance(p, subprocess.Popen):
        custody.poisoned = True
        raise _Stop("blank-spawn")
    try:
        boot, code = _converse(p, s, host, uuid)
    except BaseException as e:
        _end(p, custody)
        if isinstance(e, _Stop):
            raise
        raise _Stop("blank-internal") from None
    custody.outstanding -= 1  # positive reap through the original Popen
    for f in (p.stdout, p.stderr):
        f.close()
    if code != 0:
        raise _Stop("blank-exit")
    _fresh(s)
    try:
        fd = os.open(MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=plan.dir_fd)
    except OSError:
        raise _Stop("blank-marker") from None
    try:
        if os.write(fd, MARKER_DATA) != len(MARKER_DATA):
            raise _Stop("blank-marker")
    except OSError:
        raise _Stop("blank-marker") from None
    finally:
        os.close(fd)
    _fresh(s)
    return boot


def _converse(p, s, host, uuid):
    boot = _ready(p, s, host, uuid)
    return boot, _scan(p, s, host, uuid, boot)


def _ready(p, s, host, uuid):
    """Phase 1 only: leaves the child holding at its validated ready line."""
    fi, fo, fe = p.stdin.fileno(), p.stdout.fileno(), p.stderr.fileno()
    for fd in (fi, fo, fe):
        os.set_blocking(fd, False)
    out = b""
    # Phase 1: exactly one ready line, nothing else, no stderr.
    while b"\n" not in out:
        rl, _ = _tick(s, [fo, fe])
        if fe in rl and _chunk(fe, 1) is not None:  # EOF raises blank-eof
            raise _Stop("blank-stderr")
        if fo in rl:
            out += _chunk(fo, MAX_LINE + 1 - len(out)) or b""
            if len(out) > MAX_LINE:
                raise _Stop("blank-protocol")
    line, extra = out.split(b"\n", 1)
    if extra:
        raise _Stop("blank-unsolicited")
    head = b"ready-v1 " + host + b" " + uuid + b" "
    boot = line[len(head):]
    if not line.startswith(head) or not _BOOT.match(boot):
        raise _Stop("blank-mismatch")
    return boot


def _scan(p, s, host, uuid, boot, *, _request=None):
    """Phase 2 only: one scan request, exact reply, EOFs and reap code.
    `_request` (private, _PairProvision only) replaces the diagnostic
    request with the exact run-bound scan-v1 line built from trusted pins."""
    fi, fo, fe = p.stdin.fileno(), p.stdout.fileno(), p.stderr.fileno()
    # Fresh checks and no unsolicited bytes before the single request.
    _fresh(s)
    if select.select([fo, fe], [], [], 0)[0]:
        raise _Stop("blank-unsolicited")
    if _request is None:
        data = b"scan\n"
    elif (type(_request) is bytes and _request.endswith(b"\n") and b"\n" not in _request[:-1]
            and _request.startswith(b"scan-v1 ") and _request.endswith(b" " + uuid + b" " + boot + b"\n")):
        data = _request
    else:
        raise _Stop("blank-config")
    while data:
        rl, wl = _tick(s, [fo, fe], [fi])
        if fo in rl or fe in rl:
            raise _Stop("blank-unsolicited")
        if fi in wl:
            try:
                data = data[os.write(fi, data):]
            except BlockingIOError:
                pass
            except OSError:
                raise _Stop("blank-ssh") from None
    p.stdin.close()
    # Phase 2: exact reply then EOF on both, no stderr.
    want = b"blank-v1 " + host + b" " + SIZE + b"\nend-v1 " + host + b" " + uuid + b" " + boot + b"\n"
    out, open_ = b"", {fo, fe}
    while open_:
        rl, _ = _tick(s, sorted(open_))
        if fe in rl:
            c = _chunk(fe, 1, eof_ok=True)
            if c:
                raise _Stop("blank-stderr")
            if c == b"":
                open_.discard(fe)
        if fo in rl:
            c = _chunk(fo, len(want) + 1 - len(out), eof_ok=True)
            if c == b"":
                open_.discard(fo)
            out += c or b""
            if len(out) > len(want) or not want.startswith(out):
                raise _Stop("blank-protocol")
    if out != want:
        raise _Stop("blank-protocol")
    while p.poll() is None:
        _tick(s)
    code = p.returncode
    if type(code) is not int:
        raise _Stop("blank-wait")
    return code


def _chunk(fd, n, eof_ok=False):
    """Bytes read, b"" for EOF (refused unless eof_ok), None if not ready."""
    try:
        c = os.read(fd, max(1, n))
    except BlockingIOError:
        return None
    if not c and not eof_ok:
        raise _Stop("blank-eof")
    return c


def _end(p, custody):
    """Bounded terminate/reap via the original Popen; poison if uncertain."""
    try:
        if p.returncode is None:
            p.kill()
    except Exception:
        pass
    try:
        code = p.wait(REAP)
        ok = type(code) is int and p.returncode == code
    except BaseException:
        ok = False
    for f in (p.stdin, p.stdout, p.stderr):
        try:
            if f is not None:
                f.close()
        except Exception:
            pass
    if ok:
        custody.outstanding -= 1
    else:
        custody.poisoned = True


# --- Paired read-only scan (issue 12). Not wired to any launcher yet. ---
#
# For a later dedicated controller that already owns both handshaken,
# boot-ready _Sessions and their original custody objects in ONE process.
# Never for two independent processes. Never reuses an existing marker and
# writes none; returns only the two boot ids in memory.

_PARTNERS = weakref.WeakKeyDictionary()  # weak references on both sides


def _quiet(p):
    """A child holding at ready must stay silent and alive."""
    if p.poll() is not None:
        raise _Stop("blank-sibling")
    if select.select([p.stdout.fileno(), p.stderr.fileno()], [], [], 0)[0]:
        raise _Stop("blank-sibling")


class _Guard:
    """Local delegator: s's own checks wrapped by the other session's fresh
    check, the waiting sibling's silence and external custody."""

    def __init__(self, s, other, waiting, external):
        self._s, self._other, self._waiting, self._external = s, other, waiting, external
        self.out = s.out

    @property
    def rbuf(self):
        return self._s.rbuf

    def _extra(self):
        self._external()
        _fresh(self._other)
        for p in self._waiting:
            _quiet(p)

    def check(self):
        self._extra()
        self._s.check()
        self._extra()
        self._s._live()

    def _wait(self, r, w):
        self._extra()
        rl, wl = self._s._wait(r, w)
        self._extra()
        # The sibling pin checks can block after the active select.
        # Reject active QMP bytes or parent loss during that interval.
        self._s._live()
        if self.rbuf or select.select([self.out], [], [], 0)[0]:
            raise _Stop("event")
        # Do not send on stale write readiness if SSH spoke meanwhile.
        if wl and select.select(r, [], [], 0)[0]:
            raise _Stop("blank-unsolicited")
        return rl, wl


def _pair_valid(peers):
    (pa, sa, ca, ia, ka), (pb, sb, cb, ib, kb) = peers
    for plan, ident, known in ((pa, ia, ka), (pb, ib, kb)):
        if not config_ok(ident, known, 0) or type(plan.port) is not int:
            return False
        if type(plan.host) is not str or type(plan.uuid) is not str:
            return False
    if len({ia, ka, ib, kb}) != 4:
        return False
    if pa.host == pb.host or pa.uuid == pb.uuid or pa.port == pb.port:
        return False
    if sa is sb or ca is cb or sa.proc is sb.proc:
        return False
    try:
        da, db = os.fstat(pa.dir_fd), os.fstat(pb.dir_fd)
    except (OSError, TypeError):
        return False
    if (da.st_dev, da.st_ino) == (db.st_dev, db.st_ino):
        return False
    for c in (ca, cb):
        if c.sealed or c.poisoned or c.outstanding != 0:
            return False
    d = sa.deadline
    if type(d) is not float or type(sb.deadline) is not float or sb.deadline != d:
        return False
    if not math.isfinite(d) or not 0 < d - time.monotonic() < initial_qmp.LIMIT:
        return False
    return True


def _spawn(custody, argv):
    """Same spawn discipline as inspect, through the original custody."""
    if custody.sealed or custody.poisoned:
        raise _Stop("blank-custody")
    custody.outstanding += 1
    try:
        p = custody._popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, close_fds=True, cwd="/", env=dict(L.ENV))
    except BaseException:
        custody.poisoned = True
        raise _Stop("blank-spawn") from None
    if not isinstance(p, subprocess.Popen):
        custody.poisoned = True
        raise _Stop("blank-spawn")
    return p


def _mark(progress, stage):
    """Best-effort lossy diagnostic: never alters the protocol outcome."""
    if progress is None:
        return
    try:
        progress(stage)
    except Exception:
        pass


def _pair_scan(peers, custody_ok, *, _progress=None):
    """peers: ordered tuple of two (plan, s, custody, ident, known).
    custody_ok: no-arg callback that must return literal True (both original
    owners and source journal intact). Returns (boot0, boot1) bytes or
    raises _Stop; any fault is permanent and poisons both custodies.
    `_progress` is an internal optional stage sink (b"C".."F"); not authority."""

    def body(step, boots, guard):
        step(0)
        step(1)

    return _pair_core(peers, custody_ok, body, _progress)


_RUN = re.compile(r"[0-9a-f]{32}\Z")
REMOTE_SCAN = "exec /root/initial-scan"


def _bound(plans, bind):
    """Run-bound requests for _PairProvision only, or None for diagnostics."""
    if bind is None:
        return None
    if (type(bind) is not tuple or len(bind) != 2 or type(bind[0]) is not str
            or not _RUN.match(bind[0]) or not bind[0].strip("0")
            or bind[1] != (plans[0].host, plans[1].host)):
        raise _Stop("blank-config")
    left, right = bind[1]
    return [("scan-v1 %s %d %s %s %s " % (bind[0], i, left, right, pl.uuid)).encode("ascii")
            for i, pl in enumerate(plans)]


def _pair_core(peers, custody_ok, body, _progress=None, *, _bind=None):
    """Shared ordered ready/scan/reap protocol. After both validated ready
    lines, with both children held, calls body(step, boots, guard) exactly
    once; step(i) drives the exact i-th held child (0 then 1, once each) and
    returns its boot only on exact reply, EOFs and zero exit; guard() rechecks
    both sessions, custody and the held sibling. Both scans must have run
    before body returns. Any fault is permanent and poisons both custodies."""
    if not callable(body) or (type(peers) is not tuple or len(peers) != 2 or not callable(custody_ok)
            or any(type(e) is not tuple or len(e) != 5 for e in peers)):
        raise _Stop("blank-config")
    objs = [x for e in peers for x in (e[1], e[2])]
    try:
        replay = any(x in _PARTNERS for x in objs)
        partners = weakref.WeakSet(e[2] for e in peers)
        for x in objs:
            _PARTNERS.setdefault(x, partners)
    except TypeError:
        raise _Stop("blank-config") from None
    if replay:
        # Even if the caller swallows the refusal, an in-flight guard
        # must stop before dispatch. Include the original partners.
        for x in objs:
            for c in _PARTNERS.get(x, ()):
                c.poisoned = True
        for e in peers:
            e[2].poisoned = True
        raise _Stop("blank-replay")
    plans = [e[0] for e in peers]
    sess = [e[1] for e in peers]
    cust = [e[2] for e in peers]
    procs = [None, None]
    try:
        if not _pair_valid(peers):
            raise _Stop("blank-config")

        def external():
            try:
                ok = custody_ok()
            except Exception:
                raise _Stop("blank-custody") from None
            if ok is not True:
                raise _Stop("blank-custody")
            for c in cust:
                if c.sealed or c.poisoned:
                    raise _Stop("blank-custody")

        waiting = []
        g = [_Guard(sess[0], sess[1], waiting, external),
             _Guard(sess[1], sess[0], waiting, external)]
        ids = [(pl.host.encode("ascii"), pl.uuid.encode("ascii")) for pl in plans]
        heads = _bound(plans, _bind)
        remote = REMOTE_BLANK if heads is None else REMOTE_SCAN
        argv = [initial_ssh._ssh_prefix((pl.port, e[3], e[4])) + (remote,)
                for pl, e in zip(plans, peers)]
        boots = []
        # Hold both at their ready lines before either scan.
        for i in (0, 1):
            _fresh(g[0])
            _fresh(g[1])
            procs[i] = _spawn(cust[i], argv[i])
            boots.append(_ready(procs[i], g[i], *ids[i]))
            _mark(_progress, b"CD"[i:i + 1])
            waiting.append(procs[i])
        if boots[0] == boots[1]:
            raise _Stop("blank-duplicate")
        # Scans strictly in order; the other held child must stay silent.
        state = {"next": 0, "busy": False, "dead": False}

        def guard():
            if state["dead"] or state["busy"]:
                state["dead"] = True
                raise _Stop("blank-reentry")
            state["busy"] = True
            try:
                _fresh(g[0])
                _fresh(g[1])
                if state["dead"]:
                    raise _Stop("blank-reentry")
            except BaseException:
                state["dead"] = True
                raise
            finally:
                state["busy"] = False

        def step(i):
            if state["dead"] or state["busy"] or type(i) is not int or i not in (0, 1) or i != state["next"]:
                state["dead"] = True
                raise _Stop("blank-order")
            state["busy"] = True
            try:
                waiting[:] = [p for p in procs if p is not None and p is not procs[i]]
                _fresh(g[0])
                _fresh(g[1])
                req = None if heads is None else heads[i] + boots[i] + b"\n"
                code = _scan(procs[i], g[i], ids[i][0], ids[i][1], boots[i], _request=req)
                p, procs[i] = procs[i], None
                cust[i].outstanding -= 1  # positive reap through the original Popen
                for f in (p.stdout, p.stderr):
                    f.close()
                if code != 0:
                    raise _Stop("blank-exit")
                _mark(_progress, b"EF"[i:i + 1])
                state["next"] = i + 1
                waiting[:] = [p for p in procs if p is not None]
                if state["dead"]:
                    raise _Stop("blank-reentry")
            except BaseException:
                state["dead"] = True
                raise
            finally:
                state["busy"] = False
            return boots[i]

        try:
            body(step, tuple(boots), guard)
        except BaseException:
            state["dead"] = True
            raise
        if state["dead"] or state["next"] != 2:
            state["dead"] = True
            raise _Stop("blank-order")
        state["dead"] = True
        waiting[:] = []
        _fresh(g[0])
        _fresh(g[1])
        return tuple(boots)
    except BaseException as e:
        for i in (0, 1):
            if procs[i] is not None:
                _end(procs[i], cust[i])
        for c in cust:
            try:
                c.poisoned = True
            except Exception:
                pass
        if isinstance(e, _Stop):
            raise
        raise _Stop("blank-internal") from None
