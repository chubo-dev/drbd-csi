"""One authenticated, read-only guest_inventory check-blank (issue 12).

Runs inside the dedicated QMP observer session (G.run_guarded `_session`)
after the handshake and identity line, before watch. Exactly one SSH to the
guest forced command, no retry. On an exact blank reply it writes the
historical marker `blank.result`; it is never authority or usable until a
separate proof of cleanup. Python 3.9 stdlib only.
"""

import json
import os
import re
import select
import subprocess
import time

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
    # Fresh checks and no unsolicited bytes before the single request.
    _fresh(s)
    if select.select([fo, fe], [], [], 0)[0]:
        raise _Stop("blank-unsolicited")
    data = b"scan\n"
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
    return boot, code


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
