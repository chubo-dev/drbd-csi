"""One opt-in, lab-only authenticated planned guest reboot observation (issue 12).

Runs once inside the dedicated QMP observer session (G._session_main
`_inspect`) under the original QMP stdio, custody and absolute deadline. No
CLI, QMP reconnect, replay or QMP reset is ever sent. Two fixed forced
commands only: /root/initial-reboot, then (after one exact guest RESET, a
fresh revalidation and a fixed quiet window) /root/initial-postboot. On
success it writes the historical marker `reboot.result`; it is never
authority and grants no provisioning. Python 3.9 stdlib only.

A separate identity-only profile (reset_pair=True) instead requires exactly
two consecutive guest RESET frames as one invalidation interval, parsed by
frame rather than by read, and writes only `reboot-pair.result`. QMP event
timestamps are QEMU host-side frame metadata used solely as a refusal gate;
they are not authenticated boot identity. Boot identity comes only from the
two authenticated SSH exchanges. Two frames imply nothing about boot count
or storage.
"""

import json
import os
import select
import subprocess
import time

import initial_blank as B
import initial_guardian as G
import initial_launch as L
import initial_qmp
import initial_ssh

REMOTE_REBOOT = "exec /root/initial-reboot"
REMOTE_POSTBOOT = "exec /root/initial-postboot"
MARKER = "reboot.result"
MARKER_DATA = b"reboot-v1\n"
REFUSED = "reboot.refused"   # diagnostic only; never read, never authority
DIAG_MAX = 4096
_READ_PHASES = ("arm", "revalidate", "quiet", "identify")
PREBOOT = 24    # existing verified boot profile delay (s)
QUIET = 16       # fixed quiet window measured from RESET (s)
_Stop = initial_qmp._Stop


MARKER_PAIR = "reboot-pair.result"
MARKER_PAIR_DATA = b"reboot-pair-v1\n"
PAIR_GAP_US = 1000000   # max guest timestamp gap between the two RESETs (us)
PAIR_GAP = 1.0          # max monotonic gap between the two frame completions (s)
# reset_pair=True is a separate, explicit identity-only lab profile: it records
# that exactly two strict guest RESET notifications were observed followed by
# a different authenticated boot. It cannot distinguish two actual resets from
# one (e.g. a possible SeaBIOS hard reset on reboot), never proves a cause, and
# is never a reboot count, safety inference or authorization of any kind.


def _pair_ok(reset_pair):
    if type(reset_pair) is not bool:
        raise _Stop("reboot-config")


POST_MARGIN = 3.5   # existing SSH ConnectTimeout 3 + 0.5 final local work (not a guarantee)
# post_ready=True (opt-in, requires reset_pair and plan.ready_port): after the
# full QUIET, one more strict bootready OPEN then CLOSE (no NIC exception) must
# complete strictly before s.deadline - POST_MARGIN before the one identify.
# Scheduling only; grants nothing and never extends or resets any deadline.


def _post_ok(post_ready, reset_pair):
    if type(post_ready) is not bool or (post_ready and reset_pair is not True):
        raise _Stop("reboot-config")


def _post_kw(post_ready):
    # Preserve default call signatures: forward only when enabled.
    return {"post_ready": True} if post_ready else {}


def session_main(cfg, ident, known, *, reset_pair=False, post_ready=False):
    """Dedicated session subprocess entry; never returns."""
    _pair_ok(reset_pair)
    _post_ok(post_ready, reset_pair)

    def observe(plan, s, custody):
        try:
            inspect(plan, s, custody, ident, known, reset_pair=reset_pair,
                    **_post_kw(post_ready))
        except _Stop as exc:
            if exc.cause.startswith("reboot-") or exc.cause.startswith("blank-"):
                raise _Stop("protocol") from None
            raise

    G._session_main(cfg, _inspect=observe)


def inspect(plan, s, custody, ident, known, *, reset_pair=False, post_ready=False):
    _pair_ok(reset_pair)
    _post_ok(post_ready, reset_pair)
    # Private, in-memory only; written solely after an irrevocable refusal.
    diag = {"phase": "preboot", "seen": None, "step": None, "trail": None}
    if reset_pair:
        try:
            diag["trail"] = _Trail(s.deadline)
        except Exception:
            pass
    try:
        return _inspect(plan, s, custody, ident, known, diag, reset_pair=reset_pair,
                        **_post_kw(post_ready))
    except _Stop as exc:
        _refused(plan, s, diag, exc)
        _trail_refused(plan, diag, exc)
        raise


def _inspect(plan, s, custody, ident, known, diag, *, reset_pair=False, post_ready=False):
    _pair_ok(reset_pair)
    _post_ok(post_ready, reset_pair)
    marker, marker_data = (MARKER_PAIR, MARKER_PAIR_DATA) if reset_pair else (MARKER, MARKER_DATA)
    if not B.config_ok(ident, known, PREBOOT) or type(plan.port) is not int:
        raise _Stop("reboot-config")
    host, uuid = plan.host.encode("ascii"), plan.uuid.encode("ascii")
    ready = getattr(plan, "ready_port", False)
    if type(ready) is not bool or (ready and reset_pair is not True):
        raise _Stop("reboot-config")
    if post_ready and ready is not True:
        raise _Stop("reboot-config")
    prefix = initial_ssh._ssh_prefix((plan.port, ident, known))
    if ready:
        try:
            if diag.get("trail") is not None:
                diag["trail"].ready = True
        except Exception:
            pass
    _mark(diag, "preboot")
    if ready:
        # Includes the final freshness check inside the preboot deadline.
        _ready_preboot(plan, s, time.monotonic() + PREBOOT, diag)
    else:
        B._preboot(plan, s, time.monotonic() + PREBOOT)
        B._fresh(s)
    diag["phase"] = "arm"
    boot1 = _once(s, custody, prefix + (REMOTE_REBOOT,), host, uuid,
                  b"reboot\n", b"armed-v1", None, diag)
    B._fresh(s)
    diag["phase"] = "reset"
    _mark(diag, "reset-wait")
    quiet = _reset(s, diag, plan, reset_pair=reset_pair) + QUIET
    diag["phase"] = "revalidate"
    _mark(diag, "revalidate")
    _revalidate(plan, s, quiet)
    diag["phase"] = "quiet"
    _mark(diag, "quiet")
    while time.monotonic() < quiet:
        B._tick(s)  # any QMP byte (second RESET/NIC event) refuses
    B._fresh(s)
    if post_ready:
        diag["phase"] = "post-ready"
        post_until = s.deadline - POST_MARGIN
        if time.monotonic() >= post_until:
            raise _Stop("event")
        # Includes final B._fresh and the strict post_until check.
        _ready_preboot(plan, s, post_until, diag, post=True)
    diag["phase"] = "identify"
    if not _is_ready(diag):
        _mark(diag, "identify")
    boot2 = _once(s, custody, prefix + (REMOTE_POSTBOOT,), host, uuid,
                  b"identify\n", b"observed-v1", boot1, diag)
    B._fresh(s)
    diag["phase"] = "marker"
    _mark(diag, "marker")
    try:
        fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=plan.dir_fd)
    except OSError:
        raise _Stop("reboot-marker") from None
    try:
        if os.write(fd, marker_data) != len(marker_data):
            raise _Stop("reboot-marker")
    except OSError:
        raise _Stop("reboot-marker") from None
    finally:
        os.close(fd)
    B._fresh(s)
    return boot1, boot2


def _once(s, custody, argv, host, uuid, request, tag, prev, diag, *, expected_boot=None):
    """One spawn, same custody/reap/poison rules as initial_blank.inspect.
    Optional expected_boot (ASCII bytes) must equal the arm ready boot before
    any request byte is sent."""
    if expected_boot is not None and (type(expected_boot) is not bytes
                                      or not B._BOOT.match(expected_boot)):
        raise _Stop("reboot-config")
    diag["step"] = "before"
    if custody.sealed or custody.poisoned:
        raise _Stop("reboot-custody")
    custody.outstanding += 1
    try:
        p = custody._popen(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, close_fds=True, cwd="/", env=dict(L.ENV))
    except BaseException:
        custody.poisoned = True
        raise _Stop("reboot-spawn") from None
    if not isinstance(p, subprocess.Popen):
        custody.poisoned = True
        raise _Stop("reboot-spawn")
    _mark(diag, "%s-spawn" % diag.get("phase"))
    try:
        boot, code = _converse(p, s, host, uuid, request, tag, prev, diag,
                               expected_boot=expected_boot)
    except BaseException as e:
        # First failure is recorded before teardown; teardown is only noted.
        _fail(diag, e.cause if isinstance(e, _Stop) else "reboot-internal")
        B._end(p, custody)
        _mark(diag, "uncertain" if custody.poisoned else "reaped")
        if isinstance(e, _Stop):
            raise
        raise _Stop("reboot-internal") from None
    custody.outstanding -= 1
    for f in (p.stdout, p.stderr):
        f.close()
    if code != 0:
        raise _Stop("reboot-exit")
    return boot


def _converse(p, s, host, uuid, request, tag, prev, diag, *, expected_boot=None):
    fi, fo, fe = p.stdin.fileno(), p.stdout.fileno(), p.stderr.fileno()
    for fd in (fi, fo, fe):
        os.set_blocking(fd, False)
    pair = diag.get("trail") is not None
    cap = STDERR_PAIR if pair else 1   # same single read; any byte still refuses
    out = b""
    while b"\n" not in out:
        rl, _ = B._tick(s, [fo, fe])
        if fe in rl:
            c = _early(fe, cap, diag, "early-eof-err")
            if c is not None:
                if pair:
                    _mark(diag, "stderr-" + _ssh_class(c))
                raise _Stop("reboot-stderr")
        if fo in rl:
            c = _early(fo, B.MAX_LINE + 1 - len(out), diag, "early-eof-out") or b""
            if c and not out:
                _mark(diag, "ready")
            out += c
            if len(out) > B.MAX_LINE:
                raise _Stop("reboot-protocol")
    line, extra = out.split(b"\n", 1)
    if extra:
        raise _Stop("reboot-unsolicited")
    head = b"ready-v1 " + host + b" " + uuid + b" "
    boot = line[len(head):]
    if not line.startswith(head) or not B._BOOT.match(boot):
        raise _Stop("reboot-mismatch")
    if prev is not None and boot == prev:
        raise _Stop("reboot-stale")
    if expected_boot is not None and boot != expected_boot:
        raise _Stop("reboot-stale")
    diag["step"] = "validated"
    if not _is_ready(diag):
        _mark(diag, "validated")
    B._fresh(s)
    if select.select([fo, fe], [], [], 0)[0]:
        raise _Stop("reboot-unsolicited")
    data = request
    while data:
        rl, wl = B._tick(s, [fo, fe], [fi])
        if fo in rl or fe in rl:
            raise _Stop("reboot-unsolicited")
        if fi in wl:
            if diag["step"] != "writing":
                _mark(diag, "writing")
            diag["step"] = "writing"  # Partial delivery is possible from here.
            try:
                data = data[os.write(fi, data):]
            except BlockingIOError:
                pass
            except OSError:
                raise _Stop("reboot-ssh") from None
    diag["step"] = "sent"
    p.stdin.close()
    _mark(diag, "sent")
    want = tag + b" " + host + b" " + uuid + b" " + boot + b"\n"
    out, open_ = b"", {fo, fe}
    while open_:
        rl, _ = B._tick(s, sorted(open_))
        if fe in rl:
            c = B._chunk(fe, cap, eof_ok=True)
            if c:
                if pair:
                    _mark(diag, "stderr-" + _ssh_class(c))
                raise _Stop("reboot-stderr")
            if c == b"":
                open_.discard(fe)
                _mark(diag, "eof-err")
        if fo in rl:
            c = B._chunk(fo, len(want) + 1 - len(out), eof_ok=True)
            if c == b"":
                open_.discard(fo)
                _mark(diag, "eof-out")
            elif c and not out:
                _mark(diag, "reply")
            out += c or b""
            if len(out) > len(want) or not want.startswith(out):
                raise _Stop("reboot-protocol")
    if out != want:
        raise _Stop("reboot-protocol")
    diag["step"] = "ack"
    _mark(diag, "ack")
    while p.poll() is None:
        B._tick(s)
    code = p.returncode
    if type(code) is not int:
        raise _Stop("reboot-wait")
    diag["step"] = "exited"
    _mark(diag, "exited")
    return boot, code


def _early(fd, n, diag, code):
    """B._chunk unchanged; only names which pipe raised blank-eof."""
    try:
        return B._chunk(fd, n)
    except _Stop as e:
        if getattr(e, "cause", None) == "blank-eof":
            _mark(diag, code)
        raise


def _reset(s, diag=None, plan=None, *, reset_pair=False):
    """Exactly one strict RESET frame within the original deadline; returns
    the monotonic time it completed. s._wait enforces deadline/parent/pins.
    `diag` only retains (never interprets) up to DIAG_MAX already read bytes.
    With `plan`, at most one exact RTC_CHANGE may precede it (see below).
    With reset_pair=True exactly two consecutive strict RESET frames are
    required as one invalidation interval, independent of how the pipe
    splits their bytes (a read boundary is not a frame boundary): bytes
    after the first frame are kept locally (never s.rbuf) only once it has
    passed strict _reset_event, and are processed before any further wait.
    Nothing between them (no RTC, no other frame, no B._fresh, no command),
    s.check after each, no bytes after the second, guest timestamps
    strictly increasing by at most PAIR_GAP_US and frame completions
    0..PAIR_GAP apart (also enforced while waiting, no deadline extension).
    Returns the second completion time. Elapsed time bounds are a refusal
    gate only, never proof of anything."""
    _pair_ok(reset_pair)
    if s.rbuf:
        raise _Stop("unsolicited")
    buf = b""
    rtc_seen = False
    first = None    # (monotonic completion, (seconds, microseconds)) of RESET 1
    carry = False   # buf holds bytes already read after RESET 1
    while True:
        if carry:
            carry = False
            if s.rbuf:
                raise _Stop("event")
        else:
            rl, _ = s._wait([s.out], [])
            if first is not None and time.monotonic() - first[0] > PAIR_GAP:
                raise _Stop("event")
            if s.out not in rl:
                continue
            chunk = s._read()
            if chunk is None:
                continue
            buf += chunk
        if diag is not None:
            diag["seen"] = buf[:DIAG_MAX]
        i = buf.find(b"\r\n")
        if i < 0:
            if (len(buf) >= initial_qmp.MAX_FRAME or b"\n" in buf
                    or b"\r" in buf[:-1]):
                raise _Stop("event")
            continue
        line, rest = buf[:i], buf[i + 2:]
        if s.rbuf or i + 2 > initial_qmp.MAX_FRAME or b"\r" in line or b"\n" in line:
            raise _Stop("event")
        # Only the first RESET of a pair may be followed by already-read bytes.
        if rest and not (reset_pair and first is None):
            raise _Stop("event")
        t0 = time.monotonic()
        try:
            stamp = _reset_event(line)
        except _Stop:
            if rest:
                raise _Stop("event") from None   # never a tail on RTC
            # QEMU 9.1.0 pc: the guest may rewrite the CMOS clock while
            # shutting down, emitting RTC_CHANGE (qapi/misc.json:554-576,
            # hw/rtc/mc146818rtc.c:593-602). Only when a plan is supplied
            # (the after-armed wait) and only ONCE, an exact isolated
            # notification is treated as invalidation: full same-channel
            # revalidation (ids 11..13, original deadline, no events), then
            # keep waiting for the single original RESET. The RTC value is
            # never used for time, identity or proof; no extra allowance.
            if plan is None or rtc_seen or first is not None:
                raise
            _rtc_event(line)
            rtc_seen = True
            _mark(diag, "rtc")
            if diag is not None:
                diag["seen"] = None
            s.check()
            B._fresh(s)
            _revalidate(plan, s, s.deadline, first=11)
            B._fresh(s)
            if s.rbuf:
                raise _Stop("unsolicited")
            buf = b""
            continue
        s.check()
        if diag is not None:
            diag["seen"] = None
        if not reset_pair:
            return t0
        if first is None:
            # Second frame may already be queued: no B._fresh here.
            first = (t0, stamp)
            _mark(diag, "reset1")
            buf, carry = rest, bool(rest)
            continue
        (m1, (s1, u1)), (s2, u2) = first, stamp
        gap = (s2 - s1) * 1000000 + (u2 - u1)
        if not 0 < gap <= PAIR_GAP_US or not 0 <= t0 - m1 <= PAIR_GAP:
            raise _Stop("event")
        _mark(diag, "reset2")
        return t0


# Pair-profile refusal trail: diagnostic only, never read, never authority.
TRAIL = "reboot.trail"
TRAIL_MAX = 32       # entries, including one slot reserved for the first refusal
TRAIL_CLAMP = 660    # deciseconds
STDERR_PAIR = 128    # pair profile: cap of the same single stderr read
_SSH_ERR = (
    (b"Connection timed out during banner exchange", "banner-timeout"),
    (b"kex_exchange_identification", "kex"),
    (b"ssh: connect to host", "connect"),
    (b"Connection closed", "closed"),
    (b"Connection reset", "reset"),
    (b"Permission denied", "denied"),
    (b"Host key verification failed", "host-key"),
    (b"@@@@", "host-key"),
    (b"Warning:", "warning"),
)
_TRAIL_FAIL = ("custody", "spawn", "internal", "exit", "stderr", "protocol",
               "unsolicited", "mismatch", "stale", "ssh", "wait", "blank-eof",
               "qmp-unsolicited", "deadline", "parent-lost", "child-exit",
               "pins", "event", "other")
_TRAIL_VOCAB = frozenset(
    ("preboot", "arm-spawn", "identify-spawn", "ready", "validated", "writing",
     "sent", "reply", "eof-out", "eof-err", "ack", "exited", "early-eof-out",
     "early-eof-err", "reset-wait", "rtc", "reset1", "reset2", "revalidate",
     "quiet", "identify", "marker", "reaped", "uncertain")
    + tuple("stderr-" + k for k in ("banner-timeout", "kex", "connect", "closed",
                                    "reset", "denied", "host-key", "warning", "other"))
    + tuple("fail-" + k for k in _TRAIL_FAIL)
    # ready_port profile only (fixed codes; contents are never inferred)
    + ("nic", "nic-checked", "port-open", "port-close", "post-open", "post-close",
       "fail-partial-open", "fail-partial-close"))
_TERMINAL = frozenset(("reaped", "uncertain"))


def _bucket(x):
    return int(max(0, min(TRAIL_CLAMP, x * 10)))


class _Trail:
    __slots__ = ("t0", "end", "rows", "failed", "ready")

    def __init__(self, deadline):
        self.end = float(deadline)
        self.t0 = time.monotonic()
        self.rows = []
        self.failed = False
        self.ready = False   # ready_port profile: two reserved slots

    def _add(self, code):
        now = time.monotonic()
        self.rows.append((code, _bucket(now - self.t0), _bucket(self.end - now)))

    def mark(self, code):
        if not self.ready:
            if len(self.rows) < TRAIL_MAX - 1:
                self._add(code)
            return
        # Reserve one slot for the first failure and one for reaped/uncertain,
        # even after ordinary marks saturate. Never above TRAIL_MAX.
        if code in _TERMINAL:
            if len(self.rows) < TRAIL_MAX - (0 if self.failed else 1):
                self._add(code)
        elif len(self.rows) < TRAIL_MAX - 2:
            self._add(code)

    def fail(self, code):
        if not self.failed:
            self.failed = True
            self._add(code)


def _mark(diag, code):
    try:
        t = diag.get("trail")
        if t is not None:
            t.mark(code)
    except Exception:
        pass


def _fail(diag, cause):
    try:
        t = diag.get("trail")
        if t is not None:
            k = "event" if cause == "event" else _CAUSES.get(cause, "other")
            t.fail("fail-" + k)
    except Exception:
        pass


def _fail_code(diag, code):
    """Best effort first failure with a fixed code; never raises."""
    try:
        t = diag.get("trail")
        if t is not None and code in _TRAIL_VOCAB:
            t.fail(code)
    except Exception:
        pass


def _is_ready(diag):
    try:
        t = diag.get("trail")
        return t is not None and t.ready is True
    except Exception:
        return False


def _ssh_class(c):
    for head, label in _SSH_ERR:
        if c.startswith(head):
            return label
    return "other"


def _trail_refused(plan, diag, exc):
    """After irrevocable refusal only: one bounded write to a new private
    file. Unknown codes or buckets are dropped. Never raises."""
    try:
        t = diag.get("trail")
        if t is None:
            return
        _fail(diag, getattr(exc, "cause", None))
        lines = []
        for code, e, r in t.rows[:TRAIL_MAX]:
            if (code in _TRAIL_VOCAB and type(e) is int and type(r) is int
                    and 0 <= e <= TRAIL_CLAMP and 0 <= r <= TRAIL_CLAMP):
                lines.append("%s %d %d\n" % (code, e, r))
        data = "".join(lines).encode("ascii")
        fd = os.open(TRAIL, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=plan.dir_fd)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    except Exception:
        pass


RTC_PATH = "/machine/unattached/device[4]/rtc"   # observed literal, pc profile
_I64 = 1 << 63


def _preboot_expired(diag, buf, opened):
    """Classify a partial frame at the preboot cutoff by expected stage
    only. No raw bytes leave the parser. Keep the original event refusal."""
    try:
        if (buf and len(buf) < initial_qmp.MAX_FRAME
                and b"\n" not in buf and b"\r" not in buf[:-1]):
            _fail_code(diag, "fail-partial-close" if opened else "fail-partial-open")
    except Exception:
        pass


def _ready_preboot(plan, s, until, diag=None, *, post=False):
    """ready_port profile only: within the ORIGINAL preboot window (never
    extended), at most one exact isolated NIC_RX_FILTER_CHANGED before the
    open (with B._revalidate ids 5..7), then exactly two strict
    VSERPORT_CHANGE frames for id "bootready": open true, then open false
    (QEMU 9.1 qapi/char.json 807-826). Bytes after a validated open may be
    carried locally (never s.rbuf); nothing may follow the close. s.check
    after each event; time must stay strictly before `until` through the
    final checks. Readiness is scheduling only, never identity or proof of
    boot count; any deviation refuses before SSH with no fallback.
    post=True (post_ready profile, after the full QUIET only): no NIC
    exception at all, distinct post-open/post-close trail codes; `until` is
    the caller's fixed s.deadline - POST_MARGIN, never extended."""
    if type(post) is not bool:
        raise _Stop("reboot-config")
    if s.rbuf:
        raise _Stop("unsolicited")
    codes = ("post-open", "post-close") if post else ("port-open", "port-close")
    buf = b""
    nic = False
    opened = False
    carry = False
    while True:
        if time.monotonic() >= until:
            _preboot_expired(diag, buf, opened)
            raise _Stop("event")
        if carry:
            carry = False
            if s.rbuf:
                _pair_fault(diag, post, "framing")
                raise _Stop("event")
        else:
            rl, _ = s._wait([s.out], [])
            if time.monotonic() >= until:
                _preboot_expired(diag, buf, opened)
                raise _Stop("event")
            if s.out not in rl:
                continue
            chunk = s._read()
            if chunk is None:
                continue
            buf += chunk
        i = buf.find(b"\r\n")
        if i < 0:
            if (len(buf) >= initial_qmp.MAX_FRAME or b"\n" in buf
                    or b"\r" in buf[:-1]):
                if opened:
                    _pair_fault(diag, post, "framing")
                raise _Stop("event")
            continue
        line, rest = buf[:i], buf[i + 2:]
        if s.rbuf or i + 2 > initial_qmp.MAX_FRAME or b"\r" in line or b"\n" in line:
            if opened:
                _pair_fault(diag, post, "framing")
            raise _Stop("event")
        if not opened:
            try:
                _ready_event(line, True)
            except _Stop:
                if rest or nic or post:
                    raise _Stop("event") from None
                B._nic_event(line)
                buf = b""
                s.check()
                _mark(diag, "nic")
                B._revalidate(plan, s, until)
                nic = True
                _mark(diag, "nic-checked")
                continue
            opened = True
            buf = rest
            carry = bool(rest)
            s.check()
            _mark(diag, codes[0])
            continue
        if rest:
            _pair_fault(diag, post, line)
            raise _Stop("event")
        try:
            _ready_event(line, False)
        except _Stop:
            _pair_fault(diag, post, line)
            raise
        s.check()
        _mark(diag, codes[1])
        B._fresh(s)
        if s.rbuf or time.monotonic() >= until:
            raise _Stop("event")
        return


# Pair-only, value-free refusal detail after a validated preboot OPEN. Fixed
# codes only; never trail rows, never raw bytes, never on success.
PAIR_FAULTS = ("repeat-open", "invalid-port", "nic", "rtc", "reset",
               "other-event", "malformed", "close-tail", "framing")
_PAIR_EVENTS = {"NIC_RX_FILTER_CHANGED": "nic", "RTC_CHANGE": "rtc", "RESET": "reset"}


def _pair_classify(line):
    """Already-refused close line -> fixed code. Raises on anything else."""
    try:
        obj = _strict(line)
    except _Stop:
        return "malformed"
    if type(obj) is not dict or type(obj.get("event")) is not str:
        return "malformed"
    ev = obj["event"]
    if ev == "VSERPORT_CHANGE":
        try:
            _ready_event(line, True)
            return "repeat-open"
        except _Stop:
            pass
        try:
            _ready_event(line, False)
            return "close-tail"   # only reachable when refused for trailing bytes
        except _Stop:
            return "invalid-port"
    return _PAIR_EVENTS.get(ev, "other-event")


def _pair_fault(diag, post, what):
    """Record the first fixed code into the opt-in diag["pair"] dict only
    (preboot, pair callers). Any failure falls back to the plain refusal."""
    try:
        if post or type(diag) is not dict:
            return
        box = diag.get("pair")
        if type(box) is not dict or "fault" in box:
            return
        code = what if type(what) is str else _pair_classify(what)
        if code in PAIR_FAULTS:
            box["fault"] = code
    except Exception:
        pass


def _ready_event(line, state):
    obj = _strict(line)
    try:
        d, t = obj["data"], obj["timestamp"]
        ok = (type(obj) is dict and obj.keys() == {"event", "data", "timestamp"}
              and type(obj["event"]) is str and obj["event"] == "VSERPORT_CHANGE"
              and type(d) is dict and d.keys() == {"id", "open"}
              and type(d["id"]) is str and d["id"] == "bootready"
              and type(d["open"]) is bool and d["open"] is state
              and _stamp_ok(t))
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise _Stop("event")


def _strict(line):
    try:
        return json.loads(line.decode("utf-8"), object_pairs_hook=initial_qmp._pairs,
                          parse_constant=initial_qmp._const, parse_float=initial_qmp._float)
    except (ValueError, RecursionError):
        raise _Stop("event") from None


def _stamp_ok(t):
    return (type(t) is dict and t.keys() == {"seconds", "microseconds"}
            and type(t["seconds"]) is int and t["seconds"] >= 0
            and type(t["microseconds"]) is int and 0 <= t["microseconds"] <= 999999)


def _reset_event(line):
    obj = _strict(line)
    try:
        d, t = obj["data"], obj["timestamp"]
        ok = (type(obj) is dict and obj.keys() == {"event", "data", "timestamp"}
              and type(obj["event"]) is str and obj["event"] == "RESET"
              and type(d) is dict and d.keys() == {"guest", "reason"}
              and d["guest"] is True
              and type(d["reason"]) is str and d["reason"] == "guest-reset"
              and _stamp_ok(t))
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise _Stop("event")
    return t["seconds"], t["microseconds"]


def _rtc_event(line):
    """Exact RTC_CHANGE shape only; its offset is validated, never used."""
    obj = _strict(line)
    try:
        d, t = obj["data"], obj["timestamp"]
        ok = (type(obj) is dict and obj.keys() == {"event", "data", "timestamp"}
              and type(obj["event"]) is str and obj["event"] == "RTC_CHANGE"
              and type(d) is dict and d.keys() == {"offset", "qom-path"}
              and type(d["qom-path"]) is str and d["qom-path"] == RTC_PATH
              and type(d["offset"]) is int and -_I64 <= d["offset"] < _I64
              and _stamp_ok(t))
    except (KeyError, TypeError):
        ok = False
    if not ok:
        raise _Stop("event")


_STEPS = ("before", "validated", "writing", "sent", "ack", "exited")
_CAUSES = {
    "reboot-custody": "custody", "reboot-spawn": "spawn",
    "reboot-internal": "internal", "reboot-exit": "exit",
    "reboot-stderr": "stderr", "reboot-protocol": "protocol",
    "reboot-unsolicited": "unsolicited", "reboot-mismatch": "mismatch",
    "reboot-stale": "stale", "reboot-ssh": "ssh", "reboot-wait": "wait",
    "blank-eof": "blank-eof", "unsolicited": "qmp-unsolicited", "deadline": "deadline",
    "parent-lost": "parent-lost", "child-exit": "child-exit", "pins": "pins",
}


def _refused(plan, s, diag, exc):
    """Best effort, after irrevocable refusal only: one fixed-label line to a
    new private file. Never read back, never authority, never raises."""
    try:
        cause = exc.cause
        if type(cause) is not str or cause != "event":
            kind = "other"
            step = diag.get("step")
            if (diag["phase"] in ("arm", "identify") and type(step) is str
                    and step in _STEPS and type(cause) is str):
                kind = step + "+" + _CAUSES.get(cause, "other")
        elif diag["seen"] is not None:
            kind = _classify(diag["seen"])
        elif diag["phase"] in _READ_PHASES and not os.get_blocking(s.out):
            try:
                kind = _classify(os.read(s.out, DIAG_MAX)[:DIAG_MAX]) or "eof"
            except OSError:
                kind = "unavailable"
        else:
            kind = "unavailable"
        data = ("refused-v1 %s %s\n" % (diag["phase"], kind)).encode("ascii")
        fd = os.open(REFUSED, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=plan.dir_fd)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
    except Exception:
        pass


def _classify(buf):
    """At most two CRLF frames to fixed labels, plus 'partial'/'tail'."""
    out = []
    for _ in range(2):
        i = buf.find(b"\r\n")
        if i < 0:
            break
        out.append(_label(buf[:i]))
        buf = buf[i + 2:]
    if buf:
        out.append("tail" if len(out) == 2 else "partial")
    return "+".join(out)


def _label(line):
    try:
        _reset_event(line)
        return "reset"
    except Exception:
        pass
    try:
        B._nic_event(line)
        return "nic"
    except Exception:
        pass
    try:
        obj = json.loads(line.decode("utf-8"), object_pairs_hook=initial_qmp._pairs,
                         parse_constant=initial_qmp._const, parse_float=initial_qmp._float)
    except Exception:
        return "malformed"
    if type(obj) is not dict or type(obj.get("event")) is not str:
        return "other"
    ev, d = obj["event"], obj.get("data")
    if ev == "RESET":
        if type(d) is not dict:
            return "reset-other"
        if "reason" not in d:
            return "reset-no-reason"
        r = d["reason"]
        if type(r) is str and r.startswith("host"):
            return "reset-host"
        if type(r) is str and r == "guest-reset" and d.get("guest") is not True:
            return "reset-guest"
        return "reset-other"
    return {"SHUTDOWN": "shutdown", "STOP": "stop", "RESUME": "resume",
            "NIC_RX_FILTER_CHANGED": "nic-other"}.get(ev, "other")


def _revalidate(plan, s, until, first=8):
    """All three exchanges must finish before `until` (post-reset window, or
    the original deadline for RTC invalidation with first=11)."""
    def fresh():
        B._fresh(s)
        if time.monotonic() >= until:
            raise _Stop("event")

    steps = ((first, "query-uuid", {"UUID": plan.uuid}),
             (first + 1, "query-name", {"name": plan.host}),
             (first + 2, "query-status", {"running": True, "status": "running"}))
    for n, cmd, expect in steps:
        fresh()
        s.send({"execute": cmd, "id": n})
        r = s.frame()
        if r.keys() != {"return", "id"} or type(r["id"]) is not int or r["id"] != n:
            raise _Stop("protocol")
        if not initial_qmp._same(r["return"], expect):
            raise _Stop("mismatch")
        fresh()
