"""Guest-side exact read-only dispatch for the #10 copy measurement (lab only).

Import-only, disabled experiment; live execution has not been performed.
Standard library only, so it can stand alone in the guest. There is no main,
no exec, no network and no shell. The only filesystem access is the
import-only pin handoff (`install_pins`, `dispatch_pinned`) in a preverified
private per-guest directory; a pin file grants no storage authority.

`dispatch(original, expected, execute)` is for a future isolated forced-command
wrapper. `expected` is one side's immutable pin pair `(monitor, pair)` of
canonical command strings prepared by the trusted controller with
`copy_ssh.commands(m, i)`. The untrusted `original` command is first compared
for exact equality with a pin (never parsed before that); then both pins are
independently validated, and `execute` is called exactly once with the fixed
absolute binary and the validated separate arguments as one tuple.

Caller prerequisites (not established here): independent immutable controller
pins, a clean environment, original custody and phase ordering. Matching grants
no storage authority. Failures are opaque and never retried.
"""

import hashlib
import os
import re
import shlex
import stat

BINARY = "/root/guest_inventory"
PREFIX = "exec " + BINARY + " "
MAX_COMMAND = 2048
MIN_SAMPLES = 3
MAX_SAMPLES = 60

_HOST = re.compile(r"csi[0-9]{1,16}\Z")
_RUN = re.compile(r"[0-9a-f]{32}\Z")
_BOOT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_LVM = re.compile(r"[0-9A-Za-z]{6}(-[0-9A-Za-z]{4}){5}-[0-9A-Za-z]{6}\Z")
_SAMPLES = re.compile(r"[1-9][0-9]{0,2}\Z")
_FIXED = "1 42 1 134217728 2 262056".split()


class GuestRefused(Exception):
    """Fixed-message failure. Never contains command, plan or identities."""


def _refuse():
    raise GuestRefused("command refused")


def _words(cmd):
    """Exact canonical words after the fixed prefix, or None."""
    if (type(cmd) is not str or not 0 < len(cmd) <= MAX_COMMAND
            or not cmd.isascii() or not cmd.isprintable()
            or not cmd.startswith(PREFIX)):
        return None
    rest = cmd[len(PREFIX):]
    try:
        words = shlex.split(rest, comments=False, posix=True)
    except ValueError:
        return None
    if not words or shlex.join(words) != rest:
        return None
    return words


def _boot(b):
    return bool(_BOOT.match(b)) and bool(b.strip("0-"))


def _pins_ok(mon, pair):
    """Independently validate one side's (monitor, pair) word lists."""
    if mon is None or pair is None or len(mon) != 5 or len(pair) != 11:
        return False
    if mon[0] != "monitor-copy" or pair[:2] != ["check-allocation-pair", "--run"]:
        return False
    vg, pool, host, samples = mon[1:]
    run, pvg, ppool, phost, h0, h1, lv, boot, plan = pair[2:]
    if (pvg, ppool, phost) != (vg, pool, host):
        return False
    if not (_SAMPLES.match(samples) and MIN_SAMPLES <= int(samples) <= MAX_SAMPLES):
        return False
    if not (_RUN.match(run) and run.strip("0")):
        return False
    if not all(_HOST.match(h) for h in (h0, h1)) or h0 == h1 or host not in (h0, h1):
        return False
    if not all(_LVM.match(x) for x in (vg, pool, lv)) or not _boot(boot):
        return False
    i = (h0, h1).index(host)
    f = plan.split(" ")
    if len(f) != 22 or f[0] != "agree2" or f[1] != run or f[2:8] != _FIXED:
        return False
    boots, ids = [], []
    for n, h in ((0, h0), (1, h1)):
        node, ph, cb, ib, a, b, c = f[8 + 7 * n:15 + 7 * n]
        if node != str(n) or ph != h or not (_boot(cb) and _boot(ib)):
            return False
        if not all(_LVM.match(x) for x in (a, b, c)):
            return False
        boots += [cb, ib]
        ids += [a, b, c]
    if len(set(boots)) != 4 or len(set(ids)) != 6:
        return False
    return f[11 + 7 * i] == boot and f[12 + 7 * i:15 + 7 * i] == [vg, pool, lv]


PIN_FILE = "copy-pins"
_MAX_PIN_FILE = 2 * MAX_COMMAND + 2


def _private_dir(directory):
    """Open a preverified private per-guest directory (trusted immutable
    parent, no untrusted writers) and return its fd, or raise."""
    if type(directory) is not str or not directory.startswith("/"):
        _refuse()
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                 | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid()
                or st.st_mode & 0o077):
            _refuse()
    except BaseException:
        os.close(fd)
        raise
    return fd


def _encode(pins):
    if (type(pins) is not tuple or len(pins) != 2
            or not all(type(p) is str for p in pins) or pins[0] == pins[1]):
        return None
    if not _pins_ok(_words(pins[0]), _words(pins[1])):
        return None
    if _words(pins[0])[0] != "monitor-copy":
        return None
    return (pins[0] + "\n" + pins[1] + "\n").encode("ascii")


def _record_prefix(observer):
    if observer is None:
        return b""
    if type(observer) is not bytes or not 0 < len(observer) <= 8192:
        _refuse()
    return b"observer-v1 " + hashlib.sha256(observer).hexdigest().encode("ascii") + b"\n"


def install_pins(directory, pins, *, observer=None):
    """Create the fixed exclusive 0600 pin file once (never replaced or
    deleted) holding canonical ASCII monitor LF detached LF, then fsync the
    file and the directory. When bound, the original observer record digest
    precedes the commands in that same exclusive file. Raises GuestRefused
    on any failure."""
    ok = False
    try:
        data = _encode(pins)
        if data is not None:
            data = _record_prefix(observer) + data
            dfd = _private_dir(directory)
            try:
                fd = os.open(PIN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                             dir_fd=dfd)
                try:
                    st = os.fstat(fd)
                    if (stat.S_ISREG(st.st_mode) and st.st_nlink == 1
                            and st.st_uid == os.geteuid()
                            and stat.S_IMODE(st.st_mode) == 0o600):
                        view = memoryview(data)
                        while view:
                            n = os.write(fd, view)
                            if n <= 0:
                                raise OSError()
                            view = view[n:]
                        os.fsync(fd)
                        ok = True
                finally:
                    os.close(fd)
                if ok:
                    os.fsync(dfd)
            finally:
                os.close(dfd)
    except Exception:
        ok = False
    if not ok:
        _refuse()


def _load(directory, *, observer=None):
    prefix = _record_prefix(observer)
    limit = _MAX_PIN_FILE + len(prefix)
    dfd = _private_dir(directory)
    try:
        fd = os.open(PIN_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                     | os.O_CLOEXEC, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
                or st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) != 0o600
                or not 0 < st.st_size <= limit):
            return None
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) != st.st_size:
        return None
    if not data.startswith(prefix):
        return None
    data = data[len(prefix):]
    text = data.decode("ascii")
    parts = text.split("\n")
    if len(parts) != 3 or parts[2] != "":
        return None
    pins = (parts[0], parts[1])
    if _encode(pins) != data:
        return None
    return pins


INSTALL_SELECTOR = "exec /root/copy-install"


def install_ack(data):
    """Bind the receipt to both commands, including the fresh run and side."""
    return b"installed-v2 " + hashlib.sha256(data).hexdigest().encode("ascii") + b"\n"


def receive(directory, original, stream):
    """Import-only guest install receiver. Requires the exact constant
    selector, then reads at most one bounded canonical ASCII pin file (monitor
    LF detached LF) from the binary stream through EOF, installs it once with
    install_pins, rereads the same pins, and returns the content-bound ack bytes for
    the caller to write. Never executes, evaluates or prints anything. Any
    failure raises a fixed unchained GuestRefused."""
    ok = False
    try:
        if type(original) is str and original == INSTALL_SELECTOR:
            got = _read_pins(stream)
            if got is not None:
                data, pins = got
                install_pins(directory, pins)
                ok = _load(directory) == pins
    except Exception:
        ok = False
    if not ok:
        _refuse()
    return install_ack(data)


def _read_pins(stream):
    """Bounded canonical read of one pin file through EOF: (data, pins) or
    None. Raises on stream failure."""
    data = b""
    while len(data) <= _MAX_PIN_FILE:
        chunk = stream.read(_MAX_PIN_FILE + 1 - len(data))
        if type(chunk) is not bytes:
            raise OSError()
        if not chunk:
            break
        data += chunk
    if not 0 < len(data) <= _MAX_PIN_FILE:
        return None
    parts = data.decode("ascii").split("\n")
    if len(parts) != 3 or parts[2] != "":
        return None
    pins = (parts[0], parts[1])
    if _encode(pins) != data:
        return None
    return data, pins


def _expected_ok(expected):
    """Exact-type shape of the trusted (run, side, hosts, boot, vg, pool, lv)."""
    if type(expected) is not tuple or len(expected) != 7:
        return False
    run, side, hosts, boot, vg, pool, lv = expected
    return (type(side) is int and side in (0, 1)
            and type(hosts) is tuple and len(hosts) == 2
            and all(type(x) is str for x in (run, boot, vg, pool, lv) + hosts))


def _bound(pins, expected):
    """Validated pin words agree with every independently supplied field."""
    if type(pins) is not tuple or len(pins) != 2 or not _expected_ok(expected):
        return False
    if _encode(pins) is None:
        return False
    mon, pair = _words(pins[0]), _words(pins[1])
    if not _pins_ok(mon, pair):
        return False
    run, side, hosts, boot, vg, pool, lv = expected
    prun, pvg, ppool, phost, h0, h1, plv, pboot = pair[2:10]
    return (prun == run and (h0, h1) == hosts and phost == hosts[side]
            and (pvg, ppool, plv) == (vg, pool, lv) and pboot == boot
            and mon[1:4] == [vg, pool, hosts[side]])


def _guarded(guard, pins):
    """No guard, or a trusted guard(pins) returning literal True."""
    return guard is None or guard(pins) is True


def route(directory, original, stream, expected, execute, *, guard=None, observer=None):
    """Disabled forced-command receiver: one authenticated-side route for the
    install and both pinned read-only calls. expected is the trusted immutable
    (run, side, (host0, host1), boot, vg, pool, lv) from a verified postboot
    witness, never SSH text. The install selector reads, binds to expected,
    installs exclusively, rereads and rebinds before returning the ack; any
    other command rechecks persisted pins against expected and then
    dispatches once. No install fallback. Any failure, including an executor
    exception, raises a fixed unchained GuestRefused.

    Observer-bound callers must use the same record on every invocation.
    The local prefix is never sent over the wire or used to infer identity.
    Optional keyword-only guard is a trusted callable guard(pins) that must
    return literal True after the blocking stdin read and before install,
    after install readback, and immediately before dispatch; anything else
    (including an exception) refuses. A guard refusal after install_pins
    leaves the partial install terminal; there is no rollback or retry."""
    ok = False
    try:
        if (_expected_ok(expected) and type(original) is str
                and (guard is None or callable(guard))):
            if original == INSTALL_SELECTOR:
                got = _read_pins(stream)
                if (got is not None and _bound(got[1], expected)
                        and _guarded(guard, got[1])):
                    data, pins = got
                    install_pins(directory, pins, observer=observer)
                    again = _load(directory, observer=observer)
                    if (again == pins and _bound(again, expected)
                            and _guarded(guard, again)):
                        out = install_ack(data)
                        ok = True
            elif callable(execute):
                pins = _load(directory, observer=observer)
                if (pins is not None and _bound(pins, expected)
                        and _guarded(guard, pins)):
                    out = dispatch(original, pins, execute)
                    ok = True
    except Exception:
        ok = False
    if not ok:
        _refuse()
    return out


def dispatch_pinned(directory, original, execute):
    """Legacy, inert test support only; never a forced-command path and
    grants no authority. dispatch() against unprefixed pins read from the
    private per-guest directory; observer-prefixed (copy_bound) pin files
    always refuse here. The only trusted forced-command entry is
    copy_bound.route. Pins never come from SSH_ORIGINAL_COMMAND. Any
    failure, including an executor exception, raises a fixed unchained
    GuestRefused."""
    ok = False
    try:
        pins = _load(directory)
        if pins is not None:
            out = dispatch(original, pins, execute)
            ok = True
    except Exception:
        ok = False
    if not ok:
        _refuse()
    return out


def dispatch(original, expected, execute):
    """Return execute((BINARY, *args)) once for an exact pinned command."""
    ok = False
    try:
        if (type(original) is str and type(expected) is tuple
                and len(expected) == 2
                and all(type(p) is str for p in expected)
                and expected[0] != expected[1] and callable(execute)):
            # Equality before any parsing of the untrusted command.
            hit = [k for k in (0, 1) if original == expected[k]]
            if len(hit) == 1:
                mon, pair = _words(expected[0]), _words(expected[1])
                if _pins_ok(mon, pair):
                    argv = (BINARY,) + tuple((mon, pair)[hit[0]])
                    ok = True
    except Exception:
        ok = False
    if not ok:
        _refuse()
    # Exactly one executor call; any exception becomes a fixed unchained
    # GuestRefused (raised outside the handler, so no __context__ either).
    ok = False
    try:
        out = execute(argv)
        ok = True
    except Exception:
        ok = False
    if not ok:
        _refuse()
    return out
