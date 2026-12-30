"""Guest-side exact read-only dispatch for the #10 copy measurement (lab only).

Import-only, disabled experiment; live execution has not been performed.
Standard library only, so it can stand alone in the guest. There is no main,
no exec, no filesystem access, no pin installation and no shell.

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

import re
import shlex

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
    return execute(argv)
