"""Issue 12 host-side staging of both private seed media directories (inert).

stage() runs initial_pair_seed.stage, renders both bundles with
initial_pair_payload.render_pair inside its callback, then exclusively
writes side<i>/media with fixed names (plan, provision, inventory, boot.py,
observer), verifies each directory against its exact per-side expected
digests and calls build once with ((directory, expected), ...) in side
order. expected = (plan digest,) + pins is for the trusted launcher to
deliver independently; it is never read back from media. No ISO is built.

Prerequisites NOT provided here: the launcher owns the four pins (script,
binary, boot, observer), media isolation and read-only presentation.
"""

import hashlib
import hmac
import os
import re
import stat

import initial_pair_payload as PL
import initial_pair_seed as S
import initial_qmp

_Stop = initial_qmp._Stop
_HEX = re.compile(r"[0-9a-f]{64}\Z")
NAMES = ("plan", "provision", "inventory", "boot.py", "observer")
LIMITS = (4096, PL.SCRIPT_MAX, PL.BINARY_MAX, 1 << 20, 1 << 20)
BOOT_MAX = OBSERVER_MAX = 1 << 20
CHUNK = 1 << 16
_CLO = getattr(os, "O_CLOEXEC", 0)
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | _CLO
_oswrite = os.write


def _fsyncdir(path):
    fd = os.open(path, _DIR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write(path, data, guard):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLO, 0o600)
    try:
        view = memoryview(data)
        while view:
            guard()
            n = _oswrite(fd, view[:CHUNK])
            if not (type(n) is int and 0 < n <= min(len(view), CHUNK)):
                raise _Stop("media-write")
            view = view[n:]
        guard()
        os.fsync(fd)
    finally:
        os.close(fd)


def _readback(path, limit, want):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | _CLO)
    try:
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
                and 0 < st.st_size <= limit):
            raise _Stop("media-verify")
        h, n = hashlib.sha256(), 0
        while True:
            chunk = os.read(fd, CHUNK)
            if not chunk:
                break
            n += len(chunk)
            if n > limit:
                raise _Stop("media-verify")
            h.update(chunk)
        if n != st.st_size or not hmac.compare_digest(h.hexdigest(), want):
            raise _Stop("media-verify")
    finally:
        os.close(fd)


def _verify(media, expected, guard):
    st = os.lstat(media)
    if not (stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
            and stat.S_IMODE(st.st_mode) == 0o700
            and sorted(os.listdir(media)) == sorted(NAMES)):
        raise _Stop("media-verify")
    for name, limit, want in zip(NAMES, LIMITS, expected):
        guard()
        _readback(os.path.join(media, name), limit, want)


def stage(parent, run, pairs, script, binary, boot, observer, pins, guard, build):
    """Stage both media directories, then call build once with verified tuples."""
    if not (callable(guard) and callable(build)):
        raise _Stop("media-config")
    if not (type(pins) is tuple and len(pins) == 4
            and all(type(p) is str and _HEX.match(p) for p in pins)):
        raise _Stop("media-pins")
    for data, limit in ((boot, BOOT_MAX), (observer, OBSERVER_MAX)):
        if not (type(data) is bytes and 0 < len(data) <= limit):
            raise _Stop("media-bytes")

    def inner(seeds):
        guard()
        for data, pin in ((boot, pins[2]), (observer, pins[3])):
            if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), pin):
                raise _Stop("media-digest")
        bundles = PL.render_pair(run, pairs, seeds, script, binary, pins[:2], guard)
        out = []
        for i in range(2):
            plan, scr, binr, d = bundles[i]
            expected = (hashlib.sha256(plan).hexdigest(),) + pins
            if d != expected[:3]:
                raise _Stop("media-digest")
            side = os.path.join(parent, "side%d" % i)
            media = os.path.join(side, "media")
            guard()
            try:
                os.mkdir(media, 0o700)
                os.chmod(media, 0o700)
                for name, data in zip(NAMES, (plan, scr, binr, boot, observer)):
                    guard()
                    _write(os.path.join(media, name), data, guard)
                    _fsyncdir(media)
                _fsyncdir(side)
            except OSError:
                raise _Stop("media-write") from None
            guard()
            out.append((media, expected))
        for media, expected in out:
            try:
                _verify(media, expected, guard)
            except OSError:
                raise _Stop("media-verify") from None
        guard()
        result = build(tuple(out))
        guard()
        return result

    return S.stage(parent, run, pairs, guard, inner)
