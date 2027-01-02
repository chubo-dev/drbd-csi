"""Issue 12 lab-only staging of both initial-plan seeds (import-only, inert).

Given a fresh private parent staging directory owned by this user, the
producer's verified run, the ordered pairs, its callable guard and a trusted
build callback, write each side's exact `plan-v1 RUN SIDE LEFT RIGHT UUID\\n`
into fresh private side directories, verify both readbacks with the real
guest parser (initial_provision_guest.plan) through a minimal local path
mapping (no guest effects), then call build exactly once with both ordered
immutable plan byte strings. Never reopen paths after validation.
Any failure leaves partial staging in place for disposal by the
trusted owner; there is no retry and no unseeded fallback.

Not pinned here (still open for a future trusted launcher): extraction of
the seed into the trusted boot image and the guest's forced command.
"""

import os
import stat

import initial_provision_guest as P
import initial_qmp

_Stop = initial_qmp._Stop
NAME = "initial-plan"
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


class _Local(P.Guest):
    """Map guest /root onto <side>/root; owner is this user."""

    def __init__(self, side):
        self.root = side
        self.owner = os.geteuid()


def _fsyncdir(path):
    fd = os.open(path, _DIR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _check(run, pairs):
    if not (isinstance(run, str) and P._RUN.match(run) and run.strip("0")):
        raise _Stop("seed-run")
    if not (isinstance(pairs, tuple) and len(pairs) == 2):
        raise _Stop("seed-pairs")
    for pair in pairs:
        if not (isinstance(pair, tuple) and len(pair) == 2
                and all(isinstance(v, str) for v in pair)
                and P._HOST.match(pair[0]) and P._BOOT.match(pair[1])
                and pair[1].strip("0-")):
            raise _Stop("seed-pairs")
    if pairs[0][0] == pairs[1][0] or pairs[0][1] == pairs[1][1]:
        raise _Stop("seed-pairs")


def _parent(parent):
    st = os.lstat(parent)
    if not (stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid()
            and st.st_mode & 0o077 == 0 and not os.listdir(parent)):
        raise _Stop("seed-parent")


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                 | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        if os.write(fd, data) != len(data):
            raise _Stop("seed-write")
        os.fsync(fd)
    finally:
        os.close(fd)


def lines(run, pairs):
    left, right = pairs[0][0], pairs[1][0]
    return tuple(("plan-v1 %s %d %s %s %s\n" % (run, i, left, right, pairs[i][1])).encode("ascii")
                 for i in range(2))


def stage(parent, run, pairs, guard, build):
    """Pass both verified plan lines to build without reopening either path."""
    if not callable(guard) or not callable(build):
        raise _Stop("seed-config")
    _check(run, pairs)
    guard()
    try:
        _parent(parent)
    except OSError:
        raise _Stop("seed-parent") from None
    want = lines(run, pairs)
    paths = []
    for i in range(2):
        guard()
        try:
            side = os.path.join(parent, "side%d" % i)
            os.mkdir(side, 0o700)
            os.mkdir(os.path.join(side, "root"), 0o700)
            path = os.path.join(side, "root", NAME)
            _write(path, want[i])
            _fsyncdir(os.path.join(side, "root"))
            _fsyncdir(side)
            _fsyncdir(parent)
        except OSError:
            raise _Stop("seed-write") from None
        guard()
        paths.append(path)
    verified = []
    for i in range(2):
        guard()
        try:
            got = P.plan(_Local(os.path.dirname(os.path.dirname(paths[i]))))
        except (P.Fail, OSError):
            raise _Stop("seed-verify") from None
        line = ("plan-v1 " + " ".join(got) + "\n").encode("ascii")
        if line != want[i]:
            raise _Stop("seed-verify")
        verified.append(line)
        guard()
    return build(tuple(verified))
