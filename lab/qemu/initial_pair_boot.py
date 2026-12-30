"""Issue 12 standalone guest boot payload installer and forced-command router.

Stdlib only, inert: no shell, eval, CLI or live wiring. install() writes a
bundle from initial_pair_payload into a trusted private root (production
fixture path /root; temporary dirs in tests) under fixed names only. route()
re-verifies all three files against separately trusted immutable expected
digests before every dispatch (including after a reboot), then maps an
exact allowlisted SSH_ORIGINAL_COMMAND selector to a fixed argv given to an
injected executor (scan/provision) or observer callback (reboot/postboot).
This module never executes, reboots or retries anything itself.

Prerequisites NOT provided here: the trusted launcher must pin this module,
the expected digests and the observer binary independently; the observer
(OBSERVER) must itself be separately pinned and trusted. Every error is an
opaque Refused with no detail and no file contents.
"""

import hashlib
import hmac
import os
import re
import stat

PLAN, SCRIPT, BINARY = "initial-plan", "initial-provision", "guest_inventory"
NAMES = (PLAN, SCRIPT, BINARY)
MODES = (0o600, 0o700, 0o700)
LIMITS = (4096, 1 << 20, 64 << 20)
PYTHON = ("/usr/bin/python3", "-I", "-B", "/root/initial-provision")
ENV_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
OBSERVER = "/usr/local/libexec/initial-pair-observer"
EXEC = ("exec /root/initial-scan", "exec /root/initial-provision")
OBSERVE = {"exec /root/initial-reboot": (OBSERVER, "reboot"),
           "exec /root/initial-postboot": (OBSERVER, "postboot")}
_HEX = re.compile(r"[0-9a-f]{64}\Z")
_CLO = getattr(os, "O_CLOEXEC", 0)
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW | _CLO


class Refused(Exception):
    """Opaque refusal; carries no detail."""

    def __init__(self):
        super().__init__("refused")


def _digests(d):
    if not (type(d) is tuple and len(d) == 3
            and all(type(x) is str and _HEX.match(x) for x in d)):
        raise Refused()
    return d


def _root(root):
    """Root private, stable, under a trusted parent with no other writers."""
    if not (type(root) is str and os.path.isabs(root)
            and os.path.normpath(root) == root and root != "/"):
        raise Refused()
    me = os.geteuid()
    pst = os.lstat(os.path.dirname(root))
    if not (stat.S_ISDIR(pst.st_mode) and pst.st_uid in (0, me)
            and pst.st_mode & 0o022 == 0):
        raise Refused()
    st = os.lstat(root)
    if not (stat.S_ISDIR(st.st_mode) and st.st_uid == me
            and stat.S_IMODE(st.st_mode) == 0o700):
        raise Refused()
    return st


def _fsyncdir(path):
    fd = os.open(path, _DIR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _readback(path, mode, limit, want):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | _CLO)
    try:
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == mode
                and 0 < st.st_size <= limit):
            raise Refused()
        h, n = hashlib.sha256(), 0
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            n += len(chunk)
            if n > limit:
                raise Refused()
            h.update(chunk)
        if n != st.st_size or not hmac.compare_digest(h.hexdigest(), want):
            raise Refused()
    finally:
        os.close(fd)


def _verify(root, digests):
    before = _root(root)
    for name, mode, limit, want in zip(NAMES, MODES, LIMITS, digests):
        _readback(os.path.join(root, name), mode, limit, want)
    after = _root(root)
    if (before.st_ino, before.st_dev) != (after.st_ino, after.st_dev):
        raise Refused()


def install(root, bundle):
    """Exclusively write the three fixed files once; refuse any existing file."""
    try:
        if not (type(bundle) is tuple and len(bundle) == 4):
            raise Refused()
        digests = _digests(bundle[3])
        blobs = bundle[:3]
        for data, limit, want in zip(blobs, LIMITS, digests):
            if not (type(data) is bytes and 0 < len(data) <= limit
                    and hmac.compare_digest(hashlib.sha256(data).hexdigest(), want)):
                raise Refused()
        _root(root)
        for name, mode, data in zip(NAMES, MODES, blobs):
            path = os.path.join(root, name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | _CLO, 0o600)
            try:
                os.fchmod(fd, mode)
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    if n <= 0:
                        raise Refused()
                    view = view[n:]
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsyncdir(root)
        _fsyncdir(os.path.dirname(root))
        _verify(root, digests)
    except Refused:
        raise
    except Exception:
        raise Refused() from None


def route(root, pins, original, execute, observe=None):
    """Verify, then dispatch one exact selector; never retries or executes itself."""
    try:
        digests = _digests(pins)
        if not (callable(execute) and type(original) is str):
            raise Refused()
        if original in EXEC:
            _verify(root, digests)
            env = {"PATH": ENV_PATH, "LC_ALL": "C", "SSH_ORIGINAL_COMMAND": original}
            return execute(PYTHON, env)
        if original in OBSERVE:
            if not callable(observe):
                raise Refused()
            _verify(root, digests)
            return observe(OBSERVE[original])
        raise Refused()
    except Refused:
        raise
    except Exception:
        raise Refused() from None
