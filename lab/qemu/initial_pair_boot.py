"""Issue 12 inert guest installer and forced-command router.

The trusted launcher must verify this module before loading it and supply
the expected digests independently of the read-only media. install_media
checks all five blobs and installs the plan, script, binary and observer in
/root. route verifies all four installed files on every request and passes
only fixed argv to injected callbacks. This requires stable private paths
and exclusive custody through execution, including the interpreter reopen.
Refused before dispatch and Uncertain after dispatch both require disposal.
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
ROOT = "/root"
OBSERVER_NAME = "initial-observer"
OBSERVER = "/root/initial-observer"
OBSERVER_MAX = 1 << 20
MEDIA_NAMES = ("plan", "provision", "inventory", "boot.py", "observer")
MEDIA_LIMITS = (4096, 1 << 20, 64 << 20, 1 << 20, OBSERVER_MAX)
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


class Uncertain(Exception):
    """Opaque: the dispatch callback failed; outcome unknown. Terminal, never retry."""

    def __init__(self):
        super().__init__("uncertain")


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


def _expected(e):
    """(plan, script, binary, boot, observer) digests from the trusted launcher."""
    if not (type(e) is tuple and len(e) == 5
            and all(type(x) is str and _HEX.match(x) for x in e)):
        raise Refused()
    return e


def _read_exact(path, limit, want):
    """Bounded exact read of one media file; media may carry read-only ISO modes."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | _CLO)
    try:
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit):
            raise Refused()
        parts, n = [], 0
        while True:
            chunk = os.read(fd, 1 << 16)
            if not chunk:
                break
            n += len(chunk)
            if n > limit:
                raise Refused()
            parts.append(chunk)
        data = b"".join(parts)
        if n != st.st_size or not hmac.compare_digest(
                hashlib.sha256(data).hexdigest(), want):
            raise Refused()
        return data
    finally:
        os.close(fd)


def _read_media(media, expected):
    """Return the five verified immutable blobs; never imports or executes them."""
    if not (type(media) is str and os.path.isabs(media)):
        raise Refused()
    fd = os.open(media, _DIR)
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            raise Refused()
    finally:
        os.close(fd)
    return tuple(_read_exact(os.path.join(media, name), limit, want)
                 for name, limit, want in zip(MEDIA_NAMES, MEDIA_LIMITS, expected))


def _install_observer(root, data, want):
    """Exclusively create root/initial-observer 0700 and verify its readback."""
    if not (type(data) is bytes and 0 < len(data) <= OBSERVER_MAX
            and hmac.compare_digest(hashlib.sha256(data).hexdigest(), want)):
        raise Refused()
    _root(root)
    path = os.path.join(root, OBSERVER_NAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | _CLO, 0o600)
    try:
        os.fchmod(fd, 0o700)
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
    _readback(path, 0o700, OBSERVER_MAX, want)


def _verify_installed(root, expected):
    before = _root(root)
    _verify(root, _digests(expected[:3]))
    _readback(os.path.join(root, OBSERVER_NAME), 0o700, OBSERVER_MAX, expected[4])
    if not os.path.samestat(before, _root(root)):
        raise Refused()


def _install_media(root, media, expected):
    try:
        e = _expected(expected)
        plan, script, binary, _boot, observer = _read_media(media, e)
        install(root, (plan, script, binary, e[:3]))
        _install_observer(root, observer, e[4])
        _verify_installed(root, e)
    except Refused:
        raise
    except Exception:
        raise Refused() from None


def install_media(media, expected):
    """Install verified media into /root. Caller verified boot.py beforehand."""
    _install_media(ROOT, media, expected)


def _route(root, expected, original, execute, observe=None):
    """Verify all installed files incl. observer, then dispatch once; never retry."""
    try:
        e = _expected(expected)
        if not (callable(execute) and type(original) is str):
            raise Refused()
        if original in EXEC:
            call = execute
            args = (PYTHON[:3] + (os.path.join(root, SCRIPT),),
                    {"PATH": ENV_PATH, "LC_ALL": "C", "SSH_ORIGINAL_COMMAND": original})
        elif original in OBSERVE:
            if not callable(observe):
                raise Refused()
            call = observe
            args = ((os.path.join(root, OBSERVER_NAME), OBSERVE[original][1]),)
        else:
            raise Refused()
        _verify_installed(root, e)
    except Refused:
        raise
    except Exception:
        raise Refused() from None
    try:
        return call(*args)
    except BaseException:
        raise Uncertain() from None


def route(expected, original, execute, observe=None):
    """Pinned to /root. Refused and Uncertain are both terminal: dispose, never retry."""
    return _route(ROOT, expected, original, execute, observe)
