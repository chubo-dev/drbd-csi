"""Disk custody checks for the private QEMU rehearsal (#12). Stdlib only (3.9).

Bounded reads through original descriptors only: a qcow2 v3 header check
for the three images, a SHA512 of the read-only base, and a parser for the
`lsof -FpfatDi` record of the files a child actually opened. Pointers in
headers are never followed to other paths. Every failure raises DiskError.
"""

import fcntl
import hashlib
import hmac
import os
import re
import stat
import struct
import subprocess

LSOF = "/usr/sbin/lsof"
LSOF_TIMEOUT = 2.0
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}

CLUSTER_BITS = 16
CLUSTER = 1 << CLUSTER_BITS
OVERLAY_SIZE = 5 << 30
DATA_SIZE = 2 << 30
MAX_BASE_BYTES = 8 << 30
CHUNK = 1 << 20
MAX_RC_CLUSTERS = 256
MAX_EXTENSIONS = 16
MAX_BACKING_NAME = 1023
LSOF_MAX = 4096

_MAGIC = b"QFI\xfb"
_HDR = struct.Struct(">4sIQIIQIIQQIIQQQQII")  # 104 bytes, qcow2 v3
EXT_END = 0
EXT_BACKING_FORMAT = 0xE2792ACA
EXT_FEATURE_NAMES = 0x6803F857
_SHA512 = re.compile(r"[0-9a-f]{128}\Z")


class DiskError(Exception):
    """A disk custody check failed."""


def _pread_exact(fd, n, off):
    buf = b""
    while len(buf) < n:
        c = os.pread(fd, n - len(buf), off + len(buf))
        if not c:
            raise DiskError("truncated")
        buf += c
    return buf


def check_qcow2(fd, size, backing):
    """Validate the bounded first cluster of a fresh qemu-img qcow2 v3 image
    via fd. `backing` is None (no backing) or the exact bytes of the name."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 3 * CLUSTER:
            raise DiskError("truncated")
        buf = _pread_exact(fd, CLUSTER, 0)
    except OSError:
        raise DiskError("unreadable") from None
    (magic, version, b_off, b_size, cbits, vsize, crypt, l1_size, l1_off, rc_off,
     rc_clusters, nb_snap, snap_off, incompat, compat, autoclear, rc_order,
     hlen) = _HDR.unpack_from(buf, 0)
    if magic != _MAGIC or version != 3:
        raise DiskError("not qcow2 v3")
    if cbits != CLUSTER_BITS or vsize != size or rc_order != 4:
        raise DiskError("layout")
    if crypt or nb_snap or snap_off or incompat or compat or autoclear:
        raise DiskError("unsupported feature")
    if hlen == 112:
        if buf[104:112] != b"\0" * 8:  # zlib compression type plus padding
            raise DiskError("layout")
    elif hlen != 104:
        raise DiskError("layout")
    per_l1 = CLUSTER * (CLUSTER // 8)
    if not (-(-size // per_l1)) <= l1_size <= 4096:
        raise DiskError("layout")
    if not 1 <= rc_clusters <= MAX_RC_CLUSTERS:
        raise DiskError("layout")
    spans = []
    for off, length in ((l1_off, l1_size * 8), (rc_off, rc_clusters * CLUSTER)):
        if off <= 0 or off % CLUSTER or off + length > st.st_size:
            raise DiskError("invalid offset")
        spans.append((off, off + length))
    spans.sort()
    if spans[0][1] > spans[1][0]:
        raise DiskError("invalid offset")
    pos, fmt, done = hlen, None, False
    for _ in range(MAX_EXTENSIONS):
        if pos + 8 > CLUSTER:
            break
        etype, elen = struct.unpack_from(">II", buf, pos)
        end = pos + 8 + ((elen + 7) & ~7)
        if end > CLUSTER:
            break
        data = buf[pos + 8:pos + 8 + elen]
        pos = end
        if etype == EXT_END:
            done = elen == 0
            break
        if etype == EXT_BACKING_FORMAT and fmt is None:
            fmt = data
        elif etype != EXT_FEATURE_NAMES:
            raise DiskError("unknown extension")
    if not done:
        raise DiskError("layout")
    if backing is None:
        if b_off or b_size or fmt is not None:
            raise DiskError("unexpected backing")
        return
    if fmt != b"qcow2" or b_size != len(backing) or not 0 < b_size <= MAX_BACKING_NAME:
        raise DiskError("backing")
    if b_off < pos or b_off + b_size > CLUSTER or buf[b_off:b_off + b_size] != backing:
        raise DiskError("backing")


def check_base_header(fd):
    """Base: qcow2 v3, no backing, virtual size in (0, OVERLAY_SIZE]. Its
    content is otherwise fixed by the trusted digest."""
    try:
        vsize = struct.unpack(">Q", _pread_exact(fd, 8, 24))[0]
    except OSError:
        raise DiskError("unreadable") from None
    if not 0 < vsize <= OVERLAY_SIZE or vsize % 512:
        raise DiskError("base size")
    check_qcow2(fd, vsize, None)


def meta(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns)


def check_base(fd, path, sha512):
    """Return pinned metadata of the read-only base after an exact bounded
    digest. `sha512` is the trusted value from the supervisor."""
    if type(sha512) is not str or not _SHA512.match(sha512):
        raise DiskError("bad digest pin")
    if (type(path) is not str or not os.path.isabs(path) or os.path.normpath(path) != path
            or path == "/"):
        raise DiskError("bad base path")
    try:
        if os.path.realpath(path) != path:
            raise DiskError("base path not canonical")
        if fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
            raise DiskError("base fd not read only")
        before = os.fstat(fd)
        check_base_identity(fd, path, meta(before))
        if before.st_size > MAX_BASE_BYTES:
            raise DiskError("base too large")
        h = hashlib.sha512()
        off = 0
        while off < before.st_size:
            c = os.pread(fd, min(CHUNK, before.st_size - off), off)
            if not c:
                raise DiskError("truncated")
            h.update(c)
            off += len(c)
        if os.pread(fd, 1, off):
            raise DiskError("base grew")
        after = os.fstat(fd)
    except OSError:
        raise DiskError("base unavailable") from None
    if meta(after) != meta(before):
        raise DiskError("base changed")
    if not hmac.compare_digest(h.hexdigest(), sha512):
        raise DiskError("base digest")
    check_base_identity(fd, path, meta(before))
    return meta(before)


def check_base_identity(fd, path, pinned):
    try:
        fst = os.fstat(fd)
        lst = os.lstat(path)
    except OSError:
        raise DiskError("base unavailable") from None
    for s in (fst, lst):
        if (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1 or s.st_uid != os.geteuid()
                or meta(s) != pinned):
            raise DiskError("base identity")


def run_files(pid, paths, _run=None):
    """Bounded lsof of the four files opened by one live child. Returns stdout
    bytes or None on any failure, stderr or nonzero exit. `_run(argv, env,
    timeout) -> (returncode, stdout, stderr)` is an optional custody runner
    reusing this fixed argv, env and limits."""
    cmd = [LSOF, "-nP", "-a", "-p", str(pid), "-FpfatDi", "--"] + list(paths)
    try:
        if _run is not None:
            code, out, err = _run(cmd, dict(ENV), LSOF_TIMEOUT)
        else:
            r = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=dict(ENV), cwd="/",
                               timeout=LSOF_TIMEOUT, close_fds=True)
            code, out, err = r.returncode, r.stdout, r.stderr
    except Exception:
        return None
    if err or code != 0 or type(out) is not bytes or len(out) > LSOF_MAX:
        return None
    return out


_REC = re.compile(rb"f(0|[1-9][0-9]*)\na([ru])\ntREG\nD0x([0-9a-f]{1,16})\ni([1-9][0-9]{0,19})\n")


def opened_ok(out, pid, expected):
    """True only if `out` is exactly one lsof process record for pid with one
    REG record per expected (dev, ino) and that entry's access letter.
    `expected` maps (dev, ino) -> "r" or "u" and must have four entries."""
    if type(out) is not bytes or len(expected) != 4:
        return False
    head = b"p%d\n" % pid
    if not out.startswith(head):
        return False
    body = out[len(head):]
    seen = {}
    descriptors = set()
    pos = 0
    while pos < len(body):
        m = _REC.match(body, pos)
        if m is None:
            return False
        key = (int(m[3], 16), int(m[4]))
        if key in seen or m[1] in descriptors:
            return False
        descriptors.add(m[1])
        seen[key] = m[2].decode("ascii")
        pos = m.end()
    return seen == dict(expected)
