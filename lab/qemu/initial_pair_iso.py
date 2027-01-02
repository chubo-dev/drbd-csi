"""Issue 12 real, inert NoCloud ISO build and independent readback (no launch).

stage() wraps initial_pair_nocloud.stage with a real builder. For each side
it reads the staged media files (bounded, private, regular), packs exactly
meta-data, user-data, initial/ and initial/<M.NAMES> into a bounded
in-memory ustar archive and feeds it to the trusted macOS /usr/bin/bsdtar:

    bsdtar --format iso9660 --options iso9660:volume-id=cidata,iso9660:!joliet -cf - @-

with fixed argv and env, no shell. The resulting immutable bytes must carry
an ISO9660 primary volume descriptor with the padded CIDATA volume id and
no supplementary (Joliet) descriptor. They are then independently read back
with "bsdtar --format ustar -cf - @-" (nothing extracted to disk) and the
uncompressed ustar stream is validated strictly before the readback dict
is built: fixed paths and types, canonical "./" and "initial/" directories, no
duplicates, aliases, links, extensions or out-of-bound sizes, and no
malformed or truncated archive. initial_pair_nocloud._verify then compares
exact bytes. Tools are time- and output-bounded, killed and reaped on any
failure, guarded across phases and never retried. Failures are opaque _Stop.
No storage, SSH or guest authority; nothing here launches anything.
"""

import os
import select
import stat
import subprocess
import tempfile
import time

import initial_pair_media as M
import initial_pair_nocloud as N
import initial_qmp

_Stop = initial_qmp._Stop
TOOL = "/usr/bin/bsdtar"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
BUILD = (TOOL, "--format", "iso9660",
         "--options", "iso9660:volume-id=cidata,iso9660:!joliet", "-cf", "-", "@-")
READ = (TOOL, "--format", "ustar", "-cf", "-", "@-")
TIMEOUT = 60.0
POLL = 0.02
BLOCK = 512
SECTOR = 2048
DIR = "initial/"
META_MAX = 4096
USER_MAX = 4 << 20
FILES = (("meta-data", META_MAX), ("user-data", USER_MAX)) + tuple(
    (N.PREFIX + n, lim) for n, lim in zip(M.NAMES, M.LIMITS))
LIMIT = dict(FILES)
TAR_MAX = sum(lim + 2 * BLOCK for _, lim in FILES) + 64 * BLOCK
VOLUME_ID = b"CIDATA".ljust(32, b" ")


def _trusted_tool():
    try:
        st = os.lstat(TOOL)
    except OSError:
        raise _Stop("iso-tool") from None
    if not (stat.S_ISREG(st.st_mode) and st.st_uid == 0
            and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
        raise _Stop("iso-tool")


def _octal(value, width):
    return ("%0*o" % (width - 1, value)).encode("ascii") + b"\0"


def _header(name, size, kind, mode):
    raw = name.encode("ascii")
    if not (0 < len(raw) < 100):
        raise _Stop("iso-input")
    h = bytearray(BLOCK)
    h[0:len(raw)] = raw
    h[100:108] = _octal(mode, 8)
    h[108:116] = _octal(0, 8)
    h[116:124] = _octal(0, 8)
    h[124:136] = _octal(size, 12)
    h[136:148] = _octal(0, 12)
    h[148:156] = b" " * 8
    h[156:157] = kind
    h[257:263] = b"ustar\0"
    h[263:265] = b"00"
    h[148:156] = ("%06o" % sum(h)).encode("ascii") + b"\0 "
    return bytes(h)


def pack(files):
    """Bounded ustar archive of exactly the fixed NoCloud layout."""
    if not (type(files) is dict and sorted(files) == sorted(LIMIT)):
        raise _Stop("iso-input")
    out = []
    order = [n for n, _ in FILES[:2]] + [DIR] + [n for n, _ in FILES[2:]]
    for name in order:
        if name == DIR:
            out.append(_header(DIR, 0, b"5", 0o755))
            continue
        data = files[name]
        if not (type(data) is bytes and 0 < len(data) <= LIMIT[name]):
            raise _Stop("iso-input")
        out.append(_header(name, len(data), b"0", 0o444))
        out.append(data + b"\0" * (-len(data) % BLOCK))
    out.append(b"\0" * (2 * BLOCK))
    blob = b"".join(out)
    if len(blob) > TAR_MAX:
        raise _Stop("iso-input")
    return blob


def _field(h, lo, hi):
    raw = h[lo:hi]
    end = raw.find(b"\0")
    if end >= 0:
        if raw[end:].strip(b"\0"):
            raise _Stop("iso-readback")
        raw = raw[:end]
    return raw


def _number(h, lo, hi):
    raw = h[lo:hi].rstrip(b"\0 ").lstrip(b" ")
    if not raw or raw.strip(b"01234567"):
        raise _Stop("iso-readback")
    return int(raw, 8)


def parse(blob):
    """Strictly validate an uncompressed ustar readback; return path -> bytes."""
    if not (type(blob) is bytes and 0 < len(blob) <= TAR_MAX
            and len(blob) % BLOCK == 0):
        raise _Stop("iso-readback")
    out, seen, pos = {}, set(), 0
    while True:
        if pos + BLOCK > len(blob):
            raise _Stop("iso-readback")
        h = blob[pos:pos + BLOCK]
        if h == b"\0" * BLOCK:
            if blob[pos:pos + 2 * BLOCK] != b"\0" * (2 * BLOCK) or blob[pos:].strip(b"\0"):
                raise _Stop("iso-readback")
            break
        if h[257:263] != b"ustar\0" or h[263:265] != b"00":
            raise _Stop("iso-readback")
        if _number(h, 148, 156) != sum(h[:148]) + 256 + sum(h[156:]):
            raise _Stop("iso-readback")
        if _field(h, 157, 257) or _field(h, 345, 500):
            raise _Stop("iso-readback")  # link target or prefix
        try:
            name = _field(h, 0, 100).decode("ascii")
        except UnicodeDecodeError:
            raise _Stop("iso-readback") from None
        kind = h[156:157]
        size = _number(h, 124, 136)
        pos += BLOCK
        if name in seen:
            raise _Stop("iso-readback")
        seen.add(name)
        if name in ("./", DIR):
            # bsdtar emits the ISO root as the first directory entry.
            if name == "./" and pos != BLOCK:
                raise _Stop("iso-readback")
            if not (kind == b"5" and size == 0):
                raise _Stop("iso-readback")
            continue
        if not (kind in (b"0", b"\0") and name in LIMIT and 0 < size <= LIMIT[name]):
            raise _Stop("iso-readback")
        end = pos + size
        padded = end + (-size % BLOCK)
        if padded > len(blob) or blob[end:padded].strip(b"\0"):
            raise _Stop("iso-readback")
        out[name] = blob[pos:end]
        pos = padded
    if seen != set(LIMIT) | {"./", DIR}:
        raise _Stop("iso-readback")
    return out


def check_image(image):
    """Require ISO9660 PVD with padded CIDATA volume id and no Joliet SVD."""
    if not (type(image) is bytes and 18 * SECTOR <= len(image) <= N.ISO_MAX
            and len(image) % SECTOR == 0):
        raise _Stop("iso-image")
    pvd = False
    for k in range(16, 48):
        d = image[k * SECTOR:(k + 1) * SECTOR]
        if len(d) != SECTOR or d[1:6] != b"CD001" or d[6] != 1:
            raise _Stop("iso-image")
        if d[0] == 255:
            break
        if d[0] == 1 and k == 16:
            if d[40:72] != VOLUME_ID:
                raise _Stop("iso-image")
            pvd = True
        else:  # no boot, supplementary (Joliet) or duplicate descriptors
            raise _Stop("iso-image")
    else:
        raise _Stop("iso-image")
    if not pvd:
        raise _Stop("iso-image")


def _run(argv, data, limit, guard, timeout=TIMEOUT):
    """Run the trusted non-forking tool with bounded stdout and no extraction."""
    guard()
    with tempfile.TemporaryFile() as fin:
        fin.write(data)
        fin.flush()
        fin.seek(0)
        guard()
        deadline = time.monotonic() + timeout
        try:
            proc = subprocess.Popen(argv, stdin=fin, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env=dict(ENV),
                                    cwd="/", close_fds=True, shell=False)
        except OSError:
            raise _Stop("iso-tool") from None
        try:
            out = bytearray()
            eof = False
            while True:
                guard()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _Stop("iso-tool")
                if eof:
                    if proc.poll() is not None:
                        break
                    time.sleep(min(POLL, remaining))
                    continue
                if select.select([proc.stdout], [], [], min(POLL, remaining))[0]:
                    chunk = os.read(proc.stdout.fileno(), min(M.CHUNK, limit + 1 - len(out)))
                    eof = not chunk
                    out.extend(chunk)
                    if len(out) > limit:
                        raise _Stop("iso-tool")
            if proc.returncode != 0 or not out:
                raise _Stop("iso-tool")
            return bytes(out)
        finally:
            proc.stdout.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()


def builder(guard):
    """Real, inert builder: (i, media, meta, user) -> (image, readback)."""
    def build(i, media, meta, user):
        files = {"meta-data": meta, "user-data": user}
        for name, limit in zip(M.NAMES, M.LIMITS):
            files[N.PREFIX + name] = N._read(media, name, limit, guard)
        blob = pack(files)
        _trusted_tool()
        image = _run(BUILD, blob, N.ISO_MAX, guard)
        check_image(image)
        guard()
        readback = parse(_run(READ, image, TAR_MAX, guard))
        return image, readback
    return build


def stage(parent, run, pairs, script, binary, boot, pins, guard, accept):
    """Build and verify both real NoCloud ISOs; accept once after both verify."""
    if not (callable(guard) and callable(accept)):
        raise _Stop("iso-config")
    return N.stage(parent, run, pairs, script, binary, boot, pins, guard,
                   builder(guard), accept)


def stage_boot(parent, run, pairs, script, binary, boot, pins, keys, prereq, guard, accept):
    """Opt-in inert paired boot ISOs; accept once after both independently verify."""
    if not (callable(guard) and callable(accept)):
        raise _Stop("iso-config")
    return N.stage_boot(parent, run, pairs, script, binary, boot, pins, keys, prereq,
                        guard, builder(guard), accept)
