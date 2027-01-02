"""Issue 12 NoCloud seed staging for both trusted entries (disabled, inert).

stage() wraps initial_pair_loader.stage with script as BOTH provision and
observer (pins[0] must equal pins[3]). For each side, in order, it renders
immutable meta-data and user-data bytes. user-data is "#cloud-config\\n"
followed by one JSON object whose only key is write_files, carrying exactly
one entry: /root/initial-entry, root:root, 0500, b64 content of the trusted
loader wrapper. There is no runcmd, bootcmd, key or other autoexecution, and
no wrapper is written into the payload directory.

build(i, media, meta, user) is a TRUSTED TEST BUILDER ONLY. It returns
(image, readback): immutable ISO bytes and an independent dict of exact
regular file path -> bytes extracted FROM that image. A future real ISO
reader must independently parse the exact image bytes and reject aliases,
duplicates and links. Nothing is launched until the final cloud config,
including prerequisites and the sole endpoint, has been reviewed.

Both sides must verify before accept(((image, sha256hex), ...)) is called
once. Any failure stops with an opaque _Stop; there is no retry or fallback.
"""

import base64
import hashlib
import hmac
import json
import os
import stat

import initial_pair_loader as L
import initial_pair_media as M
import initial_qmp

_Stop = initial_qmp._Stop
ENTRY = "/root/initial-entry"
ISO_MAX = 64 << 20
HEADER = b"#cloud-config\n"
PREFIX = "initial/"


def meta_data(run, i):
    doc = {"instance-id": "drbd-initial-%s-side%d" % (run, i),
           "local-hostname": "initial-side%d" % i}
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def user_data(wrapper):
    if not (type(wrapper) is bytes and wrapper):
        raise _Stop("nocloud-wrapper")
    doc = {"write_files": [{
        "path": ENTRY,
        "owner": "root:root",
        "permissions": "0500",
        "encoding": "b64",
        "content": base64.b64encode(wrapper).decode("ascii"),
    }]}
    return HEADER + json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def _originals(media, expected, guard):
    out = {}
    for name, limit, want in zip(M.NAMES, M.LIMITS, expected):
        data = _read(media, name, limit, guard)
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), want):
            raise _Stop("nocloud-media")
        out[PREFIX + name] = data
    return out


def _read(media, name, limit, guard):
    """Bounded read of one private staged file (owner, 0600, nlink 1, no FIFO)."""
    guard()
    try:
        fd = os.open(os.path.join(media, name),
                     os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | M._CLO)
    except OSError:
        raise _Stop("nocloud-media") from None
    try:
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600
                and 0 < st.st_size <= limit):
            raise _Stop("nocloud-media")
        parts, n = [], 0
        while True:
            guard()
            chunk = os.read(fd, min(M.CHUNK, limit + 1 - n))
            if not chunk:
                break
            n += len(chunk)
            parts.append(chunk)
            if n > limit:
                raise _Stop("nocloud-media")
        data = b"".join(parts)
        if len(data) != st.st_size:
            raise _Stop("nocloud-media")
    except OSError:
        raise _Stop("nocloud-media") from None
    finally:
        os.close(fd)
    if not 0 < len(data) <= limit:
        raise _Stop("nocloud-media")
    return data


def _verify(result, meta, user, originals, expected):
    if not (type(result) is tuple and len(result) == 2):
        raise _Stop("nocloud-image")
    image, readback = result
    if not (type(image) is bytes and 0 < len(image) <= ISO_MAX):
        raise _Stop("nocloud-image")
    digest = hashlib.sha256(image).hexdigest()
    want = dict(originals)
    want["meta-data"] = meta
    want["user-data"] = user
    if not (type(readback) is dict and all(type(k) is str for k in readback)
            and sorted(readback) == sorted(want)):
        raise _Stop("nocloud-readback")
    for key, data in want.items():
        got = readback[key]
        if not (type(got) is bytes and hmac.compare_digest(got, data)):
            raise _Stop("nocloud-readback")
    for name, limit, pin in zip(M.NAMES, M.LIMITS, expected):
        got = readback[PREFIX + name]
        if not (0 < len(got) <= limit
                and hmac.compare_digest(hashlib.sha256(got).hexdigest(), pin)):
            raise _Stop("nocloud-readback")
    if not hmac.compare_digest(hashlib.sha256(image).hexdigest(), digest):
        raise _Stop("nocloud-image")
    return image, digest


def stage(parent, run, pairs, script, binary, boot, pins, guard, build, accept):
    """Stage, seed and verify both sides; accept once after both verify."""
    def seed(i, wrapper):
        return meta_data(run, i), user_data(wrapper), None
    return _stage(parent, run, pairs, script, binary, boot, pins, guard, build,
                  accept, seed)


def stage_boot(parent, run, pairs, script, binary, boot, pins, keys, prereq,
               guard, build, accept):
    """Opt-in inert paired boot staging (issue 12; nothing is launched).

    keys: two distinct strict Ed25519 PUBLIC key lines, one per side.
    prereq(i, hostname) -> (module_pkg, kernel_release): explicit trusted
    prerequisite configuration; any failure is terminal before that side's
    build. Meta-data hostname is pairs[i][0]. Read-back meta/user-data are
    independently parsed and checked before accept.
    """
    import initial_pair_boot_config as B
    if not (callable(prereq) and type(keys) is tuple and len(keys) == 2):
        raise _Stop("nocloud-config")
    keys = tuple(B.public_key(k) for k in keys)
    if keys[0] == keys[1]:
        raise _Stop("boot-key")
    if not (type(pairs) is tuple and len(pairs) == 2
            and all(type(p) is tuple and len(p) >= 1 for p in pairs)):
        raise _Stop("boot-hostname")
    hosts = tuple(B.hostname(p[0]) for p in pairs)
    if hosts[0] == hosts[1]:
        raise _Stop("boot-hostname")

    def seed(i, wrapper):
        try:
            config = prereq(i, hosts[i])
        except _Stop:
            raise
        except Exception:
            raise _Stop("boot-prereq") from None
        config = B.prerequisite(config)
        meta = B.meta_data(run, i, hosts[i])
        user = B.render_user(wrapper, keys[i], config)

        def check(readback):
            B.check_meta(readback["meta-data"], run, i, hosts[i])
            B.check_user(readback["user-data"], wrapper, keys[i], config)
        return meta, user, check
    return _stage(parent, run, pairs, script, binary, boot, pins, guard, build,
                  accept, seed)


def _stage(parent, run, pairs, script, binary, boot, pins, guard, build, accept, seed):
    if not (callable(guard) and callable(build) and callable(accept)):
        raise _Stop("nocloud-config")
    if not (type(pins) is tuple and len(pins) == 4 and pins[0] == pins[3]):
        raise _Stop("nocloud-pins")

    def inner(plan):
        guard()
        if not (type(plan) is tuple and len(plan) == 2):
            raise _Stop("nocloud-plan")
        released = []
        for i, (media, expected, wrapper) in enumerate(plan):
            guard()
            if not (type(expected) is tuple and expected[1:] == pins
                    and media == os.path.join(parent, "side%d" % i, "media")
                    and wrapper == L.render(boot, expected)):
                raise _Stop("nocloud-plan")
            originals = _originals(media, expected, guard)
            meta, user, check = seed(i, wrapper)
            guard()
            try:
                result = build(i, media, meta, user)
            except _Stop:
                raise
            except Exception:
                raise _Stop("nocloud-build") from None
            guard()
            verified = _verify(result, meta, user, originals, expected)
            if check is not None:
                check(result[1])
            released.append(verified)
            guard()
        if len(released) != 2:
            raise _Stop("nocloud-plan")
        guard()
        try:
            out = accept(tuple(released))
        except _Stop:
            raise
        except Exception:
            raise _Stop("nocloud-accept") from None
        guard()
        return out

    return L.stage(parent, run, pairs, script, binary, boot, script, pins, guard, inner)
