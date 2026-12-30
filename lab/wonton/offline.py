"""Offline OpenWonton seeded-retirement rehearsal (lab only, import only).

``rehearse`` snapshots an independent finite allocation plan, drives serial
injected CAS=0 creates, durably retains every positive receipt, and hands the
derived seed manifest to an injected ``compare`` callback. The trusted
``retire`` callback it returns is expected to run the existing
``verify-backend --backend=wonton --retire-seeded-checkpoint`` in an isolated
fixture. This module performs no network or subprocess access, no resume, no
retry and claims no writer drain or authority. Every failure raises
``Refused`` with a fixed opaque message and no callback data.
"""

import json
import os
import re
import stat

__all__ = ["Refused", "rehearse"]

EPOCH_KEY = "meta/epoch"
PREFIX = "drbd-csi/"
MAX_KEYS = 16
U64_MAX = (1 << 64) - 1
PLAN_FILE = "000-plan.json"

_NAMESPACE = re.compile(r"probe-[0-9a-f]{16}\Z")
_EPOCH = re.compile(r"[0-9a-f]{32}\Z")
_MINOR = re.compile(r"slots/minor/([1-9][0-9]{0,4})\Z")
_VOLUME = re.compile(r"volumes/[a-z0-9]{1,24}\Z")
_HEX = re.compile(r"(?:[0-9a-f]{2})*\Z")
_REPLY_KEYS = frozenset({"Namespace", "Path", "CreateIndex", "ModifyIndex", "Items"})


class Refused(Exception):
    """Fixed opaque refusal."""

    def __init__(self):
        super().__init__("refused")


def _refuse():
    raise Refused() from None


def _u64(v):
    return type(v) is int and 0 < v <= U64_MAX


def _str(v):
    return type(v) is str


def _valid_key(k):
    if not _str(k):
        return False
    m = _MINOR.match(k)
    if m:
        return int(m.group(1)) <= 65535
    return bool(_VOLUME.match(k))


def _encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _receipt_name(i):
    return "%03d-receipt.json" % i


def _check_root(root):
    try:
        st = os.lstat(root)
        if not stat.S_ISDIR(st.st_mode):
            _refuse()
        if stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.geteuid():
            _refuse()
        if os.listdir(root):
            _refuse()
    except Refused:
        raise
    except Exception:
        _refuse()


def _fsync_dir(root):
    fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _persist(root, name, data):
    """Exclusive 0600 create, full write, fsync file then directory."""
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(os.path.join(root, name), flags, 0o600)
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    _refuse()
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir(root)
    except Refused:
        raise
    except Exception:
        _refuse()


def _read(root, name, expected):
    try:
        fd = os.open(os.path.join(root, name), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600:
                _refuse()
            if st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_size != len(expected):
                _refuse()
            chunks = []
            left = len(expected) + 1
            while left:
                b = os.read(fd, left)
                left -= len(b)
                if not b:
                    break
                chunks.append(b)
            if b"".join(chunks) != expected:
                _refuse()
        finally:
            os.close(fd)
    except Refused:
        raise
    except Exception:
        _refuse()


def _check_reply(reply, namespace, key, record_hex, last):
    if type(reply) is not dict or frozenset(reply) != _REPLY_KEYS:
        _refuse()
    items = reply["Items"]
    if type(items) is not dict or list(items) != ["record"]:
        _refuse()
    created, modified = reply["CreateIndex"], reply["ModifyIndex"]
    if (
        reply["Namespace"] != namespace
        or not _str(reply["Namespace"])
        or reply["Path"] != PREFIX + key
        or not _str(reply["Path"])
        or not _u64(created)
        or not _u64(modified)
        or created != modified
        or created <= last
        or not _str(items["record"])
        or items["record"] != record_hex
    ):
        _refuse()
    return created


def _check_slot(pin):
    if type(pin) is not dict or frozenset(pin) != {"key", "created", "modified", "record"}:
        _refuse()
    if not (_str(pin["key"]) and _u64(pin["created"]) and _u64(pin["modified"])):
        _refuse()
    if pin["modified"] < pin["created"] or not _str(pin["record"]) or len(pin["record"]) > 16384 or not _HEX.match(pin["record"]):
        _refuse()


def _check_manifest(m, seeds):
    if type(m) is not dict or frozenset(m) != {"generation", "epoch_index", "slots"}:
        _refuse()
    gen = m["generation"]
    if type(gen) is not dict or frozenset(gen) != {"namespace", "epoch"}:
        _refuse()
    if gen != seeds["generation"] or not _str(gen["namespace"]) or not _str(gen["epoch"]):
        _refuse()
    if not _u64(m["epoch_index"]) or m["epoch_index"] != seeds["epoch_index"]:
        _refuse()
    slots = m["slots"]
    if type(slots) is not list or len(slots) != len(seeds["slots"]):
        _refuse()
    for pin, seed in zip(slots, seeds["slots"]):
        _check_slot(pin)
        if pin["key"] != seed["key"] or pin["created"] != seed["created"]:
            _refuse()


def rehearse(root, namespace, epoch, keys, create, compare):
    """Run one offline rehearsal. Returns None on exact retire success."""
    # Immutable inputs.
    if not (_str(root) and _str(namespace) and _str(epoch)):
        _refuse()
    if not _NAMESPACE.match(namespace) or not _EPOCH.match(epoch) or epoch == "0" * 32:
        _refuse()
    if type(keys) is not tuple or not 1 <= len(keys) <= MAX_KEYS:
        _refuse()
    if not all(_valid_key(k) for k in keys) or len(set(keys)) != len(keys):
        _refuse()
    if not callable(create) or not callable(compare):
        _refuse()
    _check_root(root)

    # Snapshot and persist the plan before any callback.
    plan = {"namespace": namespace, "epoch": epoch, "keys": list(keys)}
    written = [(PLAN_FILE, _encode(plan))]
    _persist(root, *written[0])

    # Serial creates; each positive receipt is durable before the next call.
    order = [(EPOCH_KEY, epoch)] + [(k, "") for k in keys]
    last = 0
    for i, (key, record_hex) in enumerate(order, start=1):
        try:
            reply = create(key, record_hex)
        except Exception:
            _refuse()
        last = _check_reply(reply, namespace, key, record_hex, last)
        entry = (_receipt_name(i), _encode(reply))
        _persist(root, *entry)
        written.append(entry)

    # Seed manifest from durable evidence only.
    for name, data in written:
        _read(root, name, data)
    durable = [json.loads(data) for _, data in written[1:]]
    seeds = {
        "generation": {"namespace": namespace, "epoch": epoch},
        "epoch_index": durable[0]["CreateIndex"],
        "slots": [
            {"key": k, "created": r["CreateIndex"], "modified": r["ModifyIndex"], "record": ""}
            for k, r in zip(keys, durable[1:])
        ],
    }
    seeds_bytes = _encode(seeds)

    try:
        result = compare(json.loads(seeds_bytes))
    except Exception:
        _refuse()
    if type(result) is not tuple or len(result) != 3:
        _refuse()
    provider_seeds, current, retire = result
    if not callable(retire):
        _refuse()

    # Re-read every immutable file and compare against original memory.
    try:
        names = sorted(os.listdir(root))
    except Exception:
        _refuse()
    if names != sorted(n for n, _ in written):
        _refuse()
    for name, data in written:
        _read(root, name, data)
    if _encode(seeds) != seeds_bytes:
        _refuse()

    # Exact provider seeds and current coverage of the full plan.
    _check_manifest(provider_seeds, seeds)
    try:
        if _encode(provider_seeds) != seeds_bytes:
            _refuse()
    except Refused:
        raise
    except Exception:
        _refuse()
    _check_manifest(current, seeds)

    try:
        ok = retire(provider_seeds, current)
    except Exception:
        _refuse()
    if ok is not True:
        _refuse()
