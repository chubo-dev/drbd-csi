"""Issue 12 host-side, import-only rendering of both guest boot payloads (inert).

Called from inside initial_pair_seed.stage's build(seeds) callback, before
any disk construction, render_pair prepares BOTH sides: each bundle carries
the original immutable plan line, the exact initial_provision_guest.py
source and the guest_inventory binary, plus their three expected SHA256
digests. The script and binary digests must equal a caller-supplied,
independently pinned tuple; nothing here derives a pin from the bytes it
is checking.

Prerequisites NOT provided here (open for the trusted launcher): the
launcher owns the pins, and must transmit each bundle through an isolated
read-only seed (never SSH command text), together with separately pinned
digests for the guest-side initial_pair_boot module and the observer.
"""

import hashlib
import hmac
import re

import initial_pair_seed as S
import initial_qmp

_Stop = initial_qmp._Stop
_HEX = re.compile(r"[0-9a-f]{64}\Z")
SCRIPT_MAX = 1 << 20
BINARY_MAX = 64 << 20


def _blob(data, limit):
    if not (type(data) is bytes and 0 < len(data) <= limit):
        raise _Stop("payload-bytes")
    return data


def _match(data, pin):
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), pin):
        raise _Stop("payload-digest")


def render_pair(run, pairs, seeds, script, binary, pins, guard):
    """Return two ordered bundles (plan, script, binary, (dplan, dscript, dbinary))."""
    if not callable(guard):
        raise _Stop("payload-config")
    S._check(run, pairs)
    want = S.lines(run, pairs)
    if not (type(seeds) is tuple and len(seeds) == 2
            and all(type(s) is bytes for s in seeds) and seeds == want):
        raise _Stop("payload-seeds")
    if not (type(pins) is tuple and len(pins) == 2
            and all(type(p) is str and _HEX.match(p) for p in pins)):
        raise _Stop("payload-pins")
    script = _blob(script, SCRIPT_MAX)
    binary = _blob(binary, BINARY_MAX)
    guard()
    _match(script, pins[0])
    _match(binary, pins[1])
    guard()
    out = []
    for i in range(2):
        guard()
        plan = bytes(seeds[i])
        if plan != want[i]:
            raise _Stop("payload-seeds")
        out.append((plan, script, binary,
                    (hashlib.sha256(plan).hexdigest(), pins[0], pins[1])))
        guard()
    return tuple(out)
