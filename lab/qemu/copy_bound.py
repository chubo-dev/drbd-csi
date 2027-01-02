"""Disabled, import-only #10 forced-command route bound to the guest's own
independent #12 initial-pins and its live hostname and boot.

`route` replaces the manually supplied expected tuple of copy_guest.route:
it reads the fixed, independently provisioned observer pins (PINS) with
initial_observer._read_pins/_parse, derives
(run, node, hosts, bound[node][6], *bound[node][3:6]) from them, requires the
exact current hostname and boot id, and passes a guard that rereads the
original, unmodified observer pins and live identity and requires the whole
pinned agreement (including the REMOTE side and both old boots, via the
pair's final plan word plus LF equal to the observer plan) after the
blocking stdin read, after install readback and immediately before each
dispatch, including the monitor. Observer pins and command input stay
distinct. The private command file also commits to the complete initial-pins
record on installation. This detects a changed executable digest RECORD
or device numbers in the observer pins across separate calls, even if the
agreement text still matches. It never hashes the actual executable: an
immutable, externally verified executable is a prerequisite. It cannot
detect replacement of both files together.

This is the only trusted observer-derived forced-command entry.
copy_guest.dispatch_pinned is legacy inert test support and refuses
observer-prefixed pin files.

Trusted external prerequisites: the preverified private immutable guest
directory under a trusted parent, the immutable verified pinned executable,
and the original observer pin delivery. No real exec, main, storage,
network or retry.
"""

import copy_guest as cg
import initial_observer as io
import initial_probe as ip

PINS = io.PINS


def _live(node, hosts, boot, hostname, boot_id):
    h, b = hostname(), boot_id()
    return type(h) is str and type(b) is str and h == hosts[node] and b == boot


def route(directory, original, stream, execute, *, hostname=ip._hostname,
          boot_id=ip._boot_id):
    """Forced-command receiver for install and both pinned read-only calls.
    Any failure raises a fixed unchained copy_guest.GuestRefused with no
    execute or ack."""
    ok = False
    try:
        if callable(hostname) and callable(boot_id):
            raw = io._read_pins(PINS)
            node, opins = io._parse(raw)
            run, hosts, plan, bound, _rdevs, _digest = opins
            boot = bound[node][6]
            expected = (run, node, tuple(hosts), boot) + tuple(bound[node][3:6])

            def guard(pins):
                again = io._read_pins(PINS)
                if again != raw or io._parse(again) != (node, opins):
                    return False
                if not _live(node, hosts, boot, hostname, boot_id):
                    return False
                if type(pins) is not tuple or len(pins) != 2:
                    return False
                pair = cg._words(pins[1])
                if pair is None or pair[-1] + "\n" != plan:
                    return False
                return cg._bound(pins, expected) is True

            if _live(node, hosts, boot, hostname, boot_id):
                out = cg.route(directory, original, stream, expected, execute,
                               guard=guard, observer=raw)
                ok = True
    except Exception:
        ok = False
    if not ok:
        cg._refuse()
    return out
