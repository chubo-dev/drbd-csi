#!/usr/bin/env python3
"""Offline bilateral sampled budget comparison for issue #10 (lab only).

Usage: copy_usage.py LEFT < bundle, where LEFT is the externally pinned left
guest name (csi + 1..16 ASCII digits). Every sample on both peers must name
exactly LEFT; it is never inferred from input and never echoed.

Reads bounded stdin: exactly two blocks, source (peer=1) then target
(peer=0). Each block is 3..60 `guest_inventory monitor-copy` sample lines,
its single `usage ...` summary line, then one independently obtained detached
`check-allocation` line (`mapped_bytes=N budget_bytes=B`). No paths, no
subprocesses, no storage, no authorization.

This is a conservative comparison on an idle unchanged pool, not proof of no
writes, of continuous peaks, of peer clock alignment, or of any minimum
target density. The caller owns exit status, custody, binding and the order of
all probes. Any violation prints one fixed error and exits nonzero; no input
is echoed and no partial result is printed.
"""

import re
import sys

MAX_INPUT = 128 * 1024
MIN_SAMPLES = 3
MAX_SAMPLES = 60
EFFECTIVE = 262_056
LEFT_RE = re.compile(r"csi[0-9]{1,16}", re.ASCII)
DATA_ALIGN = 64 * 1024
META_ALIGN = 4 * 1024
BUDGET = 128 * 1024 * 1024
META_GROWTH = 1024 * 1024
META_ABS = 4 * 1024 * 1024
META_TOTAL = 8 * 1024 * 1024
MIB = 1024 * 1024
DATA_CHARGE = 128 * MIB
DATA_RESERVE = 64 * MIB
META_CHARGE = 1 * MIB
META_RESERVE = 3 * MIB
U64_MAX = (1 << 64) - 1
ERROR = "copy usage comparison refused"

N = r"(0|[1-9][0-9]{0,19})"
SAMPLE_RE = re.compile(
    r"sample " + N + r" data_total=" + N + r" data_used=" + N
    + r" meta_total=" + N + r" meta_used=" + N + r" Held"
    r" kernel_data_before=" + N + r" kernel_meta_before=" + N
    + r" kernel_data_after=" + N + r" kernel_meta_after=" + N
    + r" copy ([!-~]+) peer=([01])"
    r" phase=(Joined|SyncSource|SyncTarget|Established) quorum=(true|false)"
    r" effective_sectors=" + N + r" sent_sectors=" + N
    + r" received_sectors=" + N + r" out_of_sync_sectors=" + N
)
SUMMARY_RE = re.compile(
    r"usage reads=" + N + r" data_first=" + N + r" data_peak=" + N
    + r" data_last=" + N + r" meta_first=" + N + r" meta_peak=" + N
    + r" meta_last=" + N + r" copy_window_first=" + N
    + r" copy_window_last=" + N + r" window_data_first=" + N
    + r" window_data_peak=" + N + r" window_data_last=" + N
    + r" window_meta_first=" + N + r" window_meta_peak=" + N
    + r" window_meta_last=" + N
)
DETACHED_RE = re.compile(r"mapped_bytes=" + N + r" budget_bytes=" + N)


class Refused(Exception):
    pass


def need(cond):
    if not cond:
        raise Refused()


def nums(m, groups):
    out = []
    for g in groups:
        v = int(m.group(g))
        need(v <= U64_MAX)
        out.append(v)
    return out


def valid_left(left):
    return isinstance(left, str) and LEFT_RE.fullmatch(left) is not None


def parse_sample(line, left):
    need(valid_left(left))
    m = SAMPLE_RE.fullmatch(line)
    need(m is not None)
    need(m.group(10) == left)
    v = nums(m, range(1, 10))
    e, s, r, o = nums(m, range(14, 18))
    return {
        "i": v[0], "dt": v[1], "du": v[2], "mt": v[3], "mu": v[4],
        "kb": (v[5], v[6]), "ka": (v[7], v[8]),
        "peer": int(m.group(11)), "phase": m.group(12),
        "quorum": m.group(13) == "true",
        "eff": e, "sent": s, "recv": r, "oos": o,
    }


def check_copy(prev, p, peer):
    """Mirror of the producer's per-point copy checks."""
    need(p["peer"] == peer)
    d, rev = (p["sent"], p["recv"]) if peer == 1 else (p["recv"], p["sent"])
    active = "SyncSource" if peer == 1 else "SyncTarget"
    ph = p["phase"]
    need(p["eff"] == EFFECTIVE and p["oos"] <= p["eff"] and d <= p["eff"])
    need(rev == 0)
    if ph == "Joined":
        need(d == 0 and p["oos"] == p["eff"])
    elif ph == "Established":
        need(p["quorum"] and p["oos"] == 0 and d == p["eff"])
    else:
        need(ph == active)
    if prev is None:
        need(ph == "Joined")
        return
    qd = prev["sent"] if peer == 1 else prev["recv"]
    q = prev["phase"]
    need(q == ph or (q == "Joined" and ph == active)
         or (q == active and ph == "Established"))
    need(p["oos"] <= prev["oos"] and d >= qd)


def held_fits(dt, du, mt, mu):
    """One reading's free space covers one charge plus reserves (create.rs
    POLICY: 128 MiB + 64 MiB data, 1 MiB + 3 MiB metadata)."""
    return (du <= dt and mu <= mt
            and dt - du >= DATA_CHARGE + DATA_RESERVE
            and mt - mu >= META_CHARGE + META_RESERVE)


def sample_geom(p):
    """Geometry fixed by a side's first sample."""
    geom = (p["dt"], p["mt"])
    need(geom[1] == META_TOTAL)
    need(geom[0] > 0 and geom[0] % DATA_ALIGN == 0)
    return geom


def check_sample(prev, p, idx, peer, geom):
    """Per-sample checks shared by final validation and the live baseline
    notice: exact index, geometry, Held, alignment, absolute budget and
    copy transfer semantics against `prev` (None for the first sample)."""
    need(p["i"] == idx)
    need((p["dt"], p["mt"]) == geom)
    need(p["du"] <= p["dt"] and p["mu"] <= p["mt"])
    # Held: the LVM pair and each kernel read must each independently
    # leave room for the one fixed charge plus policy reserves (equality
    # passes). Used counters are never compared with each other.
    need(held_fits(p["dt"], p["du"], p["mt"], p["mu"]))
    for k in (p["kb"], p["ka"]):
        need(k[0] % DATA_ALIGN == 0 and k[1] % META_ALIGN == 0)
        need(k[0] <= p["dt"] and k[1] <= p["mt"])
        need(held_fits(p["dt"], k[0], p["mt"], k[1]))
        # Absolute budget per read; implied by the final peak checks too.
        need(k[0] <= BUDGET and k[1] <= META_ABS)
    check_copy(prev, p, peer)


def validate_monitor(lines, peer, left):
    """Validate one side's sample lines plus its `usage` line (no mapping).

    Returns the recomputed summary values; the detached mapping is checked
    separately by `check_detached` and is never synthesized here.
    """
    need(MIN_SAMPLES + 1 <= len(lines) <= MAX_SAMPLES + 1)
    samples = [parse_sample(x, left) for x in lines[:-1]]
    n = len(samples)
    geom = sample_geom(samples[0])
    prev = None
    for idx, p in enumerate(samples, 1):
        check_sample(prev, p, idx, peer, geom)
        prev = p

    phases = [p["phase"] for p in samples]
    first = max(i for i, ph in enumerate(phases) if ph == "Joined") \
        if "Joined" in phases else None
    need(first is not None and "Established" in phases)
    last = phases.index("Established")
    need(last >= first + 2)

    reads = [k for p in samples for k in (p["kb"], p["ka"])]
    win = [k for p in samples[first:last + 1] for k in (p["kb"], p["ka"])]
    expect = [
        2 * n,
        reads[0][0], max(k[0] for k in reads), reads[-1][0],
        reads[0][1], max(k[1] for k in reads), reads[-1][1],
        first + 1, last + 1,
        win[0][0], max(k[0] for k in win), win[-1][0],
        win[0][1], max(k[1] for k in win), win[-1][1],
    ]
    m = SUMMARY_RE.fullmatch(lines[-1])
    need(m is not None)
    need(nums(m, range(1, 16)) == expect)

    _, dfirst, dpeak, _, mfirst, mpeak, _ = expect[:7]
    need(dpeak <= BUDGET)
    need(mpeak <= META_ABS and mpeak - mfirst <= META_GROWTH)
    # Match Observation::window even when usage dipped before the last
    # Joined reading. Lifetime growth alone can hide a copy overrun.
    need(expect[10] - expect[9] <= BUDGET)
    need(expect[13] - expect[12] <= META_GROWTH)
    return expect


def check_detached(line, expect):
    """Check one detached mapping line against a validated summary."""
    d = DETACHED_RE.fullmatch(line)
    need(d is not None)
    mapped, budget = nums(d, (1, 2))
    need(budget == BUDGET and mapped <= BUDGET)
    need(mapped % DATA_ALIGN == 0 and mapped == expect[3])
    return mapped


def validate_side(lines, peer, left):
    need(MIN_SAMPLES + 2 <= len(lines) <= MAX_SAMPLES + 2)
    expect = validate_monitor(lines[:-1], peer, left)
    mapped = check_detached(lines[-1], expect)
    _, dfirst, dpeak, _, mfirst, mpeak, _ = expect[:7]
    wdfirst, wdpeak, wmfirst, wmpeak = expect[9], expect[10], expect[12], expect[13]
    return {
        "data_peak": dpeak, "data_growth": dpeak - dfirst,
        "meta_peak": mpeak, "meta_growth": mpeak - mfirst,
        "window_data_peak": wdpeak, "window_data_growth": wdpeak - wdfirst,
        "window_meta_peak": wmpeak, "window_meta_growth": wmpeak - wmfirst,
        "detached_mapped": mapped,
    }


def split_blocks(text):
    need(text.endswith("\n"))
    lines = text[:-1].split("\n")
    for x in lines:
        need(x != "" and x.isascii() and x.isprintable())
    cuts = [i for i, x in enumerate(lines) if x.startswith("mapped_bytes=")]
    need(len(cuts) == 2 and cuts[1] == len(lines) - 1)
    return lines[:cuts[0] + 1], lines[cuts[0] + 1:]


def compare(raw, left):
    """Return output text or raise Refused. Nothing partial is returned."""
    need(valid_left(left))
    need(len(raw) <= MAX_INPUT)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise Refused()
    src, tgt = split_blocks(text)
    sides = [("source", validate_side(src, 1, left)),
             ("target", validate_side(tgt, 0, left))]
    keys = ("data_peak", "data_growth", "meta_peak", "meta_growth",
            "window_data_peak", "window_data_growth", "window_meta_peak",
            "window_meta_growth", "detached_mapped")
    return "".join(
        f"{name} " + " ".join(f"{k}={r[k]}" for k in keys) + "\n"
        for name, r in sides
    )


def main(argv=None, stdin=None, stdout=None, stderr=None):
    argv = sys.argv[1:] if argv is None else argv
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    # LEFT is the externally pinned left guest name; validated before any read.
    if len(argv) != 1 or not valid_left(argv[0]):
        stderr.write(ERROR + "\n")
        return 1
    left = argv[0]
    try:
        raw = stdin.read(MAX_INPUT + 1)
        out = compare(raw, left)
    except (Refused, OSError):
        stderr.write(ERROR + "\n")
        return 1
    stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
