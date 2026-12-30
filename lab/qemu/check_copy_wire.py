"""Cross-language wire conformance for issue #10 (test only, stdlib only).

Driven by the Linux Rust test
`copy_window_wire_conforms_to_python_measurement`: reads exactly 14 LF lines
on stdin, the real producer output for node 0 (peer=1: 5 samples, usage
summary, Bare detached line) then node 1 (peer=0, same shape, substantially
sparser usage history). Feeds them to `copy_measure.Measurement.collect`
through the test Harness, then (after all strict checks) through
`copy_process.collect_children` with inert host Python children from
test_copy_process.Kids that only echo the validated rows. No arguments, no
shell, no guest, no devices. Exit 0 only if every check passes. Failure messages never echo
input lines or values.
"""

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_measure as cm  # noqa: E402
import copy_process as cp  # noqa: E402
import copy_usage as cu  # noqa: E402
from test_copy_measure import LEFT, Harness, enc, make  # noqa: E402
from test_copy_process import CopyProcess, Kids  # noqa: E402

CHUNK = 65536
BUDGET = 128 * 1024 * 1024
MAX_INPUT = 4096
# Fake layout meta = (100 + read index) * 4096, ten reads, both sides.
META = {"meta_peak": 109 * 4096, "meta_growth": 9 * 4096,
        "window_meta_peak": 438272, "window_meta_growth": 438272 - 417792}
# Data chunks per side, mirroring SOURCE_HISTORY / TARGET_HISTORY in
# monitor.rs: (lifetime first, lifetime peak, window first, window peak,
# window last, final/detached).
HIST = {"source": (400, 950, 300, 700, 620, 950),
        "target": (150, 360, 120, 280, 240, 360)}
KEYS = ("data_peak", "data_growth", "meta_peak", "meta_growth",
        "window_data_peak", "window_data_growth", "window_meta_peak",
        "window_meta_growth", "detached_mapped")


def fail(msg):
    sys.stderr.write("check_copy_wire: " + msg + "\n")
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


def want(name):
    first, peak, wfirst, wpeak, _, final = HIST[name]
    w = {"data_peak": peak * CHUNK, "data_growth": (peak - first) * CHUNK,
         "window_data_peak": wpeak * CHUNK,
         "window_data_growth": (wpeak - wfirst) * CHUNK,
         "detached_mapped": final * CHUNK}
    w.update(META)
    return w


def det(chunks):
    return "mapped_bytes=%d budget_bytes=%d" % (chunks * CHUNK, BUDGET)


def refused(src, tgt, what):
    h = Harness(src=src, tgt=tgt)
    out = None
    try:
        out = make(samples=5).collect(h.observe, h.detached, h.intact)
    except cm.MeasureError:
        return
    check(out is None, what + ": produced a result")
    fail(what + ": not refused")


def main():
    if len(sys.argv) != 1:
        fail("no arguments accepted")
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    check(len(raw) <= MAX_INPUT, "input too large")
    check(raw.endswith(b"\n") and b"\r" not in raw, "framing")
    try:
        lines = raw.decode("ascii").split("\n")[:-1]
    except UnicodeDecodeError:
        fail("non-ascii input")
    check(len(lines) == 14, "expected 2 x 7 lines")
    src, tgt = lines[:7], lines[7:]
    check(src[-1] == det(HIST["source"][5]), "source detached line mismatch")
    check(tgt[-1] == det(HIST["target"][5]), "target detached line mismatch")

    # Sanity of the fixture itself: distinct peaks, sparser target, growth.
    s, t = want("source"), want("target")
    for k in ("data_peak", "data_growth", "window_data_peak",
              "window_data_growth", "detached_mapped"):
        check(t[k] < s[k], "target not sparser: " + k)
    for name in HIST:
        first, peak, wfirst, wpeak, wlast, final = HIST[name]
        check(len({first, peak, wfirst, wpeak, wlast}) == 5,
              name + ": peaks not distinct")
        check(peak > first and wpeak > wfirst and final > wlast,
              name + ": no growth")

    # Exact per-side values through the shared validator.
    for name, side, peer in (("source", src, 1), ("target", tgt, 0)):
        try:
            v = cu.validate_side(side, peer, LEFT)
        except cu.Refused:
            fail(name + ": validate_side refused")
        for k, x in want(name).items():
            check(v[k] == x, "%s %s mismatch" % (name, k))
    try:
        cu.validate_side(src, 0, LEFT)
        fail("source accepted as peer 0")
    except cu.Refused:
        pass
    try:
        cu.validate_side(tgt, 1, LEFT)
        fail("target accepted as peer 1")
    except cu.Refused:
        pass

    # Full path: Measurement.collect with the real lines split per callback.
    h = Harness(src=list(src), tgt=list(tgt))
    try:
        out = make(samples=5).collect(h.observe, h.detached, h.intact)
    except cm.MeasureError:
        fail("Measurement.collect refused the real producer lines")
    check(out == cu.compare(enc(src + tgt), LEFT), "compare mismatch")
    check([c[0] for c in h.calls] == ["observe", "detached", "detached"],
          "dispatch mismatch")
    got = out.split("\n")
    check(len(got) == 3 and got[2] == "", "expected 2 output lines")
    for line, name in zip(got[:2], ("source", "target")):
        w = want(name)
        exp = name + " " + " ".join("%s=%d" % (k, w[k]) for k in KEYS)
        check(line == exp, name + " output line mismatch")

    # Refusals: no result may be produced.
    sd, td = HIST["source"][5], HIST["target"][5]
    refused(src[:-1] + [tgt[-1]], tgt[:-1] + [src[-1]],
            "swapped detached mappings")
    for d in (-1, 1):
        refused(src, tgt[:-1] + [det(td + d)], "target mapping off by one chunk")
        refused(src[:-1] + [det(sd + d)], tgt, "source mapping off by one chunk")
    refused(src[:-2] + [tgt[-2], src[-1]], tgt[:-2] + [src[-2], tgt[-1]],
            "swapped summaries")
    # Same lifetime totals, wrong window.
    wp = "window_data_peak=%d" % (HIST["target"][3] * CHUNK)
    check(tgt[-2].count(wp) == 1, "target window peak field absent")
    bad = tgt[-2].replace(wp, "window_data_peak=%d" % (HIST["target"][4] * CHUNK))
    refused(src, tgt[:-2] + [bad, tgt[-1]], "wrong target window")
    refused(tgt, src, "reversed peers")
    refused(src[:-2] + src[-1:], tgt, "missing source summary")
    refused(src, tgt[:-2] + tgt[-1:], "missing target summary")
    refused(src, src, "missing target")

    # Process path: same validated lines through inert host children, split
    # after the first (Joined) sample so the notice precedes the active phase.
    process_run(src, tgt, out, "process path", ok=True)
    process_run(src, tgt[:-2] + [bad, tgt[-1]], None, "process wrong window",
                ok=False)
    return 0


def split_head(side, name):
    # Head: first sample only, which must be Joined. Tail:
    # four remaining samples plus summary. Detached line stays separate.
    check(len(side) == 7, name + ": shape")
    check(" phase=Joined " in side[0], name + ": first sample not Joined")
    return enc(side[:1]), enc(side[1:6])


def process_run(src, tgt, expect, what, ok):
    sh, st = split_head(src, what + " source")
    th, tt = split_head(tgt, what + " target")
    h = Harness(src=list(src), tgt=list(tgt))
    m = make(samples=5)
    with tempfile.TemporaryDirectory() as d:
        gate = os.path.join(d, "gate")
        check(not os.path.exists(gate), what + ": gate pre-exists")
        k = Kids(h, heads=((sh, th), (st, tt)), gate=gate)
        got, refused_ = None, False
        try:
            try:
                # Detached children echo the actual last Rust line per side.
                got = cp.collect_children(
                    m, k.start_one, k.detached_ready, k.start_detached,
                    k.intact, time.monotonic() + 3, on_joined=k.on_joined)
            except cm.MeasureError:
                refused_ = True
            # Checks run before the independent fallback, so cleanup by the
            # fallback never masks a leak in the code under test.
            check(m._state == "dead", what + ": measurement not consumed")
            n = 4 if ok else 2
            check(len(k.procs) == n, what + ": wrong child count")
            for p in k.procs:
                check(p.returncode is not None, what + ": child not reaped")
                check(p.stdout.closed and p.stderr.closed,
                      what + ": pipes left open")
            kinds = [c[0] for c in k.calls]
            check([p.returncode for p in k.procs] == [0] * n,
                  what + ": nonzero exit")
            if ok:
                check(not refused_, what + ": refused")
                check(kinds == ["start", "start", "joined", "ready",
                                "spawn", "spawn"], what + ": order")
                check([c[1] for c in k.calls[:2]] == [0, 1]
                      and [c[1] for c in k.calls[4:]] == [0, 1],
                      what + ": index order")
                check(len(k.dprocs) == 2, what + ": detached children")
                check(got == expect, what + ": result differs from synchronous")
            else:
                check(refused_ and got is None, what + ": not refused")
                check(kinds == ["start", "start", "joined"],
                      what + ": wrong refusal stage")
        finally:
            CopyProcess.fallback(k)


if __name__ == "__main__":
    sys.exit(main())
