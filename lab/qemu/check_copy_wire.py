"""Cross-language wire conformance for issue #10 (test only, stdlib only).

Driven by the ignored Rust test
`copy_window_wire_conforms_to_python_measurement`: reads exactly 14 LF lines
on stdin, the real producer output for node 0 (peer=1: 5 samples, usage
summary, Bare detached line) then node 1 (peer=0, same shape). Feeds them to
`copy_measure.Measurement.collect` through the test Harness. No arguments,
no subprocesses, no guest, no devices. Exit 0 only if every check passes.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_measure as cm  # noqa: E402
import copy_usage as cu  # noqa: E402
from test_copy_measure import LEFT, Harness, enc, make  # noqa: E402

CHUNK = 65536
BUDGET = 128 * 1024 * 1024
FINAL = 950 * CHUNK


def fail(msg):
    sys.stderr.write("check_copy_wire: " + msg + "\n")
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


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
    raw = sys.stdin.buffer.read(1 << 16)
    check(raw.endswith(b"\n") and b"\r" not in raw, "framing")
    lines = raw.decode("ascii").split("\n")[:-1]
    check(len(lines) == 14, "expected 2 x 7 lines, got %d" % len(lines))
    src, tgt = lines[:7], lines[7:]
    det = "mapped_bytes=%d budget_bytes=%d" % (FINAL, BUDGET)
    check(src[-1] == det and tgt[-1] == det,
          "detached line mismatch: %r / %r" % (src[-1], tgt[-1]))

    # Exact per-side values through the shared validator.
    for name, side, peer in (("source", src, 1), ("target", tgt, 0)):
        try:
            v = cu.validate_side(side, peer, LEFT)
        except cu.Refused:
            fail(name + ": validate_side refused (line %r)" % (side[-2],))
        want = {
            "data_peak": FINAL, "data_growth": FINAL - 400 * CHUNK,
            # Fake layout meta = (100 + read index) * 4096, ten reads.
            "meta_peak": 109 * 4096, "meta_growth": 9 * 4096,
            "window_data_peak": 700 * CHUNK,
            "window_data_growth": 700 * CHUNK - 300 * CHUNK,
            "window_meta_peak": 438272, "window_meta_growth": 438272 - 417792,
            "detached_mapped": FINAL,
        }
        for k, x in want.items():
            check(v[k] == x, "%s %s=%r want %r" % (name, k, v[k], x))

    # Full path: Measurement.collect with the real lines split per callback.
    h = Harness(src=list(src), tgt=list(tgt))
    try:
        out = make(samples=5).collect(h.observe, h.detached, h.intact)
    except cm.MeasureError:
        fail("Measurement.collect refused the real producer lines")
    check(out == cu.compare(enc(src + tgt), LEFT), "compare mismatch")
    check([c[0] for c in h.calls] == ["observe", "detached", "detached"],
          "dispatch %r" % (h.calls,))
    check(out.count("detached_mapped=%d" % FINAL) == 2, "detached counts")

    # Refusals: no result may be produced.
    shifted = "mapped_bytes=%d budget_bytes=%d" % (FINAL - CHUNK, BUDGET)
    refused(src, tgt[:-1] + [shifted], "mismatched target mapping")
    refused(src[:-1] + [shifted], tgt, "mismatched source mapping")
    refused(tgt, src, "reversed peers")
    refused(src[:-2] + src[-1:], tgt, "missing source summary")
    refused(src, tgt[:-2] + tgt[-1:], "missing target summary")
    return 0


if __name__ == "__main__":
    sys.exit(main())
