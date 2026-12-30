"""Tests for copy_usage.py through the real CLI entry point (stdlib only)."""

import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import copy_usage as cu  # noqa: E402

E = cu.EFFECTIVE
MiB = 1024 * 1024
DT = 1024 * MiB
MT = 8 * MiB


LEFT = "csi12345678"


def side(peer, phases, data, meta, mapped=None, budget=cu.BUDGET, name=LEFT,
         dt=DT, lvm=None):
    """phases: list of (phase, progress); data/meta: per-sample (before, after).
    lvm: optional per-sample (data_used, meta_used) overriding the LVM pair."""
    lines = []
    for i, ((ph, d), (db, da), (mb, ma)) in enumerate(zip(phases, data, meta), 1):
        oos = E - d
        sent, recv = (d, 0) if peer == 1 else (0, d)
        du, mu = (da, ma) if lvm is None else lvm[i - 1]
        lines.append(
            f"sample {i} data_total={dt} data_used={du} meta_total={MT} meta_used={mu} Held"
            f" kernel_data_before={db} kernel_meta_before={mb}"
            f" kernel_data_after={da} kernel_meta_after={ma}"
            f" copy {name} peer={peer} phase={ph} quorum=true effective_sectors={E}"
            f" sent_sectors={sent} received_sectors={recv} out_of_sync_sectors={oos}"
        )
    ps = [p for p, _ in phases]
    first = max(i for i, p in enumerate(ps) if p == "Joined")
    last = ps.index("Established")
    reads = [x for pair in zip(data, meta) for x in ((pair[0][0], pair[1][0]), (pair[0][1], pair[1][1]))]
    win = reads[2 * first: 2 * last + 2]
    lines.append(
        f"usage reads={2 * len(phases)} data_first={reads[0][0]}"
        f" data_peak={max(r[0] for r in reads)} data_last={reads[-1][0]}"
        f" meta_first={reads[0][1]} meta_peak={max(r[1] for r in reads)}"
        f" meta_last={reads[-1][1]} copy_window_first={first + 1}"
        f" copy_window_last={last + 1} window_data_first={win[0][0]}"
        f" window_data_peak={max(r[0] for r in win)} window_data_last={win[-1][0]}"
        f" window_meta_first={win[0][1]} window_meta_peak={max(r[1] for r in win)}"
        f" window_meta_last={win[-1][1]}"
    )
    lines.append(f"mapped_bytes={reads[-1][0] if mapped is None else mapped} budget_bytes={budget}")
    return lines


def src_side(**kw):
    phases = [("Joined", 0), ("Joined", 0), ("SyncSource", 1000), ("SyncSource", 9000),
              ("Established", E), ("Established", E)]
    data = [(64 * MiB, 64 * MiB)] * 6
    meta = [(2 * MiB, 2 * MiB)] * 6
    return side(1, phases, data, meta, **kw)


def tgt_side(**kw):
    phases = [("Joined", 0), ("SyncTarget", 500), ("Established", E), ("Established", E)]
    data = [(0, 0), (0, 64 * 1024), (64 * 1024, 128 * MiB), (128 * MiB, 128 * MiB)]
    meta = [(1 * MiB, 1 * MiB), (1 * MiB, 1 * MiB + 4096), (1 * MiB + 4096, 2 * MiB),
            (2 * MiB, 2 * MiB)]
    return side(0, phases, data, meta, **kw)


HELD_DT = 320 * MiB  # 128 MiB mapped + 128 MiB charge + 64 MiB reserve
HELD_PHASES = [("Joined", 0), ("SyncTarget", 1), ("SyncTarget", 2),
               ("Established", E), ("Established", E), ("Established", E)]
CHUNK = 64 * 1024


def held_tgt(dt=HELD_DT, data=None, meta=None, lvm=None):
    """Six-sample target at the fixed Held free-space boundary by default."""
    if data is None:
        data = [(0, 0), (0, CHUNK), (CHUNK, 128 * MiB)] + [(128 * MiB, 128 * MiB)] * 3
    if meta is None:
        meta = [(MiB, MiB)] * 6
    return side(0, HELD_PHASES, data, meta, dt=dt, lvm=lvm)


class NoRead(io.BytesIO):
    def read(self, *a):
        raise AssertionError("read before argument validation")


class Lost(io.BytesIO):
    def read(self, *a):
        raise OSError("lost")


def run(lines, raw=None, argv=(LEFT,), stdin=None):
    if stdin is None:
        data = raw if raw is not None else ("\n".join(lines) + "\n").encode()
        stdin = io.BytesIO(data)
    out, err = io.StringIO(), io.StringIO()
    code = cu.main(list(argv), stdin, out, err)
    return code, out.getvalue(), err.getvalue()


class CopyUsage(unittest.TestCase):
    def refused(self, lines=None, raw=None, argv=(LEFT,), stdin=None):
        code, out, err = run(lines, raw, argv, stdin)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertEqual(err, cu.ERROR + "\n")

    def test_dynamic_names(self):
        for name in ("csi1", "csi7", "csi10", "csi12345678", "csi" + "9" * 16,
                     "csi0", "csi" + "0" * 16):
            code, out, err = run(src_side(name=name) + tgt_side(name=name), argv=(name,))
            self.assertEqual((code, err), (0, ""), name)
            self.assertNotIn(name, out)

    def test_bad_args_before_io(self):
        good = ("\n".join(src_side() + tgt_side()) + "\n").encode()
        for argv in ((), (LEFT, LEFT), (LEFT, "x"), ("",), ("csi",), ("CSI1",),
                     ("csi" + "1" * 17,), ("csi1 ",), (" csi1",), ("csi1\n",),
                     ("csi١",), ("csi１",), ("csix",), ("vm1",),
                     ("csi-1",), ("csi1x",)):
            self.refused(argv=argv, stdin=NoRead(good))

    def test_resource_mismatch(self):
        other = "csi12345679"
        both = src_side() + tgt_side()
        # Coherent substitution on both peers against the pinned name.
        self.refused(src_side(name=other) + tgt_side(name=other))
        self.refused(both, argv=(other,))
        # Whole-side substitution on either side.
        self.refused(src_side(name=other) + tgt_side())
        self.refused(src_side() + tgt_side(name=other))
        # One-row swap in either direction, at each row position.
        s, t = src_side(), tgt_side()
        for blk, peer_rows in ((0, len(s) - 2), (1, len(t) - 2)):
            for i in range(peer_rows):
                for a, b in ((LEFT, other), (other, LEFT)):
                    ss, tt = src_side(name=a), tgt_side(name=a)
                    rows = ss if blk == 0 else tt
                    rows[i] = rows[i].replace(f" copy {a} ", f" copy {b} ")
                    self.refused(ss + tt, argv=(LEFT,))
        for bad in ("csi" + "1" * 17, "csié", "CSI12345678", "csi1234567",
                    "csi123456789", "x"):
            r = src_side()
            r[1] = r[1].replace(f" copy {LEFT} ", f" copy {bad} ")
            raw = ("\n".join(r + tgt_side()) + "\n").encode("utf-8")
            self.refused(raw=raw)

    def test_malformed_data_total(self):
        phases = [("Joined", 0), ("SyncTarget", 10), ("Established", E)]
        z = [(0, 0)] * 3
        for dt in (0, 4096, DT + 4096):
            t = side(0, phases, z, [(MiB, MiB)] * 3)
            t = [x.replace(f"data_total={DT} ", f"data_total={dt} ") for x in t]
            self.refused(src_side() + t)

    def test_input_io_loss(self):
        self.refused(stdin=Lost())

    def test_asymmetric_success_full_target(self):
        code, out, err = run(src_side() + tgt_side())
        self.assertEqual((code, err), (0, ""))
        s, t = out.splitlines()
        self.assertEqual(
            s, f"source data_peak={64 * MiB} data_growth=0 meta_peak={2 * MiB} meta_growth=0"
            f" window_data_peak={64 * MiB} window_data_growth=0 window_meta_peak={2 * MiB}"
            f" window_meta_growth=0 detached_mapped={64 * MiB}")
        # Boundary equality: 128MiB data, exactly 1MiB metadata growth.
        self.assertEqual(
            t, f"target data_peak={128 * MiB} data_growth={128 * MiB} meta_peak={2 * MiB}"
            f" meta_growth={MiB} window_data_peak={128 * MiB} window_data_growth={128 * MiB}"
            f" window_meta_peak={2 * MiB} window_meta_growth={MiB} detached_mapped={128 * MiB}")

    def test_distinct_lifetime_and_window_deltas(self):
        phases = [("Joined", 0), ("Joined", 0), ("SyncTarget", 10), ("Established", E)]
        data = [(0, 0), (64 * 1024, 64 * 1024), (64 * 1024, 4 * MiB), (4 * MiB, 4 * MiB)]
        meta = [(MiB, MiB)] * 4
        code, out, _ = run(src_side() + side(0, phases, data, meta))
        self.assertEqual(code, 0)
        t = out.splitlines()[1]
        self.assertIn(f"data_growth={4 * MiB} ", t)
        self.assertIn(f"window_data_growth={4 * MiB - 64 * 1024} ", t)

    def test_held_impossible_reproduction(self):
        # Issue #10: consistent data_total of 128 MiB at 128 MiB mapped.
        self.refused(src_side() + tgt_side(dt=128 * MiB))
        self.refused(src_side(dt=128 * MiB) + tgt_side())

    def test_held_free_space_boundary(self):
        # Equality passes in both dimensions.
        code, _, err = run(src_side(dt=256 * MiB) + held_tgt())
        self.assertEqual((code, err), (0, ""))
        meta = [(4 * MiB, 4 * MiB)] * 6
        code, _, err = run(src_side() + held_tgt(meta=meta))
        self.assertEqual((code, err), (0, ""))
        # One chunk short on either peer.
        self.refused(src_side(dt=256 * MiB - CHUNK) + held_tgt())
        self.refused(src_side() + held_tgt(dt=HELD_DT - CHUNK))

    def test_held_single_reading_short(self):
        dt = HELD_DT - CHUNK
        low = [(CHUNK, CHUNK)] * 6
        ok_lvm = [(CHUNK, MiB)] * 6
        # Control: all readings fit at the reduced total.
        code, _, _ = run(src_side() + held_tgt(dt=dt, data=low, lvm=ok_lvm))
        self.assertEqual(code, 0)
        # Exactly one kernel bracket (before or after) one chunk short; LVM fits.
        for s in range(6):
            for b in range(2):
                data = list(low)
                pair = list(data[s])
                pair[b] = 128 * MiB
                data[s] = tuple(pair)
                self.refused(src_side() + held_tgt(dt=dt, data=data, lvm=ok_lvm))
        # LVM pair alone one chunk / one block short; kernel readings fit.
        for s in range(6):
            lvm = list(ok_lvm)
            lvm[s] = (128 * MiB, MiB)
            self.refused(src_side() + held_tgt(dt=dt, data=low, lvm=lvm))
            lvm[s] = (CHUNK, 4 * MiB + 4096)
            self.refused(src_side() + held_tgt(data=low, lvm=lvm))
        # Kernel metadata alone one block short.
        meta = [(4 * MiB, 4 * MiB)] * 5 + [(4 * MiB, 4 * MiB + 4096)]
        self.refused(src_side() + held_tgt(meta=meta, lvm=[(0, 4 * MiB)] * 6))

    def test_held_used_counters_not_compared(self):
        # Kernel and rounded LVM used differ but each fits independently.
        lvm = [(0, 0), (4 * MiB, 4 * MiB), (CHUNK, 2 * MiB)] + [(128 * MiB, 4 * MiB)] * 3
        code, _, err = run(src_side() + held_tgt(lvm=lvm))
        self.assertEqual((code, err), (0, ""))

    def test_sparse_target(self):
        phases = [("Joined", 0), ("SyncTarget", 10), ("Established", E)]
        z = [(0, 0)] * 3
        code, out, _ = run(src_side() + side(0, phases, z, [(MiB, MiB)] * 3))
        self.assertEqual(code, 0)
        self.assertIn("detached_mapped=0", out.splitlines()[1])

    def test_swapped_peers(self):
        self.refused(tgt_side() + src_side())

    def test_missing_final_tail(self):
        self.refused(src_side() + tgt_side()[:-1])
        self.refused(src_side())
        raw = ("\n".join(src_side() + tgt_side())).encode()
        self.refused(raw=raw)

    def test_wrong_summary(self):
        t = tgt_side()
        t[-2] = t[-2].replace("copy_window_first=1", "copy_window_first=2")
        self.refused(src_side() + t)

    def test_malformed_and_trailing(self):
        t = tgt_side()
        t[0] += " "
        self.refused(src_side() + t)
        self.refused(src_side() + tgt_side() + ["extra"])
        s = src_side()
        s[0] = s[0].replace("data_total=", "data_total=0", 1)
        self.refused(s + tgt_side())
        self.refused(raw=("\n".join(src_side() + tgt_side()) + "\n\n").encode())
        self.refused(raw=("\n".join(src_side() + tgt_side()) + "\r\n").encode())
        self.refused(raw=b"\xff\n")
        self.refused(raw=b"x" * (cu.MAX_INPUT + 1))

    def test_changed_geometry(self):
        s = src_side()
        s[2] = s[2].replace(f"data_total={DT}", f"data_total={DT + 65536}")
        self.refused(s + tgt_side())

    def test_pressure(self):
        s = src_side()
        s[1] = s[1].replace(" Held ", " InsufficientData ")
        self.refused(s + tgt_side())

    def test_out_of_budget(self):
        phases = [("Joined", 0), ("SyncTarget", 10), ("Established", E)]
        over = 128 * MiB + 65536
        data = [(0, 0), (0, over), (over, 128 * MiB)]
        self.refused(src_side() + side(0, phases, data, [(MiB, MiB)] * 3))
        meta = [(MiB, MiB), (MiB, 2 * MiB + 4096), (MiB, MiB)]
        self.refused(src_side() + side(0, phases, [(0, 0)] * 3, meta))
        meta = [(4 * MiB, 4 * MiB), (4 * MiB, 4 * MiB + 4096), (4 * MiB, 4 * MiB)]
        self.refused(src_side() + side(0, phases, [(0, 0)] * 3, meta))

    def test_post_window_excess(self):
        phases = [("Joined", 0), ("SyncTarget", 10), ("Established", E), ("Established", E)]
        over = 128 * MiB + 65536
        data = [(0, 0), (0, 0), (0, 0), (0, over)]
        self.refused(src_side() + side(0, phases, data, [(MiB, MiB)] * 4, mapped=over))

    def test_mismatched_mapping(self):
        self.refused(src_side() + tgt_side(mapped=128 * MiB - 65536))
        self.refused(src_side(mapped=64 * MiB + 4096) + tgt_side())
        self.refused(src_side() + tgt_side(budget=cu.BUDGET - 65536))

    def test_after_detach_not_mixed(self):
        t = tgt_side()
        t[-1] = "AfterDetach " + t[-1]
        self.refused(src_side() + t)

    def test_misaligned_kernel_reading(self):
        phases = [("Joined", 0), ("SyncTarget", 10), ("Established", E)]
        data = [(0, 0), (0, 4096), (4096, 4096)]
        self.refused(src_side() + side(0, phases, data, [(MiB, MiB)] * 3, mapped=0))

    def test_copy_sequence_violations(self):
        # Regression of progress, reverse traffic, no active phase, no quorum.
        s = src_side()
        s[3] = s[3].replace("sent_sectors=9000", "sent_sectors=900").replace(
            f"out_of_sync_sectors={E - 9000}", f"out_of_sync_sectors={E - 900}")
        self.refused(s + tgt_side())
        s = src_side()
        s[2] = s[2].replace("received_sectors=0", "received_sectors=8")
        self.refused(s + tgt_side())
        t = tgt_side()
        t[1] = t[1].replace(f"out_of_sync_sectors={E - 500}", f"out_of_sync_sectors={E}")
        t[0] = t[0].replace(f"out_of_sync_sectors={E}", f"out_of_sync_sectors={E - 1}")
        self.refused(src_side() + t)
        t = tgt_side()
        t[2] = t[2].replace("quorum=true", "quorum=false")
        self.refused(src_side() + t)
        phases = [("Joined", 0), ("Established", E), ("Established", E)]
        self.refused(src_side() + side(0, phases, [(0, 0)] * 3, [(MiB, MiB)] * 3))

    def test_sample_count_bounds(self):
        phases = [("Joined", 0), ("SyncTarget", 1)] + [("Established", E)] * 59
        z = [(0, 0)] * 61
        self.refused(src_side() + side(0, phases, z, [(MiB, MiB)] * 61))
        code, _, _ = run(src_side() + side(0, phases[:60], z[:60], [(MiB, MiB)] * 60))
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
