"""Inert tests for initial_pair_seed: private temporary dirs only, the real
guest plan parser, no QEMU, disk, network or commands."""

import os
import tempfile
import unittest

import initial_pair_rendezvous as R
import initial_pair_seed as S
import initial_qmp
import test_initial_pair_outer as TO

_Stop = initial_qmp._Stop
PAIRS = TO.PAIRS
RUN = "1" * R.RUNLEN


class SeedTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.parent = os.path.join(os.path.realpath(tmp.name), "stage")
        os.mkdir(self.parent, 0o700)
        self.builds = []

    def build(self, seeds):
        self.builds.append(seeds)
        return "plans", []

    def refuse(self, code, run=RUN, pairs=PAIRS, guard=lambda: None):
        with self.assertRaises(_Stop) as cm:
            S.stage(self.parent, run, pairs, guard, self.build)
        self.assertEqual(cm.exception.args[0], code)
        self.assertEqual(self.builds, [])

    def test_both_exact_plans_before_single_build(self):
        self.assertEqual(S.stage(self.parent, RUN, PAIRS, lambda: None, self.build),
                         ("plans", []))
        self.assertEqual(len(self.builds), 1)
        for i, got in enumerate(self.builds[0]):
            expected = f"plan-v1 {RUN} {i} {PAIRS[0][0]} {PAIRS[1][0]} {PAIRS[i][1]}\n"
            self.assertEqual(got, expected.encode("ascii"))
            path = os.path.join(self.parent, "side%d" % i, "root", S.NAME)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), S.lines(RUN, PAIRS)[i])
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_build_uses_verified_bytes_even_if_staging_changes(self):
        def build(seeds):
            path = os.path.join(self.parent, "side0", "root", S.NAME)
            with open(path, "wb") as f:
                f.write(S.lines(RUN, PAIRS)[1])
            self.assertEqual(seeds, S.lines(RUN, PAIRS))
            return self.build(seeds)

        S.stage(self.parent, RUN, PAIRS, lambda: None, build)
        self.assertEqual(self.builds, [S.lines(RUN, PAIRS)])

    def test_bad_run(self):
        self.refuse("seed-run", run="0" * R.RUNLEN)
        self.refuse("seed-run", run="g" * R.RUNLEN)

    def test_duplicate_or_bad_sides(self):
        self.refuse("seed-pairs", pairs=(PAIRS[0], PAIRS[0]))
        self.refuse("seed-pairs", pairs=((PAIRS[0][0], PAIRS[1][1]), PAIRS[1]))
        self.refuse("seed-pairs", pairs=(PAIRS[0], (PAIRS[1][0], "A" + PAIRS[1][1][1:])))
        self.refuse("seed-pairs", pairs=(PAIRS[0], (PAIRS[1][0], "0" * 8 + "-0000" * 3 + "-" + "0" * 12)))

    def test_existing_or_unsafe_parent(self):
        os.mkdir(os.path.join(self.parent, "side0"))
        self.refuse("seed-parent")
        os.rmdir(os.path.join(self.parent, "side0"))
        os.chmod(self.parent, 0o755)
        self.refuse("seed-parent")
        os.chmod(self.parent, 0o700)
        link = self.parent + ".l"
        os.symlink(self.parent, link)
        self.parent = link
        self.refuse("seed-parent")

    def test_second_write_failure_keeps_partial(self):
        real = S._write

        def flaky(path, data):
            if "side1" in path:
                raise OSError("boom")
            real(path, data)
        S._write = flaky
        self.addCleanup(setattr, S, "_write", real)
        self.refuse("seed-write")
        self.assertTrue(os.path.exists(os.path.join(self.parent, "side0", "root", S.NAME)))

    def test_altered_seed_refused(self):
        # alter the on-disk seed after write, before verify
        real_write = S._write

        def alter(path, data):
            real_write(path, data.replace(b" 1 ", b" 0 ") if "side1" in path else data)
        S._write = alter
        self.addCleanup(setattr, S, "_write", real_write)
        self.refuse("seed-verify")

    def test_guard_loss_at_every_stage(self):
        for stop_at in range(1, 10):  # 1 + 2 per side write + 2 per side verify
            with self.subTest(stop_at=stop_at):
                n = [0]

                def guard():
                    n[0] += 1
                    if n[0] == stop_at:
                        raise _Stop("xc-parent")
                self.parent = tempfile.mkdtemp(dir=os.path.dirname(self.parent))
                self.refuse("xc-parent", guard=guard)


if __name__ == "__main__":
    unittest.main()
