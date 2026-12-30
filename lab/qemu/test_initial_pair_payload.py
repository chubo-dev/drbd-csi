"""Inert tests for initial_pair_payload and initial_pair_boot: private
temporary dirs, real S.stage and guest plan parser, fake executor/observer.
No QEMU, disk, network, reboot or commands."""

import hashlib
import os
import tempfile
import unittest
from unittest import mock

import initial_pair_boot as B
import initial_pair_payload as PL
import initial_pair_rendezvous as R
import initial_pair_seed as S
import initial_provision_guest as P
import initial_qmp
import test_initial_pair_outer as TO

_Stop = initial_qmp._Stop
PAIRS = TO.PAIRS
RUN = "1" * R.RUNLEN
with open(P.__file__, "rb") as _f:
    SCRIPT = _f.read()
BINARY = b"\x7fELF inert guest_inventory fixture\n"
PINS = (hashlib.sha256(SCRIPT).hexdigest(), hashlib.sha256(BINARY).hexdigest())
with open(B.__file__, "rb") as _f:
    BOOT = _f.read()
OBSERVER = b"#!/bin/sh\n# inert observer fixture\nexit 0\n"
EXTRA = (hashlib.sha256(BOOT).hexdigest(), hashlib.sha256(OBSERVER).hexdigest())


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.parent = os.path.join(self.tmp, "stage")
        os.mkdir(self.parent, 0o700)
        self.guards = 0

    def guard(self):
        self.guards += 1

    def bundles(self, script=SCRIPT, binary=BINARY, pins=PINS):
        def build(seeds):
            return PL.render_pair(RUN, PAIRS, seeds, script, binary, pins, self.guard)
        return S.stage(self.parent, RUN, PAIRS, self.guard, build)

    def side(self, i):
        side = os.path.join(self.tmp, "guest%d" % i)
        os.mkdir(side, 0o700)
        root = os.path.join(side, "root")
        os.mkdir(root, 0o700)
        return side, root


class RenderTest(Base):
    def test_two_ordered_bundles_through_real_stage(self):
        out = self.bundles()
        self.assertEqual(len(out), 2)
        for i, (plan, script, binary, d) in enumerate(out):
            self.assertEqual(plan, S.lines(RUN, PAIRS)[i])
            self.assertEqual((script, binary), (SCRIPT, BINARY))
            self.assertEqual(d, (hashlib.sha256(plan).hexdigest(),) + PINS)
        self.assertNotEqual(out[0][0], out[1][0])
        self.assertGreater(self.guards, 6)

    def refuse(self, code, **kw):
        with self.assertRaises(_Stop) as cm:
            self.bundles(**kw)
        self.assertEqual(cm.exception.args[0], code)

    def test_bad_digest_pins_and_bytes(self):
        self.refuse("payload-digest", script=SCRIPT + b"#")
        self.parent = tempfile.mkdtemp(dir=self.tmp)
        self.refuse("payload-digest", binary=BINARY + b"x")

    def test_bad_pins(self):
        for pins in (PINS[0], PINS + (PINS[0],), (PINS[0].upper(), PINS[1]),
                     (PINS[0], "0" * 63), [PINS[0], PINS[1]]):
            with self.subTest(pins=pins):
                with self.assertRaises(_Stop) as cm:
                    PL.render_pair(RUN, PAIRS, S.lines(RUN, PAIRS), SCRIPT, BINARY,
                                   pins, self.guard)
                self.assertEqual(cm.exception.args[0], "payload-pins")

    def test_bounds_and_types(self):
        for script, binary in ((b"", BINARY), (SCRIPT, b""), (bytearray(SCRIPT), BINARY),
                               (b"x" * (PL.SCRIPT_MAX + 1), BINARY)):
            with self.assertRaises(_Stop) as cm:
                PL.render_pair(RUN, PAIRS, S.lines(RUN, PAIRS), script, binary,
                               PINS, self.guard)
            self.assertEqual(cm.exception.args[0], "payload-bytes")

    def test_mixed_or_altered_seeds(self):
        good = S.lines(RUN, PAIRS)
        for seeds in ((good[1], good[0]), (good[0], good[0]), good[:1],
                      (good[0], good[1][:-1] + b" \n"), list(good)):
            with self.assertRaises(_Stop) as cm:
                PL.render_pair(RUN, PAIRS, seeds, SCRIPT, BINARY, PINS, self.guard)
            self.assertEqual(cm.exception.args[0], "payload-seeds")

    def test_guard_failure_stops_render(self):
        def guard():
            raise _Stop("guard")
        with self.assertRaises(_Stop) as cm:
            PL.render_pair(RUN, PAIRS, S.lines(RUN, PAIRS), SCRIPT, BINARY, PINS, guard)
        self.assertEqual(cm.exception.args[0], "guard")


class BootTest(Base):
    def setUp(self):
        super().setUp()
        self.out = self.bundles()
        self.calls = []

    def execute(self, argv, env):
        self.calls.append(("exec", argv, env))
        return "ran"

    def observe(self, argv):
        self.calls.append(("observe", argv))
        return "observed"

    def installed(self, i):
        side, root = self.side(i)
        B.install(root, self.out[i])
        B._install_observer(root, OBSERVER, EXTRA[1])
        return side, root

    def route(self, root, pins, *a):
        if type(pins) is tuple and len(pins) == 3:
            pins = pins + EXTRA
        return B._route(root, pins, *a)

    def refused(self, fn, *a, **kw):
        with self.assertRaises(B.Refused) as cm:
            fn(*a, **kw)
        self.assertEqual(cm.exception.args, ("refused",))

    def test_install_both_and_parse_original_plan(self):
        for i in range(2):
            side, root = self.installed(i)
            for name, mode in zip(B.NAMES, B.MODES):
                st = os.lstat(os.path.join(root, name))
                self.assertEqual((st.st_mode & 0o777, st.st_nlink), (mode, 1))
            got = P.plan(S._Local(side))
            self.assertEqual(("plan-v1 " + " ".join(got) + "\n").encode(), self.out[i][0])

    def test_all_four_routes(self):
        _, root = self.installed(0)
        pins = self.out[0][3]
        import initial_blank
        import initial_pair_rpc
        import initial_reboot
        self.assertEqual(B.EXEC, (initial_blank.REMOTE_SCAN, initial_pair_rpc.REMOTE))
        self.assertEqual(tuple(B.OBSERVE), (initial_reboot.REMOTE_REBOOT, initial_reboot.REMOTE_POSTBOOT))
        self.assertEqual(B.EXEC[0], P.SCAN_COMMAND)
        for sel in B.EXEC:
            self.assertEqual(self.route(root, pins, sel, self.execute, self.observe), "ran")
        for sel in B.OBSERVE:
            self.assertEqual(self.route(root, pins, sel, self.execute, self.observe), "observed")
        env = {"PATH": B.ENV_PATH, "LC_ALL": "C"}
        argv = ("/usr/bin/python3", "-I", "-B", os.path.join(root, B.SCRIPT))
        obs = os.path.join(root, B.OBSERVER_NAME)
        self.assertEqual(self.calls, [
            ("exec", argv, dict(env, SSH_ORIGINAL_COMMAND="exec /root/initial-scan")),
            ("exec", argv, dict(env, SSH_ORIGINAL_COMMAND="exec /root/initial-provision")),
            ("observe", (obs, "reboot")),
            ("observe", (obs, "postboot")),
        ])
        self.assertEqual(B.OBSERVER, os.path.join(B.ROOT, B.OBSERVER_NAME))
        self.assertEqual(B.PYTHON[3], os.path.join(B.ROOT, B.SCRIPT))
        self.assertEqual(B.PYTHON, ("/usr/bin/python3", "-I", "-B", "/root/initial-provision"))

    def test_reverify_after_simulated_reboot(self):
        _, root = self.installed(0)
        pins = self.out[0][3]
        self.route(root, pins, "exec /root/initial-reboot", self.execute, self.observe)
        self.route(root, pins, "exec /root/initial-postboot", self.execute, self.observe)
        os.chmod(os.path.join(root, B.SCRIPT), 0o700)  # unchanged, still fine
        self.assertEqual(self.route(root, pins, "exec /root/initial-scan", self.execute), "ran")

    def test_selector_faults(self):
        _, root = self.installed(0)
        pins = self.out[0][3]
        for sel in ("/root/initial-scan", "exec /root/initial-scan ", "exec /root/initial-scan;id", "exec /root/initial-scan\n",
                    "exec /root/initial-provision x", "initial-scan", "/root/../root/initial-scan",
                    "", "exec /root/initial-reboot", b"exec /root/initial-scan", None):
            with self.subTest(sel=sel):
                self.refused(self.route, root, pins, sel, self.execute)
        self.assertEqual(self.calls, [])

    def test_altered_files_refuse_before_dispatch(self):
        for name in B.NAMES:
            with self.subTest(name=name):
                tmp = tempfile.TemporaryDirectory()
                self.addCleanup(tmp.cleanup)
                root = os.path.join(os.path.realpath(tmp.name), "root")
                os.mkdir(root, 0o700)
                B.install(root, self.out[0])
                B._install_observer(root, OBSERVER, EXTRA[1])
                path = os.path.join(root, name)
                os.chmod(path, 0o600)
                with open(path, "ab") as f:
                    f.write(b"#")
                os.chmod(path, B.MODES[B.NAMES.index(name)])
                self.refused(self.route, root, self.out[0][3], "exec /root/initial-scan", self.execute)
        self.assertEqual(self.calls, [])

    def test_mixed_sides_refuse(self):
        _, root = self.installed(0)
        self.refused(self.route, root, self.out[1][3], "exec /root/initial-provision", self.execute)
        _, root1 = self.side(1)
        mixed = (self.out[1][0],) + self.out[0][1:]
        self.refused(B.install, root1, mixed)
        self.assertEqual(os.listdir(root1), [])

    def test_wrong_mode_links_and_parent(self):
        _, root = self.installed(0)
        pins = self.out[0][3]
        os.chmod(os.path.join(root, B.PLAN), 0o640)
        self.refused(self.route, root, pins, "exec /root/initial-scan", self.execute)
        os.chmod(os.path.join(root, B.PLAN), 0o600)
        os.link(os.path.join(root, B.BINARY), os.path.join(self.tmp, "extra"))
        self.refused(self.route, root, pins, "exec /root/initial-scan", self.execute)
        os.unlink(os.path.join(self.tmp, "extra"))
        os.chmod(root, 0o750)
        self.refused(self.route, root, pins, "exec /root/initial-scan", self.execute)
        os.chmod(root, 0o700)
        os.chmod(os.path.dirname(root), 0o777)
        self.refused(self.route, root, pins, "exec /root/initial-scan", self.execute)
        os.chmod(os.path.dirname(root), 0o700)
        os.rename(root, root + ".gone")
        self.refused(self.route, root, pins, "exec /root/initial-scan", self.execute)
        self.assertEqual(self.calls, [])

    def test_symlink_root_and_file_refused(self):
        _, root = self.installed(0)
        link = os.path.join(self.tmp, "guest0", "alias")
        os.symlink(root, link)
        self.refused(self.route, link, self.out[0][3], "exec /root/initial-scan", self.execute)
        p = os.path.join(root, B.BINARY)
        os.rename(p, p + ".real")
        os.symlink(p + ".real", p)
        self.refused(self.route, root, self.out[0][3], "exec /root/initial-scan", self.execute)

    def test_fifo_refused_without_writer(self):
        _, root = self.installed(0)
        path = os.path.join(root, B.PLAN)
        os.rename(path, path + ".real")
        os.mkfifo(path, 0o600)
        self.refused(self.route, root, self.out[0][3], B.EXEC[0], self.execute)
        self.assertEqual(self.calls, [])

    def test_duplicate_install_refused_without_replacing(self):
        _, root = self.installed(0)
        self.refused(B.install, root, self.out[0])
        self.route(root, self.out[0][3], "exec /root/initial-scan", self.execute)
        self.assertEqual(len(self.calls), 1)

    def test_install_interruption_leaves_unusable_partial(self):
        _, root = self.side(0)
        real = os.write
        seen = []

        def flaky(fd, data):
            seen.append(fd)
            if len(seen) == 2:
                raise OSError("interrupted")
            return real(fd, data)
        with mock.patch.object(B.os, "write", flaky):
            self.refused(B.install, root, self.out[0])
        self.assertEqual(sorted(os.listdir(root)), sorted([B.PLAN, B.SCRIPT]))
        self.refused(self.route, root, self.out[0][3], "exec /root/initial-scan", self.execute)
        self.refused(B.install, root, self.out[0])
        self.assertEqual(self.calls, [])

    def test_short_write_is_completed_or_refused(self):
        _, root = self.side(0)
        real = os.write
        with mock.patch.object(B.os, "write", lambda fd, d: real(fd, bytes(d[:7]))):
            B.install(root, self.out[0])
        self.refused(self.route, root, self.out[0][3], "exec /root/initial-scan", self.execute)
        B._install_observer(root, OBSERVER, EXTRA[1])
        self.route(root, self.out[0][3], "exec /root/initial-scan", self.execute)
        _, root1 = self.side(1)
        with mock.patch.object(B.os, "write", lambda fd, d: 0):
            self.refused(B.install, root1, self.out[1])

    def test_bad_bundle_and_pins_refused(self):
        _, root = self.side(0)
        plan, script, binary, d = self.out[0]
        for bundle in ((plan, script, binary), (plan, script + b"#", binary, d),
                       (plan, script, binary, d[:2]), list(self.out[0]),
                       (plan, script, binary, (d[0].upper(),) + d[1:])):
            self.refused(B.install, root, bundle)
        self.assertEqual(os.listdir(root), [])
        B.install(root, self.out[0])
        B._install_observer(root, OBSERVER, EXTRA[1])
        for pins in (d[:2], list(d), (d[0], d[1], "0" * 64)):
            self.refused(self.route, root, pins, "exec /root/initial-scan", self.execute)
        self.refused(self.route, root, d, "exec /root/initial-scan", "not callable")
        self.assertEqual(self.calls, [])

    def test_executor_errors_are_opaque(self):
        _, root = self.installed(0)

        def boom(argv, env):
            raise RuntimeError("secret detail")
        with self.assertRaises(B.Uncertain) as cm:
            self.route(root, self.out[0][3], "exec /root/initial-scan", boom)
        self.assertEqual(cm.exception.args, ("uncertain",))
        self.assertIsNone(cm.exception.__cause__)
        self.assertFalse(issubclass(B.Uncertain, B.Refused))

    def test_observer_drift_refuses_every_dispatch(self):
        _, root = self.installed(0)
        path = os.path.join(root, B.OBSERVER_NAME)
        os.chmod(path, 0o600)
        with open(path, "ab") as f:
            f.write(b"#")
        os.chmod(path, 0o700)
        for sel in B.EXEC + tuple(B.OBSERVE):
            self.refused(self.route, root, self.out[0][3], sel, self.execute, self.observe)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
