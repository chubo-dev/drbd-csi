"""Issue 12: host media staging through guest install and all four routes (inert)."""

import hashlib
import os
import unittest
from unittest import mock

import initial_pair_boot as B
import initial_pair_media as M
import initial_pair_seed as S
import initial_provision_guest as P
import initial_qmp
import test_initial_pair_payload as TP

_Stop = initial_qmp._Stop
RUN, PAIRS = TP.RUN, TP.PAIRS
PINS4 = TP.PINS + TP.EXTRA


class MediaTest(TP.Base):
    def setUp(self):
        super().setUp()
        self.calls = []
        self.builds = []

    def execute(self, argv, env):
        self.calls.append(("exec", argv, env))
        return "ran"

    def observe(self, argv):
        self.calls.append(("observe", argv))
        return "observed"

    def stage(self, build, pins=PINS4, boot=TP.BOOT, observer=TP.OBSERVER, guard=None):
        def wrapped(media):
            self.builds.append(media)
            return build(media)
        return M.stage(self.parent, RUN, PAIRS, TP.SCRIPT, TP.BINARY, boot, observer,
                       pins, guard or self.guard, wrapped)

    def stop(self, code, *a, **kw):
        with self.assertRaises(_Stop) as cm:
            self.stage(*a, **kw)
        self.assertEqual(cm.exception.args[0], code)

    def refused(self, fn, *a):
        with self.assertRaises(B.Refused) as cm:
            fn(*a)
        self.assertEqual(cm.exception.args, ("refused",))

    def test_both_sides_through_media_guest_roots_and_routes(self):
        def build(media):
            self.assertEqual(len(media), 2)
            for i, (d, expected) in enumerate(media):
                self.assertEqual(d, os.path.join(self.parent, "side%d" % i, "media"))
                plan = S.lines(RUN, PAIRS)[i]
                self.assertEqual(expected, (hashlib.sha256(plan).hexdigest(),) + PINS4)
                self.assertEqual(os.lstat(d).st_mode & 0o777, 0o700)
                for name in M.NAMES:
                    self.assertEqual(os.lstat(os.path.join(d, name)).st_mode & 0o777, 0o600)
                for name in M.NAMES:  # simulated read-only ISO modes
                    os.chmod(os.path.join(d, name), 0o444)
                os.chmod(d, 0o555)
                side, root = self.side(i)
                B._install_media(root, d, expected)
                got = P.plan(S._Local(side))
                self.assertEqual(("plan-v1 " + " ".join(got) + "\n").encode(), plan)
                self.assertEqual(os.lstat(os.path.join(root, B.OBSERVER_NAME)).st_mode & 0o777, 0o700)
                del self.calls[:]
                for sel in B.EXEC:
                    self.assertEqual(B._route(root, expected, sel, self.execute, self.observe), "ran")
                for sel in B.OBSERVE:
                    self.assertEqual(B._route(root, expected, sel, self.execute, self.observe), "observed")
                env = {"PATH": B.ENV_PATH, "LC_ALL": "C"}
                argv = ("/usr/bin/python3", "-I", "-B", os.path.join(root, B.SCRIPT))
                obs = os.path.join(root, B.OBSERVER_NAME)
                self.assertEqual(self.calls, [
                    ("exec", argv, dict(env, SSH_ORIGINAL_COMMAND=B.EXEC[0])),
                    ("exec", argv, dict(env, SSH_ORIGINAL_COMMAND=B.EXEC[1])),
                    ("observe", (obs, "reboot")), ("observe", (obs, "postboot"))])
                os.chmod(d, 0o700)
            # mixed sides: side 0 media with side 1 expected, and vice versa
            _, r = self.side(2)
            self.refused(B._install_media, r, media[0][0], media[1][1])
            self.assertEqual(os.listdir(r), [])
            return "built"
        self.assertEqual(self.stage(build), "built")
        self.assertEqual(len(self.builds), 1)

    def test_bad_pins_and_bytes_refuse_before_effects(self):
        for pins in (PINS4[:3], list(PINS4), PINS4[:3] + (PINS4[3].upper(),),
                     PINS4[:3] + ("0" * 63,)):
            self.stop("media-pins", lambda m: None, pins=pins)
        for boot in (b"", bytearray(TP.BOOT), b"x" * (M.BOOT_MAX + 1)):
            self.stop("media-bytes", lambda m: None, boot=boot)
        self.stop("media-bytes", lambda m: None, observer=b"")
        self.assertEqual(os.listdir(self.parent), [])
        self.assertEqual(self.builds, [])

    def test_boot_and_observer_drift(self):
        self.stop("media-digest", lambda m: None, boot=TP.BOOT + b"#")
        self.parent = os.path.join(self.tmp, "p2")
        os.mkdir(self.parent, 0o700)
        self.stop("media-digest", lambda m: None, observer=TP.OBSERVER + b"#")
        self.assertEqual(self.builds, [])

    def test_guard_loss_never_builds(self):
        for limit in (3, 9, 20, 40):
            n = [0]

            def guard():
                n[0] += 1
                if n[0] >= limit:
                    raise _Stop("guard")
            self.parent = os.path.join(self.tmp, "g%d" % limit)
            os.mkdir(self.parent, 0o700)
            self.stop("guard", lambda m: None, guard=guard)
        self.assertEqual(self.builds, [])

    def test_guard_after_build(self):
        state = {"built": False}

        def guard():
            if state["built"]:
                raise _Stop("guard")

        def build(media):
            state["built"] = True
            return "x"
        self.stop("guard", build, guard=guard)
        self.assertEqual(len(self.builds), 1)

    def test_short_and_zero_writes(self):
        real = os.write
        with mock.patch.object(M, "_oswrite", lambda fd, d: real(fd, bytes(d[:5]))):
            self.assertEqual(self.stage(lambda m: "ok"), "ok")
        self.parent = os.path.join(self.tmp, "z")
        os.mkdir(self.parent, 0o700)
        with mock.patch.object(M, "_oswrite", lambda fd, d: 0):
            self.stop("media-write", lambda m: None)
        self.assertEqual(len(self.builds), 1)

    def _guest_adverse(self, mutate):
        def build(media):
            d, expected = media[0]
            mutate(d)
            _, root = self.side(len(self.builds))
            self.refused(B._install_media, root, d, expected)
            self.assertEqual(os.listdir(root), [])
            self.refused(B._route, root, expected, B.EXEC[0], self.execute, self.observe)
            return "done"
        self.stage(build)
        self.assertEqual(self.calls, [])

    def test_guest_refuses_content_drift(self):
        for name in M.NAMES:
            with self.subTest(name=name):
                def mutate(d, name=name):
                    with open(os.path.join(d, name), "ab") as f:
                        f.write(b"#")
                self.parent = os.path.join(self.tmp, "d" + name)
                os.mkdir(self.parent, 0o700)
                self._guest_adverse(mutate)

    def test_guest_refuses_symlink_and_fifo(self):
        def link(d):
            p = os.path.join(d, "observer")
            os.rename(p, p + ".real")
            os.symlink(p + ".real", p)
        self._guest_adverse(link)
        self.parent = os.path.join(self.tmp, "f")
        os.mkdir(self.parent, 0o700)

        def fifo(d):
            p = os.path.join(d, "boot.py")
            os.unlink(p)
            os.mkfifo(p, 0o600)
        self._guest_adverse(fifo)

    def test_partial_install_refuses_and_is_terminal(self):
        def build(media):
            d, expected = media[0]
            _, root = self.side(0)
            with mock.patch.object(B, "_install_observer", side_effect=OSError("x")):
                self.refused(B._install_media, root, d, expected)
            self.assertNotIn(B.OBSERVER_NAME, os.listdir(root))
            self.refused(B._route, root, expected, B.EXEC[1], self.execute)
            self.refused(B._install_media, root, d, expected)
            return "done"
        self.stage(build)
        self.assertEqual(self.calls, [])

    def test_wrong_selectors_and_uncertain(self):
        def build(media):
            d, expected = media[1]
            _, root = self.side(1)
            B._install_media(root, d, expected)
            for sel in ("exec /root/initial-blank", "exec /root/initial-scan ",
                        "exec /root/initial-observer", "", None):
                self.refused(B._route, root, expected, sel, self.execute, self.observe)
            self.refused(B._route, root, expected, "exec /root/initial-reboot", self.execute)

            def boom(*a):
                raise RuntimeError("secret")
            for sel, ex, ob in ((B.EXEC[0], boom, None), ("exec /root/initial-postboot", self.execute, boom)):
                with self.assertRaises(B.Uncertain) as cm:
                    B._route(root, expected, sel, ex, ob)
                self.assertEqual(cm.exception.args, ("uncertain",))
                self.assertIsNone(cm.exception.__cause__)
            return "done"
        self.stage(build)
        self.assertEqual(self.calls, [])

    def test_public_entry_points_pinned_to_root(self):
        self.assertEqual(B.ROOT, "/root")
        with mock.patch.object(B, "_route", return_value="r") as r:
            self.assertEqual(B.route(PINS4 + ("0" * 64,), B.EXEC[0], self.execute), "r")
        self.assertEqual(r.call_args[0][0], "/root")
        with mock.patch.object(B, "_install_media") as im:
            B.install_media("/m", PINS4)
        self.assertEqual(im.call_args[0], ("/root", "/m", PINS4))


if __name__ == "__main__":
    unittest.main()
