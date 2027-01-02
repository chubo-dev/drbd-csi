"""Issue 12: NoCloud seed for both trusted entries with an inert test builder."""

import base64
import hashlib
import json
import os
import unittest
from unittest import mock

import initial_pair_boot as B
import initial_pair_loader as L
import initial_pair_media as M
import initial_pair_nocloud as N
import initial_qmp
import test_initial_pair_loader as TL
import test_initial_pair_payload as TP

_Stop = initial_qmp._Stop
RUN, PAIRS = TP.RUN, TP.PAIRS
PINS = TP.PINS + (TP.EXTRA[0], TP.PINS[0])  # script is also the observer
ENTRY = N.ENTRY


def pack(files):
    """Inert stand-in image: exact bytes encoding the given files."""
    doc = {k: base64.b64encode(v).decode("ascii") for k, v in sorted(files.items())}
    return b"INERT-ISO\n" + json.dumps(doc, sort_keys=True).encode("ascii")


def unpack(image):
    """Independent readback FROM the image bytes, never from inputs."""
    doc = json.loads(image[len(b"INERT-ISO\n"):].decode("ascii"))
    return {k: base64.b64decode(v) for k, v in doc.items()}


def media_files(media, meta, user):
    files = {"meta-data": meta, "user-data": user}
    for name in M.NAMES:
        with open(os.path.join(media, name), "rb") as f:
            files["initial/" + name] = f.read()
    return files


class NoCloudTest(TP.Base):
    def setUp(self):
        super().setUp()
        self.builds = []
        self.accepts = []
        self.execs = []

    def builder(self, mutate=None):
        def build(i, media, meta, user):
            self.builds.append((i, media, meta, user))
            files = media_files(media, meta, user)
            image = pack(files)
            result = (image, unpack(image))
            return mutate(i, result) if mutate else result
        return build

    def accept(self, released):
        self.accepts.append(released)
        return "accepted"

    def stage(self, build=None, pins=PINS, accept=None, guard=None):
        return N.stage(self.parent, RUN, PAIRS, TP.SCRIPT, TP.BINARY, TP.BOOT, pins,
                       guard or self.guard, build or self.builder(), accept or self.accept)

    def stop(self, code, **kw):
        with self.assertRaises(_Stop) as cm:
            self.stage(**kw)
        self.assertEqual(cm.exception.args[0], code)
        self.assertEqual(self.accepts, [])

    def fake_execve(self, path, argv, env):
        self.execs.append((path, tuple(argv), dict(env)))

    def test_both_sides_write_files_install_and_route(self):
        self.assertEqual(self.stage(), "accepted")
        self.assertEqual([b[0] for b in self.builds], [0, 1])
        self.assertEqual(len(self.accepts), 1)
        released = self.accepts[0]
        self.assertEqual(len(released), 2)
        for (image, digest), (i, media, meta, user) in zip(released, self.builds):
            self.assertEqual(digest, hashlib.sha256(image).hexdigest())
            self.assertEqual(media, os.path.join(self.parent, "side%d" % i, "media"))
            self.assertNotIn("initial/initial-entry", unpack(image))
            m = json.loads(meta)
            self.assertEqual(m["instance-id"], "drbd-initial-%s-side%d" % (RUN, i))
            self.assertTrue(user.startswith(b"#cloud-config\n"))
            doc = json.loads(user[len(b"#cloud-config\n"):])
            self.assertEqual(list(doc), ["write_files"])
            (wf,) = doc["write_files"]
            self.assertEqual(sorted(wf), ["content", "encoding", "owner", "path", "permissions"])
            self.assertEqual((wf["path"], wf["owner"], wf["permissions"], wf["encoding"]),
                             (ENTRY, "root:root", "0500", "b64"))
            wrapper = base64.b64decode(wf["content"], validate=True)
            files = unpack(image)
            with open(os.path.join(media, "plan"), "rb") as f:
                plan = f.read()
            expected = (hashlib.sha256(plan).hexdigest(),) + PINS
            self.assertEqual(wrapper, L.render(TP.BOOT, expected))
            self.assertEqual(files["initial/observer"], TP.SCRIPT)
            _, root = self.side(i)
            ns = TL.load(wrapper)
            with mock.patch.object(os, "execve", self.fake_execve):
                self.assertEqual(ns["_run"](root, media, [ENTRY, "install"], {}), 0)
                del self.execs[:]
                with TL.LoaderTest.boot_error(self, ns, "Uncertain"):
                    ns["_run"](root, media, [ENTRY, "route"],
                               {"SSH_ORIGINAL_COMMAND": B.EXEC[0]})
            self.assertEqual(len(self.execs), 1)
            self.assertEqual(self.execs[0][1][-1], os.path.join(root, B.SCRIPT))
        self.assertNotEqual(self.builds[0][2], self.builds[1][2])
        self.assertNotEqual(self.builds[0][3], self.builds[1][3])

    def test_pins_must_reuse_script_as_observer(self):
        self.stop("nocloud-pins", pins=TP.PINS + TP.EXTRA)  # obsolete observer
        self.stop("nocloud-pins", pins=list(PINS))
        self.assertEqual(self.builds, [])

    def test_swapped_sides_veto(self):
        held = {}

        def swap(i, result):
            held[i] = result
            if i == 1:
                return held[0]
            return result
        self.stop("nocloud-readback", build=self.builder(swap))

    def test_crossed_user_data_and_tamper_veto(self):
        def mutations():
            yield lambda f, o: f.__setitem__("user-data", o["user-data"].replace(b"0500", b"0700"))
            yield lambda f, o: f.__setitem__("initial/extra", b"x")
            yield lambda f, o: f.__setitem__("initial/plan", o["initial/plan"] + b"\n")
            yield lambda f, o: f.pop("meta-data")
            yield lambda f, o: f.__setitem__("initial/boot.py", bytearray(o["initial/boot.py"]))
            yield lambda f, o: f.__setitem__("initial/../user-data", o["user-data"])
        for k, change in enumerate(mutations()):
            self.fresh("m%d" % k)

            def mut(i, result, change=change):
                files = dict(result[1])
                change(files, result[1])
                return (result[0], files)
            self.stop("nocloud-readback", build=self.builder(mut))

    def test_crossed_user_data_between_sides(self):
        seen = {}

        def mut(i, result):
            seen[i] = result[1]["user-data"]
            if i == 1:
                files = dict(result[1], **{"user-data": seen[0]})
                return (result[0], files)
            return result
        self.stop("nocloud-readback", build=self.builder(mut))

    def test_bad_image_type_and_bounds(self):
        for k, image in enumerate((b"", bytearray(b"x"), b"x" * (N.ISO_MAX + 1), None)):
            self.fresh("b%d" % k)
            self.stop("nocloud-image", build=self.builder(lambda i, r, im=image: (im, r[1])))
        self.fresh("shape")
        self.stop("nocloud-image", build=self.builder(lambda i, r: [r[0], r[1]]))

    def test_failure_either_side_never_releases_or_retries(self):
        for side in (0, 1):
            self.fresh("f%d" % side)
            del self.builds[:]

            def mut(i, result, side=side):
                if i == side:
                    raise OSError("inert")
                return result
            self.stop("nocloud-build", build=self.builder(mut))
            self.assertEqual(len(self.builds), side + 1)

    def test_interruption_and_accept_failure(self):
        calls = []

        def guard():
            calls.append(1)
            if len(self.builds) == 2:
                raise _Stop("guard")
        self.stop("guard", guard=guard)

        self.fresh("acc")

        def bad_accept(released):
            raise ValueError("inert")
        with self.assertRaises(_Stop) as cm:
            self.stage(accept=bad_accept)
        self.assertEqual(cm.exception.args[0], "nocloud-accept")

    def fresh(self, name):
        self.parent = os.path.join(self.tmp, name)
        os.mkdir(self.parent, 0o700)


if __name__ == "__main__":
    unittest.main()
