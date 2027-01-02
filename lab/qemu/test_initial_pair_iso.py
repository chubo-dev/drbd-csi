"""Issue 12: real inert NoCloud ISO build/readback; portable strict-parse tests."""

import hashlib
import os
import sys
import unittest
from unittest import mock

import initial_pair_iso as I
import initial_pair_loader as L
import initial_pair_media as M
import initial_pair_nocloud as N
import initial_qmp
import test_initial_pair_nocloud as TN
import test_initial_pair_payload as TP

_Stop = initial_qmp._Stop
PINS = TN.PINS


def files():
    out = {"meta-data": N.meta_data(TP.RUN, 0), "user-data": N.user_data(b"w")}
    for name in M.NAMES:
        out[N.PREFIX + name] = ("x-" + name).encode()
    return out


def entry(name, data=b"", kind=b"0", link=b"", prefix=b""):
    h = bytearray(I._header(name, len(data), kind, 0o755 if kind == b"5" else 0o444))
    h[157:157 + len(link)] = link
    h[345:345 + len(prefix)] = prefix
    h[148:156] = b" " * 8
    h[148:156] = ("%06o" % sum(h)).encode() + b"\0 "
    return bytes(h) + data + b"\0" * (-len(data) % I.BLOCK)


def archive(entries):
    return b"".join(entries) + b"\0" * (2 * I.BLOCK)


def iso(vd):
    """Minimal descriptor area for check_image (system area + descriptors)."""
    out = [b"\0" * (16 * I.SECTOR)]
    for kind, vol in vd:
        d = bytearray(I.SECTOR)
        d[0], d[1:6], d[6] = kind, b"CD001", 1
        d[40:72] = vol
        out.append(bytes(d))
    out.append(b"\xffCD001\x01".ljust(I.SECTOR, b"\0"))
    return b"".join(out)


class ParseTest(unittest.TestCase):
    def test_pack_roundtrip(self):
        f = files()
        self.assertEqual(I.parse(entry("./", kind=b"5") + I.pack(f)), f)

    def stop(self, blob):
        with self.assertRaises(_Stop):
            I.parse(blob)

    def base(self, skip=None, extra=()):
        f = files()
        out = [entry("./", kind=b"5")]
        for name in ["meta-data", "user-data", I.DIR] + [N.PREFIX + n for n in M.NAMES]:
            if name == skip:
                continue
            out.append(entry(name, kind=b"5") if name == I.DIR else entry(name, f[name]))
        return out + list(extra)

    def test_valid_base(self):
        self.assertEqual(I.parse(archive(self.base())), files())

    def test_rejects_malformed_readbacks(self):
        f = files()
        cases = [
            archive(self.base()[1:]),
            archive(self.base(extra=[entry("./", kind=b"5")])),
            archive(self.base(skip="meta-data")),
            archive(self.base(skip=I.DIR)),
            archive(self.base(extra=[entry("meta-data", f["meta-data"])])),
            archive(self.base(extra=[entry("extra", b"x")])),
            archive(self.base(extra=[entry("initial/initial-entry", b"x")])),
            archive(self.base(skip="meta-data", extra=[entry("./meta-data", f["meta-data"])])),
            archive(self.base(skip=I.DIR, extra=[entry("initial", kind=b"5")])),
            archive(self.base(skip="user-data", extra=[entry("user-data", b"", kind=b"2", link=b"meta-data")])),
            archive(self.base(skip="user-data", extra=[entry("user-data", f["user-data"], kind=b"1")])),
            archive([entry("pax", b"x", kind=b"x")] + self.base()),
            archive(self.base(skip="meta-data", extra=[entry("meta-data", f["meta-data"], prefix=b"a")])),
            archive(self.base(skip="meta-data", extra=[entry("meta-data", b"m" * (I.META_MAX + 1))])),
            archive(self.base())[:-2 * I.BLOCK],
            archive(self.base())[:I.BLOCK * 3],
            archive(self.base()) + b"\1" + b"\0" * (I.BLOCK - 1),
            archive(self.base())[:-1],
            b"",
            bytearray(archive(self.base())),
        ]
        for k, blob in enumerate(cases):
            with self.subTest(k=k):
                self.stop(blob)
        bad = bytearray(archive(self.base()))
        bad[0] ^= 1
        self.stop(bytes(bad))
        bad = bytearray(archive(self.base()))
        bad[257:263] = b"ustar "
        self.stop(bytes(bad))

    def test_pack_rejects_bad_inputs(self):
        for f in ({}, dict(files(), extra=b"x"), dict(files(), **{"meta-data": b""}),
                  dict(files(), **{"meta-data": bytearray(b"x")})):
            with self.assertRaises(_Stop):
                I.pack(f)


class ImageTest(unittest.TestCase):
    def test_pvd(self):
        I.check_image(iso([(1, I.VOLUME_ID)]))
        for vd in ([(1, b"cidata".ljust(32))], [(1, b"OTHER".ljust(32))], [(1, I.VOLUME_ID), (2, I.VOLUME_ID)],
                   [(2, I.VOLUME_ID)], [(0, I.VOLUME_ID), (1, I.VOLUME_ID)],
                   [(1, b"CIDATA2".ljust(32))], [(7, I.VOLUME_ID)]):
            with self.subTest(vd=vd), self.assertRaises(_Stop):
                I.check_image(iso(vd))
        good = iso([(1, I.VOLUME_ID)])
        for image in (good[:-I.SECTOR], good + b"x", good[:16 * I.SECTOR] + b"\0" * (3 * I.SECTOR)):
            with self.assertRaises(_Stop):
                I.check_image(image)


class RunTest(unittest.TestCase):
    def guard(self):
        pass

    def test_timeout_kills_and_reaps(self):
        started = []
        real = I.subprocess.Popen

        def spy(*a, **kw):
            p = real(*a, **kw)
            started.append(p)
            return p
        with mock.patch.object(I.subprocess, "Popen", spy), self.assertRaises(_Stop):
            I._run((sys.executable, "-I", "-c", "import time; time.sleep(30)"),
                   b"", 10, self.guard, timeout=0.3)
        self.assertEqual(len(started), 1)
        self.assertIsNotNone(started[0].returncode)

    def test_output_bound_and_failure(self):
        with self.assertRaises(_Stop):
            I._run((sys.executable, "-I", "-c", "import sys; sys.stdout.write('x'*100000)"),
                   b"", 10, self.guard)
        with self.assertRaises(_Stop):
            I._run((sys.executable, "-I", "-c", "raise SystemExit(1)"), b"", 10, self.guard)
        with self.assertRaises(_Stop):
            I._run((sys.executable, "-I", "-c", "pass"), b"", 10, self.guard)
        self.assertEqual(I._run((sys.executable, "-I", "-c",
                                 "import sys; sys.stdout.write(sys.stdin.read())"),
                                b"abc", 10, self.guard), b"abc")

    def test_guard_interrupts_and_reaps(self):
        started = []
        real = I.subprocess.Popen

        def spy(*a, **kw):
            p = real(*a, **kw)
            started.append(p)
            return p
        calls = []

        def guard():
            calls.append(1)
            if len(calls) > 3:
                raise _Stop("guard")
        with mock.patch.object(I.subprocess, "Popen", spy), self.assertRaises(_Stop) as cm:
            I._run((sys.executable, "-I", "-c", "import time; time.sleep(30)"), b"", 10, guard)
        self.assertEqual(cm.exception.args[0], "guard")
        self.assertIsNotNone(started[0].returncode)


class StagePortableTest(TP.Base):
    """Drive I.stage with the tool replaced; real checks otherwise."""

    def setUp(self):
        super().setUp()
        self.accepts = []

    fresh = TN.NoCloudTest.fresh
    accept = TN.NoCloudTest.accept

    def istage(self, **kw):
        return I.stage(self.parent, TP.RUN, TP.PAIRS, TP.SCRIPT, TP.BINARY, TP.BOOT, PINS,
                       kw.get("guard", self.guard), self.accept)

    def test_bad_image_or_readback_never_accepts(self):
        for k, run in enumerate((lambda argv, data, limit, guard: b"x" * I.SECTOR,
                                 lambda argv, data, limit, guard: (_ for _ in ()).throw(_Stop("iso-tool")))):
            self.fresh("p%d" % k)
            with mock.patch.object(I, "_trusted_tool", lambda: None), \
                    mock.patch.object(I, "_run", run), self.assertRaises(_Stop):
                self.istage()
            self.assertEqual(self.accepts, [])

    def test_fifo_substitution_refused(self):
        self.fresh("fifo")
        d = os.path.join(self.parent, "m")
        os.mkdir(d, 0o700)
        os.mkfifo(os.path.join(d, "plan"), 0o600)
        with self.assertRaises(_Stop):
            N._read(d, "plan", 4096, self.guard)
        p = os.path.join(d, "plain")
        with open(p, "wb") as f:
            f.write(b"x")
        os.chmod(p, 0o644)
        with self.assertRaises(_Stop):
            N._read(d, "plain", 4096, self.guard)
        os.chmod(p, 0o600)
        os.link(p, os.path.join(d, "alias"))
        with self.assertRaises(_Stop):
            N._read(d, "plain", 4096, self.guard)


    @unittest.skipUnless(sys.platform == "darwin" and os.path.isfile(I.TOOL),
                         "requires trusted macOS /usr/bin/bsdtar")
    def test_both_real_isos_through_stage(self):
        self.assertEqual(self.istage(), "accepted")
        (released,) = self.accepts
        self.assertEqual(len(released), 2)
        for i, (image, digest) in enumerate(released):
            self.assertEqual(digest, hashlib.sha256(image).hexdigest())
            I.check_image(image)
            media = os.path.join(self.parent, "side%d" % i, "media")
            with open(os.path.join(media, "plan"), "rb") as f:
                expected = (hashlib.sha256(f.read()).hexdigest(),) + PINS
            meta = N.meta_data(TP.RUN, i)
            user = N.user_data(L.render(TP.BOOT, expected))
            readback = I.parse(I._run(I.READ, image, I.TAR_MAX, self.guard))
            self.assertEqual(readback, TN.media_files(media, meta, user))
        self.assertNotEqual(released[0][0], released[1][0])


if __name__ == "__main__":
    unittest.main()
