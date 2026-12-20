"""Tests for initial_disks.py with dummy sparse qcow2 headers. No qemu-img,
QEMU or lsof. Run: python3 -m unittest test_initial_disks"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import initial_disks as D  # noqa: E402

C = D.CLUSTER


def qcow2(path, size, backing=None, trunc=4 * C, fmt=b"qcow2", ext=b"", **over):
    """Write a sparse fake fresh qcow2 v3 header like qemu-img 9.1 creates."""
    f = dict(magic=b"QFI\xfb", version=3, b_off=0, b_size=0, cbits=16, size=size, crypt=0,
             l1_size=-(-size // (C * C // 8)), l1_off=3 * C, rc_off=C, rc_clusters=1,
             nb_snap=0, snap_off=0, incompat=0, compat=0, autoclear=0, order=4, hlen=112)
    exts = ext
    if backing is not None:
        exts += struct.pack(">II", D.EXT_BACKING_FORMAT, len(fmt)) + fmt.ljust(8, b"\0")
    exts += struct.pack(">II", 0, 0)
    if backing is not None:
        f["b_off"], f["b_size"] = 112 + len(exts), len(backing)
    f.update(over)
    hdr = D._HDR.pack(*f.values()) + b"\0" * 8 + exts + (backing or b"")
    with open(path, "wb") as fh:
        fh.write(hdr)
        fh.truncate(trunc)


class Header(unittest.TestCase):
    def setUp(self):
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.p = os.path.join(self.dir, "x.qcow2")
        self.base = b"/abs/base.qcow2"

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def check(self, size, expected, **kw):
        qcow2(self.p, size, **kw)
        fd = os.open(self.p, os.O_RDONLY)
        try:
            D.check_qcow2(fd, size, expected)
        finally:
            os.close(fd)

    def test_good(self):
        self.check(D.OVERLAY_SIZE, self.base, backing=self.base)
        self.check(D.DATA_SIZE, None)

    def test_rejects(self):
        cases = [
            dict(magic=b"QFI\xfa"), dict(version=2), dict(cbits=17), dict(crypt=1),
            dict(nb_snap=1), dict(snap_off=C), dict(incompat=4), dict(incompat=1),
            dict(compat=1), dict(autoclear=2), dict(order=3), dict(hlen=120),
            dict(l1_off=C + 1), dict(rc_off=0), dict(l1_off=C), dict(l1_off=9 * C),
            dict(l1_size=0), dict(rc_clusters=0), dict(size=D.DATA_SIZE + C),
            dict(trunc=C), dict(trunc=100),
            dict(ext=struct.pack(">II", 0x44415441, 8) + b"/ext/dat"),
            dict(ext=struct.pack(">II", 0x0537BE77, 8) + b"\0" * 8),
        ]
        for kw in cases:
            with self.subTest(kw=kw), self.assertRaises(D.DiskError):
                qcow2(self.p, kw.get("size", D.DATA_SIZE), **{k: v for k, v in kw.items() if k != "size"})
                fd = os.open(self.p, os.O_RDONLY)
                try:
                    D.check_qcow2(fd, D.DATA_SIZE, None)
                finally:
                    os.close(fd)

    def test_backing_rejects(self):
        for kw, want in ((dict(backing=b"/abs/other.qcow2"), self.base),
                         (dict(backing=self.base + b"x"), self.base),
                         (dict(backing=self.base, fmt=b"raw"), self.base),
                         (dict(), self.base),
                         (dict(backing=self.base), None)):
            with self.subTest(kw=kw), self.assertRaises(D.DiskError):
                qcow2(self.p, D.OVERLAY_SIZE, **kw)
                fd = os.open(self.p, os.O_RDONLY)
                try:
                    D.check_qcow2(fd, D.OVERLAY_SIZE, want)
                finally:
                    os.close(fd)

    def test_base_digest(self):
        qcow2(self.p, 1 << 30)
        with open(self.p, "rb") as fh:
            good = hashlib.sha512(fh.read()).hexdigest()
        fd = os.open(self.p, os.O_RDONLY)
        try:
            pinned = D.check_base(fd, self.p, good)
            D.check_base_header(fd)
            D.check_base_identity(fd, self.p, pinned)
            for bad in ("0" * 128, good.upper(), good[:-1], None):
                with self.assertRaises(D.DiskError):
                    D.check_base(fd, self.p, bad)
        finally:
            os.close(fd)
        wfd = os.open(self.p, os.O_RDWR)
        try:
            with self.assertRaises(D.DiskError):
                D.check_base(wfd, self.p, good)
        finally:
            os.close(wfd)


class Opened(unittest.TestCase):
    exp = {(1, 10): "u", (1, 11): "u", (1, 12): "r", (2, 13): "r"}

    def rec(self, fd, a, dev, ino):
        return b"f%d\na%s\ntREG\nD0x%x\ni%d\n" % (fd, a, dev, ino)

    def good(self):
        return (b"p5\n" + self.rec(9, b"u", 1, 10) + self.rec(10, b"u", 1, 11)
                + self.rec(11, b"r", 1, 12) + self.rec(12, b"r", 2, 13))

    def test_match(self):
        self.assertTrue(D.opened_ok(self.good(), 5, self.exp))

    def test_mismatch(self):
        g = self.good()
        for bad in (g.replace(b"p5", b"p6"), g[:-1], g.replace(b"f10", b"f9"),
                    g + self.rec(13, b"r", 2, 13),
                    g.replace(b"au\ntREG\nD0x1\ni10", b"ar\ntREG\nD0x1\ni10"),
                    g.replace(b"ar\ntREG\nD0x2", b"au\ntREG\nD0x2"),
                    g.replace(b"i13", b"i14"), g.replace(b"tREG\nD0x2", b"tDIR\nD0x2"),
                    g.split(b"f12")[0], g + b"f14\n", b"", None):
            with self.subTest(bad=bad):
                self.assertFalse(D.opened_ok(bad, 5, self.exp))

    def test_run_files(self):
        for code, out, err, want in ((0, b"p5\n", b"", b"p5\n"), (0, b"p5\n", b"w", None),
                                     (1, b"", b"", None), (0, b"x" * 5000, b"", None)):
            r = subprocess.CompletedProcess([], code, out, err)
            with patch.object(subprocess, "run", return_value=r) as m:
                self.assertEqual(D.run_files(5, ["/a", "/b", "/c", "/d"]), want)
            self.assertEqual(m.call_args[0][0], [D.LSOF, "-nP", "-a", "-p", "5", "-FpfatDi",
                                                 "--", "/a", "/b", "/c", "/d"])
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("l", 2)):
            self.assertIsNone(D.run_files(5, ["/a"]))


if __name__ == "__main__":
    unittest.main()
