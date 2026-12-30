"""Inert tests for lab/wonton/offline.py (temporary dirs, no network)."""

import copy
import importlib.util
import json
import os
import tempfile
from pathlib import Path
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "wonton_offline", os.path.join(os.path.dirname(os.path.abspath(__file__)), "offline.py")
)
offline = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(offline)
Refused = offline.Refused

NS = "probe-0123456789abcdef"
EPOCH = "0f" * 16
KEYS = ("slots/minor/1", "volumes/pvc1", "slots/minor/65535")


class Service:
    """Fake serial CAS=0 OpenWonton create endpoint."""

    def __init__(self, start=10, fail_at=None, mutate=None):
        self.index = start
        self.calls = []
        self.fail_at = fail_at
        self.mutate = mutate

    def __call__(self, key, record_hex):
        self.calls.append((key, record_hex))
        n = len(self.calls)
        if self.fail_at == n:
            raise TimeoutError("lost reply secret-data")
        self.index += 3
        reply = {
            "Namespace": NS,
            "Path": "drbd-csi/" + key,
            "CreateIndex": self.index,
            "ModifyIndex": self.index,
            "Items": {"record": record_hex},
        }
        if self.mutate:
            reply = self.mutate(n, reply)
        return reply


def updated(seeds):
    cur = copy.deepcopy(seeds)
    last = cur["slots"][-1]["created"]
    cur["slots"][0]["modified"] = last + 5
    cur["slots"][0]["record"] = "abcd"
    return cur


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = os.path.join(self.tmp.name, "r")
        os.mkdir(self.root, 0o700)
        os.chmod(self.root, 0o700)
        self.retired = []
        self.seen = []

    def files(self):
        return sorted(os.listdir(self.root))

    def retire(self, seeds, current):
        # Original evidence must be visible before the effect.
        self.seen.append(self.files())
        self.retired.append((seeds, current))
        return True

    def compare(self, transform=None, cur=updated, retire=None):
        def cb(seeds):
            self.got = copy.deepcopy(seeds)
            s = copy.deepcopy(seeds)
            c = cur(copy.deepcopy(seeds))
            if transform:
                s, c = transform(s, c)
            return s, c, retire or self.retire

        return cb

    def run_ok(self, svc=None, **kw):
        svc = svc or Service()
        offline.rehearse(self.root, NS, EPOCH, KEYS, svc, self.compare(**kw))
        return svc

    def refuse(self, svc=None, keys=KEYS, **kw):
        svc = svc or Service()
        with self.assertRaises(Refused) as cm:
            offline.rehearse(self.root, NS, EPOCH, keys, svc, self.compare(**kw))
        self.assertEqual(str(cm.exception), "refused")
        self.assertIsNone(cm.exception.__cause__)
        self.assertTrue(cm.exception.__suppress_context__)
        return svc


class Success(Base):
    def test_manifest_format_and_order(self):
        svc = self.run_ok()
        self.assertEqual(svc.calls, [("meta/epoch", EPOCH)] + [(k, "") for k in KEYS])
        self.assertEqual(
            self.got,
            {
                "generation": {"namespace": NS, "epoch": EPOCH},
                "epoch_index": 13,
                "slots": [
                    {"key": k, "created": 16 + 3 * i, "modified": 16 + 3 * i, "record": ""}
                    for i, k in enumerate(KEYS)
                ],
            },
        )
        self.assertEqual(len(self.retired), 1)
        self.assertEqual(self.retired[0][1]["slots"][0]["record"], "abcd")
        expected = ["000-plan.json"] + ["%03d-receipt.json" % i for i in range(1, 5)]
        self.assertEqual(self.seen, [expected])
        for name in expected:
            st = os.stat(os.path.join(self.root, name))
            self.assertEqual(st.st_mode & 0o777, 0o600)
        plan = json.loads(Path(self.root, "000-plan.json").read_text())
        self.assertEqual(plan, {"namespace": NS, "epoch": EPOCH, "keys": list(KEYS)})

    def test_plan_persisted_before_first_create(self):
        seen = []

        def create(key, rec):
            seen.append(self.files())
            raise OSError("x")

        with self.assertRaises(Refused):
            offline.rehearse(self.root, NS, EPOCH, KEYS, create, self.compare())
        # Assertions inside create would also be translated into Refused.
        self.assertEqual(seen, [["000-plan.json"]])

    def test_short_writes_complete_before_retirement(self):
        write = os.write
        with mock.patch.object(offline.os, "write", lambda fd, data: write(fd, data[:7])):
            self.run_ok()
        self.assertEqual(len(self.retired), 1)

    def test_receipt_persisted_before_next_create(self):
        svc = Service()
        counts = []
        orig = svc.__call__

        def create(key, rec):
            counts.append(len(self.files()))
            return orig(key, rec)

        offline.rehearse(self.root, NS, EPOCH, KEYS, create, self.compare())
        self.assertEqual(counts, [1, 2, 3, 4])

    def test_compare_gets_detached_copy(self):
        def cb(seeds):
            s = copy.deepcopy(seeds)
            seeds["slots"].clear()
            return s, updated(s), self.retire

        offline.rehearse(self.root, NS, EPOCH, KEYS, Service(), cb)
        self.assertEqual(len(self.retired), 1)


class Inputs(Base):
    def test_bad_inputs(self):
        cases = [
            (NS, EPOCH, ()),
            (NS, EPOCH, list(KEYS)),
            (NS, EPOCH, ("slots/minor/0",)),
            (NS, EPOCH, ("slots/minor/01",)),
            (NS, EPOCH, ("slots/minor/65536",)),
            (NS, EPOCH, ("volumes/Abc",)),
            (NS, EPOCH, ("volumes/" + "a" * 25,)),
            (NS, EPOCH, ("meta/epoch",)),
            (NS, EPOCH, ("../x",)),
            (NS, EPOCH, ("volumes/a", "volumes/a")),
            (NS, EPOCH, tuple("volumes/v%d" % i for i in range(17))),
            ("probe-0123", EPOCH, KEYS),
            ("probe-0123456789ABCDEF", EPOCH, KEYS),
            (NS, "0" * 32, KEYS),
            (NS, "0F" * 16, KEYS),
        ]
        for ns, ep, keys in cases:
            svc = Service()
            with self.subTest(ns=ns, ep=ep, keys=keys), self.assertRaises(Refused):
                offline.rehearse(self.root, ns, ep, keys, svc, self.compare())
            self.assertEqual(svc.calls, [])
            self.assertEqual(self.files(), [])

    def test_root_not_private_or_not_empty(self):
        os.chmod(self.root, 0o755)
        svc = self.refuse()
        self.assertEqual(svc.calls, [])
        os.chmod(self.root, 0o700)
        open(os.path.join(self.root, "stale"), "w").close()
        svc = self.refuse()
        self.assertEqual(svc.calls, [])

    def test_restart_and_stale_receipts_refused(self):
        self.run_ok()
        before = {n: Path(self.root, n).read_bytes() for n in self.files()}
        svc = self.refuse()
        self.assertEqual(svc.calls, [])
        after = {n: Path(self.root, n).read_bytes() for n in self.files()}
        self.assertEqual(before, after)


class Faults(Base):
    def assert_stopped(self, svc, n):
        self.assertEqual(len(svc.calls), n)
        self.assertEqual(self.retired, [])

    def test_lost_reply(self):
        for n in (1, 3):
            self.setUp()
            svc = self.refuse(Service(fail_at=n))
            self.assert_stopped(svc, n)
            self.assertEqual(len(self.files()), n)

    def test_bad_replies(self):
        muts = {
            "identity": lambda r: dict(r, Namespace="probe-ffffffffffffffff"),
            "path": lambda r: dict(r, Path="drbd-csi/volumes/other"),
            "modify": lambda r: dict(r, ModifyIndex=r["ModifyIndex"] + 1),
            "zero": lambda r: dict(r, CreateIndex=0, ModifyIndex=0),
            "bool": lambda r: dict(r, CreateIndex=True, ModifyIndex=True),
            "float": lambda r: dict(r, CreateIndex=1.0 * r["CreateIndex"]),
            "huge": lambda r: dict(r, CreateIndex=1 << 64, ModifyIndex=1 << 64),
            "replay": lambda r: dict(r, CreateIndex=13, ModifyIndex=13),
            "value": lambda r: dict(r, Items={"record": "00"}),
            "extra": lambda r: dict(r, Extra=1),
            "notdict": lambda r: [r],
        }
        for name, f in muts.items():
            with self.subTest(name):
                self.setUp()
                svc = self.refuse(Service(mutate=lambda n, r: f(r) if n == 2 else r))
                self.assert_stopped(svc, 2)
                self.assertEqual(len(self.files()), 2)

    def test_stalled_receipt_write_stops_before_next_create(self):
        write = os.write
        svc = Service()

        def stalled(fd, data):
            if svc.calls:
                return 0
            return write(fd, data)

        with mock.patch.object(offline.os, "write", stalled):
            self.refuse(svc)
        self.assert_stopped(svc, 1)
        self.assertFalse(hasattr(self, "got"))

    def test_failure_to_sync(self):
        with mock.patch.object(offline.os, "fsync", side_effect=OSError("disk")):
            svc = self.refuse()
        self.assert_stopped(svc, 0)

    def test_sync_failure_after_first_receipt(self):
        real = os.fsync
        count = [0]

        def flaky(fd):
            count[0] += 1
            if count[0] == 3:  # receipt 1 file sync
                raise OSError("disk")
            return real(fd)

        with mock.patch.object(offline.os, "fsync", side_effect=flaky):
            svc = self.refuse()
        self.assert_stopped(svc, 1)

    def test_partial_or_mutated_file_before_retire(self):
        def corrupt(name, data):
            def cur(seeds):
                p = os.path.join(self.root, name)
                os.chmod(p, 0o600)
                with open(p, "wb") as f:
                    f.write(data)
                return updated(seeds)

            return cur

        for name, data in [
            ("000-plan.json", b'{"keys":[]}\n'),
            ("002-receipt.json", b"{"),
            ("004-receipt.json", b""),
        ]:
            with self.subTest(name):
                self.setUp()
                self.refuse(cur=corrupt(name, data))
                self.assertEqual(self.retired, [])

    def test_damaged_receipt_never_reaches_compare(self):
        svc = Service()
        def create(key, record):
            if key == KEYS[-1]:
                Path(self.root, "001-receipt.json").write_bytes(b"{")
            return svc(key, record)
        self.refuse(create)
        self.assertFalse(hasattr(self, "got"))

    def test_swapped_receipts(self):
        def cur(seeds):
            a = os.path.join(self.root, "002-receipt.json")
            b = os.path.join(self.root, "003-receipt.json")
            da, db = Path(a).read_bytes(), Path(b).read_bytes()
            Path(a).write_bytes(db)
            Path(b).write_bytes(da)
            return updated(seeds)

        self.refuse(cur=cur)
        self.assertEqual(self.retired, [])

    def test_extra_or_missing_file(self):
        def extra(seeds):
            open(os.path.join(self.root, "005-receipt.json"), "w").close()
            return updated(seeds)

        def missing(seeds):
            os.unlink(os.path.join(self.root, "004-receipt.json"))
            return updated(seeds)

        for cur in (extra, missing):
            self.setUp()
            self.refuse(cur=cur)
            self.assertEqual(self.retired, [])

    def test_omit_each_key_from_both(self):
        for i in range(len(KEYS)):
            with self.subTest(i):
                self.setUp()

                def drop(s, c, i=i):
                    del s["slots"][i]
                    del c["slots"][i]
                    return s, c

                self.refuse(transform=drop)
                self.assertEqual(self.retired, [])

    def test_jointly_truncated_history(self):
        def trunc(s, c):
            s["slots"] = s["slots"][:1]
            c["slots"] = c["slots"][:1]
            return s, c

        self.refuse(transform=trunc)
        self.assertEqual(self.retired, [])

    def test_mutated_callback_inputs(self):
        def t(fs, fc):
            return lambda s, c: (fs(s) or s, fc(c) or c)

        noop = lambda m: None
        cases = {
            "seed_created": t(lambda s: s["slots"][1].update(created=99, modified=99), noop),
            "seed_record": t(lambda s: s["slots"][0].update(record="00"), noop),
            "seed_epoch_index": t(lambda s: s.update(epoch_index=12), noop),
            "seed_bool": t(lambda s: s.update(epoch_index=True), noop),
            "seed_extra": t(lambda s: s.update(x=1), noop),
            "replacement_epoch": t(
                lambda s: s["generation"].update(epoch="1f" * 16),
                lambda c: c["generation"].update(epoch="1f" * 16),
            ),
            "cur_generation": t(noop, lambda c: c["generation"].update(namespace="probe-" + "1" * 16)),
            "cur_epoch_index": t(noop, lambda c: c.update(epoch_index=c["epoch_index"] + 1)),
            "cur_reorder": t(noop, lambda c: c["slots"].reverse()),
            "cur_created": t(noop, lambda c: c["slots"][2].update(created=1)),
            "cur_key": t(noop, lambda c: c["slots"][1].update(key="volumes/zz")),
            "cur_extra_slot": t(noop, lambda c: c["slots"].append(dict(c["slots"][0], key="volumes/x"))),
            "cur_float": t(noop, lambda c: c["slots"][0].update(modified=1.5)),
            "cur_record_upper": t(noop, lambda c: c["slots"][0].update(record="ABCD")),
            "cur_not_dict": lambda s, c: (s, [c]),
        }
        for name, tr in cases.items():
            with self.subTest(name):
                self.setUp()
                self.refuse(transform=tr)
                self.assertEqual(self.retired, [])

    def test_lost_or_malformed_compare(self):
        def raises(seeds):
            raise RuntimeError("secret")

        for cb in (raises, lambda s: None, lambda s: (s, s), lambda s: (s, updated(s), None)):
            self.setUp()
            with self.assertRaises(Refused) as cm:
                offline.rehearse(self.root, NS, EPOCH, KEYS, Service(), cb)
            self.assertNotIn("secret", repr(cm.exception))
            self.assertEqual(self.retired, [])

    def test_retire_must_return_exact_true(self):
        for ret in (1, "True", None, False):
            self.setUp()
            self.refuse(retire=lambda s, c, ret=ret: ret)

        def boom(s, c):
            raise RuntimeError("secret")

        self.setUp()
        self.refuse(retire=boom)


if __name__ == "__main__":
    unittest.main()
