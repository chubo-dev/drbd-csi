"""Inert tests for initial_pair_rpc: real _Experiment, journal, custody, blank
pipe children and an inert local Python fake provision guest. No VM, ssh,
device, storage or live path."""

import os
import subprocess
import sys
from unittest import mock
import unittest

import initial_pair_rpc as P
import test_initial_pair_experiment as TE
from test_initial import MADE, PRE

_Stop = TE._Stop
PV = ("PV0000-aaaa-bbbb-cccc-dddd-eeee-pv0000", "PV1111-aaaa-bbbb-cccc-dddd-eeee-pv1111")
STAGES = [(op, i) for i in (0, 1) for op in P._OPS]

GUEST = """
import sys, time
sys.stdout.write(%(ready)r); sys.stdout.flush()
time.sleep(%(pre)r)
data = sys.stdin.buffer.read()
if data != %(req)r:
    sys.exit(3)
if %(marker)r:
    open(%(marker)r, "x").close()
time.sleep(%(stall)r)
sys.stderr.write(%(err)r); sys.stderr.flush()
sys.stdout.write(%(reply)r); sys.stdout.flush()
sys.exit(%(code)r)
"""


class RpcTest(unittest.TestCase):
    _close = TE.ExperimentTest._close
    ids = TE.ExperimentTest.ids
    files = TE.ExperimentTest.files
    factory = TE.ExperimentTest.factory

    def setUp(self):
        TE.ExperimentTest.setUp(self)
        self.argvs, self.frames, self.mut = [], [], {}

    def spawn(self, argv, **kw):
        if argv[-1] != P.REMOTE:
            return TE.ExperimentTest.spawn(self, argv, **kw)
        k = len(self.argvs)
        self.argvs.append(list(argv))
        op, i = STAGES[k]
        run, ids = self.exp._ctl._run, self.ids(i)
        head = f"{op} {run} {i}"
        req = f"provision-v1 {head} {TE.HOSTS[0]} {TE.HOSTS[1]} {ids[0]} {ids[2]}"
        if op == "create":
            req += " " + " ".join(PRE[i][3:])
        req += "\n"
        reply = f"result-v1 {head} {ids[1]} {ids[0]} {ids[2]} {PV[i]} " + " ".join(PRE[i][3:])
        if op == "create":
            reply += " " + MADE[i][5]
        reply += "\n"
        self.frames.append((req, reply))
        a = dict(marker=None, ready=f"ready-v1 {ids[1]} {ids[0]} {ids[2]}\n", pre=0.0, req=req.encode(),
                 stall=0.0, err="", reply=reply, code=0)
        a.update(self.mut.get(k, {}))
        if callable(a["reply"]):
            a["reply"] = a["reply"](reply)
        return subprocess.Popen([sys.executable, "-I", "-B", "-c", GUEST % a], **kw)

    def prov(self, **kw):
        return P._run_provision(self.exp, self.factory, **kw)

    def bad(self, upto):
        with self.assertRaises(_Stop):
            self.prov()
        self.assertTrue(self.exp._poisoned and self.exp._ctl._trial._poisoned)
        self.assertEqual(len(self.argvs), upto + 1)  # no successor request
        for c in self.obs._cust:
            self.assertTrue(c.poisoned)
            self.assertEqual(c.outstanding, 0)
        self.assertIsNone(self.exp._provision_pvs)

    def test_success_six_operations(self):
        self.assertIsNone(self.prov())
        self.assertEqual(len(self.argvs), 6)
        for k, argv in enumerate(self.argvs):
            self.assertEqual(argv[-1], "exec /root/initial-provision")
            i = k // 3
            endpoint = (self.h.plans[i].port, "/i%d" % i, "/k%d" % i)
            self.assertEqual(tuple(argv[:-1]), P.initial_ssh._ssh_prefix(endpoint))
        self.assertNotEqual(self.argvs[0][:-1], self.argvs[3][:-1])
        self.assertTrue(self.frames[2][0].endswith(" ".join(PRE[0][3:]) + "\n"))
        self.assertEqual(self.exp._provision_pvs, PV)
        names = sorted(n.split("-")[0] for n in os.listdir(self.d))
        self.assertEqual(names.count("made"), 2)
        self.assertEqual(names.count("pre"), 2)
        self.assertTrue(all(c.sealed and not c.poisoned and c.outstanding == 0
                            for c in self.obs._cust))

        with self.assertRaises(_Stop):
            self.prov()
        self.assertIsNone(self.exp._provision_pvs)

    def test_wrong_boot_before_request(self):
        self.mut[0] = dict(ready=f"ready-v1 {TE.HOSTS[0]} {TE.UUIDS[0]} {TE.BOOTS[1]}\n", req=b"")
        self.bad(0)

    def test_unsolicited_output(self):
        self.mut[0] = dict(ready=f"ready-v1 {TE.HOSTS[0]} {TE.UUIDS[0]} {TE.BOOTS[0]}\nx")
        self.bad(0)

    def test_bad_echo(self):
        self.mut[1] = dict(reply=lambda r: r.replace("inspect", "setup", 1))
        self.bad(1)

    def test_cross_peer_pv(self):
        self.mut[3] = dict(reply=lambda r: r.replace(PV[1], PV[0]))
        self.bad(3)

    def test_setup_drift(self):
        self.mut[1] = dict(reply=lambda r: r.replace(PV[0], PV[1]))
        self.bad(1)

    def test_partial_reply(self):
        self.mut[2] = dict(reply=lambda r: r[:-1])
        self.bad(2)

    def test_stderr(self):
        self.mut[0] = dict(err="e")
        self.bad(0)

    def test_nonzero_exit(self):
        self.mut[4] = dict(code=1)
        self.bad(4)

    def test_interrupted_while_blocked(self):
        marker = os.path.join(os.path.dirname(self.d), "received")
        self.mut[1] = dict(stall=30.0, marker=marker)
        tick = P.B._tick
        interrupted = []

        def interrupt(*args, **kw):
            if not interrupted and os.path.exists(marker):
                interrupted.append(os.write(self.pw, b"x"))
            return tick(*args, **kw)

        with mock.patch.object(P.B, "_tick", interrupt):
            self.bad(1)
        self.assertEqual(interrupted, [1])


if __name__ == "__main__":
    unittest.main()
