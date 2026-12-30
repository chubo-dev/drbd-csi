"""Bounded host-side provision RPC for the disabled issue 12 experiment.

Not wired to any launcher. Drives one fresh `exec /root/initial-provision`
helper per stage (setup, inspect, create; side 0 then 1) through the
original _Experiment peers, custody and deadline. Never retries, never
authorizes storage, never returns authority.

Future trusted guest duties (metadata.md, not implemented here): `setup`
runs only the gated pool setup and reports the independently saved PV, VG
and pool UUIDs; `inspect` re-reads an independent LVM inventory and must
match setup; `create` runs apply-create-pair once with a leading `--run RUN`
(the controller's predesignated BlankTrial.run) and the durable VG POOL,
requires the exact run-bound v4 intent and its create-observed witness
(v3 never accepted; no wire change here), reports the LV
UUID from an independent report, keeps the original pins and deactivates
the VG before replying.
"""

import os
import select

import initial
import initial_blank as B
import initial_ssh

REMOTE = "exec /root/initial-provision"
MAX = 512
_Stop = B._Stop
_OPS = ("setup", "inspect", "create")


def _lvm(x):
    return type(x) is str and bool(initial._LVM.match(x))


def _call(c, prefix, g, ident, req):
    """One helper: ready, one atomic request, one reply line, EOFs, exit 0."""
    p = B._spawn(c, prefix + (REMOTE,))
    try:
        boot = B._ready(p, g, ident[0], ident[1])
        if boot != ident[2]:
            raise _Stop("rpc-boot")
        fi, fo, fe = p.stdin.fileno(), p.stdout.fileno(), p.stderr.fileno()
        if len(req) > MAX or not select.select([], [fi], [], 0)[1]:
            raise _Stop("rpc-write")
        B._fresh(g)
        if p.poll() is not None or select.select([fo, fe], [], [], 0)[0]:
            raise _Stop("rpc-unsolicited")
        try:
            n = os.write(fi, req)
        except OSError:
            raise _Stop("rpc-write") from None
        if n != len(req):
            raise _Stop("rpc-write")
        p.stdin.close()
        out, open_ = b"", {fo, fe}
        while open_:
            rl, _ = B._tick(g, sorted(open_))
            if fe in rl:
                ch = B._chunk(fe, 1, eof_ok=True)
                if ch:
                    raise _Stop("rpc-stderr")
                if ch == b"":
                    open_.discard(fe)
            if fo in rl:
                ch = B._chunk(fo, MAX + 1 - len(out), eof_ok=True)
                if ch == b"":
                    open_.discard(fo)
                out += ch or b""
                if len(out) > MAX or b"\n" in out[:-1]:
                    raise _Stop("rpc-protocol")
        while p.poll() is None:
            B._tick(g)
        if type(p.returncode) is not int or p.returncode != 0:
            raise _Stop("rpc-exit")
        for f in (p.stdout, p.stderr):
            f.close()
        p = None
        c.outstanding -= 1
        B._fresh(g)
        if not out.endswith(b"\n"):
            raise _Stop("rpc-protocol")
        try:
            return out[:-1].decode("ascii")
        except UnicodeDecodeError:
            raise _Stop("rpc-protocol") from None
    except BaseException:
        if p is not None:
            B._end(p, c)
        c.poisoned = True  # poison on any ambiguity; no retry
        raise


def _run_provision(exp, factory, *, reboot=False):
    trial, ctl = exp._trial, exp._ctl
    st = {"next": 0, "dead": False, "pins": [None, None]}

    def peer(i, op, g):
        if st["dead"] or st["next"] != 3 * i + _OPS.index(op):
            st["dead"] = True
            raise _Stop("rpc-order")
        st["next"] += 1
        try:
            if (exp._trial is not trial or ctl._trial is not trial or exp._ctl is not ctl
                    or any(d is None for d in trial._disk) or len(trial._dpins) != 2):
                raise _Stop("rpc-custody")
            peers = ctl._peers
            pl, s, c, ident, known = peers[i]
            uuid, host, boot = trial._disk[i]
            if (pl.host, pl.uuid) != (host, uuid):
                raise _Stop("rpc-custody")
            g()
            guard = B._Guard(s, peers[1 - i][1], [], g)
            prefix = initial_ssh._ssh_prefix((pl.port, ident, known))
            head = (op, ctl._run, str(i))
            words = list(head) + [h for h, _ in ctl._pairs] + [uuid, boot]
            if op == "create":
                pre = trial._pre[i]
                if pre is None or pre[:3] != trial._disk[i]:
                    raise _Stop("rpc-pre")
                words += list(pre[3:])
            req = ("provision-v1 " + " ".join(words) + "\n").encode("ascii")
            line = _call(c, prefix, guard, tuple(x.encode("ascii") for x in (host, uuid, boot)), req)
            f = line.split(" ")
            want = 11 if op == "create" else 10
            if (len(f) != want or f[0] != "result-v1" or tuple(f[1:4]) != head
                    or f[4:7] != [host, uuid, boot] or not all(_lvm(x) for x in f[7:])
                    or len(set(f[7:])) != len(f[7:])):
                raise _Stop("rpc-protocol")
            pv, vg, pool = f[7:10]
            other = st["pins"][1 - i]
            if other is not None and set(other) & set(f[7:]):
                raise _Stop("rpc-duplicate")
            if op == "setup":
                if st["pins"][i] is not None:
                    raise _Stop("rpc-order")
                st["pins"][i] = (pv, vg, pool)
                g()
                return None
            if (pv, vg, pool) != st["pins"][i]:
                raise _Stop("rpc-drift")
            if op == "inspect":
                g()
                return (uuid, host, boot, vg, pool)
            if (vg, pool) != tuple(trial._pre[i][3:]):
                raise _Stop("rpc-drift")
            lv = f[10]
            if other is not None and trial._made[1 - i] is not None and lv in trial._made[1 - i]:
                raise _Stop("rpc-duplicate")
            st["pins"][i] = (pv, vg, pool, lv)
            g()
            return (uuid, host, boot, vg, pool, lv)
        except BaseException:
            st["dead"] = True
            raise

    def create(i, run, g):
        if run != ctl._run:
            st["dead"] = True
            raise _Stop("rpc-run")
        return peer(i, "create", g)

    exp.run(factory, lambda i, g: peer(i, "setup", g), lambda i, g: peer(i, "inspect", g),
            create, reboot=reboot)
    if st["dead"] or st["next"] != 6:
        raise _Stop("rpc-order")
    exp._provision_pvs = tuple(p[0] for p in st["pins"])  # private; later binding
