"""Issue 12 lab-only bridge: real paired blank scan into BlankTrial.provision_blank.

DISABLED. Not wired to any launcher, manifest or production path, pending a
separately reviewed long-lived containment. One trusted synchronous process.
Never accepts scan data from a caller; witnesses come only from the two held,
authenticated children driven through initial_blank._pair_core.
"""

import os
import select

import initial
import initial_blank as B
from initial_qmp import _Stop


class _PairProvision:
    """Private one-shot controller. Construct on a private journal directory
    with the exact ordered ((host, uuid), (host, uuid)) BEFORE either disk
    exists; the durable node 0 source record is written here. Then call
    run(...) exactly once. Any fault poisons controller, trial and both
    custodies; the external owner retains disposal. No retries."""

    def __init__(self, directory, pairs):
        if (type(pairs) is not tuple or len(pairs) != 2
                or any(type(p) is not tuple or len(p) != 2
                       or not all(type(x) is str and x for x in p) for p in pairs)
                or pairs[0][0] == pairs[1][0] or pairs[0][1] == pairs[1][1]):
            raise ValueError("invalid pair identities")
        self._pairs = self._designated = pairs
        self._pid = os.getpid()
        self._used = False
        self._peers = None
        self._poisoned = False
        self._trial = initial.BlankTrial(directory, (pairs[0][0], pairs[1][0]))
        self._run = self._trial.run
        self._check()

    def _check(self):
        if self._poisoned or self._trial._poisoned or os.getpid() != self._pid:
            raise _Stop("blank-custody")
        if (self._pairs is not self._designated or self._trial.run != self._run
                or self._trial._src is None):
            raise _Stop("blank-custody")
        self._trial._check()

    def _poison(self, peers=None):
        self._poisoned = True
        try:
            self._trial._poisoned = True
        except Exception:
            pass
        for e in peers or self._peers or ():
            try:
                e[2].poisoned = True
            except Exception:
                pass

    def run(self, acquire, custody_ok, setup, inspect, create):
        """Trusted factory owns fresh provisioning and cleanup, including
        failure before returning both original sessions. custody_ok checks
        the independent guardian, manifest and original handle identities.
        All callbacks are bounded and synchronous. Each future storage caller
        must check guard() again immediately before dispatch and while waiting.
        No such caller or live containment is enabled here."""
        peers = None
        try:
            if self._used:
                raise _Stop("blank-replay")
            self._used = True
            self._check()
            if not all(callable(f) for f in (acquire, custody_ok, setup, inspect, create)):
                raise _Stop("blank-config")
            peers = acquire(self._run)
            if (type(peers) is not tuple or len(peers) != 2
                    or any(type(e) is not tuple or len(e) != 5 for e in peers)):
                peers = None
                raise _Stop("blank-config")
            self._peers = peers
            self._check()
            for (host, uuid), e in zip(self._pairs, peers):
                if getattr(e[0], "host", None) != host or getattr(e[0], "uuid", None) != uuid:
                    raise _Stop("blank-identity")
            pairs = self._pairs
            hosts = [h for h, _ in pairs]
            deadline = peers[0][1].deadline
            pinned = tuple((s.proc, s.pins, s.parent, s.inp, s.out, pl.port, pl.dir_fd)
                           for pl, s, _, _, _ in peers)

            def intact():
                self._check()
                if self._pairs != pairs or self._peers is not peers:
                    raise _Stop("blank-custody")
                for i, (pl, s, c, _, _) in enumerate(peers):
                    proc, pins, parent, inp, out, port, dfd = pinned[i]
                    if ((pl.host, pl.uuid) != pairs[i] or (pl.port, pl.dir_fd) != (port, dfd)
                            or s.proc is not proc or s.pins is not pins
                            or (s.parent, s.inp, s.out) != (parent, inp, out)
                            or s.deadline != deadline or c.sealed or c.poisoned):
                        raise _Stop("blank-custody")

            def external():
                intact()
                if custody_ok() is not True:
                    raise _Stop("blank-custody")
                intact()
                return True

            def body(step, boots, guard):
                def g():
                    try:
                        if self._poisoned:
                            raise _Stop("blank-custody")
                        guard()
                        # No callback after this final check of both channels.
                        intact()
                        for _, s, _, _, _ in peers:
                            s._live()
                            if s.rbuf or select.select([s.out], [], [], 0)[0]:
                                raise _Stop("blank-custody")
                    except BaseException:
                        # Latched: a swallowed failure still stops later effects.
                        self._poisoned = True
                        raise

                def inspect_disk(i):
                    g()
                    return (self._pairs[i][1], hosts[i], boots[i].decode("ascii"))

                def scan(i):
                    g()
                    if step(i) != boots[i]:
                        raise _Stop("blank-identity")
                    g()
                    return "blank-v1 %s %d\n" % (hosts[i], initial.BLANK_SIZE)

                def setup_w(i):
                    g()
                    r = setup(i, g)
                    g()
                    return r

                def inspect_w(j):
                    g()
                    t = inspect(j, g)
                    g()
                    return t

                def create_w(j, run):
                    g()
                    if run != self._run:
                        raise _Stop("blank-custody")
                    t = create(j, run, g)
                    g()
                    return t

                self._trial.provision_blank(inspect_disk, scan, setup_w, inspect_w, create_w)
                g()

            B._pair_core(peers, external, body, _bind=(self._run, (hosts[0], hosts[1])))
            self._check()
        except BaseException as e:
            self._poison(peers)
            if isinstance(e, _Stop):
                raise
            raise _Stop("blank-internal") from None
