"""One-shot paired sparse-resync budget measurement for issue #10 (lab only).

Import-only; there is no CLI. From a single trusted controller, construct
`Measurement(run, hosts, made, init_boots, plan, samples)` BEFORE either
monitor starts, with the original retained run, ordered (LEFT, RIGHT) hosts,
the two witnessed create tuples `(vm_id, host, create_boot, vg, pool, lv)`,
the two retained init boot strings and the exact retained `agree2` plan
(with its final LF). Then call `collect(observe_pair, detached, intact)`
exactly once.

Callback contract (trusted caller boundary; this module cannot authenticate a
dishonest callback and grants no authority):

* `intact()` must return literally `True` while live custody, the journal and
  exclusion still hold. It is checked before and after every callback and
  before the result is returned.
* `observe_pair(argvs)` receives one tuple of two ordered argv tuples
  (node 0, node 1) for `guest_inventory monitor-copy`. The controller owns
  both concurrent read-only monitors during an independently authorized
  experiment and returns only after both succeeded and detached safely,
  as a tuple of two `(0, stdout_bytes, b"")` results from the original
  processes.
* `detached(i, argv)` is called for node 0 then node 1, only after both
  monitor outputs validated, with the exact `check-allocation-pair` argv.
  It returns one `(0, stdout_bytes, b"")` result.

Any failure, raised callback or reentry permanently poisons the instance
and suppresses every remaining probe and the result. Errors carry fixed
messages only; no raw lines, plan or identities. No transport, file reads,
storage or journal authority. Live measurement has not been executed.
"""

import fcntl
import math
import os
import select
import stat
import time

import copy_usage as cu
import initial as ini

TOOL = "guest_inventory"
WAIT = 0.1
CHUNK = 4096


class MeasureError(Exception):
    """Fixed-message failure. Never contains plan, run or output values."""


def _ok_result(r):
    return (
        type(r) is tuple
        and len(r) == 3
        and type(r[0]) is int
        and r[0] == 0
        and type(r[1]) is bytes
        and len(r[1]) <= cu.MAX_INPUT
        and type(r[2]) is bytes
        and r[2] == b""
    )


def _lines(raw, count):
    """Decode exact ASCII LF lines; return list of `count` lines or None."""
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if not text.endswith("\n"):
        return None
    lines = text[:-1].split("\n")
    if len(lines) != count:
        return None
    for x in lines:
        if x == "" or not x.isprintable():
            return None
    return lines


class Measurement:
    __slots__ = ("_run", "_hosts", "_made", "_boots", "_plan", "_samples", "_state")

    def __init__(self, run, hosts, made, init_boots, plan, samples):
        self._state = "dead"
        ok = (
            type(run) is str and bool(ini._RUN.match(run)) and bool(run.strip("0"))
            and type(hosts) is tuple and len(hosts) == 2
            and all(type(h) is str and ini._HOST.match(h) for h in hosts)
            and hosts[0] != hosts[1]
            and type(made) is tuple and len(made) == 2
            and all(ini._tuple_ok(made[i], 6, i, hosts) for i in range(2))
            and made[0][0] != made[1][0]
            and type(init_boots) is tuple and len(init_boots) == 2
            and all(type(b) is str and ini._boot_ok(b) for b in init_boots)
            and init_boots[0] != init_boots[1]
            and type(samples) is int
            and cu.MIN_SAMPLES <= samples <= cu.MAX_SAMPLES
            and type(plan) is str
            and ini._plan_ok(plan, run, hosts, made)
        )
        if ok:
            f = plan[:-1].split(" ")
            ok = (f[11], f[18]) == init_boots
        if not ok:
            raise MeasureError("measurement parameters refused")
        self._run = run
        self._hosts = hosts
        self._made = tuple(tuple(m) for m in made)
        self._boots = init_boots
        self._plan = plan
        self._samples = samples
        self._state = "ready"

    def _monitor_argv(self, i):
        _, host, _, vg, pool, _ = self._made[i]
        return (TOOL, "monitor-copy", vg, pool, host, str(self._samples))

    def _pair_argv(self, i):
        _, host, _, vg, pool, lv = self._made[i]
        return (TOOL, "check-allocation-pair", "--run", self._run, vg, pool, host,
                self._hosts[0], self._hosts[1], lv, self._boots[i], self._plan[:-1])

    def _guard(self, intact):
        if self._state != "busy" or intact() is not True or self._state != "busy":
            raise cu.Refused()

    def _call(self, intact, fn, *args):
        self._guard(intact)
        r = fn(*args)
        self._guard(intact)
        return r

    def collect(self, observe_pair, detached, intact):
        """Return the redacted comparison text or raise MeasureError."""
        if self._state != "ready":
            self._state = "dead"
            raise MeasureError("measurement already used")
        self._state = "busy"
        try:
            return self._collect(observe_pair, detached, intact)
        except Exception:
            # Raise outside the handler to discard even the callback context.
            pass
        finally:
            self._state = "dead"
        raise MeasureError("measurement refused")

    def _collect(self, observe_pair, detached, intact):
        need = cu.need
        need(callable(observe_pair) and callable(detached) and callable(intact))
        left, n = self._hosts[0], self._samples
        argvs = (self._monitor_argv(0), self._monitor_argv(1))
        res = self._call(intact, observe_pair, argvs)
        need(type(res) is tuple and len(res) == 2 and all(_ok_result(r) for r in res))
        # Node 0 is SyncSource (peer=1); node 1 is SyncTarget (peer=0).
        mons, expects = [], []
        for i in range(2):
            lines = _lines(res[i][1], n + 1)
            need(lines is not None)
            expects.append(cu.validate_monitor(lines, 1 - i, left))
            mons.append(lines)
        blocks = []
        for i in range(2):
            r = self._call(intact, detached, i, self._pair_argv(i))
            need(_ok_result(r))
            line = _lines(r[1], 1)
            need(line is not None)
            cu.check_detached(line[0], expects[i])
            blocks.append("\n".join(mons[i] + line) + "\n")
        self._guard(intact)
        out = cu.compare("".join(blocks).encode("ascii"), left)
        self._guard(intact)
        return out


def _fds_ok(fds):
    if not (type(fds) is tuple and len(fds) == 2
            and all(type(p) is tuple and len(p) == 2 for p in fds)):
        return False
    flat = [fd for p in fds for fd in p]
    if not all(type(fd) is int and fd >= 0 for fd in flat) or len(set(flat)) != 4:
        return False
    # Different descriptor numbers can read from the same pipe. A stdout
    # read could consume the only data and leave an aliased stderr at EOF.
    seen = set()
    for fd in flat:
        st = os.fstat(fd)
        identity = (st.st_dev, st.st_ino)
        if identity in seen:
            return False
        seen.add(identity)
        # Read-only inspection; flags are never changed here.
        if (not stat.S_ISFIFO(st.st_mode)
                or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                or os.get_blocking(fd)):
            return False
    return True


def _poison(measurement):
    if type(measurement) is Measurement:
        measurement._state = "dead"


def collect_pipes(measurement, start, finish, detached, intact, deadline, *,
                  on_joined=None):
    """Run `measurement.collect` by concurrently draining two monitor pipe pairs.

    `start(argvs)` is called once and returns ((out0, err0), (out1, err1)):
    four independent pipes with already nonblocking read ends owned by the trusted
    caller. They are never closed or reconfigured here. All four
    are drained fairly with `select` until EOF or the fixed absolute
    `time.monotonic()` `deadline`. `finish()` is called once after EOF on all
    four and must return exactly (0, 0), meaning the caller independently
    verified both original exits, custody and safe detach. The caller must bound all callbacks
    itself. Late results are rejected, including after detached probes. Any failure raises a fixed
    MeasureError and permanently poisons the measurement.

    Optional `on_joined()` (measurement-only, #258): after a full select
    round in which both stdout buffers hold only complete, individually
    validated, all-Joined sample rows (at least one each, no partial bytes,
    no stderr, all four pipes still open), it is called exactly once with no
    arguments between `live()` checks and must return literally True. This
    is a notice of validated buffered evidence only: not a simultaneous
    barrier, not a permission, and stream health may change immediately
    afterwards. Non-Joined rows, more than samples-2 rows per side, EOF
    before the notice, or a missing notice refuse the whole run.
    """
    try:
        out = _collect_pipes(measurement, start, finish, detached, intact,
                             deadline, on_joined)
    except Exception:
        out = None
    if out is None:
        _poison(measurement)
        raise MeasureError("measurement refused")
    return out


def _collect_pipes(measurement, start, finish, detached, intact, deadline,
                   on_joined=None):
    need = cu.need
    need(type(measurement) is Measurement and measurement._state == "ready")
    need(callable(start) and callable(finish) and callable(detached)
         and callable(intact))
    need(on_joined is None or callable(on_joined))
    left, n = measurement._hosts[0], measurement._samples
    # Joined prefix bound: final validation needs Established at least two
    # samples after the last Joined one, so at most n - 2 Joined rows.
    max_joined = n - 2
    need(type(deadline) in (int, float) and math.isfinite(deadline))
    def held():
        return time.monotonic() < deadline and intact() is True and time.monotonic() < deadline

    def live():
        measurement._guard(held)

    def observe_pair(argvs):
        live()
        fds = start(argvs)
        live()
        need(_fds_ok(fds))
        flat = [fds[0][0], fds[0][1], fds[1][0], fds[1][1]]
        bufs = {fd: bytearray() for fd in flat}
        stdouts = (fds[0][0], fds[1][0])
        open_fds = list(flat)
        # Per stdout side: [consumed bytes, prev sample, geometry, first meta].
        joined = [[0, None, None, None], [0, None, None, None]]
        pending = on_joined is not None

        def scan():
            # Parse newly completed LF rows in order; all must be Joined.
            for i in range(2):
                st = joined[i]
                buf = bufs[stdouts[i]]
                end = buf.rfind(b"\n") + 1
                if end <= st[0]:
                    continue
                rows = bytes(buf[st[0]:end]).decode("ascii").split("\n")[:-1]
                for row in rows:
                    p = cu.parse_sample(row, left)
                    idx = 1 if st[1] is None else st[1]["i"] + 1
                    need(idx <= max_joined)
                    if st[2] is None:
                        st[2] = cu.sample_geom(p)
                        st[3] = p["kb"][1]
                    cu.check_sample(st[1], p, idx, 1 - i, st[2])
                    need(p["phase"] == "Joined")
                    for k in (p["kb"], p["ka"]):
                        need(k[0] <= cu.BUDGET
                             and k[1] - st[3] <= cu.META_GROWTH)
                    st[1] = p
                st[0] = end
            return (all(st[1] is not None for st in joined)
                    and all(len(bufs[fd]) == st[0]
                            for fd, st in zip(stdouts, joined))
                    and all(fd in open_fds for fd in flat)
                    and not bufs[fds[0][1]] and not bufs[fds[1][1]])

        while open_fds:
            live()
            wait = min(WAIT, deadline - time.monotonic())
            need(wait > 0)
            ready, _, _ = select.select(open_fds, [], [], wait)
            live()
            # Fair: one bounded read per ready fd per round, in fixed order.
            for fd in [f for f in open_fds if f in ready]:
                try:
                    data = os.read(fd, CHUNK)
                except BlockingIOError:
                    continue
                live()
                if not data:
                    # Any EOF before the notice refuses the run.
                    need(not pending)
                    open_fds.remove(fd)
                    continue
                need(fd in stdouts and len(bufs[fd]) + len(data) <= cu.MAX_INPUT)
                bufs[fd] += data
            if pending and scan():
                live()
                r = on_joined()
                live()
                need(r is True)
                pending = False
        need(not pending)
        live()
        st = finish()
        live()
        need(type(st) is tuple and len(st) == 2
             and all(type(s) is int and s == 0 for s in st))
        return tuple((0, bytes(bufs[fds[i][0]]), b"") for i in range(2))

    # All user callbacks, including the final custody check, must run
    # inside collect's busy scope so even caught reentry poisons the run.
    out = measurement.collect(observe_pair, detached, held)
    need(time.monotonic() < deadline)
    return out
