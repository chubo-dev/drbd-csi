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

import copy_usage as cu
import initial as ini

TOOL = "guest_inventory"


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
