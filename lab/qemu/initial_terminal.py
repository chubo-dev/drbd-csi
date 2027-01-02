"""Fixed-purpose child channel behind `initial_ssh.observe_terminal_ssh` (#12, #193).

Standard library only. One dedicated channel per node, opened on demand
through the same pinned SSH endpoint with the fixed remote command
`exec /root/initial-terminal`, separate from the independent observer
channel. The channel carries exactly three fixed operations for one guest
caller: `launch`, `observe` and `stop`. No request supplies a shell command, argv, path, mode or environment.
The guest derives the single argv from its own independently installed pins
and reports it for comparison.

Frames are `initial_stream` length-prefixed canonical `initial_probe` JSON.
Every request carries a fresh `secrets.token_hex(16)` challenge and a
monotone per-node index; replies must echo both exactly and are never
accepted twice. No retry. Any exception or custody doubt poisons the
controller and the trial; owned descriptors are closed and only owned
children are reaped. Cleanup permission is never inferred.

Disabled: `ENABLED` stays False until independent review, a separate external
watchdog and continuous VM custody exist. The guest entrypoint in
`initial_terminal_guest` provides pin loading, descriptor-based execution
and a durable marker to `serve_terminal`.
"""

import hashlib
import os
import re
import secrets
import selectors
import subprocess
import threading
import time

import initial
import initial_probe as ip
import initial_ssh as ssh
import initial_stream as st
from initial_probe import ProbeError

ENABLED = False  # real channel disabled until reviewed (see module docstring)
V = "terminal-v2"  # no v1 fallback
WINDOW = 55.0  # strict upper bound on the single absolute deadline
OUT_LIMIT = 256  # bounded final stdout of the guest caller
_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_REQ = frozenset(("v", "op", "node", "run", "plan", "boot", "port", "pin", "chan", "idx", "ch", "arg"))
_REP = frozenset(("v", "op", "node", "run", "plan", "boot", "port", "pin", "chan", "idx", "ch", "res"))
_LVM_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LVM_SYSTEM_DIR": "/run/drbd-csi/lvm"}

# Bound at import so test frame recorders patched on `initial_stream` never see
# this channel, and patched Popen for observers never reaches it.
_write_frame, _read_frame = st.write_frame, st.read_frame
_popen = subprocess.Popen


def _fail():
    raise ProbeError("terminal channel refused")


def _digest_ok(d):
    """Exact lowercase SHA-256 hex, not all zero."""
    return type(d) is str and _SHA.match(d) is not None and d.strip("0") != ""


def _digests_ok(observer, inventory):
    return _digest_ok(observer) and _digest_ok(inventory) and observer != inventory


def pin_of(node, pins):
    """Header pin: SHA-256 of canonical([node, pins]). Binds expectations only."""
    if type(node) is not int or node not in (0, 1) or not pins_ok(pins):
        _fail()
    return hashlib.sha256(ip.canonical([node, pins])).hexdigest()


def _close(f):
    try:
        os.close(f)
    except OSError:
        pass


def _eof(fd, deadline, clock):
    os.set_blocking(fd, False)
    while True:
        st._wait(fd, selectors.EVENT_READ, deadline, clock)
        try:
            b = os.read(fd, 1)
        except BlockingIOError:
            continue
        except OSError:
            _fail()
        if b:
            _fail()
        return


def _read_to_eof(fd, limit, deadline, clock):
    os.set_blocking(fd, False)
    buf = b""
    while True:
        st._wait(fd, selectors.EVENT_READ, deadline, clock)
        try:
            b = os.read(fd, limit + 1 - len(buf))
        except BlockingIOError:
            continue
        except OSError:
            _fail()
        if not b:
            return buf
        buf += b
        if len(buf) > limit:
            _fail()


# ------------------------------------------------------------------ controller

def _ops(i):
    # _start_ready observes node 0 four times and node 1 twice.
    # _stop_pair checks both before the first stop and node 1 once more.
    return ("launch",) + ("observe",) * (5 if i == 0 else 4) + ("stop",)


class Channels:
    """Controller-side owner of exactly two on-demand terminal channels."""

    def __init__(self, trial, plan, endpoints, held, deadline, clock, digest, inventory_sha256):
        if not _digests_ok(digest, inventory_sha256):
            _fail()
        self.trial, self.plan, self.endpoints = trial, plan, endpoints
        self.held, self.deadline, self.clock = held, deadline, clock
        self.digest, self.inventory = digest, inventory_sha256
        self.pin = [None, None]
        self.pid = os.getpid()
        self.chan = [None, None]  # (proc, wfd, rfd, token)
        self.idx = [0, 0]
        self.launched = [None, None]  # (pid, ticks, argv)
        self.stopped = [False, False]
        self.seen = set()
        self.poisoned = False
        self.busy = False
        self.lock = threading.Lock()

    def ok(self):
        return not self.poisoned and os.getpid() == self.pid

    def poison(self):
        self.poisoned = True
        try:
            with self.trial._lock:
                self.trial._poisoned = True
        except Exception:
            pass

    def _boot(self, i):
        return self.trial._bound[0][i][6]

    def _pins(self, i):
        """The exact guest pins_ok dictionary, built independently here."""
        b, hosts = self.trial._bound[0][i], tuple(self.trial.hosts)
        if type(b) is not tuple or len(b) != 7 or len(hosts) != 2:
            _fail()
        return {"run": self.trial.run, "plan": self.plan, "boot": b[6],
                "port": self.endpoints[i][0], "vm": b[0], "vg": b[3], "pool": b[4],
                "host": b[1], "left": hosts[0], "right": hosts[1], "sha256": self.inventory}

    def _pin(self, i):
        if not _digests_ok(self.digest, self.inventory):
            _fail()
        p = pin_of(i, self._pins(i))
        if not _digest_ok(p) or (self.pin[i] is not None and p != self.pin[i]):
            _fail()
        return p

    def _enter(self, i):
        with self.lock:
            if self.busy or self.poisoned or type(i) is not int or i not in (0, 1):
                self.poisoned = True
                _fail()
            self.busy = True

    def _guard(self):
        if not self.ok() or self.held() is not True or not self.ok():
            _fail()
        self.trial._check()
        if self.held() is not True or not self.ok() or any(c and not self.stopped[i] and c[0].poll() is not None
                                for i, c in enumerate(self.chan)):
            _fail()
        st._window(self.deadline, self.clock)
        if self.trial._poisoned or not self.ok():
            _fail()

    def _open(self, i):
        if ENABLED is not True or self.chan[i] is not None or self.launched[i] is not None:
            _fail()
        token = secrets.token_hex(16)
        self._guard()
        p = _popen(list(ssh.terminal_argv(self.endpoints[i])), bufsize=0, stdin=subprocess.PIPE,
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, close_fds=True)
        w = r = None
        try:
            w = os.dup(p.stdin.fileno())
            r = os.dup(p.stdout.fileno())
        finally:
            self.chan[i] = (p, w, r, token)
            p.stdin.close()
            p.stdin = None
        for fd, mode in ((w, os.O_WRONLY), (r, os.O_RDONLY)):
            st._pipe_end(fd, mode)
            os.set_blocking(fd, False)

    def _call(self, i, op, arg):
        p, w, r, token = self.chan[i]
        if p.poll() is not None:
            _fail()
        idx, ch = self.idx[i], secrets.token_hex(16)
        if idx >= len(_ops(i)) or op != _ops(i)[idx] or ch in self.seen:
            _fail()
        self.idx[i] = idx + 1
        head = {"v": V, "op": op, "node": i, "run": self.trial.run, "plan": self.plan,
                "boot": self._boot(i), "port": self.endpoints[i][0], "pin": self._pin(i),
                "chan": token, "idx": idx, "ch": ch}
        self._guard()
        if p.poll() is not None or not st.quiet(r) or not self.ok():
            _fail()
        _write_frame(w, ip.canonical(dict(head, arg=arg)), self.deadline, self.clock)
        rep = ip.parse_frame(_read_frame(r, self.deadline, self.clock))
        if set(rep) != _REP or ip.canonical({k: rep[k] for k in head}) != ip.canonical(head):
            _fail()
        self.seen.add(ch)
        if not st.quiet(r):  # nothing beyond exactly one reply
            _fail()
        self._guard()
        return rep["res"]

    def _run(self, i, fn):
        self._enter(i)
        try:
            self._guard()
            r = fn()
            self._guard()
            return r
        except BaseException:
            self.poison()
            raise ProbeError("terminal channel refused") from None
        finally:
            with self.lock:
                self.busy = False

    def launch(self, i, argv):
        def go():
            b = self.trial._bound[0][i]
            expected = ("guest_inventory", "init-pair-stop", "--run", self.trial.run,
                        b[3], b[4], b[1], *self.trial.hosts)
            if (type(argv) is not tuple or not all(type(a) is str for a in argv)
                    or argv != expected or self.trial._terminal is not True
                    or self.trial._spin is None or self.plan != self.trial._bound[1]):
                _fail()
            self.pin[i] = self._pin(i)  # validated before any child
            self._open(i)
            res = self._call(i, "launch", None)
            if (type(res) is not list or not initial._proc_id_ok(tuple(res), 3)
                    or res[0] <= 1
                    or type(res[2]) is not list or tuple(res[2]) != argv):
                _fail()
            self.launched[i] = (res[0], res[1], argv)
            return (res[0], res[1])
        return self._run(i, go)

    def observe(self, i):
        def go():
            if self.launched[i] is None or self.stopped[i]:
                _fail()
            pid, ticks, argv = self.launched[i]
            res = self._call(i, "observe", None)
            if (type(res) is not list or len(res) != 5 or not all(type(x) is str for x in res[:4])
                    or type(res[4]) is not list or len(res[4]) != 3
                    or not initial._proc_id_ok(tuple(res[4]), 3) or res[4][:2] != [pid, ticks] or type(res[4][2]) is not list
                    or tuple(res[4][2]) != argv or res[1] != self._boot(i) or res[2] != self.plan):
                _fail()
            return (res[0], res[1], res[2], res[3], (pid, ticks, argv))
        return self._run(i, go)

    def stop(self, i, line):
        def go():
            if (not self.trial._stop_called or self.stopped != [j < i for j in (0, 1)]
                    or self.launched[i] is None or self.stopped[i]
                    or line != ("Stop-v1 %d %s" % (i, self.plan)).encode("ascii")):
                _fail()
            self.stopped[i] = True  # one shot even on failure
            res = self._call(i, "stop", line.decode("ascii"))
            if (type(res) is not list or len(res) != 2 or type(res[0]) is not int
                    or type(res[1]) is not str or len(res[1]) > 2 * OUT_LIMIT):
                _fail()
            out = bytes.fromhex(res[1])
            if out.hex() != res[1] or initial._stopped_bytes((res[0], out)) is None:
                _fail()
            p, w, r, _ = self.chan[i]
            self.chan[i] = (p, None, r, _)
            _close(w)  # EOF to the guest; it must exit and close cleanly
            _eof(r, self.deadline, self.clock)
            if p.wait(ip._remaining(self.deadline, self.clock)) != 0:
                _fail()
            return (res[0], out)
        return self._run(i, go)

    def close(self):
        for i, c in enumerate(self.chan):
            if c is None:
                continue
            p, w, r, _ = c
            for f in (w, r):
                if f is not None:
                    _close(f)
            for f in (p.stdin, p.stdout):
                if f is not None:
                    try:
                        f.close()
                    except OSError:
                        pass
            try:
                if p.poll() is None:
                    self.poison()  # a live channel at close is custody doubt
                    p.kill()
                p.wait(ssh.REAP)
            except Exception:
                self.poison()  # the external watchdog owns a child that will not reap
            self.chan[i] = (p, None, None, c[3])


def observe_terminal_channels(trial, plan, rdevs, digest, inventory_sha256, endpoints, custody,
                              watchdog, inspect_bound, deadline, clock=time.monotonic):
    """Run `observe_terminal_ssh` with this module's own fixed launch/observe/stop.

    `digest` is the observer digest; `inventory_sha256` is the separate
    expected /root/guest_inventory SHA-256 for the terminal pins. Both must be
    exact nonzero lowercase hex and unequal before any child.
    `watchdog()` must return literal True while a separate external watchdog
    holds the VMs; `custody()` likewise for continuous exclusive custody.
    Refuses while `ENABLED` is False. Raises only ProbeError.
    """
    ch = None
    try:
        if (ENABLED is not True or not _digests_ok(digest, inventory_sha256)
                or type(trial) is not initial.BlankTrial or not callable(custody)
                or not callable(watchdog) or not st._deadline_ok(deadline)
                or not ssh.endpoints_ok(endpoints)):
            _fail()
        if not 0 < ip._remaining(deadline, clock) < WINDOW:
            _fail()
        if watchdog() is not True or custody() is not True:
            _fail()

        def held():
            return (ch is not None and ch.ok() and custody() is True
                    and watchdog() is True and ch.ok())

        ch = Channels(trial, plan, endpoints, held, deadline, clock, digest, inventory_sha256)
        ssh.observe_terminal_ssh(trial, plan, rdevs, digest, endpoints, held, inspect_bound,
                                 ch.launch, ch.observe, ch.stop, deadline, clock)
        if ch.poisoned or ch.stopped != [True, True]:
            _fail()
    except BaseException:
        if ch is not None:
            ch.poison()
        try:
            with trial._lock:
                trial._poisoned = True
        except Exception:
            pass
        raise ProbeError("terminal channel refused") from None
    finally:
        if ch is not None:
            ch.close()


# ----------------------------------------------------------------------- guest

def pins_ok(pins):
    keys = ("run", "plan", "boot", "port", "vm", "vg", "pool", "host", "left", "right", "sha256")
    return (type(pins) is dict and set(pins) == set(keys)
            and all(type(pins[k]) is str and pins[k] for k in keys if k != "port")
            and type(pins["port"]) is int and 1024 <= pins["port"] <= 65535
            and _digest_ok(pins["sha256"]))


def derive(node, pins):
    """The single argv and Ready line, from validated local pins only."""
    if not pins_ok(pins) or type(node) is not int or node not in (0, 1):
        _fail()
    hosts = (pins["left"], pins["right"])
    fields = pins["plan"].split(" ")
    if (len(fields) != 22 or not initial._RUN.fullmatch(pins["run"]) or not pins["run"].strip("0")
            or not initial._IDENT.fullmatch(pins["vm"])
            or not all(initial._HOST.fullmatch(h) for h in hosts) or hosts[0] == hosts[1]):
        _fail()
    made = []
    for j in (0, 1):
        offset = 8 + 7 * j
        _, host, cb, ib, vg, pool, lv = fields[offset:offset + 7]
        made.append((None, host, cb, vg, pool, lv.rstrip("\n")))
        if j == node and (host, ib, vg, pool) != tuple(pins[k] for k in ("host", "boot", "vg", "pool")):
            _fail()
    if not initial._plan_ok(pins["plan"], pins["run"], hosts, made):
        _fail()
    argv = ("guest_inventory", "init-pair-stop", "--run", pins["run"], pins["vg"], pins["pool"],
            pins["host"], pins["left"], pins["right"])
    return argv, "Ready %s %s %d\n" % (pins["left"], pins["right"], node)


def serve_terminal(rfd, wfd, node, pins, deadline, clock, spawn, probe_caller, marker,
                   check=None):
    """Guest fixed-purpose supervisor for exactly one caller. Returns True.

    Seams (real ones in `initial_terminal_guest`): `marker()` creates the
    one-shot durable run marker and returns literal True; `spawn(argv)` starts
    the pinned-fd executable with argv[0] guest_inventory, no shell, close_fds,
    fixed LVM env and cwd, one exclusive stdin pipe, and returns the Popen;
    `probe_caller(pid)` identifies the original caller; `check()` revalidates
    every local pin and raises on doubt (before marker, before spawn and on
    every probe). Every header must carry this guest's own recomputed pin,
    compared before marker or launch. Raises on any doubt after killing and
    reaping only its own child; never replies then.
    """
    argv, ready = derive(node, pins)
    pins = pins.copy()
    check = check if check is not None else (lambda: None)
    if not st._deadline_ok(deadline) or st._window(deadline, clock) >= WINDOW:
        _fail()
    for fd in (rfd, wfd):
        os.set_blocking(fd, False)
    head = {"v": V, "node": node, "run": pins["run"], "plan": pins["plan"],
            "boot": pins["boot"], "port": pins["port"], "pin": pin_of(node, pins)}
    chan, idx, seen, proc, ident = None, 0, set(), None, None
    line = ("Stop-v1 %d %s" % (node, pins["plan"])).encode("ascii")

    def caller_ok():
        if proc is None or proc.poll() is not None or not st.quiet(proc.stdout.fileno()):
            _fail()
        check()
        got = probe_caller(proc.pid)
        if not initial._proc_id_ok(got, 3) or got != ident:
            _fail()
        check()

    try:
        while True:
            req = ip.parse_frame(_read_frame(rfd, deadline, clock))
            if (set(req) != _REQ or pin_of(node, pins) != head["pin"]
                    or ip.canonical({k: req[k] for k in head}) != ip.canonical(head)
                    or type(req["idx"]) is not int or req["op"] != _ops(node)[idx]
                    or not st.quiet(rfd)
                    or type(req["ch"]) is not str or not _HEX32.match(req["ch"])
                    or req["ch"] in seen or req["idx"] != idx
                    or type(req["chan"]) is not str or not _HEX32.match(req["chan"])
                    or (chan is not None and req["chan"] != chan)):
                _fail()
            seen.add(req["ch"])
            chan, idx, op = req["chan"], idx + 1, req["op"]
            if op == "launch" and proc is None and idx == 1 and req["arg"] is None:
                st._window(deadline, clock)
                check()
                if not st.quiet(rfd):  # queued input refuses before any spend
                    _fail()
                if marker() is not True:  # after this, any failure is final
                    _fail()
                st._window(deadline, clock)
                check()
                if not st.quiet(rfd):
                    _fail()
                proc = spawn(argv)
                for stream in (proc.stdin, proc.stdout):
                    os.set_blocking(stream.fileno(), False)
                got = st.read_exact(proc.stdout.fileno(), len(ready), deadline, clock)
                if got != ready.encode("ascii") or not st.quiet(proc.stdout.fileno()):
                    _fail()
                check()
                p = probe_caller(proc.pid)
                if not initial._proc_id_ok(p, 3) or p[0] != proc.pid or p[2] != argv:
                    _fail()
                ident = p
                res = [p[0], p[1], list(argv)]
            elif op == "observe" and proc is not None and req["arg"] is None:
                caller_ok()
                res = [pins["vm"], pins["boot"], pins["plan"], ready, [ident[0], ident[1], list(argv)]]
            elif op == "stop" and proc is not None and req["arg"] == line.decode("ascii"):
                caller_ok()  # revalidated at the send boundary
                if not st.quiet(rfd) or not st.quiet(proc.stdout.fileno()):
                    _fail()
                st.write_exact(proc.stdin.fileno(), line, deadline, clock)
                proc.stdin.close()
                out = _read_to_eof(proc.stdout.fileno(), OUT_LIMIT, deadline, clock)
                code = proc.wait(ip._remaining(deadline, clock))
                check()  # guards rechecked after exit, before success
                if initial._stopped_bytes((code, out)) is None:
                    _fail()
                res = [code, out.hex()]
            else:
                _fail()
            if op != "stop":
                caller_ok()
            _write_frame(wfd, ip.canonical(dict(head, op=op, chan=chan, idx=idx - 1,
                                                ch=req["ch"], res=res)), deadline, clock)
            if op == "stop":
                _eof(rfd, deadline, clock)  # no later command, no surplus
                return True
    except BaseException:
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(ssh.REAP)
            except Exception:
                pass
        raise ProbeError("terminal channel refused") from None
    finally:
        if proc is not None:
            for stream in (proc.stdin, proc.stdout):
                stream.close()
