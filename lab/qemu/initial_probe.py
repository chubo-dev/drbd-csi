"""One-request guest probe for the #12 blank-pair observation tests.

Standard library only. Two halves:

* `Probe` (trusted controller): the `probe(i, env)` callable shared by
  `BlankTrial.preflight_lvs` and `BlankTrial.start_checked`. It pins the
  expected tuple from trusted provisioning records, follows a fixed schedule
  and sends exactly one framed request per call over a fresh socket or the
  original StreamPair. Any refusal poisons it permanently.
* `serve_once` (disposable Linux guest only): consumes one connected socket,
  checks the request against its own trusted expectation, verifies boot,
  hostname and executable digest, runs exactly one allowed ignored test from
  /root/guest-tests through the verified descriptor and replies pass or
  nothing.

There is no general command endpoint. Only the two observation tests can be
named. Init, launch and release are never dispatched here. A pass authorizes
nothing, least of all a copy. Errors are fixed and carry no values.
"""

import hashlib
import json
import math
import os
import re
import selectors
import socket
import stat
import subprocess
import threading
import time

MAX_FRAME = 8192
CHALLENGE_BYTES = 32
OUT_MAX = 65536
ERR_MAX = 4096
EXE_MAX = 1 << 30
GUEST_EXE = "/root/guest-tests"
PREFLIGHT = "initialize::blank::blank_pair_preflight"
BINDING = "initialize::blank::blank_pair_binding"
TESTS = {"preflight": PREFLIGHT, "binding": BINDING}
ARGS = ("--ignored", "--exact", "--test-threads=1", "--color", "never")
_D, _R = "detached", "ready"
# Fixed coordinator order: preflight 0, 1; then six binding rounds.
SCHEDULE = (
    (("preflight", 0, None), ("preflight", 1, None))
    + tuple(("binding", n, p) for pair in ((_D, _D), (_D, _D), (_R, _D), (_R, _D), (_R, _R), (_R, _R))
            for n, p in enumerate(pair))
)
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_REQ_KEYS = frozenset(("v", "kind", "seq", "challenge", "node", "host", "run", "boot",
                       "plan", "sha256", "phase", "rdev", "test", "env"))
_REP_KEYS = frozenset(("v", "kind", "seq", "challenge", "node", "run", "phase", "result"))


class ProbeError(Exception):
    """Fixed-message refusal; never carries guest output or values."""


def _fail(msg):
    raise ProbeError(msg)


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            _fail("frame malformed")
        d[k] = v
    return d


def parse_frame(raw):
    """Strict canonical ASCII JSON object plus one LF, at most MAX_FRAME bytes."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_FRAME or not raw.endswith(b"\n"):
        _fail("frame malformed")
    try:
        obj = json.loads(raw.decode("ascii"), object_pairs_hook=_no_dups,
                         parse_float=lambda s: _fail("frame malformed"),
                         parse_constant=lambda s: _fail("frame malformed"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ProbeError("frame malformed") from None
    if type(obj) is not dict or canonical(obj) != raw:
        _fail("frame malformed")
    return obj


def _remaining(deadline, clock):
    r = deadline - clock()
    if not r > 0:
        _fail("deadline expired")
    return r


def _read_eof(sock, deadline, clock, limit):
    buf = b""
    while True:
        sock.settimeout(_remaining(deadline, clock))
        try:
            b = sock.recv(limit + 1 - len(buf))
        except (OSError, ValueError):
            raise ProbeError("channel lost") from None
        if not b:
            return buf
        buf += b
        if len(buf) > limit:
            _fail("frame oversized")


def _send_half_close(sock, data, deadline, clock):
    sock.settimeout(_remaining(deadline, clock))
    try:
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
    except (OSError, ValueError):
        raise ProbeError("channel lost") from None


def _plain_env(env):
    return type(env) is dict and all(type(k) is str and type(v) is str for k, v in env.items())


def expected_env(kind, run, hosts, plan, b, phase, rdev):
    """Exact per-test env from initial.py, from trusted records only."""
    env = {
        "DRBD_CSI_BLANK_PAIR": "YES",
        "DRBD_CSI_HOSTNAME": b[1],
        "DRBD_CSI_VG_UUID": b[3],
        "DRBD_CSI_POOL_UUID": b[4],
        "DRBD_CSI_LV_UUID": b[5],
        "DRBD_CSI_LEFT": hosts[0],
        "DRBD_CSI_RIGHT": hosts[1],
        "DRBD_CSI_RUN": run,
        "DRBD_CSI_PLAN": plan,
    }
    if kind == "binding":
        env["DRBD_CSI_PHASE"] = phase
        env["DRBD_CSI_RDEV"] = "%d" % rdev
    return env


def expected_request(seq, run, hosts, plan, bound, rdevs, digest):
    """Trusted immutable tuple for schedule step `seq` (both domains use it)."""
    kind, i, phase = SCHEDULE[seq]
    b = bound[i]
    rdev = rdevs[i] if kind == "binding" else None
    return {
        "v": 1, "kind": kind, "seq": seq, "node": i, "host": hosts[i], "run": run,
        "boot": b[6], "plan": plan, "sha256": digest, "phase": phase, "rdev": rdev,
        "test": TESTS[kind], "env": expected_env(kind, run, hosts, plan, b, phase, rdev),
    }


def _check_trusted(run, hosts, plan, bound, rdevs, digest):
    if (
        type(run) is not str or not run
        or type(hosts) is not tuple or len(hosts) != 2 or not all(type(h) is str and h for h in hosts)
        or type(plan) is not str or not plan
        or type(bound) is not tuple or len(bound) != 2
        or not all(type(b) is tuple and len(b) == 7 and all(type(x) is str for x in b) for b in bound)
        or any(bound[i][1] != hosts[i] for i in range(2))
        or type(rdevs) is not tuple or len(rdevs) != 2
        or not all(type(r) is int and 1 <= r < 2 ** 64 for r in rdevs)
        or type(digest) is not str or not _HEX64.match(digest)
    ):
        _fail("invalid trusted pins")


class Probe:
    """Controller `probe(i, env)` for preflight_lvs then start_checked.

    `opener(i, remaining)` must return a fresh connected socket on the
    authenticated per-VM channel of guest i, under exclusive control, with no
    retry or redelivery. For persistent pipes pass None and supply an actual
    unclaimed initial_stream.StreamPair built with the identical clock and
    equal deadline; any constructor refusal aborts and closes that pair.
    `deadline` is an absolute value of `clock`
    (monotonic). Pins are copied from the independent plan and records. On
    any refusal the probe is poisoned; the caller must stop the trial and the
    external watchdog owns guest disposal. Returns literal True only.
    """

    def __init__(self, run, hosts, plan, bound, rdevs, digest, opener, deadline,
                 clock=time.monotonic, rand=os.urandom, stream=None):
        real = False
        try:
            if stream is not None:
                import initial_stream  # lazy: initial_stream imports this module
                real = type(stream) is initial_stream.StreamPair
            _check_trusted(run, hosts, plan, bound, rdevs, digest)
            if type(deadline) not in (int, float):
                _fail("invalid trusted pins")
            if stream is None:
                if not callable(opener):
                    _fail("invalid trusted pins")
            else:
                # Stream mode: only an actual StreamPair, never mixed with the
                # fresh-socket opener, with the identical clock and equal finite
                # deadline; its one-use claim is taken last.
                if (not real or opener is not None or not math.isfinite(deadline)
                        or not callable(clock)):
                    _fail("invalid trusted pins")
                stream.claim(clock, deadline)
        except BaseException:
            if real:
                stream.abort()  # a refused real pair is closed, never reused
            raise ProbeError("invalid trusted pins") from None
        self._stream = stream
        self._pins = (run, hosts, plan, bound, rdevs, digest)
        self._opener, self._deadline, self._clock, self._rand = opener, deadline, clock, rand
        self._seq = 0
        self._lock = threading.Lock()
        self._busy = False
        self.poisoned = False
        self._seen = set()

    @property
    def done(self):
        return not self.poisoned and self._seq == len(SCHEDULE)

    def _guard(self):
        remaining = _remaining(self._deadline, self._clock)
        with self._lock:
            if self.poisoned or remaining >= 60:
                _fail("probe refused")
        return remaining

    def _run(self, action, advance):
        with self._lock:
            if self.poisoned or self._busy:
                self.poisoned = True
                _fail("probe refused")
            self._busy = True
        try:
            self._guard()
            action()
            self._guard()
            with self._lock:
                if self.poisoned:
                    _fail("probe refused")
                if advance:
                    self._seq += 1
                self._busy = False
                return True
        except BaseException:
            with self._lock:
                self.poisoned = True
                self._busy = False
            if self._stream is not None:
                self._stream.abort()
            raise ProbeError("probe refused") from None

    def check_window(self):
        """Keep the original probe deadline through the final Ready checks."""
        def check():
            if self._stream is not None and self._stream.check() is not True:
                _fail("probe refused")
        return self._run(check, False)

    def __call__(self, i, env):
        return self._run(lambda: self._call(i, env), True)

    def _call(self, i, env):
        if self._seq >= len(SCHEDULE):
            _fail("schedule exhausted")
        want = expected_request(self._seq, *self._pins)
        # Reject any different tuple before anything is sent.
        if type(i) is not int or i != want["node"] or not _plain_env(env) or env != want["env"]:
            _fail("foreign request")
        ch = self._rand(CHALLENGE_BYTES)
        if type(ch) is not bytes or len(ch) != CHALLENGE_BYTES:
            _fail("challenge")
        chx = ch.hex()
        if chx in self._seen:
            _fail("challenge reused")
        self._seen.add(chx)
        req = dict(want, challenge=chx)
        frame = canonical(req)
        if len(frame) > MAX_FRAME:
            _fail("frame oversized")
        if self._stream is not None:
            self._guard()
            raw = self._stream.exchange(i, frame, self._guard)
            if type(raw) is not bytes:
                _fail("channel")
        else:
            sock = self._opener(i, self._guard())
            if not isinstance(sock, socket.socket):
                _fail("channel")
            try:
                if self.poisoned:
                    _fail("probe refused")
                _send_half_close(sock, frame, self._deadline, self._clock)
                raw = _read_eof(sock, self._deadline, self._clock, MAX_FRAME)
            finally:
                sock.close()
        # A late observation has no authority even if correct.
        _remaining(self._deadline, self._clock)
        rep = parse_frame(raw)
        good = {"v": 1, "kind": want["kind"], "seq": want["seq"], "challenge": chx,
                "node": i, "run": want["run"], "phase": want["phase"], "result": "pass"}
        if set(rep) != _REP_KEYS or raw != canonical(good):
            _fail("reply mismatched")


# ---------------------------------------------------------------- guest side

def _boot_id():
    fd = os.open("/proc/sys/kernel/random/boot_id", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        return os.read(fd, 64).decode("ascii").strip()
    finally:
        os.close(fd)


def _hostname():
    return os.uname().nodename


def _open_exe(path, digest, deadline, clock):
    """Open the exact regular private root-owned binary; digest via same FD."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o7077 or st.st_nlink != 1
            or not st.st_mode & 0o100 or not 0 < st.st_size <= EXE_MAX
        ):
            _fail("executable foreign")
        h, n = hashlib.sha256(), 0
        while True:
            _remaining(deadline, clock)
            b = os.read(fd, 1 << 20)
            if not b:
                break
            n += len(b)
            if n > st.st_size:
                _fail("executable changed")
            h.update(b)
        if n != st.st_size or h.hexdigest() != digest:
            _fail("executable foreign")
        st2 = os.fstat(fd)
        if (st2.st_ino != st.st_ino or st2.st_size != st.st_size
                or st2.st_ctime_ns != st.st_ctime_ns or st2.st_mtime_ns != st.st_mtime_ns):
            _fail("executable changed")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _summary_ok(out, test):
    lines = out.split("\n")
    if lines[-1] != "":
        return False
    lines = [x for x in lines[:-1] if x != ""]
    if len(lines) != 3:
        return False
    if lines[0] != "running 1 test" or lines[1] != "test %s ... ok" % test:
        return False
    return re.fullmatch(
        r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]{1,9} filtered out;"
        r" finished in [0-9]{1,6}\.[0-9]{2}s", lines[2]) is not None


def run_test(fd, test, env, deadline, clock, popen=subprocess.Popen):
    """Spawn exactly one allowed test via the verified FD; True only on a clean pass."""
    if test not in (PREFLIGHT, BINDING) or not _plain_env(env):
        _fail("test refused")
    argv = ["guest-tests", test] + list(ARGS)
    _remaining(deadline, clock)
    p = popen(argv, executable="/proc/self/fd/%d" % fd, stdin=subprocess.DEVNULL,
              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(env),
              close_fds=True, pass_fds=(fd,), shell=False)
    ok = False
    try:
        out, err = b"", b""
        sel = selectors.DefaultSelector()
        try:
            sel.register(p.stdout, selectors.EVENT_READ, "out")
            sel.register(p.stderr, selectors.EVENT_READ, "err")
            open_ = 2
            while open_:
                for key, _ in sel.select(_remaining(deadline, clock)):
                    b = os.read(key.fileobj.fileno(), 4096)
                    if not b:
                        sel.unregister(key.fileobj)
                        open_ -= 1
                    elif key.data == "out":
                        out += b
                        if len(out) > OUT_MAX:
                            _fail("output flood")
                    else:
                        err += b
                        if len(err) > ERR_MAX:
                            _fail("output flood")
                _remaining(deadline, clock)
        finally:
            sel.close()
        rc = p.wait(timeout=_remaining(deadline, clock))
        _remaining(deadline, clock)
        if rc != 0 or err:
            _fail("test failed")
        try:
            text = out.decode("ascii")
        except UnicodeDecodeError:
            raise ProbeError("test failed") from None
        if not _summary_ok(text, test):
            _fail("test failed")
        ok = True
        return True
    except subprocess.TimeoutExpired:
        raise ProbeError("deadline expired") from None
    finally:
        if not ok and p.poll() is None:
            p.kill()  # own test subprocess only
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass  # left for the external watchdog
        for f in (p.stdout, p.stderr):
            try:
                f.close()
            except OSError:
                pass


def serve_once(sock, expected, seen, deadline, clock=time.monotonic, exe=GUEST_EXE,
               boot_id=_boot_id, hostname=_hostname, runner=run_test, open_exe=_open_exe):
    """Guest: consume one connected socket for the trusted `expected` tuple.

    `expected` comes from the guest's own trusted copy (same shape as
    `expected_request`, without challenge). `seen` is the guest-local set of
    used challenges and (node, sequence) pairs across all calls. Replies with a pass frame or closes with nothing.
    Returns True only after a pass reply was fully sent. Raises ProbeError on
    every refusal; raw child output is never returned or sent.
    """
    try:
        if exe != GUEST_EXE:
            _fail("executable foreign")
        raw = _read_eof(sock, deadline, clock, MAX_FRAME)
        rep = handle_request(raw, expected, seen, deadline, clock, exe=exe, boot_id=boot_id,
                             hostname=hostname, runner=runner, open_exe=open_exe)
        _send_half_close(sock, rep, deadline, clock)
        _remaining(deadline, clock)
        return True
    except Exception:
        raise ProbeError("guest probe refused") from None
    finally:
        sock.close()


def handle_request(raw, expected, seen, deadline, clock=time.monotonic, exe=GUEST_EXE,
                   boot_id=_boot_id, hostname=_hostname, runner=run_test, open_exe=_open_exe):
    """Guest: validate one raw request frame and run its one test.

    Shared by `serve_once` (fresh socket) and `initial_stream.serve_stream`
    (framed pipe). Returns the exact canonical pass reply bytes; raises
    ProbeError on every refusal. `seen` must be retained until guest exit.
    """
    try:
        if exe != GUEST_EXE:
            _fail("executable foreign")
        req = parse_frame(raw)
        if set(req) != _REQ_KEYS:
            _fail("request malformed")
        ch = req["challenge"]
        if type(ch) is not str or not _HEX64.match(ch) or ch in seen:
            _fail("request replayed")
        seen.add(ch)
        step = (expected["node"], expected["seq"])
        if step in seen:
            _fail("step replayed")
        seen.add(step)
        if raw != canonical(dict(expected, challenge=ch)):
            _fail("request foreign")
        for k in ("v", "seq", "node"):
            if type(req[k]) is not int:
                _fail("request malformed")
        if expected["test"] != TESTS.get(expected["kind"]):
            _fail("request foreign")
        _remaining(deadline, clock)
        if boot_id() != expected["boot"] or hostname() != expected["host"]:
            _fail("guest foreign")
        _remaining(deadline, clock)
        fd = open_exe(exe, expected["sha256"], deadline, clock)
        try:
            if runner(fd, expected["test"], expected["env"], deadline, clock) is not True:
                _fail("test failed")
        finally:
            os.close(fd)
        rep = {"v": 1, "kind": expected["kind"], "seq": expected["seq"], "challenge": ch,
               "node": expected["node"], "run": expected["run"], "phase": expected["phase"],
               "result": "pass"}
        _remaining(deadline, clock)
        return canonical(rep)
    except Exception:
        raise ProbeError("guest probe refused") from None
