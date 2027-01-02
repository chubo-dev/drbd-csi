#!/usr/bin/python3 -I
"""Guest observer for the #12 blank-pair observation phase.

Installed privately as /root/initial-observer (with its trusted modules
initial.py, initial_probe.py and initial_stream.py in /root) and run only as
the fixed SSH remote command `exec /root/initial-observer` under an isolated
interpreter. No arguments. Reads its own independent pins once from
/root/initial-pins (provisioned before connect, held immutable by the
exclusive controller), verifies this guest's hostname and boot, then serves
exactly one `initial_stream.serve_stream` session on fd 0 (FIFO, read) and
fd 1 (FIFO, write). Exits 0 only for literal True; any error exits with a
fixed nonzero status and writes nothing. No pins from the stream, no
provisioning, retry, mutation or authority.
"""

import json
import os
import stat
import sys
import time

PINS = "/root/initial-pins"
PINS_MAX = 8192
FAIL = 3
_STAT = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_size", "st_mtime_ns",
         "st_ctime_ns")


def _same(a, b):
    return all(getattr(a, k) == getattr(b, k) for k in _STAT)


def _read_pins(path=PINS):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_uid != os.geteuid()
                or before.st_size > PINS_MAX):
            raise ValueError
        chunks, n = [], 0
        while True:
            b = os.read(fd, PINS_MAX + 1 - n)
            if not b:
                break
            chunks.append(b)
            n += len(b)
            if n > PINS_MAX:
                raise ValueError
        after = os.fstat(fd)
        if not _same(before, after) or n != before.st_size:
            raise ValueError
    finally:
        os.close(fd)
    again = os.lstat(path)
    if not _same(before, again):
        raise ValueError
    return b"".join(chunks)


def _parse(raw):
    import initial
    import initial_probe as ip
    obj = json.loads(raw.decode("ascii"))
    if type(obj) is not list or len(obj) != 7 or ip.canonical(obj) != raw:
        raise ValueError
    node, run, hosts, plan, bound, rdevs, digest = obj
    if (type(node) is not int or node not in (0, 1)
            or type(hosts) is not list or type(bound) is not list or type(rdevs) is not list
            or not all(type(b) is list for b in bound)):
        raise ValueError
    hosts = tuple(hosts)
    bound = tuple(tuple(b) for b in bound)
    rdevs = tuple(rdevs)
    pins = (run, hosts, plan, bound, rdevs, digest)
    ip._check_trusted(*pins)
    if (not initial._RUN.match(run) or not run.strip("0")
            or not all(initial._HOST.match(h) for h in hosts) or hosts[0] == hosts[1]
            or bound[0][0] == bound[1][0]
            or not all(initial._tuple_ok(bound[i][:6], 6, i, hosts) for i in range(2))
            or not initial._plan_ok(plan, run, hosts, (bound[0][:6], bound[1][:6]))):
        raise ValueError
    f = plan[:-1].split(" ")
    if f[11] != bound[0][6] or f[18] != bound[1][6]:
        raise ValueError
    return node, pins


def main(argv=None, _detached=False):
    """`_detached` is fixed by the installed entrypoint, never by argv or the wire."""
    deadline = time.monotonic() + 50
    try:
        if type(_detached) is not bool:
            return FAIL
        if (sys.argv if argv is None else argv)[1:]:
            return FAIL
        import initial_probe as ip
        import initial_stream as st
        node, pins = _parse(_read_pins(PINS))
        if ip._hostname() != pins[1][node] or ip._boot_id() != pins[3][node][6]:
            return FAIL
        serve = st.serve_detached if _detached else st.serve_stream
        if serve(0, 1, node, pins, deadline) is True:
            return 0
        return FAIL
    except BaseException:
        return FAIL


if __name__ == "__main__":
    sys.path.insert(0, "/root")
    os._exit(main())
