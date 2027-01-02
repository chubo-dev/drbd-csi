"""Private Darwin admission callback for initial_pair_manifest.run.

Sample the filesystem of the pinned guest directory and the host immediately
before each addition. No caching, no VM control or storage authority. The
owner/watcher's deadline is independent of this caller and of local spawn
latency. Keep this object until cleanup so an uncertain child can be reaped.
"""

import math
import os
import re
import select
import subprocess
import sys
import time

import initial_containment as C
import initial_qmp

_DISK = ("import os,sys; s=os.fstatvfs(int(sys.argv[1])); "
         "sys.exit(0 if s.f_frsize>0 and s.f_bavail*s.f_frsize>=20*(1<<30) else 1)")
_MEMORY = ("/usr/bin/memory_pressure", "-Q")
_HOST = ("/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level",
         "hw.logicalcpu", "vm.loadavg")
_LIMIT = 2.0
_CAP = 512


def _healthy(memory, host):
    m = re.fullmatch(rb"The system has [1-9][0-9]* \([1-9][0-9]* pages with a page size of "
                     rb"[1-9][0-9]*\)\.\nSystem-wide memory free percentage: ([1-9][0-9]?|100)%\n",
                     memory)
    h = re.fullmatch(rb"1\n([1-9][0-9]{0,3})\n\{ ([0-9]+\.[0-9]+) "
                     rb"[0-9]+\.[0-9]+ [0-9]+\.[0-9]+ \}\n", host)
    return bool(m and h and int(m[1]) >= 45 and float(h[2]) < int(h[1]))


class Pressure:
    """Pass Pressure(plans, parent_fd) as the manifest's pressure callback."""

    def __init__(self, plans, parent_fd):
        self.plans, self.parent = plans, parent_fd
        self.pending = None
        self._next = 0

    def bound(self, plans, parent):
        return (type(self.parent) is int and self.parent == parent
                and type(self.plans) is tuple and len(self.plans) == len(plans)
                and all(a is b for a, b in zip(self.plans, plans)))

    def _live(self, until):
        return time.monotonic() < until and not C._lost(self.parent)

    def _sample(self, argv, fds, until):
        if not self._live(until):
            raise OSError()
        p = self.pending = subprocess.Popen(
            argv, pass_fds=fds, close_fds=True, cwd="/", env={"LC_ALL": "C"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            fd = p.stdout.fileno()
            os.set_blocking(fd, False)
            data = b""
            while self._live(until):
                ready = select.select([self.parent, fd], [], [],
                                      max(0, until - time.monotonic()))[0]
                if ready != [fd]:
                    break
                part = os.read(fd, _CAP + 1 - len(data))
                if not part:
                    if p.wait(timeout=max(0, until - time.monotonic())) == 0 and self._live(until):
                        return data
                    break
                data += part
                if len(data) > _CAP:
                    break
            raise OSError()
        finally:
            try:
                if p.poll() is None:
                    p.kill()
                    p.wait(timeout=0.25)
                self.pending = None
            finally:
                p.stdout.close()

    def __call__(self, i, deadline):
        now = time.monotonic()
        if (type(i) is not int or i != self._next or i not in (0, 1)
                or sys.platform != "darwin" or not C._shared_clock()
                or type(deadline) is not float or not math.isfinite(deadline)
                or not now < deadline < now + initial_qmp.LIMIT):
            self._next = -1
            return False
        self._next = -2
        until = min(deadline, now + _LIMIT)
        try:
            fd = self.plans[i].dir_fd
            if self._sample((sys.executable, "-I", "-B", "-c", _DISK, str(fd)),
                            (fd,), until) != b"":
                return False
            memory = self._sample(_MEMORY, (), until)
            host = self._sample(_HOST, (), until)
            if not _healthy(memory, host) or not self._live(until) or self._next != -2:
                return False
            self._next = i + 1
            return True
        except (OSError, ValueError, subprocess.SubprocessError):
            return False
