#!/usr/bin/python3 -IB
"""Disabled guest counterpart of the issue 12 provision RPC (initial_pair_rpc).

A future trusted launcher may install separately pinned identical copies as
/root/initial-provision and /root/initial-observer. Requires a trusted forced command,
an isolated immutable payload and config, exclusive device custody and a
parent-loss watchdog with one fixed cutoff across all operations. The
subprocess timeout only bounds a single wait, never extends that cutoff.
The controller seeds initial-plan before disk creation (initial_pair_seed);
this stage itself writes initial-scanned only after a full blank scan on
this boot.
Any interruption or uncertainty requires disposal of the entire pair.
Protocol: write `ready-v1 HOST UUID BOOT`, read one request line through EOF,
perform exactly one stage once, reply one `result-v1` line. Any ambiguity
exits 1 with no reply and opaque (empty) stderr; nothing is ever retried.
"""

import os
import re
import stat
import subprocess
import sys

MAX = 512
_HOST = re.compile(r"csi[0-9]{1,16}\Z")
_RUN = re.compile(r"[0-9a-f]{32}\Z")
_BOOT = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
_LVM = re.compile(r"[0-9A-Za-z]{6}(-[0-9A-Za-z]{4}){5}-[0-9A-Za-z]{6}\Z")
_TAG = "drbdcsi.00000000000000000000000000000007.0000000000000000000000000000002a"
CONFIG = """devices {
    use_devicesfile = 0
    filter = [ "a|^/dev/vdb$|", "r|.*|" ]
    global_filter = [ "a|^/dev/vdb$|", "r|.*|" ]
}
activation {
    monitoring = 0
}
"""
_OPS = ("setup", "inspect", "create")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
       "LVM_SYSTEM_DIR": "/run/drbd-csi/lvm"}
B = ("--noheadings", "--units", "b", "--nosuffix", "--separator", ":")
PVS = ("pvs", "--noheadings", "--separator", ":", "-o", "pv_name,vg_name,pv_uuid")
VGS = ("vgs",) + B + ("-o", "vg_name,vg_uuid,vg_extent_size")
LVS = ("lvs",) + B + ("-o", "vg_name,lv_name,vg_uuid,lv_uuid,lv_size,lv_metadata_size,"
                      "chunk_size,segtype,lv_tags,pool_lv")
VGCREATE = ("vgcreate", "csilab", "/dev/vdb")
LVCREATE = ("lvcreate", "--type", "thin-pool", "-L", "768M", "--poolmetadatasize", "8M",
            "--chunksize", "64K", "-n", "pool", "csilab")
VGCHANGE = ("vgchange", "-an", "csilab")


class Fail(Exception):
    pass


def need(c):
    if not c:
        raise Fail()


class Guest:
    """Real observations. Tests subclass with a temporary root and fakes."""
    root = ""
    owner = 0

    def p(self, path):
        return self.root + path

    def euid(self):
        return os.geteuid()

    def isblk(self, path):
        st = os.lstat(self.p(path))
        return stat.S_ISBLK(st.st_mode) and st.st_rdev == os.makedev(253, 16)

    def run(self, argv, cwd="/root"):
        r = subprocess.run(list(argv), stdin=subprocess.DEVNULL, capture_output=True,
                           env=dict(ENV), cwd=self.p(cwd), timeout=120, shell=False)
        return r.returncode, r.stdout, r.stderr

    def schedule_reboot(self):
        """Real guest only; never called by tests. Scheduled is not rebooted."""
        os.sync()
        subprocess.Popen(["/usr/bin/python3", "-I", "-B", "-c", REBOOT], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/",
                         env={"PATH": ENV["PATH"], "LC_ALL": "C"}, close_fds=True,
                         start_new_session=True, shell=False)


REBOOT = ("import os, time\ntime.sleep(2)\n"
          "os.execve('/sbin/reboot', ['/sbin/reboot'], "
          "{'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})\n")


def cmd(g, argv, cwd="/root"):
    """Fixed argv only. Fails on any nonzero code or stderr, even with stdout."""
    try:
        rc, out, err = g.run(tuple(argv), cwd)
    except Exception:
        raise Fail() from None
    need(type(rc) is int and rc == 0 and err == b"" and type(out) is bytes)
    try:
        return out.decode("ascii")
    except UnicodeDecodeError:
        raise Fail() from None


def rows(text):
    """Report rows with outer space padding stripped; no blank rows inside."""
    need(text == "" or text.endswith("\n"))
    out = [r.strip(" ") for r in text[:-1].split("\n")] if text else []
    need(all(r and " " not in r and "\t" not in r for r in out))
    return out


def readsys(g, path):
    try:
        with open(g.p(path), "rb") as f:
            data = f.read(4097)
    except OSError:
        raise Fail() from None
    if path == "/sys/block/vdb/serial":  # Alpine virtio-blk, no trailing LF
        need(len(data) <= 4096)
        return data.decode("ascii", "replace")
    need(len(data) <= 4096 and data.endswith(b"\n") and b"\n" not in data[:-1])
    return data[:-1].decode("ascii", "replace")


def privdir(g, path):
    try:
        st = os.lstat(g.p(path))
    except OSError:
        raise Fail() from None
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == g.owner and st.st_mode & 0o077 == 0)


def absent(g, path):
    try:
        os.lstat(g.p(path))
    except FileNotFoundError:
        return True
    return False


def privread(g, path, limit=MAX, *, multiline=False):
    try:
        fd = os.open(g.p(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise Fail() from None
    try:
        st = os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid == g.owner and st.st_nlink == 1
             and stat.S_IMODE(st.st_mode) == 0o600)
        data = os.read(fd, limit + 1)
        need(len(data) == st.st_size)
    finally:
        os.close(fd)
    need(0 < len(data) <= limit and data.endswith(b"\n") and (multiline or b"\n" not in data[:-1]))
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        raise Fail() from None


def fsyncdir(g, path):
    fd = os.open(g.p(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def exclusive(g, path, data):
    try:
        fd = os.open(g.p(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        raise Fail() from None
    try:
        need(os.write(fd, data.encode("ascii")) == len(data))
        os.fsync(fd)
    finally:
        os.close(fd)
    fsyncdir(g, os.path.dirname(path))


def plan(g):
    privdir(g, "/root")
    f = privread(g, "/root/initial-plan")[:-1].split(" ")
    need(len(f) == 6 and f[0] == "plan-v1" and _RUN.match(f[1]) and f[1].strip("0") and f[2] in ("0", "1")
         and _HOST.match(f[3]) and _HOST.match(f[4]) and f[3] != f[4] and _BOOT.match(f[5]))
    return f[1:]


WITNESS_PREFIX = len("observed-v1 ") + 38 + 1


def canonical(f, host, pins, boot):
    """Exact run-bound v4 wire of guest_inventory/intent.rs::canonical_for.

    The plan's run is the sole attempt identity; v3 is never accepted. The
    line plus its mandatory observed-v1 witness must fit the 512-byte bound.
    """
    run, side, left, right = f[:4]
    line = (f"drbd-csi-intent v4 run={run} left={left} right={right} host={host} "
            f"vg={pins[0]} pool={pins[1]} boot={boot} op=create name=trial "
            f"size=134217728 token=7 incarnation=42 volume=1 node={side} generation=1 "
            "data=134217728 meta=1048576 extent=4194304 chunk=65536 "
            "data_reserve=67108864 meta_reserve=3145728\n")
    need(len(line) + WITNESS_PREFIX <= MAX)
    return line


def identity(g, host, uuid):
    need(g.euid() == 0)
    for path, want in (("/sys/class/dmi/id/sys_vendor", "QEMU"),
                       ("/sys/class/dmi/id/product_uuid", uuid),
                       ("/proc/sys/kernel/hostname", host),
                       ("/sys/block/vdb/serial", host),
                       ("/sys/block/vdb/dev", "253:16"),
                       ("/sys/block/vdb/size", "4194304")):
        v = readsys(g, path)
        need(v == want)
    need(g.isblk("/dev/vdb"))
    boot = readsys(g, "/proc/sys/kernel/random/boot_id")
    need(_BOOT.match(boot) and boot[14] == "4" and boot[19] in "89ab")
    privdir(g, ENV["LVM_SYSTEM_DIR"])
    need(privread(g, ENV["LVM_SYSTEM_DIR"] + "/lvm.conf", multiline=True) == CONFIG)
    need(not any(n.startswith("vdb") for n in os.listdir(g.p("/sys/block/vdb"))))
    unused(g)
    return boot


def unused(g):
    """Single-user VM only. Reject users of the disk or any DM device."""
    need(absent(g, "/proc/drbd") and absent(g, "/sys/module/drbd"))
    with open(g.p("/proc/swaps"), "rb") as f:
        lines = f.read(4097)
        need(len(lines) <= 4096 and lines.startswith(b"Filename") and
             lines.endswith(b"\n") and lines.count(b"\n") == 1)
    devices = {"253:16"}
    for n in os.listdir(g.p("/sys/block")):
        if n.startswith("dm-"):
            devices.add(readsys(g, "/sys/block/" + n + "/dev"))
    with open(g.p("/proc/self/mountinfo"), "rb") as f:
        mounts = f.read(65537)
        need(0 < len(mounts) <= 65536 and mounts.endswith(b"\n"))
        for line in mounts.splitlines():
            fields = line.split()
            need(len(fields) >= 6 and fields[2].decode("ascii") not in devices)
    for pid in os.listdir(g.p("/proc")):
        if not pid.isdecimal():
            continue
        path = g.p("/proc/" + pid + "/fd")
        for fd in os.listdir(path):
            try:
                st = os.stat(path + "/" + fd)
            except FileNotFoundError:
                # listdir's own descriptor closes before stat.
                need(pid == str(os.getpid()))
                continue
            if stat.S_ISBLK(st.st_mode):
                need("%d:%d" % (os.major(st.st_rdev), os.minor(st.st_rdev)) not in devices)


def quiet(g):
    need(sorted(os.listdir(g.p("/dev/mapper"))) == ["control"])
    need(not any(n.startswith("dm-") for n in os.listdir(g.p("/sys/block"))))
    need(os.listdir(g.p("/sys/block/vdb/holders")) == [])


def blank(g):
    """lifecycle.sh blank_device (identity rechecked by caller) plus quiet."""
    need(rows(cmd(g, ("lsblk", "-dnro", "MAJ:MIN", "/dev/vdb"))) == ["253:16"])
    need(rows(cmd(g, ("lsblk", "-nro", "NAME", "/dev/vdb"))) == ["vdb"])
    need(cmd(g, ("lsblk", "-nro", "MOUNTPOINTS", "/dev/vdb")) in ("", "\n"))
    need(cmd(g, ("wipefs", "-n", "--noheadings", "--output", "TYPE", "/dev/vdb")) in ("", "\n"))
    for argv in (("pvs", "--noheadings", "-o", "pv_name"), ("vgs", "--noheadings", "-o", "vg_name"),
                 ("lvs", "--noheadings", "-o", "lv_name")):
        need(cmd(g, argv) in ("", "\n"))
    need(absent(g, "/root/lifecycle"))
    need(os.access(g.p("/root/guest_inventory"), os.X_OK))
    quiet(g)


def volume_group(g):
    """Independent exclusive inventory: one PV, one VG, the pool (and trial)."""
    pv = rows(cmd(g, PVS))
    need(len(pv) == 1)
    f = pv[0].split(":")
    need(len(f) == 3 and f[:2] == ["/dev/vdb", "csilab"] and _LVM.match(f[2]))
    vg = rows(cmd(g, VGS))
    need(len(vg) == 1)
    v = vg[0].split(":")
    need(len(v) == 3 and v[0] == "csilab" and _LVM.match(v[1]) and v[2] == "4194304")
    return [f[2], v[1]]


def pool(g, trial=False):
    ids = volume_group(g)
    lv = sorted(r.split(":") for r in rows(cmd(g, LVS)))
    need(len(lv) == (2 if trial else 1) and all(len(r) == 10 for r in lv))
    pr = lv[0]
    need(pr[:3] == ["csilab", "pool", ids[1]] and _LVM.match(pr[3])
         and pr[4:] == ["805306368", "8388608", "65536", "thin-pool", "", ""])
    ids.append(pr[3])
    if trial:
        t = lv[1]
        need(t[:3] == ["csilab", "trial", ids[1]] and _LVM.match(t[3]) and t[4] == "134217728"
             and t[7] == "thin" and t[8] == _TAG and t[9] == "pool")
        ids.append(t[3])
    need(len(set(ids)) == len(ids))
    return ids


def request(g, stdin, f, boot):
    data = b""
    while True:
        ch = stdin.read(MAX + 1 - len(data))
        if not ch:
            break
        data += ch
        need(len(data) <= MAX)
    need(data.endswith(b"\n") and b"\n" not in data[:-1])
    try:
        w = data[:-1].decode("ascii").split(" ")
    except UnicodeDecodeError:
        raise Fail() from None
    need(len(w) >= 2 and w[0] == "provision-v1" and w[1] in _OPS)
    op = w[1]
    need(len(w) == (10 if op == "create" else 8) and w[2:7] == f and w[7] == boot)
    if op == "create":
        need(_LVM.match(w[8]) and _LVM.match(w[9]) and w[8] != w[9])
    return op, w[8:]


def stage(g, op, f, boot):
    """Prior durable successes, no attempt at this or any later stage."""
    k = _OPS.index(op)
    prev = None
    for i, o in enumerate(_OPS):
        a, d = "/root/initial-attempt-" + o, "/root/initial-done-" + o
        if i < k:
            r = privread(g, d)[:-1].split(" ")
            need(len(r) == 10 and r[0] == "done-v1" and r[1] == o and r[2:7] == f
                 and all(_LVM.match(x) for x in r[7:]))
            need(prev is None or r[7:] == prev)
            prev = r[7:]
            need(privread(g, a) == "attempt-v1 %s %s %s\n" % (o, " ".join(f), boot))
        else:
            need(absent(g, a) and absent(g, d))
    exclusive(g, "/root/initial-attempt-" + op,
              "attempt-v1 %s %s %s\n" % (op, " ".join(f), boot))
    return prev


SCAN_COMMAND = "exec /root/initial-scan"
SCAN_SIZE = "2147483648"


def pristine(g):
    """No scan or stage evidence and no lifecycle exist yet."""
    for path in (["/root/initial-attempt-scan", "/root/initial-scanned", "/root/lifecycle"]
                 + ["/root/initial-%s-%s" % (k, o) for o in _OPS for k in ("attempt", "done")]):
        need(absent(g, path))


def scan_handle(g, stdin, stdout):
    """Run-bound single blank scan; persists the receipt handle() requires.
    Never retried: any fault leaves the attempt and requires disposal."""
    f = plan(g)
    run, side, left, right, uuid = f
    host = (left, right)[int(side)]
    boot = identity(g, host, uuid)
    quiet(g)
    pristine(g)
    stdout.write(("ready-v1 %s %s %s\n" % (host, uuid, boot)).encode("ascii"))
    stdout.flush()
    data = b""
    while True:
        ch = stdin.read(MAX + 1 - len(data))
        if not ch:
            break
        data += ch
        need(len(data) <= MAX)
    need(data == ("scan-v1 %s %s\n" % (" ".join(f), boot)).encode("ascii"))
    need(plan(g) == f and identity(g, host, uuid) == boot)
    quiet(g)
    pristine(g)
    attempt = "attempt-v1 scan %s %s\n" % (" ".join(f), boot)
    exclusive(g, "/root/initial-attempt-scan", attempt)
    need(plan(g) == f and identity(g, host, uuid) == boot)
    quiet(g)
    out = cmd(g, ("./guest_inventory", "check-blank", host))
    need(out == "blank-v1 %s %s\n" % (host, SCAN_SIZE))
    need(plan(g) == f and identity(g, host, uuid) == boot)
    quiet(g)
    need(privread(g, "/root/initial-attempt-scan") == attempt)
    exclusive(g, "/root/initial-scanned", "scanned-v1 %s %s\n" % (" ".join(f), boot))
    need(plan(g) == f and identity(g, host, uuid) == boot)
    quiet(g)
    stdout.write(("blank-v1 %s %s\nend-v1 %s %s %s\n"
                  % (host, SCAN_SIZE, host, uuid, boot)).encode("ascii"))
    stdout.flush()


def handle(g, stdin, stdout):
    f = plan(g)
    run, side, left, right, uuid = f
    host = (left, right)[int(side)]
    boot = identity(g, host, uuid)
    # Refuse names whose v4 witness could not fit, before any stage effect.
    canonical(f, host, ("A" * 38, "A" * 38), boot)
    stdout.write(("ready-v1 %s %s %s\n" % (host, uuid, boot)).encode("ascii"))
    stdout.flush()
    op, pins = request(g, stdin, f, boot)
    need(plan(g) == f)
    need(privread(g, "/root/initial-attempt-scan") ==
         "attempt-v1 scan %s %s\n" % (" ".join(f), boot))
    need(privread(g, "/root/initial-scanned") ==
         "scanned-v1 %s %s\n" % (" ".join(f), boot))
    need(identity(g, host, uuid) == boot)
    prev = stage(g, op, f, boot)
    need(identity(g, host, uuid) == boot)
    if op == "setup":
        blank(g)
        need(identity(g, host, uuid) == boot)
        cmd(g, VGCREATE)
        need(identity(g, host, uuid) == boot)
        original = volume_group(g)
        need(cmd(g, LVS) == "")
        quiet(g)
        need(identity(g, host, uuid) == boot)
        cmd(g, LVCREATE)
        ids = pool(g)
        need(ids[:2] == original)
    elif op == "inspect":
        ids = pool(g)
        need(ids == prev)
    else:
        need(pins == prev[1:] and absent(g, "/root/lifecycle"))
        need(pool(g) == prev)
        os.mkdir(g.p("/root/lifecycle"), 0o700)
        fsyncdir(g, "/root")
        privdir(g, "/root/lifecycle")
        exclusive(g, "/root/lifecycle/identity", "%s %s\n" % tuple(pins))
        exclusive(g, "/root/lifecycle/boot", boot + "\n")
        need(identity(g, host, uuid) == boot)
        want = canonical(f, host, pins, boot)
        out = cmd(g, ("./guest_inventory", "apply-create-pair", "--run", run, pins[0], pins[1],
                      host, left, right))
        need(out == "Created\n")
        intent = privread(g, "/root/lifecycle/intent")
        need(intent == want)
        ids = pool(g, trial=True)
        need(ids[:3] == prev)
        need(privread(g, "/root/lifecycle/create-observed")
             == "observed-v1 %s %s" % (ids[3], intent))
        exclusive(g, "/root/lifecycle/oracle", ids[3] + "\n")
        exclusive(g, "/root/lifecycle/intent.copy", intent)
        need(identity(g, host, uuid) == boot and pool(g, trial=True) == ids)
        cmd(g, VGCHANGE)
        quiet(g)
        need(identity(g, host, uuid) == boot)
    exclusive(g, "/root/initial-done-" + op,
              "done-v1 %s %s %s\n" % (op, " ".join(f), " ".join(ids[:3])))
    need(identity(g, host, uuid) == boot)
    stdout.write(("result-v1 %s %s %s %s %s %s %s\n"
                  % (op, run, side, host, uuid, boot, " ".join(ids))).encode("ascii"))
    stdout.flush()


OBSERVER = "/root/initial-observer"
_MODES = {"reboot": ("reboot\n", "armed-v1"), "postboot": ("identify\n", "observed-v1")}
OBS_ATTEMPT = "/root/initial-observe-attempt-"
ARMED = "/root/initial-armed"


def evidence(g, f, host, uuid):
    """Full durable record of this exact trial after create and deactivation.
    Returns (original boot, ids, current boot); performs no storage effect."""
    need(plan(g) == f)
    privdir(g, "/root/lifecycle")
    oboot = privread(g, "/root/lifecycle/boot")[:-1]
    need(_BOOT.match(oboot) and oboot[14] == "4" and oboot[19] in "89ab")
    j = " ".join(f)
    need(privread(g, "/root/initial-attempt-scan") == "attempt-v1 scan %s %s\n" % (j, oboot))
    need(privread(g, "/root/initial-scanned") == "scanned-v1 %s %s\n" % (j, oboot))
    # The private LVM filter and guest identity must hold before any report.
    boot = identity(g, host, uuid)
    quiet(g)
    ids = pool(g, trial=True)
    for o in _OPS:
        need(privread(g, "/root/initial-attempt-" + o) == "attempt-v1 %s %s %s\n" % (o, j, oboot))
        need(privread(g, "/root/initial-done-" + o)
             == "done-v1 %s %s %s\n" % (o, j, " ".join(ids[:3])))
    intent = canonical(f, host, ids[1:3], oboot)
    for path, want in (("identity", "%s %s\n" % tuple(ids[1:3])), ("oracle", ids[3] + "\n"),
                       ("intent", intent), ("intent.copy", intent),
                       ("create-observed", "observed-v1 %s %s" % (ids[3], intent))):
        need(privread(g, "/root/lifecycle/" + path) == want)
    need(identity(g, host, uuid) == boot)
    quiet(g)
    return oboot, ids, boot


def observe(g, mode, stdin, stdout):
    """One planned reboot arm, then one changed-boot observation, per trial.
    Proves neither authority nor binding. Any fault is terminal: dispose."""
    need(mode in _MODES)
    want_req, tag = _MODES[mode]
    f = plan(g)
    _, side, left, right, uuid = f
    host = (left, right)[int(side)]
    snap = evidence(g, f, host, uuid)
    oboot, ids, boot = snap
    bind = "%s %s %s\n" % (" ".join(f), oboot, " ".join(ids))
    rec = {OBS_ATTEMPT + "reboot": "observe-v1 reboot " + bind, ARMED: "armed-v1 " + bind,
           OBS_ATTEMPT + "postboot": "observe-v1 postboot " + bind}

    def markers(present):
        for path, text in rec.items():
            if path in present:
                need(privread(g, path) == text)
            else:
                need(absent(g, path))

    if mode == "reboot":
        need(boot == oboot)
        markers(())
    else:
        need(boot != oboot)
        markers((OBS_ATTEMPT + "reboot", ARMED))
    mine = OBS_ATTEMPT + mode
    exclusive(g, mine, rec[mine])
    done = (OBS_ATTEMPT + "reboot",) if mode == "reboot" else tuple(rec)
    markers(done)
    stdout.write(("ready-v1 %s %s %s\n" % (host, uuid, boot)).encode("ascii"))
    stdout.flush()
    data = b""
    while True:
        ch = stdin.read(MAX + 1 - len(data))
        if not ch:
            break
        data += ch
        need(len(data) <= MAX)
    need(data == want_req.encode("ascii"))
    need(evidence(g, f, host, uuid) == snap)
    markers(done)
    if mode == "reboot":
        exclusive(g, ARMED, rec[ARMED])
        done = done + (ARMED,)
        need(evidence(g, f, host, uuid) == snap)
        markers(done)
        try:
            g.schedule_reboot()
        except OSError:
            # The durable arm is spent even if the child could not start.
            raise Fail() from None
    stdout.write(("%s %s %s %s\n" % (tag, host, uuid, boot)).encode("ascii"))
    stdout.flush()


def main():
    if sys.argv[0] == OBSERVER:
        if (len(sys.argv) != 2 or sys.argv[1] not in _MODES or not sys.flags.isolated
                or not sys.flags.dont_write_bytecode or "SSH_ORIGINAL_COMMAND" in os.environ):
            return 1
        try:
            observe(Guest(), sys.argv[1], sys.stdin.buffer, sys.stdout.buffer)
        except BaseException:
            return 1
        return 0
    command = os.environ.get("SSH_ORIGINAL_COMMAND")
    if (len(sys.argv) != 1 or not sys.flags.isolated or
            command not in ("exec /root/initial-provision", SCAN_COMMAND)):
        return 1
    try:
        (scan_handle if command == SCAN_COMMAND else handle)(
            Guest(), sys.stdin.buffer, sys.stdout.buffer)
    except BaseException:
        return 1
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
