"""Issue 12 trusted paired boot cloud-config (rendered only; inert).

render_user(wrapper, key, prereq) returns immutable user-data bytes:
"#cloud-config\\n" + one canonical JSON object with exactly two keys,
write_files (fixed paths, owners, modes, b64 content) and runcmd (exactly one
fixed argv: /bin/sh /root/initial-setup). No user-controlled shell text is
rendered: the only interpolated values are a strictly validated Ed25519
PUBLIC key (re-encoded canonically) and an explicit trusted prerequisite
configuration (module package token, exact kernel release token).

Order in the guest (NOT executed here): cloud-init write_files installs the
pinned wrapper and fixed endpoint config; runcmd runs initial-setup, which
clears readiness, installs prerequisites, mounts the sole fixture seed CD
read-only at /mnt and installs its verified /mnt/initial payload once,
then creates a guest-local host key,
disables and stops the stock sshd (any failure terminates), enables OpenRC
local and execs the fixed local.d
script. That script (also run on every reboot) clears readiness, requires the
exact kernel release, requires /proc/drbd and /sys/module/drbd ABSENT (no
module is loaded at boot: initial_provision_guest.unused requires both absent
through scan and provisioning; actual module loading/ABI proof remains a later
stage), verifies the pinned hashes, privately installs the exact
initial_provision_guest.CONFIG as a fresh /run/drbd-csi/lvm/lvm.conf (tmpfs,
exclusive create, never adopted or overwritten), syntax-checks sshd, requires no TCP LISTEN in /proc/net/tcp or tcp6, then
backgrounds the fixed SUPERVISOR. The supervisor re-runs the pre check, starts
the sole sshd on 2222 (-D -e, public key only, ForceCommand the existing
wrapper) ONCE as its own direct subprocess.Popen child (sole waiter; a
pidfile PID is never adopted, only required to corroborate), waits <=5s for
the sole IPv4 0.0.0.0:2222 listener held by that original child (exe, ppid,
start tick, socket inode), and only then exclusively creates /run/initial-ready
(tmpfs, so never stale across reboot). It then re-checks the same snapshot at
bounded intervals; any loss removes readiness, terminates/kills/reaps only
its own Popen and refuses without restart. A post-start failure requires
disposal of the guest, never retry. No continuous exclusion between
observations and no trusted-controller custody is claimed.

The exact Alpine DRBD module package/kernel pairing is NOT decided here: it
must come from an explicit trusted prereq (module, kernel) configuration.
"""

import base64
import binascii
import hashlib
import json
import re
import struct

import initial_provision_guest
import initial_qmp

_Stop = initial_qmp._Stop

HEADER = b"#cloud-config\n"
ENTRY = "/root/initial-entry"
SETUP = "/root/initial-setup"
SSHD_CONFIG = "/etc/ssh/initial_sshd_config"
KEYS = "/etc/ssh/initial_authorized_keys"
SUMS = "/etc/initial-boot.sha256"
LOCAL = "/etc/local.d/initial-endpoint.start"
READY = "/run/initial-ready"
PORT = 2222
PYTHON = "/usr/bin/python3"
FORCE = PYTHON + " -I -B " + ENTRY + " route"
INSTALL = PYTHON + " -I -B " + ENTRY + " install"
RUNCMD = [["/bin/sh", SETUP]]
BASE_PACKAGES = ("python3", "openssh-server", "openssh-keygen", "lvm2",
                 "thin-provisioning-tools", "drbd-utils")
USER_MAX = 4 << 20

_HOST = re.compile(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_PKG = re.compile(r"[a-z0-9][a-z0-9+_.-]{0,63}\Z")
_KERNEL = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-[a-z]+\Z")
_KEY = re.compile(r"ssh-ed25519 ([A-Za-z0-9+/]{68})\Z")
_ALG = b"ssh-ed25519"

SSHD = (
    "Port %d\n"
    "AddressFamily inet\n"
    "HostKey /etc/ssh/ssh_host_ed25519_key\n"
    "PidFile /run/initial-sshd.pid\n"
    "AllowUsers root\n"
    "PermitRootLogin forced-commands-only\n"
    "AuthorizedKeysFile %s\n"
    "AuthenticationMethods publickey\n"
    "PubkeyAuthentication yes\n"
    "PubkeyAcceptedAlgorithms ssh-ed25519\n"
    "PasswordAuthentication no\n"
    "KbdInteractiveAuthentication no\n"
    "PermitEmptyPasswords no\n"
    "UsePAM no\n"
    "AllowAgentForwarding no\n"
    "AllowTcpForwarding no\n"
    "AllowStreamLocalForwarding no\n"
    "GatewayPorts no\n"
    "X11Forwarding no\n"
    "PermitTunnel no\n"
    "PermitTTY no\n"
    "PermitUserEnvironment no\n"
    "PermitUserRC no\n"
    "DisableForwarding yes\n"
    "ForceCommand %s\n"
) % (PORT, KEYS, FORCE)


def hostname(value):
    if not (type(value) is str and _HOST.match(value)):
        raise _Stop("boot-hostname")
    return value


def public_key(value):
    """Strict canonical Ed25519 public key line; no options or comment."""
    m = _KEY.match(value) if type(value) is str else None
    if not m:
        raise _Stop("boot-key")
    try:
        blob = base64.b64decode(m.group(1), validate=True)
    except (binascii.Error, ValueError):
        raise _Stop("boot-key") from None
    want = struct.pack(">I", len(_ALG)) + _ALG + struct.pack(">I", 32)
    if not (len(blob) == len(want) + 32 and blob.startswith(want)
            and base64.b64encode(blob).decode("ascii") == m.group(1)):
        raise _Stop("boot-key")
    return "ssh-ed25519 " + m.group(1)


def prerequisite(value):
    if not (type(value) is tuple and len(value) == 2
            and all(type(v) is str for v in value)
            and _PKG.match(value[0]) and value[0] not in BASE_PACKAGES
            and _KERNEL.match(value[1])):
        raise _Stop("boot-prereq")
    return value


def meta_data(run, i, host):
    doc = {"instance-id": "drbd-initial-%s-side%d" % (run, i),
           "local-hostname": hostname(host)}
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def _setup(module):
    return ("#!/bin/sh\n"
            "set -eu\n"
            "umask 077\n"
            "/bin/rm -f %s\n"
            "/sbin/apk add --no-cache %s %s\n"
            "unset SSH_ORIGINAL_COMMAND\n"
            "%s -I -B -c %s\n"
            "/bin/mount -t iso9660 -o ro,nosuid,nodev,noexec /dev/sr0 /mnt\n"
            "%s\n"
            "[ -e /etc/ssh/ssh_host_ed25519_key ] || "
            "/usr/bin/ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key\n"
            "[ ! -e /etc/runlevels/default/sshd ] || /sbin/rc-update del sshd default\n"
            "[ ! -e /etc/runlevels/default/sshd ]\n"
            "/sbin/rc-service sshd stop\n"
            "/sbin/rc-update add local default\n"
            "[ -e /etc/runlevels/default/local ]\n"
            "exec /bin/sh %s\n") % (READY, " ".join(BASE_PACKAGES), module,
                                    PYTHON, _mount_check(), INSTALL, LOCAL)


def _mount_check():
    # Fixed first-boot fixture only: the trusted launcher must bind the sole
    # seed CD to sr0. Refuse an occupied mount tree rather than stack a mount.
    import shlex
    source = ("import os; "
              "assert os.path.isdir('/mnt') and not os.path.islink('/mnt'); "
              "assert not os.listdir('/mnt'); "
              "rows=open('/proc/self/mountinfo',encoding='ascii').read().splitlines(); "
              "assert rows and all(len(r.split()) >= 6 for r in rows); "
              "assert all(r.split()[4] != '/mnt' and not r.split()[4].startswith('/mnt/') "
              "for r in rows)")
    return shlex.quote(source)


PIDFILE = "/run/initial-sshd.pid"
SSHD_EXE = "/usr/sbin/sshd"

# Fixed, self-contained guest endpoint library (fixture root/process trust
# only), shared verbatim by ENDPOINT_CHECK and SUPERVISOR. pre(): both
# /proc/net/tcp and tcp6 must parse strictly and hold no LISTEN row.
# post(c, pp): c and pp are the EXPLICIT original child pid and its original
# parent (the supervisor) pid, never read from the pidfile. Exactly one LISTEN,
# IPv4 0.0.0.0:2222, none in tcp6; /proc/c/exe is /usr/sbin/sshd, its ppid is
# exactly pp, its start tick is parsed, exactly one of its fds holds the
# listener inode, the private pidfile merely CORROBORATES (must exist, be
# root-owned, not group/other writable, and equal c), and exe, ppid and start
# tick are re-read unchanged. Returns the snapshot (c, pp, start, inode).
# This is only an endpoint snapshot: liveness of the original child comes from
# the supervisor's own Popen.poll(), and no exclusion between observations is
# claimed.
ENDPOINT_LIB = (
    "import os,stat,sys,time\n"
    "M=1<<20\n"
    "PORT=%r\n"
    "PIDF=%r\n"
    "X=%r\n"
    "def rd(p):\n"
    " f=open(p,'rb')\n"
    " try:d=f.read(M+1)\n"
    " finally:f.close()\n"
    " assert 0<len(d)<=M\n"
    " return d.decode('ascii')\n"
    "def tab(p):\n"
    " r=rd(p).split('\\n')\n"
    " assert len(r)<=4098 and r[0].split()[:4]==['sl','local_address',('remote_address' if p.endswith('tcp6') else 'rem_address'),'st']\n"
    " assert r[-1]==''\n"
    " o=[]\n"
    " for x in r[1:-1]:\n"
    "  c=x.split()\n"
    "  assert len(c)>=10 and c[0][-1:]==':' and c[0][:-1].isdigit()\n"
    "  a,q=c[1].split(':')\n"
    "  assert len(a) in (8,32) and len(q)==4 and len(c[3])==2 and c[9].isdigit()\n"
    "  int(a,16);int(q,16);int(c[3],16)\n"
    "  if c[3].upper()=='0A':o.append((a.upper(),q.upper(),c[9]))\n"
    " return o\n"
    "def pre():\n"
    " assert not tab('/proc/net/tcp') and not tab('/proc/net/tcp6')\n"
    "def sf(b):\n"
    " t=rd(b+'stat').rsplit(')',1)[1].split()\n"
    " assert len(t)>=20 and t[1].isdigit() and t[19].isdigit()\n"
    " return t[1],t[19]\n"
    "def post(c,pp):\n"
    " assert type(c) is int and type(pp) is int and c>1 and pp>1 and c!=pp\n"
    " v4=tab('/proc/net/tcp');v6=tab('/proc/net/tcp6')\n"
    " assert not v6 and len(v4)==1\n"
    " assert v4[0][:2]==('00000000',PORT) and v4[0][2]!='0'\n"
    " ino=v4[0][2];b='/proc/'+str(c)+'/'\n"
    " assert os.readlink(b+'exe')==X\n"
    " q=sf(b)\n"
    " assert q[0]==str(pp)\n"
    " n=os.listdir(b+'fd')\n"
    " assert len(n)<=256\n"
    " h=[x for x in n if os.readlink(b+'fd/'+x)=='socket:['+ino+']']\n"
    " assert len(h)==1\n"
    " st=os.lstat(PIDF)\n"
    " assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022\n"
    " assert rd(PIDF)==str(c)+'\\n'\n"
    " assert os.readlink(b+'exe')==X and sf(b)==q\n"
    " return (c,pp,q[1],ino)\n"
) % ("%04X" % PORT, PIDFILE, SSHD_EXE)

# Standalone CLI over the library: "pre", or "post CHILD PARENT" with explicit
# original pids (diagnostic only; cannot observe Popen liveness). Any failure
# prints one fixed line (no proc/credential content) and exits 1.
ENDPOINT_CHECK = ENDPOINT_LIB + (
    "def main(a):\n"
    " if a==['pre']:return pre()\n"
    " assert len(a)==3 and a[0]=='post'\n"
    " for x in a[1:]:assert x.isascii() and x.isdigit() and x[0]!='0' and len(x)<=10\n"
    " post(int(a[1]),int(a[2]))\n"
    "try:\n"
    " main(sys.argv[1:])\n"
    "except BaseException:\n"
    " sys.stderr.write('initial-endpoint-check-failed\\n')\n"
    " sys.exit(1)\n"
)

SSHD_ARGV = [SSHD_EXE, "-D", "-e", "-f", SSHD_CONFIG]
SSHD_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
START_WAIT = 5
MONITOR_INTERVAL = 1

# Fixed guest supervisor (library + this tail), backgrounded by local.d.
# It is the sshd's sole owner and waiter: pre() once, ONE Popen of the fixed
# argv (stdin/stdout/stderr DEVNULL, close_fds, cwd /, fixed env), with the
# Linux parent-death signal (SIGKILL) armed in the child before exec and
# getppid() re-verified so a lost supervisor cannot leave an unowned sshd.
# Readiness only after post(child.pid, own pid) succeeds with poll() None
# before and after, then O_EXCL|O_NOFOLLOW 0600 creation, then an identical
# re-snapshot. It then re-checks the same snapshot every MONITOR_INTERVAL.
# Any failure, signal or child exit: ignore further signals, remove readiness,
# terminate -> bounded wait -> kill -> reap ONLY its own Popen (no process
# groups, no pidfile PID), print one fixed line, exit 1, never restart.
SUPERVISOR = ENDPOINT_LIB + (
    "import signal,subprocess\n"
    "R=%r\n"
    "A=%r\n"
    "E=%r\n"
    "W=%r\n"
    "I=%r\n"
    "class Lost(BaseException):pass\n"
    "def sig(n,f):raise Lost()\n"
    "S=(signal.SIGTERM,signal.SIGINT,signal.SIGHUP)\n"
    "def arm(pp,prctl):\n"
    " signal.pthread_sigmask(signal.SIG_UNBLOCK,S)\n"
    " if prctl(1,9,0,0,0)!=0 or os.getppid()!=pp:os._exit(127)\n"
    "def ready():\n"
    " f=os.open(R,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)\n"
    " try:\n"
    "  st=os.fstat(f)\n"
    "  assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_nlink==1\n"
    "  assert stat.S_IMODE(st.st_mode)==0o600 and st.st_size==0\n"
    "  os.fsync(f)\n"
    " finally:os.close(f)\n"
    "def alive(c,s):\n"
    " assert c.poll() is None\n"
    " assert post(c.pid,s[1])==s\n"
    " assert c.poll() is None\n"
    "def dispose(c):\n"
    " if c.poll() is None:\n"
    "  c.terminate()\n"
    "  try:\n"
    "   c.wait(W)\n"
    "   return\n"
    "  except subprocess.TimeoutExpired:pass\n"
    "  c.kill()\n"
    " c.wait(W)\n"
    "def sup(prctl):\n"
    " pp=os.getpid();c=None\n"
    " for n in S:signal.signal(n,sig)\n"
    " try:\n"
    "  pre()\n"
    "  d=subprocess.DEVNULL\n"
    "  signal.pthread_sigmask(signal.SIG_BLOCK,S)\n"
    "  c=subprocess.Popen(A,stdin=d,stdout=d,stderr=d,close_fds=True,cwd='/',env=E,preexec_fn=lambda:arm(pp,prctl))\n"
    "  signal.pthread_sigmask(signal.SIG_UNBLOCK,S)\n"
    "  t=time.monotonic()+W;s=None\n"
    "  while s is None:\n"
    "   assert c.poll() is None\n"
    "   try:s=post(c.pid,pp)\n"
    "   except Exception:\n"
    "    if time.monotonic()>=t:raise\n"
    "    time.sleep(0.1)\n"
    "  assert c.poll() is None\n"
    "  ready()\n"
    "  alive(c,s)\n"
    "  while True:\n"
    "   time.sleep(I)\n"
    "   alive(c,s)\n"
    " finally:\n"
    "  for n in S:signal.signal(n,signal.SIG_IGN)\n"
    "  signal.pthread_sigmask(signal.SIG_UNBLOCK,S)\n"
    "  try:\n"
    "   try:os.unlink(R)\n"
    "   except FileNotFoundError:pass\n"
    "  finally:\n"
    "   if c is not None:dispose(c)\n"
    "def main():\n"
    " assert len(sys.argv)==1\n"
    " import ctypes\n"
    " prctl=ctypes.CDLL(None,use_errno=True).prctl\n"
    " sup(prctl)\n"
    "if __name__=='__main__':\n"
    " try:main()\n"
    " except BaseException:pass\n"
    " sys.stderr.write('initial-endpoint-supervisor-failed\\n')\n"
    " sys.exit(1)\n"
) % (READY, SSHD_ARGV, SSHD_ENV, START_WAIT, MONITOR_INTERVAL)


def _check(mode):
    import shlex
    return "%s -I -B -c %s %s" % (PYTHON, shlex.quote(ENDPOINT_CHECK), mode)


def _supervise():
    import shlex
    return "%s -I -B -c %s </dev/null &" % (PYTHON, shlex.quote(SUPERVISOR))


LVM_DIR = initial_provision_guest.ENV["LVM_SYSTEM_DIR"]
LVM_CONFIG = initial_provision_guest.CONFIG
if not (LVM_DIR == "/run/drbd-csi/lvm" and type(LVM_CONFIG) is str and LVM_CONFIG
        and LVM_CONFIG.isascii() and LVM_CONFIG.endswith("\n")
        and len(LVM_CONFIG) <= initial_provision_guest.MAX):
    raise _Stop("boot-lvm-config")

# Fixed, self-contained guest helper rendered into the local.d script, with the
# EXACT initial_provision_guest.CONFIG embedded at render time (trusted local
# repo code). /run must be a real root-owned directory; /run/drbd-csi is
# created only if absent, then must be a real root-owned 0700 directory;
# /run/drbd-csi/lvm is created EXCLUSIVELY 0700 and lvm.conf EXCLUSIVELY
# (O_EXCL|O_NOFOLLOW) 0600 with the exact bytes; the file and both directories
# are fsynced. An existing lvm directory or file, a symlink, wrong owner/mode,
# a short write or a sync failure refuses: nothing is adopted, overwritten,
# deleted or retried. /run is tmpfs, so each boot starts fresh. Any failure
# prints one fixed line and exits 1 (readiness stays absent; dispose fixture).
# U is the required owner (root); tests substitute their own uid only.
LVM_HELPER = (
    "import os,stat,sys\n"
    "C=%r\n"
    "U=0\n"
    "def dr(p,m):\n"
    " st=os.lstat(p)\n"
    " assert stat.S_ISDIR(st.st_mode) and st.st_uid==U\n"
    " assert not st.st_mode&0o022\n"
    " assert m is None or stat.S_IMODE(st.st_mode)==m\n"
    "def sy(p):\n"
    " d=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)\n"
    " try:os.fsync(d)\n"
    " finally:os.close(d)\n"
    "def main(r):\n"
    " dr(r+'/run',None)\n"
    " d=r+'/run/drbd-csi'\n"
    " try:os.mkdir(d,0o700)\n"
    " except FileExistsError:pass\n"
    " dr(d,0o700)\n"
    " l=d+'/lvm'\n"
    " os.mkdir(l,0o700)\n"
    " dr(l,0o700)\n"
    " p=l+'/lvm.conf';b=C.encode('ascii')\n"
    " f=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)\n"
    " try:\n"
    "  st=os.fstat(f)\n"
    "  assert stat.S_ISREG(st.st_mode) and st.st_uid==U and st.st_nlink==1\n"
    "  assert stat.S_IMODE(st.st_mode)==0o600 and st.st_size==0\n"
    "  assert os.write(f,b)==len(b)\n"
    "  os.fsync(f)\n"
    " finally:os.close(f)\n"
    " st=os.lstat(p)\n"
    " assert stat.S_ISREG(st.st_mode) and st.st_uid==U and st.st_nlink==1\n"
    " assert stat.S_IMODE(st.st_mode)==0o600 and st.st_size==len(b)\n"
    " sy(l);sy(d)\n"
    "if __name__=='__main__':\n"
    " try:\n"
    "  assert len(sys.argv)==1\n"
    "  main('')\n"
    " except BaseException:\n"
    "  sys.stderr.write('initial-lvm-config-failed\\n')\n"
    "  sys.exit(1)\n"
) % (LVM_CONFIG,)


def _lvm():
    import shlex
    return "%s -I -B -c %s" % (PYTHON, shlex.quote(LVM_HELPER))


def _local(kernel):
    # No module load at boot: DRBD must stay absent for the provision
    # guest's identity/unused gate. Any failure leaves readiness absent; a
    # post-start or partial-config failure requires disposal, never retry.
    # The backgrounded SUPERVISOR alone starts sshd (as its direct child) and
    # alone may create readiness; boot itself finishes. No claim of continuous
    # exclusion between observations or of trusted-controller custody.
    return ("#!/bin/sh\n"
            "set -eu\n"
            "/bin/rm -f %s\n"
            "[ \"$(/bin/uname -r)\" = \"%s\" ]\n"
            "[ ! -e /proc/drbd ]\n"
            "[ ! -e /sys/module/drbd ]\n"
            "cd /\n"
            "/usr/bin/sha256sum -c -s %s\n"
            "%s\n"
            "/usr/sbin/sshd -t -f %s\n"
            "%s\n"
            "%s\n") % (READY, kernel, SUMS, _lvm(), SSHD_CONFIG, _check("pre"),
                       _supervise())


def files(wrapper, key, prereq):
    """Ordered ((path, mode, bytes), ...) of every written file."""
    if not (type(wrapper) is bytes and wrapper):
        raise _Stop("boot-wrapper")
    module, kernel = prerequisite(prereq)
    sshd = SSHD.encode("ascii")
    keys = ('restrict,command="%s" %s\n' % (FORCE, public_key(key))).encode("ascii")
    pinned = ((ENTRY, wrapper), (SSHD_CONFIG, sshd), (KEYS, keys))
    sums = "".join("%s  %s\n" % (hashlib.sha256(d).hexdigest(), p.lstrip("/"))
                   for p, d in pinned).encode("ascii")
    return ((ENTRY, "0500", wrapper), (SSHD_CONFIG, "0400", sshd),
            (KEYS, "0400", keys), (SUMS, "0400", sums),
            (LOCAL, "0500", _local(kernel).encode("ascii")),
            (SETUP, "0500", _setup(module).encode("ascii")))


def render_user(wrapper, key, prereq):
    doc = {"runcmd": RUNCMD, "write_files": [
        {"path": p, "owner": "root:root", "permissions": m, "encoding": "b64",
         "content": base64.b64encode(d).decode("ascii")}
        for p, m, d in files(wrapper, key, prereq)]}
    return HEADER + json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def check_user(data, wrapper, key, prereq):
    """Independently parse read-back user-data; require exact fixed content."""
    want = files(wrapper, key, prereq)
    if not (type(data) is bytes and 0 < len(data) <= USER_MAX and data.startswith(HEADER)):
        raise _Stop("boot-readback")
    try:
        doc = json.loads(data[len(HEADER):].decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise _Stop("boot-readback") from None
    if not (type(doc) is dict and sorted(doc) == ["runcmd", "write_files"]
            and doc["runcmd"] == RUNCMD and type(doc["write_files"]) is list
            and len(doc["write_files"]) == len(want)):
        raise _Stop("boot-readback")
    for got, (path, mode, content) in zip(doc["write_files"], want):
        if not (type(got) is dict and sorted(got) == ["content", "encoding", "owner",
                                                      "path", "permissions"]
                and got["path"] == path and got["permissions"] == mode
                and got["owner"] == "root:root" and got["encoding"] == "b64"
                and type(got["content"]) is str):
            raise _Stop("boot-readback")
        try:
            raw = base64.b64decode(got["content"], validate=True)
        except (binascii.Error, ValueError):
            raise _Stop("boot-readback") from None
        if raw != content:
            raise _Stop("boot-readback")
    sums = dict(reversed(line.split("  ", 1)) for line in
                want[3][2].decode("ascii").splitlines())
    for path, _, content in want[:3]:
        if sums.get(path.lstrip("/")) != hashlib.sha256(content).hexdigest():
            raise _Stop("boot-readback")
    if render_user(wrapper, key, prereq) != data:
        raise _Stop("boot-readback")
    return True


def check_meta(data, run, i, host):
    if data != meta_data(run, i, host):
        raise _Stop("boot-readback")
    doc = json.loads(data.decode("ascii"))
    if doc.get("local-hostname") != host:
        raise _Stop("boot-readback")
    return True
