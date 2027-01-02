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
exclusive create, never adopted or overwritten), syntax-checks sshd, requires no TCP LISTEN in /proc/net/tcp or tcp6, starts
the sole sshd on 2222 (public key only, ForceCommand the existing wrapper),
requires the sole listener be IPv4 0.0.0.0:2222 held by the pidfile sshd,
and only then writes /run/initial-ready (tmpfs, so never stale across
reboot). Any failing step exits before readiness; a post-start failure
requires disposal, never retry. No continuous exclusion is claimed.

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

# Fixed, self-contained guest helper rendered into the local.d script (fixture
# root/process trust only). "pre": both /proc/net/tcp and tcp6 must parse
# strictly and hold no LISTEN row. "post": exactly one LISTEN, IPv4
# 0.0.0.0:2222, none in tcp6, and its socket inode is held by the live process
# named by the private pidfile, whose exe is /usr/sbin/sshd, ppid 1, started
# no later than the pidfile time tolerance. This is only an endpoint snapshot;
# it does not prove original-process custody or exclude rapid PID reuse. Any failure
# prints one fixed line (no proc/credential content) and exits 1.
ENDPOINT_CHECK = (
    "import os,stat,sys,time\n"
    "M=1<<20\n"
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
    "def main(m):\n"
    " v4=tab('/proc/net/tcp');v6=tab('/proc/net/tcp6')\n"
    " if m=='pre':\n"
    "  assert not v4 and not v6\n"
    "  return\n"
    " assert m=='post' and not v6 and len(v4)==1\n"
    " assert v4[0][:2]==('00000000','%04X') and v4[0][2]!='0'\n"
    " ino=v4[0][2];p='%s'\n"
    " for _ in range(50):\n"
    "  if os.path.lexists(p):break\n"
    "  time.sleep(0.1)\n"
    " st=os.lstat(p)\n"
    " assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o022\n"
    " s=rd(p)\n"
    " assert len(s)<=12 and s[-1:]=='\\n' and s[:-1].isdigit() and s[0]!='0'\n"
    " b='/proc/%%d/'%%int(s)\n"
    " assert os.readlink(b+'exe')=='%s'\n"
    " t=rd(b+'stat').rsplit(')',1)[1].split()\n"
    " assert len(t)>=20 and t[1]=='1' and t[19].isdigit()\n"
    " bt=[l.split() for l in rd('/proc/stat').split('\\n') if l.startswith('btime ')]\n"
    " assert len(bt)==1 and len(bt[0])==2 and bt[0][1].isdigit()\n"
    " start=int(bt[0][1])+int(t[19])/os.sysconf('SC_CLK_TCK')\n"
    " assert start<=st.st_mtime+2\n"
    " n=os.listdir(b+'fd')\n"
    " assert len(n)<=256\n"
    " h=[x for x in n if os.readlink(b+'fd/'+x)=='socket:['+ino+']']\n"
    " assert len(h)==1\n"
    "try:\n"
    " assert len(sys.argv)==2\n"
    " main(sys.argv[1])\n"
    "except BaseException:\n"
    " sys.stderr.write('initial-endpoint-check-failed\\n')\n"
    " sys.exit(1)\n"
) % (PORT, PIDFILE, SSHD_EXE)


def _check(mode):
    import shlex
    return "%s -I -B -c %s %s" % (PYTHON, shlex.quote(ENDPOINT_CHECK), mode)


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
    # No claim of continuous exclusion or original sshd-process proof.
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
            "/usr/sbin/sshd -f %s\n"
            "%s\n"
            ": > %s\n") % (READY, kernel, SUMS, _lvm(), SSHD_CONFIG, _check("pre"),
                           SSHD_CONFIG, _check("post"), READY)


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
