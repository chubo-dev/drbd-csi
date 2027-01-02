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
disables the stock sshd, enables OpenRC local and execs the fixed local.d
script. That script (also run on every reboot) clears readiness, requires the
exact kernel release and a loadable drbd module, verifies the pinned hashes,
syntax-checks and starts the sole sshd on 2222 (public key only, ForceCommand
the existing wrapper), and only then writes /run/initial-ready (tmpfs, so
never stale across reboot). Any failing step exits before readiness.

The exact Alpine DRBD module package/kernel pairing is NOT decided here: it
must come from an explicit trusted prereq (module, kernel) configuration.
"""

import base64
import binascii
import hashlib
import json
import re
import struct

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
            "/sbin/rc-update del sshd default >/dev/null 2>&1 || :\n"
            "/sbin/rc-service sshd stop >/dev/null 2>&1 || :\n"
            "/sbin/rc-update add local default\n"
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


def _local(kernel):
    return ("#!/bin/sh\n"
            "set -eu\n"
            "/bin/rm -f %s\n"
            "[ \"$(/bin/uname -r)\" = \"%s\" ]\n"
            "/sbin/modprobe drbd\n"
            "cd /\n"
            "/usr/bin/sha256sum -c -s %s\n"
            "/usr/sbin/sshd -t -f %s\n"
            "/usr/sbin/sshd -f %s\n"
            ": > %s\n") % (READY, kernel, SUMS, SSHD_CONFIG, SSHD_CONFIG, READY)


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
