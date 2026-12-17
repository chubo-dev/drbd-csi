#!/bin/sh
# Read-only readiness probe for an Alpine 3.24 virt x86_64 lab guest.
# It never loads modules, writes devices or changes LVM. Run it as root.
# Each check prints key=value evidence. Any missing item or failed query
# prints a missing= line and the probe exits 1. Usage errors exit 2.

set -u
LC_ALL=C
export LC_ALL
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

[ $# -eq 0 ] || { echo "usage: probe.sh" >&2; exit 2; }

missing=0
kv() { printf '%s=%s\n' "$1" "$2"; }
miss() { kv missing "$1"; missing=$((missing + 1)); }
have() { command -v "$1" >/dev/null 2>&1; }

os_id=$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -d '"')
os_ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | tr -d '"')
kv os "${os_id:-unknown} ${os_ver:-unknown}"
kv kernel "$(uname -r) $(uname -m)"

# DRBD kernel module, major version 9 only.
if line=$(head -n 1 /proc/drbd 2>/dev/null) && [ -n "$line" ]; then
	kv drbd_proc "$line"
	case "$line" in
	"version: 9."*) ;;
	*) miss drbd_major_9 ;;
	esac
else
	miss drbd_proc
fi

if [ -d /sys/module/drbd_transport_tcp ]; then
	kv drbd_transport_tcp loaded
else
	miss drbd_transport_tcp
fi

if helper=$(cat /sys/module/drbd/parameters/usermode_helper 2>/dev/null); then
	kv drbd_usermode_helper "$helper"
	[ "$helper" = disabled ] || miss drbd_usermode_helper_disabled
else
	miss drbd_usermode_helper_param
fi

# Generic Netlink family advertised by the loaded module.
# Alpine genl can crash when decoding the command policy. Query names directly.
if families=$(python3 - <<'PYTHON'
import errno
import socket
import struct

# NETLINK_GENERIC, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_NAME
with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 16) as sock:
    sock.settimeout(3)
    for seq, name in enumerate((b"drbd", b"drbd2"), 1):
        attr = struct.pack("=HH", 5 + len(name), 2) + name + bytes(1)
        body = struct.pack("=BBH", 3, 1, 0) + attr + bytes(-len(attr) % 4)
        header = struct.pack("=IHHII", 16 + len(body), 16, 1, seq, 0)
        sock.sendto(header + body, (0, 0))
        data, sender = sock.recvfrom(65536)
        size, kind, _, reply, _ = struct.unpack_from("=IHHII", data)
        if sender[0] or reply != seq or not 20 <= size <= len(data):
            raise ValueError("invalid controller reply")
        if kind == 2:
            code, = struct.unpack_from("=i", data, 16)
            if code == -errno.ENOENT:
                continue
            raise OSError(-code, "GETFAMILY failed")
        if kind != 16 or data[16] != 1:
            raise ValueError("unexpected controller message")
        print(name.decode())
PYTHON
) && [ -n "$families" ]; then
    kv genl_drbd_family "$(printf '%s' "$families" | tr '\n' ' ')"
else
    miss genl_drbd_family
fi

# DRBD userspace tools.
for tool in drbdadm drbdsetup drbdmeta; do
	have "$tool" || miss "$tool"
done
if have drbdadm; then
	if ver=$(drbdadm --version 2>/dev/null); then
		printf '%s\n' "$ver" | sed -n 's/^\(DRBD[A-Z_]*VERSION\)=\(.*\)$/drbdadm_\1=\2/p'
	else
		miss drbdadm_version_query
	fi
fi

# LVM and the device-mapper thin-pool target.
if have lvm; then
	if ver=$(lvm version 2>/dev/null); then
		printf '%s\n' "$ver" | sed -n 's/^ *LVM version: *\(.*\)$/lvm_version=\1/p'
	else
		miss lvm_version_query
	fi
else
	miss lvm
fi

if ! have dmsetup; then
	miss dmsetup
elif targets=$(dmsetup targets 2>/dev/null); then
	thin=$(printf '%s\n' "$targets" | awk '$1 == "thin-pool" { print $2 }')
	if [ -n "$thin" ]; then
		kv dm_thin_pool_target "$thin"
	else
		miss dm_thin_pool_target
	fi
else
	miss dmsetup_targets_query
fi

if [ "$missing" -eq 0 ]; then
	kv ready yes
	exit 0
fi
kv ready no
exit 1
