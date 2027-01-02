# Three-guest replication baseline

Run only on disposable guests with no host block devices attached. This is a
manual experiment using DRBD utilities, separate from the driver. The supplied
[probe](probe.sh) is read-only. The steps after the probe write to guest disks.

## Fixture

Use an empty private directory per run. Start one guest first. After validating
the module, repeat with two more guests. The reference run used QEMU 9.1.0,
Intel macOS, HVF, two vCPUs and 1280 MiB RAM per guest. Use a fresh overlay
over the [Alpine 3.24.1 x86_64 BIOS cloud-init image](https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2).
Verify the adjacent SHA-512 checksum before booting. Keep keys, seed ISOs,
logs and overlays outside the repository.

Prepare a NoCloud seed per node with hostname drbd1, drbd2 or drbd3, a unique
instance ID and an ephemeral SSH public key for management. Disable password
login. Use eth0 for management. Run `python3 hub.py` on the host for the
private eth1 network. It binds only loopback and exits after one hour. Reserve
ports 32101–32103, 32201–32203 and 32301–32303. Do not share a hub across runs.

Example from a fresh fixture directory, with the verified image as
`base.qcow2` and seeds as `seed1.iso` through `seed3.iso`. Run each VM in a
separate terminal. Set n to the guest number and use a distinct MAC per NIC.

```sh
set -eu
n=1
test ! -e vm$n.qcow2 && test ! -e disk$n.qcow2 || exit 1
qemu-img create -f qcow2 -F qcow2 -b base.qcow2 vm$n.qcow2 5G
qemu-img create -f qcow2 disk$n.qcow2 2G
qemu-system-x86_64 -machine pc,accel=hvf -cpu host -smp 2 -m 1280 \
  -drive file=vm$n.qcow2,if=none,id=os,format=qcow2 \
  -device virtio-blk-pci,drive=os,bootindex=1 \
  -drive file=disk$n.qcow2,if=none,id=data,format=qcow2 \
  -device virtio-blk-pci,drive=data,serial=labdisk$n -cdrom seed$n.iso \
  -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:3210$n-:22 \
  -device virtio-net-pci,romfile=,netdev=mgmt,mac=52:54:00:00:01:0$n \
  -netdev socket,id=drbd,udp=127.0.0.1:3220$n,localaddr=127.0.0.1:3230$n \
  -device virtio-net-pci,romfile=,netdev=drbd,mac=52:54:00:00:02:0$n
```

In each guest enable the matching main and community APK repositories and
install linux-virt, drbd9-virt, drbd-utils, lvm2, lvm2-extra, device-mapper,
thin-provisioning-tools, iproute2, coreutils and python3. Reboot after kernel
updates. Check that the DRBD version resolves to 9 before loading anything.
On this Alpine image we needed `override drbd * extra` in a guest-only
`/etc/depmod.d/lab.conf` followed by `depmod -a`. If an unexpected module
is loaded, stop and rebuild that guest. This is a lab workaround.

```sh
set -eu
case "$(hostname)" in drbd1) n=1;; drbd2) n=2;; drbd3) n=3;; *) exit 1;; esac
ip link set eth1 up
ip addr replace 10.99.0.1$n/24 dev eth1
modinfo -F version drbd | grep '^9[.]'
modprobe drbd usermode_helper=disabled
modprobe drbd_transport_tcp
modprobe dm_thin_pool
sh probe.sh
```

## Configure and verify

1. Copy [lab0.res](lab0.res) to /run/lab0.res on each guest. Verify with
   `drbdadm -c /run/lab0.res dump lab0`. Use that same configuration for all
   drbdadm operations.
2. On drbd1 and drbd2 only, verify the unused 2 GiB virtio disk has serial
   labdisk1 or labdisk2 matching its hostname, no partitions, signatures,
   holders or mounts, and no existing VG. Stop on any uncertainty. On that
   disk create VG drbdlab, thin pool pool of 768 MiB and thin LV lab0 of
   128 MiB. Run `drbdadm -c /run/lab0.res create-md lab0` once there.
   Record `lvs -o lv_name,lv_size,data_percent,metadata_percent`.
3. Bring up lab0 on all three nodes. Check `drbdsetup status --verbose lab0`
   for three connected Secondaries with two new Inconsistent disks and a
   Diskless witness. Only for this verified blank fixture, initialize the
   first sync on drbd1 with `drbdadm -c /run/lab0.res primary --force lab0`.
   Never use force on existing data or during failover. Wait for Established
   and both disks UpToDate. Repeat the LVM report.
4. Write a 4 KiB test record on the Primary. Save the direct read hash on
   the host. A normal promotion on drbd2 should fail. Demote drbd1, promote
   drbd2 normally and compare the direct read. Use the same offset every time.

```sh
# Only inside this blank fixture, with no filesystem on minor 100.
set -eo pipefail
printf '%s' first-ack | dd of=/dev/drbd100 bs=4096 conv=sync,fsync
dd if=/dev/drbd100 bs=4096 count=1 iflag=direct | sha256sum
```

5. On drbd1 take eth1 down. Wait for drbd2 to show drbd1 disconnected
   and the witness connected. Check quorum before writing a new record.
   Then take eth1 down on the witness. Wait for both connections to drop.
   Record what the kernel reports and test a different write. Never promote
   on a disconnected peer.
6. Restore eth1 on the witness and drbd1. Wait for full resync, demote
   drbd2, promote drbd1 and verify the last acknowledged record. With all
   peers healthy, take down eth1 on drbd1 alone. After quorum loss, test
   a direct write with `oflag=direct`. Expect an I/O error. Reconnect,
   wait for resync and compare the last good record on each disk through
   another clean handoff.
7. Demote the writer and run `drbdadm -c /run/lab0.res down lab0` on
   each guest. Confirm empty status, power off all three and stop the hub.
   Retain the fixture for inspection or discard only its own disposable
   images after confirming all processes exited. No host PV or VG cleanup
   is needed.

See the [measured baseline](baseline.md) for the observed failure sequences.

For a real thin LV create, reboot, mount and delete test using the Rust
observer, see the [single-guest lifecycle](lifecycle.md).

## Native DRBD family discovery

After loading the intended module, run the Linux Rust example inside the
guest. Build with the pinned Rust toolchain from the repository root.

```sh
cargo build --locked --release -p drbd-csi --example drbd_discover
./target/release/examples/drbd_discover
```

For cross builds, add the Linux target and copy the matching executable to
the guest. The example queries the Generic Netlink controller for both
`drbd` and `drbd2`. It prints the family ID, version, header length, maximum
attribute and pairs of command ID and flags. No DRBD operations are sent.
Linux can try to autoload a missing family during lookup. Use a disposable
guest with the intended module already loaded.

An explicit absence is a successful observation. Reject a missing required
family or unsupported interface before attempting control. A query failure
returns a nonzero exit status. Discard all results on failure. Never assume
family IDs survive a module reload. See the [Linux controller
specification](https://docs.kernel.org/networking/netlink_spec/nlctrl.html).

### Compare the advertised operations

Run `./target/release/examples/drbd_discover --check-934` to require the
controller profile seen on Alpine 3.24.1, Linux 6.18.68-0-virt with DRBD
9.3.4 and the usermode helper disabled. The check requires `drbd` version
2, an 8-byte header, family max attribute 0, the exact 38 operations and
their flags, exactly one usable `events` multicast group on `drbd`, and an
absent `drbd2`. A missing, extra, renamed or malformed group fails the
check even when the operations match. Query errors and differences exit
nonzero. The dynamic family and group IDs and operation order can vary.
Plain discovery output is not filtered by this check.

Every 9.3.4 lookup before a dump or command uses this same check. Resource,
state and lineage dumps pin the (family ID, `events` group ID) pair and
recheck both before the first state dump and after every dump; any change,
including a group-only rotation under the same family ID, discards the
whole result even if a later lookup matches again. Only the family ID is
sent. A module reload that reuses both IDs cannot be detected, and the
checks remain non-atomic observations that authorize nothing.

[DRBD 9.3.4](https://github.com/LINBIT/drbd/tree/e59b287b199f7224468af85b68a10e83c68213f5/drbd)
pins [the command numbers](https://github.com/LINBIT/drbd-headers/blob/778d527bdb01eb2d4fe86aea143b73c3294f119b/uapi/linux/drbd_genl.h#L405-L446)
and [the operation table](https://github.com/LINBIT/drbd-headers/blob/778d527bdb01eb2d4fe86aea143b73c3294f119b/linux/drbd_nl_gen.c#L377-L630).
Commands 30–33, 38 and 50 advertise dump support (4). The remaining
commands advertise admin permission, a do handler and a policy (11).
The family uses per-operation policies. Its zero maximum does not imply
empty payloads.

A match only describes this controller observation. Different builds can
advertise the same operations. The check neither verifies payloads nor
sends DRBD commands. Never use a previous match to authorize a request.

### Dump resource names (lab only)

Run `./target/release/examples/drbd_discover --resources-934` only in the
isolated DRBD 9.3.4 guest, with the module already loaded and no resource
being created or deleted. Family lookups may trigger kernel module autoload.
It looks up both families and requires the profile above immediately before
sending, then sends one `DRBD_ADM_GET_RESOURCES` (30) dump request. The
request uses version 2, the 8-byte DRBD header with minor `u32::MAX` and
flags 0, and no attributes. It then repeats the lookup and requires the same
`drbd` ID. Family IDs are never cached.

Each reply row must be `NLM_F_MULTI`, command 30, version 2, minor
`u32::MAX` and return code 101 (`NO_ERROR`), as built by
[drbd_nl.c:6787-6844](https://github.com/LINBIT/drbd/blob/e59b287b199f7224468af85b68a10e83c68213f5/drbd/drbd_nl.c#L6787-L6844).
A row needs an unflagged `cfg_context` (2) containing only a NUL-terminated
resource name (2), plus nested (`0x8000`) attributes 4, 15 and 19. Their
framing is checked and their content ignored. Names must be unique, at most
127 bytes of ASCII letters, digits, `-`, `_` or `.`, and must not start with
`-` or `.`. The dump must end with `NLMSG_DONE`, flagged `NLM_F_MULTI`, with
status 0. Errors, a different sender, sequence, port or flags (including
`NLM_F_DUMP_INTR`), truncation, receive overrun, duplicates, more than 256
datagrams, 1024 resources or a dump result arriving after the 5-second
deadline fail the probe. A blocking receive can overrun the deadline.
Controller lookups have separate timeouts. Names are printed one
per line only after the whole dump succeeds.

The output is never authoritative. The kernel walks resources with a cursor
between datagrams. Deleting a resource during the dump can silently skip
entries or end the walk early without an interrupt flag. The before and after
profile checks cannot detect that, or a reload that keeps the same ID. Never
use this listing to authorize a change.

`--state-934` and `--watch-934` print each device's `backing` classification
and never a path, metadata index or raw attribute. `NoBacking` means no nested
`disk_conf` (`0x8003`) and an empty `device_info` backing path, whatever the
disk state. `TrialFlexInternal` means the `disk_conf` backing (1) and metadata
(2) paths and the `device_info` path are all exactly `/dev/csilab/trial`, with
signed metadata index (3) -3. Everything else that parses is `Other`. The
`disk_conf` fields must be plain, unique, known and of the pinned 9.3.4 width;
one empty type-0 pad is allowed only immediately before field 4. Anything
malformed aborts the dump. A match is an observation and never authorizes an
attach. The diskless lifecycle requires `NoBacking` at every device stage.
