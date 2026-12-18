# Thin volume lifecycle in one isolated QEMU guest

This destructive test uses the driver's real pool poll, VG inventory and
retry decisions. A guest shell applies the LVM and filesystem changes.
The Rust example simulates a single writer, settled effects, a reservation,
clear user evidence and an intent store. The mounted refusal comes from
LVM's open flag. The independent user and mount checks are simulated.
Each invocation starts a new process with a fixed test
replica key. This does not exercise production fencing, durable CAS, DRBD
attachment, admission, CSI, or a crash during an LVM command.

## Reproduce

1. Build the observer from the repository root with the pinned Rust
   toolchain and a Linux linker. For example, on x86-64 Linux with the
   musl target installed, run the following command.

   ```sh
   cargo build --locked --release --target x86_64-unknown-linux-musl -p drbd-csi --example guest_inventory
   ```

2. Follow the [fixture instructions](README.md) for a single new Alpine
   guest, with no host storage or network peers. Use a unique hostname
   consisting of `csi` followed by digits and set the fresh 2 GiB virtio
   disk serial to the same value. Use a private loopback management port.
   Install lvm2, lvm2-extra, device-mapper, thin-provisioning-tools,
   util-linux, coreutils and e2fsprogs. Put the compiled example from
   `target/x86_64-unknown-linux-musl/release/examples/guest_inventory`
   and [lifecycle.sh](lifecycle.sh) in the guest's private `/root`.
   Alpine ships `/sbin/lvs`. Provide the driver's trusted `/usr/sbin/lvs`
   path with a symlink to it inside this guest if absent.
3. In the guest verify the unique hostname and serial, that the second disk
   is `/dev/vdb` with 4,194,304 sectors, and that it has no partitions,
   holders, signatures or mounts. Require no existing VG. Stop on any
   uncertainty. Run as root inside this guest only. Use this setup on
   **both** boots before executing commands below.

   ```sh
   set -eu
   umask 077
   export LC_ALL=C LVM_SYSTEM_DIR=/run/drbd-csi/lvm
   modprobe dm_thin_pool
   mkdir -p "$LVM_SYSTEM_DIR"
   cat >"$LVM_SYSTEM_DIR/lvm.conf" <<'CONF'
   devices {
       use_devicesfile = 0
       filter = [ "a|^/dev/vdb$|", "r|.*|" ]
       global_filter = [ "a|^/dev/vdb$|", "r|.*|" ]
   }
   activation {
       monitoring = 0
   }
   CONF
   ```

4. On the first boot only, set `serial` to the expected unique disk
   serial. Provision the blank fixture and simulate an unrecorded create.

   ```sh
   test "$(id -u)" = 0
   test "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU
   test "$(hostname)" = "$serial"
   test "$(cat /sys/block/vdb/serial)" = "$serial"
   test -b /dev/vdb
   test ! -L /dev/vdb
   test "$(cat /sys/block/vdb/size)" = 4194304
   test "$(lsblk -nro NAME /dev/vdb)" = vdb
   holders=$(ls -A /sys/block/vdb/holders)
   mounts=$(lsblk -dnro MOUNTPOINTS /dev/vdb)
   signatures=$(wipefs -n --noheadings --output TYPE /dev/vdb)
   existing=$(vgs --noheadings -o vg_name)
   test -z "$holders$mounts$signatures$existing"
   vgcreate csilab /dev/vdb
   lvcreate --type thin-pool -L 768M --chunksize 64K -n pool csilab
   ash /root/lifecycle.sh create "$serial"
   reboot
   ```

5. Repeat the runtime setup from step 3 and set `serial` again. Use the
   same guest and disks. The saved UUID serves as a test oracle only.

   ```sh
   vgchange -ay csilab
   ash /root/lifecycle.sh recover "$serial"
   vgchange -an csilab
   dmsetup ls
   poweroff
   ```

Expect `PASS` and no remaining mappings. The untagged replacement stays
on the disposable disk to prove it survived the refusal. On failure,
stop the guest and start with new disks. Never reuse the fixture for a
second format. Verify QEMU exited before discarding the private run files.

## Observed on 2026-12-18

Alpine 3.24.1 x86-64, kernel 6.18.35-0-virt, LVM 2.03.35, Intel HVF.
The first real report contained an empty top-level command log. Both
readers now accept that shape and reject nonempty or malformed logs.
On a fresh run, an incorrect serial, a same-boot recovery and a wrong
pool UUID all failed. After reboot, the decision was to record the
original 128 MiB LV. Both bound retries reported it present. A mounted
delete was refused. The ext4 record passed SHA-256 verification after
read-only remount. UUID-selected removal succeeded, another delete
reported absence, and the old binding could not recreate the missing LV.
An untagged same-name replacement survived both attempted operations.
The VG was deactivated, no device mappings remained and QEMU exited.
