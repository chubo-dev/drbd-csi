#!/bin/ash
# Destructive, single-user QEMU fixture only. See lifecycle.md.
set -eu
set -o pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LVM_SYSTEM_DIR=/run/drbd-csi/lvm
cd /root
[ "$(id -u)" = 0 ]
[ "$(cat /sys/class/dmi/id/sys_vendor)" = QEMU ]
[ "$(hostname)" = "$2" ]
case "$2" in csi[0-9]*) ;; *) exit 1 ;; esac
case "${2#csi}" in *[!0-9]*) exit 1 ;; esac
[ "$(cat /sys/block/vdb/serial)" = "$2" ]
[ "$(cat /sys/block/vdb/size)" = 4194304 ]
[ -b /dev/vdb ]
[ ! -L /dev/vdb ]
[ -x ./guest_inventory ]
[ -s "$LVM_SYSTEM_DIR/lvm.conf" ]
[ "$(pvs --noheadings -o pv_name,vg_name --separator : | tr -d ' ')" = /dev/vdb:csilab ]
boot=$(cat /proc/sys/kernel/random/boot_id)
lv=/dev/csilab/trial
tag=drbdcsi.00000000000000000000000000000007.0000000000000000000000000000002a

# The lab runner applies effects. The driver re-reads both reports on every call.
expect() {
    decision=$(./guest_inventory "$vg" "$pool" "$1" "$2")
    [ "$decision" = "$3" ] || { echo "unexpected decision: $decision" >&2; exit 1; }
    printf '%s -> %s\n' "$1" "${decision%% *}"
}
check_trial() {
    [ "$(lvs --noheadings -o lv_uuid csilab/trial | tr -d ' ')" = "$uuid" ]
    expected_dm="LVM-$(printf '%s%s' "$vg" "$uuid" | tr -d '-')"
    [ "$(dmsetup info -c --noheadings -o uuid "$lv" | tr -d ' ')" = "$expected_dm" ]
    [ "$(blockdev --getsize64 "$lv")" = 134217728 ]
    [ "$(readlink -f "$lv")" = "$(readlink -f /dev/mapper/csilab-trial)" ]
    [ "$(dmsetup info -c --noheadings -o open "$lv" | tr -d ' ')" = 0 ]
}

case "$1" in
create)
    mkdir lifecycle
    [ "$(lvs --noheadings -o lv_name csilab | tr -d ' ')" = pool ]
    lvs --noheadings -o vg_uuid,lv_uuid csilab/pool > lifecycle/identity
    read -r vg pool < lifecycle/identity
    printf '%s\n' "$boot" > lifecycle/boot
    expect delete - 'Refuse Unbound'
    expect create - Create
    # Geometry assumed by apply-create: 4 MiB extents, 64 KiB chunks, pool only.
    [ "$(vgs --noheadings --units b --nosuffix -o vg_extent_size csilab | tr -d ' ')" = 4194304 ]
    [ "$(lvs --noheadings --units b --nosuffix -o chunk_size csilab/pool | tr -d ' ')" = 65536 ]
    [ "$(lvs --noheadings -o lv_name csilab | tr -d ' ')" = pool ]
    [ ! -e lifecycle/oracle ]
    # Adverse check: a wrong hostname must be refused before any mutation.
    if ./guest_inventory apply-create "$vg" "$pool" "${2}0" >/dev/null 2>&1; then exit 1; fi
    [ "$(lvs --noheadings -o lv_name csilab | tr -d ' ')" = pool ]
    # The only Rust effect: one fixed tagged lvcreate after admit and check_create.
    result=$(./guest_inventory apply-create "$vg" "$pool" "$2")
    [ "$result" = Created ]
    [ "$(lvs --noheadings -o lv_tags csilab/trial | tr -d ' ')" = "$tag" ]
    # Test oracle only. Deliberately leave the simulated store unbound.
    lvs --noheadings -o lv_uuid csilab/trial > lifecycle/oracle
    read -r uuid < lifecycle/oracle
    check_trial
    expect create - "Record $uuid"
    sync
    echo 'Reboot the guest before recover.'
    ;;
recover)
    read -r previous < lifecycle/boot
    [ -n "$previous" ] && [ -n "$boot" ] || exit 1
    [ "$boot" != "$previous" ]
    read -r vg pool < lifecycle/identity
    read -r uuid < lifecycle/oracle
    check_trial
    expect create - "Record $uuid"
    expect create "$uuid" Present
    expect create "$uuid" Present
    # Fresh fixture only. Never format twice, even if a later assertion fails.
    signatures=$(wipefs -n --noheadings --output TYPE "$lv")
    [ -z "$signatures" ]
    mkdir lifecycle/mnt
    mkfs.ext4 -q "$lv"
    mount "$lv" lifecycle/mnt
    printf 'drbd-csi guest lifecycle\n' > lifecycle/mnt/record
    sha256sum lifecycle/mnt/record > lifecycle/expected
    sync
    expect delete "$uuid" 'Refuse Foreign'
    umount lifecycle/mnt
    mount -o ro "$lv" lifecycle/mnt
    sha256sum -c lifecycle/expected
    umount lifecycle/mnt
    check_trial
    # The observer prints Delete only after real alias, sysfs, holder,
    # mountinfo and dmsetup open-count evidence. Require that exact decision.
    expect delete "$uuid" "Delete $uuid"
    lvremove --yes --select "vg_uuid=$vg && lv_uuid=$uuid"
    expect delete "$uuid" Deleted
    expect create "$uuid" 'Refuse BoundMissing'
    [ "$(lvs --noheadings -o lv_name csilab | tr -d ' ')" = pool ]
    # Same name, same size, no ownership tag. Keep the decoy until VM disposal.
    lvcreate --thinpool csilab/pool --virtualsize 128M --name trial
    expect create - 'Refuse Foreign'
    expect delete "$uuid" 'Refuse Foreign'
    echo 'PASS'
    ;;
*) exit 1 ;;
esac
