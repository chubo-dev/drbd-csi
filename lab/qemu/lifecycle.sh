#!/bin/ash
# Destructive, single-user QEMU fixture only. See lifecycle.md.
set -eu
set -o pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LVM_SYSTEM_DIR=/run/drbd-csi/lvm
cd /root
host=$2
case "$host" in csi[0-9]*) ;; *) exit 1 ;; esac
case "${host#csi}" in *[!0-9]*) exit 1 ;; esac

# BEGIN read-only guards
# Definitions only: test_lifecycle.py extracts this block into a mock shell.
# Every observation is a standalone assignment so set -e and pipefail abort
# on a failed command even after matching stdout. Never call these from an
# if, while, !, && or || context, and never inline a command inside [ ].
nl='
'
# One line only: a sentinel preserves trailing extra rows, and only the
# single final newline is removed before the exact comparison.
require_output() {
    expected=$1
    shift
    output=$("$@" && printf .)
    output=${output%.}
    output=${output%"$nl"}
    [ -n "$output" ]
    [ "$output" = "$expected" ]
}
# An empty report: no output or exactly one empty line, nothing else.
require_empty() {
    output=$("$@" && printf .)
    output=${output%.}
    case "$output" in ''|"$nl") ;; *) false ;; esac
}
vdb_node() {
    [ -b /dev/vdb ]
    [ ! -L /dev/vdb ]
}
# Exactly one row /dev/vdb:csilab. Only leading and trailing space padding
# is removed; interior spaces, tabs and extra rows are refused.
pv_row() {
    # A sentinel preserves trailing blank rows across command substitution.
    row=$(pvs --noheadings -o pv_name,vg_name --separator : && printf .)
    row=${row%.}
    row=${row%"$nl"}
    [ -n "$row" ]
    case "$row" in *"$nl"*) false ;; esac
    row=${row#"${row%%[! ]*}"}
    row=${row%"${row##*[! ]}"}
    [ "$row" = /dev/vdb:csilab ]
}
# Shared read-only identity of this guest and its fixture disk.
device_identity() {
    require_output 0 id -u
    require_output QEMU cat /sys/class/dmi/id/sys_vendor
    require_output "$host" hostname
    require_output "$host" cat /sys/block/vdb/serial
    require_output 253:16 cat /sys/block/vdb/dev
    require_output 4194304 cat /sys/block/vdb/size
    vdb_node
}
guest_identity() {
    device_identity
    pv_row
}
# Preflight before provisioning: the identified disk is blank, unused and
# unpartitioned, no PV, VG or lifecycle state exists (even a dangling
# link), and the trusted step 3 setup and the inventory binary are present.
blank_device() {
    device_identity
    require_output 253:16 lsblk -dnro MAJ:MIN /dev/vdb
    require_output vdb lsblk -nro NAME /dev/vdb
    require_empty ls -A /sys/block/vdb/holders
    require_empty lsblk -nro MOUNTPOINTS /dev/vdb
    require_empty wipefs -n --noheadings --output TYPE /dev/vdb
    require_empty pvs --noheadings -o pv_name
    require_empty vgs --noheadings -o vg_name
    [ ! -e lifecycle ]
    [ ! -L lifecycle ]
    [ -x ./guest_inventory ]
    [ -s "$LVM_SYSTEM_DIR/lvm.conf" ]
}
# The marker is exactly the prefix followed by the intent file bytes,
# including its newline. A failed read fails the pipeline.
marker_matches() {
    [ -n "$uuid" ]
    [ -f lifecycle/intent ]
    [ ! -L lifecycle/intent ]
    [ -s lifecycle/intent ]
    [ -f lifecycle/delete-attempt ]
    [ ! -L lifecycle/delete-attempt ]
    { printf 'drbd-csi-delete v1 lv=%s ' "$uuid"; cat lifecycle/intent; } |
        cmp -s - lifecycle/delete-attempt
}
# Caller-retained create history for recover, kept outside the guest across
# the reboot: exactly "recover HOST VG_UUID POOL_UUID CREATE_BOOT LV_UUID".
# Sets rvg rpool rboot rlv from the literal arguments only, then requires
# them to equal the saved identity, boot and oracle and the current boot to
# differ. Never prints values. A full identical rollback still passes.
retained_history() {
    [ "$#" -eq 6 ]
    [ "$1" = recover ]
    rvg=$3
    rpool=$4
    rboot=$5
    rlv=$6
    for r in "$rvg" "$rpool" "$rlv"; do
        case "$r" in
        *[!A-Za-z0-9-]*|*-*-*-*-*-*-*-*) exit 1 ;;
        ??????-????-????-????-????-????-??????) ;;
        *) exit 1 ;;
        esac
    done
    for r in "$rboot" "$boot"; do
        case "$r" in
        *[!0-9a-f-]*|*-*-*-*-*-*) exit 1 ;;
        ????????-????-????-????-????????????) ;;
        *) exit 1 ;;
        esac
    done
    [ "$rvg" != "$rpool" ]
    [ "$rlv" != "$rvg" ]
    [ "$rlv" != "$rpool" ]
    read -r saved_vg saved_pool saved_extra < lifecycle/identity
    [ -z "$saved_extra" ]
    [ "$saved_vg" = "$rvg" ]
    [ "$saved_pool" = "$rpool" ]
    read -r saved_boot < lifecycle/boot
    [ "$saved_boot" = "$rboot" ]
    read -r saved_lv < lifecycle/oracle
    [ "$saved_lv" = "$rlv" ]
    [ -n "$boot" ]
    [ "$boot" != "$rboot" ]
}
# END read-only guards

# Fresh disposable guest only, first boot, never retried: any failure here
# means the guest and its disks are discarded. Each effect runs only after
# its gate, then falls through to the matching create action.
case "$1" in
provision)
    blank_device
    require_output "blank-v1 $host 2147483648" ./guest_inventory check-blank "$host"
    blank_device
    vgcreate csilab /dev/vdb
    guest_identity
    lvcreate --type thin-pool -L 768M --poolmetadatasize 8M --chunksize 64K -n pool csilab
    set -- create "$host"
    ;;
provision-pressure)
    blank_device
    require_output "blank-v1 $host 2147483648" ./guest_inventory check-blank "$host"
    blank_device
    vgcreate csilab /dev/vdb
    guest_identity
    lvcreate --type thin-pool -L 160M --poolmetadatasize 4M --chunksize 64K -n pool csilab
    set -- create-pressure "$host"
    ;;
esac

guest_identity
[ -x ./guest_inventory ]
[ -s "$LVM_SYSTEM_DIR/lvm.conf" ]
boot=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$boot" ]
lv=/dev/csilab/trial
tag=drbdcsi.00000000000000000000000000000007.0000000000000000000000000000002a

# The lab runner applies effects. The driver re-reads both reports on every call.
expect() {
    decision=$(./guest_inventory "$vg" "$pool" "$1" "$2")
    [ "$decision" = "$3" ] || { echo "unexpected decision: $decision" >&2; exit 1; }
    printf '%s -> %s\n' "$1" "${decision%% *}"
}
# Sets found to the current csilab/trial UUID; fails if lvs fails.
trial_uuid() {
    found=$(lvs --noheadings -o lv_uuid csilab/trial | tr -d ' ')
    case "$found" in ''|*[!a-zA-Z0-9-]*) exit 1 ;; esac
}
# Every captured output is a standalone assignment so set -e and pipefail
# abort on a failed command, then is required nonempty before comparison.
# Never call these helpers from an if, && or || context.
check_trial() {
    got=$(lvs --noheadings -o lv_uuid csilab/trial | tr -d ' ')
    [ -n "$got" ]
    [ "$got" = "$uuid" ]
    expected_dm=$(printf '%s%s' "$vg" "$uuid" | tr -d '-')
    [ -n "$expected_dm" ]
    got=$(dmsetup info -c --noheadings -o uuid "$lv" | tr -d ' ')
    [ -n "$got" ]
    [ "$got" = "LVM-$expected_dm" ]
    got=$(blockdev --getsize64 "$lv")
    [ -n "$got" ]
    [ "$got" = 134217728 ]
    alias_lv=$(readlink -f "$lv")
    [ -n "$alias_lv" ]
    alias_dm=$(readlink -f /dev/mapper/csilab-trial)
    [ -n "$alias_dm" ]
    [ -b "$alias_lv" ]
    [ "$alias_lv" = "$alias_dm" ]
    got=$(dmsetup info -c --noheadings -o open "$lv" | tr -d ' ')
    [ -n "$got" ]
    [ "$got" = 0 ]
}
# Requires the VG to hold only the pool.
only_pool() {
    names=$(lvs --noheadings -o lv_name csilab | tr -d ' ')
    [ -n "$names" ]
    [ "$names" = pool ]
}
# Requires the saved VG and pool UUIDs, 4 MiB extents, 64 KiB chunks,
# pool data bytes $1 and metadata bytes $2, and only the pool.
pool_is() {
    ids=$(lvs --noheadings --separator : -o vg_uuid,lv_uuid csilab/pool | tr -d ' ')
    [ -n "$ids" ]
    [ "$ids" = "$vg:$pool" ]
    extent=$(vgs --noheadings --units b --nosuffix -o vg_extent_size csilab | tr -d ' ')
    [ -n "$extent" ]
    [ "$extent" = 4194304 ]
    sizes=$(lvs --noheadings --units b --nosuffix --separator : \
        -o lv_size,lv_metadata_size,chunk_size csilab/pool | tr -d ' ')
    [ -n "$sizes" ]
    [ "$sizes" = "$1:$2:65536" ]
    only_pool
}
no_records() {
    [ ! -e lifecycle/oracle ]
    [ ! -L lifecycle/oracle ]
    [ ! -e lifecycle/intent ]
    [ ! -L lifecycle/intent ]
    [ ! -e lifecycle/binding ]
    [ ! -L lifecycle/binding ]
}
# Requires apply-create to fail with exactly the admission refusal $1 and
# leave no intent, no trial and the pool unchanged at data $2, metadata $3.
refuse_create() {
    rc=0
    ./guest_inventory apply-create "$vg" "$pool" "$host" \
        >lifecycle/refusal.out 2>lifecycle/refusal.err || rc=$?
    [ "$rc" -ne 0 ]
    [ ! -s lifecycle/refusal.out ]
    err=$(cat lifecycle/refusal.err)
    [ -n "$err" ]
    [ "$err" = "guest_inventory: apply-create refused: admit: Capacity($1)" ]
    no_records
    pool_is "$2" "$3"
    printf 'apply-create -> refused %s\n' "$1"
}

case "$1" in
create|create-pressure)
    mkdir lifecycle
    only_pool
    lvs --noheadings -o vg_uuid,lv_uuid csilab/pool > lifecycle/identity
    read -r vg pool < lifecycle/identity
    [ -n "$vg" ]
    [ -n "$pool" ]
    printf '%s\n' "$boot" > lifecycle/boot
    # Flush the new directory, boot and identity before admitting a create.
    sync
    expect delete - 'Refuse Unbound'
    expect create - Create
    # Geometry assumed by apply-create: 4 MiB extents, 64 KiB chunks, pool only.
    extent=$(vgs --noheadings --units b --nosuffix -o vg_extent_size csilab | tr -d ' ')
    [ -n "$extent" ]
    [ "$extent" = 4194304 ]
    chunk=$(lvs --noheadings --units b --nosuffix -o chunk_size csilab/pool | tr -d ' ')
    [ -n "$chunk" ]
    [ "$chunk" = 65536 ]
    only_pool
    if [ "$1" = create-pressure ]; then
        # Initial pressure geometry: 160 MiB data, 4 MiB metadata.
        pool_is 167772160 4194304
    fi
    no_records
    # Adverse check: a wrong hostname must be refused before any mutation.
    if ./guest_inventory apply-create "$vg" "$pool" "${2}0" >/dev/null 2>&1; then exit 1; fi
    only_pool
    [ ! -e lifecycle/intent ]
    [ ! -L lifecycle/intent ]
    if [ "$1" = create-pressure ]; then
        # Admission budget exhaustion only: Rust refuses before any intent
        # or effect, so re-evaluating after an extension is safe.
        refuse_create InsufficientData 167772160 4194304
        guest_identity
        lvextend --devices /dev/vdb -L 768M csilab/pool
        pool_is 805306368 4194304
        refuse_create InsufficientMeta 805306368 4194304
        guest_identity
        lvextend --devices /dev/vdb --poolmetadatasize 8M csilab/pool
        pool_is 805306368 8388608
        no_records
    fi
    # Rust effects: one exclusive synced intent, then one fixed tagged lvcreate.
    result=$(./guest_inventory apply-create "$vg" "$pool" "$2")
    [ "$result" = Created ]
    [ -f lifecycle/intent ]
    [ ! -L lifecycle/intent ]
    tags=$(lvs --noheadings -o lv_tags csilab/trial | tr -d ' ')
    [ -n "$tags" ]
    [ "$tags" = "$tag" ]
    # Adverse: the one-shot intent is never overwritten or retried.
    cp lifecycle/intent lifecycle/intent.copy
    if ./guest_inventory apply-create "$vg" "$pool" "$2" >/dev/null 2>&1; then exit 1; fi
    cmp lifecycle/intent lifecycle/intent.copy
    # Adverse: recovery on the same boot is refused and records nothing.
    if ./guest_inventory recover-binding "$vg" "$pool" "$2" >/dev/null 2>&1; then exit 1; fi
    [ ! -e lifecycle/binding ]
    # Test oracle only. Leave the intent unbound until recovery.
    lvs --noheadings -o lv_uuid csilab/trial > lifecycle/oracle
    read -r uuid < lifecycle/oracle
    [ -n "$uuid" ]
    check_trial
    expect create - "Record $uuid"
    sync
    echo 'Reboot the guest before recover.'
    ;;
recover)
    # Before any recovery call: the caller's retained history must match.
    retained_history "$@"
    read -r previous < lifecycle/boot
    [ -n "$previous" ] && [ -n "$boot" ] || exit 1
    [ "$boot" != "$previous" ]
    read -r vg pool < lifecycle/identity
    read -r uuid < lifecycle/oracle
    check_trial
    expect create - "Record $uuid"
    # Adverse: a wrong host or pool, or a tampered intent, records nothing.
    if ./guest_inventory recover-binding "$vg" "$pool" "${2}0" >/dev/null 2>&1; then exit 1; fi
    if ./guest_inventory recover-binding "$vg" "$vg" "$2" >/dev/null 2>&1; then exit 1; fi
    mv lifecycle/intent lifecycle/intent.good
    sed 's/ size=134217728 / size=134217729 /' lifecycle/intent.good > lifecycle/intent
    if ./guest_inventory recover-binding "$vg" "$pool" "$2" >/dev/null 2>&1; then exit 1; fi
    rm lifecycle/intent
    if ./guest_inventory recover-binding "$vg" "$pool" "$2" >/dev/null 2>&1; then exit 1; fi
    mv lifecycle/intent.good lifecycle/intent
    cmp lifecycle/intent lifecycle/intent.copy
    [ ! -e lifecycle/binding ]
    # Rust recovers the binding without the oracle; the shell compares.
    result=$(./guest_inventory recover-binding "$vg" "$pool" "$2")
    [ "$result" = "Recovered $uuid" ]
    read -r bound < lifecycle/binding
    [ "$bound" = "$uuid" ]
    # Adverse: an existing binding is never overwritten.
    if ./guest_inventory recover-binding "$vg" "$pool" "$2" >/dev/null 2>&1; then exit 1; fi
    read -r bound < lifecycle/binding
    [ "$bound" = "$uuid" ]
    expect create "$bound" Present
    expect create "$uuid" Present
    # The bound LV must be detached, idle and within budget before formatting.
    require_output 'mapped_bytes=0 budget_bytes=134217728' ./guest_inventory check-allocation "$rvg" "$rpool" "$2"
    # Fresh fixture only. Never format twice, even if a later assertion fails.
    signatures=$(wipefs -n --noheadings --output TYPE "$lv")
    [ -z "$signatures" ]
    mkdir lifecycle/mnt
    guest_identity
    check_trial
    mkfs.ext4 -q "$lv"
    mount "$lv" lifecycle/mnt
    printf 'drbd-csi guest lifecycle\n' > lifecycle/mnt/record
    sha256sum lifecycle/mnt/record > lifecycle/expected
    sync
    expect delete "$uuid" 'Refuse Foreign'
    # Adverse: a mounted LV is never removed and keeps its UUID.
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    trial_uuid
    [ "$found" = "$uuid" ]
    umount lifecycle/mnt
    mount -o ro "$lv" lifecycle/mnt
    sha256sum -c lifecycle/expected
    umount lifecycle/mnt
    check_trial
    # The observer prints Delete only after real alias, sysfs, holder,
    # mountinfo and dmsetup open-count evidence. Require that exact decision.
    expect delete "$uuid" "Delete $uuid"
    # Adverse: a wrong host, or a malformed or missing binding, removes nothing.
    if ./guest_inventory apply-delete "$rvg" "$rpool" "${2}0" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    mv lifecycle/binding lifecycle/binding.good
    printf '%s\n%s\n' "$uuid" "$uuid" > lifecycle/binding
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    rm lifecycle/binding
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    mv lifecycle/binding.good lifecycle/binding
    trial_uuid
    [ "$found" = "$uuid" ]
    # Adverse, all else valid: old arity, a substituted valid create boot, the
    # current boot, or a substituted valid LV hit the retained-history gate.
    other_lv=Zz0000-0000-0000-0000-0000-0000-000000
    other_boot=00000000-0000-4000-8000-000000000000
    [ "$other_lv" != "$rlv" ]
    [ "$other_boot" != "$rboot" ]
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" >/dev/null 2>&1; then exit 1; fi
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$other_boot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$boot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$other_lv" >/dev/null 2>&1; then exit 1; fi
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rlv" "$rboot" >/dev/null 2>&1; then exit 1; fi
    trial_uuid
    [ "$found" = "$uuid" ]
    # Refusals before the effect never consume the one delete attempt.
    [ ! -e lifecycle/delete-attempt ]
    [ ! -L lifecycle/delete-attempt ]
    check_trial
    # Rust effect: one fixed UUID-selected lvremove, then a verified absence.
    result=$(./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv")
    [ "$result" = Deleted ]
    # The marker persisted before removal still names this LV.
    [ -f lifecycle/delete-attempt ]
    [ ! -L lifecycle/delete-attempt ]
    cp -p lifecycle/delete-attempt lifecycle/attempt.copy
    marker_matches
    # Adverse: a tampered, truncated or dangling marker refuses even if absent.
    mv lifecycle/delete-attempt lifecycle/attempt.good
    sed 's/lv=/lv=0/' lifecycle/attempt.good > lifecycle/delete-attempt
    chmod 600 lifecycle/delete-attempt
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    head -c 20 lifecycle/attempt.good > lifecycle/delete-attempt
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    rm lifecycle/delete-attempt
    ln -s /nonexistent lifecycle/delete-attempt
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    rm lifecycle/delete-attempt
    mv lifecycle/attempt.good lifecycle/delete-attempt
    # A retry reconciles absence without any effect and keeps the marker intact.
    result=$(./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv")
    [ "$result" = Deleted ]
    cmp lifecycle/delete-attempt lifecycle/attempt.copy
    read -r bound < lifecycle/binding
    [ "$bound" = "$uuid" ]
    cmp lifecycle/intent lifecycle/intent.copy
    expect delete "$uuid" Deleted
    expect create "$uuid" 'Refuse BoundMissing'
    names=$(lvs --noheadings -o lv_name csilab | tr -d ' ')
    [ "$names" = pool ]
    # Same name, same size, no ownership tag. Keep the decoy until VM disposal.
    lvcreate --thinpool csilab/pool --virtualsize 128M --name trial
    trial_uuid
    replacement=$found
    [ -n "$replacement" ]
    [ "$replacement" != "$uuid" ]
    expect create - 'Refuse Foreign'
    expect delete "$uuid" 'Refuse Foreign'
    if ./guest_inventory apply-delete "$rvg" "$rpool" "$2" "$rboot" "$rlv" >/dev/null 2>&1; then exit 1; fi
    trial_uuid
    [ "$found" = "$replacement" ]
    echo 'PASS'
    ;;
*) exit 1 ;;
esac
