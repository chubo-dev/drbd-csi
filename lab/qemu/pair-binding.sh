#!/bin/ash
# Paired binding test after reboot. Fresh exclusive QEMU guests only.
# See metadata.md for the two-boot setup and independent UUID checks.
set -eu
set -o pipefail
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LVM_SYSTEM_DIR=/run/drbd-csi/lvm
cd /root
[ "$#" = 3 ]
host=$1 left=$2 right=$3
for name in "$host" "$left" "$right"; do
    case "$name" in csi[0-9]*) ;; *) exit 1 ;; esac
    case "${name#csi}" in *[!0-9]*) exit 1 ;; esac
    [ "${#name}" -le 19 ]
done
[ "$left" != "$right" ]
case "$host" in
    "$left") node=0 ;;
    "$right") node=1 ;;
    *) exit 1 ;;
esac
require_output() {
    expected=$1
    shift
    output=$("$@")
    [ "$output" = "$expected" ]
}
require_output 0 id -u
require_output QEMU cat /sys/class/dmi/id/sys_vendor
require_output "$host" hostname
require_output "$host" cat /sys/block/vdb/serial
require_output 253:16 cat /sys/block/vdb/dev
require_output 4194304 cat /sys/block/vdb/size
[ -b /dev/vdb ]
[ ! -L /dev/vdb ]
[ -s "$LVM_SYSTEM_DIR/lvm.conf" ]
[ -d lifecycle ]
[ ! -L lifecycle ]
read -r vg pool < lifecycle/identity
read -r original < lifecycle/boot
read -r uuid < lifecycle/oracle
[ -n "$vg" ] && [ -n "$pool" ] && [ -n "$uuid" ] && [ -n "$original" ] || exit 1
boot=$(cat /proc/sys/kernel/random/boot_id)
[ -n "$boot" ]
[ "$boot" != "$original" ]
absent() {
    [ ! -e "$1" ]
    [ ! -L "$1" ]
}
unchanged() {
    current=$(cat /proc/sys/kernel/random/boot_id)
    [ "$current" = "$boot" ]
    pv=$(pvs --noheadings -o pv_name,vg_name --separator : | tr -d ' ')
    [ "$pv" = /dev/vdb:csilab ]
    ids=$(lvs --noheadings --separator : -o vg_uuid,lv_uuid csilab/pool | tr -d ' ')
    [ "$ids" = "$vg:$pool" ]
    actual=$(lvs --noheadings -o lv_uuid csilab/trial | tr -d ' ')
    [ "$actual" = "$uuid" ]
    cmp lifecycle/intent lifecycle/intent.copy
    grep -q "^drbd-csi-intent v3 left=$left right=$right host=$host .* node=$node " lifecycle/intent
    { printf 'observed-v1 %s ' "$uuid"; cat lifecycle/intent; } | cmp - lifecycle/create-observed
    absent lifecycle/delete-attempt
    absent lifecycle/metadata-plan
    absent lifecycle/metadata-attempt
    require_output disabled cat /sys/module/drbd/parameters/usermode_helper
    ./drbd_discover --check-934
    state=$(./drbd_discover --state-934)
    [ -z "$state" ]
}
absent lifecycle/binding
unchanged

# Run negative cases on private copies. Even an unexpected successful
# binding there must terminate the test before the original can be bound.
unshare -m --propagation private ash -eu -s -- "$vg" "$pool" "$host" "$left" "$right" <<'PROBES'
    umask 077
    dir=$(mktemp -d /root/pair-test.XXXXXX)
    mount -t tmpfs -o mode=0700 tmpfs "$dir"
    cp -p lifecycle/identity lifecycle/boot lifecycle/intent lifecycle/create-observed "$dir/"
    mount --bind "$dir" /root/lifecycle
    refuse() {
        reason=$1
        shift
        rc=0
        ./guest_inventory "$@" >"$dir/out" 2>"$dir/err" || rc=$?
        [ "$rc" = 1 ]
        [ ! -s "$dir/out" ]
        error=$(cat "$dir/err")
        [ "$error" = "guest_inventory: $1 refused: $reason" ]
        [ ! -e lifecycle/binding ]
        [ ! -L lifecycle/binding ]
    }
    refuse "persisted intent mismatch" recover-binding "$1" "$2" "$3"
    refuse "persisted intent mismatch" recover-binding-pair "$1" "$2" "$3" "$5" "$4"
    other=csi0
    while [ "$other" = "$4" ] || [ "$other" = "$5" ]; do other=${other}0; done
    if [ "$3" = "$4" ]; then
        refuse "persisted intent mismatch" recover-binding-pair "$1" "$2" "$3" "$4" "$other"
    else
        refuse "persisted intent mismatch" recover-binding-pair "$1" "$2" "$3" "$other" "$5"
    fi
    # Simulate the legacy encoding on the private copy, including its
    # matching witness. Even on the right, where both encode node 1,
    # these bytes cannot establish the pair.
    cp "$dir/intent" "$dir/paired"
    sed -e "s/v3 left=$4 right=$5 host=/v2 host=/" -e "s/ node=0 / node=1 /" \
        "$dir/paired" >"$dir/intent"
    grep -q "^drbd-csi-intent v2 host=$3 .* node=1 " "$dir/intent"
    read -r label id rest <"$dir/create-observed"
    [ "$label" = observed-v1 ] && [ -n "$id" ] && [ -n "$rest" ] || exit 1
    { printf "observed-v1 %s " "$id"; cat "$dir/intent"; } >"$dir/create-observed"
    refuse "persisted intent mismatch" recover-binding-pair "$@"
    cp "$dir/paired" "$dir/intent"
    # Hide only the temporary copy. The original witness stays untouched.
    mv "$dir/create-observed" "$dir/hidden"
    refuse "pair create witness missing" recover-binding-pair "$@"
PROBES

absent lifecycle/binding
unchanged
result=$(./guest_inventory recover-binding-pair "$vg" "$pool" "$host" "$left" "$right")
[ "$result" = "Recovered $uuid" ]
[ -f lifecycle/binding ]
[ ! -L lifecycle/binding ]
printf '%s\n' "$uuid" | cmp - lifecycle/binding
unchanged
printf 'PairBound node=%s\n' "$node"
