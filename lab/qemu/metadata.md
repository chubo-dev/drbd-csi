# First use of a bound thin LV

Use a **separate fresh disposable guest** following the [lifecycle
procedure](lifecycle.md). Stop after the first reboot and reactivate the
verified VG using the same private LVM configuration. Do not run the
ext4 recovery script or any delete. Require one writer with exclusive
control of the guest, mount namespace and devices throughout. Discard
the fixture if any earlier command is uncertain.

Install drbd-utils 9.34.0-r0 and the matching DRBD 9.3.4 module as in the
[guest procedure](README.md). Check the package version and executable
path, load only the matching module with usermode_helper disabled and
require a successful empty four-part state dump. Verify the original
PV, VG and pool UUIDs, host, serial, boot change, exact trial LV, no users,
no signatures and uninterrupted provenance since create. The LV must
never have been attached, mounted, formatted or used for any other purpose.

Run `guest_inventory recover-binding VG_UUID POOL_UUID HOSTNAME`.
Verify the binding against the original LV UUID. Immediately record a
private, exclusively created, file- and directory-synced
`/root/lifecycle/metadata-plan` with exactly one LF-terminated line
`v1 HOST VG POOL LV CURRENT_BOOT 134217728 2`. Substitute the verified
hostname, three UUIDs and current Linux boot ID. This is the operator's
assertion of the package version and creation history. An all-zero read
alone cannot supply that history.

Run `guest_inventory init-metadata VG_UUID POOL_UUID HOSTNAME` once.
Expect `FreshStructure` only after a full admission, two preflight stages,
one fixed noninteractive drbdmeta invocation, sync and fresh v09 structure
readback. Between the stages first_use_handoff consumes the plan through
exclusive synced creation of metadata-attempt with the exact plan line.
Never remove or replace that marker, even if a failure leaves the LV
blank. A repeat invocation must refuse. Stop on uncertainty and discard
the guest. Deactivate the VG, verify no mappings and confirm shutdown.

Single-writer exclusion keeps the device stable across closes. The
example cannot prevent concurrent remaps or prove that a restored
guest is fresh. It does not record Initialized, recover an identity,
attach, start replication, prove power-loss durability or enable
production effects.
