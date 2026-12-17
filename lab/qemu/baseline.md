# Three-guest baseline · 2026-12-17

The [fixture](README.md) ran on an Intel Mac with HVF. Three QEMU processes
sampled after reconnect had RSS of 439544, 462012 and 495124 KiB. These
are single samples of whole guests, unrelated to the driver RSS target.

| Component | Observed on all three guests |
| --- | --- |
| OS | Alpine 3.24.1 x86_64, kernel 6.18.68-0-virt |
| Replication | DRBD 9.3.4, TCP loaded, API 2, utilities 9.34.0 |
| Generic Netlink | drbd present, drbd2 absent |
| Usermode helper | disabled |
| Storage | LVM 2.03.35, thin-pool target v1.24.0 |

The original module lookup selected the in-tree DRBD 8.4.11 and the TCP
module failed to load. After preferring the matching extra module and
regenerating dependencies, the probe passed on each guest. The iproute2
genl client crashed while decoding controller output. The probe queries
the family names directly. LVM warned that dmeventd was unavailable. This
experiment did not rely on automatic pool growth.

## Initial sync

Each 768 MiB pool started at 0.01% data and 10.94% metadata allocation.
The source thin LV stayed at 0.05% after the first sync. The target LV went
from 0.05% to **100%**. Its pool reached 16.67% data and 11.82% metadata.
Capacity admission must allow for a full copy until sparse resync is verified.

## Role changes and partitions

- Both replicas reached UpToDate and the third node reported Diskless.
  While drbd1 was Primary, normal promotion on drbd2 failed with exit 11
  (multiple primaries disallowed). After demotion and normal promotion,
  the first record matched on drbd2.
- With drbd1 disconnected, drbd2 and the witness remained connected.
  drbd2 reported quorum and acknowledged a write. After the witness
  disconnected too, drbd2 still reported quorum and acknowledged another
  write with both links down. The controller cannot infer quorum from a
  count of connections or grant a replacement writer based on reachability.
- After reconnect and resync, a clean handoff back to drbd1 recovered
  the final record. Isolating this Primary from both healthy peers at once
  produced quorum loss. A direct 4 KiB write failed with EIO, zero bytes
  copied and exit 1. Both replicas retained the last good hash after healing
  and another handoff.
- All three nodes reported Secondary with the two disks UpToDate before
  teardown. Each reported no configured DRBD resources after teardown.
  All three QEMU processes and the loopback hub exited.

The SHA-256 values cover the first 4096 bytes including zero padding.

| Record | Digest |
| --- | --- |
| first-ack | `73e15188d91876f4ed45bdc00f435e58b1088473fb501dbb49c79cfd7925d574` |
| degraded-ack | `abdd63fb556bbe010db98192b6b0166b89bcd9b7e59cac46073646025284eab0` |
| last-copy | `66e08292877cf8e7140cfb3895f31b9b129f386e0e08e89820269cebff09ce06` |

This is one manual block-level experiment with a minimum redundancy of one.
It covers link failures and cooperative handoff. It cannot establish
automatic fencing, durability after power loss, driver recovery or a
general split-brain guarantee.
