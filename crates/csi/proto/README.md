# CSI v1.11.0

The unmodified [CSI protocol](https://github.com/container-storage-interface/spec/blob/f6b6d53db606c651d975edf0ff3d0c9f5cd4fa35/csi.proto)
is distributed under the upstream [Apache License 2.0](LICENSE).
Its SHA-256 is `084208e2655661a752db4e3dd0ea7cbda2a538c886586a1b4115a56028a654dc`.
The build generates Rust bindings locally for the controller and node to
share. Generated methods do not imply that the driver serves those RPCs.
