//! Linux adapters for owned thin LVs, DRBD metadata and replication, and
//! thin-pool space monitoring.
//!
//! Unprivileged tests in this module must not open block devices, load kernel
//! modules or require root. Tests that need real storage run on disposable
//! guests as described in `CONTRIBUTING.md`.
