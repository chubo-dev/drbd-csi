//! StateStore contract for the DRBD CSI driver.
//!
//! The contract covers conditional writes, snapshots and resumable watches with
//! recovery from gaps. Every backend runs against the same conformance tests.
//! Backends that need network clients live outside this crate.

#![forbid(unsafe_code)]
