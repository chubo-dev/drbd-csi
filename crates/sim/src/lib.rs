//! Deterministic simulation harness for the DRBD CSI driver.
//!
//! The harness drives the core with simulated time, message ordering and
//! failures chosen by a named seed. It never touches real devices.

#![forbid(unsafe_code)]
