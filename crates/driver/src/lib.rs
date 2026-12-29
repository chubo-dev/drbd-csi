//! Controller and node driver for DRBD replicated volumes.
//!
//! This crate executes commands produced by the core against the host. OS
//! calls live here and never in `drbd-csi-core`. Linux adapters compile only on
//! Linux so the rest of the workspace builds and tests on macOS.

pub mod gyoza;
pub mod lv;
pub mod lvs;
pub mod metadata;

#[cfg(target_os = "linux")]
pub mod linux;

pub mod poll;
pub mod pool;
pub mod wonton;

#[cfg(any(target_os = "linux", test))]
pub mod genl;
