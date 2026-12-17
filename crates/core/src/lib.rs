//! Pure decision core for the DRBD CSI driver.
//!
//! The core turns desired state, observations and an event into a bounded
//! sequence of typed commands. Time, ordering, errors and uncertain outcomes
//! arrive as explicit inputs. This crate performs no I/O, reads no clock and
//! depends on no other workspace crate. `clippy.toml` in this directory rejects
//! common OS, clock and randomly ordered collection APIs.

#![forbid(unsafe_code)]
#![deny(clippy::print_stdout, clippy::print_stderr, clippy::dbg_macro)]
