//! Read-only `--backend=wonton` verification against a loopback OpenWonton.
//!
//! Usage: `verify-backend --backend=wonton --port=N [--checkpoint]`, `N`
//! canonical decimal in 1024..=65535. `--checkpoint` selects the explicit
//! checkpoint comparison. Protocol and limits are documented in
//! `docs/design/store.md`. Prints `matched` and exits 0 only on success;
//! every other outcome is an opaque nonzero exit.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use drbd_csi::wonton::Transport;
use drbd_csi::wonton::bootstrap::{BACKEND_SELECTION, Refused, verify_backend, verify_checkpoint};

#[path = "verify_backend/http.rs"]
mod http;
#[path = "verify_backend/input.rs"]
mod input;

fn parse_port(arg: &str) -> Result<u16, Refused> {
    let digits = arg.strip_prefix("--port=").ok_or(Refused)?;
    if digits.is_empty()
        || digits.len() > 5
        || digits.starts_with('0')
        || !digits.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(Refused);
    }
    let port: u32 = digits.parse().map_err(|_| Refused)?;
    if (1024..=65535).contains(&port) {
        u16::try_from(port).map_err(|_| Refused)
    } else {
        Err(Refused)
    }
}

/// Validates arguments, returning the selection and port.
fn parse_args(args: &[String]) -> Result<(&str, u16), Refused> {
    let [selection, port] = args else {
        return Err(Refused);
    };
    if selection != BACKEND_SELECTION {
        return Err(Refused);
    }
    Ok((selection, parse_port(port)?))
}

/// Optional exact final argument selecting checkpoint comparison.
const CHECKPOINT_FLAG: &str = "--checkpoint";

/// Validates arguments, returning the selection, port and whether the exact
/// final `--checkpoint` argument was given.
fn parse_mode(args: &[String]) -> Result<(&str, u16, bool), Refused> {
    match args {
        [head @ .., last] if head.len() == 2 && last == CHECKPOINT_FLAG => {
            parse_args(head).map(|(s, p)| (s, p, true))
        }
        _ => parse_args(args).map(|(s, p)| (s, p, false)),
    }
}

/// Reads the manifest, then runs the checkpoint comparison, asking for each
/// checkpoint on demand with a flushed `checkpoint` line, answered by one
/// attestation line and one manifest line.
fn run_checkpoint(
    selection: &str,
    transport: &impl Transport,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let manifest = input::read_manifest(input)?;
    verify_checkpoint(selection, transport, &manifest, || {
        output
            .write_all(b"checkpoint\n")
            .and_then(|()| output.flush())
            .map_err(|_| Refused)?;
        input::read_checkpoint(input)
    })
}

/// Reads the manifest, then runs the check, asking for each generation on
/// demand with a flushed `current` line.
fn run(
    selection: &str,
    transport: &impl Transport,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let manifest = input::read_manifest(input)?;
    verify_backend(selection, transport, &manifest, || {
        output
            .write_all(b"current\n")
            .and_then(|()| output.flush())
            .map_err(|_| Refused)?;
        input::read_generation(input)
    })
}

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        return ExitCode::FAILURE;
    };
    let outcome = parse_mode(&args).and_then(|(selection, port, checkpoint)| {
        let transport = http::HttpTransport::new(http::Loopback { port }, port);
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        if checkpoint {
            run_checkpoint(selection, &transport, &mut stdin.lock(), &mut stdout)?;
        } else {
            run(selection, &transport, &mut stdin.lock(), &mut stdout)?;
        }
        stdout
            .write_all(b"matched\n")
            .and_then(|()| stdout.flush())
            .map_err(|_| Refused)
    });
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(Refused) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
#[path = "verify_backend/tests.rs"]
mod tests;
