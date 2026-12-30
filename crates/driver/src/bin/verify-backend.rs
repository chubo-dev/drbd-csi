//! Read-only `--backend=wonton` verification against a loopback OpenWonton.
//!
//! Usage: `verify-backend --backend=wonton --port=N
//! [--checkpoint|--seed-checkpoint|--retire-checkpoint|--retire-seeded-checkpoint]`, `N` canonical
//! decimal in 1024..=65535. `--checkpoint` selects the explicit checkpoint
//! comparison; `--seed-checkpoint` first compares an independent original
//! seed receipt manifest (first stdin line) with the current manifest;
//! `--retire-checkpoint` (Unix only) additionally retires the locked local
//! `wonton.checkpoint` once and prints `retired` instead of `matched`;
//! `--retire-seeded-checkpoint` (Unix only) does the same with a file whose
//! first line is the retained original seed manifest, compared mandatorily
//! inside the same locked run. Protocol and limits are documented in
//! `docs/design/store.md`. Prints `matched` and exits 0 only on success;
//! every other outcome is an opaque nonzero exit.
//!
//! `verify-backend --backend=consul --port=N --scratch-watch` instead runs the
//! read-only scratch KV watch fixture check, and
//! `verify-backend --backend=consul --port=N --verify-volume` the read-only
//! volume receipt check; see `docs/design/gyoza-access.md`.

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use drbd_csi::wonton::Transport;
use drbd_csi::wonton::bootstrap::{
    BACKEND_SELECTION, Refused, verify_backend, verify_checkpoint, verify_seed_checkpoint,
};

#[path = "verify_backend/consul.rs"]
mod consul;
#[path = "verify_backend/consul_volume.rs"]
mod consul_volume;
#[path = "verify_backend/http.rs"]
mod http;
#[path = "verify_backend/input.rs"]
mod input;
#[cfg(unix)]
#[path = "verify_backend/retire.rs"]
mod retire;

/// Optional exact final argument selecting one-shot local checkpoint
/// retirement against `wonton.checkpoint` in the current directory.
#[cfg(unix)]
const RETIRE_FLAG: &str = "--retire-checkpoint";

/// Optional exact final argument selecting one-shot seeded retirement: the
/// locked `wonton.checkpoint` holds the original seed manifest line first,
/// and the seed comparison is mandatory within the same locked run.
#[cfg(unix)]
const RETIRE_SEEDED_FLAG: &str = "--retire-seeded-checkpoint";

/// Validates the retirement forms, returning profile, selection and port.
/// The profile comes only from the exact flag, never from file contents.
#[cfg(unix)]
fn parse_retire(args: &[String]) -> Option<Result<(retire::Profile, &str, u16), Refused>> {
    let profile = match args {
        [head @ .., last] if head.len() == 2 && last == RETIRE_FLAG => retire::Profile::Legacy,
        [head @ .., last] if head.len() == 2 && last == RETIRE_SEEDED_FLAG => {
            retire::Profile::Seeded
        }
        _ => return None,
    };
    Some(parse_args(&args[..2]).map(|(s, p)| (profile, s, p)))
}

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

/// Optional exact final argument selecting seed receipt plus checkpoint
/// comparison.
const SEED_CHECKPOINT_FLAG: &str = "--seed-checkpoint";

/// Validates the seed checkpoint form, returning selection and port.
fn parse_seed(args: &[String]) -> Option<Result<(&str, u16), Refused>> {
    match args {
        [head @ .., last] if head.len() == 2 && last == SEED_CHECKPOINT_FLAG => {
            Some(parse_args(head))
        }
        _ => None,
    }
}

/// Reads the original seed manifest, then the current manifest, then runs
/// the seed checkpoint comparison with the same on-demand prompts as
/// [`run_checkpoint`]. Seed mismatch refuses before any prompt or request.
fn run_seed_checkpoint(
    selection: &str,
    transport: &impl Transport,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<(), Refused> {
    let seeds = input::read_manifest(input)?;
    let manifest = input::read_manifest(input)?;
    verify_seed_checkpoint(selection, transport, &seeds, &manifest, || {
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
    if let Some(parsed) = consul_volume::parse(&args) {
        let outcome = parsed.and_then(|port| {
            consul_volume::run_volume(
                http::Loopback { port },
                port,
                &mut io::stdin().lock(),
                &mut io::stdout(),
            )
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
    if let Some(parsed) = consul_volume::parse_snapshot(&args) {
        let outcome = parsed.and_then(|port| {
            consul_volume::run_snapshot(
                http::Loopback { port },
                port,
                &mut io::stdin().lock(),
                &mut io::stdout(),
            )
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
    if let Some(parsed) = consul_volume::parse_watch_snapshot(&args) {
        let outcome = parsed.and_then(|port| {
            consul_volume::run_watch_snapshot(
                http::Loopback { port },
                port,
                &mut io::stdin().lock(),
                &mut io::stdout(),
            )
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
    if let Some(parsed) = consul_volume::parse_volumes(&args) {
        let outcome = parsed.and_then(|port| {
            consul_volume::run_volumes(
                http::Loopback { port },
                port,
                &mut io::stdin().lock(),
                &mut io::stdout(),
            )
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
    if let Some(parsed) = consul_volume::parse_watch(&args) {
        let outcome = parsed.and_then(|port| {
            consul_volume::run_watch_volume(
                http::Loopback { port },
                port,
                &mut io::stdin().lock(),
                &mut io::stdout(),
            )
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
    if let Some(parsed) = consul::parse(&args) {
        let outcome = parsed.and_then(|port| {
            consul::run_watch(
                http::Loopback { port },
                port,
                &mut io::stdin().lock(),
                &mut io::stdout(),
            )
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
    #[cfg(unix)]
    if let Some(parsed) = parse_retire(&args) {
        let outcome = parsed.and_then(|(profile, selection, port)| {
            let transport = http::HttpTransport::new(http::Loopback { port }, port);
            let mut stdout = io::stdout();
            retire::run_retire(
                profile,
                selection,
                &transport,
                std::path::Path::new("."),
                &mut io::stdin().lock(),
                &mut stdout,
            )?;
            stdout
                .write_all(b"retired\n")
                .and_then(|()| stdout.flush())
                .map_err(|_| Refused)
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
    if let Some(parsed) = parse_seed(&args) {
        let outcome = parsed.and_then(|(selection, port)| {
            let transport = http::HttpTransport::new(http::Loopback { port }, port);
            let mut stdout = io::stdout();
            run_seed_checkpoint(selection, &transport, &mut io::stdin().lock(), &mut stdout)?;
            stdout
                .write_all(b"matched\n")
                .and_then(|()| stdout.flush())
                .map_err(|_| Refused)
        });
        return match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(Refused) => ExitCode::FAILURE,
        };
    }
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
