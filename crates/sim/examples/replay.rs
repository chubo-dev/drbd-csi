//! Replay one decimal seed, optionally forcing the unsafe negative control.

use drbd_csi_sim::{Config, run_with};
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(seed) = args.next().and_then(|v| v.parse::<u64>().ok()) else {
        eprintln!("usage: replay SEED [--unsafe-control]");
        return ExitCode::from(2);
    };
    let lie = match args.next().as_deref() {
        None => false,
        Some("--unsafe-control") if args.next().is_none() => true,
        _ => return ExitCode::from(2),
    };
    match run_with(
        seed,
        &Config {
            lie,
            ..Config::default()
        },
    ) {
        Ok(report) => {
            println!("{seed} {report:?}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("{failure}");
            let path = format!("drbd-sim-{seed}-{}.trace", std::process::id());
            let save = std::fs::File::create_new(&path).and_then(|mut file| {
                use std::io::Write;
                writeln!(file, "unsafe_control={lie}\n{failure}")
            });
            match save {
                Ok(()) => eprintln!("Saved {path}"),
                Err(err) => eprintln!("Could not save {path} ({err})"),
            }
            ExitCode::FAILURE
        }
    }
}
