//! Print controller observations. Only `--resources-934` and `--state-934`
//! issue DRBD commands: read-only dumps for the isolated lab guest.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use drbd_csi::genl::{Name, discover};
    let mut args = std::env::args_os().skip(1);
    if let Some(arg) = args.next() {
        if args.next().is_some() {
            return Err(usage());
        }
        if arg == "--check-934" {
            drbd_csi::genl::check_drbd_934_profile()?;
            println!("Controller matches the DRBD 9.3.4 guest profile");
        } else if arg == "--resources-934" {
            // Collected in full before printing; nothing is printed on failure.
            let names = drbd_csi::genl::dump_drbd_934_resource_names()?;
            let mut out = String::new();
            for name in names {
                out.push_str(&name);
                out.push('\n');
            }
            print!("{out}");
        } else if arg == "--state-934" {
            // Both dumps complete and join before anything is printed.
            // Lab observation only; the backing path is never printed.
            let state = drbd_csi::genl::dump_drbd_934_state()?;
            let mut out = String::new();
            for r in state.resources {
                out.push_str(&format!(
                    "resource {} role={:?} suspended={} suspended_no_data={} \
                     suspended_fencing={} suspended_quorum={} fail_io={}\n",
                    r.name,
                    r.role,
                    r.suspended,
                    r.suspended_no_data,
                    r.suspended_fencing,
                    r.suspended_quorum,
                    r.fail_io
                ));
            }
            for d in state.devices {
                out.push_str(&format!(
                    "device {}/{} minor={} disk={:?} intentional_diskless={} quorum={} open={}\n",
                    d.resource, d.volume, d.minor, d.disk, d.intentional_diskless, d.quorum, d.open
                ));
            }
            print!("{out}");
        } else {
            return Err(usage());
        }
        return Ok(());
    }
    for name in [Name::Drbd, Name::Drbd2] {
        match discover(name)? {
            Some(f) => println!(
                "{name:?} id={} version={} header={} max_attr={} operations={:?}",
                f.id, f.version, f.header_size, f.max_attr, f.operations
            ),
            None => println!("{name:?} absent"),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn usage() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "usage: drbd_discover [--check-934 | --resources-934 | --state-934]",
    )
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("DRBD discovery requires Linux");
    std::process::exit(1)
}
