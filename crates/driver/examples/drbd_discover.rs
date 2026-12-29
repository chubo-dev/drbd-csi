//! Print controller observations. Only `--resources-934`, `--state-934`, `--lineage-934`,
//! `--transfer-934` and `--watch-934` issue DRBD commands: read-only dumps for the isolated lab guest.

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
            // All four dumps complete and join before anything is printed.
            // Lab observation only; backing paths and metadata index are
            // never printed, only the redacted backing classification.
            print_state(drbd_csi::genl::dump_drbd_934_state()?);
        } else if arg == "--lineage-934" {
            let lineage = drbd_csi::genl::dump_drbd_934_lineage()?;
            println!("{lineage}");
        } else if arg == "--transfer-934" {
            // One complete non-atomic sample; nothing printed on refusal.
            let line = drbd_csi::genl::dump_drbd_934_transfer()?;
            println!("{line}");
        } else if arg == "--watch-934" {
            // One bounded wait, then a full fresh resnapshot. Event bytes are
            // never printed; the reason goes to stderr only after success.
            let (state, reason) = drbd_csi::genl::watch_drbd_934_state()?;
            print_state(state);
            eprintln!("refresh reason: {reason:?}");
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
fn print_state(state: drbd_csi::genl::Drbd934State) {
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
            "device {}/{} minor={} disk={:?} intentional_diskless={} quorum={} open={} \
             backing={:?}\n",
            d.resource,
            d.volume,
            d.minor,
            d.disk,
            d.intentional_diskless,
            d.quorum,
            d.open,
            d.backing
        ));
    }
    // Names, IDs and decoded state only: never the connection name,
    // addresses or network config.
    for c in state.connections {
        let role = c.peer_role.map_or("Unknown".into(), |r| format!("{r:?}"));
        out.push_str(&format!(
            "connection {} peer={} state={:?} peer_role={role}\n",
            c.resource, c.peer_node_id, c.state
        ));
    }
    for p in state.peer_devices {
        let disk = p.peer_disk.map_or("Unknown".into(), |d| format!("{d:?}"));
        out.push_str(&format!(
            "peer_device {}/{} peer={} minor={} replication={:?} peer_disk={disk} \
             peer_intentional_diskless={} resync_susp_user={} resync_susp_peer={} \
             resync_susp_dependency={} resync_susp_max_parallel={}\n",
            p.resource,
            p.volume,
            p.peer_node_id,
            p.minor,
            p.replication,
            p.peer_intentional_diskless,
            p.resync_susp_user,
            p.resync_susp_peer,
            p.resync_susp_dependency,
            p.resync_susp_max_parallel
        ));
    }
    print!("{out}");
}

#[cfg(target_os = "linux")]
fn usage() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "usage: drbd_discover [--check-934 | --resources-934 | --state-934 | --lineage-934 | --transfer-934 | --watch-934]",
    )
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("DRBD discovery requires Linux");
    std::process::exit(1)
}
