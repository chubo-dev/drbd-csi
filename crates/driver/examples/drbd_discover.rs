//! Print controller observations. Does not issue DRBD commands.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use drbd_csi::genl::{Name, discover};
    let mut args = std::env::args_os().skip(1);
    if let Some(arg) = args.next() {
        if arg != "--check-934" || args.next().is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "usage: drbd_discover [--check-934]",
            ));
        }
        drbd_csi::genl::check_drbd_934_profile()?;
        println!("Controller matches the DRBD 9.3.4 guest profile");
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

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("DRBD discovery requires Linux");
    std::process::exit(1)
}
