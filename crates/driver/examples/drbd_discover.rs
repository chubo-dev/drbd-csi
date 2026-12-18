//! Print controller observations. Does not issue DRBD commands.

#[cfg(target_os = "linux")]
fn main() -> std::io::Result<()> {
    use drbd_csi::genl::{Name, discover};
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
