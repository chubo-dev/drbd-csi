//! Generates CSI v1 bindings with a vendored protoc; no environment mutation.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc_bin_vendored::protoc_bin_path()?);
    let include = protoc_bin_vendored::include_path()?;
    println!("cargo:rerun-if-changed=proto/csi.proto");
    tonic_prost_build::configure().compile_with_config(
        config,
        &[std::path::PathBuf::from("proto/csi.proto")],
        &[std::path::PathBuf::from("proto"), include],
    )?;
    Ok(())
}
