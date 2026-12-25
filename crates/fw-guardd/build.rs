//! Build script that generates Rust gRPC code from the proto contract.
//!
//! Uses `protoc-bin-vendored` so we do not depend on a system `protoc`.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let proto_file = "../../proto/farwarden/guard/v2/guard.proto";
    let proto_dir = "../../proto";

    // Configure prost to use the vendored protoc.
    let mut config = prost_build::Config::new();
    config.protoc_executable(protoc);

    // Generate protobuf messages + tonic service stubs.
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_with_config(config, &[proto_file], &[proto_dir])?;

    println!("cargo:rerun-if-changed={proto_file}");
    Ok(())
}
