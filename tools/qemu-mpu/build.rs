//! Build script: puts `memory.x` (QEMU's mps2-an505 memory, with the HAL's
//! `efr32s2-ram-isr.x`) on the linker's search path and links with
//! cortex-m-rt's `link.x`.

use std::{
    env,
    fs,
    io,
    path::{Path, PathBuf},
};

/// Copies `memory.x` to `OUT_DIR` and adds the link arguments of the image.
fn main() -> io::Result<()> {
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("Cargo sets OUT_DIR"))?);
    let memory = Path::new(env!("CARGO_MANIFEST_DIR")).join("memory.x");
    fs::copy(&memory, out.join("memory.x"))?;
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed={}", memory.display());
    println!("cargo::rustc-link-search={}", out.display());
    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "none") {
        println!("cargo::rustc-link-arg-bins=-Tlink.x");
        println!("cargo::rustc-link-arg-bins=--nmagic");
    }
    Ok(())
}
