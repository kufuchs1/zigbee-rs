//! Build script: with the `rt` feature, the selected chip's interrupt names
//! (`link/<chip>/device.x`, included by cortex-m-rt's `link.x` under its
//! `device` feature) are copied to `OUT_DIR` and put on the linker's search
//! path, as svd2rust device crates do. An image that depends on this crate
//! through a git dependency then needs no path into Cargo's checkout.

use std::{env, fs, path::PathBuf};

/// Copies the chip's `device.x` to `OUT_DIR` and adds `OUT_DIR` to the
/// linker search path; does nothing without `rt` or without a chip feature
/// (the crate itself stops the build with a `compile_error!` then).
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if env::var_os("CARGO_FEATURE_RT").is_none() {
        return;
    }
    let Some(chip) = env::var_os("CARGO_FEATURE_EFR32MG24").map(|_| "efr32mg24") else {
        return;
    };
    let manifest = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let source = manifest.join("link").join(chip).join("device.x");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR"));
    fs::copy(&source, out.join("device.x")).expect("copy the chip's device.x to OUT_DIR");
    println!("cargo::rerun-if-changed={}", source.display());
    println!("cargo::rustc-link-search={}", out.display());
}
