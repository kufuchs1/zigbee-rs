//! The command line against files in a temporary directory.

use super::{Defaults, run};
use crate::{
    gbl::parse,
    test_elf::{BASE, app13_unpatched, elf},
};
use alloc::{
    format,
    string::{String, ToString as _},
    vec::Vec,
};
use std::{
    env,
    fs,
    path::{Path, PathBuf},
    process,
};

/// The PMG24 layout with its metadata.
const DEFAULTS: Defaults<'static> =
    Defaults::mg24_f1536("test", 0x0815_8000, "zigbee_ncp").with_fw_variant("sw_flow").with_ezsp_version("0.1.0.0");

/// A fresh directory for test `name`.
fn directory(name: &str) -> PathBuf {
    let path = env::temp_dir().join(format!("efr32-gbl-{}-{name}", process::id()));
    fs::remove_dir_all(&path).unwrap_or_default();
    fs::create_dir_all(&path).unwrap_or_default();
    path
}

/// `words` as owned arguments.
fn arguments(words: &[&str]) -> impl Iterator<Item = String> {
    words.iter().map(ToString::to_string).collect::<Vec<_>>().into_iter()
}

/// `path` as text.
fn text(path: &Path) -> String { path.display().to_string() }

#[test]
fn app_writes_the_gbl_with_metadata_and_the_patched_elf() {
    let dir = directory("app");
    let (input, gbl, patched) = (dir.join("in.elf"), dir.join("out.gbl"), dir.join("out.elf"));
    assert_ok!(fs::write(&input, elf(&[(1, BASE, &app13_unpatched())])));
    let report = assert_ok!(run(
        arguments(&[
            "app",
            "--elf",
            &text(&input),
            "--out",
            &text(&gbl),
            "--elf-out",
            &text(&patched),
            "--baudrate",
            "460800"
        ]),
        &DEFAULTS
    ));
    assert!(report.contains("properties at 0x08006100"), "{report}");
    let parsed = assert_ok!(parse(&assert_ok!(fs::read(&gbl))));
    assert_eq!(
        parsed.metadata.as_deref(),
        Some(
            &br#"{"baudrate": 460800, "ezsp_version": "0.1.0.0", "fw_type": "zigbee_ncp", "fw_variant": "sw_flow", "metadata_version": 2}"#[..]
        )
    );
    assert!(assert_ok!(fs::read(&patched)).windows(4).any(|word| word == 0x0800_6100_u32.to_le_bytes()), "word 13");
    let described = assert_ok!(run(arguments(&["parse", &text(&gbl)]), &DEFAULTS));
    assert!(described.contains("signature NONE: ok"), "{described}");
    fs::remove_dir_all(&dir).unwrap_or_default();
}

#[test]
fn clear_never_reaches_the_bootloader() {
    let dir = directory("clear");
    let gbl = dir.join("clear.gbl");
    let report = assert_ok!(run(arguments(&["clear", "--out", &text(&gbl)]), &DEFAULTS));
    assert!(report.contains("erases 0x08158000..0x08180000"), "{report}");
    assert_eq!(assert_ok!(parse(&assert_ok!(fs::read(&gbl)))).programs, [(0x0815_8000, 0x2_8000)]);
    let refused =
        run(arguments(&["clear", "--out", &text(&gbl), "--from", "0x08000000", "--to", "0x08006000"]), &DEFAULTS);
    assert!(refused.is_err(), "bootloader");
    fs::remove_dir_all(&dir).unwrap_or_default();
}

#[test]
fn app_never_reaches_the_bootloader() {
    let dir = directory("app-start");
    let (input, gbl) = (dir.join("in.elf"), dir.join("out.gbl"));
    assert_ok!(fs::write(&input, elf(&[(1, BASE, &app13_unpatched())])));
    for start in ["0x08000000", "0x08005ffc"] {
        let refused =
            run(arguments(&["app", "--elf", &text(&input), "--out", &text(&gbl), "--app-start", start]), &DEFAULTS);
        assert!(refused.is_err_and(|error| error.contains("bootloader")), "{start}");
    }
    assert!(!gbl.exists(), "nothing written");
    fs::remove_dir_all(&dir).unwrap_or_default();
}

#[test]
fn bad_command_lines_print_the_usage() {
    let usage = DEFAULTS.usage();
    assert_eq!(run(arguments(&[]), &DEFAULTS), Err(usage.clone()));
    assert_eq!(run(arguments(&["parse"]), &DEFAULTS), Err(usage));
    assert_eq!(run(arguments(&["app", "--bogus", "1"]), &DEFAULTS), Err("unknown argument --bogus".into()));
    assert_eq!(run(arguments(&["app", "--elf"]), &DEFAULTS), Err("--elf needs a value".into()));
    assert_eq!(
        run(arguments(&["app", "--elf", "x", "--out", "y", "--baudrate", "1", "--metadata", "z"]), &DEFAULTS),
        Err("--metadata and --baudrate exclude each other".into())
    );
    assert_eq!(
        run(arguments(&["clear", "--out", "y", "--from", "zz"]), &DEFAULTS),
        Err("--from: zz is not a number".into())
    );
}
