//! `efr32-gbl`: packages an EFR32 Series 2 application ELF for the Gecko
//! bootloader, writes an NV-erase GBL, or checks a GBL file
//! (`efr32_gbl::cli`).
//!
//! The defaults are the EFR32MG24 F1536 above the 24 KiB Gecko bootloader
//! of the stock SONOFF dongles, with the application window ending at
//! `0x0815_8000` below a 160 KiB NV window (the layout of the PMG24 NCP's
//! `gecko-bootloader` build).

use efr32_gbl::cli::{self, Defaults};
use std::{
    env,
    io::{self, Write as _},
    process::ExitCode,
};

/// The layout and the metadata defaults.
const DEFAULTS: Defaults<'static> = Defaults::mg24_f1536("efr32-gbl", 0x0815_8000, "zigbee_ncp");

/// Runs the command line.
fn main() -> ExitCode {
    match cli::run(env::args().skip(1), &DEFAULTS) {
        Ok(report) => {
            writeln!(io::stdout().lock(), "{}", report.trim_end()).unwrap_or_default();
            ExitCode::SUCCESS
        },
        Err(error) => {
            writeln!(io::stderr().lock(), "efr32-gbl: {error}").unwrap_or_default();
            ExitCode::FAILURE
        },
    }
}
