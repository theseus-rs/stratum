#![doc = include_str!("../README.md")]

//! Command-line entry point for the Stratum LIR driver.

use std::ffi::OsString;
use std::process::ExitCode;

#[expect(
    clippy::print_stderr,
    reason = "CLI binary prints argument errors to stderr"
)]
fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match stratum_lir_driver::parse_args_os(&args) {
        Ok(options) => {
            let code = stratum_lir_driver::run(&options);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
