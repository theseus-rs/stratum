#![doc = include_str!("../README.md")]

//! Command-line entry point for the GNU `as`-compatible Stratum assembler.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = stratum_gas_as::run_args(&args);
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}
