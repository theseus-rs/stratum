#![doc = include_str!("../README.md")]

//! Command-line entry point for the Stratum C frontend driver.

use std::process::ExitCode;

#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "CLI binary prints version/license notices to stdout and argument errors to stderr"
)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--version" | "-V"))
    {
        println!("{}", stratum_c_driver::version_info());
        return ExitCode::SUCCESS;
    }
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--license" | "--third-party-notices"))
    {
        print!("{}", stratum_c_driver::license_notice());
        return ExitCode::SUCCESS;
    }
    match stratum_c_driver::parse_args(&args) {
        Ok(options) => {
            let code = stratum_c_driver::run(&options);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}
