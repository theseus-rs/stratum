#![doc = include_str!("../README.md")]

//! Command-line entry point for the Stratum assembly frontend driver.

use std::process::ExitCode;

#[expect(
    clippy::print_stderr,
    reason = "CLI binary prints argument errors to stderr"
)]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match stratum_asm_driver::parse_args(&args) {
        Ok(options) => {
            let code = stratum_asm_driver::run(&options);
            ExitCode::from(u8::try_from(code).unwrap_or(1))
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    #[test]
    fn entry_point_rejects_test_harness_arguments() {
        assert_eq!(
            format!("{:?}", super::main()),
            format!("{:?}", ExitCode::from(2))
        );
    }
}
