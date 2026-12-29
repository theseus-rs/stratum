#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

use alloc::format;
use alloc::string::String;

#[cfg(feature = "std")]
use alloc::string::ToString;
#[cfg(feature = "std")]
use alloc::vec::Vec;

#[cfg(feature = "std")]
use std::ffi::{OsStr, OsString};
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};
#[cfg(feature = "std")]
use std::{eprintln, print, println};

#[cfg(feature = "std")]
use stratum_mir::parse_pass_list;
use stratum_mir::{
    DataLayout, HirMirBridge, InterpConfig, MirBridge, OptLevel, PassId, PassManager,
    interpret_with_handler, parse_module, verify_module,
};

/// A parsed `stratum-mir` command-line invocation.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Selected subcommand and arguments.
    pub command: Command,
}

/// Supported `stratum-mir` subcommands.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print command-line usage.
    Help,
    /// Print version and license summary.
    Version,
    /// Print embedded Apache-2.0, MIT, and third-party notices.
    License,
    /// Parse, verify, and dump textual MIR.
    Parse {
        /// Input `.mir` file.
        input: PathBuf,
        /// Omit `!span` and `!dbg` provenance when `true`.
        compact: bool,
    },
    /// Parse and strictly verify a MIR module.
    Verify {
        /// Input `.mir` file.
        input: PathBuf,
    },
    /// Optimize a MIR module via `-O0`/`-O1`/`-O2` or an explicit pass list.
    Opt {
        /// Input `.mir` file.
        input: PathBuf,
        /// Optional output path (prints to stdout when `None`).
        output: Option<PathBuf>,
        /// Optimization level when no explicit `passes` list is supplied.
        level: OptLevel,
        /// Optional explicit pass sequence overriding `level`.
        passes: Option<Vec<PassId>>,
        /// Optional target [`DataLayout`] override.
        layout: Option<DataLayout>,
        /// Omit `!span` and `!dbg` provenance when `true`.
        compact: bool,
    },
    /// Interpret a MIR module using the reference interpreter.
    Run {
        /// Input `.mir` file.
        input: PathBuf,
        /// Entry function name (defaults to `"main"`).
        entry: String,
        /// Optional target [`DataLayout`] override.
        layout: Option<DataLayout>,
        /// Maximum instruction/terminator step budget.
        fuel: u64,
    },
    /// Raise MIR back to structured Stratum HIR.
    Raise {
        /// Input `.mir` file.
        input: PathBuf,
    },
}

/// Parses command-line arguments (excluding the program name).
///
/// # Errors
///
/// Returns a human-readable error message when arguments are missing or invalid.
#[cfg(feature = "std")]
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    parse_args_os(&os_args)
}

/// Parses raw OS command-line arguments (excluding the program name), preserving non-UTF-8 file
/// paths while diagnosing malformed or non-UTF-8 flags without panicking.
///
/// # Errors
///
/// Returns a human-readable error message when arguments are missing or invalid.
#[cfg(feature = "std")]
pub fn parse_args_os(args: &[OsString]) -> Result<Options, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(format!("no subcommand given\n\n{}", usage()));
    };
    let Some(cmd_str) = command.to_str() else {
        return Err(format!(
            "unknown subcommand `{}`\n\n{}",
            command.to_string_lossy(),
            usage()
        ));
    };
    match cmd_str {
        "parse" => parse_parse_args(rest),
        "verify" => parse_verify_args(rest),
        "opt" => parse_opt_args(rest),
        "run" => parse_run_args(rest),
        "raise" => parse_raise_args(rest),
        "--help" | "-h" => ensure_no_extra_args(cmd_str, rest, Command::Help),
        "--version" | "-V" => ensure_no_extra_args(cmd_str, rest, Command::Version),
        "--license" | "--third-party-notices" => {
            ensure_no_extra_args(cmd_str, rest, Command::License)
        }
        other => Err(format!("unknown subcommand `{other}`\n\n{}", usage())),
    }
}

#[cfg(feature = "std")]
fn ensure_no_extra_args(
    flag: &str,
    rest: &[OsString],
    command: Command,
) -> Result<Options, String> {
    if let Some(extra) = rest.first() {
        return Err(format!(
            "unexpected argument `{}` after `{flag}`",
            extra.to_string_lossy()
        ));
    }
    Ok(Options { command })
}

#[cfg(feature = "std")]
fn os_starts_with_dash(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().starts_with(b"-")
}

#[cfg(feature = "std")]
fn os_strip_ascii_prefix<'a>(arg: &'a OsStr, prefix: &[u8]) -> Option<&'a OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        arg.as_bytes().strip_prefix(prefix).map(OsStr::from_bytes)
    }
    #[cfg(not(unix))]
    {
        let prefix_str = core::str::from_utf8(prefix).ok()?;
        arg.to_str()
            .and_then(|s| s.strip_prefix(prefix_str))
            .map(OsStr::new)
    }
}

#[cfg(feature = "std")]
fn consume_positional_args<'a>(
    iter: &mut impl Iterator<Item = &'a OsString>,
    input: &mut Option<PathBuf>,
) -> Result<(), String> {
    for arg in iter {
        set_single_input(input, arg)?;
    }
    Ok(())
}

#[cfg(feature = "std")]
fn handle_positional_or_unknown_arg(
    arg: &OsStr,
    input: &mut Option<PathBuf>,
) -> Result<(), String> {
    if os_starts_with_dash(arg) {
        return Err(format!("unknown option `{}`", arg.to_string_lossy()));
    }
    set_single_input(input, arg)
}

#[cfg(feature = "std")]
fn parse_parse_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut compact = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--compact") => compact = true,
            Some("--") => {
                consume_positional_args(&mut iter, &mut input)?;
                break;
            }
            _ => handle_positional_or_unknown_arg(arg, &mut input)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("parse requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Parse { input, compact },
    })
}

#[cfg(feature = "std")]
fn parse_verify_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--") => {
                consume_positional_args(&mut iter, &mut input)?;
                break;
            }
            _ => handle_positional_or_unknown_arg(arg, &mut input)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("verify requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Verify { input },
    })
}

#[cfg(feature = "std")]
fn parse_opt_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut level = OptLevel::O1;
    let mut passes: Option<Vec<PassId>> = None;
    let mut layout: Option<DataLayout> = None;
    let mut compact = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(value) =
            os_strip_ascii_prefix(arg, b"--output=").or_else(|| os_strip_ascii_prefix(arg, b"-o="))
        {
            set_single_output(&mut output, value)?;
            continue;
        }
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--compact") => compact = true,
            Some("--") => {
                consume_positional_args(&mut iter, &mut input)?;
                break;
            }
            Some("-O0" | "--O0") => {
                level = OptLevel::O0;
                passes = None;
            }
            Some("-O1" | "--O1") => {
                level = OptLevel::O1;
                passes = None;
            }
            Some("-O2" | "--O2") => {
                level = OptLevel::O2;
                passes = None;
            }
            Some("--opt") => {
                let value = next_utf8_arg(&mut iter, "--opt requires a level (0, 1, or 2)")?;
                level = parse_opt_level(value)?;
                passes = None;
            }
            Some("--passes") => {
                let value =
                    next_utf8_arg(&mut iter, "--passes requires a comma-separated pass list")?;
                passes = Some(parse_pass_list(value).map_err(|e| e.to_string())?);
            }
            Some("--layout") => {
                let value = next_utf8_arg(&mut iter, "--layout requires a layout name")?;
                layout = Some(parse_layout(value)?);
            }
            Some("-o" | "--output") => {
                let value = next_os_arg(&mut iter, "-o/--output requires an output file")?;
                set_single_output(&mut output, value)?;
            }
            Some(other) if let Some(value) = other.strip_prefix("--opt=") => {
                level = parse_opt_level(value)?;
                passes = None;
            }
            Some(other) if let Some(value) = other.strip_prefix("--passes=") => {
                passes = Some(parse_pass_list(value).map_err(|e| e.to_string())?);
            }
            Some(other) if let Some(value) = other.strip_prefix("--layout=") => {
                layout = Some(parse_layout(value)?);
            }
            _ => handle_positional_or_unknown_arg(arg, &mut input)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("opt requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Opt {
            input,
            output,
            level,
            passes,
            layout,
            compact,
        },
    })
}

#[cfg(feature = "std")]
fn parse_run_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut entry = "main".to_string();
    let mut layout: Option<DataLayout> = None;
    let mut fuel = InterpConfig::default().max_steps;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--") => {
                consume_positional_args(&mut iter, &mut input)?;
                break;
            }
            Some("--entry") => {
                let value = next_utf8_arg(&mut iter, "--entry requires a function name")?;
                entry = parse_entry_name(value)?;
            }
            Some("--layout") => {
                let value = next_utf8_arg(&mut iter, "--layout requires a layout name")?;
                layout = Some(parse_layout(value)?);
            }
            Some("--fuel") => {
                let value = next_utf8_arg(&mut iter, "--fuel requires an integer step limit")?;
                fuel = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --fuel value `{value}`"))?;
            }
            Some(other) if let Some(value) = other.strip_prefix("--entry=") => {
                entry = parse_entry_name(value)?;
            }
            Some(other) if let Some(value) = other.strip_prefix("--layout=") => {
                layout = Some(parse_layout(value)?);
            }
            Some(other) if let Some(value) = other.strip_prefix("--fuel=") => {
                fuel = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --fuel value `{value}`"))?;
            }
            _ => handle_positional_or_unknown_arg(arg, &mut input)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("run requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Run {
            input,
            entry,
            layout,
            fuel,
        },
    })
}

#[cfg(feature = "std")]
fn parse_raise_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--") => {
                consume_positional_args(&mut iter, &mut input)?;
                break;
            }
            _ => handle_positional_or_unknown_arg(arg, &mut input)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("raise requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Raise { input },
    })
}

#[cfg(feature = "std")]
fn set_single_output(output: &mut Option<PathBuf>, value: &OsStr) -> Result<(), String> {
    if value.is_empty() {
        return Err("output file path cannot be empty".to_string());
    }
    if output.replace(PathBuf::from(value)).is_some() {
        return Err("only one output file is supported".to_string());
    }
    Ok(())
}

#[cfg(feature = "std")]
fn parse_entry_name(value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err("--entry requires a non-empty function name".to_string());
    }
    Ok(value.to_string())
}

#[cfg(feature = "std")]
fn next_os_arg<'a>(
    iter: &mut impl Iterator<Item = &'a OsString>,
    message: &'static str,
) -> Result<&'a OsStr, String> {
    match iter.next() {
        Some(value) => Ok(value.as_os_str()),
        None => Err(message.to_string()),
    }
}

#[cfg(feature = "std")]
fn next_utf8_arg<'a>(
    iter: &mut impl Iterator<Item = &'a OsString>,
    message: &'static str,
) -> Result<&'a str, String> {
    let value = next_os_arg(iter, message)?;
    value
        .to_str()
        .ok_or_else(|| format!("invalid UTF-8 argument `{}`", value.to_string_lossy()))
}

#[cfg(feature = "std")]
fn set_single_input(input: &mut Option<PathBuf>, value: &OsStr) -> Result<(), String> {
    if input.replace(PathBuf::from(value)).is_some() {
        return Err("only one input file is supported".to_string());
    }
    Ok(())
}

#[cfg(feature = "std")]
fn parse_opt_level(value: &str) -> Result<OptLevel, String> {
    OptLevel::from_str_level(value)
        .ok_or_else(|| format!("unknown --opt level `{value}` (expected 0, 1, or 2)"))
}

#[cfg(feature = "std")]
fn parse_layout(value: &str) -> Result<DataLayout, String> {
    DataLayout::from_name(value).ok_or_else(|| {
        format!(
            "unknown --layout `{value}` (expected lp64, lp64-be, llp64, ilp32, ilp32-x86, ilp32-be, or avr16)"
        )
    })
}

/// Returns the CLI usage summary string.
#[must_use]
#[cfg(feature = "std")]
pub fn usage() -> String {
    "usage: stratum-mir [--version | --license | --third-party-notices | --help]\n       stratum-mir parse [--compact] <file.mir>\n       stratum-mir verify <file.mir>\n       stratum-mir opt [--opt 0|1|2 | -O0|-O1|-O2] [--passes <p1,p2,...>] [--layout <name>] [--compact] <file.mir> [-o <out.mir>]\n       stratum-mir run [--entry <fn>] [--layout <name>] [--fuel <steps>] <file.mir>\n       stratum-mir raise <file.mir>".to_string()
}

/// Returns the `stratum-mir` version and license summary line.
#[must_use]
#[cfg(feature = "std")]
pub fn version_info() -> String {
    format!(
        "stratum-mir {} (Apache-2.0 OR MIT; run `stratum-mir --license` for full license and third-party notices)",
        env!("CARGO_PKG_VERSION")
    )
}

/// Returns the embedded Apache-2.0, MIT, and third-party notices bundled in `stratum-mir`.
#[must_use]
pub const fn license_notice() -> &'static str {
    concat!(
        "Stratum is dual-licensed under the Apache License, Version 2.0 or the MIT License.\n\n",
        "=== LICENSE-MIT ===\n\n",
        include_str!("../LICENSE-MIT"),
        "\n=== LICENSE-APACHE ===\n\n",
        include_str!("../LICENSE-APACHE"),
        "\n=== THIRD_PARTY_NOTICES.md ===\n\n",
        include_str!("../THIRD_PARTY_NOTICES.md"),
    )
}

/// Parses, verifies, and re-renders MIR text (`compact` omits `!span` and `!dbg` records).
///
/// # Errors
///
/// Returns parse or verification errors formatted as human-readable text.
pub fn parse_source(source: &str, compact: bool) -> Result<String, String> {
    let module = parse_and_verify(source)?;
    Ok(if compact {
        module.dump_compact()
    } else {
        module.dump()
    })
}

/// Parses and strictly verifies MIR text.
///
/// # Errors
///
/// Returns parse or verification errors formatted as human-readable text.
pub fn verify_source(source: &str) -> Result<(), String> {
    let _ = parse_and_verify(source)?;
    Ok(())
}

/// Parses, verifies, optimizes, and re-verifies MIR text.
///
/// # Errors
///
/// Returns parse, optimization, or verification errors formatted as human-readable text.
pub fn optimize_source(
    source: &str,
    level: OptLevel,
    passes: Option<&[PassId]>,
    layout: Option<DataLayout>,
    compact: bool,
) -> Result<String, String> {
    let mut module = parse_and_verify(source)?;
    if let Some(dl) = layout {
        if !dl.is_valid() {
            return Err(format_mir_error(stratum_mir::Error::Verify(String::from(
                "invalid module DataLayout",
            ))));
        }
        module.set_data_layout(Some(dl));
    }
    let pm = match passes {
        Some(list) => {
            let mut custom = PassManager::new();
            for &p in list {
                custom.add_pass(p);
            }
            custom
        }
        None => PassManager::for_level(level),
    };
    let _ = pm.run(&mut module).map_err(format_mir_error)?;
    verify_module(&module).map_err(format_mir_error)?;
    Ok(if compact {
        module.dump_compact()
    } else {
        module.dump()
    })
}

/// Parses, verifies, and interprets `entry` in MIR text, returning a formatted result line.
///
/// # Errors
///
/// Returns parse, verification, or interpreter trap errors formatted as human-readable text.
pub fn run_source(
    source: &str,
    entry: &str,
    layout: Option<DataLayout>,
    fuel: u64,
) -> Result<String, String> {
    let module = parse_and_verify(source)?;
    let dl = layout.or_else(|| module.data_layout()).unwrap_or_default();
    let cfg = InterpConfig {
        layout: dl,
        max_steps: fuel,
        ..InterpConfig::default()
    };
    let res = interpret_with_handler(&module, entry, &[], cfg, stratum_mir::NoopExternHandler)
        .map_err(format_mir_error)?;
    Ok(format!("{}\n", res.value))
}

/// Parses, verifies, and raises MIR text back to Stratum HIR, returning the HIR dump.
///
/// # Errors
///
/// Returns parse, verification, or raising errors formatted as human-readable text.
pub fn raise_source(source: &str) -> Result<String, String> {
    let module = parse_and_verify(source)?;
    let hir = HirMirBridge::new()
        .raise_to_hir(&module)
        .map_err(format_mir_error)?;
    Ok(hir.dump_root())
}

fn parse_and_verify(source: &str) -> Result<stratum_mir::MirModule, String> {
    let module = parse_module(source).map_err(format_mir_error)?;
    verify_module(&module).map_err(format_mir_error)?;
    Ok(module)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Result::map_err passes owned MIR errors to this formatter"
)]
fn format_mir_error(err: stratum_mir::Error) -> String {
    format!("error: {err}")
}

/// Executes a parsed `stratum-mir` CLI invocation.
///
/// Returns exit code `0` on success, `1` on MIR parse/verify/opt/run/raise errors, and `2` on I/O
/// failures.
#[must_use]
#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI driver prints results to stdout and diagnostics to stderr"
)]
pub fn run(options: &Options) -> i32 {
    match &options.command {
        Command::Help => {
            println!("{}", usage());
            0
        }
        Command::Version => {
            println!("{}", version_info());
            0
        }
        Command::License => {
            print!("{}", license_notice());
            0
        }
        Command::Parse { input, compact } => match read_to_string(input) {
            Ok(src) => emit_text_result(parse_source(&src, *compact)),
            Err(code) => code,
        },
        Command::Verify { input } => match read_to_string(input) {
            Ok(src) => match verify_source(&src) {
                Ok(()) => 0,
                Err(msg) => {
                    eprintln!("{msg}");
                    1
                }
            },
            Err(code) => code,
        },
        Command::Opt {
            input,
            output,
            level,
            passes,
            layout,
            compact,
        } => {
            let src = match read_to_string(input) {
                Ok(text) => text,
                Err(code) => return code,
            };
            let rendered = match optimize_source(&src, *level, passes.as_deref(), *layout, *compact)
            {
                Ok(text) => text,
                Err(msg) => {
                    eprintln!("{msg}");
                    return 1;
                }
            };
            if let Some(path) = output {
                match std::fs::write(path, rendered) {
                    Ok(()) => 0,
                    Err(err) => {
                        eprintln!("error: cannot write {}: {err}", path.display());
                        2
                    }
                }
            } else {
                print!("{rendered}");
                0
            }
        }
        Command::Run {
            input,
            entry,
            layout,
            fuel,
        } => match read_to_string(input) {
            Ok(src) => emit_text_result(run_source(&src, entry, *layout, *fuel)),
            Err(code) => code,
        },
        Command::Raise { input } => match read_to_string(input) {
            Ok(src) => emit_text_result(raise_source(&src)),
            Err(code) => code,
        },
    }
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stderr,
    reason = "CLI driver reports file read errors to stderr"
)]
fn read_to_string(input: &Path) -> Result<String, i32> {
    match std::fs::read_to_string(input) {
        Ok(text) => Ok(text),
        Err(err) => {
            eprintln!("error: cannot read {}: {err}", input.display());
            Err(2)
        }
    }
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI driver writes output to stdout and errors to stderr"
)]
fn emit_text_result(result: Result<String, String>) -> i32 {
    match result {
        Ok(output) => {
            print!("{output}");
            0
        }
        Err(msg) => {
            eprintln!("{msg}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    use super::{Command, Options, parse_args, run, usage, version_info};
    use super::{
        license_notice, optimize_source, parse_source, raise_source, run_source, verify_source,
    };
    #[cfg(feature = "std")]
    use alloc::format;
    #[cfg(feature = "std")]
    use alloc::string::{String, ToString};
    #[cfg(feature = "std")]
    use alloc::vec::Vec;
    #[cfg(feature = "std")]
    use std::path::PathBuf;
    use stratum_mir::{DataLayout, OptLevel, PassId};

    const SAMPLE_MIR: &str = "\
func external @main() -> i32 !span 0:1..10 {
  slot %s0: i32
bb0:
  %v0 = stack_addr %s0
  %v1 = const i32 20
  %v2 = const i32 22
  %v3 = add i32 %v1, %v2
  store i32 %v3, %v0
  %v4 = load i32, %v0
  ret %v4
}
";

    const BAD_VERIFY_MIR: &str = "func external @main() -> i32 { bb0: ret }";

    #[cfg(feature = "std")]
    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn library_entrypoints_work_without_std() {
        assert!(license_notice().contains("Apache License"));
        let full = parse_source(SAMPLE_MIR, false).ok();
        assert!(full.as_deref().is_some_and(|s| s.contains("!span")));
        let compact = parse_source(SAMPLE_MIR, true).ok();
        assert!(compact.as_deref().is_some_and(|s| !s.contains("!span")));
        assert!(parse_source("invalid mir", false).is_err());

        assert!(verify_source(SAMPLE_MIR).is_ok());
        assert!(verify_source(BAD_VERIFY_MIR).is_err());

        let opt_o2 = optimize_source(
            SAMPLE_MIR,
            OptLevel::O2,
            None,
            Some(DataLayout::lp64()),
            true,
        )
        .ok();
        assert!(
            opt_o2
                .as_deref()
                .is_some_and(|s| s.contains("const i32 42"))
        );
        let opt_custom = optimize_source(
            SAMPLE_MIR,
            OptLevel::O0,
            Some(&[PassId::Mem2Reg, PassId::Sccp, PassId::Dce]),
            None,
            false,
        )
        .ok();
        assert!(opt_custom.as_deref().is_some_and(|s| s.contains("!span")));
        assert!(optimize_source(BAD_VERIFY_MIR, OptLevel::O1, None, None, false).is_err());

        let out = run_source(SAMPLE_MIR, "main", Some(DataLayout::lp64()), 10_000).ok();
        assert_eq!(out.as_deref(), Some("i32 42\n"));
        assert!(run_source(SAMPLE_MIR, "missing", None, 100).is_err());

        let hir = raise_source(SAMPLE_MIR).ok();
        assert!(hir.as_deref().is_some_and(|s| s.contains("function main")));
        let simd_mir = "func external @f(%v0: vec<2 x i32>) -> vec<2 x i32> { bb0(%v0: vec<2 x i32>): ret %v0 }";
        assert!(raise_source(simd_mir).is_err());
    }

    #[cfg(feature = "std")]
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all CLI subcommand option combinations"
    )]
    fn parse_args_covers_all_subcommands_and_errors() {
        assert_ne!(usage(), "");
        assert!(version_info().contains("stratum-mir"));

        assert_eq!(
            parse_args(&args(&["--help"])),
            Ok(Options {
                command: Command::Help
            })
        );
        assert_eq!(
            parse_args(&args(&["-h"])),
            Ok(Options {
                command: Command::Help
            })
        );
        assert_eq!(
            parse_args(&args(&["--version"])),
            Ok(Options {
                command: Command::Version
            })
        );
        assert_eq!(
            parse_args(&args(&["-V"])),
            Ok(Options {
                command: Command::Version
            })
        );
        assert_eq!(
            parse_args(&args(&["--license"])),
            Ok(Options {
                command: Command::License
            })
        );
        assert_eq!(
            parse_args(&args(&["--third-party-notices"])),
            Ok(Options {
                command: Command::License
            })
        );

        assert_eq!(
            parse_args(&args(&["parse", "--compact", "a.mir"])),
            Ok(Options {
                command: Command::Parse {
                    input: PathBuf::from("a.mir"),
                    compact: true,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["parse", "-h"])),
            Ok(Options {
                command: Command::Help
            })
        );
        assert_eq!(
            parse_args(&args(&["verify", "a.mir"])),
            Ok(Options {
                command: Command::Verify {
                    input: PathBuf::from("a.mir")
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["verify", "-h"])),
            Ok(Options {
                command: Command::Help
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "opt",
                "-O0",
                "-O1",
                "-O2",
                "--opt",
                "1",
                "--opt=2",
                "--passes",
                "mem2reg,dce",
                "--passes=sccp",
                "--layout",
                "lp64",
                "--layout=ilp32",
                "--compact",
                "-o",
                "out.mir",
                "in.mir",
            ])),
            Ok(Options {
                command: Command::Opt {
                    input: PathBuf::from("in.mir"),
                    output: Some(PathBuf::from("out.mir")),
                    level: OptLevel::O2,
                    passes: Some(alloc::vec![PassId::Sccp]),
                    layout: Some(DataLayout::ilp32()),
                    compact: true,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["opt", "--help"])),
            Ok(Options {
                command: Command::Help
            })
        );
        assert_eq!(
            parse_args(&args(&[
                "run",
                "--entry",
                "foo",
                "--entry=bar",
                "--layout",
                "lp64-be",
                "--layout=lp64",
                "--fuel",
                "50",
                "--fuel=99",
                "a.mir",
            ])),
            Ok(Options {
                command: Command::Run {
                    input: PathBuf::from("a.mir"),
                    entry: "bar".to_string(),
                    layout: Some(DataLayout::lp64()),
                    fuel: 99,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["run", "-h"])),
            Ok(Options {
                command: Command::Help
            })
        );
        assert_eq!(
            parse_args(&args(&["raise", "a.mir"])),
            Ok(Options {
                command: Command::Raise {
                    input: PathBuf::from("a.mir")
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["raise", "-h"])),
            Ok(Options {
                command: Command::Help
            })
        );

        let bad_cases: &[&[&str]] = &[
            &[],
            &["bogus"],
            &["parse"],
            &["parse", "--bad"],
            &["parse", "a.mir", "b.mir"],
            &["verify"],
            &["verify", "--bad"],
            &["opt"],
            &["opt", "--bad"],
            &["opt", "--opt"],
            &["opt", "--opt", "9"],
            &["opt", "--opt=9"],
            &["opt", "--passes"],
            &["opt", "--passes", ""],
            &["opt", "--passes", ",,,"],
            &["opt", "--passes", "nope"],
            &["opt", "--passes="],
            &["opt", "--passes=nope"],
            &["opt", "--layout"],
            &["opt", "--layout", "nope"],
            &["opt", "--layout=nope"],
            &["opt", "-o"],
            &["opt", "-o", "a", "-o", "b", "in.mir"],
            &["run"],
            &["run", "--bad"],
            &["run", "--entry"],
            &["run", "--layout"],
            &["run", "--layout=nope"],
            &["run", "--fuel"],
            &["run", "--fuel", "nan"],
            &["run", "--fuel=nan"],
            &["run", "--entry", ""],
            &["run", "--entry="],
            &["opt", "-o", "", "in.mir"],
            &["opt", "--output=", "in.mir"],
            &["opt", "-o=", "in.mir"],
            &["--help", "extra"],
            &["--version", "--bogus"],
            &["--license", "run", "a.mir"],
            &["raise"],
            &["raise", "--bad"],
        ];
        for case in bad_cases {
            assert!(
                parse_args(&args(case)).is_err(),
                "expected err for {case:?}"
            );
        }

        // Last-flag-wins: -O*/--opt after --passes clears passes.
        assert_eq!(
            parse_args(&args(&["opt", "--passes", "mem2reg", "-O2", "a.mir"])),
            Ok(Options {
                command: Command::Opt {
                    input: PathBuf::from("a.mir"),
                    output: None,
                    level: OptLevel::O2,
                    passes: None,
                    layout: None,
                    compact: false,
                }
            })
        );
        // --output / --output= / -o= forms and `--` end-of-options separator across all subcommands.
        assert_eq!(
            parse_args(&args(&["opt", "--output", "out1.mir", "--", "-in.mir"])),
            Ok(Options {
                command: Command::Opt {
                    input: PathBuf::from("-in.mir"),
                    output: Some(PathBuf::from("out1.mir")),
                    level: OptLevel::O1,
                    passes: None,
                    layout: None,
                    compact: false,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["opt", "--output=out2.mir", "in.mir"])),
            Ok(Options {
                command: Command::Opt {
                    input: PathBuf::from("in.mir"),
                    output: Some(PathBuf::from("out2.mir")),
                    level: OptLevel::O1,
                    passes: None,
                    layout: None,
                    compact: false,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["opt", "-o=out3.mir", "in.mir"])),
            Ok(Options {
                command: Command::Opt {
                    input: PathBuf::from("in.mir"),
                    output: Some(PathBuf::from("out3.mir")),
                    level: OptLevel::O1,
                    passes: None,
                    layout: None,
                    compact: false,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["parse", "--", "-a.mir"])),
            Ok(Options {
                command: Command::Parse {
                    input: PathBuf::from("-a.mir"),
                    compact: false,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["verify", "--", "-a.mir"])),
            Ok(Options {
                command: Command::Verify {
                    input: PathBuf::from("-a.mir")
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["run", "--", "-a.mir"])),
            Ok(Options {
                command: Command::Run {
                    input: PathBuf::from("-a.mir"),
                    entry: "main".to_string(),
                    layout: None,
                    fuel: stratum_mir::InterpConfig::default().max_steps,
                }
            })
        );
        assert_eq!(
            parse_args(&args(&["raise", "--", "-a.mir"])),
            Ok(Options {
                command: Command::Raise {
                    input: PathBuf::from("-a.mir")
                }
            })
        );
    }

    #[cfg(feature = "std")]
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all CLI subcommand execution and exit codes"
    )]
    fn run_executes_all_subcommands_and_error_exit_codes() {
        assert_eq!(
            run(&Options {
                command: Command::Help
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::Version
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::License
            }),
            0
        );

        let dir = std::env::temp_dir().join(format!("stratum-mir-driver-{}", std::process::id()));
        drop(std::fs::remove_dir_all(&dir));
        assert!(std::fs::create_dir_all(&dir).is_ok());

        let ok_file = dir.join("ok.mir");
        let bad_file = dir.join("bad.mir");
        let out_file = dir.join("out.mir");
        let missing_file = dir.join("missing.mir");
        assert!(std::fs::write(&ok_file, SAMPLE_MIR).is_ok());
        assert!(std::fs::write(&bad_file, BAD_VERIFY_MIR).is_ok());

        assert_eq!(
            run(&Options {
                command: Command::Parse {
                    input: ok_file.clone(),
                    compact: false
                }
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::Parse {
                    input: bad_file.clone(),
                    compact: true
                }
            }),
            1
        );
        assert_eq!(
            run(&Options {
                command: Command::Parse {
                    input: missing_file.clone(),
                    compact: false
                }
            }),
            2
        );

        assert_eq!(
            run(&Options {
                command: Command::Verify {
                    input: ok_file.clone()
                }
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::Verify {
                    input: bad_file.clone()
                }
            }),
            1
        );
        assert_eq!(
            run(&Options {
                command: Command::Verify {
                    input: missing_file.clone()
                }
            }),
            2
        );

        assert_eq!(
            run(&Options {
                command: Command::Opt {
                    input: ok_file.clone(),
                    output: None,
                    level: OptLevel::O1,
                    passes: None,
                    layout: None,
                    compact: true,
                }
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::Opt {
                    input: ok_file.clone(),
                    output: Some(out_file),
                    level: OptLevel::O2,
                    passes: None,
                    layout: Some(DataLayout::lp64()),
                    compact: false,
                }
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::Opt {
                    input: ok_file.clone(),
                    output: Some(dir.clone()), // directory write fails with exit 2
                    level: OptLevel::O1,
                    passes: None,
                    layout: None,
                    compact: false,
                }
            }),
            2
        );
        assert_eq!(
            run(&Options {
                command: Command::Opt {
                    input: bad_file.clone(),
                    output: None,
                    level: OptLevel::O1,
                    passes: None,
                    layout: None,
                    compact: false,
                }
            }),
            1
        );
        assert_eq!(
            run(&Options {
                command: Command::Opt {
                    input: missing_file.clone(),
                    output: None,
                    level: OptLevel::O1,
                    passes: None,
                    layout: None,
                    compact: false,
                }
            }),
            2
        );

        assert_eq!(
            run(&Options {
                command: Command::Run {
                    input: ok_file.clone(),
                    entry: "main".to_string(),
                    layout: None,
                    fuel: 1000,
                }
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::Run {
                    input: ok_file.clone(),
                    entry: "missing".to_string(),
                    layout: None,
                    fuel: 1000,
                }
            }),
            1
        );
        assert_eq!(
            run(&Options {
                command: Command::Run {
                    input: missing_file.clone(),
                    entry: "main".to_string(),
                    layout: None,
                    fuel: 1000,
                }
            }),
            2
        );

        assert_eq!(
            run(&Options {
                command: Command::Raise { input: ok_file }
            }),
            0
        );
        assert_eq!(
            run(&Options {
                command: Command::Raise { input: bad_file }
            }),
            1
        );
        assert_eq!(
            run(&Options {
                command: Command::Raise {
                    input: missing_file
                }
            }),
            2
        );

        drop(std::fs::remove_dir_all(&dir));
    }

    #[cfg(all(unix, feature = "std"))]
    #[test]
    fn parse_args_os_handles_non_utf8_paths_and_flags() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        let raw_in = OsStr::from_bytes(b"dir/file_\xff.mir");
        let raw_out = OsStr::from_bytes(b"dir/out_\xfe.mir");
        let raw_eq_out = OsStr::from_bytes(b"--output=dir/out_\xfe.mir");
        let raw_bad_flag = OsStr::from_bytes(b"--bad_\xff");
        let raw_bad_cmd = OsStr::from_bytes(b"cmd_\xff");

        let expected_opt = Ok(Options {
            command: Command::Opt {
                input: PathBuf::from(raw_in),
                output: Some(PathBuf::from(raw_out)),
                level: OptLevel::O1,
                passes: None,
                layout: None,
                compact: false,
            },
        });
        let parsed = super::parse_args_os(&[
            std::ffi::OsString::from("opt"),
            std::ffi::OsString::from("-o"),
            raw_out.to_os_string(),
            raw_in.to_os_string(),
        ]);
        assert_eq!(parsed, expected_opt);

        let parsed_eq = super::parse_args_os(&[
            std::ffi::OsString::from("opt"),
            raw_eq_out.to_os_string(),
            raw_in.to_os_string(),
        ]);
        assert_eq!(parsed_eq, expected_opt);

        assert!(super::parse_args_os(&[raw_bad_cmd.to_os_string()]).is_err());
        for subcmd in ["parse", "verify", "opt", "run", "raise"] {
            assert!(
                super::parse_args_os(&[
                    std::ffi::OsString::from(subcmd),
                    raw_bad_flag.to_os_string(),
                ])
                .is_err(),
                "{subcmd} must reject non-UTF-8 flag"
            );
            assert!(
                super::parse_args_os(&[std::ffi::OsString::from(subcmd), raw_in.to_os_string()])
                    .is_ok(),
                "{subcmd} must accept non-UTF-8 positional path"
            );
            assert!(
                super::parse_args_os(&[
                    std::ffi::OsString::from(subcmd),
                    std::ffi::OsString::from("--"),
                    raw_in.to_os_string(),
                    raw_out.to_os_string(),
                ])
                .is_err(),
                "{subcmd} must reject duplicate positional paths after `--`"
            );
            assert!(
                super::parse_args_os(&[
                    std::ffi::OsString::from(subcmd),
                    std::ffi::OsString::from("--"),
                ])
                .is_err(),
                "{subcmd} must reject empty args after `--`"
            );
        }
        assert!(
            super::parse_args_os(&[
                std::ffi::OsString::from("run"),
                std::ffi::OsString::from("--entry"),
                raw_bad_cmd.to_os_string(),
                raw_in.to_os_string(),
            ])
            .is_err()
        );
    }

    #[test]
    fn optimize_source_rejects_invalid_data_layout_upfront() {
        let mir = "func external @f() -> i32 {\nbb0:\n  %z = const i32 0\n  ret %z\n}\n";
        let bad_layout = DataLayout {
            endian: stratum_mir::Endian::Little,
            pointer_bytes: 0,
            pointer_align: 0,
            max_int_align: 0,
            f128_align: 0,
        };
        let err = optimize_source(mir, OptLevel::O2, None, Some(bad_layout), false).unwrap_err();
        assert!(
            err.contains("invalid module DataLayout"),
            "unexpected error: {err}"
        );
    }
}
