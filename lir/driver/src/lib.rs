#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[cfg(feature = "std")]
use std::ffi::{OsStr, OsString};
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};
#[cfg(feature = "std")]
use std::{eprintln, print, println};

use stratum_lir::{
    ExternImport, LinkOptions, LirBridge, LirInterpConfig, LirInterpResult, LirTarget, LirVal,
    MirLirBridge, NoopLirExternHandler, compile_lir, emit_linked_executable_bytes,
    emit_native_object_bytes, emit_object, interpret_with_handler, link_objects_to_executable,
    lower_to_asm, parse_module, verify_module,
};

/// A parsed `stratum-lir` command-line invocation.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Selected subcommand and arguments.
    pub command: Command,
}

/// Supported `stratum-lir` subcommands.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print command-line usage.
    Help,
    /// Print version and license summary.
    Version,
    /// Print embedded Apache-2.0, MIT, and third-party notices.
    License,
    /// Parse, verify, and dump textual LIR.
    Parse {
        /// Input `.lir` file.
        input: PathBuf,
        /// Omit `!span` and debug records when `true`.
        compact: bool,
    },
    /// Parse and strictly verify a textual LIR file.
    Verify {
        /// Input `.lir` file.
        input: PathBuf,
    },
    /// Lower textual MIR into layout-committed LIR.
    Lower {
        /// Input `.mir` file.
        input: PathBuf,
        /// Optional output path (stdout when `None`).
        output: Option<PathBuf>,
        /// Target ABI profile.
        target: LirTarget,
        /// Run peephole, register allocation, and frame finalization when `true`.
        allocate: bool,
        /// Omit `!span` and debug records when `true`.
        compact: bool,
    },
    /// Run peephole optimization, register allocation, and frame finalization on virtual LIR.
    Alloc {
        /// Input `.lir` file.
        input: PathBuf,
        /// Optional output path (stdout when `None`).
        output: Option<PathBuf>,
        /// Omit `!span` and debug records when `true`.
        compact: bool,
    },
    /// Interpret an LIR module using the reference interpreter.
    Run {
        /// Input `.lir` file.
        input: PathBuf,
        /// Entry function name (defaults to `"main"`).
        entry: String,
        /// Maximum instruction/terminator step budget.
        fuel: u64,
    },
    /// Raise an LIR module back to Stratum MIR.
    Raise {
        /// Input `.lir` file.
        input: PathBuf,
    },
    /// Emit canonical Stratum assembly (`AsmModule` dump) from LIR.
    EmitAsm {
        /// Input `.lir` file.
        input: PathBuf,
        /// Optional output path (stdout when `None`).
        output: Option<PathBuf>,
    },
    /// Emit a native relocatable object file (ELF, Mach-O, PE/COFF, or WebAssembly according to
    /// target) from LIR.
    EmitObj {
        /// Input `.lir` file.
        input: PathBuf,
        /// Output object file path.
        output: PathBuf,
    },
    /// Link one or more `.lir` modules or relocatable object files (`.o`/`.obj`) into an
    /// executable binary.
    Link {
        /// Input `.lir` or relocatable object file paths.
        inputs: Vec<PathBuf>,
        /// Output executable file path.
        output: PathBuf,
        /// Entry function symbol name (defaults to `"main"`).
        entry: String,
        /// Dynamic library imports (`library:symbol`) for Mach-O/PE executables.
        extern_libs: Vec<(String, String)>,
        /// Explicit external symbol addresses (`symbol=addr`).
        extern_addrs: Vec<(String, u64)>,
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

/// Parses raw OS command-line arguments (excluding the program name).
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
        "verify" => parse_single_input_cmd(rest, "verify", |input| Command::Verify { input }),
        "lower" => parse_lower_args(rest),
        "alloc" => parse_alloc_args(rest),
        "run" => parse_run_args(rest),
        "raise" => parse_single_input_cmd(rest, "raise", |input| Command::Raise { input }),
        "emit-asm" => parse_emit_asm_args(rest),
        "emit-obj" => parse_emit_obj_args(rest),
        "link" => parse_link_args(rest),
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
fn set_single_input(slot: &mut Option<PathBuf>, arg: &OsStr) -> Result<(), String> {
    if slot.replace(PathBuf::from(arg)).is_some() {
        return Err("only one input file is supported".to_string());
    }
    Ok(())
}

#[cfg(feature = "std")]
fn next_utf8<'a>(
    iter: &mut impl Iterator<Item = &'a OsString>,
    msg: &'static str,
) -> Result<&'a str, String> {
    let val = iter.next().ok_or_else(|| msg.to_string())?;
    val.to_str()
        .ok_or_else(|| format!("invalid UTF-8 argument `{}`", val.to_string_lossy()))
}

#[cfg(feature = "std")]
fn parse_target_value(val: &str) -> Result<LirTarget, String> {
    LirTarget::from_name(val).ok_or_else(|| {
        format!(
            "unknown --target `{val}` (expected one of the {} supported LIR target triples/aliases, e.g. x86_64-linux-gnu, aarch64-apple-darwin, riscv64-linux-gnu, wasm32, avr, msp430)",
            LirTarget::ALL.len()
        )
    })
}

#[cfg(feature = "std")]
fn parse_single_input_cmd(
    args: &[OsString],
    name: &str,
    build: impl FnOnce(PathBuf) -> Command,
) -> Result<Options, String> {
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
                for a in iter {
                    set_single_input(&mut input, a)?;
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => set_single_input(&mut input, arg)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("{name} requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: build(input),
    })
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
                for a in iter {
                    set_single_input(&mut input, a)?;
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => set_single_input(&mut input, arg)?,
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
fn parse_lower_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut target = LirTarget::default();
    let mut allocate = false;
    let mut compact = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--allocate" | "--alloc") => allocate = true,
            Some("--compact") => compact = true,
            Some("--target") => {
                target = parse_target_value(next_utf8(&mut iter, "--target requires a value")?)?;
            }
            Some(s) if let Some(val) = s.strip_prefix("--target=") => {
                target = parse_target_value(val)?;
            }
            Some("-o" | "--output") => {
                let path = iter
                    .next()
                    .ok_or_else(|| "-o requires an output file path".to_string())?;
                output = Some(PathBuf::from(path));
            }
            Some("--") => {
                for a in iter {
                    set_single_input(&mut input, a)?;
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => set_single_input(&mut input, arg)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("lower requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Lower {
            input,
            output,
            target,
            allocate,
            compact,
        },
    })
}

#[cfg(feature = "std")]
fn parse_alloc_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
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
            Some("-o" | "--output") => {
                let path = iter
                    .next()
                    .ok_or_else(|| "-o requires an output file path".to_string())?;
                output = Some(PathBuf::from(path));
            }
            Some("--") => {
                for a in iter {
                    set_single_input(&mut input, a)?;
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => set_single_input(&mut input, arg)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("alloc requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Alloc {
            input,
            output,
            compact,
        },
    })
}

#[cfg(feature = "std")]
fn parse_run_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut entry = "main".to_string();
    let mut fuel = LirInterpConfig::default().max_steps;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--entry") => {
                entry = next_utf8(&mut iter, "--entry requires a function name")?.to_string();
            }
            Some(s) if let Some(val) = s.strip_prefix("--entry=") => {
                entry = val.to_string();
            }
            Some("--fuel") => {
                let val = next_utf8(&mut iter, "--fuel requires a positive integer")?;
                fuel = val
                    .parse()
                    .map_err(|_| format!("invalid --fuel value `{val}`"))?;
            }
            Some(s) if let Some(val) = s.strip_prefix("--fuel=") => {
                fuel = val
                    .parse()
                    .map_err(|_| format!("invalid --fuel value `{val}`"))?;
            }
            Some("--") => {
                for a in iter {
                    set_single_input(&mut input, a)?;
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => set_single_input(&mut input, arg)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("run requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Run { input, entry, fuel },
    })
}

#[cfg(feature = "std")]
fn parse_emit_asm_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("-o" | "--output") => {
                let path = iter
                    .next()
                    .ok_or_else(|| "-o requires an output file path".to_string())?;
                output = Some(PathBuf::from(path));
            }
            Some("--") => {
                for a in iter {
                    set_single_input(&mut input, a)?;
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => set_single_input(&mut input, arg)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("emit-asm requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::EmitAsm { input, output },
    })
}

#[cfg(feature = "std")]
fn parse_emit_obj_args(args: &[OsString]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("-o" | "--output") => {
                let path = iter
                    .next()
                    .ok_or_else(|| "-o requires an output file path".to_string())?;
                output = Some(PathBuf::from(path));
            }
            Some("--") => {
                for a in iter {
                    set_single_input(&mut input, a)?;
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => set_single_input(&mut input, arg)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("emit-obj requires an input file\n\n{}", usage()));
    };
    let Some(output) = output else {
        return Err(format!("emit-obj requires `-o <out.o>`\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::EmitObj { input, output },
    })
}

#[cfg(feature = "std")]
fn parse_extern_lib_arg(val: &str) -> Result<(String, String), String> {
    let Some((lib, sym)) = val.rsplit_once(':') else {
        return Err(format!(
            "invalid --extern-lib `{val}` (expected `<library>:<symbol>`)"
        ));
    };
    if lib.is_empty() || sym.is_empty() {
        return Err(format!(
            "invalid --extern-lib `{val}` (library and symbol must be non-empty)"
        ));
    }
    Ok((lib.to_string(), sym.to_string()))
}

#[cfg(feature = "std")]
fn parse_extern_addr_arg(val: &str) -> Result<(String, u64), String> {
    let Some((sym, raw_addr)) = val.split_once('=') else {
        return Err(format!(
            "invalid --extern-addr `{val}` (expected `<symbol>=<address>`)"
        ));
    };
    if sym.is_empty() || raw_addr.is_empty() {
        return Err(format!(
            "invalid --extern-addr `{val}` (symbol and address must be non-empty)"
        ));
    }
    let addr = if let Some(hex) = raw_addr
        .strip_prefix("0x")
        .or_else(|| raw_addr.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        raw_addr.parse::<u64>()
    }
    .map_err(|_| format!("invalid address `{raw_addr}` in --extern-addr"))?;
    Ok((sym.to_string(), addr))
}

#[cfg(feature = "std")]
fn parse_link_args(args: &[OsString]) -> Result<Options, String> {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut entry = "main".to_string();
    let mut extern_libs: Vec<(String, String)> = Vec::new();
    let mut extern_addrs: Vec<(String, u64)> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Some("--entry") => {
                entry = next_utf8(&mut iter, "--entry requires a function name")?.to_string();
            }
            Some(s) if let Some(val) = s.strip_prefix("--entry=") => {
                entry = val.to_string();
            }
            Some("--extern-lib") => {
                let val = next_utf8(&mut iter, "--extern-lib requires `<library>:<symbol>`")?;
                extern_libs.push(parse_extern_lib_arg(val)?);
            }
            Some(s) if let Some(val) = s.strip_prefix("--extern-lib=") => {
                extern_libs.push(parse_extern_lib_arg(val)?);
            }
            Some("--extern-addr") => {
                let val = next_utf8(&mut iter, "--extern-addr requires `<symbol>=<address>`")?;
                extern_addrs.push(parse_extern_addr_arg(val)?);
            }
            Some(s) if let Some(val) = s.strip_prefix("--extern-addr=") => {
                extern_addrs.push(parse_extern_addr_arg(val)?);
            }
            Some("-o" | "--output") => {
                let path = iter
                    .next()
                    .ok_or_else(|| "-o requires an output file path".to_string())?;
                output = Some(PathBuf::from(path));
            }
            Some("--") => {
                for a in iter {
                    inputs.push(PathBuf::from(a));
                }
                break;
            }
            _ if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => inputs.push(PathBuf::from(arg)),
        }
    }
    if inputs.is_empty() {
        return Err(format!(
            "link requires at least one input file\n\n{}",
            usage()
        ));
    }
    let Some(output) = output else {
        return Err(format!("link requires `-o <out>`\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Link {
            inputs,
            output,
            entry,
            extern_libs,
            extern_addrs,
        },
    })
}

/// Returns the CLI usage help text.
#[must_use]
#[cfg(feature = "std")]
pub fn usage() -> String {
    concat!(
        "usage:\n",
        "  stratum-lir parse [--compact] <file.lir>\n",
        "  stratum-lir verify <file.lir>\n",
        "  stratum-lir lower [--target <triple>] [--allocate] [--compact] <file.mir> [-o <out.lir>]\n",
        "  stratum-lir alloc [--compact] <file.lir> [-o <out.lir>]\n",
        "  stratum-lir run [--entry <fn>] [--fuel <steps>] <file.lir>\n",
        "  stratum-lir raise <file.lir>\n",
        "  stratum-lir emit-asm <file.lir> [-o <out.asm>]\n",
        "  stratum-lir emit-obj <file.lir> -o <out.o>\n",
        "  stratum-lir link [--entry <fn>] [--extern-lib <lib>:<sym>] [--extern-addr <sym>=<addr>] <input>... -o <out>\n",
        "  stratum-lir --help | --version | --license | --third-party-notices",
    )
    .to_string()
}

/// Returns version and license summary text.
#[must_use]
#[cfg(feature = "std")]
pub fn version_info() -> String {
    format!(
        "stratum-lir {} (Apache-2.0 OR MIT; run `stratum-lir --license` for full license and third-party notices)",
        env!("CARGO_PKG_VERSION")
    )
}

/// Returns embedded Apache-2.0, MIT, and third-party notices.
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

/// Parses, verifies, and canonically re-renders textual LIR in memory.
///
/// # Errors
///
/// Returns an error if parsing or verification fails.
pub fn parse_and_format(source: &str, compact: bool) -> stratum_lir::Result<String> {
    let module = parse_module(source)?;
    verify_module(&module)?;
    Ok(if compact {
        module.dump_compact()
    } else {
        module.dump()
    })
}

/// Parses and strictly verifies textual LIR in memory.
///
/// # Errors
///
/// Returns an error if parsing or verification fails.
pub fn verify_source(source: &str) -> stratum_lir::Result<()> {
    let module = parse_module(source)?;
    verify_module(&module)
}

/// Parses textual MIR, lowers it to LIR for `target`, optionally runs peephole + regalloc + frame
/// finalization, and returns textual LIR.
///
/// # Errors
///
/// Returns an error if MIR parsing, lowering, allocation, or verification fails.
pub fn lower_mir_source(
    source: &str,
    target: LirTarget,
    allocate: bool,
    compact: bool,
) -> stratum_lir::Result<String> {
    let mir = stratum_mir::parse_module(source)?;
    let mut lir = MirLirBridge::new(target).lower_from_mir(&mir)?;
    if allocate {
        compile_lir(&mut lir)?;
    }
    Ok(if compact {
        lir.dump_compact()
    } else {
        lir.dump()
    })
}

/// Parses textual LIR, runs peephole optimization, register allocation, and frame finalization,
/// and returns canonical textual LIR.
///
/// # Errors
///
/// Returns an error if parsing, allocation, or verification fails.
pub fn alloc_source(source: &str, compact: bool) -> stratum_lir::Result<String> {
    let mut lir = parse_module(source)?;
    compile_lir(&mut lir)?;
    Ok(if compact {
        lir.dump_compact()
    } else {
        lir.dump()
    })
}

/// Parses and interprets `entry` in textual LIR, formatting the runtime result.
///
/// # Errors
///
/// Returns an error if parsing, verification, or interpretation fails.
pub fn run_source(source: &str, entry: &str, fuel: u64) -> stratum_lir::Result<String> {
    let lir = parse_module(source)?;
    let cfg = LirInterpConfig {
        max_steps: fuel,
        ..LirInterpConfig::default()
    };
    let mut handler = NoopLirExternHandler;
    let res = interpret_with_handler(&lir, entry, &[], cfg, &mut handler)?;
    Ok(format_interp_result(&res))
}

/// Parses textual LIR and raises it back into canonical MIR text.
///
/// # Errors
///
/// Returns an error if parsing or raising fails.
pub fn raise_source(source: &str) -> stratum_lir::Result<String> {
    let lir = parse_module(source)?;
    let mir = MirLirBridge::new(lir.target()).raise_to_mir(&lir)?;
    Ok(mir.dump())
}

/// Parses textual LIR, finalizes allocation/frames if needed, and emits canonical `AsmModule` dump.
///
/// # Errors
///
/// Returns an error if parsing, allocation, or ASM emission fails.
pub fn emit_asm_source(source: &str) -> stratum_lir::Result<String> {
    let mut lir = parse_module(source)?;
    compile_lir(&mut lir)?;
    let asm = lower_to_asm(&lir)?;
    Ok(asm.dump())
}

/// Parses textual LIR, finalizes allocation/frames if needed, and emits native binary object bytes
/// (ELF `.o`, Mach-O, PE, or WebAssembly `.wasm` depending on the target profile).
///
/// # Errors
///
/// Returns an error if parsing, allocation, or binary emission fails.
pub fn emit_obj_source(source: &str) -> stratum_lir::Result<Vec<u8>> {
    let mut lir = parse_module(source)?;
    compile_lir(&mut lir)?;
    emit_native_object_bytes(&lir)
}

/// Links one or more textual LIR modules into an executable binary using `options`.
///
/// # Errors
///
/// Returns an error if parsing, allocation, or multi-module linking fails.
pub fn link_lir_sources(sources: &[&str], options: &LinkOptions) -> stratum_lir::Result<Vec<u8>> {
    let mut modules = Vec::with_capacity(sources.len());
    for src in sources {
        let mut lir = parse_module(src)?;
        compile_lir(&mut lir)?;
        modules.push(lir);
    }
    let refs: Vec<&stratum_lir::LirModule> = modules.iter().collect();
    emit_linked_executable_bytes(&refs, options)
}

fn format_interp_result(res: &LirInterpResult) -> String {
    match res {
        LirInterpResult::Return(vals) => {
            if vals.is_empty() {
                "void".to_string()
            } else {
                let parts: Vec<String> = vals.iter().map(|&v| format_val(v)).collect();
                parts.join(", ")
            }
        }
        LirInterpResult::Trap(code) => format!("trap {code}"),
        LirInterpResult::OutOfFuel => "out-of-fuel".to_string(),
    }
}

fn format_val(v: LirVal) -> String {
    match v {
        LirVal::I8(x) => format!("i8 {x}"),
        LirVal::I16(x) => format!("i16 {x}"),
        LirVal::I32(x) => format!("i32 {x}"),
        LirVal::I64(x) => format!("i64 {x}"),
        LirVal::F32(b) => format!("f32 {}", f32::from_bits(b)),
        LirVal::F64(b) => format!("f64 {}", f64::from_bits(b)),
        LirVal::Ptr(p) => format!("ptr 0x{p:x}"),
    }
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stderr,
    reason = "CLI reports file read errors to stderr"
)]
fn read_input(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(err) => {
            eprintln!("error: cannot read {}: {err}", path.display());
            None
        }
    }
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI writes rendered text to stdout or output file"
)]
fn write_text_output(output: Option<&Path>, text: &str) -> i32 {
    if let Some(path) = output {
        if let Err(err) = std::fs::write(path, text) {
            eprintln!("error: cannot write {}: {err}", path.display());
            return 2;
        }
    } else {
        print!("{text}");
    }
    0
}

/// Executes a parsed `stratum-lir` invocation, returning process exit code `0` on success, `1`
/// on LIR/MIR errors, or `2` on I/O errors.
#[must_use]
#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::too_many_lines,
    reason = "CLI driver dispatches all subcommands and prints output/errors to stdout/stderr"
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
        Command::Parse { input, compact } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match parse_and_format(&src, *compact) {
                Ok(out) => {
                    print!("{out}");
                    0
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::Verify { input } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match verify_source(&src) {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::Lower {
            input,
            output,
            target,
            allocate,
            compact,
        } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match lower_mir_source(&src, *target, *allocate, *compact) {
                Ok(out) => write_text_output(output.as_deref(), &out),
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::Alloc {
            input,
            output,
            compact,
        } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match alloc_source(&src, *compact) {
                Ok(out) => write_text_output(output.as_deref(), &out),
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::Run { input, entry, fuel } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match run_source(&src, entry, *fuel) {
                Ok(out) => {
                    println!("{out}");
                    0
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::Raise { input } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match raise_source(&src) {
                Ok(out) => {
                    print!("{out}");
                    0
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::EmitAsm { input, output } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match emit_asm_source(&src) {
                Ok(out) => write_text_output(output.as_deref(), &out),
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::EmitObj { input, output } => {
            let Some(src) = read_input(input) else {
                return 2;
            };
            match emit_obj_source(&src) {
                Ok(bytes) => {
                    if let Err(err) = std::fs::write(output, bytes) {
                        eprintln!("error: cannot write {}: {err}", output.display());
                        return 2;
                    }
                    0
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
        Command::Link {
            inputs,
            output,
            entry,
            extern_libs,
            extern_addrs,
        } => {
            let mut opts = LinkOptions::with_entry(entry.clone());
            for (library, symbol) in extern_libs {
                opts.dynamic_imports.push(ExternImport {
                    library: library.clone(),
                    symbol: symbol.clone(),
                });
            }
            for (symbol, addr) in extern_addrs {
                opts.extern_addrs.insert(symbol.clone(), *addr);
            }
            let mut raw_inputs: Vec<(&Path, Vec<u8>)> = Vec::with_capacity(inputs.len());
            for path in inputs {
                match std::fs::read(path) {
                    Ok(bytes) => raw_inputs.push((path.as_path(), bytes)),
                    Err(err) => {
                        eprintln!("error: cannot read {}: {err}", path.display());
                        return 2;
                    }
                }
            }
            let mut objects: Vec<stratum_oir::ObjectModule> = Vec::new();
            let mut wasm_modules: Vec<stratum_lir::LirModule> = Vec::new();
            for (path, bytes) in raw_inputs {
                if stratum_object_driver::sniff(&bytes).is_some() {
                    match stratum_object_driver::read(&bytes) {
                        Ok(obj) => objects.push(obj),
                        Err(err) => {
                            eprintln!("error: {}: {err}", path.display());
                            return 1;
                        }
                    }
                } else {
                    let Ok(text) = String::from_utf8(bytes) else {
                        eprintln!(
                            "error: {} is neither a recognized object file nor UTF-8 LIR",
                            path.display()
                        );
                        return 1;
                    };
                    let mut lir = match parse_module(&text) {
                        Ok(m) => m,
                        Err(err) => {
                            eprintln!("error: {}: {err}", path.display());
                            return 1;
                        }
                    };
                    if let Err(err) = compile_lir(&mut lir) {
                        eprintln!("error: {}: {err}", path.display());
                        return 1;
                    }
                    if matches!(lir.target(), LirTarget::Wasm32 | LirTarget::Wasm64) {
                        wasm_modules.push(lir);
                    } else {
                        let fmt = lir.target().default_format();
                        match emit_object(&lir, fmt) {
                            Ok(obj) => objects.push(obj),
                            Err(err) => {
                                eprintln!("error: {}: {err}", path.display());
                                return 1;
                            }
                        }
                    }
                }
            }
            let linked = if !wasm_modules.is_empty() && objects.is_empty() {
                let refs: Vec<&stratum_lir::LirModule> = wasm_modules.iter().collect();
                emit_linked_executable_bytes(&refs, &opts)
            } else if !wasm_modules.is_empty() {
                eprintln!("error: cannot mix WebAssembly LIR modules with native objects");
                return 1;
            } else {
                let refs: Vec<&stratum_oir::ObjectModule> = objects.iter().collect();
                link_objects_to_executable(&refs, &opts)
            };
            match linked {
                Ok(bytes) => {
                    if let Err(err) = std::fs::write(output, bytes) {
                        eprintln!("error: cannot write {}: {err}", output.display());
                        return 2;
                    }
                    0
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    1
                }
            }
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::{
        Command, Options, alloc_source, emit_asm_source, emit_obj_source, format_interp_result,
        lower_mir_source, parse_and_format, parse_args, raise_source, run, run_source,
        verify_source,
    };
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    use std::fs;
    use stratum_lir::{LirInterpResult, LirTarget, LirVal};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively exercises every CLI subcommand parser flag, separator, and error path"
    )]
    fn parse_args_covers_all_subcommands_flags_and_errors() {
        // Metadata flags & extra-arg rejections
        assert_eq!(parse_args(&s(&["--help"])).unwrap().command, Command::Help);
        assert_eq!(
            parse_args(&s(&["--version"])).unwrap().command,
            Command::Version
        );
        assert_eq!(
            parse_args(&s(&["--license"])).unwrap().command,
            Command::License
        );
        assert!(parse_args(&s(&["--help", "extra"])).is_err());
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["bogus"])).is_err());

        // parse
        assert_eq!(
            parse_args(&s(&["parse", "--help"])).unwrap().command,
            Command::Help
        );
        assert!(parse_args(&s(&["parse", "--compact", "--", "-f.lir"])).is_ok());
        assert!(parse_args(&s(&["parse", "--bad"])).is_err());
        assert!(parse_args(&s(&["parse"])).is_err());
        assert!(parse_args(&s(&["parse", "a.lir", "b.lir"])).is_err());

        // verify & raise (parse_single_input_cmd)
        assert_eq!(
            parse_args(&s(&["verify", "-h"])).unwrap().command,
            Command::Help
        );
        assert!(parse_args(&s(&["verify", "--", "a.lir"])).is_ok());
        assert!(parse_args(&s(&["verify", "--bad"])).is_err());
        assert!(parse_args(&s(&["verify"])).is_err());
        assert!(parse_args(&s(&["raise", "a.lir"])).is_ok());

        // lower
        assert_eq!(
            parse_args(&s(&["lower", "--help"])).unwrap().command,
            Command::Help
        );
        let lw = parse_args(&s(&[
            "lower",
            "--target",
            "x86_64-linux-gnu",
            "--allocate",
            "--compact",
            "-o",
            "out.lir",
            "--",
            "in.mir",
        ]))
        .unwrap();
        assert!(matches!(
            lw.command,
            Command::Lower {
                target: LirTarget::X86_64SysV,
                allocate: true,
                compact: true,
                ..
            }
        ));
        assert!(parse_args(&s(&["lower", "--target=bad", "a.mir"])).is_err());
        assert!(parse_args(&s(&["lower", "--target"])).is_err());
        assert!(parse_args(&s(&["lower", "-o"])).is_err());
        assert!(parse_args(&s(&["lower", "--bad"])).is_err());
        assert!(parse_args(&s(&["lower"])).is_err());

        // alloc
        assert_eq!(
            parse_args(&s(&["alloc", "-h"])).unwrap().command,
            Command::Help
        );
        assert!(parse_args(&s(&["alloc", "--compact", "-o", "o.lir", "--", "i.lir"])).is_ok());
        assert!(parse_args(&s(&["alloc", "-o"])).is_err());
        assert!(parse_args(&s(&["alloc", "--bad"])).is_err());
        assert!(parse_args(&s(&["alloc"])).is_err());

        // run
        assert_eq!(
            parse_args(&s(&["run", "-h"])).unwrap().command,
            Command::Help
        );
        assert!(
            parse_args(&s(&[
                "run", "--entry", "foo", "--fuel", "99", "--", "a.lir"
            ]))
            .is_ok()
        );
        assert!(parse_args(&s(&["run", "--entry=foo", "--fuel=99", "a.lir"])).is_ok());
        assert!(parse_args(&s(&["run", "--fuel", "bad", "a.lir"])).is_err());
        assert!(parse_args(&s(&["run", "--fuel=bad", "a.lir"])).is_err());
        assert!(parse_args(&s(&["run", "--entry"])).is_err());
        assert!(parse_args(&s(&["run", "--fuel"])).is_err());
        assert!(parse_args(&s(&["run", "--bad"])).is_err());
        assert!(parse_args(&s(&["run"])).is_err());

        // emit-asm
        assert_eq!(
            parse_args(&s(&["emit-asm", "-h"])).unwrap().command,
            Command::Help
        );
        assert!(parse_args(&s(&["emit-asm", "-o", "a.s", "--", "a.lir"])).is_ok());
        assert!(parse_args(&s(&["emit-asm", "-o"])).is_err());
        assert!(parse_args(&s(&["emit-asm", "--bad"])).is_err());
        assert!(parse_args(&s(&["emit-asm"])).is_err());

        // emit-obj
        assert_eq!(
            parse_args(&s(&["emit-obj", "-h"])).unwrap().command,
            Command::Help
        );
        assert!(parse_args(&s(&["emit-obj", "-o", "a.o", "--", "a.lir"])).is_ok());
        assert!(parse_args(&s(&["emit-obj", "-o"])).is_err());
        assert!(parse_args(&s(&["emit-obj", "--bad"])).is_err());
        assert!(parse_args(&s(&["emit-obj"])).is_err());
        assert!(parse_args(&s(&["emit-obj", "a.lir"])).is_err());

        // link
        assert_eq!(
            parse_args(&s(&["link", "-h"])).unwrap().command,
            Command::Help
        );
        let lnk = parse_args(&s(&[
            "link",
            "--entry",
            "main",
            "--extern-lib",
            "kernel32.dll:ExitProcess",
            "--extern-addr",
            "rt_hook=0x401000",
            "-o",
            "a.out",
            "--",
            "a.o",
            "b.lir",
        ]))
        .unwrap();
        assert!(matches!(lnk.command, Command::Link { .. }));
        assert!(
            parse_args(&s(&[
                "link",
                "--entry=start",
                "--extern-lib=/usr/lib/libSystem.B.dylib:puts",
                "--extern-addr=hook=1234",
                "-o",
                "a.out",
                "a.o"
            ]))
            .is_ok()
        );
        assert!(parse_args(&s(&["link", "--extern-lib", "bad", "-o", "a", "x.o"])).is_err());
        assert!(parse_args(&s(&["link", "--extern-addr", "bad", "-o", "a", "x.o"])).is_err());
        assert!(parse_args(&s(&["link", "--extern-addr", "s=zz", "-o", "a", "x.o"])).is_err());
        assert!(parse_args(&s(&["link", "-o", "a"])).is_err());
        assert!(parse_args(&s(&["link", "a.o"])).is_err());
        assert!(parse_args(&s(&["link", "--bad", "-o", "a", "x.o"])).is_err());

        // Non-UTF-8 OS args
        #[cfg(unix)]
        {
            use super::parse_args_os;
            use std::ffi::{OsStr, OsString};
            use std::os::unix::ffi::OsStrExt as _;
            let bad_cmd = vec![OsString::from(OsStr::from_bytes(b"bad_\xff"))];
            assert!(parse_args_os(&bad_cmd).is_err());
            let bad_val = vec![
                OsString::from("lower"),
                OsString::from("--target"),
                OsString::from(OsStr::from_bytes(b"x\xff")),
            ];
            assert!(parse_args_os(&bad_val).is_err());
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises formatters and run() error/success paths across all subcommands"
    )]
    fn formatters_and_run_cover_all_outcomes_and_error_paths() {
        assert_eq!(
            format_interp_result(&LirInterpResult::Return(vec![])),
            "void"
        );
        assert_eq!(
            format_interp_result(&LirInterpResult::Return(vec![
                LirVal::I8(1),
                LirVal::I16(2),
                LirVal::I32(3),
                LirVal::I64(4),
                LirVal::F32(1.0_f32.to_bits()),
                LirVal::F64(2.0_f64.to_bits()),
                LirVal::Ptr(0x10),
            ])),
            "i8 1, i16 2, i32 3, i64 4, f32 1, f64 2, ptr 0x10"
        );
        assert_eq!(format_interp_result(&LirInterpResult::Trap(7)), "trap 7");
        assert_eq!(
            format_interp_result(&LirInterpResult::OutOfFuel),
            "out-of-fuel"
        );

        let mir_src = "layout little ptr=8/8 int=8 f128=16\nfunc external @main() -> i32 {\n  bb0:\n    %0 = const i32 9\n    ret %0\n}\n";
        let lir_full = lower_mir_source(mir_src, LirTarget::X86_64SysV, true, false).unwrap();
        let lir_compact = lower_mir_source(mir_src, LirTarget::X86_64SysV, false, true).unwrap();
        assert!(parse_and_format(&lir_full, false).is_ok());
        assert!(verify_source(&lir_full).is_ok());
        assert!(alloc_source(&lir_compact, true).is_ok());
        assert!(alloc_source(&lir_compact, false).is_ok());
        assert_eq!(run_source(&lir_full, "main", 1000).unwrap(), "i32 9");
        assert!(raise_source(&lir_full).is_ok());
        assert!(emit_asm_source(&lir_full).is_ok());
        assert!(emit_obj_source(&lir_full).unwrap().starts_with(b"\x7fELF"));

        let pid = std::process::id();
        let missing = std::env::temp_dir().join(format!("stratum-lir-missing-{pid}.lir"));
        let bad_dir_out = std::env::temp_dir().join(format!("stratum-lir-no-dir-{pid}/out"));
        let bad_file = std::env::temp_dir().join(format!("stratum-lir-bad-{pid}.lir"));
        let ok_file = std::env::temp_dir().join(format!("stratum-lir-ok-{pid}.lir"));
        fs::write(&bad_file, "target bogus\n").unwrap();
        fs::write(&ok_file, &lir_full).unwrap();

        // Missing input -> exit 2 across every subcommand
        for cmd in [
            Command::Parse {
                input: missing.clone(),
                compact: false,
            },
            Command::Verify {
                input: missing.clone(),
            },
            Command::Lower {
                input: missing.clone(),
                output: None,
                target: LirTarget::X86_64SysV,
                allocate: false,
                compact: false,
            },
            Command::Alloc {
                input: missing.clone(),
                output: None,
                compact: false,
            },
            Command::Run {
                input: missing.clone(),
                entry: "main".to_string(),
                fuel: 100,
            },
            Command::Raise {
                input: missing.clone(),
            },
            Command::EmitAsm {
                input: missing.clone(),
                output: None,
            },
            Command::EmitObj {
                input: missing,
                output: bad_dir_out.clone(),
            },
        ] {
            assert_eq!(run(&Options { command: cmd }), 2);
        }

        // Invalid input -> exit 1 across every subcommand
        for cmd in [
            Command::Parse {
                input: bad_file.clone(),
                compact: false,
            },
            Command::Verify {
                input: bad_file.clone(),
            },
            Command::Lower {
                input: bad_file.clone(),
                output: None,
                target: LirTarget::X86_64SysV,
                allocate: false,
                compact: false,
            },
            Command::Alloc {
                input: bad_file.clone(),
                output: None,
                compact: false,
            },
            Command::Run {
                input: bad_file.clone(),
                entry: "main".to_string(),
                fuel: 100,
            },
            Command::Raise {
                input: bad_file.clone(),
            },
            Command::EmitAsm {
                input: bad_file.clone(),
                output: None,
            },
            Command::EmitObj {
                input: bad_file.clone(),
                output: bad_dir_out.clone(),
            },
        ] {
            assert_eq!(run(&Options { command: cmd }), 1);
        }

        // Unwritable output -> exit 2 for text and obj outputs
        assert_eq!(
            run(&Options {
                command: Command::EmitAsm {
                    input: ok_file.clone(),
                    output: Some(bad_dir_out.clone()),
                }
            }),
            2
        );
        assert_eq!(
            run(&Options {
                command: Command::EmitObj {
                    input: ok_file.clone(),
                    output: bad_dir_out,
                }
            }),
            2
        );
        // Stdout output for EmitAsm and Help/Version/License
        assert_eq!(
            run(&Options {
                command: Command::EmitAsm {
                    input: ok_file.clone(),
                    output: None,
                }
            }),
            0
        );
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

        // Multi-file `link` linking a `.o` object file + a `.lir` source file into an ELF executable.
        let tu1_mir = "layout little ptr=8/8 int=8 f128=16\ndeclare external @helper() -> i32\nfunc external @main() -> i32 {\n  bb0:\n    %r = call @helper()\n    ret %r\n}\n";
        let tu2_mir = "layout little ptr=8/8 int=8 f128=16\nfunc external @helper() -> i32 {\n  bb0:\n    %c = const i32 42\n    ret %c\n}\n";
        let lir1 = lower_mir_source(tu1_mir, LirTarget::X86_64SysV, true, false).unwrap();
        let lir2 = lower_mir_source(tu2_mir, LirTarget::X86_64SysV, true, false).unwrap();
        let obj1 = emit_obj_source(&lir1).unwrap();
        let f_obj1 = std::env::temp_dir().join(format!("stratum-lir-tu1-{pid}.o"));
        let f_lir2 = std::env::temp_dir().join(format!("stratum-lir-tu2-{pid}.lir"));
        let f_exe = std::env::temp_dir().join(format!("stratum-lir-linked-{pid}.elf"));
        fs::write(&f_obj1, &obj1).unwrap();
        fs::write(&f_lir2, &lir2).unwrap();
        assert_eq!(
            run(&Options {
                command: Command::Link {
                    inputs: vec![f_obj1.clone(), f_lir2.clone()],
                    output: f_exe.clone(),
                    entry: "main".to_string(),
                    extern_libs: Vec::new(),
                    extern_addrs: Vec::new(),
                }
            }),
            0
        );
        let linked_bytes = fs::read(&f_exe).unwrap();
        assert!(linked_bytes.starts_with(b"\x7fELF"));
        let parsed_exe = stratum_object_driver::read(&linked_bytes).unwrap();
        assert_eq!(parsed_exe.kind(), stratum_oir::ObjectKind::Executable);
        assert!(
            super::link_lir_sources(
                &[&lir1, &lir2],
                &stratum_lir::LinkOptions::with_entry("main")
            )
            .is_ok()
        );
        fs::remove_file(f_obj1).unwrap();
        fs::remove_file(f_lir2).unwrap();
        fs::remove_file(f_exe).unwrap();

        fs::remove_file(bad_file).unwrap();
        fs::remove_file(ok_file).unwrap();
    }
}
