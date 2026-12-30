#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(feature = "std")]
use alloc::string::ToString;

use stratum_asm::{AsmBridge, AsmModule, AsmTarget, Error as AsmError, ObjectLowering};
use stratum_asm_parser::{Error as ParseError, parse, print};
use stratum_asm_sema::analyze;
use stratum_asm_targets::backend_for_family;
use stratum_diagnostics::{Diagnostic, SourceMap};
use stratum_oir::{BinaryFormat, Error as OirError, TargetSpec};

#[cfg(feature = "std")]
use std::path::{Path, PathBuf};
#[cfg(feature = "std")]
use std::{eprintln, print, println};

/// A parsed command-line invocation.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The selected subcommand.
    pub command: Command,
}

/// Supported `stratum-asm` subcommands.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print command-line help.
    Help,
    /// Print version and license summary information.
    Version,
    /// Print the bundled Apache-2.0, MIT, and third-party notices.
    License,
    /// Parse and semantically validate assembly, then dump the module.
    Parse {
        /// Input assembly file.
        input: PathBuf,
        /// Explicit target architecture, or `None` to use a canonical header/default.
        target: Option<TargetSpec>,
    },
    /// Assemble source to an ELF object.
    Assemble {
        /// Input assembly file.
        input: PathBuf,
        /// Output object file.
        output: PathBuf,
        /// Explicit target architecture, or `None` to use a canonical header/default.
        target: Option<TargetSpec>,
    },
    /// Disassemble an ELF object back to canonical assembly.
    Disassemble {
        /// Input object file.
        input: PathBuf,
    },
}

/// Parses command-line arguments (excluding the program name).
///
/// # Errors
///
/// Returns a human-readable message if arguments are malformed or an architecture is unknown.
#[cfg(feature = "std")]
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(format!("no subcommand given\n\n{}", usage()));
    };
    match command.as_str() {
        "parse" => parse_parse_args(rest),
        "assemble" => parse_assemble_args(rest),
        "disassemble" => parse_disassemble_args(rest),
        "--help" | "-h" => Ok(help_options()),
        "--version" | "-V" => Ok(version_options()),
        "--license" | "--third-party-notices" => Ok(license_options()),
        other => Err(format!("unknown subcommand `{other}`\n\n{}", usage())),
    }
}

#[cfg(feature = "std")]
fn parse_parse_args(args: &[String]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut target = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(help_options()),
            "--version" | "-V" => return Ok(version_options()),
            "--license" | "--third-party-notices" => return Ok(license_options()),
            "--arch" => {
                let value = next_arg(&mut iter, "--arch requires an argument")?;
                target = Some(parse_arch(value)?);
            }
            other if let Some(value) = other.strip_prefix("--arch=") => {
                target = Some(parse_arch(value)?);
            }
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            other => set_single_input(&mut input, other)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("parse requires an input file\n\n{}", usage()));
    };
    Ok(Options {
        command: Command::Parse { input, target },
    })
}

#[cfg(feature = "std")]
fn parse_assemble_args(args: &[String]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut target = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => return Ok(help_options()),
            "--version" | "-V" => return Ok(version_options()),
            "--license" | "--third-party-notices" => return Ok(license_options()),
            "--arch" => {
                let value = next_arg(&mut iter, "--arch requires an argument")?;
                target = Some(parse_arch(value)?);
            }
            "-o" => {
                let value = next_arg(&mut iter, "-o requires an output file")?;
                if output.replace(PathBuf::from(value)).is_some() {
                    return Err("only one output file is supported".to_string());
                }
            }
            other if let Some(value) = other.strip_prefix("--arch=") => {
                target = Some(parse_arch(value)?);
            }
            other if let Some(value) = other.strip_prefix("-o") => {
                if output.replace(PathBuf::from(value)).is_some() {
                    return Err("only one output file is supported".to_string());
                }
            }
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            other => set_single_input(&mut input, other)?,
        }
    }
    let Some(input) = input else {
        return Err(format!("assemble requires an input file\n\n{}", usage()));
    };
    let Some(output) = output else {
        return Err("assemble requires -o <out>".to_string());
    };
    Ok(Options {
        command: Command::Assemble {
            input,
            output,
            target,
        },
    })
}

#[cfg(feature = "std")]
fn parse_disassemble_args(args: &[String]) -> Result<Options, String> {
    let mut input: Option<PathBuf> = None;
    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => return Ok(help_options()),
            "--version" | "-V" => return Ok(version_options()),
            "--license" | "--third-party-notices" => return Ok(license_options()),
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            other => set_single_input(&mut input, other)?,
        }
    }
    let Some(input) = input else {
        return Err(format!(
            "disassemble requires an object file\n\n{}",
            usage()
        ));
    };
    Ok(Options {
        command: Command::Disassemble { input },
    })
}

#[cfg(feature = "std")]
fn next_arg<'a>(
    iter: &mut impl Iterator<Item = &'a String>,
    message: &'static str,
) -> Result<&'a str, String> {
    match iter.next() {
        Some(value) => Ok(value),
        None => Err(message.to_string()),
    }
}

#[cfg(feature = "std")]
fn set_single_input(input: &mut Option<PathBuf>, value: &str) -> Result<(), String> {
    if input.replace(PathBuf::from(value)).is_some() {
        return Err("only one input file is supported".to_string());
    }
    Ok(())
}

#[cfg(feature = "std")]
fn parse_arch(value: &str) -> Result<TargetSpec, String> {
    TargetSpec::from_triple(value).ok_or_else(|| {
        format!(
            "unknown architecture `{value}` (expected a supported target architecture or triple)"
        )
    })
}

#[cfg(feature = "std")]
const fn help_options() -> Options {
    Options {
        command: Command::Help,
    }
}

#[cfg(feature = "std")]
const fn version_options() -> Options {
    Options {
        command: Command::Version,
    }
}

#[cfg(feature = "std")]
const fn license_options() -> Options {
    Options {
        command: Command::License,
    }
}

/// Returns the usage string.
#[must_use]
#[cfg(feature = "std")]
pub fn usage() -> String {
    "usage: stratum-asm [--version | --license | --third-party-notices]\n       stratum-asm parse <file.s> [--arch <arch>]\n       stratum-asm assemble <file.s> -o <out> [--arch <arch>]\n       stratum-asm disassemble <obj>".to_string()
}

/// Returns the `stratum-asm` version and license summary line.
#[must_use]
#[cfg(feature = "std")]
pub fn version_info() -> String {
    format!(
        "stratum-asm {} (Apache-2.0 OR MIT; run `stratum-asm --license` for full license and third-party notices)",
        env!("CARGO_PKG_VERSION")
    )
}

/// Returns the embedded Apache-2.0, MIT, and third-party notices bundled in `stratum-asm`.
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

/// Parses and semantically checks canonical assembly `source` for `target` ([`TargetSpec`]),
/// returning the [`AsmModule::dump`] representation.
///
/// # Errors
///
/// Returns parser errors or rendered semantic diagnostics as text.
pub fn check_source(source: &str, target: TargetSpec) -> Result<String, String> {
    let module = checked_module(source, target)?;
    Ok(module.dump())
}

/// Assembles canonical assembly `source` for `target` ([`TargetSpec`]) into ELF object bytes.
///
/// Runs [`parse`], [`analyze`], [`ObjectLowering::lower_to_oir`], and [`stratum_elf::write`].
///
/// # Errors
///
/// Returns parser errors, semantic diagnostics, lowering errors, or ELF serialization errors as
/// text.
pub fn assemble_source(source: &str, target: TargetSpec) -> Result<Vec<u8>, String> {
    let module = checked_module(source, target)?;
    let bridge = ObjectLowering::new(backend_for_family(module.target().family));
    let object = bridge
        .lower_to_oir(&module, BinaryFormat::Elf)
        .map_err(format_asm_error)?;
    stratum_elf::write(&object).map_err(format_oir_error)
}

/// Disassembles ELF object `bytes` into canonical Stratum assembly source.
///
/// Runs [`stratum_elf::read`], [`ObjectLowering::raise_from_oir`], and [`stratum_asm_parser::print`].
///
/// # Errors
///
/// Returns ELF parsing, assembly raising, or printing errors as text.
pub fn disassemble_bytes(bytes: &[u8]) -> Result<String, String> {
    let object = stratum_elf::read(bytes).map_err(format_oir_error)?;
    let family = AsmTarget::from_spec(object.target()).family;
    let bridge = ObjectLowering::new(backend_for_family(family));
    let module = bridge.raise_from_oir(&object).map_err(format_asm_error)?;
    print(&module).map_err(format_parse_error)
}

fn checked_module(source: &str, target: TargetSpec) -> Result<AsmModule, String> {
    let module = parse(source, AsmTarget::from_spec(target)).map_err(format_parse_error)?;
    let sema = analyze(&module);
    if sema.has_errors() {
        return Err(render_diagnostics(source, &sema.diagnostics));
    }
    Ok(module)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Result::map_err passes owned parser errors to this formatter"
)]
fn format_parse_error(err: ParseError) -> String {
    format!("error: {err}")
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Result::map_err passes owned assembly errors to this formatter"
)]
fn format_asm_error(err: AsmError) -> String {
    format!("error: {err}")
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "Result::map_err passes owned object errors to this formatter"
)]
fn format_oir_error(err: OirError) -> String {
    format!("error: {err}")
}

fn render_diagnostics(source: &str, diagnostics: &[Diagnostic]) -> String {
    let mut source_map = SourceMap::new();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "FileId is already embedded in diagnostics; fallback rendering handles empty map"
    )]
    let _ = source_map.add_root("input.s", source);
    diagnostics
        .iter()
        .map(|diagnostic| diagnostic.render(&source_map))
        .collect()
}

/// Executes a parsed command-line invocation ([`Options`]).
///
/// Dispatches [`Command::Help`], [`Command::Version`], [`Command::License`], [`Command::Parse`],
/// [`Command::Assemble`], and [`Command::Disassemble`]. Returns a process exit code: `0` on
/// success, help, version, or license output, `1` for frontend/object errors, and `2` for
/// command-line or I/O failures.
#[must_use]
#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI driver prints usage and diagnostics to stdio"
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
        Command::Parse { input, target } => {
            let source = read_to_string(input);
            if let Err(code) = source.as_ref() {
                return *code;
            }
            let source = source.unwrap_or_default();
            let target = match selected_source_target(&source, *target) {
                Ok(target) => target,
                Err(message) => {
                    eprintln!("{message}");
                    return 1;
                }
            };
            emit_text_result(check_source(&source, target))
        }
        Command::Assemble {
            input,
            output,
            target,
        } => {
            if let Err(code) = ensure_distinct_input_output(input, output) {
                return code;
            }
            let source = read_to_string(input);
            if let Err(code) = source.as_ref() {
                return *code;
            }
            let source = source.unwrap_or_default();
            let target = match selected_source_target(&source, *target) {
                Ok(target) => target,
                Err(message) => {
                    eprintln!("{message}");
                    return 1;
                }
            };
            let bytes = match assemble_source(&source, target) {
                Ok(bytes) => bytes,
                Err(message) => {
                    eprintln!("{message}");
                    return 1;
                }
            };
            match std::fs::write(output, bytes) {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("error: cannot write {}: {err}", output.display());
                    2
                }
            }
        }
        Command::Disassemble { input } => {
            let bytes = match std::fs::read(input) {
                Ok(bytes) => bytes,
                Err(err) => {
                    eprintln!("error: cannot read {}: {err}", input.display());
                    return 2;
                }
            };
            emit_text_result(disassemble_bytes(&bytes))
        }
    }
}

#[cfg(feature = "std")]
fn selected_source_target(
    source: &str,
    explicit: Option<TargetSpec>,
) -> Result<TargetSpec, String> {
    let canonical = canonical_source_target(source)?;
    match (explicit, canonical) {
        (Some(selected), Some(asserted)) if selected != asserted => Err(format!(
            "error: canonical target `{}` conflicts with explicit --arch `{}`",
            asserted.arch.name(),
            selected.arch.name()
        )),
        (Some(selected), _) => Ok(selected),
        (None, Some(asserted)) => Ok(asserted),
        (None, None) => Ok(TargetSpec::x86_64()),
    }
}

#[cfg(feature = "std")]
fn canonical_source_target(source: &str) -> Result<Option<TargetSpec>, String> {
    let mut found = None;
    let mut pending_instruction = false;
    for raw in source.lines() {
        let comment = raw
            .find('#')
            .into_iter()
            .chain(raw.find(';'))
            .min()
            .unwrap_or(raw.len());
        let line = raw.get(..comment).unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        if pending_instruction {
            pending_instruction = false;
            continue;
        }
        if line.split_whitespace().next() == Some(".insn") {
            pending_instruction = true;
            continue;
        }
        let mut parts = line.split_whitespace();
        if parts.next() != Some(".target") {
            continue;
        }
        if found.is_some() {
            return Err("error: duplicate canonical target directive".to_string());
        }
        let first = parts
            .next()
            .ok_or_else(|| "error: malformed canonical target directive".to_string())?;
        let arch = if first.strip_prefix("family=").is_some() {
            let arch = canonical_target_field(&mut parts, "arch=")?;
            let endian = canonical_target_field(&mut parts, "endian=")?;
            let pointer_bits = canonical_target_field(&mut parts, "ptr=")?;
            let _mode = canonical_target_field(&mut parts, "mode=")?;
            let _features = canonical_target_field(&mut parts, "features=")?;
            (arch, endian, pointer_bits)
        } else {
            let arch = first
                .strip_prefix("arch=")
                .ok_or_else(|| "error: malformed canonical target directive".to_string())?;
            let endian = canonical_target_field(&mut parts, "endian=")?;
            let pointer_bits = canonical_target_field(&mut parts, "ptr=")?;
            (arch, endian, pointer_bits)
        };
        if parts.next().is_some() {
            return Err("error: malformed canonical target directive".to_string());
        }
        let (arch, endian, pointer_bits) = arch;
        let architecture = canonical_architecture(arch)?;
        let endianness = match endian {
            "little" => stratum_oir::Endianness::Little,
            "big" => stratum_oir::Endianness::Big,
            _ => {
                return Err(format!(
                    "error: unsupported canonical target endianness `{endian}`"
                ));
            }
        };
        let pointer_width = match pointer_bits {
            "8" => stratum_oir::PtrWidth::W8,
            "16" => stratum_oir::PtrWidth::W16,
            "32" => stratum_oir::PtrWidth::W32,
            "64" => stratum_oir::PtrWidth::W64,
            _ => {
                return Err(format!(
                    "error: unsupported canonical target pointer width `{pointer_bits}`"
                ));
            }
        };
        let target = TargetSpec::new(architecture, endianness, pointer_width);
        found = Some(target);
    }
    Ok(found)
}

#[cfg(feature = "std")]
fn canonical_architecture(name: &str) -> Result<stratum_oir::Architecture, String> {
    if let Some(raw) = name
        .strip_prefix("other(0x")
        .and_then(|value| value.strip_suffix(')'))
    {
        return u32::from_str_radix(raw, 16)
            .map(stratum_oir::Architecture::Other)
            .map_err(|_| format!("error: malformed canonical target architecture `{name}`"));
    }
    stratum_oir::Architecture::from_name(name)
        .ok_or_else(|| format!("error: unsupported canonical target architecture `{name}`"))
}

#[cfg(feature = "std")]
fn canonical_target_field<'a>(
    parts: &mut impl Iterator<Item = &'a str>,
    prefix: &str,
) -> Result<&'a str, String> {
    parts
        .next()
        .and_then(|field| field.strip_prefix(prefix))
        .ok_or_else(|| "error: malformed canonical target directive".to_string())
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stderr,
    reason = "CLI driver reports file conflict errors to stderr"
)]
fn ensure_distinct_input_output(input: &Path, output: &Path) -> Result<(), i32> {
    match paths_refer_to_same_file(input, output) {
        Ok(false) => Ok(()),
        Ok(true) => {
            eprintln!(
                "error: input and output refer to the same file: {}",
                input.display()
            );
            Err(2)
        }
        Err(err) => {
            eprintln!(
                "error: cannot compare input {} and output {}: {err}",
                input.display(),
                output.display()
            );
            Err(2)
        }
    }
}

#[cfg(feature = "std")]
fn paths_refer_to_same_file(input: &Path, output: &Path) -> std::io::Result<bool> {
    if input == output {
        return Ok(true);
    }

    let input_metadata = std::fs::metadata(input)?;
    let output_metadata = match std::fs::metadata(output) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if input_metadata.dev() == output_metadata.dev()
            && input_metadata.ino() == output_metadata.ino()
        {
            return Ok(true);
        }
    }

    #[cfg(not(unix))]
    let _ = (input_metadata, output_metadata);

    let input_canonical = std::fs::canonicalize(input)?;
    let output_canonical = std::fs::canonicalize(output)?;
    Ok(input_canonical == output_canonical)
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stderr,
    reason = "CLI driver reports file read errors to stderr"
)]
fn read_to_string(input: &Path) -> Result<String, i32> {
    match std::fs::read_to_string(input) {
        Ok(source) => Ok(source),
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
    reason = "CLI driver writes command output to stdout and errors to stderr"
)]
fn emit_text_result(result: Result<String, String>) -> i32 {
    match result {
        Ok(output) => {
            print!("{output}");
            0
        }
        Err(message) => {
            eprintln!("{message}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "std")]
    use super::{Command, Options, parse_args, run, selected_source_target};
    use super::{assemble_source, check_source, disassemble_bytes};
    use alloc::format;
    #[cfg(feature = "std")]
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    #[cfg(all(feature = "std", unix))]
    use std::path::Path;
    #[cfg(feature = "std")]
    use std::path::PathBuf;
    use stratum_elf::{ElfFile, ElfGroupFlags, ElfSectionFlags, ElfSectionType};
    use stratum_oir::{
        BinaryFormat, ObjectKind, ObjectModule, Section, SectionFlags, SectionKind, SymbolBinding,
        SymbolEntry, SymbolFlags, SymbolKind, TargetSpec,
    };

    #[cfg(feature = "std")]
    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    macro_rules! must {
        ($result:expr $(,)?) => {
            $result.expect("test operation should succeed")
        };
    }

    macro_rules! some {
        ($option:expr $(,)?) => {
            $option.expect("test option should be present")
        };
    }

    macro_rules! err {
        ($result:expr $(,)?) => {
            match $result {
                Ok(_) => std::process::abort(),
                Err(error) => error,
            }
        };
    }

    #[cfg(feature = "std")]
    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("stratum-asm-driver-{name}-{}", std::process::id()));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temporary file cleanup"
        )]
        let _ = std::fs::remove_dir_all(&dir);
        must!(std::fs::create_dir_all(&dir));
        dir
    }

    fn text_bytes(bytes: &[u8]) -> Vec<u8> {
        let object = must!(stratum_elf::read(bytes));
        let (_, section) = some!(
            object
                .sections()
                .find(|(_, section)| section.kind == SectionKind::Text)
        );
        section.data.clone()
    }

    #[test]
    fn assembles_disassembles_and_reassembles_x86_nop() {
        let source = ".text\n_start:\nnop\n";
        let bytes = must!(assemble_source(source, TargetSpec::x86_64()));
        let original_text = text_bytes(&bytes);
        assert_eq!(original_text.as_slice(), &[0x90]);

        let disassembled = must!(disassemble_bytes(&bytes));
        assert!(disassembled.contains(".section name=2e74657874"));
        assert!(disassembled.contains("nop"));

        let reassembled = must!(assemble_source(&disassembled, TargetSpec::x86_64()));
        let round_trip_text = text_bytes(&reassembled);
        assert_eq!(round_trip_text, original_text);

        assert!(assemble_source("nop\n", TargetSpec::x86_64()).is_err());
        assert!(assemble_source(".text\nop imm(missing)\n", TargetSpec::x86_64()).is_err());
    }

    #[test]
    fn canonical_aarch64_disassembly_requires_the_matching_target() {
        let bytes = must!(assemble_source(".text\nnop\n", TargetSpec::aarch64()));
        let disassembled = must!(disassemble_bytes(&bytes));
        assert!(disassembled.starts_with(".target arch=aarch64 endian=little ptr=64\n"));

        let mismatch = err!(assemble_source(&disassembled, TargetSpec::x86_64()));
        assert!(mismatch.contains("target directive does not match the selected target"));

        let rebuilt = must!(assemble_source(&disassembled, TargetSpec::aarch64()));
        assert_eq!(
            must!(stratum_elf::read(&rebuilt)).target(),
            TargetSpec::aarch64()
        );
        assert_eq!(text_bytes(&rebuilt), text_bytes(&bytes));
    }

    #[test]
    fn canonical_non_default_elf_targets_reassemble_their_own_disassembly() {
        for target in [TargetSpec::x86(), TargetSpec::mips(), TargetSpec::sparc64()] {
            let bytes = must!(assemble_source(".text\nnop\n", target));
            let disassembled = must!(disassemble_bytes(&bytes));
            assert!(
                disassembled.starts_with(&format!(
                    ".target arch={} endian={} ptr={}\n",
                    target.arch.name(),
                    if target.endian == stratum_oir::Endianness::Little {
                        "little"
                    } else {
                        "big"
                    },
                    target.ptr_width.bytes().saturating_mul(8)
                )),
                "{disassembled}"
            );
            #[cfg(feature = "std")]
            assert_eq!(must!(selected_source_target(&disassembled, None)), target);
            let rebuilt = must!(assemble_source(&disassembled, target));
            assert_eq!(must!(stratum_elf::read(&rebuilt)).target(), target);
        }
    }

    #[test]
    fn canonical_processor_flags_survive_elf_disassembly_and_reassembly() {
        let source = ".target arch=riscv64 endian=little ptr=64\n.elf_flags 0x5\n.text\n";
        let bytes = must!(assemble_source(source, TargetSpec::riscv64()));
        let original = must!(ElfFile::parse(&bytes));
        assert_eq!(original.header.flags, 5);

        let canonical = must!(disassemble_bytes(&bytes));
        assert!(
            canonical.starts_with(".target arch=riscv64 endian=little ptr=64\n.elf_flags 0x5\n")
        );
        let rebuilt = must!(assemble_source(&canonical, TargetSpec::riscv64()));
        assert_eq!(must!(ElfFile::parse(&rebuilt)).header.flags, 5);
    }

    #[test]
    fn canonical_linked_images_reassemble_their_derived_load_segments() {
        for kind in ["executable", "shared"] {
            let source = format!(".object_kind {kind}\n.text\nnop\n");
            let bytes = must!(assemble_source(&source, TargetSpec::x86_64()));
            let canonical = must!(disassemble_bytes(&bytes));
            assert!(canonical.starts_with(&format!(".object_kind {kind}\n")));
            let rebuilt = must!(assemble_source(&canonical, TargetSpec::x86_64()));
            assert_eq!(
                must!(stratum_elf::read(&rebuilt)).kind(),
                if kind == "executable" {
                    ObjectKind::Executable
                } else {
                    ObjectKind::Shared
                }
            );
        }

        let tls = concat!(
            ".object_kind executable\n",
            ".tls_template address=0x7000 file_size=0x1 memory_size=0x1 align=0x1\n",
            ".section name=2e7464617461 kind=data align=1 flags=rw-t address=0x7000 elf_type=progbits elf_flags=----- entsize=0 link_order=none info_link=none group=none\n",
            ".item id=0\n",
            ".dataitem bytes:01\n",
        );
        let bytes = must!(assemble_source(tls, TargetSpec::x86_64()));
        let canonical = must!(disassemble_bytes(&bytes));
        assert!(canonical.contains(".tls_template address=0x7000"));
        let rebuilt = must!(assemble_source(&canonical, TargetSpec::x86_64()));
        let object = must!(stratum_elf::read(&rebuilt));
        assert_eq!(object.kind(), ObjectKind::Executable);
        assert_eq!(some!(object.tls_template()).address, 0x7000);
    }

    #[test]
    fn duplicate_local_mapping_symbols_survive_canonical_elf_round_trip() {
        for (target, header) in [
            (
                TargetSpec::aarch64(),
                ".target arch=aarch64 endian=little ptr=64\n",
            ),
            (
                TargetSpec::riscv64(),
                ".target arch=riscv64 endian=little ptr=64\n",
            ),
        ] {
            let source = format!(
                "{header}\
.symtab id=0 name=2464 section=0 offset=0x0 size=0 binding=local kind=none flags=none\n\
.symtab id=1 name=2464 section=1 offset=0x0 size=0 binding=local kind=none flags=none\n\
.section name=2e74657874 kind=text align=1 flags=r-x address=relocatable elf_type=none elf_flags=----- entsize=0 link_order=none info_link=none group=none\n\
.item id=0\n.label symbol=0\n\
.section name=2e64617461 kind=data align=1 flags=rw- address=relocatable elf_type=none elf_flags=----- entsize=0 link_order=none info_link=none group=none\n\
.item id=1\n.label symbol=1\n"
            );
            let bytes = must!(assemble_source(&source, target));
            let canonical = must!(disassemble_bytes(&bytes));
            assert_eq!(canonical.matches("name=2464").count(), 2, "{canonical}");
            let rebuilt = must!(assemble_source(&canonical, target));
            let object = must!(stratum_elf::read(&rebuilt));
            assert_eq!(
                object
                    .symbols()
                    .filter(|(_, symbol)| object.resolve(symbol.name).ok() == Some("$d"))
                    .count(),
                2
            );
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn canonical_header_selects_the_default_target_and_rejects_conflicts_or_duplicates() {
        let header = ".target arch=aarch64 endian=little ptr=64\n.text\nnop\n";
        assert_eq!(
            must!(selected_source_target(header, None)),
            TargetSpec::aarch64()
        );
        assert_eq!(
            must!(selected_source_target(
                ".target arch=aarch64 endian=little ptr=64 ; canonical comment\n",
                None,
            )),
            TargetSpec::aarch64()
        );
        assert_eq!(
            must!(selected_source_target(header, Some(TargetSpec::aarch64()))),
            TargetSpec::aarch64()
        );
        assert!(
            err!(selected_source_target(header, Some(TargetSpec::x86_64())))
                .contains("conflicts with explicit --arch")
        );
        assert_eq!(
            must!(selected_source_target("# no header\n.text\nnop\n", None)),
            TargetSpec::x86_64()
        );
        assert_eq!(
            must!(selected_source_target(
                ".target arch=aarch64 endian=little ptr=64\n.text\n.insn opcode=0 encoding=none\n.target\n",
                None,
            )),
            TargetSpec::aarch64()
        );
        let extended = concat!(
            ".target family=arm arch=arm endian=little ptr=32 ",
            "mode=7468756d62 features=none\n.text\nnop\n"
        );
        assert_eq!(
            must!(selected_source_target(extended, None)),
            TargetSpec::arm()
        );

        for (source, expected) in [
            (
                ".target arch=aarch64 endian=little ptr=64\n.target arch=aarch64 endian=little ptr=64\n",
                "duplicate canonical target directive",
            ),
            (
                ".target arch=aarch64 endian=little\n",
                "malformed canonical target directive",
            ),
            (
                ".target arch=aarch64 endian=little ptr=64 extra=true\n",
                "malformed canonical target directive",
            ),
            (
                ".target family=arm arch=arm endian=little ptr=32 mode=none\n",
                "malformed canonical target directive",
            ),
            (
                ".target arch=unknown endian=big ptr=32\n",
                "unsupported canonical target architecture",
            ),
            (
                ".target arch=mips endian=middle ptr=32\n",
                "unsupported canonical target endianness",
            ),
            (
                ".target arch=mips endian=big ptr=24\n",
                "unsupported canonical target pointer width",
            ),
            (
                ".target arch=other(nope) endian=big ptr=32\n",
                "unsupported canonical target architecture",
            ),
            (
                ".target arch=other(0xnope) endian=big ptr=32\n",
                "malformed canonical target architecture",
            ),
        ] {
            assert!(
                err!(selected_source_target(source, None)).contains(expected),
                "{source}"
            );
        }
        assert_eq!(
            must!(selected_source_target(
                ".target arch=mips endian=big ptr=32\n",
                None
            )),
            TargetSpec::mips()
        );
        assert_eq!(
            must!(selected_source_target(
                ".target arch=other(0x7) endian=big ptr=8\n",
                None
            )),
            TargetSpec::new(
                stratum_oir::Architecture::Other(7),
                stratum_oir::Endianness::Big,
                stratum_oir::PtrWidth::W8,
            )
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn canonical_header_requires_architecture_and_key_value_fields() {
        for source in [".target\n", ".target nope\n"] {
            assert!(
                err!(selected_source_target(source, None))
                    .contains("malformed canonical target directive"),
                "{source}"
            );
        }
    }

    #[test]
    fn extended_thumb_target_from_disassembly_reassembles_without_explicit_arch() {
        let mut object = ObjectModule::new(BinaryFormat::Elf, TargetSpec::arm());
        object.set_kind(ObjectKind::Relocatable);
        let text_name = must!(object.intern(".text"));
        let text = must!(object.add_section(Section {
            name: text_name,
            kind: SectionKind::Text,
            address: 0,
            align: 2,
            flags: SectionFlags::code(),
            data: vec![0x00, 0xbf],
            size: 2,
        }));
        let mapping_name = must!(object.intern("$t"));
        must!(object.add_symbol(SymbolEntry {
            name: mapping_name,
            value: 0,
            size: 0,
            section: Some(text),
            kind: SymbolKind::None,
            binding: SymbolBinding::Local,
            flags: SymbolFlags::none(),
        }));
        let bytes = must!(stratum_elf::write(&object));
        let canonical = must!(disassemble_bytes(&bytes));
        assert!(canonical.starts_with(
            ".target family=arm arch=arm endian=little ptr=32 mode=7468756d62 features=none\n"
        ));
        #[cfg(feature = "std")]
        assert_eq!(
            must!(selected_source_target(&canonical, None)),
            TargetSpec::arm()
        );
        let rebuilt = must!(assemble_source(&canonical, TargetSpec::arm()));
        assert_eq!(text_bytes(&rebuilt), vec![0x00, 0xbf]);
    }

    #[test]
    fn disassembles_gas_property_note_and_preserves_it_when_reassembling() {
        let gas_bytes = must!(stratum_gas_as::assemble_source(".text\nnop\n", &[]));
        let gas_native = must!(ElfFile::parse(&gas_bytes));
        let gas_note = some!(gas_native.section_headers.iter().find(|header| {
            header.name.as_deref() == Some(b".note.gnu.property")
                && header.section_type == ElfSectionType::Note
        }));
        let gas_payload = some!(
            gas_native
                .sections
                .iter()
                .find(|section| section.header_index == gas_note.index)
        )
        .data
        .clone();

        let disassembled = must!(disassemble_bytes(&gas_bytes));
        assert!(disassembled.contains("elf_type=note"));
        let rebuilt = must!(assemble_source(&disassembled, TargetSpec::x86_64()));
        let rebuilt_native = must!(ElfFile::parse(&rebuilt));
        let rebuilt_note = some!(rebuilt_native.section_headers.iter().find(|header| {
            header.name.as_deref() == Some(b".note.gnu.property")
                && header.section_type == ElfSectionType::Note
        }));
        assert_eq!(
            some!(
                rebuilt_native
                    .sections
                    .iter()
                    .find(|section| section.header_index == rebuilt_note.index)
            )
            .data,
            gas_payload
        );
    }

    #[test]
    fn disassembles_gnu_ident_comment_and_preserves_merge_string_entry_metadata() {
        let gas_bytes = must!(stratum_gas_as::assemble_source(
            ".ident \"stratum-ident\"\n",
            &[]
        ));
        let original = must!(ElfFile::parse(&gas_bytes));
        let original_header = some!(
            original
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".comment"))
        );
        let original_data = some!(
            original
                .sections
                .iter()
                .find(|section| section.header_index == original_header.index)
        )
        .data
        .clone();
        assert_eq!(original_header.section_type, ElfSectionType::Progbits);
        assert!(original_header.flags.contains(ElfSectionFlags::SHF_MERGE));
        assert!(original_header.flags.contains(ElfSectionFlags::SHF_STRINGS));
        assert_eq!(original_header.entry_size, 1);

        let canonical = must!(disassemble_bytes(&gas_bytes));
        assert!(canonical.contains("name=2e636f6d6d656e74"));
        assert!(canonical.contains("elf_flags=ms--- processor_flags=0x0 entsize=1"));
        let rebuilt = must!(assemble_source(&canonical, TargetSpec::x86_64()));
        let rebuilt = must!(ElfFile::parse(&rebuilt));
        let rebuilt_header = some!(
            rebuilt
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".comment"))
        );
        let rebuilt_data = some!(
            rebuilt
                .sections
                .iter()
                .find(|section| section.header_index == rebuilt_header.index)
        );
        assert_eq!(rebuilt_header.section_type, ElfSectionType::Progbits);
        assert!(rebuilt_header.flags.contains(ElfSectionFlags::SHF_MERGE));
        assert!(rebuilt_header.flags.contains(ElfSectionFlags::SHF_STRINGS));
        assert_eq!(rebuilt_header.entry_size, 1);
        assert_eq!(rebuilt_data.data, original_data);
    }

    #[test]
    fn mergeable_nobits_sections_survive_canonical_round_trip() {
        let gas_bytes = must!(stratum_gas_as::assemble_source(
            ".section .merge_bss,\"awM\",@nobits,4\n.zero 3\n",
            &[],
        ));
        let canonical = must!(disassemble_bytes(&gas_bytes));
        assert!(canonical.contains("kind=bss"), "{canonical}");
        assert!(canonical.contains("elf_flags=m----"), "{canonical}");
        assert!(canonical.contains("entsize=4"), "{canonical}");

        let rebuilt = must!(assemble_source(&canonical, TargetSpec::x86_64()));
        let rebuilt = must!(ElfFile::parse(&rebuilt));
        let section = some!(
            rebuilt
                .section_headers
                .iter()
                .find(|header| { header.name.as_deref() == Some(b".merge_bss") })
        );
        assert_eq!(section.section_type, ElfSectionType::Nobits);
        assert!(section.flags.contains(ElfSectionFlags::SHF_MERGE));
        assert_eq!(section.entry_size, 4);
        assert_eq!(section.size, 4);
    }

    #[test]
    fn disassembles_and_reassembles_all_canonical_elf_section_attributes() {
        let source = concat!(
            ".text\n.byte 1\n",
            ".section .init_array,\"aw\",@init_array\n.quad 0\n",
            ".section .fini_array,\"aw\",@fini_array\n.quad 0\n",
            ".section .preinit_array,\"aw\",@preinit_array\n.quad 0\n",
            ".section .retained,\"awR\",@progbits\n.byte 1\n",
            ".section .excluded,\"e\",@progbits\n.byte 2\n",
            ".section .large,\"al\",@progbits\n.byte 3\n",
            ".section .ordered,\"axo\",@progbits,.text\n.byte 4\n",
        );
        let gas_bytes = must!(stratum_gas_as::assemble_source(source, &[]));
        let canonical = must!(disassemble_bytes(&gas_bytes));
        for needle in [
            "elf_type=init_array",
            "elf_type=fini_array",
            "elf_type=preinit_array",
            "elf_flags=---r-",
            "elf_flags=--x--",
            "elf_flags=----l",
            "link_order=2e74657874",
        ] {
            assert!(canonical.contains(needle), "{needle}: {canonical}");
        }

        let rebuilt = must!(assemble_source(&canonical, TargetSpec::x86_64()));
        let original = must!(ElfFile::parse(&gas_bytes));
        let rebuilt = must!(ElfFile::parse(&rebuilt));
        for name in [
            b".init_array".as_slice(),
            b".fini_array".as_slice(),
            b".preinit_array".as_slice(),
            b".retained".as_slice(),
            b".excluded".as_slice(),
            b".large".as_slice(),
            b".ordered".as_slice(),
        ] {
            let before = some!(
                original
                    .section_headers
                    .iter()
                    .find(|header| header.name.as_deref() == Some(name))
            );
            let after = some!(
                rebuilt
                    .section_headers
                    .iter()
                    .find(|header| header.name.as_deref() == Some(name))
            );
            assert_eq!(after.section_type, before.section_type, "{name:?}");
            assert_eq!(after.flags, before.flags, "{name:?}");
            assert_eq!(after.entry_size, before.entry_size, "{name:?}");
            let before_link = original
                .section_headers
                .iter()
                .find(|header| header.index == before.link)
                .and_then(|header| header.name.as_deref());
            let after_link = rebuilt
                .section_headers
                .iter()
                .find(|header| header.index == after.link)
                .and_then(|header| header.name.as_deref());
            assert_eq!(after_link, before_link, "{name:?}");
        }
    }

    #[test]
    fn disassembles_and_reassembles_a_comdat_text_group() {
        let source = concat!(
            ".section .text.foo,\"axG\",@progbits,foo,comdat\n",
            ".globl foo\n",
            ".type foo,@function\n",
            "foo:\n",
            "nop\n",
            ".size foo,.-foo\n",
        );
        let gas_bytes = must!(stratum_gas_as::assemble_source(source, &[]));
        let canonical = must!(disassemble_bytes(&gas_bytes));
        assert!(canonical.contains("name=2e746578742e666f6f"));
        assert!(canonical.contains("group=666f6f:comdat"));

        let rebuilt = must!(assemble_source(&canonical, TargetSpec::x86_64()));
        let file = must!(ElfFile::parse(&rebuilt));
        let group = some!(
            file.section_headers
                .iter()
                .find(|header| header.section_type == ElfSectionType::Group)
        );
        let member = some!(
            file.section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".text.foo"))
        );
        let symtab = some!(
            file.section_headers
                .iter()
                .find(|header| header.section_type == ElfSectionType::Symtab)
        );
        let signature = some!(
            file.symbols
                .iter()
                .find(|symbol| symbol.index == group.info)
        );
        assert_eq!(signature.table_section, symtab.index);
        let payload = &some!(
            file.sections
                .iter()
                .find(|section| section.header_index == group.index)
        )
        .data;
        assert_eq!(group.link, symtab.index);
        assert_eq!(signature.name.as_deref(), Some(b"foo".as_slice()));
        assert!(member.flags.contains(ElfSectionFlags::SHF_GROUP));
        assert_eq!(group.entry_size, 4);
        assert_eq!(payload.len(), 8);
        assert_eq!(
            u32::from_le_bytes(must!(some!(payload.get(..4)).try_into())),
            ElfGroupFlags::GRP_COMDAT.raw()
        );
        assert_eq!(
            u32::from_le_bytes(must!(some!(payload.get(4..8)).try_into())),
            member.index
        );

        let canonical_again = must!(disassemble_bytes(&rebuilt));
        assert!(canonical_again.contains("group=666f6f:comdat"));

        let implicit = must!(stratum_gas_as::assemble_source(
            ".section .rodata.sig,\"aG\",@progbits,sig,comdat\n.byte 1\n",
            &[],
        ));
        let canonical = must!(disassemble_bytes(&implicit));
        assert!(canonical.contains("group=736967:comdat"));
        let rebuilt = must!(assemble_source(&canonical, TargetSpec::x86_64()));
        let file = must!(ElfFile::parse(&rebuilt));
        let group = some!(
            file.section_headers
                .iter()
                .find(|header| header.section_type == ElfSectionType::Group)
        );
        let signature = some!(
            file.symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"sig".as_slice()))
        );
        assert_eq!(signature.section_index, group.index);
        assert_eq!(signature.bind, stratum_elf::ElfSymbolBind::Local);
    }

    #[test]
    fn disassembles_gnu_style_symbols_outside_section_storage() {
        for (source, expected_value, expected_size) in [
            (".text\nfoo:\n.byte 0\n.size foo,100\n", 0, 100),
            (".text\n.set foo,.+100\n", 100, 0),
        ] {
            let gas_bytes = must!(stratum_gas_as::assemble_source(source, &[]));
            let disassembled = must!(disassemble_bytes(&gas_bytes));
            let rebuilt = must!(assemble_source(&disassembled, TargetSpec::x86_64()));
            let object = must!(stratum_elf::read(&rebuilt));
            let symbol = some!(object.symbols().find_map(|(_, symbol)| {
                (must!(object.resolve(symbol.name)) == "foo").then_some(symbol)
            }));
            assert_eq!((symbol.value, symbol.size), (expected_value, expected_size));
        }
    }

    #[test]
    fn check_source_reports_parse_and_sema_errors() {
        let dump = must!(check_source(".text\nnop\n", TargetSpec::x86_64()));
        assert!(dump.contains("mnemonic=nop"));

        let parse_error = check_source("nop\n", TargetSpec::x86_64());
        assert!(parse_error.is_err());

        let sema_error = err!(check_source(
            ".text\nop imm(missing)\n",
            TargetSpec::x86_64()
        ));
        assert!(sema_error.contains("undefined symbol"));
    }

    #[cfg(feature = "std")]
    #[test]
    fn parse_args_accepts_assemble_and_rejects_unknown_subcommand() {
        let argv = args(&["assemble", "a.s", "-o", "a.o"]);
        let options = must!(parse_args(&argv));
        assert_eq!(
            options.command,
            Command::Assemble {
                input: PathBuf::from("a.s"),
                output: PathBuf::from("a.o"),
                target: None
            }
        );

        let unknown = parse_args(&args(&["unknown"]));
        assert!(unknown.is_err());
    }

    #[cfg(feature = "std")]
    #[test]
    fn parse_args_covers_commands_options_and_errors() {
        for bad in [
            &[][..],
            &["parse"][..],
            &["parse", "--arch"][..],
            &["parse", "--arch", "bogus-arch", "a.s"][..],
            &["parse", "--bad", "a.s"][..],
            &["parse", "a.s", "b.s"][..],
            &["assemble", "a.s"][..],
            &["assemble", "--arch"][..],
            &["assemble", "-o"][..],
            &["assemble", "-o", "a.o"][..],
            &["assemble", "-o", "a.o", "-o", "b.o", "a.s"][..],
            &["assemble", "-oa.o", "-ob.o", "a.s"][..],
            &["assemble", "--bad", "a.s", "-o", "a.o"][..],
            &["disassemble"][..],
            &["disassemble", "--bad"][..],
            &["disassemble", "a.o", "b.o"][..],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }

        for help in [
            &["--help"][..],
            &["-h"][..],
            &["parse", "--help"][..],
            &["assemble", "-h"][..],
            &["disassemble", "--help"][..],
        ] {
            assert_eq!(must!(parse_args(&args(help))).command, Command::Help);
        }

        for version in [
            &["--version"][..],
            &["-V"][..],
            &["parse", "--version"][..],
            &["assemble", "-V"][..],
            &["disassemble", "--version"][..],
        ] {
            assert_eq!(must!(parse_args(&args(version))).command, Command::Version);
        }

        for license in [
            &["--license"][..],
            &["--third-party-notices"][..],
            &["parse", "--license"][..],
            &["assemble", "--third-party-notices"][..],
            &["disassemble", "--license"][..],
        ] {
            assert_eq!(must!(parse_args(&args(license))).command, Command::License);
        }

        let parsed = must!(parse_args(&args(&["parse", "--arch=aarch64", "input.s"])));
        assert_eq!(
            parsed.command,
            Command::Parse {
                input: PathBuf::from("input.s"),
                target: Some(TargetSpec::aarch64())
            }
        );

        let parsed = must!(parse_args(&args(&["parse", "--arch", "x86_64", "input.s"])));
        assert_eq!(
            parsed.command,
            Command::Parse {
                input: PathBuf::from("input.s"),
                target: Some(TargetSpec::x86_64())
            }
        );

        let parsed = must!(parse_args(&args(&[
            "assemble",
            "--arch=aarch64",
            "-oout.o",
            "input.s"
        ])));
        assert_eq!(
            parsed.command,
            Command::Assemble {
                input: PathBuf::from("input.s"),
                output: PathBuf::from("out.o"),
                target: Some(TargetSpec::aarch64())
            }
        );

        let parsed = must!(parse_args(&args(&[
            "assemble", "--arch", "aarch64", "-o", "out.o", "input.s",
        ])));
        assert_eq!(
            parsed.command,
            Command::Assemble {
                input: PathBuf::from("input.s"),
                output: PathBuf::from("out.o"),
                target: Some(TargetSpec::aarch64())
            }
        );

        let parsed = must!(parse_args(&args(&["disassemble", "input.o"])));
        assert_eq!(
            parsed.command,
            Command::Disassemble {
                input: PathBuf::from("input.o")
            }
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn run_executes_parse_assemble_disassemble_and_error_paths() {
        let dir = temp_dir("run");
        let source = dir.join("input.s");
        let object = dir.join("input.o");
        must!(std::fs::write(&source, ".text\n_start:\nnop\n"));

        let parse = Options {
            command: Command::Parse {
                input: source.clone(),
                target: None,
            },
        };
        assert_eq!(run(&parse), 0);

        let assemble = Options {
            command: Command::Assemble {
                input: source.clone(),
                output: object.clone(),
                target: None,
            },
        };
        assert_eq!(run(&assemble), 0);
        assert!(object.exists());

        let disassemble = Options {
            command: Command::Disassemble { input: object },
        };
        assert_eq!(run(&disassemble), 0);

        let missing = Options {
            command: Command::Parse {
                input: dir.join("missing.s"),
                target: None,
            },
        };
        assert_eq!(run(&missing), 2);

        let missing_assemble = Options {
            command: Command::Assemble {
                input: dir.join("missing-assemble.s"),
                output: dir.join("missing-assemble.o"),
                target: None,
            },
        };
        assert_eq!(run(&missing_assemble), 2);

        let unreadable_assemble = Options {
            command: Command::Assemble {
                input: dir.clone(),
                output: dir.join("directory-input.o"),
                target: None,
            },
        };
        assert_eq!(run(&unreadable_assemble), 2);

        let conflicting_target = dir.join("conflicting-target.s");
        must!(std::fs::write(
            &conflicting_target,
            ".target arch=aarch64 endian=little ptr=64\n.text\nnop\n"
        ));
        let conflicting_parse = Options {
            command: Command::Parse {
                input: conflicting_target,
                target: Some(TargetSpec::x86_64()),
            },
        };
        assert_eq!(run(&conflicting_parse), 1);

        let bad_source = dir.join("bad.s");
        must!(std::fs::write(&bad_source, ".text\nbadop\n"));
        let bad_assemble = Options {
            command: Command::Assemble {
                input: bad_source,
                output: dir.join("bad.o"),
                target: None,
            },
        };
        assert_eq!(run(&bad_assemble), 1);

        let write_error = Options {
            command: Command::Assemble {
                input: source,
                output: dir.clone(),
                target: None,
            },
        };
        assert_eq!(run(&write_error), 2);

        let invalid_object = dir.join("invalid.o");
        must!(std::fs::write(&invalid_object, [0_u8, 1, 2, 3]));
        let bad_disassemble = Options {
            command: Command::Disassemble {
                input: invalid_object,
            },
        };
        assert_eq!(run(&bad_disassemble), 1);

        let missing_disassemble = Options {
            command: Command::Disassemble {
                input: dir.join("missing.o"),
            },
        };
        assert_eq!(run(&missing_disassemble), 2);

        assert_eq!(
            run(&Options {
                command: Command::Help
            }),
            0
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn run_prints_version_and_embedded_license_notices() {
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
        assert!(super::usage().contains("--license"));
        assert!(super::usage().contains("--third-party-notices"));
        assert!(super::version_info().contains("stratum-asm"));
        assert!(super::version_info().contains("Apache-2.0 OR MIT"));
        assert!(super::license_notice().contains("MIT License"));
        assert!(super::license_notice().contains("Apache License"));
        assert!(super::license_notice().contains("Third-Party Notices"));
    }

    #[cfg(feature = "std")]
    #[test]
    fn run_refuses_every_input_output_alias_without_mutating_the_source() {
        let dir = temp_dir("same-file");
        let original = ".text\nnop\n";

        let lexical = dir.join("lexical.s");
        must!(std::fs::write(&lexical, original));
        let options = Options {
            command: Command::Assemble {
                input: lexical.clone(),
                output: lexical.clone(),
                target: None,
            },
        };
        assert_eq!(run(&options), 2);
        assert_eq!(must!(std::fs::read_to_string(&lexical)), original);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let source = dir.join("symlink-source.s");
            let alias = dir.join("symlink-alias.s");
            must!(std::fs::write(&source, original));
            must!(symlink(&source, &alias));
            let options = Options {
                command: Command::Assemble {
                    input: source.clone(),
                    output: alias.clone(),
                    target: None,
                },
            };
            assert_eq!(run(&options), 2);
            assert_eq!(must!(std::fs::read_to_string(&source)), original);
            assert!(
                must!(std::fs::symlink_metadata(&alias))
                    .file_type()
                    .is_symlink()
            );

            let source = dir.join("hardlink-source.s");
            let alias = dir.join("hardlink-alias.s");
            must!(std::fs::write(&source, original));
            must!(std::fs::hard_link(&source, &alias));
            let options = Options {
                command: Command::Assemble {
                    input: source.clone(),
                    output: alias.clone(),
                    target: None,
                },
            };
            assert_eq!(run(&options), 2);
            assert_eq!(must!(std::fs::read_to_string(&source)), original);
            assert!(alias.exists());

            let loop_alias = dir.join("metadata-loop.s");
            must!(symlink(&loop_alias, &loop_alias));
            let options = Options {
                command: Command::Assemble {
                    input: source.clone(),
                    output: loop_alias,
                    target: None,
                },
            };
            assert_eq!(run(&options), 2);
            assert_eq!(must!(std::fs::read_to_string(&source)), original);

            assert!(!must!(super::paths_refer_to_same_file(
                &source,
                Path::new("/dev/null"),
            )));
        }
    }

    #[cfg(feature = "std")]
    #[test]
    fn parse_arch_supports_all_registered_families_and_triples() {
        for (name, expected) in [
            ("x86_64", TargetSpec::x86_64()),
            ("aarch64", TargetSpec::aarch64()),
            ("riscv64-linux-gnu", TargetSpec::riscv64()),
            ("nios2-elf", TargetSpec::nios2()),
            ("or1k-linux-gnu", TargetSpec::or1k()),
            ("s390x", TargetSpec::s390x()),
            ("vax", TargetSpec::vax()),
            ("z8k", TargetSpec::z8k()),
        ] {
            assert_eq!(must!(super::parse_arch(name)), expected);
        }
        assert!(super::parse_arch("nonexistent-arch").is_err());
    }

    #[cfg(feature = "std")]
    #[test]
    fn canonical_source_target_parses_16_bit_pointer_width() {
        let target = must!(super::canonical_source_target(
            ".target arch=msp430 endian=little ptr=16\n"
        ));
        assert_eq!(target, Some(TargetSpec::msp430()));
    }
}
