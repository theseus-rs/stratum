#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(feature = "std")]
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
#[cfg(any(test, feature = "std"))]
use alloc::string::ToString;
use alloc::vec::Vec;
use core::fmt::Write as _;

use stratum_asm::AsmTarget;
#[cfg(feature = "std")]
use stratum_asm::{AsmItem, DataValue, Expr};
use stratum_diagnostics::{Diagnostic, Severity};
#[cfg(feature = "std")]
use stratum_gas::{IncludeFile, IncludeLoader, assemble_with_includes};
use stratum_gas::{IncludedSource, assemble};
use stratum_gas_emit::{write_default_object, write_object};
#[cfg(feature = "std")]
use stratum_oir::{Architecture, Endianness, PtrWidth};
use stratum_oir::{BinaryFormat, TargetSpec};

#[cfg(feature = "std")]
use std::path::PathBuf;
#[cfg(feature = "std")]
use std::{eprint, eprintln, print, println};

/// The requested ELF output size.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputSize {
    /// 32-bit output (`--32`).
    Bits32,
    /// 64-bit output (`--64`), the default.
    Bits64,
    /// x32 ABI output (`--x32`).
    X32,
}

/// Recorded debug information dialect requested by the driver.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugFormat {
    /// DWARF version 2 (`--gdwarf-2`).
    Dwarf2,
    /// DWARF version 3 (`--gdwarf-3`).
    Dwarf3,
    /// DWARF version 4 (`--gdwarf-4`).
    Dwarf4,
    /// DWARF version 5 (`--gdwarf-5`).
    Dwarf5,
    /// Per-function debug sections (`--gdwarf-sections`).
    DwarfSections,
    /// STABS debug information (`--gstabs`).
    Stabs,
    /// STABS debug information with GNU extensions (`--gstabs+`).
    StabsPlus,
}

/// Recorded `--compress-debug-sections` mode.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressDebugSections {
    /// No compression option was supplied.
    Unspecified,
    /// zlib compression in the default ELF ABI form.
    Zlib,
    /// zlib compression in the GNU extension form.
    ZlibGnu,
    /// zlib compression in the generic ABI form.
    ZlibGabi,
    /// zstd compression.
    Zstd,
    /// Do not compress debug sections.
    None,
}

/// Recorded `--multibyte-handling` mode.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultibyteHandling {
    /// Allow multibyte characters.
    Allow,
    /// Warn about multibyte characters.
    Warn,
    /// Warn about multibyte characters only in symbols.
    WarnSymOnly,
}

/// Recorded `--size-check` policy.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeCheck {
    /// Treat size-check failures as errors.
    Error,
    /// Treat size-check failures as warnings.
    Warning,
}

/// Recorded `--elf-stt-common` policy.
#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfSttCommon {
    /// Emit ELF common symbols with `STT_COMMON`.
    Yes,
    /// Do not emit ELF common symbols with `STT_COMMON`.
    No,
}

/// Recorded `-a` assembly listing configuration.
#[cfg(feature = "std")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag mirrors an independent GNU as -a listing modifier"
)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListingOptions {
    /// Omit false conditionals (`-ac`).
    pub omit_false_conditionals: bool,
    /// Omit debugging directives (`-ad`).
    pub omit_debugging: bool,
    /// Include general information (`-ag`).
    pub include_general: bool,
    /// Include high-level source (`-ah`).
    pub include_high_level: bool,
    /// Include assembly (`-al`).
    pub include_assembly: bool,
    /// Include macro expansions (`-am`).
    pub include_macros: bool,
    /// Include symbols (`-as`).
    pub include_symbols: bool,
    /// Optional listing output path (`-a...=<file>`); `None` writes to standard output.
    pub output: Option<PathBuf>,
}

/// A single assembler input.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Read from standard input (the `-` operand or the no-file default).
    Stdin,
    /// Read from a named file.
    File(PathBuf),
}

/// A parsed `as`-compatible command line.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The selected top-level command.
    pub command: Command,
}

/// The top-level action requested on the command line.
#[cfg(feature = "std")]
#[expect(
    clippy::large_enum_variant,
    reason = "the assemble variant intentionally carries the parsed GNU as driver state"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Print the usage message and exit successfully.
    Help,
    /// Print the version banner and exit successfully.
    Version,
    /// Print the bundled Apache-2.0, MIT, and third-party notices and exit successfully.
    License,
    /// Assemble inputs into an object file.
    Assemble(AssembleOptions),
}

/// Fully parsed options for an assemble invocation.
#[cfg(feature = "std")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag mirrors an independent GNU as command-line toggle"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembleOptions {
    /// Input sources, in command-line order.
    pub inputs: Vec<Input>,
    /// Output object path (`-o`, default `a.out`).
    pub output: PathBuf,
    /// Include search directories (`-I`).
    pub include_dirs: Vec<PathBuf>,
    /// `--defsym` bindings seeding the pipeline.
    pub defsyms: Vec<(String, i128)>,
    /// Explicit target triple (`--target <triple>`), defaulting to `x86_64` when omitted.
    pub target: Option<String>,
    /// Explicit byte-order override (`-EL` / `-EB`).
    pub endian: Option<Endianness>,
    /// Requested output bitness/ABI override (`--32`, `--64`, `--x32`).
    pub size: Option<OutputSize>,
    /// `-march=` value, if any.
    pub march: Option<String>,
    /// RISC-V ABI selected by `-mabi=`.
    pub mabi: Option<String>,
    /// `-mcpu=` value, if any.
    pub mcpu: Option<String>,
    /// AVR machine selected by `-mmcu=`.
    pub mmcu: Option<String>,
    /// C-SKY hardware floating-point profile.
    pub hard_float: bool,
    /// Start ARM assembly in Thumb mode (`-mthumb`).
    pub thumb: bool,
    /// `-mtune=` value, if any.
    pub mtune: Option<String>,
    /// Whether debug-info generation was requested (`-g`, `--gdwarf-*`, `--gstabs*`).
    pub debug: bool,
    /// Whether warnings are emitted (`--warn`/`--no-warn`/`-W`).
    pub warnings: bool,
    /// Whether `-v`/`-V` should print the version and continue assembling.
    pub verbose: bool,
    /// Whether warnings are fatal (`--fatal-warnings`).
    pub fatal_warnings: bool,
    /// Whether to keep assembling and emit output after errors (`-Z`).
    pub keep_going: bool,
    /// Whether the PIC difference warning flag (`-K`) was requested.
    pub pic_warning: bool,
    /// Whether data should be folded into text (`-R`).
    pub fold_data_into_text: bool,
    /// Whether alignment optimization should be disabled (`-n`).
    pub no_optimize_align: bool,
    /// Whether fast mode should skip preprocessing (`-f`).
    pub fast: bool,
    /// Whether alternate macro syntax should be enabled (`--alternate`).
    pub alternate: bool,
    /// Requested debug-information dialect, if any.
    pub debug_format: Option<DebugFormat>,
    /// Requested debug-section compression mode.
    pub compress_debug_sections: CompressDebugSections,
    /// Whether output section padding should be suppressed.
    pub no_pad_sections: bool,
    /// Whether reduced memory overhead mode was requested.
    pub reduce_memory_overheads: bool,
    /// Whether section-name substitution was requested.
    pub sectname_subst: bool,
    /// Requested multibyte-character handling mode.
    pub multibyte_handling: Option<MultibyteHandling>,
    /// Assembly listing options (`-a...`), if requested.
    pub listing: Option<ListingOptions>,
    /// Listing left-hand-side width.
    pub listing_lhs_width: Option<u64>,
    /// Listing right-hand-side width.
    pub listing_rhs_width: Option<u64>,
    /// Listing continuation-line count.
    pub listing_cont_lines: Option<u64>,
    /// Requested size-check policy.
    pub size_check: Option<SizeCheck>,
    /// Requested ELF `STT_COMMON` policy.
    pub elf_stt_common: Option<ElfSttCommon>,
}

#[cfg(feature = "std")]
impl Default for AssembleOptions {
    fn default() -> Self {
        Self {
            inputs: Vec::new(),
            output: PathBuf::from("a.out"),
            include_dirs: Vec::new(),
            defsyms: Vec::new(),
            target: None,
            endian: None,
            size: None,
            march: None,
            mabi: None,
            mcpu: None,
            mmcu: None,
            hard_float: false,
            thumb: false,
            mtune: None,
            debug: false,
            warnings: true,
            verbose: false,
            fatal_warnings: false,
            keep_going: false,
            pic_warning: false,
            fold_data_into_text: false,
            no_optimize_align: false,
            fast: false,
            alternate: false,
            debug_format: None,
            compress_debug_sections: CompressDebugSections::Unspecified,
            no_pad_sections: false,
            reduce_memory_overheads: false,
            sectname_subst: false,
            multibyte_handling: None,
            listing: None,
            listing_lhs_width: None,
            listing_rhs_width: None,
            listing_cont_lines: None,
            size_check: None,
            elf_stt_common: None,
        }
    }
}

/// Control flow result of consuming one argument.
#[cfg(feature = "std")]
enum Flow {
    /// Continue parsing the remaining arguments.
    Continue,
    /// Stop and report `--help`.
    Help,
    /// Stop and report `--version`.
    Version,
    /// Stop and report `--license` / `--third-party-notices`.
    License,
}

/// Expands `@file` response-file arguments into a flat argument list.
///
/// Each `@file` operand is replaced by the whitespace-separated tokens read from `file`. Nested
/// `@file` references inside a response file are expanded recursively.
///
/// # Errors
///
/// Returns a human-readable message if a response file cannot be read.
#[cfg(feature = "std")]
pub fn expand_response_files(args: &[String]) -> Result<Vec<String>, String> {
    expand_response_files_with_budget(args, ResponseBudget::default())
}

#[cfg(feature = "std")]
const MAX_RESPONSE_FILE_DEPTH: usize = 64;

#[cfg(feature = "std")]
const MAX_RESPONSE_FILE_ARGUMENTS: usize = 64 * 1024;

#[cfg(feature = "std")]
const MAX_RESPONSE_FILE_BYTES: usize = 64 * 1024 * 1024;

#[cfg(feature = "std")]
const RESPONSE_FILE_LIMIT_ERROR: &str =
    "argument-file expansion exceeds the cumulative argument or byte limit";

#[cfg(feature = "std")]
const MAX_INCLUDED_SOURCE_BYTES: usize = 64 * 1024 * 1024;

#[cfg(feature = "std")]
const MAX_INPUT_SOURCE_BYTES: usize = 64 * 1024 * 1024;

#[cfg(feature = "std")]
const INPUT_SOURCE_LIMIT_ERROR: &str =
    "input source exceeds the 67108864-byte cumulative resource limit";

#[cfg(feature = "std")]
#[derive(Debug, Clone, Copy)]
struct ResponseBudget {
    remaining_arguments: usize,
    remaining_bytes: usize,
}

#[cfg(feature = "std")]
impl ResponseBudget {
    const fn new(arguments: usize, bytes: usize) -> Self {
        Self {
            remaining_arguments: arguments,
            remaining_bytes: bytes,
        }
    }

    fn consume_argument(&mut self, argument: &str) -> Result<(), String> {
        self.remaining_arguments = self
            .remaining_arguments
            .checked_sub(1)
            .ok_or_else(response_file_limit_error)?;
        self.consume_bytes(argument.len())
    }

    fn consume_bytes(&mut self, bytes: usize) -> Result<(), String> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(bytes)
            .ok_or_else(response_file_limit_error)?;
        Ok(())
    }
}

#[cfg(feature = "std")]
impl Default for ResponseBudget {
    fn default() -> Self {
        Self::new(MAX_RESPONSE_FILE_ARGUMENTS, MAX_RESPONSE_FILE_BYTES)
    }
}

#[cfg(feature = "std")]
fn response_file_limit_error() -> String {
    String::from(RESPONSE_FILE_LIMIT_ERROR)
}

#[cfg(feature = "std")]
fn expand_response_files_with_budget(
    args: &[String],
    budget: ResponseBudget,
) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut active = Vec::new();
    let mut budget = budget;
    for arg in args {
        expand_response_file_argument(arg, &mut active, &mut budget, &mut out)?;
    }
    Ok(out)
}

#[cfg(feature = "std")]
fn expand_response_file_argument(
    argument: &str,
    active: &mut Vec<PathBuf>,
    budget: &mut ResponseBudget,
    out: &mut Vec<String>,
) -> Result<(), String> {
    budget.consume_argument(argument)?;
    let Some(path) = argument.strip_prefix('@') else {
        return push_response_argument(out, argument);
    };

    let Ok(canonical) = std::fs::canonicalize(path) else {
        return push_response_argument(out, argument);
    };
    if active.contains(&canonical) {
        return Err(format!(
            "cyclic argument-file reference involving {}",
            canonical.display()
        ));
    }
    if active.len() >= MAX_RESPONSE_FILE_DEPTH {
        return Err(format!(
            "argument-file nesting exceeds {MAX_RESPONSE_FILE_DEPTH} levels at {}",
            canonical.display()
        ));
    }

    let Some(contents) = read_response_file(&canonical, budget)? else {
        return push_response_argument(out, argument);
    };
    active.push(canonical);
    let expanded = for_each_response_argument(&contents, |token| {
        expand_response_file_argument(token, active, budget, out)
    });
    active.pop();
    expanded
}

#[cfg(feature = "std")]
fn push_response_argument(out: &mut Vec<String>, argument: &str) -> Result<(), String> {
    push_response_argument_with_reserves(out, argument, 1, argument.len())
}

#[cfg(feature = "std")]
fn push_response_argument_with_reserves(
    out: &mut Vec<String>,
    argument: &str,
    output_reserve: usize,
    argument_reserve: usize,
) -> Result<(), String> {
    if out.try_reserve(output_reserve).is_err() {
        return Err(response_file_limit_error());
    }
    let mut owned = String::new();
    if owned.try_reserve(argument_reserve).is_err() {
        return Err(response_file_limit_error());
    }
    owned.push_str(argument);
    out.push(owned);
    Ok(())
}

#[cfg(feature = "std")]
fn push_response_character(
    token: &mut String,
    ch: char,
    started: &mut bool,
    reserve: usize,
) -> Result<(), String> {
    if token.try_reserve(reserve).is_err() {
        return Err(response_file_limit_error());
    }
    token.push(ch);
    *started = true;
    Ok(())
}

#[cfg(feature = "std")]
fn for_each_response_argument(
    contents: &str,
    mut consume: impl FnMut(&str) -> Result<(), String>,
) -> Result<(), String> {
    for_each_response_argument_with_reserve(contents, &mut consume, None)
}

#[cfg(feature = "std")]
fn for_each_response_argument_with_reserve(
    contents: &str,
    consume: &mut dyn FnMut(&str) -> Result<(), String>,
    forced_character_reserve: Option<usize>,
) -> Result<(), String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Quote {
        None,
        Single,
        Double,
    }

    let mut token = String::new();
    let mut quote = Quote::None;
    let mut started = false;
    let mut chars = contents.chars();
    while let Some(ch) = chars.next() {
        match quote {
            Quote::None if ch.is_ascii_whitespace() => {
                if started {
                    consume(&token)?;
                    token.clear();
                    started = false;
                }
            }
            Quote::None if ch == '\'' => {
                quote = Quote::Single;
                started = true;
            }
            Quote::None if ch == '"' => {
                quote = Quote::Double;
                started = true;
            }
            Quote::Single if ch == '\'' => quote = Quote::None,
            Quote::Double if ch == '"' => quote = Quote::None,
            Quote::None | Quote::Double if ch == '\\' => {
                let Some(escaped) = chars.next() else {
                    break;
                };
                if escaped != '\n' {
                    let reserve = match forced_character_reserve {
                        Some(forced) => forced,
                        None => escaped.len_utf8(),
                    };
                    push_response_character(&mut token, escaped, &mut started, reserve)?;
                }
            }
            _ => {
                let reserve = match forced_character_reserve {
                    Some(forced) => forced,
                    None => ch.len_utf8(),
                };
                push_response_character(&mut token, ch, &mut started, reserve)?;
            }
        }
    }
    if started {
        consume(&token)?;
    }
    Ok(())
}

#[cfg(feature = "std")]
fn read_response_file(
    canonical: &std::path::Path,
    budget: &mut ResponseBudget,
) -> Result<Option<String>, String> {
    use std::io::Read as _;

    let Ok(file) = std::fs::File::open(canonical) else {
        return Ok(None);
    };
    let limit = u64::try_from(budget.remaining_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    if file.take(limit).read_to_end(&mut bytes).is_err() {
        return Ok(None);
    }
    if bytes.len() > budget.remaining_bytes {
        return Err(response_file_limit_error());
    }
    budget.remaining_bytes -= bytes.len();
    match String::from_utf8(bytes) {
        Ok(contents) => Ok(Some(contents)),
        Err(err) => Err(format!(
            "cannot read argument file {}: {err}",
            canonical.display()
        )),
    }
}

/// Parses `as`-compatible command-line arguments (excluding the program name).
///
/// # Errors
///
/// Returns a human-readable message when an option is unknown, is missing a required value, or
/// carries a malformed value.
#[cfg(feature = "std")]
pub fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut options = AssembleOptions::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            options
                .inputs
                .extend(iter.map(|input| Input::File(PathBuf::from(input))));
            break;
        }
        match parse_one(arg, &mut iter, &mut options)? {
            Flow::Continue => {}
            Flow::Help => {
                return Ok(Options {
                    command: Command::Help,
                });
            }
            Flow::Version => {
                return Ok(Options {
                    command: Command::Version,
                });
            }
            Flow::License => {
                return Ok(Options {
                    command: Command::License,
                });
            }
        }
    }
    if options.inputs.is_empty() {
        options.inputs.push(Input::Stdin);
    }
    Ok(Options {
        command: Command::Assemble(options),
    })
}

#[cfg(feature = "std")]
fn parse_one<'a>(
    arg: &'a str,
    iter: &mut impl Iterator<Item = &'a String>,
    options: &mut AssembleOptions,
) -> Result<Flow, String> {
    match arg {
        "--help" | "-h" => return Ok(Flow::Help),
        "--version" | "-version" => return Ok(Flow::Version),
        "--license" | "--third-party-notices" => return Ok(Flow::License),
        "-v" | "-V" => options.verbose = true,
        "-o" => options.output = PathBuf::from(next_arg(iter, "-o requires an output file")?),
        "-I" => {
            options
                .include_dirs
                .push(PathBuf::from(next_arg(iter, "-I requires a directory")?));
        }
        "--target" => {
            let value = next_arg(iter, "--target requires a target triple")?;
            options.target = Some(parse_non_empty_option("--target", value)?);
        }
        "--defsym" => {
            let spec = next_arg(iter, "--defsym requires SYM=VAL")?;
            let parsed = parse_defsym(spec)?;
            options.defsyms.push(parsed);
        }
        "-EL" => options.endian = Some(Endianness::Little),
        "-EB" => options.endian = Some(Endianness::Big),
        "-mhard-float" => options.hard_float = true,
        "-mthumb" => options.thumb = true,
        "--32" => options.size = Some(OutputSize::Bits32),
        "--64" => options.size = Some(OutputSize::Bits64),
        "--x32" => options.size = Some(OutputSize::X32),
        "-g" => options.debug = true,
        "--gdwarf-2" => {
            options.debug = true;
            options.debug_format = Some(DebugFormat::Dwarf2);
        }
        "--gdwarf-3" => {
            options.debug = true;
            options.debug_format = Some(DebugFormat::Dwarf3);
        }
        "--gdwarf-4" => {
            options.debug = true;
            options.debug_format = Some(DebugFormat::Dwarf4);
        }
        "--gdwarf-5" => {
            options.debug = true;
            options.debug_format = Some(DebugFormat::Dwarf5);
        }
        "--gdwarf-sections" => {
            options.debug = true;
            options.debug_format = Some(DebugFormat::DwarfSections);
        }
        "--gstabs" => {
            options.debug = true;
            options.debug_format = Some(DebugFormat::Stabs);
        }
        "--gstabs+" => {
            options.debug = true;
            options.debug_format = Some(DebugFormat::StabsPlus);
        }
        "--compress-debug-sections" => {
            options.compress_debug_sections = CompressDebugSections::Zlib;
        }
        "--nocompress-debug-sections" => {
            options.compress_debug_sections = CompressDebugSections::None;
        }
        "-W" | "--no-warn" => {
            options.warnings = false;
            options.fatal_warnings = false;
        }
        "--warn" => {
            options.warnings = true;
            options.fatal_warnings = false;
        }
        "--fatal-warnings" => {
            options.warnings = true;
            options.fatal_warnings = true;
        }
        "-Z" => options.keep_going = true,
        "-K" => options.pic_warning = true,
        "-R" => options.fold_data_into_text = true,
        "-n" => options.no_optimize_align = true,
        "-f" => options.fast = true,
        "--alternate" => options.alternate = true,
        "--no-pad-sections" => options.no_pad_sections = true,
        "--reduce-memory-overheads" => options.reduce_memory_overheads = true,
        "--sectname-subst" => options.sectname_subst = true,
        "-s" => return Err("option `-s` is ambiguous".to_string()),
        "-w" | "-X" | "-Qy" | "-Qn" | "-k" | "--divide" | "-nocpp" => {}
        "-" => options.inputs.push(Input::Stdin),
        other => return parse_prefixed(other, options),
    }
    Ok(Flow::Continue)
}

#[cfg(feature = "std")]
fn parse_prefixed(arg: &str, options: &mut AssembleOptions) -> Result<Flow, String> {
    if let Some(value) = arg.strip_prefix("-o") {
        options.output = PathBuf::from(value);
    } else if let Some(value) = arg.strip_prefix("-I") {
        options.include_dirs.push(PathBuf::from(value));
    } else if let Some(value) = arg.strip_prefix("--target=") {
        options.target = Some(parse_non_empty_option("--target", value)?);
    } else if let Some(value) = arg.strip_prefix("--defsym=") {
        let parsed = parse_defsym(value)?;
        options.defsyms.push(parsed);
    } else if let Some(value) = arg.strip_prefix("-march=") {
        options.march = Some(parse_non_empty_option("-march", value)?);
    } else if let Some(value) = arg.strip_prefix("-mabi=") {
        options.mabi = Some(parse_non_empty_option("-mabi", value)?);
    } else if let Some(value) = arg.strip_prefix("-mcpu=") {
        options.mcpu = Some(parse_non_empty_option("-mcpu", value)?);
    } else if let Some(value) = arg.strip_prefix("-mmcu=") {
        options.mmcu = Some(parse_non_empty_option("-mmcu", value)?);
    } else if let Some(value) = arg.strip_prefix("-mtune=") {
        options.mtune = Some(parse_non_empty_option("-mtune", value)?);
    } else if let Some(value) = arg.strip_prefix("--compress-debug-sections=") {
        options.compress_debug_sections = parse_compress_debug_sections(value)?;
    } else if let Some(value) = arg.strip_prefix("--multibyte-handling=") {
        options.multibyte_handling = Some(parse_multibyte_handling(value)?);
    } else if let Some(value) = arg.strip_prefix("--listing-lhs-width=") {
        options.listing_lhs_width = Some(parse_u64_option("--listing-lhs-width", value)?);
    } else if let Some(value) = arg.strip_prefix("--listing-rhs-width=") {
        options.listing_rhs_width = Some(parse_u64_option("--listing-rhs-width", value)?);
    } else if let Some(value) = arg.strip_prefix("--listing-cont-lines=") {
        options.listing_cont_lines = Some(parse_u64_option("--listing-cont-lines", value)?);
    } else if let Some(value) = arg.strip_prefix("--size-check=") {
        options.size_check = Some(parse_size_check(value)?);
    } else if let Some(value) = arg.strip_prefix("--hash-size=") {
        let _ignored = parse_u64_option("--hash-size", value)?;
    } else if let Some(value) = arg.strip_prefix("--elf-stt-common=") {
        options.elf_stt_common = Some(parse_elf_stt_common(value)?);
    } else if let Some(rest) = arg.strip_prefix("-a") {
        parse_listing_option(arg, rest, options)?;
    } else if arg.starts_with('-') {
        return Err(format!("unknown option `{arg}`"));
    } else {
        options.inputs.push(Input::File(PathBuf::from(arg)));
    }
    Ok(Flow::Continue)
}

#[cfg(feature = "std")]
fn parse_non_empty_option(flag: &str, value: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err(format!("invalid {flag} value `` (must not be empty)"));
    }
    Ok(value.to_string())
}

#[cfg(feature = "std")]
fn parse_u64_option(flag: &str, value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|_| format!("invalid {flag} value `{value}`"))
}

#[cfg(feature = "std")]
fn parse_compress_debug_sections(value: &str) -> Result<CompressDebugSections, String> {
    match value {
        "none" => Ok(CompressDebugSections::None),
        "zlib" => Ok(CompressDebugSections::Zlib),
        "zlib-gnu" => Ok(CompressDebugSections::ZlibGnu),
        "zlib-gabi" => Ok(CompressDebugSections::ZlibGabi),
        "zstd" => Ok(CompressDebugSections::Zstd),
        _ => Err(format!("invalid --compress-debug-sections value `{value}`")),
    }
}

#[cfg(feature = "std")]
fn parse_multibyte_handling(value: &str) -> Result<MultibyteHandling, String> {
    match value {
        "allow" => Ok(MultibyteHandling::Allow),
        "warn" => Ok(MultibyteHandling::Warn),
        "warn_sym_only" | "warn-sym-only" => Ok(MultibyteHandling::WarnSymOnly),
        _ => Err(format!("invalid --multibyte-handling value `{value}`")),
    }
}

#[cfg(feature = "std")]
fn parse_size_check(value: &str) -> Result<SizeCheck, String> {
    match value {
        "error" => Ok(SizeCheck::Error),
        "warning" => Ok(SizeCheck::Warning),
        _ => Err(format!("invalid --size-check value `{value}`")),
    }
}

#[cfg(feature = "std")]
fn parse_listing_option(
    arg: &str,
    rest: &str,
    options: &mut AssembleOptions,
) -> Result<(), String> {
    let (flags, output) = match rest.split_once('=') {
        Some((_, "")) => {
            return Err(format!(
                "invalid listing option `{arg}` (empty output file)"
            ));
        }
        Some((flags, file)) => (flags, Some(PathBuf::from(file))),
        None => (rest, None),
    };
    let listing = options.listing.get_or_insert_with(ListingOptions::default);
    if flags.is_empty() {
        listing.include_high_level = true;
        listing.include_assembly = true;
        listing.include_symbols = true;
    } else {
        for ch in flags.chars() {
            match ch {
                'c' => listing.omit_false_conditionals = true,
                'd' => listing.omit_debugging = true,
                'g' => listing.include_general = true,
                'h' => listing.include_high_level = true,
                'l' => listing.include_assembly = true,
                'm' => listing.include_macros = true,
                's' => listing.include_symbols = true,
                _ => return Err(format!("invalid listing option `{arg}`")),
            }
        }
    }
    if let Some(path) = output {
        listing.output = Some(path);
    }
    Ok(())
}

#[cfg(feature = "std")]
fn parse_elf_stt_common(value: &str) -> Result<ElfSttCommon, String> {
    match value {
        "yes" => Ok(ElfSttCommon::Yes),
        "no" => Ok(ElfSttCommon::No),
        _ => Err(format!("invalid --elf-stt-common value `{value}`")),
    }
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
fn parse_defsym(spec: &str) -> Result<(String, i128), String> {
    let Some((name, value)) = spec.split_once('=') else {
        return Err(format!("invalid --defsym `{spec}` (expected SYM=VAL)"));
    };
    if name.is_empty() {
        return Err(format!("invalid --defsym `{spec}` (empty symbol name)"));
    }
    let value =
        parse_defsym_prefix(value).ok_or_else(|| format!("invalid --defsym value `{value}`"))?;
    Ok((name.to_string(), value))
}

#[cfg(feature = "std")]
fn parse_defsym_prefix(text: &str) -> Option<i128> {
    let text = text.trim_start_matches(char::is_whitespace);
    let (negative, unsigned) = if let Some(unsigned) = text.strip_prefix('-') {
        (true, unsigned)
    } else if let Some(unsigned) = text.strip_prefix('+') {
        (false, unsigned)
    } else {
        (false, text)
    };
    let bytes = unsigned.as_bytes();
    let hexadecimal_digits = unsigned
        .strip_prefix("0x")
        .or_else(|| unsigned.strip_prefix("0X"))
        .filter(|digits| digits.as_bytes().first().is_some_and(u8::is_ascii_hexdigit));
    let (digits, radix) = if let Some(digits) = hexadecimal_digits {
        (digits, 16_u32)
    } else if bytes.first() == Some(&b'0') {
        (unsigned, 8)
    } else {
        (unsigned, 10)
    };

    let mut value = 0_u64;
    let mut consumed = false;
    let mut overflowed = false;
    for byte in digits.bytes() {
        let Some(digit) = char::from(byte).to_digit(radix) else {
            break;
        };
        consumed = true;
        if overflowed {
            continue;
        }
        let next = value
            .checked_mul(u64::from(radix))
            .and_then(|scaled| scaled.checked_add(u64::from(digit)));
        if let Some(next) = next {
            value = next;
        } else {
            value = u64::MAX;
            overflowed = true;
        }
    }
    if !consumed {
        return None;
    }
    if negative && !overflowed {
        value = value.wrapping_neg();
    }
    Some(i128::from(value))
}

#[cfg(feature = "std")]
#[cfg(test)]
fn parse_int(text: &str) -> Option<i128> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(stripped) => (true, stripped),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let magnitude = match rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        Some(hex) => i128::from_str_radix(hex, 16).ok()?,
        None if rest.len() > 1 && rest.starts_with('0') => i128::from_str_radix(rest, 8).ok()?,
        None => rest.parse::<i128>().ok()?,
    };
    Some(if negative { -magnitude } else { magnitude })
}

/// Returns the usage message printed for `--help`.
#[must_use]
#[cfg(feature = "std")]
pub fn usage() -> String {
    let mut text = String::from("usage: stratum-gas-as [options] [file...]\n");
    text.push_str("  -o <file>                     write output to <file> (default a.out)\n");
    text.push_str(
        "  -I <dir>                      add <dir> to the .include/.incbin search path\n",
    );
    text.push_str(
        "  --target <triple>             select target architecture and container format\n",
    );
    text.push_str("  -EL | -EB                     override byte order to little- or big-endian\n");
    text.push_str("  --32 | --64 | --x32           select 32-bit, 64-bit, or x32 ABI output\n");
    text.push_str("  --defsym SYM=VAL              define symbol SYM with integer value VAL\n");
    text.push_str("  -g, --gdwarf-2..5, --gstabs+  enable debug information dialect\n");
    text.push_str("  --compress-debug-sections[=M] select debug section compression mode\n");
    text.push_str("  --nocompress-debug-sections   disable debug section compression\n");
    text.push_str("  -march=<A>, -mcpu=<C>, -mtune=<T>  record target architecture/CPU tuning\n");
    text.push_str("  -mmcu=<M>                     select AVR architecture (avr2, avr3, avr5)\n");
    text.push_str("  -mthumb                       start ARM assembly in Thumb mode\n");
    text.push_str("  -mcpu=ck860f -mhard-float     select C-SKY CK860F with floating point\n");
    text.push_str("  -march=rv... -mabi=<ABI>      select RISC-V ISA and ABI\n");
    text.push_str("  -a[cdghlms]*[=<file>]         emit an assembly listing to stdout or <file>\n");
    text.push_str("  --listing-lhs-width=<N>       set listing hex column width\n");
    text.push_str("  --listing-rhs-width=<N>       set listing source column width\n");
    text.push_str("  --listing-cont-lines=<N>      set maximum listing continuation lines\n");
    text.push_str("  -R                            fold .data sections into .text\n");
    text.push_str("  --alternate                   start in alternate macro syntax (.altmacro)\n");
    text.push_str("  -n, -f, -K                    disable align opt, fast mode, PIC warning\n");
    text.push_str("  --no-pad-sections             suppress section tail padding\n");
    text.push_str("  --sectname-subst              enable section-name macro substitution\n");
    text.push_str("  --multibyte-handling=<M>      allow|warn|warn_sym_only\n");
    text.push_str("  --size-check=error|warning    select ELF .size check policy\n");
    text.push_str("  --elf-stt-common=yes|no       select the ELF common-symbol type\n");
    text.push_str("  -W, --no-warn                 suppress warnings\n");
    text.push_str("  --warn                        emit warnings (default)\n");
    text.push_str("  --fatal-warnings              treat warnings as errors\n");
    text.push_str("  -Z                            emit output even after errors\n");
    text.push_str("  @file                         read options from <file>\n");
    text.push_str("  -                             read assembly from standard input\n");
    text.push_str("  -v, -V                        print version information and continue\n");
    text.push_str("  --version, -version           print version information and exit\n");
    text.push_str(
        "  --license, --third-party-notices  print license and third-party notices and exit\n",
    );
    text.push_str("  -h, --help                    print this help text\n");
    text
}

/// Returns the version banner and license summary printed for `--version`.
#[must_use]
#[cfg(feature = "std")]
pub fn version() -> String {
    format!(
        "Stratum assembler (GNU as compatible) {} (Apache-2.0 OR MIT; run `stratum-gas-as --license` for full license and third-party notices)",
        env!("CARGO_PKG_VERSION")
    )
}

/// Returns the embedded Apache-2.0, MIT, and third-party notices bundled in `stratum-gas-as`.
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

/// Assembles GAS `source` into ELF object bytes for x86-64, seeding `defsyms`.
///
/// This is a convenience wrapper around [`assemble_source_for_target`] targeting
/// [`TargetSpec::x86_64`].
///
/// # Errors
///
/// Returns rendered diagnostics when the frontend reports errors, or a rendered emission error
/// when the object writer rejects the module.
pub fn assemble_source(source: &str, defsyms: &[(String, i128)]) -> Result<Vec<u8>, String> {
    assemble_source_for_target(source, TargetSpec::x86_64(), defsyms)
}

/// Assembles GAS `source` for `target` into its default object container, seeding `defsyms`.
///
/// Runs [`stratum_gas::assemble`] and writes the resulting module with
/// [`stratum_gas_emit::write_default_object`].
///
/// # Errors
///
/// Returns rendered diagnostics when the frontend reports errors, or a rendered emission error
/// when the object writer rejects the module.
pub fn assemble_source_for_target(
    source: &str,
    target: TargetSpec,
    defsyms: &[(String, i128)],
) -> Result<Vec<u8>, String> {
    let target = AsmTarget::from_spec(target);
    let options = build_pipeline_options(defsyms);
    let result = assemble(source, target, &options);
    if result.has_errors() {
        return Err(render_diagnostics_gas(
            "{standard input}",
            source,
            &result.diagnostics,
            true,
        ));
    }
    emit_object(&result.module, &result.layout, None)
}

fn build_pipeline_options(defsyms: &[(String, i128)]) -> stratum_gas::Options {
    let mut options = stratum_gas::Options::new();
    for (name, value) in defsyms {
        options = options.with_define(name.clone(), *value);
    }
    options
}

fn emit_object(
    module: &stratum_gas::AsmModule,
    layout: &stratum_gas::Layout,
    format: Option<BinaryFormat>,
) -> Result<Vec<u8>, String> {
    let result = match format {
        Some(format) => write_object(module, layout, format),
        None => write_default_object(module, layout),
    };
    match result {
        Ok(bytes) => Ok(bytes),
        Err(err) => Err(format!("error: {err}")),
    }
}

#[cfg(feature = "std")]
fn detect_binary_format(triple: &str) -> Option<BinaryFormat> {
    if triple.contains("-darwin") || triple.contains("-apple-") {
        Some(BinaryFormat::MachO)
    } else if triple.contains("-windows")
        || triple.contains("-mingw")
        || triple.contains("-pe")
        || triple.contains("-coff")
    {
        Some(BinaryFormat::Pe)
    } else if triple.starts_with("wasm32") || triple.starts_with("wasm64") {
        Some(if triple.ends_with("-elf") {
            BinaryFormat::Elf
        } else {
            BinaryFormat::Wasm
        })
    } else {
        None
    }
}

#[cfg(feature = "std")]
fn apply_output_size(spec: TargetSpec, size: OutputSize) -> Result<TargetSpec, String> {
    let pairs = [
        (Architecture::X86, Architecture::X86_64),
        (Architecture::Riscv32, Architecture::Riscv64),
        (Architecture::LoongArch32, Architecture::LoongArch64),
        (Architecture::Mips, Architecture::Mips64),
        (Architecture::PowerPc, Architecture::PowerPc64),
        (Architecture::Sparc, Architecture::Sparc64),
        (Architecture::PaRisc, Architecture::PaRisc64),
        (Architecture::Wasm32, Architecture::Wasm64),
    ];
    match size {
        OutputSize::Bits32 => {
            if let Some(&(arch32, _)) = pairs
                .iter()
                .find(|&&(arch32, arch64)| spec.arch == arch32 || spec.arch == arch64)
            {
                return Ok(TargetSpec::new(arch32, spec.endian, PtrWidth::W32));
            }
            if spec.ptr_width == PtrWidth::W32 {
                Ok(spec)
            } else {
                Err(format!(
                    "error: --32 is not supported for target `{}`",
                    spec.arch.name()
                ))
            }
        }
        OutputSize::Bits64 => {
            if let Some(&(_, arch64)) = pairs
                .iter()
                .find(|&&(arch32, arch64)| spec.arch == arch32 || spec.arch == arch64)
            {
                return Ok(TargetSpec::new(arch64, spec.endian, PtrWidth::W64));
            }
            if spec.ptr_width == PtrWidth::W64 {
                Ok(spec)
            } else {
                Err(format!(
                    "error: --64 is not supported for target `{}`",
                    spec.arch.name()
                ))
            }
        }
        OutputSize::X32 => {
            if matches!(spec.arch, Architecture::X86_64 | Architecture::X86) {
                Ok(TargetSpec::new(
                    Architecture::X86_64,
                    spec.endian,
                    PtrWidth::W32,
                ))
            } else {
                Err(format!(
                    "error: --x32 is not supported for target `{}`",
                    spec.arch.name()
                ))
            }
        }
    }
}

#[cfg(feature = "std")]
fn resolve_target(options: &AssembleOptions) -> Result<(TargetSpec, Option<BinaryFormat>), String> {
    let (mut spec, format) = match options.target.as_deref() {
        Some(triple) => {
            let spec = TargetSpec::from_triple(triple)
                .ok_or_else(|| format!("error: unknown target `{triple}`"))?;
            (spec, detect_binary_format(triple))
        }
        None => (TargetSpec::x86_64(), None),
    };
    if let Some(size) = options.size {
        spec = apply_output_size(spec, size)?;
    }
    if matches!(spec.arch, Architecture::Riscv32 | Architecture::Riscv64)
        && let Some(march) = options.march.as_deref()
    {
        let size = if march.starts_with("rv32") {
            OutputSize::Bits32
        } else {
            OutputSize::Bits64
        };
        if options.size.is_some_and(|requested| requested != size) {
            return Err(String::from(
                "error: RISC-V -march conflicts with output size",
            ));
        }
        spec = apply_output_size(spec, size)?;
    }
    if let Some(endian) = options.endian {
        spec.endian = endian;
    }
    Ok((spec, format))
}

#[cfg(feature = "std")]
fn riscv_profile(
    options: &AssembleOptions,
    arch: Architecture,
) -> Result<Option<stratum_gas::RiscvProfile>, String> {
    let default = match arch {
        Architecture::Riscv32 => "rv32g",
        Architecture::Riscv64 => "rv64imafd",
        _ if options.mabi.is_some() => {
            return Err(String::from("error: -mabi requires a RISC-V target"));
        }
        _ => return Ok(None),
    };
    let march = options.march.as_deref().unwrap_or(default);
    stratum_gas::RiscvProfile::new(march, options.mabi.as_deref())
        .map(Some)
        .ok_or_else(|| {
            format!("error: unsupported RISC-V architecture or incompatible ABI for `{march}`")
        })
}

fn render_diagnostics_gas(
    name: &str,
    source: &str,
    diagnostics: &[Diagnostic],
    warnings: bool,
) -> String {
    let origins = [InputOrigin {
        start: 0,
        end: source.len(),
        name: String::from(name),
        line_base: 0,
    }];
    render_diagnostics_gas_with_origins(name, source, diagnostics, warnings, &origins, &[])
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct InputOrigin {
    start: usize,
    end: usize,
    name: String,
    line_base: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DiagnosticDisplaySource {
    Fallback,
    Input(usize),
    Included(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DiagnosticLineSource {
    FullInput,
    Input(usize),
    Included(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DiagnosticLocation {
    display_source: DiagnosticDisplaySource,
    line_source: Option<DiagnosticLineSource>,
    offset: usize,
    line: Option<usize>,
    has_label: bool,
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn render_diagnostics_gas_with_origins(
    fallback_name: &str,
    source: &str,
    diagnostics: &[Diagnostic],
    warnings: bool,
    origins: &[InputOrigin],
    included_sources: &[IncludedSource],
) -> String {
    let mut included_index: Vec<_> = included_sources
        .iter()
        .enumerate()
        .map(|(index, included)| (included.file, index))
        .collect();
    included_index.sort_by_key(|(file, _)| *file);
    let mut locations = Vec::new();
    let mut selected_diagnostics = Vec::new();
    for diagnostic in diagnostics {
        if is_print_output(diagnostic) {
            continue;
        }
        if !warnings && diagnostic.severity() == Severity::Warning {
            continue;
        }
        let label = diagnostic.labels().first();
        let offset = label
            .and_then(|label| usize::try_from(label.span.start()).ok())
            .unwrap_or(0);
        let included = label.and_then(|label| {
            let file = label.span.file();
            let position = included_index.partition_point(|(candidate, _)| *candidate < file);
            included_index
                .get(position)
                .filter(|(candidate, _)| *candidate == file)
                .map(|(_, index)| *index)
        });
        let origin = label
            .filter(|label| label.span.file().raw() == 0)
            .and_then(|_| find_input_origin(origins, offset, source.len()));
        let display_source = included.map_or_else(
            || {
                origin.map_or(
                    DiagnosticDisplaySource::Fallback,
                    DiagnosticDisplaySource::Input,
                )
            },
            DiagnosticDisplaySource::Included,
        );
        let line_source = label.and_then(|label| {
            if let Some(index) = included {
                included_sources
                    .get(index)
                    .is_some_and(|included| offset <= included.source.len())
                    .then_some(DiagnosticLineSource::Included(index))
            } else if let Some(index) = origin
                && origins
                    .get(index)
                    .is_some_and(|input| source.get(input.start..input.end).is_some())
            {
                Some(DiagnosticLineSource::Input(index))
            } else {
                (label.span.file().raw() == 0).then_some(DiagnosticLineSource::FullInput)
            }
        });
        selected_diagnostics.push(diagnostic);
        locations.push(DiagnosticLocation {
            display_source,
            line_source,
            offset: match line_source {
                Some(DiagnosticLineSource::Input(index)) => origins
                    .get(index)
                    .map_or(offset, |origin| offset.saturating_sub(origin.start)),
                _ => offset,
            },
            line: None,
            has_label: label.is_some(),
        });
    }
    let _bytes_scanned = assign_diagnostic_lines(&mut locations, source, origins, included_sources);
    let mut out = String::new();
    for (location, diagnostic) in locations.into_iter().zip(selected_diagnostics) {
        let name = match location.display_source {
            DiagnosticDisplaySource::Fallback => fallback_name,
            DiagnosticDisplaySource::Input(index) => origins
                .get(index)
                .map_or(fallback_name, |origin| origin.name.as_str()),
            DiagnosticDisplaySource::Included(index) => included_sources
                .get(index)
                .map_or(fallback_name, |included| included.name.as_str()),
        };
        if out.is_empty() {
            let _ = writeln!(out, "{name}: Assembler messages:");
        }
        let severity = gas_severity_label(diagnostic.severity());
        let message = diagnostic.message();
        match (location.line, location.has_label) {
            (Some(line), true) => {
                let _ = writeln!(out, "{name}:{line}: {severity}: {message}");
            }
            _ => {
                let _ = writeln!(out, "{name}: {severity}: {message}");
            }
        }
    }
    out
}

fn find_input_origin(origins: &[InputOrigin], offset: usize, source_len: usize) -> Option<usize> {
    let position = origins.partition_point(|origin| origin.start <= offset);
    position.checked_sub(1).filter(|index| {
        origins.get(*index).is_some_and(|origin| {
            offset < origin.end || (offset == origin.end && origin.end == source_len)
        })
    })
}

/// Assigns all requested line numbers while scanning each referenced source slice at most once.
///
/// The returned byte count is useful to keep the linear-resource invariant directly testable.
fn assign_diagnostic_lines(
    locations: &mut [DiagnosticLocation],
    source: &str,
    origins: &[InputOrigin],
    included_sources: &[IncludedSource],
) -> usize {
    let mut order: Vec<_> = locations
        .iter_mut()
        .filter_map(|location| location.line_source.map(|source| (source, location)))
        .collect();
    order.sort_unstable_by_key(|(source, location)| (*source, location.offset));
    let mut active = None;
    let mut cursor = 0;
    let mut line = 1;
    let mut bytes_scanned = 0_usize;
    for (line_source, location) in order {
        let Some((text, line_base)) =
            diagnostic_line_source_text(line_source, source, origins, included_sources)
        else {
            continue;
        };
        if active != Some(line_source) {
            active = Some(line_source);
            cursor = 0;
            line = line_base.saturating_add(1);
        }
        let end = location.offset.min(text.len());
        let bytes = text.as_bytes().get(cursor..end).unwrap_or_default();
        for byte in bytes {
            if *byte == b'\n' {
                line = line.saturating_add(1);
            }
        }
        bytes_scanned = bytes_scanned.saturating_add(bytes.len());
        cursor = end;
        location.line = Some(line);
    }
    bytes_scanned
}

fn diagnostic_line_source_text<'a>(
    line_source: DiagnosticLineSource,
    source: &'a str,
    origins: &[InputOrigin],
    included_sources: &'a [IncludedSource],
) -> Option<(&'a str, usize)> {
    match line_source {
        DiagnosticLineSource::FullInput => Some((source, 0)),
        DiagnosticLineSource::Input(index) => {
            let origin = origins.get(index)?;
            source
                .get(origin.start..origin.end)
                .map(|text| (text, origin.line_base))
        }
        DiagnosticLineSource::Included(index) => included_sources
            .get(index)
            .map(|source| (source.source.as_str(), 0)),
    }
}

fn is_print_output(diagnostic: &Diagnostic) -> bool {
    diagnostic.severity() == Severity::Note
        && diagnostic
            .labels()
            .first()
            .is_some_and(|label| label.message == ".print output")
}

/// Maps a [`Severity`] to the capitalized label GNU `as` prints (`Error`, `Warning`, `Info`).
const fn gas_severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "Error",
        Severity::Warning => "Warning",
        Severity::Note => "Info",
    }
}

/// The diagnostic file name GNU `as` prints for the inputs: `{standard input}` for stdin or
/// the no-file default, otherwise the first input's path exactly as given.
#[cfg(feature = "std")]
fn input_name(inputs: &[Input]) -> String {
    match inputs.first() {
        Some(Input::File(path)) => path.display().to_string(),
        _ => String::from("{standard input}"),
    }
}

#[cfg(any(test, feature = "std"))]
fn has_warnings(diagnostics: &[Diagnostic]) -> bool {
    diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity() == Severity::Warning)
}

/// Expands response files, parses `args`, and runs the resulting command.
///
/// Returns the process exit code: `0` on success and `1` on any error.
#[must_use]
#[cfg(feature = "std")]
#[expect(
    clippy::print_stderr,
    reason = "CLI driver prints argument errors to stderr"
)]
pub fn run_args(args: &[String]) -> i32 {
    let expanded = match expand_response_files(args) {
        Ok(expanded) => expanded,
        Err(message) => {
            eprintln!("{message}");
            return 1;
        }
    };
    match parse_args(&expanded) {
        Ok(options) => run(&options),
        Err(message) => {
            eprintln!("{message}");
            1
        }
    }
}

/// Executes a parsed command-line invocation, returning the process exit code.
///
/// Returns `0` on success and `1` on any assembly, emission, or I/O error.
#[must_use]
#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    reason = "CLI driver prints help and version to stdout"
)]
pub fn run(options: &Options) -> i32 {
    match &options.command {
        Command::Help => {
            println!("{}", usage());
            0
        }
        Command::Version => {
            println!("{}", version());
            0
        }
        Command::License => {
            print!("{}", license_notice());
            0
        }
        Command::Assemble(assemble_options) => run_assemble(assemble_options),
    }
}

#[cfg(feature = "std")]
fn run_assemble(options: &AssembleOptions) -> i32 {
    run_assemble_with_hooks(options, RunHooks::default())
}

#[cfg(feature = "std")]
type EmitHook = fn(
    &stratum_gas::AsmModule,
    &stratum_gas::Layout,
    Option<BinaryFormat>,
) -> Result<Vec<u8>, String>;

#[cfg(feature = "std")]
#[derive(Clone, Copy)]
struct RunHooks {
    prepare_partial: fn(&mut stratum_gas::PipelineResult) -> Result<(), stratum_gas_layout::Error>,
    emit: EmitHook,
}

#[cfg(feature = "std")]
impl Default for RunHooks {
    fn default() -> Self {
        Self {
            prepare_partial: stratum_gas::PipelineResult::prepare_partial_emission,
            emit: emit_object,
        }
    }
}

#[cfg(feature = "std")]
const ALTMACRO_PREFIX: &str = ".altmacro\n";

#[cfg(feature = "std")]
const LISTING_DEFAULT_BYTES_PER_LINE: usize = 8;

#[cfg(feature = "std")]
const LISTING_DEFAULT_CONT_LINES: usize = 4;

#[cfg(feature = "std")]
const LISTING_MAX_ITEM_BYTES: usize = 256;

#[cfg(feature = "std")]
const LISTING_MAX_ZERO_BYTES: usize = 32;

#[cfg(feature = "std")]
fn is_directive_delimiter(byte: Option<u8>) -> bool {
    matches!(
        byte,
        None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';' | b'#' | b'/')
    )
}

#[cfg(feature = "std")]
fn fold_data_into_text_source(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.split_inclusive('\n') {
        let trimmed = line.trim_start_matches([' ', '\t']);
        let leading = line.len() - trimmed.len();
        let prefix = line.get(..leading).unwrap_or_default();
        if trimmed
            .get(..5)
            .is_some_and(|head| head.eq_ignore_ascii_case(".data"))
            && is_directive_delimiter(trimmed.as_bytes().get(5).copied())
        {
            out.push_str(prefix);
            out.push_str(".text");
            out.push_str(trimmed.get(5..).unwrap_or_default());
        } else if let Some(rest) = trimmed
            .get(..8)
            .filter(|head| head.eq_ignore_ascii_case(".section"))
            .and_then(|_| trimmed.get(8..))
            .filter(|rest| rest.starts_with([' ', '\t']))
        {
            let name_part = rest.trim_start_matches([' ', '\t']);
            let after_name = name_part
                .get(..5)
                .filter(|head| head.eq_ignore_ascii_case(".data"))
                .and_then(|_| name_part.get(5..))
                .or_else(|| {
                    name_part
                        .get(..7)
                        .filter(|head| head.eq_ignore_ascii_case("\".data\""))
                        .and_then(|_| name_part.get(7..))
                });
            let is_data_section = after_name.is_some_and(|after| {
                matches!(
                    after.as_bytes().first().copied(),
                    None | Some(b',' | b' ' | b'\t' | b'\r' | b'\n' | b';' | b'#' | b'/')
                )
            });
            if is_data_section {
                let stmt_end = trimmed
                    .find([';', '#', '\r', '\n'])
                    .unwrap_or(trimmed.len());
                out.push_str(prefix);
                out.push_str(".text");
                for _ in 5..stmt_end {
                    out.push(' ');
                }
                out.push_str(trimmed.get(stmt_end..).unwrap_or_default());
            } else {
                out.push_str(line);
            }
        } else {
            out.push_str(line);
        }
    }
    out
}

#[cfg(feature = "std")]
fn target_preamble(options: &AssembleOptions, arch: Architecture) -> Result<String, String> {
    if options.thumb && arch != Architecture::Arm {
        return Err(String::from("error: -mthumb requires an ARM target"));
    }
    if options.hard_float && arch != Architecture::Csky {
        return Err(String::from("error: -mhard-float requires a C-SKY target"));
    }
    if let Some(mcu) = options.mmcu.as_deref() {
        if arch != Architecture::Avr {
            return Err(String::from("error: -mmcu requires an AVR target"));
        }
        return match mcu {
            "avr2" | "avr3" | "avr5" => Ok(format!(".arch {mcu}\n")),
            _ => Err(format!("error: unknown AVR MCU `{mcu}`")),
        };
    }
    if arch == Architecture::Csky {
        return match options.mcpu.as_deref() {
            Some("ck860f") => Ok(String::from(".cpu ck860f\n")),
            Some("ck800") if !options.hard_float => Ok(String::from(".cpu ck800\n")),
            None if !options.hard_float => Ok(String::new()),
            Some("ck800") | None => Err(String::from("error: -mhard-float requires -mcpu=ck860f")),
            Some(cpu) => Err(format!("error: unknown C-SKY CPU `{cpu}`")),
        };
    }
    let mut prefix = String::new();
    // Restrict command-line values to one identifier. The directive parser
    // validates supported architectures and CPU names in one place.
    let mut select = |directive: &str, value: &str| {
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(format!("error: invalid target name `{value}`"));
        }
        prefix.push_str(directive);
        prefix.push_str(value);
        prefix.push('\n');
        Ok(())
    };
    match arch {
        Architecture::Arm => {
            if let Some(architecture) = &options.march {
                select(".arch ", architecture)?;
            }
            if let Some(cpu) = &options.mcpu {
                select(".cpu ", cpu)?;
            }
            if options.thumb {
                prefix.push_str(".thumb\n");
            }
        }
        Architecture::Mips => {
            if let Some(architecture) = &options.march {
                select(".module arch=", architecture)?;
            }
        }
        _ => {}
    }
    Ok(prefix)
}

#[cfg(feature = "std")]
fn prepend_directives(inputs: &mut InputSources, prefix: &str) -> usize {
    let shift = prefix.len();
    let mut prefixed = String::with_capacity(shift + inputs.source.len());
    prefixed.push_str(prefix);
    prefixed.push_str(&inputs.source);
    inputs.source = prefixed;
    for origin in &mut inputs.origins {
        origin.start = origin.start.saturating_add(shift);
        origin.end = origin.end.saturating_add(shift);
    }
    shift
}

#[cfg(feature = "std")]
fn is_debug_directive_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches([' ', '\t']);
    [".file", ".loc", ".cfi_", ".stab"]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
}

#[cfg(feature = "std")]
fn push_integer_bytes(out: &mut Vec<u8>, value: i128, width: u8, big_endian: bool) {
    let width = usize::from(width.min(16));
    if big_endian {
        let be = value.to_be_bytes();
        out.extend_from_slice(be.get(16 - width..).unwrap_or_default());
    } else {
        let le = value.to_le_bytes();
        out.extend_from_slice(le.get(..width).unwrap_or_default());
    }
}

#[cfg(feature = "std")]
fn collect_item_bytes(
    module: &stratum_gas::AsmModule,
    layout: &stratum_gas::Layout,
    item_id: stratum_asm::AsmItemId,
    big_endian: bool,
) -> Vec<u8> {
    match module.item(item_id) {
        AsmItem::Instruction(instruction) => instruction
            .encoding
            .as_ref()
            .map_or_else(Vec::new, |encoding| encoding.bytes.clone()),
        AsmItem::Data(data) => {
            let mut bytes = Vec::new();
            for (index, value) in data.values.iter().enumerate() {
                if bytes.len() >= LISTING_MAX_ITEM_BYTES {
                    break;
                }
                match value {
                    DataValue::Bytes(raw) => {
                        let take = raw.len().min(LISTING_MAX_ITEM_BYTES - bytes.len());
                        bytes.extend_from_slice(raw.get(..take).unwrap_or_default());
                    }
                    DataValue::Integer { value, width } => {
                        let resolved = layout
                            .materialized_data_values
                            .get(&(item_id, index))
                            .copied()
                            .unwrap_or(match value {
                                Expr::Integer(integer) => *integer,
                                _ => 0,
                            });
                        push_integer_bytes(&mut bytes, resolved, *width, big_endian);
                    }
                    DataValue::ZeroFill(count) => {
                        let take = usize::try_from(*count)
                            .unwrap_or(LISTING_MAX_ZERO_BYTES)
                            .min(LISTING_MAX_ZERO_BYTES)
                            .min(LISTING_MAX_ITEM_BYTES - bytes.len());
                        bytes.resize(bytes.len() + take, 0);
                    }
                }
            }
            bytes
        }
        _ => Vec::new(),
    }
}

#[cfg(feature = "std")]
#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn format_hex_bytes(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02X}");
    }
    text
}

#[cfg(feature = "std")]
#[expect(
    clippy::too_many_lines,
    reason = "single linear pass maps item bytes, formats lines, and appends symbol tables"
)]
#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn render_listing(
    name: &str,
    user_source: &str,
    prefix_len: usize,
    module: &stratum_gas::AsmModule,
    layout: &stratum_gas::Layout,
    listing: &ListingOptions,
    options: &AssembleOptions,
) -> String {
    let big_endian = module
        .target()
        .spec
        .is_some_and(|spec| spec.endian == Endianness::Big);
    let mut line_starts = Vec::new();
    line_starts.push(0_usize);
    for (index, byte) in user_source.bytes().enumerate() {
        if byte == b'\n' {
            line_starts.push(index + 1);
        }
    }

    let mut line_entries: BTreeMap<usize, (u64, Vec<u8>)> = BTreeMap::new();
    for (_, section) in module.sections() {
        for &item_id in &section.items {
            let span = module.span(item_id);
            let raw_offset = usize::try_from(span.start()).unwrap_or(0);
            if span.file().raw() == 0
                && let Some(user_offset) = raw_offset.checked_sub(prefix_len)
            {
                let bytes = collect_item_bytes(module, layout, item_id, big_endian);
                if !bytes.is_empty() {
                    let line_index = line_starts
                        .partition_point(|&start| start <= user_offset)
                        .saturating_sub(1);
                    let section_offset = layout.item_offsets.get(&item_id).copied().unwrap_or(0);
                    let entry = line_entries
                        .entry(line_index)
                        .or_insert_with(|| (section_offset, Vec::new()));
                    entry.1.extend_from_slice(&bytes);
                }
            }
        }
    }

    let mut out = String::new();
    let _ = writeln!(out, "GAS LISTING {name}\t\tpage 1\n");

    if listing.include_general {
        let arch_name = module
            .target()
            .spec
            .map_or("unknown", |spec| spec.arch.name());
        let _ = writeln!(out, "GENERAL INFORMATION:");
        let _ = writeln!(out, "  assembler : {}", version());
        let _ = writeln!(out, "  target    : {arch_name}\n");
    }

    if listing.include_assembly || listing.include_high_level {
        let bytes_per_line =
            options
                .listing_lhs_width
                .map_or(LISTING_DEFAULT_BYTES_PER_LINE, |width| {
                    usize::try_from((width / 2).clamp(1, 32))
                        .unwrap_or(LISTING_DEFAULT_BYTES_PER_LINE)
                });
        let hex_width = bytes_per_line * 2;
        let max_cont_lines = options
            .listing_cont_lines
            .map_or(LISTING_DEFAULT_CONT_LINES, |count| {
                usize::try_from(count.min(64)).unwrap_or(LISTING_DEFAULT_CONT_LINES)
            });
        let rhs_width = options
            .listing_rhs_width
            .and_then(|width| usize::try_from(width).ok());

        for (index, raw_line) in user_source.lines().enumerate() {
            if listing.omit_debugging && is_debug_directive_line(raw_line) {
                continue;
            }
            let line_no = index + 1;
            let display_line = match rhs_width {
                Some(limit) => raw_line.chars().take(limit).collect::<String>(),
                None => raw_line.to_string(),
            };
            if let Some((offset, bytes)) = line_entries.get(&index) {
                let first_len = bytes_per_line.min(bytes.len());
                let first_hex = format_hex_bytes(bytes.get(..first_len).unwrap_or_default());
                let _ = writeln!(
                    out,
                    "{line_no:4} {offset:04x} {first_hex:<hex_width$} {display_line}"
                );
                let mut cursor = first_len;
                let mut cont = 0_usize;
                while cursor < bytes.len() && cont < max_cont_lines {
                    let end = (cursor + bytes_per_line).min(bytes.len());
                    let chunk_hex = format_hex_bytes(bytes.get(cursor..end).unwrap_or_default());
                    let _ = writeln!(out, "{line_no:4}      {chunk_hex}");
                    cursor = end;
                    cont += 1;
                }
            } else {
                let _ = writeln!(out, "{line_no:4}      {:<hex_width$} {display_line}", "");
            }
        }
    }

    if listing.include_symbols {
        let mut defined = Vec::new();
        let mut undefined = Vec::new();
        for (sym_id, symbol) in module.symbols() {
            let sym_name = module.resolve(symbol.name).unwrap_or_default();
            if symbol.flags.undefined {
                undefined.push(sym_name.to_string());
            } else {
                let section_name = symbol
                    .section
                    .and_then(|sec_id| module.resolve(module.section(sec_id).name).ok())
                    .unwrap_or("*ABS*");
                let value = layout
                    .symbol_values
                    .get(&sym_id)
                    .map_or(symbol.offset, |resolved| resolved.offset);
                defined.push((section_name.to_string(), value, sym_name.to_string()));
            }
        }
        if !defined.is_empty() {
            let _ = writeln!(out, "\nDEFINED SYMBOLS");
            for (section_name, value, sym_name) in defined {
                let _ = writeln!(out, "  {section_name}:{value:016x} {sym_name}");
            }
        }
        if !undefined.is_empty() {
            let _ = writeln!(out, "\nUNDEFINED SYMBOLS");
            for sym_name in undefined {
                let _ = writeln!(out, "  {sym_name}");
            }
        }
    }

    out
}

#[cfg(feature = "std")]
fn run_assemble_with_hooks(options: &AssembleOptions, hooks: RunHooks) -> i32 {
    let mut stdin = std::io::stdin();
    run_assemble_with_hooks_and_stdin(options, hooks, &mut stdin)
}

#[cfg(feature = "std")]
#[expect(
    clippy::too_many_lines,
    reason = "the CLI keeps diagnostic, partial-emission, and filesystem cleanup paths explicit"
)]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI driver prints listings/print-directives to stdout and diagnostics to stderr"
)]
fn run_assemble_with_hooks_and_stdin(
    options: &AssembleOptions,
    hooks: RunHooks,
    stdin: &mut dyn std::io::Read,
) -> i32 {
    if options.verbose {
        eprintln!("{}", version());
    }
    if let Some(input) = output_input_conflict(&options.output, &options.inputs) {
        eprintln!(
            "fatal error: input {} and output {} files are the same",
            input.display(),
            options.output.display()
        );
        return 1;
    }
    let (target_spec, binary_format) = match resolve_target(options) {
        Ok(resolved) => resolved,
        Err(message) => {
            eprintln!("{message}");
            remove_failed_output(&options.output, &options.inputs);
            return 1;
        }
    };
    let preamble = match target_preamble(options, target_spec.arch) {
        Ok(prefix) => prefix,
        Err(message) => {
            eprintln!("{message}");
            remove_failed_output(&options.output, &options.inputs);
            return 1;
        }
    };
    let mut inputs = match read_inputs_with_limits_and_stdin(
        &options.inputs,
        options.keep_going,
        MAX_INPUT_SOURCE_BYTES,
        None,
        stdin,
    ) {
        Ok(source) => source,
        Err(message) => {
            eprintln!("{message}");
            remove_failed_output(&options.output, &options.inputs);
            return 1;
        }
    };
    let listing_source = if options.listing.is_some() {
        inputs.source.clone()
    } else {
        String::new()
    };
    if options.fold_data_into_text {
        inputs.source = fold_data_into_text_source(&inputs.source);
    }
    let mut prefix_len = 0;
    if options.alternate {
        prefix_len += prepend_directives(&mut inputs, ALTMACRO_PREFIX);
    }
    if !preamble.is_empty() {
        prefix_len += prepend_directives(&mut inputs, &preamble);
    }
    let target = AsmTarget::from_spec(target_spec);
    let mut pipeline_options = build_pipeline_options(&options.defsyms);
    pipeline_options.riscv_profile = match riscv_profile(options, target_spec.arch) {
        Ok(profile) => profile,
        Err(message) => {
            eprintln!("{message}");
            remove_failed_output(&options.output, &options.inputs);
            return 1;
        }
    };
    if options.elf_stt_common == Some(ElfSttCommon::Yes) {
        pipeline_options = pipeline_options.with_elf_stt_common();
    }
    if options.keep_going {
        pipeline_options = pipeline_options.with_keep_going();
    }
    let mut include_loader = FileIncludeLoader::new(&options.include_dirs);
    let mut result = assemble_with_includes(
        &inputs.source,
        target,
        &pipeline_options,
        &mut include_loader,
    );

    for diagnostic in &result.diagnostics {
        if is_print_output(diagnostic) {
            println!("{}", diagnostic.message());
        }
    }

    let name = input_name(&options.inputs);
    let rendered = render_diagnostics_gas_with_origins(
        &name,
        &inputs.source,
        &result.diagnostics,
        options.warnings,
        &inputs.origins,
        &result.included_sources,
    );
    if !rendered.is_empty() {
        eprint!("{rendered}");
    }

    let errored = inputs.errored
        || result.has_errors()
        || (options.fatal_warnings && has_warnings(&result.diagnostics));
    if errored && !options.keep_going {
        remove_failed_output(&options.output, &options.inputs);
        return 1;
    }
    if errored && let Err(error) = (hooks.prepare_partial)(&mut result) {
        eprintln!("error: cannot prepare partial object: {error}");
        remove_failed_output(&options.output, &options.inputs);
        return 1;
    }

    let mut emission_failed = false;
    let bytes = match (hooks.emit)(&result.module, &result.layout, binary_format) {
        Ok(bytes) => bytes,
        Err(message) if options.keep_going => {
            eprintln!("{message}");
            result.diagnostics.push(Diagnostic::error(&message));
            if let Err(error) = (hooks.prepare_partial)(&mut result) {
                eprintln!("error: cannot prepare partial object: {error}");
                remove_failed_output(&options.output, &options.inputs);
                return 1;
            }
            match (hooks.emit)(&result.module, &result.layout, binary_format) {
                Ok(bytes) => {
                    emission_failed = true;
                    bytes
                }
                Err(partial_message) => {
                    eprintln!("{partial_message}");
                    remove_failed_output(&options.output, &options.inputs);
                    return 1;
                }
            }
        }
        Err(message) => {
            eprintln!("{message}");
            remove_failed_output(&options.output, &options.inputs);
            return 1;
        }
    };
    if let Err(err) = std::fs::write(&options.output, &bytes) {
        eprintln!("error: cannot write {}: {err}", options.output.display());
        remove_failed_output(&options.output, &options.inputs);
        return 1;
    }
    if let Some(listing) = &options.listing {
        let rendered_listing = render_listing(
            &name,
            &listing_source,
            prefix_len,
            &result.module,
            &result.layout,
            listing,
            options,
        );
        match &listing.output {
            Some(path) => {
                if let Err(err) = std::fs::write(path, &rendered_listing) {
                    eprintln!("error: cannot write listing {}: {err}", path.display());
                    return 1;
                }
            }
            None => print!("{rendered_listing}"),
        }
    }
    i32::from(errored || emission_failed)
}

#[cfg(feature = "std")]
fn remove_failed_output(path: &std::path::Path, inputs: &[Input]) {
    // GNU as treats stale-output cleanup as best effort; the primary diagnostic remains the
    // assembly or emission failure that caused this path.
    if output_input_conflict(path, inputs).is_some() {
        return;
    }
    let _ignored = std::fs::remove_file(path);
}

#[cfg(feature = "std")]
fn output_input_conflict<'a>(
    output: &std::path::Path,
    inputs: &'a [Input],
) -> Option<&'a std::path::Path> {
    inputs.iter().find_map(|input| {
        let Input::File(path) = input else {
            return None;
        };
        paths_refer_to_same_file(output, path).then_some(path.as_path())
    })
}

#[cfg(feature = "std")]
fn paths_refer_to_same_file(left: &std::path::Path, right: &std::path::Path) -> bool {
    if left == right {
        return true;
    }
    if let (Ok(left), Ok(right)) = (std::fs::canonicalize(left), std::fs::canonicalize(right))
        && left == right
    {
        return true;
    }
    same_file_identity(left, right)
}

#[cfg(all(feature = "std", unix))]
fn same_file_identity(left: &std::path::Path, right: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    match (std::fs::metadata(left), std::fs::metadata(right)) {
        (Ok(left), Ok(right)) => left.dev() == right.dev() && left.ino() == right.ino(),
        _ => false,
    }
}

#[cfg(all(feature = "std", not(unix)))]
fn same_file_identity(_left: &std::path::Path, _right: &std::path::Path) -> bool {
    false
}

#[cfg(feature = "std")]
#[derive(Debug, Default)]
struct InputSources {
    source: String,
    errored: bool,
    origins: Vec<InputOrigin>,
}

#[cfg(test)]
fn read_inputs(inputs: &[Input], keep_going: bool) -> Result<InputSources, String> {
    read_inputs_with_limit(inputs, keep_going, MAX_INPUT_SOURCE_BYTES)
}

#[cfg(test)]
fn read_inputs_with_limit(
    inputs: &[Input],
    keep_going: bool,
    limit: usize,
) -> Result<InputSources, String> {
    read_inputs_with_limits(inputs, keep_going, limit, None)
}

#[cfg(test)]
fn read_inputs_with_limits(
    inputs: &[Input],
    keep_going: bool,
    limit: usize,
    forced_reserve: Option<usize>,
) -> Result<InputSources, String> {
    let mut stdin = std::io::Cursor::new("");
    read_inputs_with_limits_and_stdin(inputs, keep_going, limit, forced_reserve, &mut stdin)
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stderr,
    reason = "CLI driver reports input errors to stderr under --keep-going"
)]
fn read_inputs_with_limits_and_stdin(
    inputs: &[Input],
    keep_going: bool,
    limit: usize,
    forced_reserve: Option<usize>,
    stdin: &mut dyn std::io::Read,
) -> Result<InputSources, String> {
    if inputs.is_empty() {
        return read_inputs_with_limits_and_stdin(
            &[Input::Stdin],
            keep_going,
            limit,
            forced_reserve,
            stdin,
        );
    }
    let mut source = String::new();
    let mut errored = false;
    let mut origins = Vec::new();
    for input in inputs {
        let remaining = limit.saturating_sub(source.len());
        let chunk = match read_one_limited_with_stdin(input, remaining, stdin) {
            Ok(chunk) => chunk,
            Err(message) if keep_going => {
                eprintln!("{message}");
                errored = true;
                if message.contains(INPUT_SOURCE_LIMIT_ERROR) {
                    break;
                }
                continue;
            }
            Err(message) => return Err(message),
        };
        let appended = chunk
            .len()
            .checked_add(usize::from(!chunk.ends_with('\n')))
            .filter(|appended| source.len().saturating_add(*appended) <= limit);
        let Some(appended) = appended else {
            let message = format!("error: {INPUT_SOURCE_LIMIT_ERROR}");
            if keep_going {
                eprintln!("{message}");
                errored = true;
                break;
            }
            return Err(message);
        };
        let reserve = forced_reserve.unwrap_or(appended);
        if source.try_reserve(reserve).is_err() {
            let message = format!("error: {INPUT_SOURCE_LIMIT_ERROR}");
            if keep_going {
                eprintln!("{message}");
                errored = true;
                break;
            }
            return Err(message);
        }
        let start = source.len();
        source.push_str(&chunk);
        if !chunk.ends_with('\n') {
            source.push('\n');
        }
        origins.push(InputOrigin {
            start,
            end: source.len(),
            name: match input {
                Input::File(path) => path.display().to_string(),
                Input::Stdin => String::from("{standard input}"),
            },
            line_base: 0,
        });
    }
    Ok(InputSources {
        source,
        errored,
        origins,
    })
}

#[cfg(feature = "std")]
struct FileIncludeLoader<'a> {
    include_dirs: &'a [PathBuf],
}

#[cfg(feature = "std")]
impl<'a> FileIncludeLoader<'a> {
    const fn new(include_dirs: &'a [PathBuf]) -> Self {
        Self { include_dirs }
    }

    fn resolve_candidate(&self, name: &str) -> Result<(PathBuf, PathBuf), String> {
        let path = std::path::Path::new(name);
        let mut candidates = alloc::vec![path.to_path_buf()];
        if !path.is_absolute() {
            candidates.extend(self.include_dirs.iter().map(|dir| dir.join(path)));
        }
        for candidate in candidates {
            match std::fs::canonicalize(&candidate) {
                Ok(canonical) => return Ok((canonical, candidate)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "cannot open included file {}: {error}",
                        candidate.display()
                    ));
                }
            }
        }
        Err(format!("cannot open included file {name}"))
    }
}

#[cfg(feature = "std")]
impl IncludeLoader for FileIncludeLoader<'_> {
    fn load(&mut self, name: &str, max_bytes: usize) -> Result<IncludeFile, String> {
        let (canonical, candidate) = self.resolve_candidate(name)?;
        let source = read_limited_include(&canonical, max_bytes)?;
        Ok(IncludeFile::new(
            canonical.display().to_string(),
            candidate.display().to_string(),
            source,
        ))
    }

    fn load_bytes(&mut self, name: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let (canonical, _) = self.resolve_candidate(name)?;
        read_limited_include_bytes(&canonical, max_bytes)
    }
}

#[cfg(feature = "std")]
fn read_limited_include_bytes(path: &std::path::Path, remaining: usize) -> Result<Vec<u8>, String> {
    use std::io::Read as _;

    let bounded = remaining.min(MAX_INCLUDED_SOURCE_BYTES);
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            return Err(format!(
                "cannot open included file {}: {error}",
                path.display()
            ));
        }
    };
    let limit = u64::try_from(bounded).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read included file {}: {error}", path.display()))?;
    if bytes.len() > bounded {
        return Err(format!(
            "included source exceeds the {MAX_INCLUDED_SOURCE_BYTES}-byte resource limit"
        ));
    }
    Ok(bytes)
}

#[cfg(feature = "std")]
fn read_limited_include(path: &std::path::Path, remaining: usize) -> Result<String, String> {
    let bytes = read_limited_include_bytes(path, remaining)?;
    String::from_utf8(bytes)
        .map_err(|error| format!("included file {} is not UTF-8: {error}", path.display()))
}

#[cfg(test)]
fn read_one_with_stdin(input: &Input, stdin: &mut dyn std::io::Read) -> Result<String, String> {
    read_one_limited_with_stdin(input, usize::MAX, stdin)
}

#[cfg(feature = "std")]
fn read_one_limited_with_stdin(
    input: &Input,
    limit: usize,
    stdin: &mut dyn std::io::Read,
) -> Result<String, String> {
    let (name, result) = match input {
        Input::Stdin => (
            String::from("standard input"),
            read_stream_limited(stdin, limit),
        ),
        Input::File(path) => {
            let name = path.display().to_string();
            let result = std::fs::File::open(path)
                .and_then(|mut file| read_stream_limited(&mut file, limit));
            (name, result)
        }
    };
    match result {
        Ok(text) => Ok(text),
        Err(err) => Err(format!("error: cannot read {name}: {err}")),
    }
}

#[cfg(feature = "std")]
fn read_stream_limited(reader: &mut dyn std::io::Read, limit: usize) -> std::io::Result<String> {
    use std::io::Read as _;

    let read_limit = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    reader.take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(std::io::Error::other(INPUT_SOURCE_LIMIT_ERROR));
    }
    match String::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(error) => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, error)),
    }
}

#[cfg(test)]
fn read_stream(reader: &mut dyn std::io::Read) -> std::io::Result<String> {
    let mut buffer = String::new();
    reader.read_to_string(&mut buffer)?;
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::output_input_conflict;
    use super::{
        AssembleOptions, Command, CompressDebugSections, DebugFormat, DiagnosticDisplaySource,
        DiagnosticLineSource, DiagnosticLocation, ElfSttCommon, FileIncludeLoader, Input,
        InputOrigin, ListingOptions, MAX_INPUT_SOURCE_BYTES, MAX_RESPONSE_FILE_DEPTH,
        MultibyteHandling, OutputSize, RESPONSE_FILE_LIMIT_ERROR, ResponseBudget, RunHooks,
        SizeCheck, apply_output_size, assemble_source, assemble_source_for_target,
        assign_diagnostic_lines, build_pipeline_options, detect_binary_format, emit_object,
        expand_response_files, expand_response_files_with_budget, find_input_origin,
        fold_data_into_text_source, for_each_response_argument,
        for_each_response_argument_with_reserve, gas_severity_label, has_warnings, input_name,
        parse_args, parse_defsym, parse_int, push_response_argument_with_reserves,
        push_response_character, read_inputs, read_inputs_with_limit, read_inputs_with_limits,
        read_inputs_with_limits_and_stdin, read_limited_include, read_one_limited_with_stdin,
        read_one_with_stdin, read_response_file, read_stream, read_stream_limited,
        remove_failed_output, render_diagnostics_gas, render_diagnostics_gas_with_origins,
        render_listing, resolve_target, run, run_args, run_assemble_with_hooks,
        run_assemble_with_hooks_and_stdin, usage, version,
    };
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    use std::path::PathBuf;
    use stratum_asm::AsmTarget;
    use stratum_diagnostics::{Diagnostic, FileId, Label, Severity, Span};
    use stratum_gas::{IncludeLoader, assemble, assemble_with_includes};
    use stratum_gas_golden::{
        CaseKind, Expectation, GoldenCase, Manifest, parse_manifest, render_manifest,
    };
    use stratum_gas_harness::{AssembleOutput, run_manifest};
    use stratum_oir::{Architecture, BinaryFormat, Endianness, PtrWidth, TargetSpec};

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(ToString::to_string).collect()
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("stratum-gas-as-{name}-{}", std::process::id()));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temporary file cleanup"
        )]
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn assemble_options(command: Command) -> AssembleOptions {
        let Command::Assemble(inner) = command else {
            return AssembleOptions::default();
        };
        inner
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the parser callback contract requires a fallible result"
    )]
    fn accept_response_argument(_: &str) -> Result<(), String> {
        Ok(())
    }

    struct FailingReader;

    impl std::io::Read for FailingReader {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("forced read failure"))
        }
    }

    fn reject_partial(
        _: &mut stratum_gas::PipelineResult,
    ) -> Result<(), stratum_gas_layout::Error> {
        Err(stratum_gas_layout::Error::UnknownItem)
    }

    fn reject_emission(
        _: &stratum_gas::AsmModule,
        _: &stratum_gas::Layout,
        _: Option<BinaryFormat>,
    ) -> Result<Vec<u8>, String> {
        Err(String::from("forced emission failure"))
    }

    #[test]
    fn parse_int_handles_base_zero_and_signs() {
        assert_eq!(parse_int("42"), Some(42));
        assert_eq!(parse_int("+7"), Some(7));
        assert_eq!(parse_int("-9"), Some(-9));
        assert_eq!(parse_int("0x10"), Some(16));
        assert_eq!(parse_int("-0X20"), Some(-32));
        assert_eq!(parse_int("0"), Some(0));
        assert_eq!(parse_int("010"), Some(8));
        assert_eq!(parse_int("-010"), Some(-8));
        assert_eq!(parse_int("+077"), Some(63));
        assert_eq!(parse_int("08"), None);
        assert_eq!(parse_int("zz"), None);
        assert_eq!(parse_int("0xzz"), None);
    }

    #[test]
    fn parse_defsym_accepts_and_rejects() {
        assert_eq!(parse_defsym("N=5").unwrap(), (String::from("N"), 5));
        assert_eq!(
            parse_defsym("POSITIVE=+7").unwrap(),
            (String::from("POSITIVE"), 7)
        );
        assert_eq!(
            parse_defsym("OCTAL=010").unwrap(),
            (String::from("OCTAL"), 8)
        );
        assert_eq!(
            parse_defsym("BINARY=0b101").unwrap(),
            (String::from("BINARY"), 0)
        );
        assert_eq!(
            parse_defsym("PREFIX=1+2").unwrap(),
            (String::from("PREFIX"), 1)
        );
        assert_eq!(
            parse_defsym("SUFFIX=1junk").unwrap(),
            (String::from("SUFFIX"), 1)
        );
        assert_eq!(
            parse_defsym("HEX=0x10junk").unwrap(),
            (String::from("HEX"), 16)
        );
        assert_eq!(
            parse_defsym("BAD_OCTAL=09").unwrap(),
            (String::from("BAD_OCTAL"), 0)
        );
        assert_eq!(
            parse_defsym("NEG=-1+2").unwrap(),
            (String::from("NEG"), i128::from(u64::MAX))
        );
        for value in [
            "18446744073709551616",
            "-18446744073709551616",
            "999999999999999999999999999999999999999999999999999",
        ] {
            assert_eq!(
                parse_defsym(&format!("WIDE={value}")).unwrap().1,
                i128::from(u64::MAX)
            );
        }
        assert!(parse_defsym("missing").is_err());
        assert!(parse_defsym("=5").is_err());
        assert!(parse_defsym("N=bad").is_err());
        assert!(parse_defsym("SUM=BASE+2").is_err());
    }

    #[test]
    fn parse_args_collects_every_supported_option() {
        let parsed = parse_args(&args(&[
            "--defsym",
            "A=1",
            "--defsym=B=0x2",
            "-Z",
            "--warn",
            "-I",
            "inc-one",
            "-Iinc-two",
            "-ofirst.o",
            "-o",
            "out.o",
            "main.s",
            "-",
        ]))
        .unwrap();
        let options = assemble_options(parsed.command);
        assert_eq!(options.output, PathBuf::from("out.o"));
        assert_eq!(
            options.include_dirs,
            vec![PathBuf::from("inc-one"), PathBuf::from("inc-two")]
        );
        assert_eq!(
            options.defsyms,
            vec![(String::from("A"), 1_i128), (String::from("B"), 2_i128)]
        );
        assert!(options.keep_going);
        assert!(options.warnings);
        assert_eq!(
            options.inputs,
            vec![Input::File(PathBuf::from("main.s")), Input::Stdin]
        );
    }

    #[test]
    fn parse_args_accepts_full_gnu_as_flag_surface() {
        let parsed = parse_args(&args(&[
            "--target",
            "aarch64-linux-gnu",
            "--target=riscv64-linux-gnu",
            "-EL",
            "-EB",
            "-march=rv64gc",
            "-mcpu=generic",
            "-mtune=native",
            "-g",
            "--compress-debug-sections",
            "--no-pad-sections",
            "--reduce-memory-overheads",
            "--sectname-subst",
            "--multibyte-handling=warn_sym_only",
            "--listing-lhs-width=12",
            "--listing-rhs-width=80",
            "--listing-cont-lines=4",
            "--size-check=warning",
            "-R",
            "-K",
            "-n",
            "-f",
            "--alternate",
            "-a",
            "-acdhglms=out.lst",
        ]))
        .unwrap();
        let options = assemble_options(parsed.command);
        assert_eq!(options.target.as_deref(), Some("riscv64-linux-gnu"));
        assert_eq!(options.endian, Some(Endianness::Big));
        assert_eq!(options.march.as_deref(), Some("rv64gc"));
        assert_eq!(options.mcpu.as_deref(), Some("generic"));
        assert_eq!(options.mtune.as_deref(), Some("native"));
        assert!(options.debug);
        assert_eq!(options.debug_format, None);
        assert_eq!(options.compress_debug_sections, CompressDebugSections::Zlib);
        assert!(options.no_pad_sections);
        assert!(options.reduce_memory_overheads);
        assert!(options.sectname_subst);
        assert_eq!(
            options.multibyte_handling,
            Some(MultibyteHandling::WarnSymOnly)
        );
        assert_eq!(options.listing_lhs_width, Some(12));
        assert_eq!(options.listing_rhs_width, Some(80));
        assert_eq!(options.listing_cont_lines, Some(4));
        assert_eq!(options.size_check, Some(SizeCheck::Warning));
        assert!(options.fold_data_into_text);
        assert!(options.pic_warning);
        assert!(options.no_optimize_align);
        assert!(options.fast);
        assert!(options.alternate);
        assert_eq!(
            options.listing,
            Some(ListingOptions {
                omit_false_conditionals: true,
                omit_debugging: true,
                include_general: true,
                include_high_level: true,
                include_assembly: true,
                include_macros: true,
                include_symbols: true,
                output: Some(PathBuf::from("out.lst")),
            })
        );

        for ignored in [
            "-w",
            "-X",
            "-Qy",
            "-Qn",
            "-k",
            "--divide",
            "-nocpp",
            "--hash-size=1024",
            "--reduce-memory-overheads",
        ] {
            assert!(parse_args(&args(&[ignored])).is_ok(), "{ignored}");
        }
        assert!(
            parse_args(&args(&["--hash-size=not-a-number"]))
                .unwrap_err()
                .contains("invalid --hash-size value")
        );
        assert_eq!(
            parse_args(&args(&["-s"])).unwrap_err(),
            "option `-s` is ambiguous"
        );
    }

    #[test]
    fn parse_args_records_new_option_value_variants() {
        for (flag, expected) in [
            ("--gdwarf-2", DebugFormat::Dwarf2),
            ("--gdwarf-3", DebugFormat::Dwarf3),
            ("--gdwarf-4", DebugFormat::Dwarf4),
            ("--gdwarf-5", DebugFormat::Dwarf5),
            ("--gdwarf-sections", DebugFormat::DwarfSections),
            ("--gstabs", DebugFormat::Stabs),
            ("--gstabs+", DebugFormat::StabsPlus),
        ] {
            let options = assemble_options(parse_args(&args(&[flag])).unwrap().command);
            assert!(options.debug, "{flag}");
            assert_eq!(options.debug_format, Some(expected), "{flag}");
        }

        for (flag, expected) in [
            (
                "--compress-debug-sections=zlib",
                CompressDebugSections::Zlib,
            ),
            (
                "--compress-debug-sections=zlib-gnu",
                CompressDebugSections::ZlibGnu,
            ),
            (
                "--compress-debug-sections=zlib-gabi",
                CompressDebugSections::ZlibGabi,
            ),
            (
                "--compress-debug-sections=zstd",
                CompressDebugSections::Zstd,
            ),
            (
                "--compress-debug-sections=none",
                CompressDebugSections::None,
            ),
            ("--nocompress-debug-sections", CompressDebugSections::None),
        ] {
            let options = assemble_options(parse_args(&args(&[flag])).unwrap().command);
            assert_eq!(options.compress_debug_sections, expected, "{flag}");
        }

        for (flag, expected) in [
            ("--multibyte-handling=allow", MultibyteHandling::Allow),
            ("--multibyte-handling=warn", MultibyteHandling::Warn),
            (
                "--multibyte-handling=warn-sym-only",
                MultibyteHandling::WarnSymOnly,
            ),
            (
                "--multibyte-handling=warn_sym_only",
                MultibyteHandling::WarnSymOnly,
            ),
        ] {
            let options = assemble_options(parse_args(&args(&[flag])).unwrap().command);
            assert_eq!(options.multibyte_handling, Some(expected), "{flag}");
        }

        for (flag, expected) in [
            ("--size-check=error", SizeCheck::Error),
            ("--size-check=warning", SizeCheck::Warning),
        ] {
            let options = assemble_options(parse_args(&args(&[flag])).unwrap().command);
            assert_eq!(options.size_check, Some(expected), "{flag}");
        }

        for (value, expected) in [
            ("--elf-stt-common=no", ElfSttCommon::No),
            ("--elf-stt-common=yes", ElfSttCommon::Yes),
        ] {
            let options = assemble_options(parse_args(&args(&[value])).unwrap().command);
            assert_eq!(options.elf_stt_common, Some(expected));
        }

        let default_listing =
            assemble_options(parse_args(&args(&["-a=plain.lst"])).unwrap().command);
        assert_eq!(
            default_listing.listing,
            Some(ListingOptions {
                include_high_level: true,
                include_assembly: true,
                include_symbols: true,
                output: Some(PathBuf::from("plain.lst")),
                ..ListingOptions::default()
            })
        );
    }

    #[test]
    fn parse_args_handles_sizes_warnings_and_help_version() {
        let thirty_two = assemble_options(parse_args(&args(&["--32"])).unwrap().command);
        assert_eq!(thirty_two.size, Some(OutputSize::Bits32));
        let x32 = assemble_options(parse_args(&args(&["--x32"])).unwrap().command);
        assert_eq!(x32.size, Some(OutputSize::X32));
        let sixty_four = assemble_options(parse_args(&args(&["--64"])).unwrap().command);
        assert_eq!(sixty_four.size, Some(OutputSize::Bits64));
        let little = assemble_options(parse_args(&args(&["-EL"])).unwrap().command);
        assert_eq!(little.endian, Some(Endianness::Little));
        let big = assemble_options(parse_args(&args(&["-EB"])).unwrap().command);
        assert_eq!(big.endian, Some(Endianness::Big));

        let quiet = assemble_options(parse_args(&args(&["-W"])).unwrap().command);
        assert!(!quiet.warnings);
        let quiet_long = assemble_options(parse_args(&args(&["--no-warn"])).unwrap().command);
        assert!(!quiet_long.warnings);
        let fatal = assemble_options(parse_args(&args(&["--fatal-warnings"])).unwrap().command);
        assert!(fatal.fatal_warnings);
        for reset in ["--no-warn", "--warn"] {
            let options = assemble_options(
                parse_args(&args(&["--fatal-warnings", reset]))
                    .unwrap()
                    .command,
            );
            assert!(!options.fatal_warnings, "{reset}");
            assert_eq!(options.warnings, reset == "--warn", "{reset}");
        }
        let fatal_last = assemble_options(
            parse_args(&args(&["--no-warn", "--fatal-warnings"]))
                .unwrap()
                .command,
        );
        assert!(fatal_last.warnings);
        assert!(fatal_last.fatal_warnings);

        let end_of_options =
            assemble_options(parse_args(&args(&["--", "-source.s"])).unwrap().command);
        assert_eq!(
            end_of_options.inputs,
            vec![Input::File(PathBuf::from("-source.s"))]
        );

        assert_eq!(
            parse_args(&args(&["--help"])).unwrap().command,
            Command::Help
        );
        assert_eq!(parse_args(&args(&["-h"])).unwrap().command, Command::Help);
        assert_eq!(
            parse_args(&args(&["--version"])).unwrap().command,
            Command::Version
        );
        let verbose = assemble_options(parse_args(&args(&["-v"])).unwrap().command);
        assert!(verbose.verbose);
        let verbose_upper = assemble_options(parse_args(&args(&["-V"])).unwrap().command);
        assert!(verbose_upper.verbose);
        assert_eq!(
            parse_args(&args(&["-version"])).unwrap().command,
            Command::Version
        );
        assert_eq!(
            parse_args(&args(&["--license"])).unwrap().command,
            Command::License
        );
        assert_eq!(
            parse_args(&args(&["--third-party-notices"]))
                .unwrap()
                .command,
            Command::License
        );

        let default_stdin = assemble_options(parse_args(&args(&[])).unwrap().command);
        assert_eq!(default_stdin.inputs, vec![Input::Stdin]);
        assert_eq!(default_stdin.output, PathBuf::from("a.out"));
    }

    #[test]
    fn parse_args_reports_errors() {
        for bad in [
            &["-o"][..],
            &["-I"][..],
            &["--target"][..],
            &["--target", ""][..],
            &["--target="][..],
            &["-march="][..],
            &["-mcpu="][..],
            &["-mtune="][..],
            &["-a="][..],
            &["-al="][..],
            &["-az"][..],
            &["--defsym"][..],
            &["--defsym", "bad"][..],
            &["--defsym=bad"][..],
            &["--unknown"][..],
            &["-q"][..],
            &["--gdwarf-6"][..],
            &["--compress-debug-sections=foo"][..],
            &["--multibyte-handling=bad"][..],
            &["--listing-lhs-width=x"][..],
            &["--listing-rhs-width=-1"][..],
            &["--listing-cont-lines=x"][..],
            &["--size-check=bad"][..],
            &["--elf-stt-common=maybe"][..],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn expand_response_files_reads_and_recurses() {
        let dir = temp_dir("response");
        let nested = dir.join("nested.args");
        std::fs::write(&nested, "-g main.s").unwrap();
        let outer = dir.join("outer.args");
        std::fs::write(&outer, format!("-o out.o @{}", nested.display())).unwrap();

        let expanded =
            expand_response_files(&args(&["--64", &format!("@{}", outer.display())])).unwrap();
        assert_eq!(expanded, args(&["--64", "-o", "out.o", "-g", "main.s"]));

        assert_eq!(
            expand_response_files(&args(&["@/does/not/exist.args"])).unwrap(),
            args(&["@/does/not/exist.args"])
        );
        let directory_reference = format!("@{}", dir.display());
        assert_eq!(
            expand_response_files(&args(&[&directory_reference])).unwrap(),
            args(&[&directory_reference])
        );
    }

    #[test]
    fn response_file_parser_preserves_quoted_and_escaped_arguments() {
        let mut parsed = Vec::new();
        for_each_response_argument(
            "-o \"/tmp/with space/out file.o\" '/tmp/with space/in file.s' empty=\"\" escaped\\ path",
            |argument| {
                parsed.push(argument.to_string());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            parsed,
            [
                "-o",
                "/tmp/with space/out file.o",
                "/tmp/with space/in file.s",
                "empty=",
                "escaped path",
            ]
        );

        for (source, expected) in [
            ("'unterminated", "unterminated"),
            ("\"unterminated", "unterminated"),
            ("trailing\\", "trailing"),
            ("name\u{a0}part", "name\u{a0}part"),
        ] {
            let mut eof_terminated = Vec::new();
            for_each_response_argument(source, |argument| {
                eof_terminated.push(argument.to_string());
                Ok(())
            })
            .unwrap();
            assert_eq!(eof_terminated, [expected]);
        }

        let mut continued = Vec::new();
        for_each_response_argument("  one  two\\\nthree ", |argument| {
            continued.push(argument.to_string());
            Ok(())
        })
        .unwrap();
        assert_eq!(continued, ["one", "twothree"]);

        let mut token = String::new();
        let mut started = false;
        assert!(push_response_character(&mut token, 'x', &mut started, usize::MAX).is_err());

        let mut output = Vec::new();
        assert!(push_response_argument_with_reserves(&mut output, "x", usize::MAX, 1).is_err());
        assert!(push_response_argument_with_reserves(&mut output, "x", 1, usize::MAX).is_err());

        assert!(for_each_response_argument("x", accept_response_argument).is_ok());
        let mut accept = accept_response_argument;
        assert!(
            for_each_response_argument_with_reserve("x", &mut accept, Some(usize::MAX),).is_err()
        );
        assert!(
            for_each_response_argument_with_reserve("\\x", &mut accept, Some(usize::MAX),).is_err()
        );
    }

    #[test]
    fn response_file_reader_reports_open_size_and_utf8_failures() {
        let mut budget = ResponseBudget::new(1, 1);
        assert!(
            read_response_file(std::path::Path::new("/no/such/response-file"), &mut budget)
                .unwrap()
                .is_none()
        );

        let dir = temp_dir("response-reader-errors");
        let oversized = dir.join("oversized.args");
        std::fs::write(&oversized, b"ab").unwrap();
        assert_eq!(
            read_response_file(&oversized, &mut ResponseBudget::new(1, 1)).unwrap_err(),
            RESPONSE_FILE_LIMIT_ERROR
        );

        let invalid = dir.join("invalid.args");
        std::fs::write(&invalid, [0xff]).unwrap();
        let error = read_response_file(&invalid, &mut ResponseBudget::new(1, 1)).unwrap_err();
        assert!(error.contains("cannot read argument file"), "{error}");
        let reference = format!("@{}", invalid.display());
        let error = expand_response_files(&args(&[&reference])).unwrap_err();
        assert!(error.contains("cannot read argument file"), "{error}");
    }

    #[test]
    fn expand_response_files_accepts_quoted_paths() {
        let dir = temp_dir("response quoted paths");
        let response = dir.join("quoted args.rsp");
        std::fs::write(
            &response,
            "-o \"/tmp/with space/out file.o\" \"/tmp/with space/in file.s\"",
        )
        .unwrap();
        assert_eq!(
            expand_response_files(&args(&[&format!("@{}", response.display())])).unwrap(),
            args(&[
                "-o",
                "/tmp/with space/out file.o",
                "/tmp/with space/in file.s",
            ])
        );
    }

    #[test]
    fn expand_response_files_rejects_direct_and_indirect_cycles() {
        let dir = temp_dir("response-cycle");
        let direct = dir.join("direct.args");
        std::fs::write(&direct, format!("@{}", direct.display())).unwrap();
        let error = expand_response_files(&args(&[&format!("@{}", direct.display())])).unwrap_err();
        assert!(error.contains("cyclic argument-file reference"), "{error}");

        let first = dir.join("first.args");
        let second = dir.join("second.args");
        std::fs::write(&first, format!("@{}", second.display())).unwrap();
        std::fs::write(&second, format!("@{}", first.display())).unwrap();
        let error = expand_response_files(&args(&[&format!("@{}", first.display())])).unwrap_err();
        assert!(error.contains("cyclic argument-file reference"), "{error}");

        let repeated = args(&[
            &format!("@{}", second.display()),
            &format!("@{}", second.display()),
        ]);
        std::fs::write(&second, "--64").unwrap();
        assert_eq!(
            expand_response_files(&repeated).unwrap(),
            args(&["--64", "--64"])
        );
    }

    #[test]
    fn expand_response_files_bounds_acyclic_nesting() {
        let dir = temp_dir("response-depth");
        let files = (0..=MAX_RESPONSE_FILE_DEPTH)
            .map(|index| dir.join(format!("{index}.args")))
            .collect::<Vec<_>>();
        for (current, next) in files.iter().zip(files.iter().skip(1)) {
            std::fs::write(current, format!("@{}", next.display())).unwrap();
        }
        std::fs::write(files.last().unwrap(), "--64").unwrap();
        let first = files.first().unwrap();
        let error = expand_response_files(&args(&[&format!("@{}", first.display())])).unwrap_err();
        assert!(error.contains("argument-file nesting exceeds"), "{error}");

        let shallow_end = files.get(MAX_RESPONSE_FILE_DEPTH - 1).unwrap();
        std::fs::write(shallow_end, "--64").unwrap();
        assert_eq!(
            expand_response_files(&args(&[&format!("@{}", first.display())])).unwrap(),
            args(&["--64"])
        );
    }

    #[test]
    fn expand_response_files_bounds_cumulative_fan_out() {
        let dir = temp_dir("response-fan-out");
        let leaf = dir.join("leaf.args");
        std::fs::write(&leaf, "--64").unwrap();

        let mut next = leaf;
        for level in 0..12 {
            let current = dir.join(format!("{level}.args"));
            std::fs::write(&current, format!("@{} @{}", next.display(), next.display())).unwrap();
            next = current;
        }

        let reference = format!("@{}", next.display());
        let error = expand_response_files_with_budget(
            &args(&[&reference]),
            ResponseBudget::new(256, usize::MAX),
        )
        .unwrap_err();
        assert_eq!(error, RESPONSE_FILE_LIMIT_ERROR);
    }

    #[test]
    fn expand_response_files_accepts_exact_cumulative_boundaries() {
        let dir = temp_dir("response-budget-boundary");
        let leaf = dir.join("leaf.args");
        let contents = "one two";
        std::fs::write(&leaf, contents).unwrap();
        let reference = format!("@{}", leaf.display());
        let input = args(&[&reference]);
        // The traversal accounts for the `@file` operand, the file contents, and each expanded
        // terminal argument. At the exact argument and byte boundaries, expansion still works.
        let exact_bytes = reference.len() + contents.len() + "one".len() + "two".len();
        assert_eq!(
            expand_response_files_with_budget(&input, ResponseBudget::new(3, exact_bytes)).unwrap(),
            args(&["one", "two"])
        );

        let argument_error =
            expand_response_files_with_budget(&input, ResponseBudget::new(2, exact_bytes))
                .unwrap_err();
        assert_eq!(argument_error, RESPONSE_FILE_LIMIT_ERROR);
        let byte_error =
            expand_response_files_with_budget(&input, ResponseBudget::new(3, exact_bytes - 1))
                .unwrap_err();
        assert_eq!(byte_error, RESPONSE_FILE_LIMIT_ERROR);
    }

    #[test]
    fn assemble_source_matches_pipeline_and_reports_errors() {
        let bytes = assemble_source(".text\n", &[]).unwrap();
        assert!(bytes.starts_with(b"\x7fELF"));

        let with_defsym = assemble_source(
            ".data\n.if VALUE\n.byte 1\n.endif\n",
            &[(String::from("VALUE"), 1)],
        )
        .unwrap();
        assert!(with_defsym.starts_with(b"\x7fELF"));

        let defined_data =
            assemble_source(".data\n.long FOO\n", &[(String::from("FOO"), 42)]).unwrap();
        let elf = stratum_elf::ElfFile::parse(&defined_data).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        assert_eq!(data.data, [42, 0, 0, 0]);
        let foo = elf
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"FOO"))
            .unwrap();
        assert_eq!(foo.section_index, stratum_elf::ElfSectionIndex::Abs.raw());
        assert_eq!(foo.value, 42);
        assert_eq!(elf.relocations, []);

        let negative_data =
            assemble_source(".data\n.long NEG\n", &[(String::from("NEG"), -1)]).unwrap();
        let elf = stratum_elf::ElfFile::parse(&negative_data).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        assert_eq!(data.data, [0xff; 4]);
        let negative = elf
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"NEG"))
            .unwrap();
        assert_eq!(
            negative.section_index,
            stratum_elf::ElfSectionIndex::Abs.raw()
        );
        assert_eq!(negative.value, u64::MAX);
        assert_eq!(elf.relocations, []);

        let aligned_bss = assemble_source(".bss\n.zero 4\n.balign 4, 1\n", &[]).unwrap();
        assert!(aligned_bss.starts_with(b"\x7fELF"));

        let frontend_error = assemble_source(".text\n.bogus_directive\n", &[]);
        assert!(frontend_error.is_err());

        let shifted_error = assemble_source(
            ".if 0\n.byte 1\n.endif\n.macro emit\n.byte 2\n.endm\nemit\n.bogus_directive\n",
            &[],
        )
        .unwrap_err();
        assert!(
            shifted_error.contains("{standard input}:8: Error:"),
            "{shifted_error}"
        );
    }

    #[test]
    fn assemble_source_preserves_x86_64_got_tls_and_size_relocation_types() {
        use stratum_elf::{ElfFile, ElfRelocationType};

        let source = concat!(
            ".data\n",
            ".quad ext@GOT\n",
            ".long ext@GOTPCREL\n",
            ".quad ext@GOTOFF\n",
            ".quad ext@DTPOFF\n",
            ".long ext@DTPOFF\n",
            ".quad ext@TPOFF\n",
            ".long ext@TPOFF\n",
            ".quad ext@SIZE\n",
            ".long ext@SIZE\n",
            ".long ext@GOT\n",
            ".quad ext@GOTPCREL\n",
            ".long ext@PLT\n",
            ".quad ext@PLTOFF\n",
            ".quad ext@GOTPLT\n",
            ".long ext@TLSGD\n",
            ".long ext@TLSLD\n",
            ".long ext@GOTTPOFF\n",
            ".text\n",
            "movq ext@GOTPCREL(%rip), %rax\n",
            "leaq ext@TLSGD(%rip), %rdi\n",
            "leaq ext@TLSLD(%rip), %rdi\n",
            "movq ext@GOTTPOFF(%rip), %rax\n",
        );
        let bytes = assemble_source(source, &[]).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let expected = [
            ElfRelocationType::RX8664Got64,
            ElfRelocationType::RX8664Gotpcrel,
            ElfRelocationType::RX8664Gotoff64,
            ElfRelocationType::RX8664Dtpoff64,
            ElfRelocationType::RX8664Dtpoff32,
            ElfRelocationType::RX8664Tpoff64,
            ElfRelocationType::RX8664Tpoff32,
            ElfRelocationType::RX8664Size64,
            ElfRelocationType::RX8664Size32,
            ElfRelocationType::RX8664Got32,
            ElfRelocationType::RX8664Gotpcrel64,
            ElfRelocationType::RX8664Plt32,
            ElfRelocationType::RX8664Pltoff64,
            ElfRelocationType::RX8664Gotplt64,
            ElfRelocationType::RX8664Tlsgd,
            ElfRelocationType::RX8664Tlsld,
            ElfRelocationType::RX8664Gottpoff,
            ElfRelocationType::RX8664RexGotpcrelx,
            ElfRelocationType::RX8664Tlsgd,
            ElfRelocationType::RX8664Tlsld,
            ElfRelocationType::RX8664Gottpoff,
        ];
        assert_eq!(elf.relocations.len(), expected.len());
        for relocation_type in expected {
            assert!(
                elf.relocations
                    .iter()
                    .any(|relocation| relocation.relocation_type == relocation_type),
                "missing {relocation_type:?}"
            );
        }
        for relocation_type in [
            ElfRelocationType::RX8664Tlsgd,
            ElfRelocationType::RX8664Tlsld,
            ElfRelocationType::RX8664Gottpoff,
        ] {
            let mut addends = elf
                .relocations
                .iter()
                .filter(|relocation| relocation.relocation_type == relocation_type)
                .map(|relocation| relocation.addend)
                .collect::<Vec<_>>();
            addends.sort_unstable();
            assert_eq!(addends, [Some(-4), Some(0)], "{relocation_type:?}");
        }
        let got_load = elf
            .relocations
            .iter()
            .find(|relocation| relocation.relocation_type == ElfRelocationType::RX8664RexGotpcrelx)
            .unwrap();
        assert_eq!(got_load.addend, Some(-4));
    }

    #[test]
    fn assemble_source_marks_x86_64_tls_relocation_symbols_as_tls() {
        use stratum_elf::{ElfFile, ElfSymbolBind, ElfSymbolType};

        let source = concat!(
            ".data\n",
            ".quad dtpoff64@DTPOFF\n",
            ".long dtpoff32@DTPOFF\n",
            ".quad tpoff64@TPOFF\n",
            ".long tpoff32@TPOFF\n",
            ".type object_tls,@object\n",
            ".quad object_tls@TPOFF\n",
            ".type declared_tls,@tls_object\n",
            ".quad declared_tls@DTPOFF\n",
            ".text\n",
            "leaq general_dynamic@TLSGD(%rip), %rdi\n",
            "leaq local_dynamic@TLSLD(%rip), %rdi\n",
            "movq initial_exec@GOTTPOFF(%rip), %rax\n",
        );
        let bytes = assemble_source(source, &[]).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        for name in [
            b"dtpoff64".as_slice(),
            b"dtpoff32",
            b"tpoff64",
            b"tpoff32",
            b"object_tls",
            b"declared_tls",
            b"general_dynamic",
            b"local_dynamic",
            b"initial_exec",
        ] {
            let symbol = elf
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name))
                .unwrap();
            assert_eq!(symbol.symbol_type, ElfSymbolType::Tls);
            assert_eq!(symbol.bind, ElfSymbolBind::Global);
            assert_eq!(symbol.section_index, 0);
        }

        assert!(
            assemble_source(
                ".type function_tls,@function\n.quad function_tls@TPOFF\n",
                &[],
            )
            .is_err()
        );
    }

    #[test]
    fn gas_symbol_type_extensions_emit_exact_elf_info() {
        use stratum_elf::{ElfFile, ElfSymbolBind, ElfSymbolType};

        let bytes = assemble_source(
            concat!(
                ".text\nresolver:\n.type resolver,@gnu_indirect_function\n",
                "singleton:\n.type singleton,%gnu_unique_object\n",
                ".type ordinary_common,@common\n",
                ".file \"source.c\"\n",
            ),
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let symbol = |name: &str| {
            elf.symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
                .unwrap()
        };
        assert_eq!(symbol("resolver").symbol_type, ElfSymbolType::GnuIfunc);
        assert_eq!(symbol("resolver").bind, ElfSymbolBind::Local);
        assert_eq!(symbol("singleton").symbol_type, ElfSymbolType::Object);
        assert_eq!(symbol("singleton").bind, ElfSymbolBind::GnuUnique);
        assert_eq!(symbol("ordinary_common").symbol_type, ElfSymbolType::Object);
        assert_eq!(symbol("ordinary_common").bind, ElfSymbolBind::Global);
        assert_eq!(symbol("source.c").symbol_type, ElfSymbolType::File);
        assert_eq!(symbol("source.c").bind, ElfSymbolBind::Local);
        assert_eq!(symbol("source.c").section_index, 0xfff1);
    }

    #[test]
    fn elf_stt_common_cli_policy_controls_common_symbol_type() {
        use stratum_elf::{ElfFile, ElfSymbolType};

        let dir = temp_dir("elf-stt-common");
        let input = dir.join("common.s");
        std::fs::write(&input, ".comm shared,16\n").unwrap();
        for (name, policy, expected) in [
            ("default", None, ElfSymbolType::Object),
            ("no", Some(ElfSttCommon::No), ElfSymbolType::Object),
            ("yes", Some(ElfSttCommon::Yes), ElfSymbolType::Common),
        ] {
            let output = dir.join(format!("{name}.o"));
            let options = AssembleOptions {
                inputs: vec![Input::File(input.clone())],
                output: output.clone(),
                elf_stt_common: policy,
                ..AssembleOptions::default()
            };
            assert_eq!(run(&assemble_command(options)), 0, "{name}");
            let bytes = std::fs::read(output).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let common = elf
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"shared"))
                .unwrap();
            assert_eq!(common.symbol_type, expected, "{name}");
            assert_eq!(common.section_index, 0xfff2, "{name}");
        }
    }

    #[test]
    fn assemble_source_synthesizes_the_x86_64_got_symbol_only_when_required() {
        use stratum_elf::{ElfFile, ElfSymbolBind, ElfSymbolType};

        for source in [
            ".data\n.quad ext@GOT\n",
            ".data\n.long ext@GOTPCREL\n",
            ".data\n.quad ext@GOTOFF\n",
            ".data\n.quad ext@GOTPLT\n",
            ".data\n.quad ext@PLTOFF\n",
            ".data\n.quad ext@DTPOFF\n",
            ".data\n.quad ext@TPOFF\n",
            ".text\nmovq ext@GOTPCREL(%rip), %rax\n",
            ".text\nleaq ext@TLSGD(%rip), %rdi\n",
            ".text\nleaq ext@TLSLD(%rip), %rdi\n",
            ".text\nmovq ext@GOTTPOFF(%rip), %rax\n",
        ] {
            let bytes = assemble_source(source, &[]).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let got = elf
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"_GLOBAL_OFFSET_TABLE_"))
                .unwrap();
            assert_eq!(got.bind, ElfSymbolBind::Global);
            assert_eq!(got.symbol_type, ElfSymbolType::NoType);
            assert_eq!(got.section_index, 0);
        }

        let bytes = assemble_source(".data\n.quad ext@SIZE\n", &[]).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        assert!(
            elf.symbols
                .iter()
                .all(|symbol| symbol.name.as_deref() != Some(b"_GLOBAL_OFFSET_TABLE_"))
        );
    }

    #[test]
    fn assemble_source_preserves_non_rip_x86_64_symbol_displacements() {
        use stratum_elf::{ElfFile, ElfRelocationType};

        let source = concat!(
            ".text\n",
            "movq ext(%rbx), %rax\n",
            "movq ext+8(%rbx,%rcx,4), %rax\n",
        );
        let bytes = assemble_source(source, &[]).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let relocations = elf
            .relocations
            .iter()
            .filter(|relocation| relocation.relocation_type == ElfRelocationType::RX866432S)
            .collect::<Vec<_>>();
        assert_eq!(relocations.len(), 2);
        let first = relocations.first().unwrap();
        let second = relocations.get(1).unwrap();
        assert_eq!((first.offset, first.addend), (3, Some(0)));
        assert_eq!((second.offset, second.addend), (11, Some(8)));

        let text_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        let text = elf
            .sections
            .iter()
            .find(|section| section.header_index == text_header.index)
            .unwrap();
        assert_eq!(
            text.data,
            [
                0x48, 0x8b, 0x83, 0, 0, 0, 0, 0x48, 0x8b, 0x84, 0x8b, 0, 0, 0, 0,
            ]
        );
    }

    #[test]
    fn assemble_source_normalizes_x86_64_modifier_addend_spellings() {
        use stratum_elf::{ElfFile, ElfRelocationType};

        let bytes = assemble_source(
            concat!(
                ".data\n",
                ".quad ext+4@GOT\n",
                ".quad -4+ext@GOT\n",
                ".quad ext@GOT+4\n",
                ".quad 4+ext@GOT\n",
                ".quad ext@GOT-4\n",
            ),
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let addends = elf
            .relocations
            .iter()
            .filter(|relocation| relocation.relocation_type == ElfRelocationType::RX8664Got64)
            .map(|relocation| relocation.addend)
            .collect::<Vec<_>>();
        assert_eq!(addends, [Some(4), Some(-4), Some(4), Some(4), Some(-4)]);
    }

    #[test]
    fn assemble_source_wraps_x86_64_quad_relocation_addends_to_elf64() {
        use stratum_elf::{ElfFile, ElfRelocationType};

        let bytes = assemble_source(
            concat!(
                ".data\n",
                ".quad ext+9223372036854775808\n",
                ".quad ext+0xffffffffffffffff\n",
                ".quad ext+18446744073709551616\n",
            ),
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let addends = elf
            .relocations
            .iter()
            .filter(|relocation| relocation.relocation_type == ElfRelocationType::RX866464)
            .map(|relocation| relocation.addend)
            .collect::<Vec<_>>();
        assert_eq!(addends, [Some(i64::MIN), Some(-1), Some(0)]);
    }

    #[test]
    fn assemble_source_rejects_invalid_x86_64_relocation_widths_and_forms() {
        for source in [
            ".data\n.byte ext@GOT\n",
            ".data\n.word ext@SIZE\n",
            ".data\n.long ext@GOTOFF\n",
            ".data\n.quad ext@TLSGD\n",
            ".data\n.quad ext@PLT\n",
            ".data\n.long ext@PLTOFF\n",
            ".data\n.long ext@GOTPLT\n",
            ".data\n.long ext@NOT_A_RELOC\n",
            ".text\nleaq ext@GOTTPOFF(%rip), %rax\n",
            ".text\nmovq ext@TLSGD(%rip), %rax\n",
            ".text\nleaq ext@TLSLD(%rip), %rax\n",
            ".text\nmovl ext@GOTTPOFF(%rip), %eax\n",
            ".text\nmovq ext@GOTPCREL(%rbx), %rax\n",
            ".text\ncall ext@GOTPCREL\n",
            ".text\ncall *ext@GOTPCREL(%rip)\n",
            ".text\ncall foo+bar\n",
            ".text\njmp foo+bar\n",
            ".text\nje foo+bar\n",
            ".text\nmovq ext+other(%rbx), %rax\n",
            ".text\nmovq ext+other(%rip), %rax\n",
        ] {
            assert!(assemble_source(source, &[]).is_err(), "accepted {source:?}");
        }
    }

    #[test]
    fn assemble_source_folds_same_section_set_aliases_without_relocations() {
        for (directive, width) in [(".byte", 1), (".word", 2), (".long", 4), (".quad", 8)] {
            let source = format!(".data\n.set here,.\n{directive} here-.\n");
            let bytes = assemble_source(&source, &[]).unwrap();
            let elf = stratum_elf::ElfFile::parse(&bytes).unwrap();
            assert!(elf.relocations.is_empty(), "{source}");
            let data_header = elf
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".data"))
                .unwrap();
            let data = elf
                .sections
                .iter()
                .find(|section| section.header_index == data_header.index)
                .unwrap();
            assert_eq!(data.data, vec![0; width], "{source}");
        }
    }

    #[test]
    fn assemble_source_projects_declaration_only_symbols_like_gnu_as() {
        use stratum_elf::{ElfFile, ElfSymbolBind, ElfSymbolType, ElfSymbolVisibility};

        for declaration in [".extern x", ".weak x"] {
            let source = format!(".text\n.globl retained\nretained:\n{declaration}\n");
            let bytes = assemble_source(&source, &[]).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            assert!(
                elf.symbols
                    .iter()
                    .any(|symbol| symbol.name.as_deref() == Some(b"retained")),
                "{source}"
            );
            assert!(
                elf.symbols
                    .iter()
                    .all(|symbol| symbol.name.as_deref() != Some(b"x")),
                "{source}"
            );
        }

        for (source, binding, symbol_type, visibility, size) in [
            (
                ".local x\n",
                ElfSymbolBind::Global,
                ElfSymbolType::NoType,
                ElfSymbolVisibility::Default,
                0,
            ),
            (
                ".hidden x\n",
                ElfSymbolBind::Global,
                ElfSymbolType::NoType,
                ElfSymbolVisibility::Hidden,
                0,
            ),
            (
                ".type x,@object\n",
                ElfSymbolBind::Global,
                ElfSymbolType::Object,
                ElfSymbolVisibility::Default,
                0,
            ),
            (
                ".size x,4\n",
                ElfSymbolBind::Global,
                ElfSymbolType::NoType,
                ElfSymbolVisibility::Default,
                4,
            ),
        ] {
            let bytes = assemble_source(source, &[]).unwrap();
            let elf = ElfFile::parse(&bytes).unwrap();
            let symbol = elf
                .symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(b"x"))
                .unwrap();
            assert_eq!(symbol.bind, binding, "{source}");
            assert_eq!(symbol.symbol_type, symbol_type, "{source}");
            assert_eq!(symbol.visibility, visibility, "{source}");
            assert_eq!(symbol.section_index, 0, "{source}");
            assert_eq!(symbol.size, size, "{source}");
        }

        let bytes = assemble_source(".text\n.extern x\nx:\n", &[]).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let symbol = elf
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"x"))
            .unwrap();
        assert_eq!(symbol.bind, ElfSymbolBind::Local);
        assert_ne!(symbol.section_index, 0);
    }

    #[test]
    fn assemble_source_matches_gnu_alias_type_size_and_linkage_inheritance() {
        use stratum_elf::{ElfFile, ElfSymbolBind, ElfSymbolType, ElfSymbolVisibility};

        let bytes = assemble_source(
            concat!(
                ".text\n",
                ".type base,@function\n.size base,11\nbase:\n",
                ".type pre_type,@object\n.set pre_type,base\n",
                ".size pre_size,7\n.set pre_size,base\n",
                ".set post_type,base\n.type post_type,@object\n",
                ".set post_size,base\n.size post_size,5\n",
                ".set forward,late\n.type late,@object\n.size late,13\nlate:\n",
                ".globl global_base\n.hidden global_base\n",
                ".type global_base,@function\n.size global_base,17\nglobal_base:\n",
                ".set local_alias,global_base\n",
            ),
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let symbol = |name: &str| {
            elf.symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
                .unwrap()
        };

        assert_eq!(symbol("base").symbol_type, ElfSymbolType::Function);
        assert_eq!(symbol("base").size, 11);
        assert_eq!(symbol("pre_type").symbol_type, ElfSymbolType::Object);
        assert_eq!(symbol("pre_type").size, 11);
        assert_eq!(symbol("pre_size").symbol_type, ElfSymbolType::Function);
        assert_eq!(symbol("pre_size").size, 7);
        assert_eq!(symbol("post_type").symbol_type, ElfSymbolType::Object);
        assert_eq!(symbol("post_type").size, 11);
        assert_eq!(symbol("post_size").symbol_type, ElfSymbolType::Function);
        assert_eq!(symbol("post_size").size, 5);
        assert_eq!(symbol("forward").symbol_type, ElfSymbolType::Object);
        assert_eq!(symbol("forward").size, 13);
        let local_alias = symbol("local_alias");
        assert_eq!(local_alias.symbol_type, ElfSymbolType::Function);
        assert_eq!(local_alias.size, 17);
        assert_eq!(local_alias.bind, ElfSymbolBind::Local);
        assert_eq!(local_alias.visibility, ElfSymbolVisibility::Default);
        assert_eq!(symbol("global_base").bind, ElfSymbolBind::Global);
        assert_eq!(
            symbol("global_base").visibility,
            ElfSymbolVisibility::Hidden
        );
    }

    #[test]
    fn assemble_source_canonicalizes_undefined_local_and_omits_unreferenced_weak_metadata() {
        use stratum_elf::{ElfFile, ElfSymbolBind, ElfSymbolType};

        let bytes = assemble_source(
            concat!(
                ".local unreferenced\n.local referenced\n.data\n.quad referenced\n",
                ".weak weak_plain\n",
                ".weak weak_type\n.type weak_type,@object\n",
                ".weak weak_size\n.size weak_size,9\n",
                ".weak weak_hidden\n.hidden weak_hidden\n",
                ".weak weak_referenced\n.type weak_referenced,@function\n",
                ".quad weak_referenced\n",
            ),
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let named: Vec<_> = elf
            .symbols
            .iter()
            .filter_map(|symbol| {
                let name = symbol.name.as_deref().unwrap_or_default();
                (!name.is_empty()).then_some((name, symbol))
            })
            .collect();
        assert_eq!(
            named.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            [
                b"unreferenced".as_slice(),
                b"referenced".as_slice(),
                b"weak_referenced".as_slice(),
            ]
        );
        for (_, symbol) in named.get(..2).unwrap() {
            assert_eq!(symbol.bind, ElfSymbolBind::Global);
            assert_eq!(symbol.section_index, 0);
        }
        let referenced = named.get(1).unwrap().1;
        let weak = named.get(2).unwrap().1;
        assert_eq!(weak.bind, ElfSymbolBind::Weak);
        assert_eq!(weak.symbol_type, ElfSymbolType::Function);
        assert_eq!(weak.section_index, 0);
        assert_eq!(elf.relocations.len(), 2);
        assert_eq!(
            elf.relocations.first().unwrap().symbol,
            u64::from(referenced.index)
        );
        assert_eq!(
            elf.relocations.get(1).unwrap().symbol,
            u64::from(weak.index)
        );
    }

    #[test]
    fn assemble_source_strips_temps_and_uses_section_relocations_for_local_definitions() {
        use stratum_elf::{ElfFile, ElfSymbolBind, ElfSymbolType};

        let bytes = assemble_source(
            concat!(
                ".section .text.base,\"ax\",@progbits\n",
                "base:\n.byte 1\n.Ltmp:\n.byte 2\n",
                ".globl .Lglobal\n.Lglobal:\n.byte 3\n",
                ".weak .Lweak\n.Lweak:\n.byte 4\n",
                ".data\n.quad base\n.quad .Ltmp\n.quad .Lglobal\n.quad .Lweak\n",
                "1:\n.quad 1b\n",
            ),
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let text = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text.base"))
            .unwrap();
        let data = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let section_symbol = |section_index| {
            elf.symbols
                .iter()
                .find(|symbol| {
                    symbol.symbol_type == ElfSymbolType::Section
                        && symbol.section_index == section_index
                })
                .unwrap()
        };
        let text_symbol = section_symbol(text.index);
        let data_symbol = section_symbol(data.index);
        let named: Vec<_> = elf
            .symbols
            .iter()
            .filter_map(|symbol| {
                let name = symbol.name.as_deref().unwrap_or_default();
                (!name.is_empty()).then_some((name, symbol))
            })
            .collect();
        assert_eq!(
            named.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            [
                b"base".as_slice(),
                b".Lglobal".as_slice(),
                b".Lweak".as_slice(),
            ]
        );
        let base = named.first().unwrap().1;
        let global = named.get(1).unwrap().1;
        let weak = named.get(2).unwrap().1;
        assert_eq!(base.bind, ElfSymbolBind::Local);
        assert_eq!(global.bind, ElfSymbolBind::Global);
        assert_eq!(weak.bind, ElfSymbolBind::Weak);
        assert_eq!(elf.relocations.len(), 5);
        let targets = elf
            .relocations
            .iter()
            .map(|relocation| (relocation.symbol, relocation.addend))
            .collect::<Vec<_>>();
        assert_eq!(
            targets,
            [
                (u64::from(text_symbol.index), Some(0)),
                (u64::from(text_symbol.index), Some(1)),
                (u64::from(global.index), Some(0)),
                (u64::from(weak.index), Some(0)),
                (u64::from(data_symbol.index), Some(32)),
            ]
        );
    }

    #[test]
    fn assemble_source_creates_synthetic_got_before_its_first_implicit_target() {
        let bytes = assemble_source(".text\nmovq ext@GOTPCREL(%rip), %rax\n", &[]).unwrap();
        let elf = stratum_elf::ElfFile::parse(&bytes).unwrap();
        let named: Vec<_> = elf
            .symbols
            .iter()
            .filter_map(|symbol| {
                let name = symbol.name.as_deref().unwrap_or_default();
                (!name.is_empty()).then_some((name, symbol.index))
            })
            .collect();
        assert_eq!(
            named,
            [
                (b"_GLOBAL_OFFSET_TABLE_".as_slice(), 1),
                (b"ext".as_slice(), 2),
            ]
        );
        assert_eq!(elf.relocations.len(), 1);
        assert_eq!(elf.relocations.first().unwrap().symbol, 2);
    }

    #[test]
    fn cli_emits_gnu_fill_and_negative_uleb128_bytes() {
        let bytes = assemble_source(
            ".data\n.fill 2,9,0x1122334455667788\n.uleb128 -1\n.uleb128 -18446744073709551616\n",
            &[],
        )
        .unwrap();
        let elf = stratum_elf::ElfFile::parse(&bytes).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        let mut expected = vec![
            0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ];
        expected.extend_from_slice(&[0x80; 9]);
        expected.push(0xfe);
        expected.extend_from_slice(&[0xff; 35]);
        expected.push(0x1f);
        assert_eq!(data.data, expected);
    }

    #[test]
    fn assemble_source_preserves_signed_absolute_arithmetic_and_sizes() {
        let arithmetic_data = assemble_source(
            ".set LOCAL_NEG,-2\n.size LOCAL_NEG,9\n.data\n.quad LOCAL_NEG / 2\n.quad NEG / 2\n.quad HIGH / 2\n",
            &[
                (String::from("NEG"), -2),
                (String::from("HIGH"), i128::from(u64::MAX)),
            ],
        )
        .unwrap();
        let elf = stratum_elf::ElfFile::parse(&arithmetic_data).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        // GNU binary arithmetic consumes signed low-64 operands: `u64::MAX / 2` is
        // therefore `-1 / 2`, which truncates toward zero.
        let mut expected = vec![0xff; 16];
        expected.extend([0; 8]);
        assert_eq!(data.data, expected);
        assert_eq!(elf.relocations, []);
        let local_negative = elf
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"LOCAL_NEG"))
            .unwrap();
        assert_eq!(local_negative.value, u64::MAX - 1);
        assert_eq!(local_negative.size, 9);

        let signed_size = assemble_source(".text\nfoo:\n.size foo,-1\n", &[]).unwrap();
        let elf = stratum_elf::ElfFile::parse(&signed_size).unwrap();
        let foo = elf
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"foo"))
            .unwrap();
        assert_eq!(foo.size, u64::MAX);
    }

    const GNU_SIGNED_64_EXPRESSION_SOURCE: &str = concat!(
        ".data\n",
        ".quad (1 == 1)\n",
        ".quad (0 == 1)\n",
        ".quad (2 && 3)\n",
        ".quad (0 || 7)\n",
        ".quad (0 ! 0)\n",
        ".quad 0xffffffffffffffff / 2\n",
        ".quad 0xffffffffffffffff % 2\n",
        ".quad 7 / 0\n",
        ".quad 7 % 0\n",
        ".quad 0 && (1 / 0)\n",
        ".quad 1 || (1 / 0)\n",
        ".quad (0x10000000000000000 == 0)\n",
        ".quad (0xffffffffffffffffffffffffffffffff == 0)\n",
        ".quad 1 << 0xffffffffffffffffffffffffffffffff\n",
        ".quad 0 && 0xffffffffffffffffffffffffffffffff\n",
        ".quad -1 >> 1\n",
        ".quad 1 << 64\n",
        ".quad 1 << -1\n",
        ".octa 0x10000000000000000\n",
        ".octa 0xffffffffffffffffffffffffffffffff\n",
        ".sleb128 0xffffffffffffffffffffffffffffffff\n",
        ".sleb128 0x80000000000000000000000000000000\n",
        ".sleb128 -9223372036854775809\n",
        ".uleb128 0xffffffffffffffffffffffffffffffff\n",
        ".uleb128 +0xffffffffffffffffffffffffffffffff\n",
    );

    #[test]
    fn assemble_source_emits_gnu_signed_64_expression_bytes_and_raw_octa() {
        let assembled = assemble(
            GNU_SIGNED_64_EXPRESSION_SOURCE,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &stratum_gas::Options::new(),
        );
        assert!(!assembled.has_errors(), "{:?}", assembled.diagnostics);
        let warning_messages = assembled
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity() == Severity::Warning)
            .map(Diagnostic::message)
            .collect::<Vec<_>>();
        assert_eq!(
            warning_messages,
            [
                "division by zero",
                "remainder by zero",
                "division by zero",
                "division by zero",
                "left operand is a bignum; integer 0 assumed",
                "left operand is a bignum; integer 0 assumed",
                "right operand is a bignum; integer 0 assumed",
                "right operand is a bignum; integer 0 assumed",
                "shift count out of range",
                "shift count out of range",
            ]
        );

        let bytes = assemble_source(GNU_SIGNED_64_EXPRESSION_SOURCE, &[]).unwrap();
        let elf = stratum_elf::ElfFile::parse(&bytes).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();

        let mut expected = Vec::new();
        for value in [
            -1,
            0,
            1,
            1,
            -1,
            0,
            -1,
            7,
            0,
            0,
            1,
            -1,
            -1,
            1,
            0,
            i64::MAX,
            0,
            0,
        ] {
            expected.extend_from_slice(&value.to_le_bytes());
        }
        expected.extend_from_slice(&0_u64.to_le_bytes());
        expected.extend_from_slice(&1_u64.to_le_bytes());
        expected.extend_from_slice(&u128::MAX.to_le_bytes());
        expected.extend_from_slice(&[0xff; 18]);
        expected.push(0x03);
        expected.extend_from_slice(&[0x80; 18]);
        expected.push(0x7e);
        expected.extend_from_slice(&[0xff; 9]);
        expected.push(0x7e);
        expected.extend_from_slice(&[0xff; 18]);
        expected.push(0x03);
        expected.extend_from_slice(&[0xff; 18]);
        expected.push(0x03);
        assert_eq!(data.data, expected);
        assert_eq!(elf.relocations, []);
    }

    #[test]
    fn fatal_bignum_expression_warning_prevents_output() {
        let dir = temp_dir("expression-warnings");
        let input = dir.join("expression.s");
        let output = dir.join("expression.o");
        std::fs::write(
            &input,
            ".data\n.quad 0xffffffffffffffffffffffffffffffff == 0\n",
        )
        .unwrap();
        let fatal = AssembleOptions {
            inputs: vec![Input::File(input)],
            output: output.clone(),
            fatal_warnings: true,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(fatal)), 1);
        assert!(!output.exists());
    }

    #[test]
    fn assemble_source_preserves_forward_and_external_alias_relocations() {
        use stratum_elf::{ElfFile, ElfSymbolBind};

        let defined = assemble_source(
            ".text\n\
             .set first,second+1\n\
             .equ second,target+2\n\
             .equiv protected,target+3\n\
             .globl first,second,protected\n\
             .byte 0\n\
             target:\n\
             .byte 1\n\
             .quad first\n",
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&defined).unwrap();
        let symbol = |name: &str| {
            elf.symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
                .unwrap()
        };
        let target = symbol("target");
        for (name, offset) in [("first", 4), ("second", 3), ("protected", 4)] {
            let alias = symbol(name);
            assert_eq!(alias.section_index, target.section_index, "{name}");
            assert_eq!(alias.value, offset, "{name}");
            assert_eq!(alias.bind, ElfSymbolBind::Global, "{name}");
        }
        let relocation = elf.relocations.first().unwrap();
        assert_eq!(relocation.offset, 2);
        assert_eq!(relocation.symbol, u64::from(symbol("first").index));
        assert_eq!(relocation.addend, Some(0));

        let external = assemble_source(
            ".data\n\
             .set first,second+1\n\
             .equ second,external+2\n\
             .quad first\n",
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&external).unwrap();
        let external = elf
            .symbols
            .iter()
            .find(|symbol| symbol.name.as_deref() == Some(b"external"))
            .unwrap();
        assert_eq!(external.bind, ElfSymbolBind::Global);
        for symbol in &elf.symbols {
            assert_ne!(symbol.name.as_deref(), Some(b"first".as_slice()));
            assert_ne!(symbol.name.as_deref(), Some(b"second".as_slice()));
        }
        let relocation = elf.relocations.first().unwrap();
        assert_eq!(relocation.symbol, u64::from(external.index));
        assert_eq!(relocation.addend, Some(3));
    }

    #[test]
    fn cli_elf_preserves_common_and_weak_undefined_bindings() {
        use stratum_elf::{ElfFile, ElfSectionIndex, ElfSymbolBind, ElfSymbolType};

        let bytes = assemble_source(
            ".data\n\
             .quad weak_ext\n\
             .weak weak_ext\n\
             .extern ordinary\n\
             .comm ordinary, 4, 4\n\
             .comm zero_align, 4, 0\n\
             .comm repeated, 4, 2\n\
             .comm repeated, 8, 8\n\
             .comm remains_global, 4\n\
             .local remains_global\n\
             .local local_common\n\
             .comm local_common, 16, 16\n",
            &[],
        )
        .unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let symbol = |name: &str| {
            elf.symbols
                .iter()
                .find(|symbol| symbol.name.as_deref() == Some(name.as_bytes()))
                .unwrap()
        };

        let ordinary = symbol("ordinary");
        assert_eq!(ordinary.bind, ElfSymbolBind::Global);
        assert_eq!(ordinary.symbol_type, ElfSymbolType::Object);
        assert_eq!(ordinary.section_index, ElfSectionIndex::Common.raw());
        assert_eq!((ordinary.value, ordinary.size), (4, 4));
        assert_eq!(
            (symbol("zero_align").value, symbol("zero_align").size),
            (4, 4)
        );
        assert_eq!((symbol("repeated").value, symbol("repeated").size), (8, 4));
        let remains_global = symbol("remains_global");
        assert_eq!(remains_global.bind, ElfSymbolBind::Global);
        assert_eq!(remains_global.section_index, ElfSectionIndex::Common.raw());

        let weak = symbol("weak_ext");
        assert_eq!(weak.bind, ElfSymbolBind::Weak);
        assert_eq!(weak.symbol_type, ElfSymbolType::NoType);
        assert_eq!(weak.section_index, 0);
        assert_eq!((weak.value, weak.size), (0, 0));
        assert_eq!(
            elf.relocations.first().unwrap().symbol,
            u64::from(weak.index)
        );

        let bss = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".bss"))
            .unwrap();
        let local = symbol("local_common");
        assert_eq!(local.bind, ElfSymbolBind::Local);
        assert_eq!(local.symbol_type, ElfSymbolType::Object);
        assert_eq!(local.section_index, bss.index);
        assert_eq!((local.value, local.size), (0, 16));

        assert!(assemble_source(".weak x\n.comm x,4\n", &[]).is_err());
        assert!(assemble_source(".comm x,4\n.weak x\n", &[]).is_err());
        assert!(assemble_source(".comm x,4\n.type x,@function\n", &[]).is_err());
    }

    #[test]
    fn nonzero_bss_is_diagnosed_before_writer_materialization() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        let result = assemble(".bss\n.byte 1\n", target, &build_pipeline_options(&[]));
        assert!(result.has_errors());
        let emitted = emit_object(&result.module, &result.layout, None);
        assert!(emitted.is_err());
    }

    #[test]
    fn render_diagnostics_gas_filters_warnings_in_gnu_form() {
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        let result = assemble(
            ".text\n.warning \"careful\"\n",
            target,
            &build_pipeline_options(&[]),
        );
        assert!(has_warnings(&result.diagnostics));
        let shown = render_diagnostics_gas("warn.s", "x", &result.diagnostics, true);
        assert!(shown.starts_with("warn.s: Assembler messages:\n"));
        assert!(shown.contains("Warning:"));
        assert!(shown.contains("careful"));
        let hidden = render_diagnostics_gas("warn.s", "x", &result.diagnostics, false);
        assert_eq!(hidden, "");
    }

    #[test]
    fn render_diagnostics_gas_locates_errors_like_gnu_as() {
        let source = ".text\n.bogus_directive\n";
        let target = AsmTarget::from_spec(TargetSpec::x86_64());
        let result = assemble(source, target, &build_pipeline_options(&[]));
        assert!(result.has_errors());
        let rendered = render_diagnostics_gas("in.s", source, &result.diagnostics, true);
        assert!(rendered.starts_with("in.s: Assembler messages:\n"));
        assert!(rendered.contains("in.s:2: Error:"));
    }

    #[test]
    fn multi_input_diagnostics_report_the_originating_file_and_local_line() {
        let dir = temp_dir("multi-input-origin");
        let first = dir.join("first.s");
        let second = dir.join("second.s");
        std::fs::write(&first, ".data\n").unwrap();
        std::fs::write(&second, ".bogus_directive\n").unwrap();
        let input_list = vec![Input::File(first.clone()), Input::File(second.clone())];
        let inputs = read_inputs(&input_list, false).unwrap();
        let result = assemble(
            &inputs.source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &build_pipeline_options(&[]),
        );
        assert!(result.has_errors());
        let rendered = render_diagnostics_gas_with_origins(
            &first.display().to_string(),
            &inputs.source,
            &result.diagnostics,
            true,
            &inputs.origins,
            &[],
        );
        assert!(
            rendered.contains(&format!("{}:1: Error:", second.display())),
            "{rendered}"
        );
        assert!(!rendered.contains(&format!("{}:2: Error:", first.display())));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temporary file cleanup"
        )]
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn render_diagnostics_gas_handles_unlocated_and_multiple() {
        let unlabelled = Diagnostic::error("first");
        let located = Diagnostic::new(Severity::Note, "second")
            .with_label(Label::new(Span::new(FileId::from_raw(0), 0, 1), "here"));
        let diagnostics = vec![unlabelled, located];
        let rendered = render_diagnostics_gas("u.s", "ab\ncd\n", &diagnostics, true);
        assert_eq!(
            rendered,
            "u.s: Assembler messages:\nu.s: Error: first\nu.s:1: Info: second\n"
        );

        let invalid_file = Diagnostic::error("invalid source")
            .with_label(Label::new(Span::point(FileId::from_raw(99), 0), "unknown"));
        let rendered =
            render_diagnostics_gas_with_origins("u.s", "", &[invalid_file], true, &[], &[]);
        assert_eq!(
            rendered,
            "u.s: Assembler messages:\nu.s: Error: invalid source\n"
        );

        let malformed_origins = [InputOrigin {
            start: 0,
            end: 1,
            name: String::from("bad.s"),
            line_base: 0,
        }];
        let malformed = Diagnostic::error("malformed origin")
            .with_label(Label::new(Span::point(FileId::from_raw(0), 0), "bad"));
        let rendered = render_diagnostics_gas_with_origins(
            "u.s",
            "",
            &[malformed],
            true,
            &malformed_origins,
            &[],
        );
        assert!(rendered.contains("bad.s:1: Error: malformed origin"));
    }

    #[test]
    fn diagnostic_line_assignment_scans_each_source_only_once() {
        let source = "line\n".repeat(16_384);
        let whole_input = [InputOrigin {
            start: 0,
            end: source.len(),
            name: String::from("whole.s"),
            line_base: 0,
        }];
        assert_eq!(
            find_input_origin(&whole_input, source.len(), source.len()),
            Some(0)
        );
        let mut locations = core::iter::repeat_n(
            DiagnosticLocation {
                display_source: DiagnosticDisplaySource::Fallback,
                line_source: Some(DiagnosticLineSource::FullInput),
                offset: source.len(),
                line: None,
                has_label: true,
            },
            4_096,
        )
        .collect::<Vec<_>>();
        let scanned = assign_diagnostic_lines(&mut locations, &source, &[], &[]);
        assert_eq!(scanned, source.len());
        assert!(
            locations
                .iter()
                .all(|location| location.line == Some(16_385))
        );

        let mut missing_source = [
            DiagnosticLocation {
                display_source: DiagnosticDisplaySource::Fallback,
                line_source: Some(DiagnosticLineSource::Input(99)),
                offset: 0,
                line: None,
                has_label: true,
            },
            DiagnosticLocation {
                display_source: DiagnosticDisplaySource::Fallback,
                line_source: Some(DiagnosticLineSource::Included(99)),
                offset: 0,
                line: None,
                has_label: true,
            },
        ];
        assert_eq!(
            assign_diagnostic_lines(&mut missing_source, "", &[], &[]),
            0
        );
        assert!(
            missing_source
                .iter()
                .all(|location| location.line.is_none())
        );
    }

    #[test]
    fn keep_going_preprocessor_diagnostics_use_original_source_lines() {
        let conditional_source = ".endif\n.else\n.elseif 1\n";
        let conditional = assemble(
            conditional_source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &stratum_gas::Options::new().with_keep_going(),
        );
        let rendered = render_diagnostics_gas(
            "conditionals.s",
            conditional_source,
            &conditional.diagnostics,
            true,
        );
        for line in 1..=3 {
            assert!(
                rendered.contains(&format!("conditionals.s:{line}: Error:")),
                "{rendered}"
            );
        }

        let macro_source = concat!(
            ".data\n",
            ".macro tick\n",
            ".byte \\@\n",
            ".endm\n",
            "tick; tick unexpected\n",
        );
        let macro_result = assemble(
            macro_source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &stratum_gas::Options::new().with_keep_going(),
        );
        let rendered =
            render_diagnostics_gas("macro.s", macro_source, &macro_result.diagnostics, true);
        assert!(
            rendered.contains("macro.s:5: Error: macro expansion failed"),
            "{rendered}"
        );
    }

    #[test]
    fn gas_severity_label_capitalizes_like_gnu_as() {
        assert_eq!(gas_severity_label(Severity::Error), "Error");
        assert_eq!(gas_severity_label(Severity::Warning), "Warning");
        assert_eq!(gas_severity_label(Severity::Note), "Info");
    }

    #[test]
    fn input_name_matches_gnu_as_conventions() {
        assert_eq!(input_name(&[Input::File(PathBuf::from("a/b.s"))]), "a/b.s");
        assert_eq!(input_name(&[Input::Stdin]), "{standard input}");
        assert_eq!(input_name(&[]), "{standard input}");
    }

    #[test]
    fn read_one_reports_missing_file() {
        let mut empty = std::io::Cursor::new("");
        let outcome =
            read_one_with_stdin(&Input::File(PathBuf::from("/no/such/input.s")), &mut empty);
        assert!(outcome.unwrap_err().contains("cannot read"));
        let defaults =
            read_inputs_with_limits_and_stdin(&[], false, MAX_INPUT_SOURCE_BYTES, None, &mut empty)
                .unwrap();
        assert_eq!(defaults.origins.len(), 1);
        assert_eq!(defaults.origins.first().unwrap().name, "{standard input}");

        assert!(read_stream(&mut FailingReader).is_err());
        assert_eq!(read_stream(&mut std::io::Cursor::new("ok")).unwrap(), "ok");
        assert!(
            read_stream_limited(&mut std::io::Cursor::new("too long"), 3)
                .unwrap_err()
                .to_string()
                .contains("cumulative resource limit")
        );
    }

    #[test]
    fn bounded_source_readers_report_open_and_utf8_errors() {
        let dir = temp_dir("invalid-source-utf8");
        let missing = dir.join("missing.s");
        assert!(
            read_limited_include(&missing, 16)
                .unwrap_err()
                .contains("cannot open")
        );

        let invalid = dir.join("invalid.s");
        std::fs::write(&invalid, [0xff]).unwrap();
        assert!(
            read_limited_include(&invalid, 16)
                .unwrap_err()
                .contains("not UTF-8")
        );
        assert!(
            read_one_limited_with_stdin(&Input::File(invalid), 16, &mut std::io::Cursor::new(""))
                .unwrap_err()
                .contains("cannot read")
        );
        assert_eq!(
            read_stream_limited(&mut std::io::Cursor::new([0xff]), 16)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn cumulative_input_source_is_bounded_before_concatenation() {
        let dir = temp_dir("input-source-limit");
        let first = dir.join("first.s");
        let second = dir.join("second.s");
        std::fs::write(&first, ".byte 1\n").unwrap();
        std::fs::write(&second, ".byte 2\n").unwrap();
        let inputs = [Input::File(first), Input::File(second.clone())];

        let error = read_inputs_with_limit(&inputs, false, 10).unwrap_err();
        assert!(error.contains("cumulative resource limit"), "{error}");

        let partial = read_inputs_with_limit(&inputs, true, 10).unwrap();
        assert!(partial.errored);
        assert_eq!(partial.source, ".byte 1\n");
        assert_eq!(partial.origins.len(), 1);

        std::fs::write(&second, "x").unwrap();
        let appended_error = read_inputs_with_limit(&inputs, false, 9).unwrap_err();
        assert!(appended_error.contains("cumulative resource limit"));
        let appended_partial = read_inputs_with_limit(&inputs, true, 9).unwrap();
        assert!(appended_partial.errored);
        assert_eq!(appended_partial.source, ".byte 1\n");

        let reserve_error =
            read_inputs_with_limits(&inputs[..1], false, 64, Some(usize::MAX)).unwrap_err();
        assert!(reserve_error.contains("cumulative resource limit"));
        let reserve_partial =
            read_inputs_with_limits(&inputs[..1], true, 64, Some(usize::MAX)).unwrap();
        assert!(reserve_partial.errored);
        assert_eq!(reserve_partial.source, "");
    }

    #[test]
    fn filesystem_includes_are_active_source_ordered_nested_and_origin_aware() {
        let dir = temp_dir("includes");
        let include_dir = dir.join("inc");
        std::fs::create_dir_all(&include_dir).unwrap();
        let main = dir.join("main.s");
        let child = include_dir.join("child.s");
        let nested = include_dir.join("nested.s");
        std::fs::write(&nested, ".warning \"from nested\"\n.byte 3\n").unwrap();
        std::fs::write(
            &child,
            concat!(
                ".include \"nested.s\"\n",
                ".purgem after\n",
                ".macro after\n",
                ".byte 4\n",
                ".endm\n",
            ),
        )
        .unwrap();
        let source = concat!(
            ".data\n",
            ".macro after\n",
            ".byte 9\n",
            ".endm\n",
            ".macro load\n",
            ".incl\\()ude \"child.s\"\n",
            ".endm\n",
            "load\n",
            "after\n",
            ".if 0\n",
            ".include \"missing-inactive.s\"\n",
            ".endif\n",
            ".byte 1\n",
        );
        std::fs::write(&main, source).unwrap();
        let inputs = read_inputs(&[Input::File(main.clone())], false).unwrap();
        let include_dirs = [include_dir];
        let mut loader = FileIncludeLoader::new(&include_dirs);
        let result = assemble_with_includes(
            &inputs.source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &stratum_gas::Options::new(),
            &mut loader,
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(result.included_sources.len(), 2);

        let rendered = render_diagnostics_gas_with_origins(
            &main.display().to_string(),
            &inputs.source,
            &result.diagnostics,
            true,
            &inputs.origins,
            &result.included_sources,
        );
        assert!(
            rendered.contains(&format!("{}:1: Warning: from nested", nested.display())),
            "{rendered}"
        );

        let bytes = emit_object(&result.module, &result.layout, None).unwrap();
        let elf = stratum_elf::ElfFile::parse(&bytes).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        assert_eq!(data.data, [3, 4, 1]);
    }

    #[test]
    fn filesystem_include_loader_bounds_io_and_pipeline_cycles() {
        let dir = temp_dir("include-errors");
        let first = dir.join("first.s");
        let second = dir.join("second.s");
        std::fs::write(&first, ".include \"second.s\"\n").unwrap();
        std::fs::write(&second, ".include \"first.s\"\n").unwrap();
        let include_dirs = [dir.clone()];
        let mut loader = FileIncludeLoader::new(&include_dirs);
        let cyclic = assemble_with_includes(
            ".include \"first.s\"\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &stratum_gas::Options::new(),
            &mut loader,
        );
        assert!(cyclic.has_errors());
        assert!(
            cyclic
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.message().contains("cyclic .include reference") })
        );

        for malformed in [
            ".include\n",
            ".include child.s\n",
            ".include \"a.s\", \"b.s\"\n",
            ".include \"\"\n",
            ".include \"\\xff\"\n",
            ".include \"unterminated\n",
        ] {
            let result = assemble_with_includes(
                malformed,
                AsmTarget::from_spec(TargetSpec::x86_64()),
                &stratum_gas::Options::new(),
                &mut loader,
            );
            assert!(result.has_errors(), "{malformed:?}");
        }

        let oversized = dir.join("oversized.s");
        std::fs::write(&oversized, "ab").unwrap();
        assert!(
            loader
                .load(oversized.to_str().unwrap(), 1)
                .unwrap_err()
                .contains("resource limit")
        );
        let invalid_utf8 = dir.join("invalid.s");
        std::fs::write(&invalid_utf8, [0xff]).unwrap();
        assert!(
            loader
                .load(invalid_utf8.to_str().unwrap(), 1)
                .unwrap_err()
                .contains("not UTF-8")
        );
        assert!(
            loader
                .load("absent.s", 1)
                .unwrap_err()
                .contains("cannot open")
        );
        assert!(
            loader
                .load(dir.to_str().unwrap(), 1)
                .unwrap_err()
                .contains("cannot read")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let loop_path = dir.join("symlink-loop.s");
            symlink(&loop_path, &loop_path).unwrap();
            assert!(
                loader
                    .load(loop_path.to_str().unwrap(), 1)
                    .unwrap_err()
                    .contains("cannot open included file")
            );
        }

        let empty = dir.join("empty.s");
        std::fs::write(&empty, "").unwrap();
        let absolute = empty.to_str().unwrap();
        let empty_include = loader.load(absolute, 0).unwrap();
        assert_eq!(empty_include.name, absolute);
        assert_eq!(empty_include.source, "");
    }

    fn assemble_command(options: AssembleOptions) -> super::Options {
        super::Options {
            command: Command::Assemble(options),
        }
    }

    #[test]
    fn run_help_and_version_succeed() {
        assert_eq!(
            run(&super::Options {
                command: Command::Help
            }),
            0
        );
        assert_eq!(
            run(&super::Options {
                command: Command::Version
            }),
            0
        );
        assert_eq!(
            run(&super::Options {
                command: Command::License
            }),
            0
        );
        assert!(usage().contains("usage: stratum-gas-as"));
        assert!(usage().contains("-I <dir>"));
        assert!(usage().contains("--license"));
        assert!(usage().contains("--third-party-notices"));
        assert!(version().contains("Stratum assembler"));
        assert!(version().contains("Apache-2.0 OR MIT"));
        assert!(super::license_notice().contains("MIT License"));
        assert!(super::license_notice().contains("Apache License"));
        assert!(super::license_notice().contains("Third-Party Notices"));
        assert_eq!(assemble_options(Command::Help), AssembleOptions::default());
    }

    #[test]
    fn run_assemble_writes_object_and_handles_paths() {
        let dir = temp_dir("run");
        let input = dir.join("in.s");
        std::fs::write(&input, ".data\n.byte 1").unwrap();
        let output = dir.join("out.o");

        let options = AssembleOptions {
            inputs: vec![Input::File(input.clone())],
            output: output.clone(),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(options)), 0);
        assert!(output.exists());

        let include_dir = dir.join("include");
        std::fs::create_dir_all(&include_dir).unwrap();
        std::fs::write(include_dir.join("body.s"), ".byte 7\n").unwrap();
        let include_input = dir.join("include-main.s");
        let include_output = dir.join("include.o");
        std::fs::write(
            &include_input,
            ".data\n.macro bring\n.incl\\()ude \"body.s\"\n.endm\nbring\n",
        )
        .unwrap();
        let includes = AssembleOptions {
            inputs: vec![Input::File(include_input)],
            output: include_output.clone(),
            include_dirs: vec![include_dir],
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(includes)), 0);
        let include_bytes = std::fs::read(&include_output).unwrap();
        let include_elf = stratum_elf::ElfFile::parse(&include_bytes).unwrap();
        let include_data_header = include_elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let include_data = include_elf
            .sections
            .iter()
            .find(|section| section.header_index == include_data_header.index)
            .unwrap();
        assert_eq!(include_data.data, [7]);

        let nobits_input = dir.join("nobits.s");
        std::fs::write(
            &nobits_input,
            ".section .scratch,\"aw\",@nobits\n.zero 1048576\n",
        )
        .unwrap();
        let nobits_output = dir.join("nobits.o");
        let nobits = AssembleOptions {
            inputs: vec![Input::File(nobits_input)],
            output: nobits_output.clone(),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(nobits)), 0);
        assert!(std::fs::metadata(nobits_output).unwrap().len() < 4_096);

        let missing = AssembleOptions {
            inputs: vec![Input::File(dir.join("missing.s"))],
            output: dir.join("missing.o"),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(missing)), 1);

        let bad_target = AssembleOptions {
            target: Some(String::from("not-a-real-arch-linux-gnu")),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(bad_target)), 1);

        let bad_size = AssembleOptions {
            target: Some(String::from("aarch64-linux-gnu")),
            size: Some(OutputSize::Bits32),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(bad_size)), 1);

        let write_fail = AssembleOptions {
            inputs: vec![Input::File(input)],
            output: dir,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(write_fail)), 1);
    }

    #[test]
    fn run_assemble_handles_diagnostics_and_keep_going() {
        let dir = temp_dir("diag");
        let input = dir.join("warn.s");
        std::fs::write(&input, ".data\n.byte 1\n.warning \"careful\"\n").unwrap();

        let warn = AssembleOptions {
            inputs: vec![Input::File(input.clone())],
            output: dir.join("warn.o"),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(warn)), 0);

        let fatal = AssembleOptions {
            inputs: vec![Input::File(input.clone())],
            output: dir.join("fatal.o"),
            fatal_warnings: true,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(fatal)), 1);

        let fatal_keep = AssembleOptions {
            inputs: vec![Input::File(input)],
            output: dir.join("fatal_keep.o"),
            fatal_warnings: true,
            keep_going: true,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(fatal_keep)), 1);
        assert!(dir.join("fatal_keep.o").exists());

        let error_input = dir.join("err.s");
        std::fs::write(&error_input, ".text\n.bogus_directive\n").unwrap();
        let errored = AssembleOptions {
            inputs: vec![Input::File(error_input)],
            output: dir.join("err.o"),
            warnings: false,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(errored)), 1);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one end-to-end test covers every partial-emission and injected hook failure path"
    )]
    fn run_assemble_keep_going_emits_partial_objects_and_handles_hook_failures() {
        let dir = temp_dir("keep-going");
        let input = dir.join("valid.s");
        std::fs::write(&input, ".data\n.byte 1\n").unwrap();

        let partial_input = dir.join("partial.s");
        std::fs::write(&partial_input, ".text\nnot_an_instruction\n").unwrap();
        let partial_output = dir.join("partial.o");
        let partial = AssembleOptions {
            inputs: vec![Input::File(partial_input)],
            output: partial_output.clone(),
            keep_going: true,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(partial)), 1);
        let partial_bytes = std::fs::read(partial_output).unwrap();
        let partial_elf = stratum_elf::ElfFile::parse(&partial_bytes).unwrap();
        let text = partial_elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        assert_eq!(text.size, 0);

        let partial_bss_input = dir.join("partial_bss.s");
        std::fs::write(&partial_bss_input, ".bss\n.byte 1\n.bogus_directive\n").unwrap();
        let partial_bss_output = dir.join("partial_bss.o");
        let partial_bss = AssembleOptions {
            inputs: vec![Input::File(partial_bss_input)],
            output: partial_bss_output.clone(),
            keep_going: true,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(partial_bss)), 1);
        let partial_bss_bytes = std::fs::read(partial_bss_output).unwrap();
        let partial_bss_elf = stratum_elf::ElfFile::parse(&partial_bss_bytes).unwrap();
        let bss = partial_bss_elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".bss"))
            .unwrap();
        assert_eq!(bss.section_type, stratum_elf::ElfSectionType::Nobits);
        assert_eq!(bss.size, 0);

        let oversized_input = dir.join("oversized.s");
        std::fs::write(
            &oversized_input,
            ".data\n.byte 1\n.zero 67108865\n.byte 2\n",
        )
        .unwrap();
        let oversized_output = dir.join("oversized.o");
        let oversized = AssembleOptions {
            inputs: vec![Input::File(oversized_input)],
            output: oversized_output.clone(),
            keep_going: true,
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(oversized)), 1);
        let oversized_bytes = std::fs::read(oversized_output).unwrap();
        let oversized_elf = stratum_elf::ElfFile::parse(&oversized_bytes).unwrap();
        let data_header = oversized_elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = oversized_elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        assert_eq!(data.data, [1, 2]);

        let emit_input = dir.join("emit.s");
        std::fs::write(&emit_input, ".bss\n.byte 1\n").unwrap();
        let emit_fail = AssembleOptions {
            inputs: vec![Input::File(emit_input)],
            output: dir.join("emit.o"),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(emit_fail)), 1);

        let forced_partial_input = dir.join("forced-partial.s");
        std::fs::write(&forced_partial_input, ".bogus_directive\n").unwrap();
        let forced_partial = AssembleOptions {
            inputs: vec![Input::File(forced_partial_input)],
            output: dir.join("forced-partial.o"),
            keep_going: true,
            ..AssembleOptions::default()
        };
        assert_eq!(
            run_assemble_with_hooks(
                &forced_partial,
                RunHooks {
                    prepare_partial: reject_partial,
                    ..RunHooks::default()
                }
            ),
            1
        );

        let forced_emit = AssembleOptions {
            inputs: vec![Input::File(input)],
            output: dir.join("forced-emit.o"),
            ..AssembleOptions::default()
        };
        assert_eq!(
            run_assemble_with_hooks(
                &forced_emit,
                RunHooks {
                    emit: reject_emission,
                    ..RunHooks::default()
                }
            ),
            1
        );

        let forced_emit_then_partial = AssembleOptions {
            inputs: vec![Input::File(dir.join("valid.s"))],
            output: dir.join("forced-emit-then-partial.o"),
            keep_going: true,
            ..AssembleOptions::default()
        };
        assert_eq!(
            run_assemble_with_hooks(
                &forced_emit_then_partial,
                RunHooks {
                    prepare_partial: reject_partial,
                    emit: reject_emission,
                }
            ),
            1
        );
        let forced_double_emit = AssembleOptions {
            inputs: vec![Input::File(dir.join("valid.s"))],
            output: dir.join("forced-double-emit.o"),
            keep_going: true,
            ..AssembleOptions::default()
        };
        assert_eq!(
            run_assemble_with_hooks(
                &forced_double_emit,
                RunHooks {
                    emit: reject_emission,
                    ..RunHooks::default()
                }
            ),
            1
        );
    }

    #[test]
    fn failed_assembly_removes_a_stale_output() {
        let dir = temp_dir("remove-stale-output");
        for (name, source) in [("directive", ".bogus\n"), ("emission", ".bss\n.byte 1\n")] {
            let input = dir.join(format!("{name}.s"));
            let output = dir.join(format!("{name}.o"));
            std::fs::write(&input, source).unwrap();
            std::fs::write(&output, b"stale").unwrap();
            let options = AssembleOptions {
                inputs: vec![Input::File(input)],
                output: output.clone(),
                ..AssembleOptions::default()
            };
            assert_eq!(run(&assemble_command(options)), 1);
            assert!(!output.exists(), "{name}");
        }
    }

    #[test]
    fn input_output_identity_is_rejected_without_touching_source() {
        let dir = temp_dir("same-input-output");
        for (name, source) in [
            ("valid", ".data\n.byte 7\n"),
            ("invalid", ".text\n.bogus_directive\n"),
        ] {
            let input = dir.join(format!("{name}.s"));
            std::fs::write(&input, source).unwrap();
            let original = std::fs::read(&input).unwrap();
            let options = AssembleOptions {
                inputs: vec![Input::File(input.clone())],
                output: input.clone(),
                ..AssembleOptions::default()
            };
            assert_eq!(run(&assemble_command(options)), 1, "{name}");
            assert_eq!(std::fs::read(&input).unwrap(), original, "{name}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let input = dir.join("hardlink-source.s");
            let output = dir.join("hardlink-output.o");
            std::fs::write(&input, ".data\n.byte 9\n").unwrap();
            std::fs::hard_link(&input, &output).unwrap();
            let original = std::fs::read(&input).unwrap();
            let options = AssembleOptions {
                inputs: vec![Input::File(input.clone())],
                output: output.clone(),
                ..AssembleOptions::default()
            };
            assert_eq!(run(&assemble_command(options)), 1);
            assert_eq!(std::fs::read(&input).unwrap(), original);
            assert_eq!(std::fs::read(&output).unwrap(), original);

            assert!(
                output_input_conflict(
                    std::path::Path::new("/dev/null"),
                    &[Input::File(input.clone())]
                )
                .is_none()
            );
            let symlink_output = dir.join("symlink-output.o");
            symlink(&input, &symlink_output).unwrap();
            assert!(output_input_conflict(&symlink_output, &[Input::File(input)]).is_some());
        }

        let preserved = dir.join("preserved-input.s");
        std::fs::write(&preserved, "source").unwrap();
        remove_failed_output(&preserved, &[Input::File(preserved.clone())]);
        assert_eq!(std::fs::read_to_string(preserved).unwrap(), "source");
    }

    #[test]
    fn run_args_expands_parses_and_runs() {
        let dir = temp_dir("run_args");
        let input = dir.join("in.s");
        std::fs::write(&input, ".data\n.byte 7\n").unwrap();
        let output = dir.join("out.o");

        let ok = args(&["-o", output.to_str().unwrap(), input.to_str().unwrap()]);
        assert_eq!(run_args(&ok), 0);
        assert!(output.exists());

        assert_eq!(run_args(&args(&["--help"])), 0);
        assert_eq!(run_args(&args(&["--unknown"])), 1);
        assert_eq!(run_args(&args(&["@/does/not/exist.args"])), 1);

        let cyclic = dir.join("cyclic.args");
        std::fs::write(&cyclic, format!("@{}", cyclic.display())).unwrap();
        assert_eq!(run_args(&args(&[&format!("@{}", cyclic.display())])), 1);
    }

    #[test]
    fn keep_going_writes_partial_object_for_missing_response_reference() {
        let dir = temp_dir("missing-response-keep-going");
        let input = dir.join("valid.s");
        std::fs::write(&input, ".data\n.byte 7\n").unwrap();
        let output = dir.join("partial.o");
        let missing = format!("@{}", dir.join("missing.rsp").display());
        let command = args(&[
            "-Z",
            "-o",
            output.to_str().unwrap(),
            input.to_str().unwrap(),
            &missing,
        ]);
        assert_eq!(run_args(&command), 1);
        let bytes = std::fs::read(output).unwrap();
        let elf = stratum_elf::ElfFile::parse(&bytes).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        assert_eq!(data.data, [7]);
    }

    #[test]
    fn keep_going_writes_valid_data_around_preprocessor_errors() {
        let dir = temp_dir("preprocessor-keep-going");
        let cases = [
            ("macro", ".data\n.byte 1\n.macro x\n.byte 2\n", &[1_u8][..]),
            (
                "conditional",
                ".data\n.byte 1\n.endif\n.byte 2\n",
                &[1_u8, 2][..],
            ),
            (
                "macro-transaction",
                concat!(
                    ".data\n",
                    ".macro tick\n",
                    ".byte \\@\n",
                    ".endm\n",
                    "tick; tick unexpected\n",
                    "tick\n",
                ),
                &[0_u8, 1][..],
            ),
        ];
        for (name, source, expected) in cases {
            let input = dir.join(format!("{name}.s"));
            let output = dir.join(format!("{name}.o"));
            std::fs::write(&input, source).unwrap();
            let options = AssembleOptions {
                inputs: vec![Input::File(input)],
                output: output.clone(),
                keep_going: true,
                ..AssembleOptions::default()
            };
            assert_eq!(run(&assemble_command(options)), 1);
            let bytes = std::fs::read(output).unwrap();
            let elf = stratum_elf::ElfFile::parse(&bytes).unwrap();
            let data_header = elf
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".data"))
                .unwrap();
            let data = elf
                .sections
                .iter()
                .find(|section| section.header_index == data_header.index)
                .unwrap();
            assert_eq!(data.data, expected);
        }
    }

    fn fixtures_root() -> String {
        format!(
            "{}/../../../fixtures/gas/x86_64-linux-gnu",
            env!("CARGO_MANIFEST_DIR")
        )
    }

    /// Builds a positive golden case from a committed `emit/<stem>.s` source and its
    /// byte-exact GNU `as` `emit/<stem>.o` oracle object.
    fn positive_case(stem: &str) -> GoldenCase {
        let root = fixtures_root();
        let source = std::fs::read_to_string(format!("{root}/emit/{stem}.s")).unwrap();
        let object = std::fs::read(format!("{root}/emit/{stem}.o")).unwrap();
        GoldenCase {
            name: stem.to_string(),
            target: String::from("x86_64-linux-gnu"),
            assembler_flags: vec![String::from("--64")],
            source,
            kind: CaseKind::Positive,
            expected: Expectation::Positive {
                exit_code: 0,
                object,
            },
        }
    }

    /// Builds the negative golden case from the committed `corpus/bad.s` rejection fixture.
    ///
    /// GNU `as` exits `1` on an unknown pseudo-op and writes `<file>:<line>: Error: ...`. The
    /// driver now renders that GNU-faithful structure, so the `Error:` prefix is asserted here;
    /// matching GAS's exact message *wording* (`unknown pseudo-op` vs `unknown directive`)
    /// remains tracked as `x86-negative-parity`.
    fn negative_case() -> GoldenCase {
        let root = fixtures_root();
        let source = std::fs::read_to_string(format!("{root}/corpus/bad.s")).unwrap();
        GoldenCase {
            name: String::from("bad"),
            target: String::from("x86_64-linux-gnu"),
            assembler_flags: Vec::new(),
            source,
            kind: CaseKind::Negative,
            expected: Expectation::Negative {
                exit_code: 1,
                stderr_contains: vec![String::from("Error:")],
            },
        }
    }

    /// The x86-64 golden manifest assembled from the committed GNU `as` oracle fixtures.
    fn x86_64_golden_manifest() -> Manifest {
        let mut cases: Vec<GoldenCase> = [
            "data_basic",
            "empty",
            "symbols",
            "attributes",
            "align",
            "multi_section",
            "text_program",
            "call_program",
            "di_byte",
            "di_hword",
            "di_word_long",
            "di_quad_octa",
            "di_ascii",
            "di_escapes",
            "di_fill",
            "di_leb128",
            "di_org",
            "di_sections",
            "di_floats",
            "di_setequ",
            "di_comm",
            "di_align_code",
            "di_align_large",
            "di_sized",
            "di_comm_align",
            "di_equiv",
            "di_dc",
            "di_strings",
            "di_struct",
            "di_reloc",
        ]
        .iter()
        .map(|stem| positive_case(stem))
        .collect();
        cases.push(negative_case());
        Manifest {
            binutils_version: String::from("GNU assembler 2.47"),
            generated_by: String::from("stratum_gas_as in-crate fixture replay"),
            cases,
        }
    }

    /// Bridges a golden case to the Stratum driver, capturing the harness `AssembleOutput`.
    fn replay(case: &GoldenCase) -> AssembleOutput {
        match assemble_source(&case.source, &[]) {
            Ok(object) => AssembleOutput::Ok {
                object,
                exit_code: 0,
            },
            Err(stderr) => AssembleOutput::Err {
                exit_code: 1,
                stderr,
            },
        }
    }

    /// Drives every committed x86-64 golden case through the driver and the
    /// [`stratum_gas_harness`] compare model, asserting byte-identical object output for
    /// positive cases and exit-code + `stderr`-substring parity for negative cases.
    ///
    /// The manifest is first rendered to the committed on-disk text format and parsed back, so
    /// the golden (de)serializer is exercised on the live regression path: a new family joins
    /// the suite by committing a `.manifest`, with no driver-side code change.
    #[test]
    fn golden_replay_matches_gnu_as() {
        let manifest = x86_64_golden_manifest();
        let round_tripped = parse_manifest(&render_manifest(&manifest)).unwrap();
        assert_eq!(
            round_tripped, manifest,
            "golden manifest text round-trip lost data"
        );
        let assemble = |case: &GoldenCase| replay(case);
        let report = run_manifest(&round_tripped, &assemble);
        let rendered = report.render();
        assert!(
            report.is_success(),
            "golden replay against GNU as fixtures failed:\n{rendered}"
        );
    }

    #[test]
    fn read_one_reads_standard_input() {
        let mut stdin = std::io::Cursor::new(".text\nnop\n");
        let buffered = read_one_with_stdin(&Input::Stdin, &mut stdin).unwrap();
        assert_eq!(buffered, ".text\nnop\n");
    }

    #[test]
    fn run_args_assembles_from_standard_input() {
        let dir = temp_dir("stdin");
        let output = dir.join("stdin.o");
        let parsed = parse_args(&args(&["-o", output.to_str().unwrap(), "-"])).unwrap();
        let options = assemble_options(parsed.command);
        let mut stdin = std::io::Cursor::new(".text\nnop\n");
        let code = run_assemble_with_hooks_and_stdin(&options, RunHooks::default(), &mut stdin);
        assert_eq!(code, 0);
        assert!(output.exists());
    }

    #[test]
    fn avr_and_csky_cli_profiles_reject_incompatible_or_untrusted_values() {
        let dir = temp_dir("target-profiles");
        let output = dir.join("out.o");
        let input = dir.join("in.s");
        std::fs::write(&input, ".text\nnop\n").unwrap();
        for (triple, flag, expected) in [
            ("avr-elf", "-mmcu=avr2", Some(2)),
            ("avr-elf", "-mmcu=avr3", Some(3)),
            ("avr-elf", "-mmcu=avr5", Some(5)),
            ("csky-elf", "-mcpu=ck800", Some(0x2100_001f)),
            ("csky-elf", "-mcpu=ck860f", Some(0x2100_200b)),
            ("avr-elf", "-mmcu=avr5\n.byte 0", None),
            ("avr-elf", "-mhard-float", None),
            ("csky-elf", "-mmcu=avr5", None),
            ("csky-elf", "-mhard-float", None),
            ("csky-elf", "-mcpu=unknown", None),
        ] {
            let code = run_args(&args(&[
                &format!("--target={triple}"),
                flag,
                "--alternate",
                "-o",
                output.to_str().unwrap(),
                input.to_str().unwrap(),
            ]));
            if let Some(flags) = expected {
                assert_eq!(code, 0, "{triple} {flag}");
                let bytes = std::fs::read(&output).unwrap();
                assert_eq!(
                    stratum_elf::ElfFile::parse(&bytes).unwrap().header.flags,
                    flags
                );
            } else {
                assert_eq!(code, 1, "{triple} {flag}");
                assert!(!output.exists());
            }
        }
        assert!(parse_args(&args(&["-mmcu="])).is_err());
        let mut options = AssembleOptions::default();
        assert_eq!(
            super::target_preamble(&options, Architecture::Csky),
            Ok(String::new())
        );
        options.mcpu = Some(String::from("ck800"));
        options.hard_float = true;
        assert!(super::target_preamble(&options, Architecture::Csky).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn resolve_target_handles_triples_sizes_endianness_and_formats() {
        assert_eq!(
            detect_binary_format("x86_64-apple-darwin"),
            Some(BinaryFormat::MachO)
        );
        assert_eq!(
            detect_binary_format("aarch64-unknown-darwin"),
            Some(BinaryFormat::MachO)
        );
        assert_eq!(
            detect_binary_format("arm64-apple-ios"),
            Some(BinaryFormat::MachO)
        );
        assert_eq!(
            detect_binary_format("x86_64-w64-mingw32"),
            Some(BinaryFormat::Pe)
        );
        assert_eq!(
            detect_binary_format("x86_64-pc-windows-msvc"),
            Some(BinaryFormat::Pe)
        );
        assert_eq!(
            detect_binary_format("x86_64-unknown-pe"),
            Some(BinaryFormat::Pe)
        );
        assert_eq!(detect_binary_format("i686-pc-coff"), Some(BinaryFormat::Pe));
        assert_eq!(
            detect_binary_format("wasm32-unknown-unknown"),
            Some(BinaryFormat::Wasm)
        );
        assert_eq!(detect_binary_format("wasm64-elf"), Some(BinaryFormat::Elf));
        assert_eq!(detect_binary_format("aarch64-linux-gnu"), None);

        let default = resolve_target(&AssembleOptions::default()).unwrap();
        assert_eq!(default, (TargetSpec::x86_64(), None));

        let x86_32 = resolve_target(&AssembleOptions {
            size: Some(OutputSize::Bits32),
            ..AssembleOptions::default()
        })
        .unwrap();
        assert_eq!(x86_32, (TargetSpec::x86(), None));

        let x32 = resolve_target(&AssembleOptions {
            size: Some(OutputSize::X32),
            ..AssembleOptions::default()
        })
        .unwrap();
        assert_eq!(
            x32,
            (
                TargetSpec::new(Architecture::X86_64, Endianness::Little, PtrWidth::W32),
                None
            )
        );

        let i686_64 = resolve_target(&AssembleOptions {
            target: Some(String::from("i686-linux-gnu")),
            size: Some(OutputSize::Bits64),
            ..AssembleOptions::default()
        })
        .unwrap();
        assert_eq!(i686_64, (TargetSpec::x86_64(), None));

        let riscv32 = resolve_target(&AssembleOptions {
            target: Some(String::from("riscv64-linux-gnu")),
            size: Some(OutputSize::Bits32),
            ..AssembleOptions::default()
        })
        .unwrap();
        assert_eq!(riscv32, (TargetSpec::riscv32(), None));

        let mips_le = resolve_target(&AssembleOptions {
            target: Some(String::from("mips-linux-gnu")),
            endian: Some(Endianness::Little),
            ..AssembleOptions::default()
        })
        .unwrap();
        assert_eq!(mips_le, (TargetSpec::mipsel(), None));

        let aarch64_be = resolve_target(&AssembleOptions {
            target: Some(String::from("aarch64-linux-gnu")),
            size: Some(OutputSize::Bits64),
            endian: Some(Endianness::Big),
            ..AssembleOptions::default()
        })
        .unwrap();
        assert_eq!(aarch64_be, (TargetSpec::aarch64_be(), None));

        assert_eq!(
            apply_output_size(TargetSpec::x86(), OutputSize::Bits32).unwrap(),
            TargetSpec::x86()
        );
        assert_eq!(
            apply_output_size(TargetSpec::arm(), OutputSize::Bits32).unwrap(),
            TargetSpec::arm()
        );
        assert!(apply_output_size(TargetSpec::arm(), OutputSize::Bits64).is_err());
        assert!(apply_output_size(TargetSpec::aarch64(), OutputSize::Bits32).is_err());
        assert!(apply_output_size(TargetSpec::aarch64(), OutputSize::X32).is_err());
        assert!(
            resolve_target(&AssembleOptions {
                target: Some(String::from("unknown-target-triple")),
                ..AssembleOptions::default()
            })
            .is_err()
        );
    }

    #[test]
    fn assemble_source_for_target_emits_multi_container_objects() {
        let aarch64 =
            assemble_source_for_target(".text\nnop\n", TargetSpec::aarch64(), &[]).unwrap();
        assert!(aarch64.starts_with(b"\x7fELF"));
        let elf = stratum_elf::ElfFile::parse(&aarch64).unwrap();
        assert_eq!(elf.header.machine, stratum_elf::ElfMachine::Aarch64);

        let pdp11 =
            assemble_source_for_target(".text\n.word 0\n", TargetSpec::pdp11(), &[]).unwrap();
        assert_eq!(pdp11.get(..2), Some([0x07, 0x01].as_slice()));

        let wasm =
            assemble_source_for_target(".data\n.byte 1, 2\n", TargetSpec::wasm32(), &[]).unwrap();
        assert!(wasm.starts_with(b"\0asm"));

        assert!(
            assemble_source_for_target(".bogus_directive\n", TargetSpec::riscv64(), &[]).is_err()
        );
    }

    #[test]
    fn file_include_loader_loads_binary_incbin_files_and_enforces_limits() {
        let dir = temp_dir("incbin-loader");
        let inc_dir = dir.join("assets");
        std::fs::create_dir_all(&inc_dir).unwrap();
        let blob = inc_dir.join("blob.bin");
        let raw_bytes = [0xff_u8, 0x00, 0xfe, 0x42];
        std::fs::write(&blob, raw_bytes).unwrap();

        let include_dirs = [inc_dir];
        let mut loader = FileIncludeLoader::new(&include_dirs);
        assert_eq!(loader.load_bytes("blob.bin", 16).unwrap(), raw_bytes);
        assert!(loader.load_bytes("blob.bin", 2).is_err());
        assert!(loader.load_bytes("missing.bin", 16).is_err());

        let result = assemble_with_includes(
            ".data\n.incbin \"blob.bin\"\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &stratum_gas::Options::new(),
            &mut loader,
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let obj = emit_object(&result.module, &result.layout, None).unwrap();
        let elf = stratum_elf::ElfFile::parse(&obj).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        assert_eq!(data.data, raw_bytes);
    }

    #[test]
    fn fold_data_into_text_and_alternate_transform_sources_cleanly() {
        let folded = fold_data_into_text_source(concat!(
            "  .data\n",
            ".byte 1\n",
            ".section .data,\"aw\",@progbits\n",
            ".section \".data\"\n",
            ".section .data.rel.ro,\"aw\",@progbits\n",
            ".section .rodata,\"a\",@progbits\n",
            ".data_label:\n",
        ));
        assert!(folded.starts_with("  .text\n.byte 1\n.text"));
        assert!(folded.contains(".section .data.rel.ro,\"aw\",@progbits\n"));
        assert!(folded.contains(".section .rodata,\"a\",@progbits\n"));
        assert!(folded.contains(".data_label:\n"));

        let dir = temp_dir("fold-and-alt");
        let input = dir.join("fold.s");
        let output = dir.join("fold.o");
        std::fs::write(&input, ".text\nnop\n.data\n.byte 0x42\n").unwrap();
        let code = run(&assemble_command(AssembleOptions {
            inputs: vec![Input::File(input)],
            output: output.clone(),
            fold_data_into_text: true,
            ..AssembleOptions::default()
        }));
        assert_eq!(code, 0);
        let output_bytes = std::fs::read(&output).unwrap();
        let elf = stratum_elf::ElfFile::parse(&output_bytes).unwrap();
        let text_hdr = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        let text = elf
            .sections
            .iter()
            .find(|section| section.header_index == text_hdr.index)
            .unwrap();
        assert_eq!(text.data, [0x90, 0x42]);

        let alt_input = dir.join("alt.s");
        let alt_output = dir.join("alt.o");
        std::fs::write(
            &alt_input,
            ".macro emit_val v\n.byte \\v\n.endm\n.data\nemit_val %1+2\n",
        )
        .unwrap();
        let code = run(&assemble_command(AssembleOptions {
            inputs: vec![Input::File(alt_input)],
            output: alt_output.clone(),
            alternate: true,
            ..AssembleOptions::default()
        }));
        assert_eq!(code, 0);
        let alt_bytes = std::fs::read(&alt_output).unwrap();
        let alt_elf = stratum_elf::ElfFile::parse(&alt_bytes).unwrap();
        let data_hdr = alt_elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".data"))
            .unwrap();
        let data = alt_elf
            .sections
            .iter()
            .find(|section| section.header_index == data_hdr.index)
            .unwrap();
        assert_eq!(data.data, [3]);
    }

    #[test]
    fn listing_renderer_and_cli_listing_output_cover_all_modes() {
        let dir = temp_dir("listing");
        let inc_dir = dir.join("inc");
        std::fs::create_dir_all(&inc_dir).unwrap();
        std::fs::write(inc_dir.join("extra.s"), ".byte 0xaa\n").unwrap();

        let many_bytes = format!(".byte {}\n", vec!["1"; 260].join(","));
        let source = format!(
            concat!(
                ".file 1 \"demo.s\"\n",
                ".text\n",
                ".globl main\n",
                "main:\n",
                ".loc 1 5 0\n",
                "nop\n",
                "ret\n",
                ".data\n",
                ".include \"extra.s\"\n",
                ".ascii \"0123456789abcdef0123456789abcdef\"\n",
                ".long 0x11223344\n",
                ".quad ext_sym\n",
                ".zero 4\n",
                "{}",
            ),
            many_bytes
        );
        let input = dir.join("demo.s");
        let output = dir.join("demo.o");
        let list_file = dir.join("demo.lst");
        std::fs::write(&input, &source).unwrap();

        let options = AssembleOptions {
            inputs: vec![Input::File(input.clone())],
            output,
            include_dirs: vec![inc_dir.clone()],
            listing: Some(ListingOptions {
                omit_debugging: true,
                include_general: true,
                include_assembly: true,
                include_symbols: true,
                output: Some(list_file.clone()),
                ..ListingOptions::default()
            }),
            listing_lhs_width: Some(8),
            listing_rhs_width: Some(40),
            listing_cont_lines: Some(2),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(options)), 0);
        let listing = std::fs::read_to_string(&list_file).unwrap();
        assert!(listing.contains("GAS LISTING"), "{listing}");
        assert!(listing.contains("GENERAL INFORMATION:"), "{listing}");
        assert!(listing.contains("90"), "{listing}");
        assert!(listing.contains("C3"), "{listing}");
        assert!(listing.contains("DEFINED SYMBOLS"), "{listing}");
        assert!(listing.contains("main"), "{listing}");
        assert!(listing.contains("UNDEFINED SYMBOLS"), "{listing}");
        assert!(listing.contains("ext_sym"), "{listing}");
        assert!(!listing.contains(".file 1"), "{listing}");
        assert!(!listing.contains(".loc 1 5 0"), "{listing}");

        let stdout_listing = AssembleOptions {
            inputs: vec![Input::File(input.clone())],
            output: dir.join("stdout.o"),
            include_dirs: vec![inc_dir.clone()],
            listing: Some(ListingOptions {
                include_assembly: true,
                ..ListingOptions::default()
            }),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(stdout_listing)), 0);

        let bad_listing = AssembleOptions {
            inputs: vec![Input::File(input)],
            output: dir.join("bad_list.o"),
            include_dirs: vec![inc_dir],
            listing: Some(ListingOptions {
                include_assembly: true,
                output: Some(dir),
                ..ListingOptions::default()
            }),
            ..AssembleOptions::default()
        };
        assert_eq!(run(&assemble_command(bad_listing)), 1);
    }

    #[test]
    fn listing_renderer_handles_big_endian_prefix_skip_and_symbols_only() {
        let be_source = ".data\n.long 0x11223344\n";
        let mut be_result = assemble(
            be_source,
            AsmTarget::from_spec(TargetSpec::mips()),
            &stratum_gas::Options::new(),
        );
        let data_section = be_result
            .module
            .sections()
            .next()
            .map(|(section_id, _)| section_id)
            .unwrap();
        be_result
            .module
            .add_item(
                data_section,
                stratum_asm::AsmItem::OpaqueBytes(vec![0xaa]),
                Span::point(FileId::from_raw(1), 0),
            )
            .unwrap();
        let be_listing = render_listing(
            "be.s",
            be_source,
            0,
            &be_result.module,
            &be_result.layout,
            &ListingOptions {
                include_assembly: true,
                ..ListingOptions::default()
            },
            &AssembleOptions::default(),
        );
        assert!(be_listing.contains("11223344"), "{be_listing}");

        let high_level_only = render_listing(
            "hl.s",
            be_source,
            0,
            &be_result.module,
            &be_result.layout,
            &ListingOptions {
                include_high_level: true,
                ..ListingOptions::default()
            },
            &AssembleOptions::default(),
        );
        assert!(high_level_only.contains("11223344"), "{high_level_only}");

        let symbols_only = render_listing(
            "empty.s",
            be_source,
            100,
            &be_result.module,
            &be_result.layout,
            &ListingOptions {
                include_symbols: true,
                ..ListingOptions::default()
            },
            &AssembleOptions::default(),
        );
        assert!(
            symbols_only.contains("GAS LISTING empty.s"),
            "{symbols_only}"
        );
        assert!(!symbols_only.contains("DEFINED SYMBOLS"), "{symbols_only}");
    }
}
