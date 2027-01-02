#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

use crate::alloc_prelude::*;
#[cfg(feature = "std")]
use std::ffi::{OsStr, OsString};
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};
#[cfg(feature = "std")]
use std::{eprint, eprintln, print, println};

use stratum_arena::Interner;
use stratum_c_bridge::CDataModel;
use stratum_c_lexer::{Dialect, Keyword, Punctuator, Token, TokenKind};
use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
#[cfg(feature = "std")]
use stratum_c_preprocessor::FsIncludeResolver;
use stratum_c_preprocessor::{IncludeResolver, preprocess};
use stratum_diagnostics::{Diagnostic, Severity, SourceMap};
use stratum_lir::{
    LirBridge as _, MirLirBridge, compile_lir, emit_native_object_bytes, lower_to_asm,
};
use stratum_mir::{DataLayout, HirMirBridge, LowerOptions, OptLevel, optimize, verify_module};

mod error;
mod render;

pub use error::{Error, Result};
pub use stratum_lir::LirTarget;

/// The pipeline stage to print.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emit {
    /// Preprocessing tokens (post-expansion).
    PpTokens,
    /// Finalized tokens.
    Tokens,
    /// The parsed C AST (S-expression form).
    Ast,
    /// The lowered HIR (default).
    Hir,
    /// The lowered and optionally optimized MIR.
    Mir,
    /// The target-committed, register-allocated, and framed LIR.
    Lir,
    /// The lowered target assembly (`stratum_asm` textual dump).
    Asm,
    /// The compiled native object bytes (ELF, Mach-O, PE/COFF, or WebAssembly according to
    /// target).
    Obj,
}

impl Emit {
    #[cfg(feature = "std")]
    fn from_str(value: &str) -> core::result::Result<Self, String> {
        match value {
            "pptokens" => Ok(Self::PpTokens),
            "tokens" => Ok(Self::Tokens),
            "ast" => Ok(Self::Ast),
            "hir" => Ok(Self::Hir),
            "mir" => Ok(Self::Mir),
            "lir" => Ok(Self::Lir),
            "asm" => Ok(Self::Asm),
            "obj" => Ok(Self::Obj),
            other => Err(format!(
                "unknown --emit stage `{other}` (expected pptokens, tokens, ast, hir, mir, lir, asm, or obj)"
            )),
        }
    }
}

/// MIR and LIR lowering/optimization options used for `--emit mir|lir|asm|obj`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MirOptions {
    /// Optimization tier applied to lowered MIR (`O0`, `O1`, or `O2`).
    pub opt_level: OptLevel,
    /// Optional target [`DataLayout`] attached to the MIR module.
    pub layout: Option<DataLayout>,
    /// Optional C integer data model override applied when lowering C types into HIR.
    ///
    /// When `None`, the data model is derived from [`Self::layout`] (or [`Self::target`] when
    /// no explicit layout is set) so MIR layout and C type widths stay consistent.
    pub data_model: Option<CDataModel>,
    /// Optional LIR target profile for `--emit lir|asm|obj` (defaults to
    /// [`LirTarget::X86_64SysV`] when `None`).
    pub target: Option<LirTarget>,
}

impl MirOptions {
    /// Returns the effective [`CDataModel`] for lowering C types, deriving it from [`Self::layout`]
    /// or [`Self::target`] when [`Self::data_model`] is not explicitly specified.
    #[must_use]
    pub fn effective_data_model(self) -> CDataModel {
        if let Some(dm) = self.data_model {
            return dm;
        }
        let ptr_bytes = match (self.layout, self.target) {
            (Some(dl), _) => dl.pointer_bytes,
            (None, Some(target)) => target.ptr_bytes(),
            (None, None) => return CDataModel::lp64(),
        };
        match ptr_bytes {
            1 => CDataModel {
                ptr_width: stratum_hir::IntWidth::W8,
                ..CDataModel::avr16()
            },
            2 => CDataModel::avr16(),
            4 => CDataModel::ilp32(),
            _ => {
                if matches!(
                    self.target,
                    Some(LirTarget::X86_64Win64 | LirTarget::Aarch64Windows)
                ) {
                    CDataModel::llp64()
                } else {
                    CDataModel::lp64()
                }
            }
        }
    }
}

/// Parsed command-line options.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The input C source file.
    pub input: PathBuf,
    /// Optional output path (from `-o` / `--output`; required for `--emit obj`).
    pub output: Option<PathBuf>,
    /// The stage to print or emit.
    pub emit: Emit,
    /// Additional `#include` search directories (from `-I`).
    pub include_dirs: Vec<PathBuf>,
    /// The ISO C dialect to enforce.
    pub dialect: Dialect,
    /// MIR/LIR optimization, target, and layout options.
    pub mir: MirOptions,
}

/// Top-level action parsed from `stratum-c` command-line arguments.
#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Print command-line usage to stdout.
    Help,
    /// Print version and license summary to stdout.
    Version,
    /// Print embedded Apache-2.0, MIT, and third-party notices to stdout.
    License,
    /// Compile a C source file with parsed [`Options`].
    Compile(Options),
}

/// Parses command-line arguments (excluding the program name) into a top-level [`Action`].
///
/// Unlike scanning raw arguments out of order, option values (such as `-I <dir>`) are consumed
/// before matching flags like `--version`, `--license`, or `--help`.
///
/// # Errors
///
/// Returns a human-readable message if the arguments are malformed or no input file is supplied.
#[cfg(feature = "std")]
pub fn parse_action(args: &[String]) -> core::result::Result<Action, String> {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    parse_action_os(&os_args)
}

/// Parses raw OS command-line arguments (excluding the program name) into a top-level [`Action`],
/// preserving non-UTF-8 file and include paths while diagnosing malformed or non-UTF-8 flags
/// without panicking.
///
/// # Errors
///
/// Returns a human-readable message if the arguments are malformed or no input file is supplied.
#[cfg(feature = "std")]
#[expect(
    clippy::too_many_lines,
    reason = "parses all CLI flags including --emit, --std, --opt, --layout, --target, -I, and -o"
)]
pub fn parse_action_os(args: &[OsString]) -> core::result::Result<Action, String> {
    let mut emit = Emit::Hir;
    let mut include_dirs = Vec::new();
    let mut dialect = Dialect::DEFAULT;
    let mut mir = MirOptions::default();
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(value) = os_strip_ascii_prefix(arg, b"-I")
            && !value.is_empty()
        {
            include_dirs.push(PathBuf::from(value));
            continue;
        }
        if let Some(value) = os_strip_ascii_prefix(arg, b"--output=") {
            output = Some(PathBuf::from(value));
            continue;
        }
        match arg.to_str() {
            Some("--help" | "-h") => return Ok(Action::Help),
            Some("--version" | "-V") => return Ok(Action::Version),
            Some("--license" | "--third-party-notices") => return Ok(Action::License),
            Some("--") => {
                for pos_arg in iter {
                    if input.replace(PathBuf::from(pos_arg)).is_some() {
                        return Err("only one input file is supported".to_string());
                    }
                }
                break;
            }
            Some("--emit") => {
                let value = next_utf8_arg(&mut iter, "--emit requires an argument")?;
                emit = Emit::from_str(value)?;
            }
            Some("-I") => {
                let value = iter
                    .next()
                    .ok_or_else(|| "-I requires a directory argument".to_string())?;
                include_dirs.push(PathBuf::from(value));
            }
            Some("-o" | "--output") => {
                let value = iter
                    .next()
                    .ok_or_else(|| "-o requires an output path".to_string())?;
                output = Some(PathBuf::from(value));
            }
            Some("--std") => {
                let value = next_utf8_arg(&mut iter, "--std requires an argument")?;
                dialect = value.parse().map_err(|()| bad_std(value))?;
            }
            Some("-O0") => mir.opt_level = OptLevel::O0,
            Some("-O1") => mir.opt_level = OptLevel::O1,
            Some("-O2") => mir.opt_level = OptLevel::O2,
            Some("--opt") => {
                let value = next_utf8_arg(&mut iter, "--opt requires a level (0, 1, or 2)")?;
                mir.opt_level = parse_opt(value)?;
            }
            Some("--layout") => {
                let value = next_utf8_arg(&mut iter, "--layout requires a layout name")?;
                let (layout, data_model) = parse_layout_profile(value)?;
                mir.layout = Some(layout);
                mir.data_model = Some(data_model);
            }
            Some("--target") => {
                let value = next_utf8_arg(&mut iter, "--target requires a target triple")?;
                mir.target = Some(parse_target(value)?);
            }
            Some(other) if let Some(value) = other.strip_prefix("--emit=") => {
                emit = Emit::from_str(value)?;
            }
            Some(other) if let Some(value) = other.strip_prefix("--std=") => {
                dialect = value.parse().map_err(|()| bad_std(value))?;
            }
            Some(other) if let Some(value) = other.strip_prefix("--opt=") => {
                mir.opt_level = parse_opt(value)?;
            }
            Some(other) if let Some(value) = other.strip_prefix("--layout=") => {
                let (layout, data_model) = parse_layout_profile(value)?;
                mir.layout = Some(layout);
                mir.data_model = Some(data_model);
            }
            Some(other) if let Some(value) = other.strip_prefix("--target=") => {
                mir.target = Some(parse_target(value)?);
            }
            Some(other) if other.starts_with('-') => {
                return Err(format!("unknown option `{other}`"));
            }
            None if os_starts_with_dash(arg) => {
                return Err(format!("unknown option `{}`", arg.to_string_lossy()));
            }
            _ => {
                if input.replace(PathBuf::from(arg)).is_some() {
                    return Err("only one input file is supported".to_string());
                }
            }
        }
    }
    let input = input.ok_or_else(|| format!("no input file given\n\n{}", usage()))?;
    if emit == Emit::Obj && output.is_none() {
        return Err("--emit obj requires -o <path>".to_string());
    }
    Ok(Action::Compile(Options {
        input,
        output,
        emit,
        include_dirs,
        dialect,
        mir,
    }))
}

/// Parses command-line arguments (excluding the program name) into compilation [`Options`].
///
/// # Errors
///
/// Returns a human-readable message if the arguments are malformed or a non-compile action
/// (`--help`, `--version`, or `--license`) is requested.
#[cfg(feature = "std")]
pub fn parse_args(args: &[String]) -> core::result::Result<Options, String> {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    parse_args_os(&os_args)
}

/// Parses raw OS command-line arguments (excluding the program name) into compilation [`Options`].
///
/// # Errors
///
/// Returns a human-readable message if the arguments are malformed or a non-compile action
/// (`--help`, `--version`, or `--license`) is requested.
#[cfg(feature = "std")]
pub fn parse_args_os(args: &[OsString]) -> core::result::Result<Options, String> {
    match parse_action_os(args)? {
        Action::Compile(options) => Ok(options),
        Action::Help | Action::Version | Action::License => Err(usage()),
    }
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
fn next_utf8_arg<'a>(
    iter: &mut impl Iterator<Item = &'a OsString>,
    message: &'static str,
) -> core::result::Result<&'a str, String> {
    let value = iter.next().ok_or_else(|| message.to_string())?;
    value
        .to_str()
        .ok_or_else(|| format!("invalid UTF-8 argument `{}`", value.to_string_lossy()))
}

#[cfg(feature = "std")]
fn bad_std(value: &str) -> String {
    format!("unknown --std `{value}` (expected c89, c99, c11, c17, or c23)")
}

#[cfg(feature = "std")]
fn parse_opt(value: &str) -> core::result::Result<OptLevel, String> {
    OptLevel::from_str_level(value)
        .ok_or_else(|| format!("unknown --opt level `{value}` (expected 0, 1, or 2)"))
}

#[cfg(feature = "std")]
fn parse_layout_profile(value: &str) -> core::result::Result<(DataLayout, CDataModel), String> {
    let layout = DataLayout::from_name(value).ok_or_else(|| {
        format!(
            "unknown --layout `{value}` (expected lp64, lp64-be, llp64, ilp32, ilp32-x86, ilp32-be, or avr16)"
        )
    })?;
    let data_model = match value {
        "llp64" => CDataModel::llp64(),
        "ilp32" | "ilp32-x86" | "ilp32-be" => CDataModel::ilp32(),
        "avr16" => CDataModel::avr16(),
        _ => CDataModel::lp64(),
    };
    Ok((layout, data_model))
}

#[cfg(feature = "std")]
fn parse_target(value: &str) -> core::result::Result<LirTarget, String> {
    LirTarget::from_name(value).ok_or_else(|| {
        format!(
            "unknown --target `{value}` (expected one of the {} supported LIR target triples/aliases, e.g. x86_64-linux-gnu, aarch64-apple-darwin, riscv64-linux-gnu, wasm32, avr, msp430)",
            LirTarget::ALL.len()
        )
    })
}

/// Returns the usage string.
#[must_use]
#[cfg(feature = "std")]
pub fn usage() -> String {
    "usage: stratum-c [--help | --version | --license | --third-party-notices] [--std c89|c99|c11|c17|c23] [--emit pptokens|tokens|ast|hir|mir|lir|asm|obj] [--opt 0|1|2 | -O0|-O1|-O2] [--layout <name>] [--target <triple>] [-I <dir>]... [-o <path>] <file.c>".to_string()
}

/// Returns the `stratum-c` version and license summary line.
#[must_use]
#[cfg(feature = "std")]
pub fn version_info() -> String {
    format!(
        "stratum-c {} (Apache-2.0 OR MIT; run `stratum-c --license` for full license and third-party notices)",
        env!("CARGO_PKG_VERSION")
    )
}

/// Returns the embedded Apache-2.0, MIT, and third-party notices bundled in `stratum-c`.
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

/// The outcome of compiling a single source string.
#[derive(Debug)]
pub struct CompileOutput {
    /// The rendered stage output (empty for [`Emit::Obj`]).
    pub output: String,
    /// Native object bytes (ELF, Mach-O, PE/COFF, or WebAssembly according to target) when
    /// [`Emit::Obj`] succeeded without errors.
    pub object_bytes: Option<Vec<u8>>,
    /// All diagnostics collected across stages, already rendered to text.
    pub diagnostics: String,
    /// Whether any error-severity diagnostic was produced.
    pub had_errors: bool,
}

/// Runs the full C frontend pipeline on an in-memory source string using [`Dialect::DEFAULT`]
/// and renders `emit` ([`Emit`]).
///
/// `include_dirs` supplies the angle and quote `#include` search path via
/// [`FsIncludeResolver`]. Returns a [`CompileOutput`] carrying the rendered stage text and any
/// formatted diagnostics.
///
/// # Errors
///
/// Returns an [`Error`] if source registration, parsing, symbol rendering, or lowering fails.
#[cfg(feature = "std")]
pub fn compile_source(
    name: &str,
    source: &str,
    emit: Emit,
    include_dirs: &[PathBuf],
) -> Result<CompileOutput> {
    compile_source_with_dialect(name, source, emit, include_dirs, Dialect::DEFAULT)
}

/// Runs the full C frontend pipeline on an in-memory source string using an explicit [`Dialect`].
///
/// `include_dirs` supplies the angle and quote `#include` search path via
/// [`FsIncludeResolver`].
///
/// # Errors
///
/// Returns an [`Error`] if source registration, parsing, symbol rendering, or lowering fails.
#[cfg(feature = "std")]
pub fn compile_source_with_dialect(
    name: &str,
    source: &str,
    emit: Emit,
    include_dirs: &[PathBuf],
    dialect: Dialect,
) -> Result<CompileOutput> {
    compile_source_with_mir_options(
        name,
        source,
        emit,
        include_dirs,
        dialect,
        MirOptions::default(),
    )
}

/// Runs the full C frontend pipeline on an in-memory source string with explicit [`Dialect`] and
/// [`MirOptions`].
///
/// # Errors
///
/// Returns an [`Error`] if source registration, parsing, symbol rendering, lowering, or MIR
/// optimization/verification fails.
#[cfg(feature = "std")]
pub fn compile_source_with_mir_options(
    name: &str,
    source: &str,
    emit: Emit,
    include_dirs: &[PathBuf],
    dialect: Dialect,
    mir: MirOptions,
) -> Result<CompileOutput> {
    let mut resolver = FsIncludeResolver::new(include_dirs.to_vec());
    compile_source_with_resolver_and_mir_options(name, source, emit, &mut resolver, dialect, mir)
}

/// Runs the full C frontend pipeline on an in-memory source string using a caller-supplied
/// [`IncludeResolver`] and [`Dialect::DEFAULT`].
///
/// # Errors
///
/// Returns an [`Error`] if source registration, parsing, symbol rendering, or lowering fails.
pub fn compile_source_with_resolver<R: IncludeResolver>(
    name: &str,
    source: &str,
    emit: Emit,
    resolver: &mut R,
) -> Result<CompileOutput> {
    compile_source_with_resolver_and_dialect(name, source, emit, resolver, Dialect::DEFAULT)
}

/// Runs the full C frontend pipeline with a caller-supplied [`IncludeResolver`] and [`Dialect`].
///
/// # Errors
///
/// Returns an [`Error`] if source registration, parsing, symbol rendering, or lowering fails.
pub fn compile_source_with_resolver_and_dialect<R: IncludeResolver>(
    name: &str,
    source: &str,
    emit: Emit,
    resolver: &mut R,
    dialect: Dialect,
) -> Result<CompileOutput> {
    compile_source_with_resolver_and_mir_options(
        name,
        source,
        emit,
        resolver,
        dialect,
        MirOptions::default(),
    )
}

/// Runs the full C frontend pipeline with a caller-supplied [`IncludeResolver`], [`Dialect`],
/// and [`MirOptions`].
///
/// # Errors
///
/// Returns an [`Error`] if `mir.layout` is invalid, if the effective [`DataLayout`] (from
/// `mir.layout`, `mir.target`, or the default LIR target) and `mir.data_model` disagree on
/// pointer width, or if source registration, parsing, symbol rendering, lowering, or MIR
/// optimization/verification fails.
#[expect(
    clippy::too_many_lines,
    reason = "orchestrates full C frontend pipeline stages from preprocessing through HIR/MIR emission"
)]
pub fn compile_source_with_resolver_and_mir_options<R: IncludeResolver>(
    name: &str,
    source: &str,
    emit: Emit,
    resolver: &mut R,
    dialect: Dialect,
    mir: MirOptions,
) -> Result<CompileOutput> {
    let lir_target = mir.target.unwrap_or_default();
    let needs_target_layout = matches!(emit, Emit::Lir | Emit::Asm | Emit::Obj);
    let eff_layout = mir
        .layout
        .or_else(|| mir.target.map(LirTarget::data_layout))
        .or_else(|| needs_target_layout.then(|| lir_target.data_layout()));
    if let Some(dl) = eff_layout {
        if !dl.is_valid() {
            return Err(stratum_mir::Error::Verify("invalid module DataLayout".to_string()).into());
        }
        if let Some(dm) = mir.data_model
            && u32::from(dl.pointer_bytes) * 8 != dm.ptr_width.bits()
        {
            return Err(stratum_mir::Error::Verify(format!(
                "DataLayout pointer width ({} bits) does not match CDataModel pointer width ({} bits)",
                u32::from(dl.pointer_bytes) * 8,
                dm.ptr_width.bits()
            ))
            .into());
        }
    }
    let mut interner = Interner::new();
    let mut source_map = SourceMap::new();
    let file = source_map.add_root(name, source)?;
    let mut diagnostics: Vec<Diagnostic> = Vec::new();

    let pp = preprocess(file, source, &mut interner, &mut source_map, resolver);
    let preprocessor_had_errors = pp.has_errors();
    diagnostics.extend(pp.diagnostics);
    if emit == Emit::PpTokens {
        let output = render::pp_tokens(&pp.tokens, &interner)?;
        return Ok(finish(
            output,
            &diagnostics,
            &source_map,
            preprocessor_had_errors,
        ));
    }
    if has_errors(&diagnostics, preprocessor_had_errors) {
        return Ok(finish(
            String::new(),
            &diagnostics,
            &source_map,
            preprocessor_had_errors,
        ));
    }

    let finalized = finalize_with_dialect(&pp.tokens, &mut interner, dialect);
    diagnostics.extend(finalized.diagnostics);
    if emit == Emit::Tokens {
        let output = render_tokens(&finalized.tokens, &interner)?;
        return Ok(finish(
            output,
            &diagnostics,
            &source_map,
            preprocessor_had_errors,
        ));
    }
    if has_errors(&diagnostics, preprocessor_had_errors) {
        return Ok(finish(
            String::new(),
            &diagnostics,
            &source_map,
            preprocessor_had_errors,
        ));
    }

    let parsed = parse_with_dialect(&finalized.tokens, interner, dialect)?;
    diagnostics.extend(parsed.diagnostics);
    if has_errors(&diagnostics, preprocessor_had_errors) {
        return Ok(finish(
            String::new(),
            &diagnostics,
            &source_map,
            preprocessor_had_errors,
        ));
    }
    if emit == Emit::Ast {
        let output = format!("{}\n", parsed.ast.dump_root());
        return Ok(finish(
            output,
            &diagnostics,
            &source_map,
            preprocessor_had_errors,
        ));
    }

    let sema = stratum_c_sema::analyze(&parsed.ast);
    diagnostics.extend(sema.diagnostics);
    if has_errors(&diagnostics, preprocessor_had_errors) {
        return Ok(finish(
            String::new(),
            &diagnostics,
            &source_map,
            preprocessor_had_errors,
        ));
    }

    let mut data_model = mir.effective_data_model();
    data_model.utf8_string_unsigned = dialect.supports(Dialect::C23);
    let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, data_model)?;
    diagnostics.extend(lowered.diagnostics);
    let (output, object_bytes) = if has_errors(&diagnostics, preprocessor_had_errors) {
        (String::new(), None)
    } else if emit == Emit::Hir {
        (lowered.hir.dump_root(), None)
    } else {
        let resolve_layout = eff_layout.map(|dl| dl.hir_resolve_layout_for(&lowered.hir));
        let hir_sema = stratum_hir::resolve_with_layout(&lowered.hir, resolve_layout)
            .map_err(stratum_mir::Error::from)?;
        diagnostics.extend(hir_sema.diagnostics().iter().cloned());
        if has_errors(&diagnostics, preprocessor_had_errors) {
            (String::new(), None)
        } else {
            let bridge = HirMirBridge {
                options: LowerOptions {
                    data_layout: eff_layout,
                },
            };
            let mut module = bridge.lower_resolved(&lowered.hir, &hir_sema)?;
            verify_module(&module)?;
            let _ = optimize(&mut module, mir.opt_level)?;
            verify_module(&module)?;
            if emit == Emit::Mir {
                (module.dump(), None)
            } else {
                let mut lir = MirLirBridge::new(lir_target).lower_from_mir(&module)?;
                compile_lir(&mut lir)?;
                if emit == Emit::Lir {
                    (lir.dump(), None)
                } else if emit == Emit::Asm {
                    (lower_to_asm(&lir)?.dump(), None)
                } else {
                    (String::new(), Some(emit_native_object_bytes(&lir)?))
                }
            }
        }
    };
    Ok(finish_with_bytes(
        output,
        object_bytes,
        &diagnostics,
        &source_map,
        preprocessor_had_errors,
    ))
}

fn has_errors(diagnostics: &[Diagnostic], preprocessor_had_errors: bool) -> bool {
    preprocessor_had_errors
        || diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity() == Severity::Error)
}

fn finish(
    output: String,
    diagnostics: &[Diagnostic],
    source_map: &SourceMap,
    preprocessor_had_errors: bool,
) -> CompileOutput {
    finish_with_bytes(
        output,
        None,
        diagnostics,
        source_map,
        preprocessor_had_errors,
    )
}

fn finish_with_bytes(
    output: String,
    object_bytes: Option<Vec<u8>>,
    diagnostics: &[Diagnostic],
    source_map: &SourceMap,
    preprocessor_had_errors: bool,
) -> CompileOutput {
    let diagnostic_had_errors = has_errors(diagnostics, preprocessor_had_errors);
    let rendered: String = diagnostics.iter().map(|d| d.render(source_map)).collect();
    CompileOutput {
        output,
        object_bytes,
        diagnostics: rendered,
        had_errors: diagnostic_had_errors,
    }
}

fn render_tokens(tokens: &[Token], interner: &Interner) -> Result<String> {
    use core::fmt::Write as _;
    let mut out = String::new();
    for token in tokens {
        let line = match token.kind {
            TokenKind::Keyword(kw) => format!("keyword {}", Keyword::spelling(kw)),
            TokenKind::Identifier(sym) => format!("ident {}", interner.resolve(sym)?),
            TokenKind::Integer {
                value, unsigned, ..
            } => {
                format!("int {value}{}", if unsigned { "u" } else { "" })
            }
            TokenKind::Float(sym) => format!("float {}", interner.resolve(sym)?),
            TokenKind::Char { value, encoding } => format!("char {}{value}", encoding.prefix()),
            TokenKind::String(sym) | TokenKind::ByteString { text: sym, .. } => {
                format!("string {:?}", interner.resolve(sym)?)
            }
            TokenKind::Punct(p) => format!("punct {}", Punctuator::spelling(p)),
            TokenKind::Eof => "<eof>".to_string(),
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = writeln!(out, "{line}");
    }
    Ok(out)
}

/// Executes a parsed top-level [`Action`], printing usage/version/license output to stdout or
/// running the compiler pipeline.
#[must_use]
#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    reason = "CLI driver prints help, version, and license text to stdout"
)]
pub fn run_action(action: &Action) -> i32 {
    match action {
        Action::Help => {
            println!("{}", usage());
            0
        }
        Action::Version => {
            println!("{}", version_info());
            0
        }
        Action::License => {
            print!("{}", license_notice());
            0
        }
        Action::Compile(options) => run(options),
    }
}

/// Reads `options.input`, runs the pipeline, and prints the result.
///
/// Returns a process exit code: `0` on success, `1` if diagnostics contained errors, `2` for
/// I/O failures.
#[must_use]
#[cfg(feature = "std")]
#[expect(
    clippy::print_stderr,
    reason = "CLI driver reports file read errors to stderr"
)]
pub fn run(options: &Options) -> i32 {
    let source = match std::fs::read_to_string(&options.input) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("error: cannot read {}: {err}", options.input.display());
            return 2;
        }
    };
    let name = options.input.to_string_lossy().into_owned();
    emit_run_result(
        compile_source_with_mir_options(
            &name,
            &source,
            options.emit,
            &options.include_dirs,
            options.dialect,
            options.mir,
        ),
        options.output.as_deref(),
    )
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI driver writes output to stdout or file and diagnostics to stderr"
)]
fn emit_run_result(result: Result<CompileOutput>, output: Option<&Path>) -> i32 {
    let result = match result {
        Ok(result) => result,
        Err(err) => {
            eprintln!("error: {err}");
            return 2;
        }
    };
    if !result.diagnostics.is_empty() {
        eprint!("{}", result.diagnostics);
    }
    if result.had_errors {
        return 1;
    }
    if let Some(bytes) = &result.object_bytes {
        let Some(path) = output else {
            eprintln!("error: --emit obj requires -o <path>");
            return 2;
        };
        if let Err(err) = std::fs::write(path, bytes) {
            eprintln!("error: cannot write {}: {err}", path.display());
            return 2;
        }
    } else if let Some(path) = output {
        if let Err(err) = std::fs::write(path, &result.output) {
            eprintln!("error: cannot write {}: {err}", path.display());
            return 2;
        }
    } else {
        print!("{}", result.output);
    }
    0
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::{
        Action, CompileOutput, Emit, Error, Options, compile_source, compile_source_with_dialect,
        compile_source_with_resolver, emit_run_result, parse_action, parse_args, render_tokens,
        run, run_action,
    };
    use crate::alloc_prelude::*;
    use std::{fs, path::PathBuf};
    use stratum_arena::{Interner, Symbol};
    use stratum_c_lexer::{Dialect, Punctuator, Token, TokenKind};
    use stratum_c_preprocessor::MapIncludeResolver;
    use stratum_diagnostics::{FileId, Span};

    #[test]
    fn parses_all_argument_forms() {
        let args = [
            "--emit".to_string(),
            "tokens".to_string(),
            "-Iinclude".to_string(),
            "-I".to_string(),
            "more".to_string(),
            "--std".to_string(),
            "c11".to_string(),
            "input.c".to_string(),
        ];
        let options = parse_args(&args).unwrap();
        assert_eq!(options.emit, Emit::Tokens);
        assert_eq!(options.dialect, Dialect::C11);
        assert_eq!(options.input, PathBuf::from("input.c"));
        assert_eq!(
            options.include_dirs,
            vec![PathBuf::from("include"), PathBuf::from("more")]
        );

        let pptokens = parse_args(&[
            "--emit".to_string(),
            "pptokens".to_string(),
            "input.c".to_string(),
        ])
        .unwrap();
        assert_eq!(pptokens.emit, Emit::PpTokens);

        let ast = parse_args(&["--emit=ast".to_string(), "input.c".to_string()]).unwrap();
        assert_eq!(ast.emit, Emit::Ast);

        let hir = parse_args(&["--emit=hir".to_string(), "input.c".to_string()]).unwrap();
        assert_eq!(hir.emit, Emit::Hir);

        let mir = parse_args(&[
            "--emit=mir".to_string(),
            "-O0".to_string(),
            "-O1".to_string(),
            "-O2".to_string(),
            "--opt".to_string(),
            "1".to_string(),
            "--opt=2".to_string(),
            "--layout".to_string(),
            "ilp32".to_string(),
            "--layout=lp64".to_string(),
            "input.c".to_string(),
        ])
        .unwrap();
        assert_eq!(mir.emit, Emit::Mir);
        assert_eq!(mir.mir.opt_level, stratum_mir::OptLevel::O2);
        assert_eq!(mir.mir.layout, Some(stratum_mir::DataLayout::lp64()));

        assert_eq!(parse_action(&["--help".to_string()]), Ok(Action::Help));
        assert_eq!(parse_action(&["-h".to_string()]), Ok(Action::Help));
        assert_eq!(
            parse_action(&["--version".to_string()]),
            Ok(Action::Version)
        );
        assert_eq!(parse_action(&["-V".to_string()]), Ok(Action::Version));
        assert_eq!(
            parse_action(&["--license".to_string()]),
            Ok(Action::License)
        );
        assert_eq!(
            parse_action(&["--third-party-notices".to_string()]),
            Ok(Action::License)
        );
        // `-I --version` must consume `--version` as the include directory, not exit with version.
        let dir_named_version = parse_action(&[
            "-I".to_string(),
            "--version".to_string(),
            "input.c".to_string(),
        ])
        .unwrap();
        assert_eq!(
            dir_named_version,
            Action::Compile(Options {
                input: PathBuf::from("input.c"),
                output: None,
                emit: Emit::Hir,
                include_dirs: vec![PathBuf::from("--version")],
                dialect: Dialect::DEFAULT,
                mir: super::MirOptions::default(),
            })
        );
        assert_eq!(run_action(&Action::Help), 0);
        assert_eq!(run_action(&Action::Version), 0);
        assert_eq!(run_action(&Action::License), 0);
    }

    #[test]
    fn parse_args_reports_malformed_arguments() {
        let cases: &[&[&str]] = &[
            &["--help"],
            &["--version"],
            &["--license"],
            &["--emit"],
            &["--emit", "bad"],
            &["--emit=bad"],
            &["--std"],
            &["--std", "bad"],
            &["--std=bad"],
            &["--opt"],
            &["--opt", "9"],
            &["--opt=9"],
            &["--layout"],
            &["--layout", "bad"],
            &["--layout=bad"],
            &["--target"],
            &["--target", "bad"],
            &["--target=bad"],
            &["-o"],
            &["--output"],
            &["--emit=obj", "a.c"],
            &["-I"],
            &["--bad"],
            &["a.c", "b.c"],
            &[],
        ];
        for case in cases {
            let args: Vec<String> = case.iter().map(|arg| (*arg).to_string()).collect();
            assert!(parse_args(&args).is_err());
        }
    }

    #[test]
    fn compile_source_emits_all_stages_and_diagnostics() {
        for emit in [
            Emit::PpTokens,
            Emit::Tokens,
            Emit::Ast,
            Emit::Hir,
            Emit::Mir,
            Emit::Lir,
            Emit::Asm,
        ] {
            let output = compile_source("t.c", "int x = 1;\n", emit, &[]).unwrap();
            assert_ne!(output.output, "");
            assert!(output.object_bytes.is_none());
            assert!(!output.had_errors);
        }
        let obj = compile_source("t.c", "int x = 1;\n", Emit::Obj, &[]).unwrap();
        assert!(!obj.had_errors);
        assert!(obj.object_bytes.as_deref().unwrap().starts_with(b"\x7fELF"));
        let win_dm = super::MirOptions {
            target: Some(super::LirTarget::X86_64Win64),
            ..super::MirOptions::default()
        };
        assert_eq!(
            win_dm.effective_data_model(),
            stratum_c_bridge::CDataModel::llp64()
        );

        let bad = compile_source("bad.c", "int f(){ return 0 }", Emit::Hir, &[]).unwrap();
        assert!(bad.had_errors);
        assert_ne!(bad.diagnostics, "");
        assert_eq!(bad.output, "");

        let bad_pp = compile_source("bad-pp.c", "#error stop\nint x;\n", Emit::Hir, &[]).unwrap();
        assert!(bad_pp.had_errors);
        assert_eq!(bad_pp.output, "");

        let bad_final = compile_source("bad-final.c", "int x = 09;\n", Emit::Ast, &[]).unwrap();
        assert!(bad_final.had_errors);
        assert_eq!(bad_final.output, "");

        let bad_sema =
            compile_source("bad-sema.c", "typedef int x; int x;\n", Emit::Hir, &[]).unwrap();
        assert!(bad_sema.had_errors);
        assert_eq!(bad_sema.output, "");

        let bad_lower = compile_source(
            "bad-lower.c",
            "int f(int x) { return _Generic(x, float: 1); }\n",
            Emit::Hir,
            &[],
        )
        .unwrap();
        assert!(bad_lower.had_errors);
        assert_eq!(bad_lower.output, "");

        let mut resolver = MapIncludeResolver::new();
        let output =
            compile_source_with_resolver("t.c", "int x = 1;\n", Emit::Ast, &mut resolver).unwrap();
        assert!(!output.had_errors);

        let mut resolver = MapIncludeResolver::new();
        let output =
            compile_source_with_resolver("t.c", "int x = 1;\n", Emit::Tokens, &mut resolver)
                .unwrap();
        assert!(output.output.contains("ident x"));

        let mut resolver = MapIncludeResolver::new();
        let output =
            compile_source_with_resolver("t.c", "int x = 1;\n", Emit::Hir, &mut resolver).unwrap();
        assert!(output.output.contains("var x"));
    }

    #[test]
    fn compile_source_exercises_c23_frontend_surface() {
        let source = "
typedef int Int;
struct P { int x; int y; };
union U { int i; float f; };
enum E { A = 1, B, C = 5 };

int g(int x) { return x; }

int f(struct P *p, struct P q, int *a, double d) {
    int b = true;
    void *np = nullptr;
    int arr[4] = { [0] = 1, [3] = 9 };
    struct P r = (struct P){ .x = 7, .y = 8 };
    b = +b;
    b = ~b;
    b = !b;
    ++b;
    --b;
    b++;
    b--;
    b = b * 2 / 3 % 4 + (b << 1) - (b >> 1);
    b = (b < 1) + (b <= 2) + (b > 3) + (b >= 4) + (b == 5) + (b != 6);
    b = (b & 7) ^ (b | 8);
    b = (b && 1) || 0;
    b += 1;
    b -= 1;
    b *= 2;
    b /= 2;
    b %= 2;
    b <<= 1;
    b >>= 1;
    b &= 7;
    b |= 8;
    b ^= 9;
    if (b) {
        b = p->x + q.y + a[2] + r.x + arr[3];
    } else {
        b = (int)d;
    }
    switch (b) {
    case 0:
        break;
    default:
        goto done;
    }
    for (int i = 0; i < 3; i++) {
        continue;
    }
    while (b) {
        b--;
    }
    do {
        b++;
    } while (b < 10);
done:
    return g(b ? b : 1) + (b++, b) + _Generic(b, int: b, default: 0)
        + sizeof(int) + sizeof b + alignof b + _Alignof(int);
}
";
        let output =
            compile_source_with_dialect("rich.c", source, Emit::Hir, &[], Dialect::C23).unwrap();
        assert!(!output.had_errors, "{}", output.diagnostics);
        assert!(output.output.contains("function f"));
        assert!(output.output.contains("switch"));
        assert!(output.output.contains("compound-literal"));
    }

    #[test]
    fn compile_source_exercises_preprocessor_macro_directive_surface() {
        let mut resolver = MapIncludeResolver::new().with_file("hdr.h", "int included;\n");
        let source = r#"
#
#define X 1
#define ADD(a, b) a + b
#define STR(x) #x
#define CAT(a, b) a ## b
#define VA(a, ...) a + __VA_ARGS__
#if defined X
int ax = ADD(1, 2);
#endif
#undef X
#ifndef X
int CAT(ma, in) = VA(1, 2);
const char *s = STR(hello);
#endif
#include "hdr.h"
#line 99
#pragma ignored
#if 0
#unknown skipped
#else
int live;
#endif
#error forced diagnostic
"#;
        let output =
            compile_source_with_resolver("pp.c", source, Emit::PpTokens, &mut resolver).unwrap();
        assert!(output.had_errors);
        assert!(output.output.contains("ident included"));
        assert!(output.output.contains("ident main"));
        assert!(output.output.contains("string \"hello\""));

        let include_dir =
            std::env::temp_dir().join(format!("stratum-c-driver-{}", std::process::id()));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temporary file cleanup"
        )]
        let _ = fs::remove_dir_all(&include_dir);
        fs::create_dir_all(&include_dir).unwrap();
        fs::write(include_dir.join("driver.h"), "int fs_header;\n").unwrap();

        let fs_source = "
#
#include <driver.h>
#define ADD(a, b) a + b
#define X 1
#define ZERO() 0
#define STR(x) #x
#define HASH_TAIL(x) #
#define HASH_PLUS(x) # + x
#define CAT(a, b) a ## b
#define VA(a, ...) a + __VA_ARGS__
#if defined X
int sum = ADD(1, 2);
#elif 1
int skipped;
#else
int skipped_else;
#endif
#undef X
#ifndef X
int z = ZERO();
const char *s = STR(hello   world);
HASH_TAIL(a)
HASH_PLUS(a)
int CAT(ma, in) = VA(1, 2);
#endif
#if 0
#error skipped
#else
int live;
#endif
";
        let output = compile_source(
            "pp-fs.c",
            fs_source,
            Emit::PpTokens,
            core::slice::from_ref(&include_dir),
        )
        .unwrap();
        fs::remove_file(include_dir.join("driver.h")).unwrap();
        fs::remove_dir(include_dir).unwrap();
        assert!(!output.had_errors, "{}", output.diagnostics);
        assert!(output.output.contains("ident fs_header"));
        assert!(output.output.contains("ident main"));
        assert!(output.output.contains("string \"hello world\""));
        assert!(output.output.contains("punct #"));
    }

    #[test]
    fn compile_source_exercises_preprocessor_condition_edges() {
        let source = r"
#define Z() 1
#if Z()
int z;
#endif
#if 0 || 1
int a;
#endif
#if 1 | 2
int b;
#endif
#if 3 ^ 1
int c;
#endif
#if 3 & 1
int d;
#endif
#if 1 == 1
int e;
#endif
#if 1 != 2
int f;
#endif
#if 1 < 2
int g;
#endif
#if 1 <= 1
int h;
#endif
#if 2 > 1
int i;
#endif
#if 2 >= 1
int j;
#endif
#if 1 << 2
int k;
#endif
#if 4 >> 1
int l;
#endif
#if 5 - 3
int m;
#endif
#if 6 / 3
int n;
#endif
#if 5 % 2
int o;
#endif
#if !0
int p;
#endif
#if ~0
int q;
#endif
#if 0 ? 0 : 1
int r;
#endif
#if '\t' == 9
int tab_ok;
#endif
#if '\r' == 13
int cr_ok;
#endif
#if '\\' == 92
int slash_ok;
#endif
#if '\'' == 39
int quote_ok;
#endif
";
        let output = compile_source("cond.c", source, Emit::PpTokens, &[]).unwrap();
        assert!(!output.had_errors, "{}", output.diagnostics);
        assert!(output.output.contains("ident r"));
        assert!(output.output.contains("ident tab_ok"));

        for bad in [
            "#if 1 2\n#endif\n",
            "#if 1 ? 2\n#endif\n",
            "#if 1 / 0\n#endif\n",
        ] {
            let output = compile_source("bad.c", bad, Emit::PpTokens, &[]).unwrap();
            assert!(output.had_errors, "{bad}");
        }
    }

    #[test]
    fn render_tokens_covers_all_token_kinds() {
        let mut interner = Interner::new();
        let ident = interner.intern("name").unwrap();
        let float = interner.intern("1.0").unwrap();
        let string = interner.intern("text").unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        let tokens = [
            Token {
                kind: TokenKind::Keyword(stratum_c_lexer::Keyword::Int),
                span,
            },
            Token {
                kind: TokenKind::Identifier(ident),
                span,
            },
            Token {
                kind: TokenKind::Integer {
                    value: 1,
                    unsigned: true,
                    spelling: None,
                },
                span,
            },
            Token {
                kind: TokenKind::Float(float),
                span,
            },
            Token {
                kind: TokenKind::Char {
                    value: 65,
                    encoding: stratum_c_lexer::CharEncoding::Narrow,
                },
                span,
            },
            Token {
                kind: TokenKind::String(string),
                span,
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span,
            },
            Token {
                kind: TokenKind::Eof,
                span,
            },
        ];
        let rendered = render_tokens(&tokens, &interner).unwrap();
        assert!(rendered.contains("keyword int"));
        assert!(rendered.contains("ident name"));
        assert!(rendered.contains("int 1u"));
        assert!(rendered.contains("float 1.0"));
        assert!(rendered.contains("char 65"));
        assert!(rendered.contains("string \"text\""));
        assert!(rendered.contains("punct ;"));
        assert!(rendered.contains("<eof>"));
    }

    #[test]
    fn render_tokens_reports_unresolved_interned_spelling() {
        let interner = Interner::new();
        let span = Span::point(FileId::from_raw(0), 0);

        assert!(
            render_tokens(
                &[Token {
                    kind: TokenKind::Identifier(Symbol::default()),
                    span,
                }],
                &interner
            )
            .is_err()
        );
        assert!(
            render_tokens(
                &[Token {
                    kind: TokenKind::Float(Symbol::default()),
                    span,
                }],
                &interner
            )
            .is_err()
        );
        assert!(
            render_tokens(
                &[Token {
                    kind: TokenKind::String(Symbol::default()),
                    span,
                }],
                &interner
            )
            .is_err()
        );
    }

    #[test]
    fn run_reports_missing_input() {
        let options = Options {
            input: PathBuf::from("__definitely_missing__.c"),
            output: None,
            emit: Emit::Hir,
            include_dirs: Vec::new(),
            dialect: Dialect::DEFAULT,
            mir: super::MirOptions::default(),
        };
        assert_eq!(run(&options), 2);
    }

    #[test]
    fn emit_run_result_maps_diagnostics_and_errors_to_exit_codes() {
        let result = CompileOutput {
            output: String::new(),
            object_bytes: None,
            diagnostics: "diagnostic\n".to_string(),
            had_errors: true,
        };
        assert_eq!(emit_run_result(Ok(result), None), 1);

        let err = Error::from(stratum_arena::Error::ArenaFull);
        assert_eq!(emit_run_result(Err(err), None), 2);

        let obj_no_out = CompileOutput {
            output: String::new(),
            object_bytes: Some(vec![0x7f, b'E', b'L', b'F']),
            diagnostics: String::new(),
            had_errors: false,
        };
        assert_eq!(emit_run_result(Ok(obj_no_out), None), 2);

        let bad_path = std::env::temp_dir().join("stratum-nonexistent-dir-99999/out.o");
        let obj_bad_out = CompileOutput {
            output: String::new(),
            object_bytes: Some(vec![0x7f, b'E', b'L', b'F']),
            diagnostics: String::new(),
            had_errors: false,
        };
        assert_eq!(emit_run_result(Ok(obj_bad_out), Some(&bad_path)), 2);

        let txt_bad_out = CompileOutput {
            output: "hello".to_string(),
            object_bytes: None,
            diagnostics: String::new(),
            had_errors: false,
        };
        assert_eq!(emit_run_result(Ok(txt_bad_out), Some(&bad_path)), 2);
    }

    #[test]
    fn layout_profile_sets_c_data_model_before_lowering() {
        let src = "int sz_long(void) { return (int)sizeof(long); }\n\
                   int sz_size(void) { return (int)sizeof(sizeof(int)); }\n\
                   int sz_int(void) { return (int)sizeof(int); }\n";
        for (layout_arg, exp_long, exp_size, exp_int) in [
            ("--layout=lp64", 8, 8, 4),
            ("--layout=llp64", 4, 8, 4),
            ("--layout=ilp32", 4, 4, 4),
            ("--layout=avr16", 4, 2, 2),
        ] {
            let opts = parse_args(&[
                "--emit=mir".to_string(),
                "-O1".to_string(),
                layout_arg.to_string(),
                "t.c".to_string(),
            ])
            .unwrap();
            let compiled = super::compile_source_with_mir_options(
                "t.c",
                src,
                opts.emit,
                &[],
                opts.dialect,
                opts.mir,
            )
            .unwrap();
            assert!(
                !compiled.had_errors,
                "{layout_arg}: {}",
                compiled.diagnostics
            );
            let module = stratum_mir::parse_module(&compiled.output).unwrap();
            stratum_mir::verify_module(&module).unwrap();
            assert_eq!(
                stratum_mir::interpret(&module, "sz_long", &[])
                    .unwrap()
                    .value
                    .as_signed_int(),
                Some(exp_long),
                "sizeof(long) under {layout_arg}"
            );
            assert_eq!(
                stratum_mir::interpret(&module, "sz_size", &[])
                    .unwrap()
                    .value
                    .as_signed_int(),
                Some(exp_size),
                "sizeof(sizeof(int)) under {layout_arg}"
            );
            assert_eq!(
                stratum_mir::interpret(&module, "sz_int", &[])
                    .unwrap()
                    .value
                    .as_signed_int(),
                Some(exp_int),
                "sizeof(int) under {layout_arg}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all MirOptions layout/data-model derivations and HIR error cases"
    )]
    fn mir_options_effective_data_model_derives_from_layout_and_emit_mir_reports_hir_errors() {
        use stratum_c_bridge::CDataModel;
        use stratum_mir::{DataLayout, OptLevel};

        // When data_model is None, effective_data_model derives from layout.
        let opt_avr = super::MirOptions {
            layout: Some(DataLayout::avr16()),
            data_model: None,
            ..super::MirOptions::default()
        };
        assert_eq!(opt_avr.effective_data_model(), CDataModel::avr16());

        let opt_ilp32 = super::MirOptions {
            layout: Some(DataLayout::ilp32()),
            data_model: None,
            ..super::MirOptions::default()
        };
        assert_eq!(opt_ilp32.effective_data_model(), CDataModel::ilp32());

        let opt_lp64 = super::MirOptions {
            layout: Some(DataLayout::lp64()),
            data_model: None,
            ..super::MirOptions::default()
        };
        assert_eq!(opt_lp64.effective_data_model(), CDataModel::lp64());

        let opt_win64 = super::MirOptions {
            layout: Some(DataLayout::llp64()),
            data_model: Some(CDataModel::llp64()),
            ..super::MirOptions::default()
        };
        assert_eq!(opt_win64.effective_data_model(), CDataModel::llp64());

        // When both target (Win64/AArch64Windows) and 8-byte layout are populated with
        // `data_model: None`, effective_data_model must preserve LLP64 (32-bit `long`).
        for win_target in [
            super::LirTarget::X86_64Win64,
            super::LirTarget::Aarch64Windows,
        ] {
            let opt_win_both = super::MirOptions {
                target: Some(win_target),
                layout: Some(win_target.data_layout()),
                data_model: None,
                ..super::MirOptions::default()
            };
            assert_eq!(opt_win_both.effective_data_model(), CDataModel::llp64());
        }

        // --emit=mir surfaces HIR semantic errors with had_errors == true and spanned diagnostics.
        let bad_hir_src = "int f(void) { return sizeof(void); }\n";
        let compiled = super::compile_source_with_mir_options(
            "bad_hir.c",
            bad_hir_src,
            Emit::Mir,
            &[],
            Dialect::C11,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            compiled.had_errors,
            "expected HIR semantic error on sizeof(void)"
        );
        assert!(
            compiled.diagnostics.contains("bad_hir.c"),
            "expected spanned diagnostic referencing filename, got:\n{}",
            compiled.diagnostics
        );

        // R-9: Explicit `CDataModel::int_width` (e.g. LP32 or ILP64) must not be overwritten by
        // `DataLayout::hir_resolve_layout()` during HIR resolution.
        let mut lp32 = CDataModel::ilp32();
        lp32.int_width = stratum_hir::IntWidth::W16;
        let mut ilp64 = CDataModel::lp64();
        ilp64.int_width = stratum_hir::IntWidth::W64;
        let src = "\
            int sz_int(void) { return (int)sizeof(int); }
            int sz_lit(void) { return (int)sizeof(1); }
            int gen_lit(void) { return _Generic(1, int: 1, default: 2); }
        ";
        for (dm, layout, exp_int_sz) in [
            (lp32, DataLayout::ilp32(), 2_i128),
            (ilp64, DataLayout::lp64(), 8_i128),
        ] {
            let out = super::compile_source_with_mir_options(
                "custom_dm.c",
                src,
                Emit::Mir,
                &[],
                Dialect::C11,
                super::MirOptions {
                    opt_level: OptLevel::O0,
                    layout: Some(layout),
                    data_model: Some(dm),
                    target: None,
                },
            )
            .unwrap();
            assert!(
                !out.had_errors,
                "R-9 custom data model failed: {}",
                out.diagnostics
            );
            let module = stratum_mir::parse_module(&out.output).unwrap();
            stratum_mir::verify_module(&module).unwrap();
            assert_eq!(
                stratum_mir::interpret(&module, "sz_int", &[])
                    .unwrap()
                    .value
                    .as_signed_int(),
                Some(exp_int_sz)
            );
            assert_eq!(
                stratum_mir::interpret(&module, "sz_lit", &[])
                    .unwrap()
                    .value
                    .as_signed_int(),
                Some(exp_int_sz)
            );
            assert_eq!(
                stratum_mir::interpret(&module, "gen_lit", &[])
                    .unwrap()
                    .value
                    .as_signed_int(),
                Some(1)
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "consolidated batch 3 round 3 C driver specifier, declarator, and float regression suite"
    )]
    fn review_batch3_round3_driver_specifier_declarator_and_float_regressions() {
        let mut resolver = MapIncludeResolver::new();

        // R-10: Reject invalid storage-class and function specifiers on parameters, struct/union
        // fields, type-names, and typedefs, plus typedef initializers and `&register_param`.
        for (src, emit) in [
            ("int f(static int x) { return x; }", Emit::Mir),
            ("int f(extern int x) { return x; }", Emit::Mir),
            ("int f(auto int x) { return x; }", Emit::Mir),
            ("int f(typedef int x) { return x; }", Emit::Mir),
            ("int f(_Thread_local int x) { return x; }", Emit::Mir),
            ("int f(constexpr int x) { return x; }", Emit::Mir),
            ("int f(inline int x) { return x; }", Emit::Mir),
            ("int f(_Noreturn int x) { return x; }", Emit::Mir),
            ("int f(register register int x) { return x; }", Emit::Mir),
            (
                "int f(register int x) { int *p = &x; return *p; }",
                Emit::Mir,
            ),
            ("struct S { static int x; };", Emit::Hir),
            ("struct S { inline int y; };", Emit::Hir),
            ("struct S { typedef int z; };", Emit::Hir),
            ("int f(void) { return (int)sizeof(static int); }", Emit::Hir),
            ("int f(void) { return (int)sizeof(int static); }", Emit::Hir),
            ("int f(void) { return (int extern)1; }", Emit::Hir),
            (
                "int f(void) { return _Generic(1, static int: 1, default: 0); }",
                Emit::Hir,
            ),
            ("typedef int T = 42;", Emit::Hir),
            ("typedef inline void F(void);", Emit::Hir),
            ("typedef _Noreturn void G(void);", Emit::Hir),
        ] {
            let out = super::compile_source_with_resolver_and_mir_options(
                "r10.c",
                src,
                emit,
                &mut resolver,
                Dialect::C23,
                super::MirOptions::default(),
            )
            .unwrap();
            assert!(
                out.had_errors,
                "R-10 expected diagnostic for `{src}` under {emit:?}, got ok:\n{}",
                out.output
            );
        }

        // R-11: Reject non-function declarators followed by `{ ... }`.
        for src in [
            "int (*fp)(int x) { return x; }",
            "int *f { return 0; }",
            "int x { return 0; }",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r11.c",
                    src,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-11 expected diagnostic for `{src}` under {emit:?}, got ok:\n{}",
                    out.output
                );
            }
        }
        let valid_ptr_fn = super::compile_source_with_resolver_and_mir_options(
            "r11_ok.c",
            "int *f(int x) { static int y; y = x; return &y; }",
            Emit::Mir,
            &mut resolver,
            Dialect::C23,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            !valid_ptr_fn.had_errors,
            "R-11 valid function returning pointer must succeed: {}",
            valid_ptr_fn.diagnostics
        );

        // R-12: Malformed float literals fail even in default `--emit hir` mode, and hex/decimal
        // float dialect gates are enforced under `--std=c89` and `--std=c11`.
        for bad in [
            "double x = 1.2.3;",
            "double x = 0x1.0;",
            "double x = 1.0xyz;",
            "double x = 1.0dF;",
            "double x = 1.0Dd;",
            "double x = 1.0Dl;",
            "double x = 0x1.0p0df;",
        ] {
            let out = super::compile_source_with_resolver_and_mir_options(
                "r12_bad.c",
                bad,
                Emit::Hir,
                &mut resolver,
                Dialect::C23,
                super::MirOptions::default(),
            )
            .unwrap();
            assert!(
                out.had_errors,
                "R-12 expected --emit hir diagnostic for `{bad}`, got ok"
            );
        }

        let hex_c89 = super::compile_source_with_resolver_and_mir_options(
            "r12_c89.c",
            "double x = 0x1p0;",
            Emit::Mir,
            &mut resolver,
            Dialect::C89,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            hex_c89.had_errors,
            "R-12 hex float must be rejected under C89"
        );

        let dec_c11 = super::compile_source_with_resolver_and_mir_options(
            "r12_c11.c",
            "double x = 1.0df;",
            Emit::Mir,
            &mut resolver,
            Dialect::C11,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            dec_c11.had_errors,
            "R-12 decimal float suffix must be rejected under C11"
        );

        let hex_c99 = super::compile_source_with_resolver_and_mir_options(
            "r12_c99.c",
            "double x = 0x1p0;",
            Emit::Mir,
            &mut resolver,
            Dialect::C99,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            !hex_c99.had_errors,
            "R-12 hex float must be accepted under C99: {}",
            hex_c99.diagnostics
        );

        let dec_c23 = super::compile_source_with_resolver_and_mir_options(
            "r12_c23.c",
            "_Decimal32 x = 1.0df;",
            Emit::Mir,
            &mut resolver,
            Dialect::C23,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            !dec_c23.had_errors,
            "R-12 decimal float suffix must be accepted under C23: {}",
            dec_c23.diagnostics
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_action_os_handles_non_utf8_paths_and_flags() {
        use std::ffi::{OsStr, OsString};
        use std::os::unix::ffi::OsStrExt as _;

        let raw_in = OsStr::from_bytes(b"dir/input_\xff.c");
        let raw_inc = OsStr::from_bytes(b"dir/inc_\xfe");
        let raw_inc_inline = OsStr::from_bytes(b"-Idir/inc_\xfd");
        let raw_out_inline = OsStr::from_bytes(b"--output=dir/out_\xfc.o");
        let raw_bad_flag = OsStr::from_bytes(b"--bad_\xff");

        let parsed = super::parse_args_os(&[
            OsString::from("-I"),
            raw_inc.to_os_string(),
            raw_inc_inline.to_os_string(),
            raw_out_inline.to_os_string(),
            raw_in.to_os_string(),
        ])
        .unwrap();
        assert_eq!(parsed.input, PathBuf::from(raw_in));
        assert_eq!(
            parsed.output,
            Some(PathBuf::from(OsStr::from_bytes(b"dir/out_\xfc.o")))
        );
        assert_eq!(
            parsed.include_dirs,
            vec![
                PathBuf::from(raw_inc),
                PathBuf::from(OsStr::from_bytes(b"dir/inc_\xfd"))
            ]
        );

        assert!(super::parse_action_os(&[raw_bad_flag.to_os_string()]).is_err());
        assert!(
            super::parse_action_os(&[
                OsString::from("--emit"),
                raw_in.to_os_string(),
                OsString::from("a.c")
            ])
            .is_err()
        );

        let dash_after_sep =
            super::parse_args_os(&[OsString::from("--"), raw_bad_flag.to_os_string()]).unwrap();
        assert_eq!(dash_after_sep.input, PathBuf::from(raw_bad_flag));
        assert!(
            super::parse_args_os(&[
                OsString::from("--"),
                OsString::from("a.c"),
                OsString::from("b.c"),
            ])
            .is_err()
        );
        assert!(
            super::parse_args_os(&[
                OsString::from("a.c"),
                OsString::from("--"),
                OsString::from("-b.c"),
            ])
            .is_err()
        );
        assert!(super::parse_args_os(&[OsString::from("--")]).is_err());
    }

    #[test]
    fn parse_args_handles_double_dash_separator() {
        let dash_file = parse_args(&[
            "--emit".to_string(),
            "hir".to_string(),
            "--".to_string(),
            "-dash.c".to_string(),
        ])
        .unwrap();
        assert_eq!(dash_file.input, PathBuf::from("-dash.c"));
        assert_eq!(dash_file.emit, Emit::Hir);

        let dup_after_sep =
            parse_args(&["--".to_string(), "-a.c".to_string(), "-b.c".to_string()]).unwrap_err();
        assert!(dup_after_sep.contains("only one input file"));

        let dup_across_sep =
            parse_args(&["a.c".to_string(), "--".to_string(), "-b.c".to_string()]).unwrap_err();
        assert!(dup_across_sep.contains("only one input file"));

        let empty_after_sep = parse_args(&["--".to_string()]).unwrap_err();
        assert!(empty_after_sep.contains("no input file"));
    }

    #[test]
    fn review_batch4_round1_r5_r6_driver_regressions() {
        let mut resolver = MapIncludeResolver::new();

        // R-5: Conflicting/duplicate type specifiers must fail under both `--emit hir` and `--emit mir`.
        for bad in [
            "int float x = 1;",
            "signed unsigned int x = 1;",
            "signed unsigned char c = 1;",
            "long long long x = 1;",
            "short long x = 1;",
            "void int x;",
            "int int x;",
            "double float x;",
            "long float x;",
            "unsigned double x;",
            "typedef int T; T double x;",
            "struct S { int a; } int x;",
            "struct S { int a; } int;",
            "_Atomic(int) double x;",
            "int f(void) { return (int)sizeof(int float); }",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r5.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-5 expected {emit:?} diagnostic for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }

        // R-6: Missing type specifiers must fail under both `--emit hir` and `--emit mir` in C23.
        for bad in [
            "int f(void) { return (int)sizeof(const); }",
            "int f(void) { return (const)1; }",
            "int f(void) { return _Generic(1, const: 1, default: 2); }",
            "struct S { const x; };",
            "struct S { _Alignas(8) x; };",
            "int f(const x) { return x; }",
            "int f(register x) { return x; }",
            "static x = 1;",
            "const x = 1;",
            "typedef T;",
            "f(void) { return 42; }",
            "foo;",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r6.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-6 expected {emit:?} diagnostic for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn review_batch4_round2_r1_r2_c89_and_struct_members() {
        let mut resolver = MapIncludeResolver::new();

        // R-1: C89 implicit-int prototypes, definitions, variables, parameters, and struct fields
        // must compile cleanly under both `--emit hir` and `--emit mir`.
        let c89_src = "\
            f(void);
            static gx = 10;
            struct S { const a; };
            g(register p) {
                static ly = 2;
                register lz = 3;
                return p + ly + lz;
            }
            f(void) {
                struct S s = { 0 };
                return gx + g(27) + s.a;
            }
            main(void) { return f(); }
        ";
        for emit in [Emit::Hir, Emit::Mir] {
            let out = super::compile_source_with_resolver_and_mir_options(
                "r1_c89.c",
                c89_src,
                emit,
                &mut resolver,
                Dialect::C89,
                super::MirOptions::default(),
            )
            .unwrap();
            assert!(
                !out.had_errors,
                "R-1 expected C89 {emit:?} success, got diagnostics:\n{}",
                out.diagnostics
            );
            assert_ne!(out.output, "");
        }

        // R-2: Invalid struct members must fail under both `--emit hir` and `--emit mir`.
        for bad in [
            "struct S { int a,; };",
            "struct S { int *; };",
            "struct S { int [4]; };",
            "struct S { int; };",
            "struct S { struct Inner { int x; }, b; };",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r2_struct.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-2 expected {emit:?} diagnostic for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn review_batch4_round3_r6_r7_driver_regressions() {
        let mut resolver = MapIncludeResolver::new();

        // R-6: Valid parenthesized struct/union member declarators naming a visible `typedef`
        // must compile cleanly under both `--emit hir` and `--emit mir`.
        let r6_src = "\
            typedef int T;
            struct S1 { int (T); };
            struct S2 { int (T) : 4; };
            struct S3 { int (T)[3]; };
            int main(void) { struct S1 s = { 7 }; return s.T; }
        ";
        for emit in [Emit::Hir, Emit::Mir] {
            let out = super::compile_source_with_resolver_and_mir_options(
                "r6.c",
                r6_src,
                emit,
                &mut resolver,
                Dialect::C23,
                super::MirOptions::default(),
            )
            .unwrap();
            assert!(
                !out.had_errors,
                "R-6 expected {emit:?} success, got diagnostics:\n{}",
                out.diagnostics
            );
            assert_ne!(out.output, "");
        }

        // R-7: Declaratorless `enum Tag;` on undeclared/incomplete/mismatched tags must fail
        // under both `--emit hir` and `--emit mir`.
        for bad in [
            "enum Undeclared;",
            "struct S { int x; }; enum S;",
            "struct Outer { enum Undeclared; int x; };",
            "struct S { int x; }; struct Outer { enum S; int x; };",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r7.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-7 expected {emit:?} diagnostic for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn review_batch4_round4_bare_tags_empty_enum_and_alignas_rejected() {
        let mut resolver = MapIncludeResolver::new();
        // R-2: Bare `struct`/`union`/`enum` without tag or body and empty `enum E {}` must fail
        // under both `--emit hir` and `--emit mir`.
        for bad in [
            "struct { int x; } a = { 42 }; int main(void) { struct *p = &a; return p->x; }",
            "union { int x; } u = { 42 }; int main(void) { union *p = &u; return p->x; }",
            "enum { A = 1 }; int main(void) { enum x = A; return x; }",
            "struct;",
            "union;",
            "enum;",
            "struct S { struct *p; };",
            "int main(void) { return (int)sizeof(struct); }",
            "enum E {};",
            "enum {};",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r2.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-2 expected {emit:?} error for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }

        // R-3: `_Alignas`/`alignas` must fail under both `--emit hir` and `--emit mir` instead of
        // silently discarding explicit alignment.
        for bad in [
            "struct S { _Alignas(16) int x; }; int main(void) { return (int)_Alignof(struct S) + (int)sizeof(struct S); }",
            "_Alignas(32) int v; int main(void) { return v; }",
            "alignas(32) int v; int main(void) { return v; }",
            "_Alignas(undeclared_ident) int x;",
            "_Alignas(3) int x;",
            "typedef _Alignas(16) int T;",
            "_Alignas(16) int f(void);",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r3.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-3 expected {emit:?} error for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn comma_declarators_func_typedef_shadowing_and_fn_decl_scope_compile_end_to_end() {
        let mut resolver = MapIncludeResolver::default();
        for src in [
            "typedef int F(int); void g(void) { F F, h; int h(int); }",
            "typedef int F(int); void g(void) { typedef F *F, G; G h; int h(int); }",
            "int main(void) { double f = 1.0; { int (*f(void))[_Generic(f, double: 4)]; return (int)sizeof(*f()); } }",
            "typedef void MatFn(int n, int a[][n]); void (*fp)(int n, int a[][n]); struct Ops { void (*fp)(int n, int a[][n]); };",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "b5r1.c",
                    src,
                    emit,
                    &mut resolver,
                    Dialect::C11,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    !out.had_errors,
                    "expected {emit:?} success for `{src}`, got diagnostics:\n{}",
                    out.diagnostics
                );
            }
        }
    }

    #[test]
    fn review_batch5_round3_driver_regressions() {
        let mut resolver = MapIncludeResolver::default();

        // R-3: C23 `constexpr` implicit `const` in `_Generic` works across --emit hir and --emit mir.
        for src in [
            "constexpr int x = 1; int f(void) { return _Generic(&x, const int *: 1); }",
            "constexpr int *p = 0; int f(void) { return _Generic(&p, int *const *: 1); }",
            "constexpr int a[2] = { 1, 2 }; int f(void) { return _Generic(a, const int *: 1); }",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r3.c",
                    src,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    !out.had_errors,
                    "R-3 expected {emit:?} success for `{src}`, got diagnostics:\n{}",
                    out.diagnostics
                );
            }
        }

        // R-6: Dialect enforcement for parameterless `(...)`, `u8'...'`, `u`/`U`/`u8""`, and `1LL`.
        for (dialect, bad) in [
            (Dialect::C11, "int f(...);"),
            (Dialect::C11, "int x = u8'a';"),
            (Dialect::C99, "const char *s = u8\"hi\";"),
            (Dialect::C99, "int x = u'a';"),
            (Dialect::C89, "long x = 1LL;"),
        ] {
            let out = super::compile_source_with_resolver_and_mir_options(
                "r6.c",
                bad,
                Emit::Mir,
                &mut resolver,
                dialect,
                super::MirOptions::default(),
            )
            .unwrap();
            assert!(
                out.had_errors,
                "R-6 expected {dialect:?} error for `{bad}`, got ok:\n{}",
                out.output
            );
        }

        // R-7: Declaratorless declarations without tag/enumerator and unsupported specifiers fail
        // across --emit ast, --emit hir, and --emit mir.
        for bad in [
            "int;",
            "typedef int;",
            "static const int;",
            "double _Complex;",
            "_BitInt(8);",
            "typeof(int);",
        ] {
            for emit in [Emit::Ast, Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r7.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C23,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-7 expected {emit:?} error for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn dialect_controls_utf8_string_literal_signedness() {
        let mut resolver = MapIncludeResolver::default();
        // Under C23, `u8"..."` has type `unsigned char[N]` (`char8_t[N]`) while still initializing
        // `char[]`, `signed char[]`, and `unsigned char[]`.
        let c23_ok = "\
            const unsigned char *p = u8\"hello\";
            char a[] = u8\"hi\";
            signed char b[] = u8\"hi\";
            unsigned char c[] = u8\"hi\";
            long diff(const unsigned char *q) { return u8\"hi\" - q; }
            int main(void) {
                int g = _Generic(u8\"hi\", unsigned char *: 1, char *: 2);
                return g + (int)u8\"\\xff\"[0];
            }
        ";
        let out_c23 = super::compile_source_with_resolver_and_mir_options(
            "u8_c23.c",
            c23_ok,
            Emit::Mir,
            &mut resolver,
            Dialect::C23,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            !out_c23.had_errors,
            "expected C23 u8 string code to compile cleanly, got:\n{}",
            out_c23.diagnostics
        );
        let c23_bad_sub = "long diff(const char *q) { return u8\"hi\" - q; }";
        let out_c23_bad = super::compile_source_with_resolver_and_mir_options(
            "u8_c23_bad.c",
            c23_bad_sub,
            Emit::Mir,
            &mut resolver,
            Dialect::C23,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(
            out_c23_bad.had_errors,
            "expected C23 `u8\"hi\" - (const char *)` to fail incompatible pointer subtraction"
        );

        // Under C11 and C17, `u8"..."` has type `char[N]`.
        let c11_ok = "\
            const char *p = u8\"hello\";
            long diff(const char *q) { return u8\"hi\" - q; }
            int main(void) { return _Generic(u8\"hi\", char *: 1, unsigned char *: 2); }
        ";
        for dialect in [Dialect::C11, Dialect::C17] {
            let out = super::compile_source_with_resolver_and_mir_options(
                "u8_c11.c",
                c11_ok,
                Emit::Mir,
                &mut resolver,
                dialect,
                super::MirOptions::default(),
            )
            .unwrap();
            assert!(
                !out.had_errors,
                "expected {dialect:?} u8 string code to compile cleanly, got:\n{}",
                out.diagnostics
            );
            let bad = "long diff(const unsigned char *q) { return u8\"hi\" - q; }";
            let out_bad = super::compile_source_with_resolver_and_mir_options(
                "u8_c11_bad.c",
                bad,
                Emit::Mir,
                &mut resolver,
                dialect,
                super::MirOptions::default(),
            )
            .unwrap();
            assert!(
                out_bad.had_errors,
                "expected {dialect:?} `u8\"hi\" - (const unsigned char *)` to fail incompatible pointer subtraction"
            );
        }
    }

    #[test]
    fn review_batch6_round2_hoisted_inline_tag_sizeof_typedef_and_member_rejected() {
        let mut resolver = MapIncludeResolver::default();
        for (dialect, bad) in [
            // SizeofExpr / AlignofExpr
            (
                Dialect::C11,
                "int f(void) { struct S *p = 0; return (int)sizeof(*p) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C23,
                "int f(void) { struct S *p = 0; return (int)alignof(*p) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { struct S (*ap)[2] = 0; return (int)sizeof(*ap) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { extern struct S s; return (int)sizeof(s) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { enum E *p = 0; return (int)sizeof(*p) + (int)sizeof(enum E { A = 1 }); }",
            ),
            // typedef aliases in SizeofType / AlignofType
            (
                Dialect::C11,
                "int f(void) { typedef struct S SAlias; return (int)sizeof(SAlias) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { typedef struct S SAlias; return (int)_Alignof(SAlias) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C23,
                "int f(void) { typedef struct S SAlias; typedef SAlias SAlias2; return (int)alignof(SAlias2) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { typedef struct S SAlias; return (int)sizeof(SAlias[2]) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { typedef struct S SAlias; return (int)sizeof(_Atomic(SAlias)) + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { typedef enum E EAlias; return (int)sizeof(EAlias) + (int)sizeof(enum E { A = 1 }); }",
            ),
            // Member access (`->` and `.`) in parameter scope, block scope, via typedef, and via nested struct field
            (
                Dialect::C11,
                "int f(struct S *p) { return p->x + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { struct S *p = 0; return p->x + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { struct S *p = 0; return (*p).x + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { typedef struct S *SP; SP p = 0; return p->x + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { struct S *dummy = 0; (void)dummy; struct Holder { struct S *p; } h = { 0 }; return h.p->x + (int)sizeof(struct S { int x; }); }",
            ),
            (
                Dialect::C11,
                "int f(void) { union U *p = 0; return p->x + (int)sizeof(union U { int x; }); }",
            ),
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r2_bad_a.c",
                    bad,
                    emit,
                    &mut resolver,
                    dialect,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-2 expected {emit:?} ({dialect:?}) error for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn review_batch6_round2_hoisted_inline_tag_ptr_arith_compound_lit_and_nesting_rejected() {
        let mut resolver = MapIncludeResolver::default();
        for bad in [
            // Pointer arithmetic, subscripting, increment/decrement, compound assignment
            "int f(void) { struct S *p = 0; return ((p + 1) != p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return ((1 + p) != p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return ((p - 1) != p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return (int)(p - p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return (&p[0] == p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return 0[p].x + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return ((++p) != p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return ((p++) != p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S *p = 0; return ((p += 1) != p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S (*ap)[2] = 0; return ((ap + 1) != ap) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { enum E *p = 0; return ((p + 1) != p) + (int)sizeof(enum E { A = 1 }); }",
            // Compound literals (direct, typedef alias, discarded without member access)
            "int f(void) { struct S; return ((struct S){ 1 }).x + (int)sizeof(struct S { int x; }); }",
            "int f(void) { typedef struct S SAlias; return ((SAlias){ 1 }).x + (int)sizeof(struct S { int x; }); }",
            "int f(void) { struct S; return ((void)(struct S){ 1 }, (int)sizeof(struct S { int x; })); }",
            "int f(void) { return ((struct S){ 1 }).x + (int)sizeof(struct S { int x; }); }",
            // Variable initializers, for-loop header, nested record/enum completions, and param+ret
            "int f(void) { struct S *p = 0; int x = (int)sizeof(*p) + (int)sizeof(struct S { int x; }); return x; }",
            "int f(void) { for (struct S *p = 0; p->x; (void)sizeof(struct S { int x; })) {} return 0; }",
            "int f(void) { struct S *p = 0; struct Outer { int a[sizeof(*p)]; struct S { int x; } s; }; return 0; }",
            "int f(void) { struct S *p = 0; enum E { A = sizeof(*p), B = sizeof(struct S { int x; }) }; return A + B; }",
            "int f(void) { struct S *p = 0; return p->x + (int)sizeof(struct Outer { struct S { int x; } s; }); }",
            "struct S; int (*f(int a[sizeof(struct S)]))[sizeof(struct S { int x; })];",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r2_bad_b.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C11,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-2 expected {emit:?} error for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn review_batch6_round2_hoisted_inline_tag_valid_order_accepted() {
        let mut resolver = MapIncludeResolver::default();
        for ok in [
            "int f(void) { struct S *p = 0; return (int)sizeof(struct S { int x; }) + (int)sizeof(*p); }",
            "int f(struct S *p) { return (int)sizeof(struct S { int x; }) + p->x; }",
            "int f(void) { struct S *p = 0; return (int)sizeof(struct S { int x; }) + ((p + 1) != p); }",
            "int f(void) { struct S; return (int)sizeof(struct S { int x; }) + ((struct S){ 1 }).x; }",
            "int f(void) { typedef struct S SAlias; return (int)sizeof(struct S { int x; }) + (int)sizeof(SAlias); }",
            "int f(void) { struct S *p = 0; return (&*p == p) + (p == 0) + (p < p) + (int)sizeof(p) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { typedef struct S *SP; return (int)sizeof(SP) + (int)sizeof(struct S { int x; }); }",
            "struct S { int a; }; typedef struct S OuterS; int f(void) { struct S *op = 0; { struct S; return (int)sizeof(*op) + (int)sizeof(OuterS) + (int)sizeof(struct S { int b; }); } }",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r2_ok.c",
                    ok,
                    emit,
                    &mut resolver,
                    Dialect::C11,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    !out.had_errors,
                    "R-2 expected {emit:?} success for `{ok}`, got diagnostics:\n{}",
                    out.diagnostics
                );
            }
        }
    }

    #[test]
    fn review_batch6_round3_invalid_layout_and_hoisted_tags() {
        let mut resolver = MapIncludeResolver::default();

        // R-7: Invalid `MirOptions::layout` must return `Err(Error::Mir(Verify(_)))` before
        // `effective_data_model()` or `resolve_with_layout()` runs, for both Emit::Mir and Emit::Hir.
        let bad_layout = stratum_mir::DataLayout {
            endian: stratum_mir::Endian::Little,
            pointer_bytes: 0,
            pointer_align: 0,
            max_int_align: 0,
            f128_align: 0,
        };
        let bad_mir_opts = super::MirOptions {
            layout: Some(bad_layout),
            ..super::MirOptions::default()
        };
        for emit in [Emit::Hir, Emit::Mir] {
            let res = super::compile_source_with_resolver_and_mir_options(
                "r7.c",
                "int a[sizeof(int)]; int main(void) { return 0; }",
                emit,
                &mut resolver,
                Dialect::C11,
                bad_mir_opts,
            );
            assert!(
                matches!(res, Err(Error::Mir(stratum_mir::Error::Verify(_)))),
                "R-7 expected Err(Mir(Verify(_))) for {emit:?}, got {res:?}"
            );
        }

        // R-4, R-5, R-6: Driver end-to-end checks for inline tag completions.
        for bad in [
            "int f(void) { return (int)(enum E)sizeof(enum E { A = 1 }); }",
            "int f(void) { return ((struct S){ .x = (int)sizeof(struct S { int x; }) }).x; }",
            "int f(void) { return ((struct S[]){ { .x = (int)sizeof(struct S { int x; }) } })[0].x; }",
            "int f(void) { struct S s = { .x = (int)sizeof(struct S { int x; }) }; return s.x; }",
            "struct S s = { .x = (int)sizeof(struct S { int x; }) };",
            "int f(void) { struct S *p = 0; return (*p, 1) + (int)sizeof(struct S { int x; }); }",
            "int f(void) { for (enum E *p = 0; *p; (void)sizeof(enum E { A = 1 })) {} return 0; }",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r456_bad.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C11,
                    super::MirOptions::default(),
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-4/R-5/R-6 expected {emit:?} error for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }
    }

    #[test]
    fn review_batch8_round3_r1_r3_r4_driver_regressions() {
        let mut resolver = MapIncludeResolver::default();

        // R-1: 260-element static/`constexpr` aggregate initializers with negated float
        // expressions and `sizeof` expressions must compile cleanly under both `--emit hir` and
        // `--emit mir` (including layout-free `--emit mir` for target-independent float arrays).
        let float_elems = vec!["-(1.0 / 3.0)"; 260].join(", ");
        let size_elems = vec!["(int)sizeof(int) + 1"; 260].join(", ");
        let r1_float_static = format!(
            "static double lut[260] = {{ {float_elems} }};\n\
             int main(void) {{ return lut[0] < 0.0; }}\n"
        );
        let r1_size_static = format!(
            "static int sizes[260] = {{ {size_elems} }};\n\
             int main(void) {{ return sizes[0]; }}\n"
        );
        let r1_constexpr = format!(
            "constexpr double clut[260] = {{ {float_elems} }};\n\
             int main(void) {{ return clut[0] < 0.0; }}\n"
        );
        let lp64_mir = super::MirOptions {
            layout: Some(stratum_mir::DataLayout::lp64()),
            ..super::MirOptions::default()
        };
        let no_layout_mir = super::MirOptions::default();
        for (src, dialect, test_no_layout_mir) in [
            (&r1_float_static, Dialect::C11, true),
            (&r1_size_static, Dialect::C11, false),
            (&r1_constexpr, Dialect::C23, true),
        ] {
            let mut configs = vec![(Emit::Hir, no_layout_mir), (Emit::Mir, lp64_mir)];
            if test_no_layout_mir {
                configs.push((Emit::Mir, no_layout_mir));
            }
            for (emit, mir_opts) in configs {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r1_ok.c",
                    src,
                    emit,
                    &mut resolver,
                    dialect,
                    mir_opts,
                )
                .unwrap();
                assert!(
                    !out.had_errors,
                    "R-1 expected {emit:?} ({dialect:?}, layout={:?}) success, got diagnostics:\n{}",
                    mir_opts.layout, out.diagnostics
                );
            }
        }

        // R-3 & R-4: Invalid hoisted incomplete array elements and function-definition parameters
        // must fail under both `--emit hir` and `--emit mir`.
        for bad in [
            "typedef struct S A[sizeof(struct S { int x; })];",
            "struct S (*p)[sizeof(struct S { int x; })] = 0;",
            "struct Outer { struct S (*p)[1]; struct S { int x; } s; };",
            "int f(void) { return (int)sizeof(struct S (*)[1]) + (int)sizeof(struct S { int x; }); }",
            "void f(struct S a[sizeof(struct S { int x; })]) { (void)a; }",
            "int f(struct S a, struct S { int x; } *b) { return a.x + b->x; }",
            "int f(struct S a, int b[sizeof(struct S { int x; })]) { return a.x + b[0]; }",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r34_bad.c",
                    bad,
                    emit,
                    &mut resolver,
                    Dialect::C11,
                    lp64_mir,
                )
                .unwrap();
                assert!(
                    out.had_errors,
                    "R-3/R-4 expected {emit:?} error for `{bad}`, got ok:\n{}",
                    out.output
                );
            }
        }

        // Positive controls: arrays of pointers, non-definition prototypes, and pointer parameters
        // remain accepted under both `--emit hir` and `--emit mir`.
        for ok in [
            "struct S *a[sizeof(struct S { int x; })];",
            "int f(struct S a, struct S { int x; } *b);",
            "int f(struct S *a, struct S { int x; } *b) { return a->x + b->x; }",
        ] {
            for emit in [Emit::Hir, Emit::Mir] {
                let out = super::compile_source_with_resolver_and_mir_options(
                    "r34_ok.c",
                    ok,
                    emit,
                    &mut resolver,
                    Dialect::C11,
                    lp64_mir,
                )
                .unwrap();
                assert!(
                    !out.had_errors,
                    "R-3/R-4 expected {emit:?} success for `{ok}`, got diagnostics:\n{}",
                    out.diagnostics
                );
            }
        }
    }

    #[test]
    fn review_batch8_round4_r7_pointer_width_and_data_model_consistency() {
        use stratum_c_bridge::CDataModel;
        use stratum_mir::{DataLayout, OptLevel};

        let mut resolver = MapIncludeResolver::new();

        // 1. 1-byte pointer DataLayout derives an 8-bit pointer CDataModel so `_Generic(sizeof(...))`
        // selects `unsigned char` consistently across `Emit::Hir` and `Emit::Mir`.
        let dl1 = DataLayout {
            pointer_bytes: 1,
            pointer_align: 1,
            ..DataLayout::avr16()
        };
        assert!(dl1.is_valid());
        let mir1 = super::MirOptions {
            opt_level: OptLevel::O0,
            layout: Some(dl1),
            data_model: None,
            target: None,
        };
        assert_eq!(
            mir1.effective_data_model().ptr_width,
            stratum_hir::IntWidth::W8
        );

        let src =
            "int main(void) { return _Generic(sizeof(int), unsigned char: 1, unsigned int: 2); }";
        let hir_out = super::compile_source_with_resolver_and_mir_options(
            "r7_ptr1.c",
            src,
            Emit::Hir,
            &mut resolver,
            Dialect::C11,
            mir1,
        )
        .unwrap();
        assert!(
            !hir_out.had_errors,
            "R-7 Emit::Hir with pointer_bytes=1 failed:\n{}",
            hir_out.diagnostics
        );
        assert!(
            hir_out.output.contains("generic-selection selected 0"),
            "R-7 Emit::Hir expected branch 0 (`unsigned char`), got:\n{}",
            hir_out.output
        );

        let mir_out = super::compile_source_with_resolver_and_mir_options(
            "r7_ptr1.c",
            src,
            Emit::Mir,
            &mut resolver,
            Dialect::C11,
            mir1,
        )
        .unwrap();
        assert!(
            !mir_out.had_errors,
            "R-7 Emit::Mir with pointer_bytes=1 failed:\n{}",
            mir_out.diagnostics
        );
        assert!(
            mir_out.output.contains("const i16 1"),
            "R-7 Emit::Mir expected selected result `1`, got:\n{}",
            mir_out.output
        );

        // 2. Mismatched explicit `(DataLayout, CDataModel)` pointer widths must be rejected with
        // `Error::Mir(stratum_mir::Error::Verify(_))`.
        let mismatched = super::MirOptions {
            opt_level: OptLevel::O0,
            layout: Some(DataLayout::ilp32()),
            data_model: Some(CDataModel::lp64()),
            target: None,
        };
        let err = super::compile_source_with_resolver_and_mir_options(
            "r7_mismatch.c",
            "int main(void) { return 0; }",
            Emit::Mir,
            &mut resolver,
            Dialect::C11,
            mismatched,
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::Mir(stratum_mir::Error::Verify(_))),
            "R-7 expected Error::Mir(Verify) for mismatched layout/data_model pointer widths, got {err:?}"
        );
    }

    #[test]
    fn target_layout_consistency_across_mir_and_data_model() {
        use super::LirTarget;
        use stratum_c_bridge::CDataModel;
        use stratum_mir::OptLevel;

        let mut resolver = MapIncludeResolver::default();

        // `--emit=mir --target=<T>` (without `--layout`) attaches `T.data_layout()` to HIR/MIR
        // so CDataModel and MIR DataLayout agree (e.g., AVR 16-bit and i686 32-bit), while
        // `--emit=mir` with neither `--layout` nor `--target` stays layout-free.
        let ptr_sz_src = "int main(void) { return (int)sizeof(void *); }";
        let mir_avr = super::compile_source_with_resolver_and_mir_options(
            "r7_avr.c",
            ptr_sz_src,
            Emit::Mir,
            &mut resolver,
            Dialect::C11,
            super::MirOptions {
                opt_level: OptLevel::O2,
                layout: None,
                data_model: None,
                target: Some(LirTarget::AvrElf),
            },
        )
        .unwrap();
        assert!(!mir_avr.had_errors, "AVR mir: {}", mir_avr.diagnostics);
        assert!(
            mir_avr.output.contains("layout little ptr=2/"),
            "expected AVR 16-bit layout in MIR, got:\n{}",
            mir_avr.output
        );
        assert!(
            mir_avr.output.contains("const i16 2"),
            "expected sizeof(void *) == 2 (i16) on AVR, got:\n{}",
            mir_avr.output
        );

        let mir_i686 = super::compile_source_with_resolver_and_mir_options(
            "r7_i686.c",
            ptr_sz_src,
            Emit::Mir,
            &mut resolver,
            Dialect::C11,
            super::MirOptions {
                opt_level: OptLevel::O2,
                layout: None,
                data_model: None,
                target: Some(LirTarget::X86Linux),
            },
        )
        .unwrap();
        assert!(!mir_i686.had_errors, "i686 mir: {}", mir_i686.diagnostics);
        assert!(
            mir_i686.output.contains("layout little ptr=4/"),
            "expected i686 32-bit layout in MIR, got:\n{}",
            mir_i686.output
        );
        assert!(
            mir_i686.output.contains("const i32 4"),
            "expected sizeof(void *) == 4 (i32) on i686, got:\n{}",
            mir_i686.output
        );

        let mir_free = super::compile_source_with_resolver_and_mir_options(
            "r7_free.c",
            "int main(void) { return 7; }",
            Emit::Mir,
            &mut resolver,
            Dialect::C11,
            super::MirOptions::default(),
        )
        .unwrap();
        assert!(!mir_free.had_errors);
        assert!(
            !mir_free.output.contains("layout "),
            "layout-free Emit::Mir must omit module DataLayout, got:\n{}",
            mir_free.output
        );

        // 4. Mismatched explicit `data_model` against a target-derived layout (explicit target
        // under Emit::Mir / Emit::Lir, or implicit default target under Emit::Lir) must be rejected.
        for (emit, target) in [
            (Emit::Mir, Some(LirTarget::X86_64SysV)),
            (Emit::Lir, Some(LirTarget::X86_64SysV)),
            (Emit::Lir, None),
        ] {
            let err = super::compile_source_with_resolver_and_mir_options(
                "r7_target_mismatch.c",
                "int main(void) { return 0; }",
                emit,
                &mut resolver,
                Dialect::C11,
                super::MirOptions {
                    opt_level: OptLevel::O0,
                    layout: None,
                    data_model: Some(CDataModel::ilp32()),
                    target,
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, Error::Mir(stratum_mir::Error::Verify(_))),
                "expected Verify error for ({emit:?}, target={target:?}, ilp32), got {err:?}"
            );
        }
    }
}
