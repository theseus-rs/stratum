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
use std::path::PathBuf;
#[cfg(feature = "std")]
use std::{eprint, eprintln, print};

use stratum_arena::Interner;
use stratum_c_lexer::{Dialect, Keyword, Punctuator, Token, TokenKind};
use stratum_c_parser::{finalize_with_dialect, parse_with_dialect};
#[cfg(feature = "std")]
use stratum_c_preprocessor::FsIncludeResolver;
use stratum_c_preprocessor::{IncludeResolver, preprocess};
use stratum_diagnostics::{Diagnostic, Severity, SourceMap};

mod error;
mod render;

pub use error::{Error, Result};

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
}

impl Emit {
    #[cfg(feature = "std")]
    fn from_str(value: &str) -> core::result::Result<Self, String> {
        match value {
            "pptokens" => Ok(Self::PpTokens),
            "tokens" => Ok(Self::Tokens),
            "ast" => Ok(Self::Ast),
            "hir" => Ok(Self::Hir),
            other => Err(format!(
                "unknown --emit stage `{other}` (expected pptokens, tokens, ast, or hir)"
            )),
        }
    }
}

/// Parsed command-line options.
#[cfg(feature = "std")]
#[derive(Debug, Clone)]
pub struct Options {
    /// The input C source file.
    pub input: PathBuf,
    /// The stage to print.
    pub emit: Emit,
    /// Additional `#include` search directories (from `-I`).
    pub include_dirs: Vec<PathBuf>,
    /// The ISO C dialect to enforce.
    pub dialect: Dialect,
}

/// Parses command-line arguments (excluding the program name).
///
/// # Errors
///
/// Returns a human-readable message if the arguments are malformed or `--help` is requested.
#[cfg(feature = "std")]
pub fn parse_args(args: &[String]) -> core::result::Result<Options, String> {
    let mut emit = Emit::Hir;
    let mut include_dirs = Vec::new();
    let mut dialect = Dialect::DEFAULT;
    let mut input: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--help" | "-h" => return Err(usage()),
            "--emit" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--emit requires an argument".to_string())?;
                emit = Emit::from_str(value)?;
            }
            "-I" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "-I requires a directory argument".to_string())?;
                include_dirs.push(PathBuf::from(value));
            }
            "--std" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--std requires an argument".to_string())?;
                dialect = value.parse().map_err(|()| bad_std(value))?;
            }
            other if let Some(value) = other.strip_prefix("--emit=") => {
                emit = Emit::from_str(value)?;
            }
            other if let Some(value) = other.strip_prefix("--std=") => {
                dialect = value.parse().map_err(|()| bad_std(value))?;
            }
            other if let Some(value) = other.strip_prefix("-I") => {
                include_dirs.push(PathBuf::from(value));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option `{other}`"));
            }
            other => {
                if input.replace(PathBuf::from(other)).is_some() {
                    return Err("only one input file is supported".to_string());
                }
            }
        }
    }
    let input = input.ok_or_else(|| format!("no input file given\n\n{}", usage()))?;
    Ok(Options {
        input,
        emit,
        include_dirs,
        dialect,
    })
}

#[cfg(feature = "std")]
fn bad_std(value: &str) -> String {
    format!("unknown --std `{value}` (expected c89, c99, c11, c17, or c23)")
}

/// Returns the usage string.
#[must_use]
#[cfg(feature = "std")]
pub fn usage() -> String {
    "usage: stratum-c [--version | --license | --third-party-notices] [--std c89|c99|c11|c17|c23] [--emit pptokens|tokens|ast|hir] [-I <dir>]... <file.c>".to_string()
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
    /// The rendered stage output.
    pub output: String,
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
    let mut resolver = FsIncludeResolver::new(include_dirs.to_vec());
    compile_source_with_resolver_and_dialect(name, source, emit, &mut resolver, dialect)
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

    let lowered = stratum_c_bridge::lower(&parsed.ast)?;
    diagnostics.extend(lowered.diagnostics);
    let output = if has_errors(&diagnostics, preprocessor_had_errors) {
        String::new()
    } else {
        lowered.hir.dump_root()
    };
    Ok(finish(
        output,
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
    let diagnostic_had_errors = has_errors(diagnostics, preprocessor_had_errors);
    let rendered: String = diagnostics.iter().map(|d| d.render(source_map)).collect();
    CompileOutput {
        output,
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
            TokenKind::Integer { value, unsigned } => {
                format!("int {value}{}", if unsigned { "u" } else { "" })
            }
            TokenKind::Float(sym) => format!("float {}", interner.resolve(sym)?),
            TokenKind::Char(value) => format!("char {value}"),
            TokenKind::String(sym) => format!("string {:?}", interner.resolve(sym)?),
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
    emit_run_result(compile_source_with_dialect(
        &name,
        &source,
        options.emit,
        &options.include_dirs,
        options.dialect,
    ))
}

#[cfg(feature = "std")]
#[expect(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "CLI driver writes output to stdout and diagnostics to stderr"
)]
fn emit_run_result(result: Result<CompileOutput>) -> i32 {
    let result = match result {
        Ok(result) => result,
        Err(err) => {
            eprintln!("error: {err}");
            return 2;
        }
    };
    print!("{}", result.output);
    if !result.diagnostics.is_empty() {
        eprint!("{}", result.diagnostics);
    }
    i32::from(result.had_errors)
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::{
        CompileOutput, Emit, Error, Options, compile_source, compile_source_with_dialect,
        compile_source_with_resolver, emit_run_result, parse_args, render_tokens, run,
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
    }

    #[test]
    fn parse_args_reports_malformed_arguments() {
        let cases: &[&[&str]] = &[
            &["--help"],
            &["--emit"],
            &["--emit", "bad"],
            &["--emit=bad"],
            &["--std"],
            &["--std", "bad"],
            &["--std=bad"],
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
        for emit in [Emit::PpTokens, Emit::Tokens, Emit::Ast, Emit::Hir] {
            let output = compile_source("t.c", "int x = 1;\n", emit, &[]).unwrap();
            assert_ne!(output.output, "");
            assert!(!output.had_errors);
        }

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
                },
                span,
            },
            Token {
                kind: TokenKind::Float(float),
                span,
            },
            Token {
                kind: TokenKind::Char(65),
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
            emit: Emit::Hir,
            include_dirs: Vec::new(),
            dialect: Dialect::DEFAULT,
        };
        assert_eq!(run(&options), 2);
    }

    #[test]
    fn emit_run_result_maps_diagnostics_and_errors_to_exit_codes() {
        let result = CompileOutput {
            output: String::new(),
            diagnostics: "diagnostic\n".to_string(),
            had_errors: true,
        };
        assert_eq!(emit_run_result(Ok(result)), 1);

        let err = Error::from(stratum_arena::Error::ArenaFull);
        assert_eq!(emit_run_result(Err(err)), 2);
    }
}
