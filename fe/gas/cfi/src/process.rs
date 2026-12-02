//! The CFI / debug-line directive processor.
//!
//! [`process`] and [`process_with_syntax`] tokenize GAS source with [`stratum_gas_lexer`],
//! group it into statements, and walk each CFI (`.cfi_*`) and debug-line (`.file` / `.loc`)
//! directive into a [`DebugModel`]. Target adapters supply named register lookup through
//! [`process_with_syntax_and_registers`], while composed frontends can reuse an existing token
//! stream via [`process_tokens`], [`process_tokens_with_registers`], or
//! [`process_tokens_with_resolvers`]. Lines that are neither CFI nor debug directives are
//! ignored: extracting the debug model is this crate's only job.

use crate::alloc_prelude::*;
use crate::cfi::{
    CfiEscapeItem, CfiEscapeKind, CfiInstruction, CfiOp, Fde, Lsda, Personality, Register,
};
use crate::error::{Error, ErrorKind, Result};
use crate::line::{FileEntry, LocEntry, LocOptions, LocView, MarkLabelsEntry};
use crate::model::{CfiSections, DebugModel, GnuAttribute, Stab, StabKind};
use stratum_diagnostics::{FileId, Span};
use stratum_gas_expr::{EvalWarning, Expr as GasExpr, eval_with_warnings, parse_one};
use stratum_gas_lexer::{Syntax, Token, TokenKind, decode_string, lex};

/// Processes GAS `source`, extracting its CFI and debug-line directives into a [`DebugModel`].
///
/// The source is tokenized with [`Syntax::gnu_default`]. Recognized CFI and line directives are
/// collected; all other lines are ignored. Register and offset operands are evaluated as numeric
/// constants; use [`process_with_syntax_and_registers`] when the target also accepts named
/// register operands.
///
/// # Errors
///
/// Returns the first [`Error`] encountered: a tokenization failure, a malformed operand, or a
/// structural violation such as a CFI directive outside a `.cfi_startproc` / `.cfi_endproc` pair,
/// a nested or unterminated proc, or a `.cfi_restore_state` without a matching
/// `.cfi_remember_state`.
pub fn process(source: &str) -> Result<DebugModel> {
    process_with_syntax(source, Syntax::gnu_default())
}

/// Processes GAS `source` using the caller's target-specific lexical policy.
///
/// This is the integration entry point used by the composed assembler so CFI extraction sees
/// exactly the same statement boundaries and comment characters as directive assembly.
///
/// # Errors
///
/// Returns the same structural, lexical, and operand errors as [`process`].
pub fn process_with_syntax(source: &str, syntax: Syntax) -> Result<DebugModel> {
    process_with_syntax_and_registers(source, syntax, |_name| None)
}

/// Processes GAS `source` with target-specific named DWARF register resolution.
///
/// `resolve_register` receives the complete register spelling, including a leading `%` or `$`
/// when present. Numeric register operands continue to use the ordinary expression evaluator.
///
/// # Errors
///
/// Returns the same structural, lexical, and operand errors as [`process`]. An unrecognized named
/// register is diagnosed through the ordinary expression-error path.
pub fn process_with_syntax_and_registers(
    source: &str,
    syntax: Syntax,
    resolve_register: impl Fn(&str) -> Option<Register>,
) -> Result<DebugModel> {
    let tokens = lex_source(source, syntax)?;
    process_tokens_with_registers(source, &tokens, resolve_register)
}

fn lex_source(source: &str, syntax: Syntax) -> Result<Vec<Token>> {
    let file = FileId::from_raw(0);
    lex(source, file, syntax).map_err(|err| Error::new(ErrorKind::Lex, err.span))
}

/// Processes an already-tokenized GAS source stream.
///
/// Tokens must have been produced from `source` and should share one [`FileId`]. This avoids a
/// second whole-source token allocation when CFI extraction is composed with directive assembly.
/// The token stream may omit [`TokenKind::Eof`]; statement boundaries already present in the
/// slice are sufficient.
///
/// # Errors
///
/// Returns the same structural and operand errors as [`process`]. Lexing errors are the caller's
/// responsibility because this function does not inspect source outside the supplied spans.
pub fn process_tokens(source: &str, tokens: &[Token]) -> Result<DebugModel> {
    process_tokens_with_registers(source, tokens, |_name| None)
}

/// Processes an already-tokenized GAS source stream with target-specific DWARF register lookup.
///
/// This is the allocation-preserving counterpart to [`process_with_syntax_and_registers`]. The
/// source and tokens must correspond, and all tokens should use the same [`FileId`].
///
/// # Errors
///
/// Returns the same structural and operand errors as [`process_tokens`]. An unrecognized named
/// register is diagnosed through the ordinary expression-error path.
pub fn process_tokens_with_registers(
    source: &str,
    tokens: &[Token],
    resolve_register: impl Fn(&str) -> Option<Register>,
) -> Result<DebugModel> {
    process_tokens_with_resolvers(source, tokens, resolve_register, |_, _| None)
}

/// Processes tokens with source-position-aware absolute symbol and register lookup.
///
/// # Errors
/// Returns the same structural and operand errors as [`process_tokens`].
pub fn process_tokens_with_resolvers(
    source: &str,
    tokens: &[Token],
    resolve_register: impl Fn(&str) -> Option<Register>,
    resolve_symbol: impl Fn(&str, Span) -> Option<i128>,
) -> Result<DebugModel> {
    let file = tokens
        .first()
        .map_or(FileId::from_raw(0), |token| token.span.file());
    let mut processor = Processor::new(source, file, &resolve_register, &resolve_symbol);
    for statement in split_statements(tokens) {
        processor.statement(statement)?;
    }
    processor.finish()
}

/// The in-progress CFI program for one function.
#[derive(Debug)]
struct FdeBuilder {
    simple: bool,
    start_span: Span,
    instructions: Vec<CfiInstruction>,
    advance: u32,
    remember_depth: u32,
}

impl FdeBuilder {
    fn new(simple: bool, start_span: Span) -> Self {
        Self {
            simple,
            start_span,
            instructions: Vec::new(),
            advance: 0,
            remember_depth: 0,
        }
    }

    fn push(&mut self, op: CfiOp, span: Span) {
        self.instructions.push(CfiInstruction {
            advance: self.advance,
            op,
            span,
        });
        self.advance = self.advance.saturating_add(1);
    }

    fn finish(self, end_span: Span) -> Fde {
        Fde {
            simple: self.simple,
            start_span: self.start_span,
            end_span,
            instructions: self.instructions,
        }
    }
}

/// The mutable state of the processor over a single translation unit.
struct Processor<'source, 'resolver> {
    source: &'source str,
    file: FileId,
    resolve_register: &'resolver dyn Fn(&str) -> Option<Register>,
    resolve_symbol: &'resolver dyn Fn(&str, Span) -> Option<i128>,
    model: DebugModel,
    open: Option<FdeBuilder>,
}

impl<'source, 'resolver> Processor<'source, 'resolver> {
    fn new(
        source: &'source str,
        file: FileId,
        resolve_register: &'resolver dyn Fn(&str) -> Option<Register>,
        resolve_symbol: &'resolver dyn Fn(&str, Span) -> Option<i128>,
    ) -> Self {
        Self {
            source,
            file,
            resolve_register,
            resolve_symbol,
            model: DebugModel::default(),
            open: None,
        }
    }

    fn statement(&mut self, statement: &[Token]) -> Result<()> {
        let rest = skip_labels(statement);
        let Some((first, args)) = rest.split_first() else {
            return Ok(());
        };
        if first.kind != TokenKind::Symbol {
            return Ok(());
        }
        let name = first.lexeme(self.source);
        let span = directive_span(self.file, rest, first.span);
        self.directive(name, args, span)
    }

    fn directive(&mut self, name: &str, args: &[Token], span: Span) -> Result<()> {
        if self.cfi_directive(name, args, span)? {
            return Ok(());
        }
        match name {
            ".cfi_sections" => self.cfi_sections(args, span),
            ".file" => self.file_directive(args, span),
            ".loc" => self.loc_directive(args, span),
            ".loc_mark_labels" => self.loc_mark_labels(args, span),
            ".stabs" | ".stabn" | ".stabd" => {
                self.stab(name, args);
                Ok(())
            }
            ".gnu_attribute" => self.gnu_attribute(args, span),
            _ if name.starts_with(".cfi_") => Err(Error::new(ErrorKind::UnknownCfiDirective, span)),
            _ => Ok(()),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the exhaustive CFI directive-to-model table is clearer and auditable in one match"
    )]
    fn cfi_directive(&mut self, name: &str, args: &[Token], span: Span) -> Result<bool> {
        let source = self.source;
        let file = self.file;
        let resolve_register = self.resolve_register;
        match name {
            ".cfi_startproc" => self.startproc(args, span),
            ".cfi_endproc" => {
                no_args(args, span)?;
                self.endproc(span)
            }
            ".cfi_def_cfa" => {
                let (register, offset) = reg_off(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::DefCfa { register, offset })
            }
            ".cfi_def_cfa_register" => {
                let register = one_register(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::DefCfaRegister { register })
            }
            ".cfi_def_cfa_offset" => {
                let offset = one_int(self.resolve_symbol, source, file, args, span)?;
                self.cfi(span, CfiOp::DefCfaOffset { offset })
            }
            ".cfi_adjust_cfa_offset" => {
                let delta = one_int(self.resolve_symbol, source, file, args, span)?;
                self.cfi(span, CfiOp::AdjustCfaOffset { delta })
            }
            ".cfi_offset" => {
                let (register, offset) = reg_off(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::Offset { register, offset })
            }
            ".cfi_val_offset" => {
                let (register, offset) = reg_off(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::ValOffset { register, offset })
            }
            ".cfi_rel_offset" => {
                let (register, offset) = reg_off(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::RelOffset { register, offset })
            }
            ".cfi_register" => {
                let (register, in_register) = reg_reg(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(
                    span,
                    CfiOp::RegisterIn {
                        register,
                        in_register,
                    },
                )
            }
            ".cfi_restore" => {
                let register = one_register(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::Restore { register })
            }
            ".cfi_undefined" => {
                let register = one_register(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::Undefined { register })
            }
            ".cfi_same_value" => {
                let register = one_register(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::SameValue { register })
            }
            ".cfi_remember_state" => {
                no_args(args, span)?;
                self.cfi(span, CfiOp::RememberState)
            }
            ".cfi_restore_state" => {
                no_args(args, span)?;
                self.cfi(span, CfiOp::RestoreState)
            }
            ".cfi_return_column" => {
                let register = one_register(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, CfiOp::ReturnColumn { register })
            }
            ".cfi_signal_frame" => {
                no_args(args, span)?;
                self.cfi(span, CfiOp::SignalFrame)
            }
            ".cfi_personality" => {
                let (encoding, expr) =
                    encoding_and_expr(self.resolve_symbol, source, file, args, span)?;
                self.cfi(span, CfiOp::Personality(Personality { encoding, expr }))
            }
            ".cfi_lsda" => {
                let (encoding, expr) =
                    encoding_and_expr(self.resolve_symbol, source, file, args, span)?;
                self.cfi(span, CfiOp::Lsda(Lsda { encoding, expr }))
            }
            ".cfi_escape" => {
                let escape = escape_op(self.resolve_symbol, source, file, args, span)?;
                self.cfi(span, escape)
            }
            ".cfi_val_encoded_addr" => {
                let op = val_encoded_addr_op(
                    self.resolve_symbol,
                    source,
                    file,
                    args,
                    span,
                    resolve_register,
                )?;
                self.cfi(span, op)
            }
            ".cfi_window_save" => {
                no_args(args, span)?;
                self.cfi(span, CfiOp::WindowSave)
            }
            ".cfi_personality_id" => {
                let id = one_int(self.resolve_symbol, source, file, args, span)?;
                self.cfi(span, CfiOp::PersonalityId { id })
            }
            ".cfi_fde_data" => {
                let opcodes = raw_operands(source, args);
                self.cfi(span, CfiOp::FdeData { opcodes })
            }
            ".cfi_inline_lsda" => {
                let align = optional_one_int(self.resolve_symbol, source, file, args, span)?;
                self.cfi(span, CfiOp::InlineLsda { align })
            }
            _ => return Ok(false),
        }?;
        Ok(true)
    }

    fn cfi(&mut self, span: Span, op: CfiOp) -> Result<()> {
        match self.open.as_mut() {
            None => Err(Error::new(ErrorKind::CfiOutsideProc, span)),
            Some(builder) => {
                match op {
                    CfiOp::RememberState => {
                        builder.remember_depth = builder.remember_depth.saturating_add(1);
                    }
                    CfiOp::RestoreState if builder.remember_depth == 0 => {
                        return Err(Error::new(ErrorKind::RestoreStateWithoutRemember, span));
                    }
                    CfiOp::RestoreState => {
                        builder.remember_depth = builder.remember_depth.saturating_sub(1);
                    }
                    _ => {}
                }
                builder.push(op, span);
                Ok(())
            }
        }
    }

    fn startproc(&mut self, args: &[Token], span: Span) -> Result<()> {
        if self.open.is_some() {
            return Err(Error::new(ErrorKind::NestedStartproc, span));
        }
        let simple = match args {
            [] => false,
            [token] if token.kind == TokenKind::Symbol && token.lexeme(self.source) == "simple" => {
                true
            }
            _ => return Err(Error::new(ErrorKind::InvalidArgument, span)),
        };
        self.open = Some(FdeBuilder::new(simple, span));
        Ok(())
    }

    fn endproc(&mut self, span: Span) -> Result<()> {
        match self.open.take() {
            None => Err(Error::new(ErrorKind::EndprocWithoutStartproc, span)),
            Some(builder) => {
                self.model.fdes.push(builder.finish(span));
                Ok(())
            }
        }
    }

    fn cfi_sections(&mut self, args: &[Token], span: Span) -> Result<()> {
        let sections = comma_separated_symbols(self.source, args, span)?;
        self.model.cfi_sections = Some(CfiSections { sections });
        Ok(())
    }

    fn file_directive(&mut self, args: &[Token], span: Span) -> Result<()> {
        let entry = parse_file(self.resolve_symbol, self.source, self.file, args, span)?;
        self.model.lines.files.push(entry);
        Ok(())
    }

    fn loc_directive(&mut self, args: &[Token], span: Span) -> Result<()> {
        let entry = parse_loc(self.resolve_symbol, self.source, self.file, args, span)?;
        self.model.lines.locations.push(entry);
        Ok(())
    }

    fn loc_mark_labels(&mut self, args: &[Token], span: Span) -> Result<()> {
        let value = one_int(self.resolve_symbol, self.source, self.file, args, span)?;
        let enabled = to_flag(value, span)?;
        self.model
            .lines
            .mark_label_events
            .push(MarkLabelsEntry { enabled, span });
        self.model.lines.mark_labels = Some(enabled);
        Ok(())
    }

    fn stab(&mut self, name: &str, args: &[Token]) {
        let kind = match name {
            ".stabs" => StabKind::Stabs,
            ".stabn" => StabKind::Stabn,
            _ => StabKind::Stabd,
        };
        let operands = raw_text(self.source, args);
        self.model.stabs.push(Stab { kind, operands });
    }

    fn gnu_attribute(&mut self, args: &[Token], span: Span) -> Result<()> {
        let (tag, tag_name, rest) =
            next_attribute_tag(self.resolve_symbol, self.source, self.file, args, span)?;
        let rest = expect_comma(rest, span)?;
        let value = parse_attribute_value(self.resolve_symbol, self.source, self.file, rest, span)?;
        self.model.gnu_attributes.push(GnuAttribute {
            tag,
            value: value.value,
            tag_name,
            value_string: value.string,
            value_symbol: value.symbol,
        });
        Ok(())
    }

    fn finish(self) -> Result<DebugModel> {
        if let Some(builder) = &self.open {
            return Err(Error::new(ErrorKind::UnterminatedProc, builder.start_span));
        }
        Ok(self.model)
    }
}

// --- operand helpers -------------------------------------------------------

fn parse_expr(
    source: &str,
    file: FileId,
    tokens: &[Token],
    span: Span,
) -> Result<(Span, GasExpr, usize)> {
    let (Some(first), Some(last)) = (tokens.first(), tokens.last()) else {
        return Err(Error::new(ErrorKind::MissingArgument, span));
    };
    let token_span = Span::new(file, first.span.start(), last.span.end());
    let (expr, consumed) = parse_one(tokens, source, file)
        .map_err(|_err| Error::new(ErrorKind::InvalidExpression, token_span))?;
    Ok((token_span, expr, consumed))
}

fn eval_const(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    expr: &GasExpr,
    span: Span,
) -> Result<i128> {
    let resolve = |name: &str| resolve_symbol(name, span);
    let mut warning = None;
    let evaluated = eval_with_warnings(expr, &resolve, &mut |kind| {
        warning.get_or_insert(kind);
    });
    if let Some(warning) = warning {
        let kind = match warning {
            EvalWarning::DivideByZero => ErrorKind::DivideByZero,
            EvalWarning::RemainderByZero => ErrorKind::RemainderByZero,
            _ => ErrorKind::InvalidValue,
        };
        return Err(Error::new(kind, span));
    }
    evaluated.ok_or_else(|| Error::new(ErrorKind::NonConstant, span))
}

fn next_int<'t>(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    tokens: &'t [Token],
    span: Span,
) -> Result<(i128, &'t [Token])> {
    let (token_span, expr, consumed) = parse_expr(source, file, tokens, span)?;
    let value = eval_const(resolve_symbol, &expr, token_span)?;
    Ok((value, tokens.get(consumed..).unwrap_or(&[])))
}

fn next_register<'t>(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    tokens: &'t [Token],
    span: Span,
    resolve_register: &dyn Fn(&str) -> Option<Register>,
) -> Result<(Register, &'t [Token])> {
    if let Some((register, rest)) = named_register(source, tokens, resolve_register) {
        return Ok((register, rest));
    }
    let (value, rest) = next_int(resolve_symbol, source, file, tokens, span)?;
    let register =
        u32::try_from(value).map_err(|_err| Error::new(ErrorKind::InvalidRegister, span))?;
    Ok((register, rest))
}

fn named_register<'t>(
    source: &str,
    tokens: &'t [Token],
    resolve_register: &dyn Fn(&str) -> Option<Register>,
) -> Option<(Register, &'t [Token])> {
    if let [name, rest @ ..] = tokens
        && name.kind == TokenKind::Symbol
    {
        return resolve_register(name.lexeme(source)).map(|register| (register, rest));
    }
    let [marker, name, rest @ ..] = tokens else {
        return None;
    };
    if !matches!(marker.kind, TokenKind::Percent | TokenKind::Dollar)
        || !matches!(name.kind, TokenKind::Symbol | TokenKind::Integer)
    {
        return None;
    }
    let spelling = source
        .get(usize::try_from(marker.span.start()).ok()?..usize::try_from(name.span.end()).ok()?)?;
    resolve_register(spelling).map(|register| (register, rest))
}

fn next_u32<'t>(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    tokens: &'t [Token],
    span: Span,
) -> Result<(u32, &'t [Token])> {
    let (value, rest) = next_int(resolve_symbol, source, file, tokens, span)?;
    let number = u32::try_from(value).map_err(|_err| Error::new(ErrorKind::InvalidValue, span))?;
    Ok((number, rest))
}

fn one_int(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
) -> Result<i128> {
    let (value, rest) = next_int(resolve_symbol, source, file, args, span)?;
    no_args(rest, span)?;
    Ok(value)
}

fn optional_one_int(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
) -> Result<Option<i128>> {
    if args.is_empty() {
        Ok(None)
    } else {
        one_int(resolve_symbol, source, file, args, span).map(Some)
    }
}

fn one_register(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
    resolve_register: &dyn Fn(&str) -> Option<Register>,
) -> Result<Register> {
    let (register, rest) =
        next_register(resolve_symbol, source, file, args, span, resolve_register)?;
    no_args(rest, span)?;
    Ok(register)
}

fn reg_off(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
    resolve_register: &dyn Fn(&str) -> Option<Register>,
) -> Result<(Register, i128)> {
    let (register, rest) =
        next_register(resolve_symbol, source, file, args, span, resolve_register)?;
    let rest = expect_comma(rest, span)?;
    let (offset, rest) = next_int(resolve_symbol, source, file, rest, span)?;
    no_args(rest, span)?;
    Ok((register, offset))
}

fn reg_reg(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
    resolve_register: &dyn Fn(&str) -> Option<Register>,
) -> Result<(Register, Register)> {
    let (first, rest) = next_register(resolve_symbol, source, file, args, span, resolve_register)?;
    let rest = expect_comma(rest, span)?;
    let (second, rest) = next_register(resolve_symbol, source, file, rest, span, resolve_register)?;
    no_args(rest, span)?;
    Ok((first, second))
}

fn no_args(args: &[Token], span: Span) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::InvalidArgument, span))
    }
}

fn encoding_and_expr(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
) -> Result<(u8, Option<String>)> {
    let (value, rest) = next_int(resolve_symbol, source, file, args, span)?;
    let encoding =
        u8::try_from(value).map_err(|_err| Error::new(ErrorKind::InvalidEncoding, span))?;
    match rest.split_first() {
        None if encoding == 0xff => Ok((encoding, None)),
        None => Err(Error::new(ErrorKind::MissingArgument, span)),
        Some((_sep, _tail)) if encoding == 0xff => {
            Err(Error::new(ErrorKind::InvalidArgument, span))
        }
        Some((sep, tail)) if sep.kind == TokenKind::Comma => {
            if tail.is_empty() {
                return Err(Error::new(ErrorKind::MissingArgument, span));
            }
            Ok((encoding, Some(raw_text(source, tail))))
        }
        Some((sep, _tail)) => Err(Error::new(ErrorKind::ExpectedComma, sep.span)),
    }
}

fn escape_op(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
) -> Result<CfiOp> {
    if args.is_empty() {
        return Err(Error::new(ErrorKind::MissingArgument, span));
    }
    let mut bytes = Vec::new();
    let mut items = Vec::new();
    let mut has_expression = false;
    let mut rest = args;
    loop {
        let (item, after) = next_escape_item(resolve_symbol, source, file, rest, span)?;
        match item {
            EscapeParsed::Byte(value) => {
                let byte = low_byte(value);
                bytes.push(byte);
                items.push(CfiEscapeItem {
                    kind: CfiEscapeKind::Byte,
                    expression: byte.to_string(),
                });
            }
            EscapeParsed::Expression(item) => {
                has_expression = true;
                items.push(item);
            }
        }
        match after.split_first() {
            None if has_expression => return Ok(CfiOp::EscapeExpressions { items }),
            None => return Ok(CfiOp::Escape { bytes }),
            Some((sep, tail)) if sep.kind == TokenKind::Comma => rest = tail,
            Some((sep, _tail)) => return Err(Error::new(ErrorKind::ExpectedComma, sep.span)),
        }
    }
}

#[derive(Debug)]
enum EscapeParsed {
    Byte(i128),
    Expression(CfiEscapeItem),
}

fn next_escape_item<'t>(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    tokens: &'t [Token],
    span: Span,
) -> Result<(EscapeParsed, &'t [Token])> {
    if let Some((kind, consumed)) = typed_escape_item(source, tokens) {
        let expr_tokens = tokens.get(2..consumed.saturating_sub(1)).unwrap_or(&[]);
        let item = CfiEscapeItem {
            kind,
            expression: raw_text(source, expr_tokens),
        };
        return Ok((
            EscapeParsed::Expression(item),
            tokens.get(consumed..).unwrap_or(&[]),
        ));
    }
    let (token_span, expr, consumed) = parse_expr(source, file, tokens, span)?;
    match eval_const(resolve_symbol, &expr, token_span) {
        Ok(value) => Ok((
            EscapeParsed::Byte(value),
            tokens.get(consumed..).unwrap_or(&[]),
        )),
        Err(error) if error.kind == ErrorKind::NonConstant => {
            let expr_tokens = tokens.get(..consumed).unwrap_or(&[]);
            Ok((
                EscapeParsed::Expression(CfiEscapeItem {
                    kind: CfiEscapeKind::Byte,
                    expression: raw_text(source, expr_tokens),
                }),
                tokens.get(consumed..).unwrap_or(&[]),
            ))
        }
        Err(error) => Err(error),
    }
}

fn typed_escape_item(source: &str, tokens: &[Token]) -> Option<(CfiEscapeKind, usize)> {
    let (first, after_first) = tokens.split_first()?;
    let (second, _after_second) = after_first.split_first()?;
    if first.kind != TokenKind::Symbol || second.kind != TokenKind::LParen {
        return None;
    }
    let kind = match first.lexeme(source) {
        "data2" => CfiEscapeKind::Data2,
        "data4" => CfiEscapeKind::Data4,
        "data8" => CfiEscapeKind::Data8,
        "addr" => CfiEscapeKind::Addr,
        "sleb128" => CfiEscapeKind::Sleb128,
        "uleb128" => CfiEscapeKind::Uleb128,
        _ => return None,
    };
    matching_paren_end(tokens).map(|end| (kind, end))
}

fn matching_paren_end(tokens: &[Token]) -> Option<usize> {
    let mut depth = 0_u32;
    tokens
        .iter()
        .enumerate()
        .find_map(|(index, token)| match token.kind {
            TokenKind::LParen => {
                depth = depth.saturating_add(1);
                None
            }
            TokenKind::RParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    Some(index.saturating_add(1))
                } else {
                    None
                }
            }
            _ => None,
        })
}

fn val_encoded_addr_op(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
    resolve_register: &dyn Fn(&str) -> Option<Register>,
) -> Result<CfiOp> {
    let (register, rest) =
        next_register(resolve_symbol, source, file, args, span, resolve_register)?;
    let rest = expect_comma(rest, span)?;
    let (encoding_value, rest) = next_int(resolve_symbol, source, file, rest, span)?;
    let encoding = u8::try_from(encoding_value)
        .map_err(|_err| Error::new(ErrorKind::InvalidEncoding, span))?;
    let rest = expect_comma(rest, span)?;
    if rest.is_empty() {
        return Err(Error::new(ErrorKind::MissingArgument, span));
    }
    Ok(CfiOp::ValEncodedAddr {
        register,
        encoding,
        label: raw_text(source, rest),
    })
}

#[derive(Debug)]
struct AttributeValue {
    value: i128,
    string: Option<String>,
    symbol: Option<String>,
}

fn next_attribute_tag<'t>(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    tokens: &'t [Token],
    span: Span,
) -> Result<(i128, Option<String>, &'t [Token])> {
    match tokens.split_first() {
        Some((token, rest)) if token.kind == TokenKind::Symbol => {
            Ok((0, Some(String::from(token.lexeme(source))), rest))
        }
        _ => {
            let (tag, rest) = next_int(resolve_symbol, source, file, tokens, span)?;
            Ok((tag, None, rest))
        }
    }
}

fn parse_attribute_value(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    tokens: &[Token],
    span: Span,
) -> Result<AttributeValue> {
    match tokens.split_first() {
        Some((token, _rest)) if token.kind == TokenKind::String => Ok(AttributeValue {
            value: 0,
            string: Some(decode_str(source, *token)),
            symbol: None,
        }),
        Some((token, rest)) if token.kind == TokenKind::Symbol && rest.is_empty() => {
            Ok(AttributeValue {
                value: 0,
                string: None,
                symbol: Some(String::from(token.lexeme(source))),
            })
        }
        _ => {
            let (value, _rest) = next_int(resolve_symbol, source, file, tokens, span)?;
            Ok(AttributeValue {
                value,
                string: None,
                symbol: None,
            })
        }
    }
}

fn parse_file(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
) -> Result<FileEntry> {
    let (first, _rest) = args
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::MissingArgument, span))?;
    match first.kind {
        TokenKind::Integer => {
            let (number, rest) = next_u32(resolve_symbol, source, file, args, span)?;
            file_numbered(source, number, rest, span)
        }
        TokenKind::String => Ok(FileEntry {
            number: None,
            name: decode_str(source, *first),
            directory: None,
            md5: None,
            span,
        }),
        TokenKind::Symbol => Ok(FileEntry {
            number: None,
            name: String::from(first.lexeme(source)),
            directory: None,
            md5: None,
            span,
        }),
        _ => Err(Error::new(ErrorKind::ExpectedString, first.span)),
    }
}

fn file_numbered(source: &str, number: u32, rest: &[Token], span: Span) -> Result<FileEntry> {
    let mut strings = Vec::new();
    let mut md5 = None;
    let mut tail = rest;
    while let Some((token, after)) = tail.split_first() {
        match token.kind {
            TokenKind::String => {
                strings.push(decode_str(source, *token));
                tail = after;
            }
            TokenKind::Symbol if token.lexeme(source) == "md5" => {
                md5 = Some(raw_text(source, after));
                break;
            }
            _ => tail = after,
        }
    }
    match strings.as_slice() {
        [] => Err(Error::new(ErrorKind::ExpectedString, span)),
        [name] => Ok(FileEntry {
            number: Some(number),
            name: name.clone(),
            directory: None,
            md5,
            span,
        }),
        [dir, name, ..] => Ok(FileEntry {
            number: Some(number),
            name: name.clone(),
            directory: Some(dir.clone()),
            md5,
            span,
        }),
    }
}

fn parse_loc(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    args: &[Token],
    span: Span,
) -> Result<LocEntry> {
    let (fileno, rest) = next_u32(resolve_symbol, source, file, args, span)?;
    let (line, mut rest) = next_u32(resolve_symbol, source, file, rest, span)?;
    let mut column = None;
    if let Some(token) = rest.first()
        && token.kind == TokenKind::Integer
    {
        let (value, after) = next_u32(resolve_symbol, source, file, rest, span)?;
        column = Some(value);
        rest = after;
    }
    let options = parse_loc_options(resolve_symbol, source, file, rest, span)?;
    Ok(LocEntry {
        file: fileno,
        line,
        column,
        options,
        span,
    })
}

fn parse_loc_options(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    mut rest: &[Token],
    span: Span,
) -> Result<LocOptions> {
    let mut options = LocOptions::default();
    while let Some((token, after)) = rest.split_first() {
        if token.kind != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidOption, token.span));
        }
        match token.lexeme(source) {
            "basic_block" => {
                options.basic_block = true;
                rest = after;
            }
            "prologue_end" => {
                options.prologue_end = true;
                rest = after;
            }
            "epilogue_begin" => {
                options.epilogue_begin = true;
                rest = after;
            }
            "is_stmt" => {
                let (value, next) = next_int(resolve_symbol, source, file, after, span)?;
                options.is_stmt = Some(to_flag(value, token.span)?);
                rest = next;
            }
            "isa" => {
                let (value, next) = next_u32(resolve_symbol, source, file, after, span)?;
                options.isa = Some(value);
                rest = next;
            }
            "discriminator" => {
                let (value, next) = next_u32(resolve_symbol, source, file, after, span)?;
                options.discriminator = Some(value);
                rest = next;
            }
            "view" => {
                let (view, next) = next_loc_view(resolve_symbol, source, file, after, span)?;
                match view {
                    LocViewParsed::Number(value) => options.view = Some(value),
                    LocViewParsed::Reset => {
                        options.view = Some(0);
                        options.view_extra = Some(LocView::Reset);
                    }
                    LocViewParsed::Label(label) => {
                        options.view_extra = Some(LocView::Label(label));
                    }
                }
                rest = next;
            }
            _ => return Err(Error::new(ErrorKind::InvalidOption, token.span)),
        }
    }
    Ok(options)
}

#[derive(Debug)]
enum LocViewParsed {
    Number(i128),
    Reset,
    Label(String),
}

fn next_loc_view<'t>(
    resolve_symbol: &dyn Fn(&str, Span) -> Option<i128>,
    source: &str,
    file: FileId,
    tokens: &'t [Token],
    span: Span,
) -> Result<(LocViewParsed, &'t [Token])> {
    if is_negative_zero(source, tokens) {
        return Ok((LocViewParsed::Reset, tokens.get(2..).unwrap_or(&[])));
    }
    let (token_span, expr, consumed) = parse_expr(source, file, tokens, span)?;
    match eval_const(resolve_symbol, &expr, token_span) {
        Ok(value) => Ok((
            LocViewParsed::Number(value),
            tokens.get(consumed..).unwrap_or(&[]),
        )),
        Err(error) if error.kind == ErrorKind::NonConstant => {
            let expr_tokens = tokens.get(..consumed).unwrap_or(&[]);
            Ok((
                LocViewParsed::Label(raw_text(source, expr_tokens)),
                tokens.get(consumed..).unwrap_or(&[]),
            ))
        }
        Err(error) => Err(error),
    }
}

fn is_negative_zero(source: &str, tokens: &[Token]) -> bool {
    let Some((minus, rest)) = tokens.split_first() else {
        return false;
    };
    let Some((zero, _tail)) = rest.split_first() else {
        return false;
    };
    minus.kind == TokenKind::Minus && zero.kind == TokenKind::Integer && zero.lexeme(source) == "0"
}

// --- token / text helpers --------------------------------------------------

fn expect_comma(tokens: &[Token], span: Span) -> Result<&[Token]> {
    match tokens.split_first() {
        Some((token, rest)) if token.kind == TokenKind::Comma => Ok(rest),
        Some((token, _rest)) => Err(Error::new(ErrorKind::ExpectedComma, token.span)),
        None => Err(Error::new(ErrorKind::MissingArgument, span)),
    }
}

fn to_flag(value: i128, span: Span) -> Result<bool> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::new(ErrorKind::InvalidValue, span)),
    }
}

fn low_byte(value: i128) -> u8 {
    u8::try_from(value & 0xFF).unwrap_or(0)
}

fn decode_str(source: &str, token: Token) -> String {
    let bytes = decode_string(token.lexeme(source)).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn comma_separated_symbols(source: &str, tokens: &[Token], span: Span) -> Result<Vec<String>> {
    if tokens.is_empty() {
        return Err(Error::new(ErrorKind::MissingArgument, span));
    }
    let mut sections = Vec::new();
    let mut expect_symbol = true;
    for token in tokens {
        if expect_symbol {
            if token.kind != TokenKind::Symbol {
                return Err(Error::new(ErrorKind::InvalidArgument, token.span));
            }
            sections.push(String::from(token.lexeme(source)));
        } else if token.kind != TokenKind::Comma {
            return Err(Error::new(ErrorKind::ExpectedComma, token.span));
        }
        expect_symbol = !expect_symbol;
    }
    if expect_symbol {
        return Err(Error::new(ErrorKind::MissingArgument, span));
    }
    Ok(sections)
}

fn raw_operands(source: &str, tokens: &[Token]) -> Vec<String> {
    split_comma_operands(tokens)
        .into_iter()
        .filter(|operand| !operand.is_empty())
        .map(|operand| raw_text(source, operand))
        .collect()
}

fn split_comma_operands(tokens: &[Token]) -> Vec<&[Token]> {
    let mut operands = Vec::new();
    let mut start = 0_usize;
    let mut depth = 0_u32;
    for (index, token) in tokens.iter().enumerate() {
        match token.kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                depth = depth.saturating_add(1);
            }
            TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                depth = depth.saturating_sub(1);
            }
            TokenKind::Comma if depth == 0 => {
                operands.push(tokens.get(start..index).unwrap_or(&[]));
                start = index.saturating_add(1);
            }
            _ => {}
        }
    }
    operands.push(tokens.get(start..).unwrap_or(&[]));
    operands
}

fn raw_text(source: &str, tokens: &[Token]) -> String {
    let start = tokens.first().map_or(0, |token| token.span.start()) as usize;
    let end = tokens.last().map_or(0, |token| token.span.end()) as usize;
    String::from(source.get(start..end).unwrap_or(""))
}

fn directive_span(file: FileId, tokens: &[Token], fallback: Span) -> Span {
    let (fallback_start, fallback_end) = (fallback.start(), fallback.end());
    let start = tokens
        .first()
        .map_or(fallback_start, |token| token.span.start());
    let end = tokens.last().map_or(fallback_end, |token| token.span.end());
    Span::new(file, start, end)
}

fn skip_labels(statement: &[Token]) -> &[Token] {
    let mut rest = statement;
    while let (Some(a), Some(b)) = (rest.first(), rest.get(1)) {
        if b.kind == TokenKind::Colon && matches!(a.kind, TokenKind::Symbol | TokenKind::Integer) {
            rest = rest.get(2..).unwrap_or(&[]);
        } else {
            break;
        }
    }
    rest
}

fn split_statements(tokens: &[Token]) -> impl Iterator<Item = &[Token]> {
    tokens
        .split(|token| matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
        .filter(|statement| !statement.is_empty())
}

#[cfg(test)]
mod tests {
    use super::{
        process, process_tokens, process_tokens_with_registers, process_with_syntax_and_registers,
        split_statements, val_encoded_addr_op,
    };
    use crate::alloc_prelude::*;
    use crate::cfi::{CfiOp, Lsda, Personality};
    use crate::error::ErrorKind;
    use crate::model::{DebugModel, StabKind};
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_lexer::{Syntax, lex};

    fn ok(source: &str) -> DebugModel {
        process(source).unwrap()
    }

    fn err(source: &str) -> ErrorKind {
        process(source).unwrap_err().kind
    }

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 0, 1)
    }

    #[test]
    fn full_prologue_sequence() {
        let model = ok("\
foo:
.cfi_startproc
.cfi_def_cfa 7, 8
.cfi_offset 16, -8
.cfi_rel_offset 6, 0
.cfi_remember_state
.cfi_restore_state
.cfi_endproc
");
        assert_eq!(model.fdes.len(), 1);
        let fde = model.fdes.first().unwrap();
        assert!(!fde.simple);
        let ops: Vec<&CfiOp> = fde.instructions.iter().map(|i| &i.op).collect();
        assert_eq!(
            ops,
            vec![
                &CfiOp::DefCfa {
                    register: 7,
                    offset: 8
                },
                &CfiOp::Offset {
                    register: 16,
                    offset: -8
                },
                &CfiOp::RelOffset {
                    register: 6,
                    offset: 0
                },
                &CfiOp::RememberState,
                &CfiOp::RestoreState,
            ]
        );
        let advances: Vec<u32> = fde.instructions.iter().map(|i| i.advance).collect();
        assert_eq!(advances, vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn each_single_register_directive() {
        let model = ok("\
.cfi_startproc simple
.cfi_def_cfa_register 6
.cfi_def_cfa_offset 16
.cfi_adjust_cfa_offset 8
.cfi_restore 3
.cfi_undefined 4
.cfi_same_value 5
.cfi_return_column 8
.cfi_signal_frame
.cfi_register 6, 7
.cfi_endproc
");
        let fde = model.fdes.first().unwrap();
        assert!(fde.simple);
        assert!(fde.is_signal_frame());
        assert_eq!(fde.instructions.len(), 9);
        assert_eq!(
            fde.instructions.first().map(|i| i.op.clone()),
            Some(CfiOp::DefCfaRegister { register: 6 })
        );
        assert_eq!(
            fde.instructions.get(8).map(|i| i.op.clone()),
            Some(CfiOp::RegisterIn {
                register: 6,
                in_register: 7
            })
        );
    }

    #[test]
    fn target_resolver_handles_prefixed_and_bare_register_names() {
        fn resolve_register(name: &str) -> Option<u32> {
            match name {
                "%fp" => Some(30),
                "ra" => Some(1),
                "r31" => Some(31),
                "%r11" => Some(11),
                "%rbp" => Some(6),
                "lr" => Some(65),
                _ => None,
            }
        }

        let source = concat!(
            ".cfi_startproc\n",
            ".cfi_def_cfa %fp, 16\n",
            ".cfi_def_cfa_register ra\n",
            ".cfi_offset r31, -8\n",
            ".cfi_register %r11, %rbp\n",
            ".cfi_val_encoded_addr lr, 3, return_label\n",
            ".cfi_endproc\n",
        );
        assert_eq!(resolve_register("unknown"), None);
        let model =
            process_with_syntax_and_registers(source, Syntax::gnu_default(), resolve_register)
                .unwrap();
        let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        assert_eq!(
            process_tokens_with_registers(source, &tokens, resolve_register).unwrap(),
            model
        );
        let fde = model.fdes.first().unwrap();
        let ops = fde
            .instructions
            .iter()
            .map(|instruction| &instruction.op)
            .collect::<Vec<_>>();
        assert_eq!(
            ops,
            [
                &CfiOp::DefCfa {
                    register: 30,
                    offset: 16,
                },
                &CfiOp::DefCfaRegister { register: 1 },
                &CfiOp::Offset {
                    register: 31,
                    offset: -8,
                },
                &CfiOp::RegisterIn {
                    register: 11,
                    in_register: 6,
                },
                &CfiOp::ValEncodedAddr {
                    register: 65,
                    encoding: 3,
                    label: String::from("return_label"),
                },
            ]
        );
        assert_eq!(err(source), ErrorKind::InvalidExpression);
    }

    #[test]
    fn personality_lsda_and_escape() {
        let model = ok("\
.cfi_startproc
.cfi_personality 0, __gxx_personality_v0
.cfi_lsda 0xff
.cfi_lsda 3, .LLSDA0
.cfi_escape 0x10, 0x1ff, -1
.cfi_endproc
");
        let fde = model.fdes.first().unwrap();
        let personality = fde.instructions.first().map(|i| i.op.clone()).unwrap();
        assert_eq!(
            personality,
            CfiOp::Personality(Personality {
                encoding: 0,
                expr: Some(String::from("__gxx_personality_v0")),
            })
        );

        let empty = fde.instructions.get(1).map(|i| i.op.clone()).unwrap();
        assert_eq!(
            empty,
            CfiOp::Lsda(Lsda {
                encoding: 0xff,
                expr: None,
            })
        );

        let lsda = fde.instructions.get(2).map(|i| i.op.clone()).unwrap();
        assert_eq!(
            lsda,
            CfiOp::Lsda(Lsda {
                encoding: 3,
                expr: Some(String::from(".LLSDA0")),
            })
        );

        let escape = fde.instructions.get(3).map(|i| i.op.clone()).unwrap();
        assert_eq!(
            escape,
            CfiOp::Escape {
                bytes: vec![0x10, 0xff, 0xff],
            }
        );
    }

    #[test]
    fn additional_cfi_directives_are_modeled() {
        let model = ok("\
.cfi_startproc
.cfi_val_offset 1, 2
.cfi_val_encoded_addr 16, 0x1b, return_label
.cfi_window_save
.cfi_personality_id 3
.cfi_fde_data 0x1, opcode + 2
.cfi_inline_lsda 4
.cfi_inline_lsda
.cfi_endproc
");
        let fde = model.fdes.first().unwrap();
        assert!(matches!(
            fde.instructions.first().map(|i| &i.op),
            Some(CfiOp::ValOffset {
                register: 1,
                offset: 2
            })
        ));
        assert_eq!(
            fde.instructions.get(1).map(|i| &i.op),
            Some(&CfiOp::ValEncodedAddr {
                register: 16,
                encoding: 0x1b,
                label: String::from("return_label"),
            })
        );
        assert!(matches!(
            fde.instructions.get(2).map(|i| &i.op),
            Some(CfiOp::WindowSave)
        ));
        assert!(matches!(
            fde.instructions.get(3).map(|i| &i.op),
            Some(CfiOp::PersonalityId { id: 3 })
        ));
        assert_eq!(
            fde.instructions.get(4).map(|i| &i.op),
            Some(&CfiOp::FdeData {
                opcodes: vec![String::from("0x1"), String::from("opcode + 2")],
            })
        );
        assert!(matches!(
            fde.instructions.get(5).map(|i| &i.op),
            Some(CfiOp::InlineLsda { align: Some(4) })
        ));
        assert!(matches!(
            fde.instructions.get(6).map(|i| &i.op),
            Some(CfiOp::InlineLsda { align: None })
        ));

        let source = ".cfi_val_encoded_addr 2, 3, direct_label\n";
        let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        let mut statements = split_statements(&tokens);
        let args = statements
            .next()
            .and_then(|statement| statement.get(1..))
            .unwrap();
        assert_eq!(
            val_encoded_addr_op(
                &|_, _| None,
                source,
                FileId::from_raw(0),
                args,
                span(),
                &|_name| None
            )
            .unwrap(),
            CfiOp::ValEncodedAddr {
                register: 2,
                encoding: 3,
                label: String::from("direct_label"),
            }
        );
    }

    #[test]
    fn pretokenized_api_does_not_relex_and_preserves_file_identity() {
        let tokenized_source = ".cfi_startproc\n.cfi_endproc\n";
        let file = FileId::from_raw(7);
        let tokens = lex(tokenized_source, file, Syntax::gnu_default()).unwrap();
        let source_with_unlexable_suffix = format!("{tokenized_source}`");
        assert_eq!(
            process(&source_with_unlexable_suffix).unwrap_err().kind,
            ErrorKind::Lex
        );
        let model = process_tokens(&source_with_unlexable_suffix, &tokens).unwrap();
        assert_eq!(model.fdes.len(), 1);

        let invalid_source = ".cfi_endproc\n";
        let invalid_tokens = lex(invalid_source, file, Syntax::gnu_default()).unwrap();
        let error = process_tokens(invalid_source, &invalid_tokens).unwrap_err();
        assert_eq!(error.kind, ErrorKind::EndprocWithoutStartproc);
        assert_eq!(error.span.file(), file);
    }

    #[test]
    fn cfi_escape_extended_items_are_modeled() {
        let model = ok("\
.cfi_startproc
.cfi_escape label, data2((label + 1)), data4(4), data8(8), addr(ptr), sleb128(-1), uleb128(1)
.cfi_endproc
");
        let fde = model.fdes.first().unwrap();
        let op = &fde.instructions.first().unwrap().op;
        assert_eq!(
            op,
            &CfiOp::EscapeExpressions {
                items: vec![
                    crate::CfiEscapeItem {
                        kind: crate::CfiEscapeKind::Byte,
                        expression: String::from("label"),
                    },
                    crate::CfiEscapeItem {
                        kind: crate::CfiEscapeKind::Data2,
                        expression: String::from("(label + 1)"),
                    },
                    crate::CfiEscapeItem {
                        kind: crate::CfiEscapeKind::Data4,
                        expression: String::from("4"),
                    },
                    crate::CfiEscapeItem {
                        kind: crate::CfiEscapeKind::Data8,
                        expression: String::from("8"),
                    },
                    crate::CfiEscapeItem {
                        kind: crate::CfiEscapeKind::Addr,
                        expression: String::from("ptr"),
                    },
                    crate::CfiEscapeItem {
                        kind: crate::CfiEscapeKind::Sleb128,
                        expression: String::from("-1"),
                    },
                    crate::CfiEscapeItem {
                        kind: crate::CfiEscapeKind::Uleb128,
                        expression: String::from("1"),
                    },
                ]
            }
        );
    }

    #[test]
    fn nested_remember_restore_balances() {
        let model = ok("\
.cfi_startproc
.cfi_remember_state
.cfi_remember_state
.cfi_restore_state
.cfi_restore_state
.cfi_endproc
");
        assert_eq!(model.fdes.first().map(|f| f.instructions.len()), Some(4));
    }

    #[test]
    fn structural_errors() {
        assert_eq!(err(".cfi_def_cfa 7, 8\n"), ErrorKind::CfiOutsideProc);
        assert_eq!(
            err(".cfi_startproc\n.cfi_startproc\n"),
            ErrorKind::NestedStartproc
        );
        assert_eq!(err(".cfi_endproc\n"), ErrorKind::EndprocWithoutStartproc);
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa 7, 8\n"),
            ErrorKind::UnterminatedProc
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_restore_state\n.cfi_endproc\n"),
            ErrorKind::RestoreStateWithoutRemember
        );
    }

    #[test]
    fn operand_errors() {
        assert_eq!(err(".cfi_startproc 1\n"), ErrorKind::InvalidArgument);
        assert_eq!(
            err(".cfi_startproc\n.cfi_endproc 1\n"),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_offset\n.cfi_endproc\n"),
            ErrorKind::MissingArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_offset )\n.cfi_endproc\n"),
            ErrorKind::InvalidExpression
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_offset foo\n.cfi_endproc\n"),
            ErrorKind::NonConstant
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_offset 1/0\n.cfi_endproc\n"),
            ErrorKind::DivideByZero
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_offset 1%0\n.cfi_endproc\n"),
            ErrorKind::RemainderByZero
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_offset 1<<64\n.cfi_endproc\n"),
            ErrorKind::InvalidValue
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_restore -1\n.cfi_endproc\n"),
            ErrorKind::InvalidRegister
        );
    }

    #[test]
    fn comma_and_encoding_errors() {
        assert_eq!(err(".cfi_sections\n"), ErrorKind::MissingArgument);
        assert_eq!(err(".cfi_sections ,\n"), ErrorKind::InvalidArgument);
        assert_eq!(
            err(".cfi_sections .eh_frame .debug_frame\n"),
            ErrorKind::ExpectedComma
        );
        assert_eq!(
            err(".cfi_sections .eh_frame,\n"),
            ErrorKind::MissingArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa 7 8\n.cfi_endproc\n"),
            ErrorKind::ExpectedComma
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa 7\n.cfi_endproc\n"),
            ErrorKind::MissingArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_personality 256\n.cfi_endproc\n"),
            ErrorKind::InvalidEncoding
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_personality 0 0\n.cfi_endproc\n"),
            ErrorKind::ExpectedComma
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_personality 0,\n.cfi_endproc\n"),
            ErrorKind::MissingArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_personality 0\n.cfi_endproc\n"),
            ErrorKind::MissingArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_lsda 0xff,label\n.cfi_endproc\n"),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_escape\n.cfi_endproc\n"),
            ErrorKind::MissingArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_escape 1 2\n.cfi_endproc\n"),
            ErrorKind::ExpectedComma
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_escape 1/0\n.cfi_endproc\n"),
            ErrorKind::DivideByZero
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_escape data16(1)\n.cfi_endproc\n"),
            ErrorKind::ExpectedComma
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_escape data2(1\n.cfi_endproc\n"),
            ErrorKind::ExpectedComma
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_val_encoded_addr 1,0,\n.cfi_endproc\n"),
            ErrorKind::MissingArgument
        );
        assert_eq!(
            err(".cfi_startproc\n.cfi_val_encoded_addr 1,256,label\n.cfi_endproc\n"),
            ErrorKind::InvalidEncoding
        );
    }

    #[test]
    fn file_directive_forms() {
        let model = ok("\
.file \"legacy.s\"
.file unquoted.s
.file 1 \"a.c\"
.file 2 \"src\" \"b.c\"
.file 3 \"d.c\" md5 0x00112233445566778899aabbccddeeff
.file 4 99 \"e.c\"
");
        assert_eq!(model.lines.files.len(), 6);
        let legacy = model.lines.files.first().unwrap();
        assert_eq!(legacy.number, None);
        assert_eq!(legacy.name, "legacy.s");
        let unquoted = model.lines.files.get(1).unwrap();
        assert_eq!(unquoted.name, "unquoted.s");
        let dwarf2 = model.lines.files.get(2).unwrap();
        assert_eq!(dwarf2.number, Some(1));
        assert_eq!(dwarf2.directory, None);
        let dwarf5 = model.lines.files.get(3).unwrap();
        assert_eq!(dwarf5.number, Some(2));
        assert_eq!(dwarf5.directory.as_deref(), Some("src"));
        assert_eq!(dwarf5.name, "b.c");
        let md5 = model.lines.files.get(4).unwrap();
        assert_eq!(
            md5.md5.as_deref(),
            Some("0x00112233445566778899aabbccddeeff")
        );
        let skipped = model.lines.files.get(5).unwrap();
        assert_eq!(skipped.name, "e.c");
    }

    #[test]
    fn file_directive_errors() {
        assert_eq!(err(".file\n"), ErrorKind::MissingArgument);
        assert_eq!(err(".file 1\n"), ErrorKind::ExpectedString);
        assert_eq!(err(".file ,\n"), ErrorKind::ExpectedString);
    }

    #[test]
    fn loc_directive_full() {
        let model = ok("\
.loc 1 2 3
.loc 1 5 prologue_end
.loc 1 7 0 basic_block epilogue_begin is_stmt 0 isa 1 discriminator 2 view 3
.loc 1 8 view label
.loc 1 9 view -0
.loc_mark_labels 1
");
        assert_eq!(model.lines.locations.len(), 5);
        let first = model.lines.locations.first().unwrap();
        assert_eq!(first.file, 1);
        assert_eq!(first.line, 2);
        assert_eq!(first.column, Some(3));

        let second = model.lines.locations.get(1).unwrap();
        assert_eq!(second.column, None);
        assert!(second.options.prologue_end);

        let third = model.lines.locations.get(2).unwrap();
        assert!(third.options.basic_block);
        assert!(third.options.epilogue_begin);
        assert_eq!(third.options.is_stmt, Some(false));
        assert_eq!(third.options.isa, Some(1));
        assert_eq!(third.options.discriminator, Some(2));
        assert_eq!(third.options.view, Some(3));

        let symbolic_view = model.lines.locations.get(3).unwrap();
        assert_eq!(
            symbolic_view.options.view_extra,
            Some(crate::LocView::Label(String::from("label")))
        );
        let reset_view = model.lines.locations.get(4).unwrap();
        assert_eq!(reset_view.options.view, Some(0));
        assert_eq!(reset_view.options.view_extra, Some(crate::LocView::Reset));

        assert_eq!(model.lines.mark_labels, Some(true));
        assert_eq!(model.lines.mark_label_events.len(), 1);
        assert!(
            model
                .lines
                .mark_label_events
                .first()
                .is_some_and(|event| event.enabled)
        );
    }

    #[test]
    fn loc_directive_errors() {
        assert_eq!(err(".loc 0x100000000 1\n"), ErrorKind::InvalidValue);
        assert_eq!(err(".loc 1 2 0 bogus\n"), ErrorKind::InvalidOption);
        assert_eq!(err(".loc 1 2 0 0\n"), ErrorKind::InvalidOption);
        assert_eq!(err(".loc 1 2 0 is_stmt 2\n"), ErrorKind::InvalidValue);
        assert_eq!(err(".loc 1 2 view 1/0\n"), ErrorKind::DivideByZero);
        assert_eq!(err(".loc 1 2 view\n"), ErrorKind::MissingArgument);
        assert_eq!(err(".loc_mark_labels 2\n"), ErrorKind::InvalidValue);
    }

    #[test]
    fn tertiary_directives() {
        let model = ok("\
.cfi_sections .eh_frame, .debug_frame
.cfi_startproc
.cfi_fde_data op(foo, bar), [a, b], {c, d}
.cfi_endproc
.stabs \"hello\",1,2,3
.stabn 1,0,0,0
.stabd 68,0,1
.gnu_attribute 4, 1
.gnu_attribute Tag_ABI_PCS_wchar_t, \"wide\"
.gnu_attribute Tag_ABI_FP_number_model, symbolic
");
        let sections = model.cfi_sections.as_ref().unwrap();
        assert_eq!(sections.sections, vec![".eh_frame", ".debug_frame"]);
        assert_eq!(
            model
                .fdes
                .first()
                .and_then(|fde| fde.instructions.first())
                .map(|instruction| &instruction.op),
            Some(&CfiOp::FdeData {
                opcodes: vec![
                    String::from("op(foo, bar)"),
                    String::from("[a, b]"),
                    String::from("{c, d}"),
                ],
            })
        );
        assert_eq!(model.stabs.len(), 3);
        assert_eq!(model.stabs.first().map(|s| s.kind), Some(StabKind::Stabs));
        assert_eq!(
            model.stabs.first().map(|s| s.operands.clone()),
            Some(String::from("\"hello\",1,2,3"))
        );
        assert_eq!(model.stabs.get(1).map(|s| s.kind), Some(StabKind::Stabn));
        assert_eq!(model.stabs.get(2).map(|s| s.kind), Some(StabKind::Stabd));
        let attribute = model.gnu_attributes.first().unwrap();
        assert_eq!(attribute.tag, 4);
        assert_eq!(attribute.value, 1);
        let string_attribute = model.gnu_attributes.get(1).unwrap();
        assert_eq!(
            string_attribute.tag_name.as_deref(),
            Some("Tag_ABI_PCS_wchar_t")
        );
        assert_eq!(string_attribute.value_string.as_deref(), Some("wide"));
        let symbol_attribute = model.gnu_attributes.get(2).unwrap();
        assert_eq!(symbol_attribute.value_symbol.as_deref(), Some("symbolic"));
    }

    #[test]
    fn stabd_without_operands() {
        let model = ok(".stabd\n");
        assert_eq!(
            model.stabs.first().map(|s| s.operands.clone()),
            Some(String::new())
        );
    }

    #[test]
    fn ignored_and_label_only_lines() {
        let model = ok("\
.text
.globl main
42
foo:
1:
.file 1 \"a.c\"
");
        assert_eq!(model.fdes, []);
        assert_eq!(model.lines.files.len(), 1);
        assert!(model.cfi_sections.is_none());
    }

    #[test]
    fn startproc_rejects_unknown_or_excess_keywords() {
        assert_eq!(
            err(".cfi_startproc bogus\n.cfi_endproc\n"),
            ErrorKind::InvalidArgument
        );
        assert_eq!(
            err(".cfi_startproc simple extra\n.cfi_endproc\n"),
            ErrorKind::InvalidArgument
        );
    }

    #[test]
    fn lex_error_is_reported() {
        assert_eq!(err(".file \"unterminated\n"), ErrorKind::Lex);
    }

    #[test]
    fn empty_source_is_empty_model() {
        assert!(ok("").is_empty());
        assert!(ok("\n\n  \n").is_empty());
    }

    #[test]
    fn gnu_attribute_missing_comma() {
        assert_eq!(err(".gnu_attribute 4 1\n"), ErrorKind::ExpectedComma);
    }
    #[test]
    fn unresolved_register_and_offset_operands_report_errors() {
        for directive in [
            ".cfi_def_cfa_register missing",
            ".cfi_offset missing, 8",
            ".cfi_val_offset missing, 8",
            ".cfi_rel_offset missing, 8",
            ".cfi_register 6, missing",
            ".cfi_undefined missing",
            ".cfi_same_value missing",
            ".cfi_return_column missing",
        ] {
            assert_eq!(
                err(&format!(".cfi_startproc\n{directive}\n.cfi_endproc")),
                ErrorKind::NonConstant
            );
        }
    }

    #[test]
    fn directive_span_uses_fallback_for_empty_tokens() {
        let file = FileId::from_raw(0);
        let fallback = Span::new(file, 3, 9);
        assert_eq!(super::directive_span(file, &[], fallback), fallback);
    }

    #[test]
    fn unknown_cfi_and_operand_edge_cases() {
        // Unknown .cfi_* directive reports UnknownCfiDirective.
        assert_eq!(err(".cfi_unknown\n"), ErrorKind::UnknownCfiDirective);

        // Missing register operand passes empty token slice into named_register.
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_register\n.cfi_endproc\n"),
            ErrorKind::MissingArgument
        );

        // Percent/dollar prefix followed by non-symbol/non-integer is not a named register.
        assert_eq!(
            err(".cfi_startproc\n.cfi_def_cfa_register %+\n.cfi_endproc\n"),
            ErrorKind::InvalidExpression
        );

        // .gnu_attribute with a multi-token symbolic expression evaluates via next_int.
        assert_eq!(err(".gnu_attribute 4, sym + 1\n"), ErrorKind::NonConstant);

        // .file with a non-md5 symbol skips the symbol cleanly.
        let file_model = ok(".file 1 \"a.c\" extra_tag\n");
        assert_eq!(file_model.lines.files.len(), 1);
        assert_eq!(file_model.lines.files.first().unwrap().md5, None);

        // .loc with no column and no options leaves `rest` empty.
        let loc_model = ok(".loc 1 10\n");
        assert_eq!(loc_model.lines.locations.len(), 1);
        assert_eq!(loc_model.lines.locations.first().unwrap().column, None);

        // .loc view with minus followed by a non-integer exercises is_negative_zero false branch.
        let view_model = ok(".loc 1 10 0 view -foo\n");
        assert_eq!(view_model.lines.locations.len(), 1);
    }
}
