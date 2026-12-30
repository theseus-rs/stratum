//! The conditional-assembly filtering pass.
//!
//! Use [`resolve`] or [`resolve_with_syntax`] for one-shot filtering against an
//! [`Environment`], or drive [`Resolver`] incrementally when interleaving conditional branches
//! with macro expansion and symbol updates.

use crate::environment::Environment;
use crate::error::{Error, ErrorKind, Result};
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
use alloc::string::{String, ToString};
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use stratum_diagnostics::{FileId, Span};
use stratum_gas_expr::{BinaryOp, EvalWarning, Expr, UnaryOp, eval, eval_with_warnings, parse_one};
use stratum_gas_lexer::{
    ErrorKind as LexerErrorKind, Lexer, Syntax, Token, TokenKind, decode_string, lex,
    logical_segments,
};

/// Filters `source` through the GAS conditional-assembly directives, returning the text of the
/// lines that fall inside active branches.
///
/// Conditional directive lines (`.if` family, `.else`, `.elseif`, `.endif`/`.endc`) are consumed
/// by the pass and never appear in the output. Every other line is emitted verbatim — including
/// its original line ending — when, and only when, all enclosing conditional branches are active.
///
/// Symbol definedness and values are taken solely from `env`; see the crate documentation for the
/// constant-only, pre-assembly nature of this pass.
///
/// # Errors
///
/// Returns an [`Error`] for an unmatched `.endif`/`.else`/`.elseif`, a duplicate `.else`, an
/// `.elseif` after `.else`, a conditional left open at end of input, or a malformed conditional
/// expression or operand.
pub fn resolve(source: &str, env: &Environment) -> Result<String> {
    resolve_with_syntax(source, env, Syntax::gnu_default())
}

/// Filters `source` using the target-specific lexical `syntax`.
///
/// This behaves like [`resolve`], but recognizes the target's comment and statement-separator
/// policy while parsing conditional directive operands.
///
/// # Errors
///
/// Returns the same structural and expression errors as [`resolve`].
pub fn resolve_with_syntax(source: &str, env: &Environment, syntax: Syntax) -> Result<String> {
    let mut resolver = Resolver::new();
    let mut output = String::new();
    for (segment, _, _) in logical_segments(source, syntax) {
        if let Some(segment) = resolver.process_segment_with_syntax(segment, env, syntax)? {
            output.push_str(&segment);
        }
    }
    resolver.finish()?;
    if let Some(warning) = resolver.warnings.first() {
        return Err(Error::new(ErrorKind::InvalidExpression, warning.span));
    }
    Ok(output)
}

/// A recoverable GNU expression warning observed while selecting a conditional branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Warning {
    /// The evaluator warning kind and its canonical message.
    pub kind: EvalWarning,
    /// The conditional directive that contains the exceptional expression.
    pub span: Span,
}

/// Allocation-bounded warning storage for one conditional preprocessing stream.
///
/// The final diagnostic slot is reserved for the resource-limit error returned when another
/// warning would exceed the cap. This mirrors the pipeline's preprocessing-error policy: retain
/// the useful prefix, then stop with one explicit truncation marker.
#[derive(Clone, Debug)]
struct WarningSink {
    entries: Vec<Warning>,
    remaining: usize,
    truncated: bool,
    #[cfg(test)]
    reserve_amount: usize,
}

const MAX_CONDITIONAL_DIAGNOSTICS: usize = 100;

impl Default for WarningSink {
    fn default() -> Self {
        Self::with_limit(MAX_CONDITIONAL_DIAGNOSTICS)
    }
}

impl WarningSink {
    const fn with_limit(limit: usize) -> Self {
        Self {
            entries: Vec::new(),
            remaining: limit.saturating_sub(1),
            truncated: false,
            #[cfg(test)]
            reserve_amount: 1,
        }
    }

    fn push(&mut self, warning: Warning) -> Result<()> {
        if self.truncated || self.remaining == 0 {
            self.truncated = true;
            return Err(Error::new(ErrorKind::ResourceLimit, warning.span));
        }
        #[cfg(test)]
        let reserve_amount = self.reserve_amount;
        #[cfg(not(test))]
        #[expect(
            clippy::cfg_not_test,
            reason = "test-only reserve override falls back to 1 outside tests"
        )]
        let reserve_amount = 1;
        if self.entries.try_reserve(reserve_amount).is_err() {
            self.truncated = true;
            return Err(Error::new(ErrorKind::ResourceLimit, warning.span));
        }
        self.entries.push(warning);
        self.remaining -= 1;
        Ok(())
    }

    fn first(&self) -> Option<&Warning> {
        self.entries.first()
    }

    fn take(&mut self) -> Vec<Warning> {
        core::mem::take(&mut self.entries)
    }
}

/// Incremental conditional resolver for drivers that interleave assembly state with source reads.
#[derive(Clone, Debug, Default)]
pub struct Resolver {
    stack: FrameStack,
    base: u32,
    in_block_comment: bool,
    pending_directive: String,
    pending_base: u32,
    suppress_trailing_trivia: bool,
    warnings: WarningSink,
}

const MAX_PENDING_DIRECTIVE_BYTES: usize = 64 * 1024 * 1024;

impl Resolver {
    /// Creates an empty resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Processes one physical source segment, returning emitted text for active non-directives.
    ///
    /// Conditional directives are consumed and return `None`. Non-conditional input returns
    /// `Some(segment)` only when every enclosing conditional branch is active.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] for malformed or mismatched conditional directives.
    pub fn process_segment(&mut self, segment: &str, env: &Environment) -> Result<Option<String>> {
        self.process_segment_with_syntax(segment, env, Syntax::gnu_default())
    }

    /// Processes one physical source segment using target-specific lexical `syntax`.
    ///
    /// # Errors
    ///
    /// Returns the same structural and expression errors as [`Self::process_segment`].
    pub fn process_segment_with_syntax(
        &mut self,
        segment: &str,
        env: &Environment,
        syntax: Syntax,
    ) -> Result<Option<String>> {
        if self.suppress_trailing_trivia && is_lexical_trivia(segment, syntax) {
            self.suppress_trailing_trivia = !segment.contains('\n');
            self.advance_base(segment);
            return Ok(None);
        }
        self.suppress_trailing_trivia = false;

        if !self.pending_directive.is_empty() {
            append_pending_directive(&mut self.pending_directive, segment, self.pending_base)?;
            self.in_block_comment = continued_block_comment_state(segment, syntax);
            self.advance_base(segment);
            if self.in_block_comment {
                return Ok(None);
            }
            let pending = core::mem::take(&mut self.pending_directive);
            let mut output = String::new();
            process_segment(
                &pending,
                &pending,
                self.pending_base,
                env,
                &mut self.stack,
                syntax,
                &mut ProcessSinks {
                    output: &mut output,
                    warnings: &mut self.warnings,
                },
            )?;
            return Ok((!output.is_empty()).then_some(output));
        }

        let mut output = String::new();
        let (scan, scan_base, in_block_comment) = if self.in_block_comment && syntax.block_comments
        {
            match segment.find("*/") {
                Some(close) => {
                    let after = close.saturating_add(2);
                    let scan = segment.get(after..).unwrap_or("");
                    (
                        scan,
                        self.base
                            .saturating_add(u32::try_from(after).unwrap_or(u32::MAX)),
                        ends_in_block_comment(scan, syntax),
                    )
                }
                None => ("", self.base, true),
            }
        } else {
            (segment, self.base, ends_in_block_comment(segment, syntax))
        };
        if in_block_comment && starts_conditional_directive(scan, syntax) {
            self.pending_base = scan_base;
            append_pending_directive(&mut self.pending_directive, scan, scan_base)?;
            self.in_block_comment = true;
            self.advance_base(segment);
            return Ok(None);
        }
        let leading_directive = leading_conditional_directive(scan, syntax);
        let statement_separator = scan
            .chars()
            .next_back()
            .filter(|ch| syntax.is_statement_separator(*ch));
        let result = process_segment(
            scan,
            segment,
            scan_base,
            env,
            &mut self.stack,
            syntax,
            &mut ProcessSinks {
                output: &mut output,
                warnings: &mut self.warnings,
            },
        );
        self.in_block_comment = in_block_comment;
        self.advance_base(segment);
        result?;
        if leading_directive.is_some() && statement_separator.is_some() {
            self.suppress_trailing_trivia = true;
        }
        if output.is_empty() {
            Ok(None)
        } else {
            Ok(Some(output))
        }
    }

    /// Completes the stream, erroring if a conditional remains open.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorKind::UnterminatedConditional`] for an open conditional.
    pub fn finish(&self) -> Result<()> {
        if !self.pending_directive.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidExpression,
                Span::point(FileId::from_raw(0), self.pending_base),
            ));
        }
        if let Some(frame) = self.stack.last() {
            return Err(Error::new(
                ErrorKind::UnterminatedConditional,
                frame.open_span,
            ));
        }
        Ok(())
    }

    /// Returns whether the current source position is in an active branch.
    #[must_use]
    pub fn is_emitting(&self) -> bool {
        emitting(&self.stack)
    }

    /// Removes and returns all recoverable expression warnings observed so far.
    #[must_use]
    pub fn take_warnings(&mut self) -> Vec<Warning> {
        self.warnings.take()
    }

    fn advance_base(&mut self, segment: &str) {
        self.base = self
            .base
            .saturating_add(u32::try_from(segment.len()).unwrap_or(u32::MAX));
    }
}

fn append_pending_directive(pending: &mut String, segment: &str, base: u32) -> Result<()> {
    append_pending_directive_with_limit(pending, segment, base, MAX_PENDING_DIRECTIVE_BYTES)
}

fn append_pending_directive_with_limit(
    pending: &mut String,
    segment: &str,
    base: u32,
    limit: usize,
) -> Result<()> {
    reserve_pending(pending, segment.len(), base, limit)?;
    pending.push_str(segment);
    Ok(())
}

fn reserve_pending(pending: &mut String, additional: usize, base: u32, limit: usize) -> Result<()> {
    let Some(new_len) = pending.len().checked_add(additional) else {
        return Err(resource_limit_error(base));
    };
    if new_len > limit {
        return Err(resource_limit_error(base));
    }
    if pending.try_reserve_exact(additional).is_err() {
        return Err(resource_limit_error(base));
    }
    Ok(())
}

fn resource_limit_error(base: u32) -> Error {
    Error::new(
        ErrorKind::ResourceLimit,
        Span::point(FileId::from_raw(0), base),
    )
}

fn continued_block_comment_state(segment: &str, syntax: Syntax) -> bool {
    if !syntax.block_comments {
        return false;
    }
    segment.find("*/").is_none_or(|close| {
        ends_in_block_comment(segment.get(close.saturating_add(2)..).unwrap_or(""), syntax)
    })
}

fn starts_conditional_directive(segment: &str, syntax: Syntax) -> bool {
    leading_conditional_directive(segment, syntax).is_some()
}

fn leading_conditional_directive(segment: &str, syntax: Syntax) -> Option<Directive> {
    let mut lexer = Lexer::new(segment, FileId::from_raw(0), syntax);
    let token = lexer.next_token().ok()?;
    (token.kind == TokenKind::Symbol)
        .then(|| lookup(token.lexeme(segment)))
        .flatten()
}

fn is_lexical_trivia(segment: &str, syntax: Syntax) -> bool {
    let mut lexer = Lexer::new(segment, FileId::from_raw(0), syntax);
    lexer
        .next_token()
        .is_ok_and(|token| matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
}

/// Returns whether lexing ends at an unterminated block comment.
fn ends_in_block_comment(segment: &str, syntax: Syntax) -> bool {
    if !syntax.block_comments {
        return false;
    }
    let mut lexer = Lexer::new(segment, FileId::from_raw(0), syntax);
    loop {
        match lexer.next_token() {
            Ok(token) if token.kind == TokenKind::Eof => return false,
            Ok(_) => {}
            Err(error) => return error.kind == LexerErrorKind::UnterminatedBlockComment,
        }
    }
}

/// One open `.if`/`.elseif`/`.else` conditional on the nesting stack.
#[derive(Clone, Copy, Debug)]
struct Frame {
    /// Whether this conditional's `.else` branch has already been seen.
    else_seen: bool,
    /// Whether the *currently selected* branch is being ignored (not emitted).
    ignoring: bool,
    /// Whether an enclosing branch is ignoring, or a branch of this conditional has already been
    /// taken, so no further branch in this conditional may activate.
    dead_tree: bool,
    /// The span of the `.if`-family directive that opened this conditional.
    open_span: Span,
}

#[derive(Clone, Default)]
struct FrameStack {
    top: Option<Arc<FrameNode>>,
    len: usize,
}

#[derive(Clone, Debug)]
struct FrameNode {
    frame: Frame,
    parent: Option<Arc<Self>>,
}

impl FrameStack {
    fn is_empty(&self) -> bool {
        self.top.is_none()
    }

    fn last(&self) -> Option<&Frame> {
        self.top.as_deref().map(|node| &node.frame)
    }

    fn last_mut(&mut self) -> Option<&mut Frame> {
        self.top.as_mut().map(|node| &mut Arc::make_mut(node).frame)
    }

    fn push(&mut self, frame: Frame) {
        self.top = Some(Arc::new(FrameNode {
            frame,
            parent: self.top.clone(),
        }));
        self.len = self.len.saturating_add(1);
    }

    fn pop(&mut self) -> Option<Frame> {
        let node = self.top.take()?;
        self.top.clone_from(&node.parent);
        self.len = self.len.saturating_sub(1);
        Some(node.frame)
    }
}

impl fmt::Debug for FrameStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameStack")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Drop for FrameStack {
    fn drop(&mut self) {
        let mut top = self.top.take();
        while let Some(node) = top {
            let Ok(mut node) = Arc::try_unwrap(node) else {
                break;
            };
            top = node.parent.take();
        }
    }
}

/// The signed comparison a numeric `.if` directive applies to its operand against zero.
#[derive(Clone, Copy, Debug)]
enum Compare {
    Ne,
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

/// The flavour of a block-opening `.if` directive.
#[derive(Clone, Copy, Debug)]
enum OpenKind {
    Numeric(Compare),
    Defined { negate: bool },
    Blank { negate: bool },
    Mri { negate: bool },
    CString { negate: bool },
}

/// A recognized conditional directive.
#[derive(Clone, Copy, Debug)]
enum Directive {
    Open(OpenKind),
    Else,
    Elseif(Compare),
    Endif,
}

/// Maps a directive keyword (including its leading `.`) to its meaning, case-insensitively.
fn lookup(keyword: &str) -> Option<Directive> {
    const TABLE: &[(&str, Directive)] = &[
        (".if", Directive::Open(OpenKind::Numeric(Compare::Ne))),
        (".ifne", Directive::Open(OpenKind::Numeric(Compare::Ne))),
        (".ifeq", Directive::Open(OpenKind::Numeric(Compare::Eq))),
        (".ifgt", Directive::Open(OpenKind::Numeric(Compare::Gt))),
        (".ifge", Directive::Open(OpenKind::Numeric(Compare::Ge))),
        (".iflt", Directive::Open(OpenKind::Numeric(Compare::Lt))),
        (".ifle", Directive::Open(OpenKind::Numeric(Compare::Le))),
        (
            ".ifdef",
            Directive::Open(OpenKind::Defined { negate: false }),
        ),
        (
            ".ifndef",
            Directive::Open(OpenKind::Defined { negate: true }),
        ),
        (
            ".ifnotdef",
            Directive::Open(OpenKind::Defined { negate: true }),
        ),
        (".ifb", Directive::Open(OpenKind::Blank { negate: false })),
        (".ifnb", Directive::Open(OpenKind::Blank { negate: true })),
        (".ifc", Directive::Open(OpenKind::Mri { negate: false })),
        (".ifnc", Directive::Open(OpenKind::Mri { negate: true })),
        (
            ".ifeqs",
            Directive::Open(OpenKind::CString { negate: false }),
        ),
        (
            ".ifnes",
            Directive::Open(OpenKind::CString { negate: true }),
        ),
        (".else", Directive::Else),
        (".elseif", Directive::Elseif(Compare::Ne)),
        (".endif", Directive::Endif),
        (".endc", Directive::Endif),
    ];
    TABLE
        .iter()
        .find(|(name, _)| keyword.eq_ignore_ascii_case(name))
        .map(|&(_, directive)| directive)
}

struct ProcessSinks<'a> {
    output: &'a mut String,
    warnings: &'a mut WarningSink,
}

/// Processes a single physical line (a `split_inclusive('\n')` segment).
fn process_segment(
    segment: &str,
    emitted_segment: &str,
    base: u32,
    env: &Environment,
    stack: &mut FrameStack,
    syntax: Syntax,
    sinks: &mut ProcessSinks<'_>,
) -> Result<()> {
    let file = FileId::from_raw(0);
    let mut scanner = Lexer::new(segment, file, syntax);
    let recognized = match scanner.next_token() {
        Ok(token) if token.kind == TokenKind::Symbol => {
            lookup(token.lexeme(segment)).map(|directive| (directive, token))
        }
        _ => None,
    };
    let Some((directive, keyword)) = recognized else {
        if emitting(stack) {
            sinks.output.push_str(emitted_segment);
        }
        return Ok(());
    };
    let kw_span = shift_span(keyword.span, base);
    match directive {
        Directive::Endif => {
            if stack.is_empty() {
                return apply_endif(stack, kw_span);
            }
            validate_no_operand(segment, base, file, syntax)?;
            apply_endif(stack, kw_span)
        }
        Directive::Else => {
            let frame = stack
                .last_mut()
                .ok_or_else(|| Error::new(ErrorKind::ElseWithoutIf, kw_span))?;
            if frame.else_seen {
                return Err(Error::new(ErrorKind::ElseAfterElse, kw_span));
            }
            validate_no_operand(segment, base, file, syntax)?;
            frame.ignoring = frame.dead_tree || !frame.ignoring;
            frame.else_seen = true;
            Ok(())
        }
        Directive::Elseif(compare) => {
            let Some(frame) = prepare_elseif(stack, kw_span)? else {
                return Ok(());
            };
            let condition = build_condition(segment, base, file, env, kw_span, false, syntax)?;
            frame.ignoring = !condition.numeric(compare, sinks.warnings)?;
            Ok(())
        }
        Directive::Open(kind) => {
            if !emitting(stack) {
                apply_open_skipped(stack, kw_span);
                return Ok(());
            }
            let condition = build_condition(
                segment,
                base,
                file,
                env,
                kw_span,
                matches!(kind, OpenKind::CString { .. }),
                syntax,
            )?;
            apply_open(stack, &condition, kind, sinks.warnings)
        }
    }
}

/// Tokenizes a directive line in full, ready for operand evaluation.
fn build_condition<'a>(
    segment: &'a str,
    base: u32,
    file: FileId,
    env: &'a Environment,
    kw_span: Span,
    invalid_escape_is_malformed: bool,
    syntax: Syntax,
) -> Result<Condition<'a>> {
    let tokens = lex(segment, file, syntax)
        .map_err(|error| map_lex_error(error, base, invalid_escape_is_malformed))?;
    Ok(Condition {
        segment,
        tokens,
        env,
        base,
        file,
        kw_span,
    })
}

/// Checks that a no-operand directive is followed only by blanks, a comment, or end of line.
fn validate_no_operand(segment: &str, base: u32, file: FileId, syntax: Syntax) -> Result<()> {
    let tokens = lex(segment, file, syntax)
        .map_err(|error| Error::new(ErrorKind::MalformedCondition, shift_span(error.span, base)))?;
    let mut rest = tokens.iter();
    let _keyword = rest.next();
    if let Some(token) = next_before_line_end(&mut rest) {
        return Err(Error::new(
            ErrorKind::MalformedCondition,
            shift_span(token.span, base),
        ));
    }
    Ok(())
}

/// Returns `true` if the innermost open conditional (if any) is currently emitting input.
fn emitting(stack: &FrameStack) -> bool {
    stack.last().is_none_or(|frame| !frame.ignoring)
}

/// Translates a segment-relative span into a span over the whole input source.
fn shift_span(span: Span, base: u32) -> Span {
    Span::new(
        span.file(),
        span.start().saturating_add(base),
        span.end().saturating_add(base),
    )
}

/// Applies an `.endif`/`.endc`, closing the innermost conditional.
fn apply_endif(stack: &mut FrameStack, kw_span: Span) -> Result<()> {
    if stack.pop().is_some() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::EndifWithoutIf, kw_span))
    }
}

/// Applies `.elseif` state that does not require evaluating the operand, returning the active
/// frame when the `.elseif` operand still needs evaluation.
fn prepare_elseif(stack: &mut FrameStack, kw_span: Span) -> Result<Option<&mut Frame>> {
    match stack.last_mut() {
        None => Err(Error::new(ErrorKind::ElseifWithoutIf, kw_span)),
        Some(frame) => {
            if frame.else_seen {
                return Err(Error::new(ErrorKind::ElseifAfterElse, kw_span));
            }
            if frame.dead_tree || !frame.ignoring {
                frame.dead_tree = true;
                frame.ignoring = true;
                return Ok(None);
            }
            Ok(Some(frame))
        }
    }
}

/// Applies a block-opening `.if`-family directive, pushing a new conditional frame.
fn apply_open(
    stack: &mut FrameStack,
    condition: &Condition<'_>,
    kind: OpenKind,
    warnings: &mut WarningSink,
) -> Result<()> {
    stack.push(Frame {
        else_seen: false,
        ignoring: !condition.open(kind, warnings)?,
        dead_tree: false,
        open_span: condition.kw_span,
    });
    Ok(())
}

/// Opens a nested conditional inside a skipped branch without parsing its operand.
fn apply_open_skipped(stack: &mut FrameStack, open_span: Span) {
    stack.push(Frame {
        else_seen: false,
        ignoring: true,
        dead_tree: true,
        open_span,
    });
}

/// A fully tokenized conditional directive line, with the context to evaluate its operand.
struct Condition<'a> {
    segment: &'a str,
    tokens: Vec<Token>,
    env: &'a Environment,
    base: u32,
    file: FileId,
    kw_span: Span,
}

impl Condition<'_> {
    /// The tokens following the directive keyword.
    fn rest(&self) -> &[Token] {
        self.tokens.get(1..).unwrap_or(&[])
    }

    /// Evaluates whether a block-opening directive's branch should be assembled.
    fn open(&self, kind: OpenKind, warnings: &mut WarningSink) -> Result<bool> {
        match kind {
            OpenKind::Numeric(compare) => self.numeric(compare, warnings),
            OpenKind::Defined { negate } => self.defined(negate),
            OpenKind::Blank { negate } => Ok(self.blank(negate)),
            OpenKind::Mri { negate } => self.mri(negate),
            OpenKind::CString { negate } => self.cstring(negate),
        }
    }

    /// Evaluates a numeric `.if`-family operand and compares it against zero.
    fn numeric(&self, compare: Compare, warnings: &mut WarningSink) -> Result<bool> {
        let rest = self.rest();
        let (expr, consumed) = parse_one(rest, self.segment, self.file)
            .map_err(|error| map_expr_error(error, self.base, self.kw_span))?;
        let trailing = rest.get(consumed..).unwrap_or(&[]);
        let mut trailing = trailing.iter();
        if let Some(token) = next_before_line_end(&mut trailing) {
            return Err(Error::new(
                ErrorKind::InvalidExpression,
                shift_span(token.span, self.base),
            ));
        }
        if combines_different_sections(&expr, self.env) {
            return Err(Error::new(ErrorKind::DifferentSections, self.kw_span));
        }
        let mut warning_error = None;
        let resolved = eval_with_warnings(&expr, &|name| self.env.value(name), &mut |kind| {
            if let Err(error) = warnings.push(Warning {
                kind,
                span: self.kw_span,
            }) {
                warning_error.get_or_insert(error);
            }
        });
        if let Some(error) = warning_error {
            return Err(error);
        }
        resolved
            .map(|value| compare_zero(compare, value))
            .ok_or_else(|| Error::new(ErrorKind::NonConstantExpression, self.kw_span))
    }

    /// Evaluates `.ifdef`/`.ifndef` against the environment's defined symbols.
    fn defined(&self, negate: bool) -> Result<bool> {
        let mut tokens = self.rest().iter();
        let Some(token) = next_before_line_end(&mut tokens) else {
            return Err(Error::new(ErrorKind::MalformedCondition, self.kw_span));
        };
        if token.kind != TokenKind::Symbol {
            return Err(self.malformed_at(token));
        }
        if let Some(extra) = next_before_line_end(&mut tokens) {
            return Err(self.malformed_at(extra));
        }
        let is_defined = self.env.defined(token.lexeme(self.segment));
        Ok(is_defined ^ negate)
    }

    /// Evaluates `.ifb`/`.ifnb` against whether the operand is blank.
    fn blank(&self, negate: bool) -> bool {
        let text = operand_text(&self.tokens, self.segment);
        let trimmed = skip_whitespace(text);
        let blank = trimmed.is_empty() || trimmed.starts_with(';');
        blank ^ negate
    }

    /// Evaluates `.ifc`/`.ifnc` using the GAS optionally-single-quoted string rules.
    fn mri(&self, negate: bool) -> Result<bool> {
        let text = operand_text(&self.tokens, self.segment);
        let (first, rest) = mri_string(text, ',');
        let after = rest
            .strip_prefix(',')
            .ok_or_else(|| Error::new(ErrorKind::MalformedCondition, self.kw_span))?;
        let (second, _trailing) = mri_string(after, ';');
        Ok((first == second) ^ negate)
    }

    /// Evaluates `.ifeqs`/`.ifnes` comparing two double-quoted C strings.
    fn cstring(&self, negate: bool) -> Result<bool> {
        let mut tokens = self.rest().iter();
        let Some(first) = next_before_line_end(&mut tokens) else {
            return Err(Error::new(ErrorKind::MalformedCondition, self.kw_span));
        };
        if first.kind != TokenKind::String {
            return Err(self.malformed_at(first));
        }
        let Some(comma) = next_before_line_end(&mut tokens) else {
            return Err(Error::new(ErrorKind::MalformedCondition, self.kw_span));
        };
        if comma.kind != TokenKind::Comma {
            return Err(self.malformed_at(comma));
        }
        let Some(second) = next_before_line_end(&mut tokens) else {
            return Err(Error::new(ErrorKind::MalformedCondition, self.kw_span));
        };
        if second.kind != TokenKind::String {
            return Err(self.malformed_at(second));
        }
        if let Some(extra) = next_before_line_end(&mut tokens) {
            return Err(self.malformed_at(extra));
        }
        // The lexer already validated both operands as well-formed string tokens (invalid
        // escapes are rejected during tokenization), so decoding cannot fail here.
        let left = decode_string(first.lexeme(self.segment)).ok();
        let right = decode_string(second.lexeme(self.segment)).ok();
        Ok((left == right) ^ negate)
    }

    /// Builds a malformed-operand error at a token in this condition.
    fn malformed_at(&self, token: Token) -> Error {
        Error::new(
            ErrorKind::MalformedCondition,
            shift_span(token.span, self.base),
        )
    }
}

fn combines_different_sections(expr: &Expr, environment: &Environment) -> bool {
    match expr {
        Expr::Binary { op, lhs, rhs } => {
            let crosses = matches!(
                op,
                BinaryOp::Sub
                    | BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Gt
                    | BinaryOp::Le
                    | BinaryOp::Ge
            ) && normalized_symbol(lhs, environment)
                .zip(normalized_symbol(rhs, environment))
                .and_then(|(left, right)| {
                    environment
                        .symbol_section(left)
                        .zip(environment.symbol_section(right))
                })
                .is_some_and(|(left, right)| left != right);
            crosses
                || combines_different_sections(lhs, environment)
                || combines_different_sections(rhs, environment)
        }
        Expr::Unary { expr, .. } | Expr::Reloc { expr, .. } => {
            combines_different_sections(expr, environment)
        }
        Expr::Integer(_) | Expr::BigInteger(_) | Expr::Symbol { .. } | Expr::Dot(_) => false,
    }
}

fn normalized_symbol<'a>(expr: &'a Expr, environment: &Environment) -> Option<&'a str> {
    match expr {
        Expr::Symbol { name, .. } if environment.value(name).is_none() => Some(name),
        Expr::Unary {
            op: UnaryOp::Pos,
            expr,
        } => normalized_symbol(expr, environment),
        Expr::Binary {
            op: BinaryOp::Add,
            lhs,
            rhs,
        } => {
            if normalized_symbol(lhs, environment).is_some()
                && eval(rhs, &|name| environment.value(name)).is_some()
            {
                normalized_symbol(lhs, environment)
            } else if eval(lhs, &|name| environment.value(name)).is_some() {
                normalized_symbol(rhs, environment)
            } else {
                None
            }
        }
        Expr::Binary {
            op: BinaryOp::Sub,
            lhs,
            rhs,
        } if eval(rhs, &|name| environment.value(name)).is_some() => {
            normalized_symbol(lhs, environment)
        }
        Expr::Integer(_)
        | Expr::BigInteger(_)
        | Expr::Symbol { .. }
        | Expr::Dot(_)
        | Expr::Unary { .. }
        | Expr::Binary { .. }
        | Expr::Reloc { .. } => None,
    }
}

/// Applies a signed comparison of `value` against zero.
fn compare_zero(compare: Compare, value: i128) -> bool {
    match compare {
        Compare::Ne => value != 0,
        Compare::Eq => value == 0,
        Compare::Lt => value < 0,
        Compare::Le => value <= 0,
        Compare::Gt => value > 0,
        Compare::Ge => value >= 0,
    }
}

/// Maps an expression parser/evaluator error onto a conditional error over the whole source.
fn map_expr_error(error: stratum_gas_expr::Error, base: u32, fallback: Span) -> Error {
    let span = error.span.map_or(fallback, |span| shift_span(span, base));
    Error::new(ErrorKind::InvalidExpression, span)
}

/// Maps a lexer error from scanning a directive line.
fn map_lex_error(
    error: stratum_gas_lexer::Error,
    base: u32,
    invalid_escape_is_malformed: bool,
) -> Error {
    let kind = if invalid_escape_is_malformed && error.kind == LexerErrorKind::InvalidEscape {
        ErrorKind::MalformedCondition
    } else {
        ErrorKind::InvalidExpression
    };
    Error::new(kind, shift_span(error.span, base))
}

/// Returns the next token before a statement separator, physical newline, or EOF.
fn next_before_line_end(tokens: &mut core::slice::Iter<'_, Token>) -> Option<Token> {
    let token = tokens.next()?;
    if matches!(token.kind, TokenKind::Newline | TokenKind::Eof) {
        return None;
    }
    Some(*token)
}

/// Returns the raw operand text of a directive line: the bytes after the keyword up to the last
/// meaningful token, which excludes the trailing newline and any end-of-line comment.
fn operand_text<'a>(tokens: &[Token], segment: &'a str) -> &'a str {
    let start = tokens.first().map_or(0, |token| token.span.end() as usize);
    let end = tokens
        .iter()
        .rev()
        .find(|token| !matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
        .map_or(start, |token| token.span.end() as usize);
    if end > start {
        segment.get(start..end).unwrap_or("")
    } else {
        ""
    }
}

/// Trims leading GAS whitespace (spaces, tabs, carriage returns).
fn skip_whitespace(input: &str) -> &str {
    input.trim_start_matches([' ', '\t', '\r'])
}

/// Reads one GAS `.ifc`-style string, returning it and the unconsumed remainder.
///
/// A string may be single-quoted (with `''` denoting an embedded quote) or unquoted, in which
/// case it runs to `terminator` or a `;` statement separator and its trailing whitespace is
/// dropped. Leading whitespace is always skipped first.
fn mri_string(input: &str, terminator: char) -> (String, &str) {
    let trimmed = skip_whitespace(input);
    if let Some(after_quote) = trimmed.strip_prefix('\'') {
        return quoted_mri_string(after_quote);
    }
    let stop = trimmed
        .char_indices()
        .find(|&(_, ch)| ch == terminator || ch == ';')
        .map_or(trimmed.len(), |(index, _)| index);
    let head = trimmed.get(..stop).unwrap_or("");
    let tail = trimmed.get(stop..).unwrap_or("");
    let content = head.trim_end_matches([' ', '\t', '\r']).to_string();
    (content, tail)
}

/// Reads the body of a single-quoted `.ifc` string, given the text after the opening quote.
fn quoted_mri_string(after_quote: &str) -> (String, &str) {
    let mut content = String::new();
    let mut rest = after_quote;
    loop {
        let mut chars = rest.chars();
        match chars.next() {
            None | Some(';') => break,
            Some('\'') => {
                let tail = chars.as_str();
                if let Some(after_escaped) = tail.strip_prefix('\'') {
                    content.push('\'');
                    rest = after_escaped;
                } else {
                    rest = tail;
                    break;
                }
            }
            Some(ch) => {
                content.push(ch);
                rest = chars.as_str();
            }
        }
    }
    (content, skip_whitespace(rest))
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_CONDITIONAL_DIAGNOSTICS, Resolver, Warning, WarningSink, normalized_symbol, resolve,
        resolve_with_syntax,
    };
    use crate::alloc_prelude::*;
    use crate::environment::Environment;
    use crate::error::ErrorKind;
    #[cfg(not(target_has_atomic = "ptr"))]
    use alloc::rc::Rc as Arc;
    #[cfg(target_has_atomic = "ptr")]
    use alloc::sync::Arc;
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_expr::{BinaryOp, EvalWarning, Expr};
    use stratum_gas_lexer::Syntax;

    fn run(source: &str) -> String {
        resolve(source, &Environment::new()).unwrap()
    }

    fn run_env(source: &str, env: &Environment) -> String {
        resolve(source, env).unwrap()
    }

    fn fail(source: &str) -> ErrorKind {
        resolve(source, &Environment::new()).unwrap_err().kind
    }

    #[test]
    fn passes_non_conditional_lines_through_verbatim() {
        let source = "movq %rax, %rbx\n  nop\nret\n";
        assert_eq!(run(source), source);
    }

    #[test]
    fn blank_and_non_symbol_lines_pass_through() {
        let source = ".if 1\n\n1:\n# comment only\n.endif\n";
        assert_eq!(run(source), "\n1:\n# comment only\n");
    }

    #[test]
    fn non_symbol_first_token_is_never_a_directive() {
        assert_eq!(run("1: nop\n"), "1: nop\n");
    }

    #[test]
    fn empty_source_is_empty() {
        assert_eq!(run(""), "");
    }

    #[test]
    fn last_line_without_newline_is_preserved() {
        assert_eq!(run("a\nb"), "a\nb");
    }

    #[test]
    fn if_true_keeps_body_and_drops_directives() {
        assert_eq!(run(".if 1\nkept\n.endif\n"), "kept\n");
    }

    #[test]
    fn same_line_conditionals_honor_statement_separators() {
        assert_eq!(run(".if 1; kept; .else; dropped; .endif\n"), " kept;");
        assert_eq!(run(".if 0; dropped; .elseif 1; kept; .endif\n"), " kept;");
    }

    #[test]
    fn same_line_scanning_respects_strings_and_comments() {
        let source = concat!(
            ".if 1; .ascii \".else; .endif\"; # .else; .endif\n",
            "/* .else; */ .byte 1; .endif\n",
        );
        assert_eq!(
            run(source),
            concat!(
                " .ascii \".else; .endif\";",
                " # .else; .endif\n",
                "/* .else; */ .byte 1;",
            )
        );
    }

    #[test]
    fn same_line_diagnostic_spans_remain_source_relative() {
        let source = ".if 1; .else unexpected; .endif\n";
        let error = resolve(source, &Environment::new()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::MalformedCondition);
        assert_eq!(
            error.span.start(),
            u32::try_from(source.find("unexpected").unwrap()).unwrap()
        );
    }

    #[test]
    fn same_line_resolution_scales_linearly() {
        const COUNT: usize = 10_000;
        let source = ".if 0; hidden; .else; kept; .endif;".repeat(COUNT);
        let expected = " kept;".repeat(COUNT);
        assert_eq!(run(&source), expected);
    }

    #[test]
    fn if_false_drops_body() {
        assert_eq!(run(".if 0\ngone\n.endif\nafter\n"), "after\n");
    }

    #[test]
    fn endc_closes_like_endif() {
        assert_eq!(run(".if 1\nkept\n.endc\n"), "kept\n");
    }

    #[test]
    fn directive_keywords_are_case_insensitive() {
        assert_eq!(run(".IF 1\nkept\n.EndIf\n"), "kept\n");
    }

    #[test]
    fn indented_directives_are_recognized() {
        assert_eq!(run("    .if 1\n  body\n\t.endif\n"), "  body\n");
    }

    #[test]
    fn ifne_and_ifeq() {
        assert_eq!(run(".ifne 5\nx\n.endif\n"), "x\n");
        assert_eq!(run(".ifne 0\nx\n.endif\n"), "");
        assert_eq!(run(".ifeq 0\ny\n.endif\n"), "y\n");
        assert_eq!(run(".ifeq 5\ny\n.endif\n"), "");
    }

    #[test]
    fn signed_comparisons_against_zero() {
        assert_eq!(run(".ifgt 1\na\n.endif\n"), "a\n");
        assert_eq!(run(".ifgt -1\na\n.endif\n"), "");
        assert_eq!(run(".ifge 0\nb\n.endif\n"), "b\n");
        assert_eq!(run(".ifge -1\nb\n.endif\n"), "");
        assert_eq!(run(".iflt -1\nc\n.endif\n"), "c\n");
        assert_eq!(run(".iflt 0\nc\n.endif\n"), "");
        assert_eq!(run(".ifle 0\nd\n.endif\n"), "d\n");
        assert_eq!(run(".ifle 1\nd\n.endif\n"), "");
    }

    #[test]
    fn numeric_expression_uses_environment_values() {
        let env = Environment::new().with_value("WIDTH", 4);
        assert_eq!(run_env(".if WIDTH - 4\nx\n.endif\n", &env), "");
        assert_eq!(run_env(".if WIDTH\nx\n.endif\n", &env), "x\n");
    }

    #[test]
    fn normalized_symbol_accepts_absolute_addends_on_either_side() {
        let environment = Environment::new().with_value("absolute", 4);
        let symbol = |name: &str| Expr::Symbol {
            name: String::from(name),
            span: Span::point(FileId::from_raw(0), 0),
        };
        let left = Expr::binary(BinaryOp::Add, symbol("relative"), symbol("absolute"));
        assert_eq!(normalized_symbol(&left, &environment), Some("relative"));
        let right = Expr::binary(BinaryOp::Add, symbol("absolute"), symbol("relative"));
        assert_eq!(normalized_symbol(&right, &environment), Some("relative"));
        let unresolved = Expr::binary(BinaryOp::Add, symbol("left"), symbol("right"));
        assert_eq!(normalized_symbol(&unresolved, &environment), None);
        let subtracted = Expr::binary(BinaryOp::Sub, symbol("relative"), symbol("absolute"));
        assert_eq!(
            normalized_symbol(&subtracted, &environment),
            Some("relative")
        );
    }

    #[test]
    fn numeric_conditions_reject_known_cross_section_symbol_operations() {
        let mut environment = Environment::new();
        environment.define_label("text");
        environment.select_section(".data");
        environment.define_label("data");
        for operator in ["-", "==", "!=", "<", ">", "<=", ">="] {
            let source = format!(".if +text+0 {operator} data-0\nkept\n.endif\n");
            assert_eq!(
                resolve(&source, &environment).unwrap_err().kind,
                ErrorKind::DifferentSections,
                "operator: {operator}",
            );
        }
        assert_eq!(
            resolve(".if text != 0\nkept\n.endif\n", &environment).unwrap(),
            "kept\n"
        );
    }

    #[test]
    fn else_branch_selection() {
        assert_eq!(run(".if 1\nt\n.else\nf\n.endif\n"), "t\n");
        assert_eq!(run(".if 0\nt\n.else\nf\n.endif\n"), "f\n");
    }

    #[test]
    fn elseif_chain_picks_first_match() {
        let source = ".if 0\na\n.elseif 0\nb\n.elseif 1\nc\n.else\nd\n.endif\n";
        assert_eq!(run(source), "c\n");
    }

    #[test]
    fn elseif_after_match_is_not_taken() {
        let source = ".if 1\na\n.elseif 1\nb\n.else\nc\n.endif\n";
        assert_eq!(run(source), "a\n");
    }

    #[test]
    fn elseif_after_match_does_not_parse_operand() {
        let source = ".if 1\na\n.elseif \"unterminated\nb\n.endif\n";
        assert_eq!(run(source), "a\n");
    }

    #[test]
    fn else_after_no_match_is_taken() {
        let source = ".if 0\na\n.elseif 0\nb\n.else\nc\n.endif\n";
        assert_eq!(run(source), "c\n");
    }

    #[test]
    fn nested_conditionals_active() {
        let source = ".if 1\nouter\n.if 1\ninner\n.endif\ntail\n.endif\n";
        assert_eq!(run(source), "outer\ninner\ntail\n");
    }

    #[test]
    fn nested_inactive_inner_is_dropped() {
        let source = ".if 1\nouter\n.if 0\ninner\n.endif\ntail\n.endif\n";
        assert_eq!(run(source), "outer\ntail\n");
    }

    #[test]
    fn inactive_branch_does_not_evaluate_nested_conditions() {
        let source =
            ".if 0\n.ifeq 1/0\nx\n.else\ny\n.endif\n.if undefined\nz\n.endif\n.endif\nlast\n";
        assert_eq!(run(source), "last\n");
    }

    #[test]
    fn inactive_branch_does_not_lex_nested_operands() {
        let source = ".if 0\n.ifeqs \"unterminated\nx\n.endif\n.endif\nlast\n";
        assert_eq!(run(source), "last\n");
    }

    #[test]
    fn inactive_branch_balances_deep_nesting() {
        let source = ".if 0\n.if 1\n.if 1\nx\n.endif\n.endif\n.endif\nkept\n";
        assert_eq!(run(source), "kept\n");
    }

    #[test]
    fn ifdef_and_ifndef() {
        let env = Environment::new().with_defined("HAVE");
        assert_eq!(run_env(".ifdef HAVE\nx\n.endif\n", &env), "x\n");
        assert_eq!(run_env(".ifdef MISSING\nx\n.endif\n", &env), "");
        assert_eq!(run_env(".ifndef MISSING\ny\n.endif\n", &env), "y\n");
        assert_eq!(run_env(".ifndef HAVE\ny\n.endif\n", &env), "");
    }

    #[test]
    fn ifnotdef_is_ifndef() {
        let env = Environment::new().with_defined("HAVE");
        assert_eq!(run_env(".ifnotdef MISSING\nok\n.endif\n", &env), "ok\n");
        assert_eq!(run_env(".ifnotdef HAVE\nno\n.endif\n", &env), "");
    }

    #[test]
    fn ifb_and_ifnb() {
        assert_eq!(run(".ifb\nblank\n.endif\n"), "blank\n");
        assert_eq!(run(".ifb    \nblank\n.endif\n"), "blank\n");
        assert_eq!(run(".ifb x\nblank\n.endif\n"), "");
        assert_eq!(run(".ifnb x\nfull\n.endif\n"), "full\n");
        assert_eq!(run(".ifnb\nfull\n.endif\n"), "");
    }

    #[test]
    fn ifb_treats_statement_separator_as_blank() {
        assert_eq!(run(".ifb ;\nblank\n.endif\n"), "blank\n");
    }

    #[test]
    fn ifc_unquoted_compare() {
        assert_eq!(run(".ifc abc,abc\nsame\n.endif\n"), "same\n");
        assert_eq!(run(".ifc abc,xyz\nsame\n.endif\n"), "");
        assert_eq!(run(".ifnc abc,xyz\ndiff\n.endif\n"), "diff\n");
        assert_eq!(run(".ifnc abc,abc\ndiff\n.endif\n"), "");
    }

    #[test]
    fn ifc_unquoted_trims_surrounding_whitespace() {
        assert_eq!(run(".ifc  a , a\nsame\n.endif\n"), "same\n");
    }

    #[test]
    fn ifc_quoted_strings() {
        assert_eq!(run(".ifc 'a b','a b'\nsame\n.endif\n"), "same\n");
        assert_eq!(run(".ifc 'a b','a c'\nsame\n.endif\n"), "");
        assert_eq!(run(".ifc 'a b',a b\nsame\n.endif\n"), "same\n");
    }

    #[test]
    fn ifc_quoted_embedded_quote() {
        assert_eq!(run(".ifc 'a''b','a''b'\nsame\n.endif\n"), "same\n");
    }

    #[test]
    fn ifc_unquoted_second_stops_at_statement_separator_and_resumes_assembly() {
        assert_eq!(run(".ifc a,a;trailing\nsame\n.endif\n"), "trailing\nsame\n");
        assert_eq!(run(".ifc a,b;a\nsame\n.endif\n"), "");
    }

    #[test]
    fn ifeqs_and_ifnes() {
        assert_eq!(run(".ifeqs \"abc\",\"abc\"\nsame\n.endif\n"), "same\n");
        assert_eq!(run(".ifeqs \"abc\",\"xyz\"\nsame\n.endif\n"), "");
        assert_eq!(run(".ifnes \"abc\",\"xyz\"\ndiff\n.endif\n"), "diff\n");
        assert_eq!(run(".ifnes \"abc\",\"abc\"\ndiff\n.endif\n"), "");
    }

    #[test]
    fn ifeqs_decodes_escapes() {
        assert_eq!(run(".ifeqs \"a\\tb\",\"a\\tb\"\nsame\n.endif\n"), "same\n");
    }

    #[test]
    fn comment_on_directive_line_is_not_part_of_operand() {
        assert_eq!(run(".ifb   # a comment\nblank\n.endif\n"), "blank\n");
        assert_eq!(run(".if 1 # a comment\nkept\n.endif\n"), "kept\n");
        assert_eq!(run(".ifdef HAVE # a comment\nkept\n.endif\n"), "");
        assert_eq!(
            run(".if 1\nkept\n.else # a comment\n.endif # c\n"),
            "kept\n"
        );
    }

    #[test]
    fn target_comments_are_honored_on_conditional_directives() {
        let arm = Syntax {
            comment_chars: "@",
            line_comment_chars: "#",
            ..Syntax::gnu_default()
        };
        assert_eq!(
            resolve_with_syntax(
                ".if 1 @ Arm comment\nkept\n.endif @ Arm comment\n",
                &Environment::new(),
                arm,
            )
            .unwrap(),
            "kept\n"
        );

        let aarch64 = Syntax {
            comment_chars: "",
            line_comment_chars: "#",
            slash_slash_comments: true,
            ..Syntax::gnu_default()
        };
        let mut resolver = Resolver::new();
        assert!(
            resolver
                .process_segment_with_syntax(
                    ".if 1 // AArch64 comment\n",
                    &Environment::new(),
                    aarch64
                )
                .unwrap()
                .is_none()
        );
        assert_eq!(
            resolver
                .process_segment_with_syntax("kept\n", &Environment::new(), aarch64)
                .unwrap(),
            Some(String::from("kept\n"))
        );
        assert!(
            resolver
                .process_segment_with_syntax(".endif // comment\n", &Environment::new(), aarch64)
                .unwrap()
                .is_none()
        );
        resolver.finish().unwrap();
    }

    #[test]
    fn target_statement_separators_drive_conditional_transitions() {
        let syntax = Syntax {
            comment_chars: ";",
            statement_separators: "|",
            ..Syntax::gnu_default()
        };
        let source = concat!(
            ".if 0| hidden | .else| kept | .endif\n",
            ".if 1| .ascii \"quoted|separator\" | .endif\n",
            ".ifc same,same| mri-kept | .endif\n",
            "; .if 0| comment-hidden-transition\n",
        );
        assert_eq!(
            resolve_with_syntax(source, &Environment::new(), syntax).unwrap(),
            concat!(
                " kept | .ascii \"quoted|separator\" |",
                " mri-kept |",
                "; .if 0| comment-hidden-transition\n",
            )
        );
    }

    #[test]
    fn seeded_target_comments_drive_conditional_transitions() {
        for (syntax, source) in [
            (
                Syntax {
                    statement_separators: ";`",
                    slash_slash_comments: true,
                    ..Syntax::gnu_default()
                },
                ".if 1 // BPF comment\nkept\n.endif # comment\n",
            ),
            (
                Syntax {
                    comment_chars: "",
                    line_comment_chars: "#",
                    statement_separators: ";{}",
                    slash_slash_comments: true,
                    ..Syntax::gnu_default()
                },
                ".if 1 // IA-64 comment\nkept\n.endif // comment\n",
            ),
            (
                Syntax {
                    comment_chars: ";",
                    line_comment_chars: "#",
                    statement_separators: "",
                    symbol_start_chars: "$",
                    symbol_continue_chars: "$",
                    ..Syntax::gnu_default()
                },
                ".if 1 ; D10V/D30V comment\nkept\n.endif ; comment\n",
            ),
            (
                Syntax {
                    comment_chars: "#/",
                    line_comment_chars: "#/",
                    ..Syntax::gnu_default()
                },
                ".if 1 / PDP-11 comment\nkept\n.endif # comment\n",
            ),
            (
                Syntax {
                    comment_chars: "!/",
                    line_comment_chars: "/!#",
                    ..Syntax::gnu_default()
                },
                ".if 1 ! PJ comment\nkept\n.endif / comment\n",
            ),
            (
                Syntax {
                    comment_chars: "%!",
                    line_comment_chars: "*#",
                    ..Syntax::gnu_default()
                },
                ".if 1 % MMIX comment\nkept\n.endif ! comment\n",
            ),
        ] {
            assert_eq!(
                resolve_with_syntax(source, &Environment::new(), syntax).unwrap(),
                "kept\n"
            );
        }
    }

    #[test]
    fn endif_without_if_errors() {
        assert_eq!(fail(".endif\n"), ErrorKind::EndifWithoutIf);
    }

    #[test]
    fn else_without_if_errors() {
        assert_eq!(fail(".else\n"), ErrorKind::ElseWithoutIf);
        assert_eq!(fail(".else extra\n"), ErrorKind::ElseWithoutIf);
    }

    #[test]
    fn elseif_without_if_errors() {
        assert_eq!(fail(".elseif 1\n"), ErrorKind::ElseifWithoutIf);
    }

    #[test]
    fn duplicate_else_errors() {
        assert_eq!(
            fail(".if 1\n.else\n.else\n.endif\n"),
            ErrorKind::ElseAfterElse
        );
        assert_eq!(
            fail(".if 1\n.else\n.else extra\n.endif\n"),
            ErrorKind::ElseAfterElse
        );
    }

    #[test]
    fn elseif_after_else_errors() {
        assert_eq!(
            fail(".if 1\n.else\n.elseif 1\n.endif\n"),
            ErrorKind::ElseifAfterElse
        );
    }

    #[test]
    fn unterminated_conditional_errors() {
        assert_eq!(fail(".if 1\nbody\n"), ErrorKind::UnterminatedConditional);
    }

    #[test]
    fn invalid_expression_from_parser() {
        assert_eq!(fail(".if )\nx\n.endif\n"), ErrorKind::InvalidExpression);
    }

    #[test]
    fn invalid_expression_from_evaluation() {
        for expression in [
            "1/0",
            "1%0",
            "1<<64",
            "1<<-1",
            "0 && (1/0)",
            "340282366920938463463374607431768211455 == 0",
            "1 << 340282366920938463463374607431768211455",
        ] {
            assert_eq!(
                fail(&format!(".if {expression}\nx\n.endif\n")),
                ErrorKind::InvalidExpression,
                "{expression}"
            );
        }
    }

    #[test]
    fn incremental_resolver_uses_bignum_substitution_and_retains_warnings() {
        let env = Environment::new();
        let mut equality = Resolver::new();
        assert!(
            equality
                .process_segment(".if 340282366920938463463374607431768211455 == 0\n", &env,)
                .unwrap()
                .is_none()
        );
        assert!(equality.is_emitting());
        assert_eq!(
            equality.process_segment("kept\n", &env).unwrap(),
            Some(String::from("kept\n"))
        );
        assert!(
            equality
                .process_segment(".endif\n", &env)
                .unwrap()
                .is_none()
        );
        equality.finish().unwrap();
        assert_eq!(
            equality.take_warnings(),
            [Warning {
                kind: EvalWarning::LeftOperandIsBignum,
                span: Span::new(FileId::from_raw(0), 0, 3),
            }]
        );
        assert_eq!(equality.take_warnings(), []);

        let mut shift = Resolver::new();
        shift
            .process_segment(".if 1 << 340282366920938463463374607431768211455\n", &env)
            .unwrap();
        assert!(shift.is_emitting());
        assert_eq!(
            shift.take_warnings().first().map(|warning| warning.kind),
            Some(EvalWarning::RightOperandIsBignum)
        );
    }

    #[test]
    fn conditional_warning_sink_reserves_one_terminal_resource_diagnostic() {
        let span = Span::point(FileId::from_raw(0), 7);
        let warning = Warning {
            kind: EvalWarning::LeftOperandIsBignum,
            span,
        };
        let mut warnings = WarningSink::with_limit(4);
        for _ in 0..3 {
            warnings.push(warning).unwrap();
        }
        let error = warnings.push(warning).unwrap_err();
        assert_eq!(error.kind, ErrorKind::ResourceLimit);
        assert_eq!(error.span, span);
        assert_eq!(warnings.entries.len(), 3);
        assert!(warnings.truncated);

        // Taking the retained prefix does not reset the translation-unit budget.
        assert_eq!(warnings.take().len(), 3);
        assert_eq!(
            warnings.push(warning).unwrap_err().kind,
            ErrorKind::ResourceLimit
        );
        assert_eq!(warnings.entries, []);
    }

    #[test]
    fn a_million_conditional_warning_attempts_remain_allocation_bounded() {
        let span = Span::point(FileId::from_raw(0), 0);
        let warning = Warning {
            kind: EvalWarning::LeftOperandIsBignum,
            span,
        };
        let mut warnings = WarningSink::default();
        for _ in 0..1_000_000 {
            let _bounded = warnings.push(warning);
        }
        assert_eq!(warnings.entries.len(), MAX_CONDITIONAL_DIAGNOSTICS - 1);
        assert_eq!(warnings.remaining, 0);
        assert!(warnings.truncated);
    }

    #[test]
    fn conditional_warning_reservation_failure_is_a_resource_error() {
        let span = Span::point(FileId::from_raw(0), 0);
        let mut warnings = WarningSink::with_limit(2);
        warnings.reserve_amount = usize::MAX;
        let error = warnings
            .push(Warning {
                kind: EvalWarning::LeftOperandIsBignum,
                span,
            })
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::ResourceLimit);
        assert_eq!(warnings.entries, []);
        assert!(warnings.truncated);
    }

    #[test]
    fn numeric_warning_sink_failure_propagates_from_the_condition() {
        let mut resolver = Resolver::new();
        resolver.warnings = WarningSink::with_limit(1);
        let error = resolver
            .process_segment(".if 1 / 0\n", &Environment::new())
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::ResourceLimit);
        assert!(resolver.warnings.truncated);
        assert_eq!(resolver.warnings.entries, []);
    }

    #[test]
    fn cstring_invalid_escape_is_a_malformed_condition() {
        assert_eq!(
            fail(concat!(r#".ifeqs '\x,"x""#, "\n.endif\n")),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn invalid_expression_in_elseif() {
        assert_eq!(
            fail(".if 0\n.elseif )\n.endif\n"),
            ErrorKind::InvalidExpression
        );
    }

    #[test]
    fn numeric_trailing_operand_errors() {
        assert_eq!(fail(".if 1 2\nx\n.endif\n"), ErrorKind::InvalidExpression);
    }

    #[test]
    fn non_constant_expression_errors() {
        assert_eq!(
            fail(".if undefined_symbol\nx\n.endif\n"),
            ErrorKind::NonConstantExpression
        );
    }

    #[test]
    fn malformed_ifdef_without_symbol_errors() {
        assert_eq!(
            fail(".ifdef 123\nx\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn malformed_ifdef_extra_symbol_errors() {
        assert_eq!(
            fail(".ifdef HAVE EXTRA\nx\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn malformed_no_operand_directives_reject_operands() {
        assert_eq!(
            fail(".if 1\n.else extra\n.endif\n"),
            ErrorKind::MalformedCondition
        );
        assert_eq!(fail(".if 1\n.endif extra\n"), ErrorKind::MalformedCondition);
        assert_eq!(fail(".if 1\n.endc extra\n"), ErrorKind::MalformedCondition);
    }

    #[test]
    fn malformed_ifc_without_comma_errors() {
        assert_eq!(fail(".ifc abc\nx\n.endif\n"), ErrorKind::MalformedCondition);
    }

    #[test]
    fn malformed_ifc_quoted_without_comma_errors() {
        assert_eq!(
            fail(".ifc 'abc\nx\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn ifc_quoted_statement_separator_breaks_string() {
        assert_eq!(
            fail(".ifc 'a;b',x\nu\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn malformed_ifeqs_without_strings_errors() {
        assert_eq!(
            fail(".ifeqs abc,def\nx\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn malformed_ifeqs_missing_operands_or_extra_errors() {
        assert_eq!(
            fail(".ifeqs \"a\"\nx\n.endif\n"),
            ErrorKind::MalformedCondition
        );
        assert_eq!(
            fail(".ifeqs \"a\",abc\nx\n.endif\n"),
            ErrorKind::MalformedCondition
        );
        assert_eq!(
            fail(".ifeqs \"a\",\"a\" extra\nx\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn ifeqs_empty_hex_escape_compares_as_nul() {
        assert_eq!(
            run(".ifeqs \"\\x\",\"\\0\"\nequal\n.else\nnot_equal\n.endif\n"),
            "equal\n"
        );
    }

    #[test]
    fn ifeqs_empty_hex_escape_compares_unequal_to_text() {
        assert_eq!(
            run(".ifeqs \"ok\",\"\\x\"\nequal\n.else\nnot_equal\n.endif\n"),
            "not_equal\n"
        );
    }

    #[test]
    fn ifdef_without_operand_is_malformed() {
        assert_eq!(fail(".ifdef\n.endif\n"), ErrorKind::MalformedCondition);
    }

    #[test]
    fn ifeqs_without_operand_is_malformed() {
        assert_eq!(fail(".ifeqs\n.endif\n"), ErrorKind::MalformedCondition);
    }

    #[test]
    fn ifeqs_second_token_not_comma_is_malformed() {
        assert_eq!(
            fail(".ifeqs \"a\" \"b\"\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn ifeqs_missing_second_string_is_malformed() {
        assert_eq!(
            fail(".ifeqs \"a\",\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn resolver_tracks_emitting_state() {
        let env = Environment::new();
        let mut resolver = Resolver::new();
        assert!(resolver.is_emitting());
        assert!(resolver.process_segment(".if 0\n", &env).unwrap().is_none());
        assert!(!resolver.is_emitting());
        assert!(
            resolver
                .process_segment(".endif\n", &env)
                .unwrap()
                .is_none()
        );
        assert!(resolver.is_emitting());
        resolver.finish().unwrap();
    }

    #[test]
    fn resolver_clones_share_deep_stacks_until_the_top_changes() {
        const DEPTH: usize = 10_000;
        let env = Environment::new();
        let mut resolver = Resolver::new();
        for _ in 0..DEPTH {
            assert!(resolver.process_segment(".if 1\n", &env).is_ok());
        }
        let mut fork = resolver.clone();
        assert!(Arc::ptr_eq(
            resolver.stack.top.as_ref().unwrap(),
            fork.stack.top.as_ref().unwrap(),
        ));

        assert!(fork.process_segment(".else\n", &env).is_ok());
        assert!(resolver.is_emitting());
        assert!(!fork.is_emitting());
        assert!(!Arc::ptr_eq(
            resolver.stack.top.as_ref().unwrap(),
            fork.stack.top.as_ref().unwrap(),
        ));
    }

    #[test]
    fn resolver_consumes_failed_segments_without_deep_checkpointing() {
        let env = Environment::new();
        let mut resolver = Resolver::new();
        let first = resolver.process_segment(".endif\n", &env).unwrap_err();
        assert_eq!(first.span.start(), 0);
        let second = resolver.process_segment(".else\n", &env).unwrap_err();
        assert_eq!(second.span.start(), 7);
        assert_eq!(
            resolver.process_segment("kept\n", &env).unwrap(),
            Some(String::from("kept\n"))
        );

        let mut multiline = Resolver::new();
        assert!(
            multiline
                .process_segment(".if missing /*\n", &env)
                .unwrap()
                .is_none()
        );
        assert!(multiline.process_segment("*/\n", &env).is_err());
        assert_eq!(
            multiline.process_segment("after\n", &env).unwrap(),
            Some(String::from("after\n"))
        );
    }

    #[test]
    fn multiline_block_comments_hide_conditional_directives_incrementally() {
        let source = ".if 0\n/*\n.endif\n*/\nhidden\n.endif\nkept\n";
        assert_eq!(resolve(source, &Environment::new()).unwrap(), "kept\n");

        let closes_before_directive = ".if 0\n/*\n*/ .endif\nkept\n";
        assert_eq!(
            resolve(closes_before_directive, &Environment::new()).unwrap(),
            "kept\n"
        );

        let directive_with_comment = ".if 0 /* comment\nstill comment */\nhidden\n.endif\nkept\n";
        assert_eq!(
            resolve(directive_with_comment, &Environment::new()).unwrap(),
            "kept\n"
        );
    }

    #[test]
    fn active_multiline_comments_are_preserved_verbatim() {
        let source = "/*\n.endif\n*/\nkept\n";
        assert_eq!(resolve(source, &Environment::new()).unwrap(), source);
    }

    #[test]
    fn resolver_streams_pending_directives_and_open_comments() {
        let env = Environment::new();
        let mut pending = Resolver::new();
        assert!(
            pending
                .process_segment(".if 1 /*\n", &env)
                .unwrap()
                .is_none()
        );
        assert!(
            pending
                .process_segment("still open\n", &env)
                .unwrap()
                .is_none()
        );
        assert!(pending.process_segment("*/\n", &env).unwrap().is_none());
        assert!(pending.is_emitting());
        assert!(pending.process_segment(".endif\n", &env).unwrap().is_none());
        pending.finish().unwrap();

        let mut comment = Resolver::new();
        assert_eq!(
            comment.process_segment("/*\n", &env).unwrap(),
            Some(String::from("/*\n"))
        );
        assert_eq!(
            comment.process_segment("middle\n", &env).unwrap(),
            Some(String::from("middle\n"))
        );
        assert_eq!(
            comment.process_segment("*/ kept\n", &env).unwrap(),
            Some(String::from("*/ kept\n"))
        );
        comment.finish().unwrap();
    }

    #[test]
    fn strings_and_line_comments_do_not_start_block_comment_state() {
        let source = ".if 1\n.ascii \"/*\"\n# /*\n.endif\n";
        assert_eq!(
            resolve(source, &Environment::new()).unwrap(),
            ".ascii \"/*\"\n# /*\n"
        );
    }

    #[test]
    fn pending_conditional_directives_are_bounded_and_unterminated_ones_error() {
        let mut pending = String::new();
        assert!(super::append_pending_directive_with_limit(&mut pending, "abc", 0, 3).is_ok());
        let error =
            super::append_pending_directive_with_limit(&mut pending, "d", 3, 3).unwrap_err();
        assert_eq!(error.kind, ErrorKind::ResourceLimit);
        assert_eq!(pending, "abc");

        let mut overflow = String::from("x");
        assert_eq!(
            super::reserve_pending(&mut overflow, usize::MAX, 4, usize::MAX)
                .unwrap_err()
                .kind,
            ErrorKind::ResourceLimit
        );
        let mut allocation = String::new();
        assert_eq!(
            super::reserve_pending(&mut allocation, usize::MAX, 5, usize::MAX)
                .unwrap_err()
                .kind,
            ErrorKind::ResourceLimit
        );

        assert_eq!(
            resolve(".if 1 /*", &Environment::new()).unwrap_err().kind,
            ErrorKind::InvalidExpression
        );
    }

    #[test]
    fn disabled_block_comments_and_debug_state_are_explicit() {
        let syntax = Syntax {
            block_comments: false,
            ..Syntax::gnu_default()
        };
        assert!(!super::continued_block_comment_state("/*", syntax));
        assert!(!super::ends_in_block_comment("/*", syntax));
        assert!(format!("{:?}", Resolver::new()).contains("FrameStack"));
    }

    #[test]
    fn lex_error_on_no_operand_directive_is_malformed() {
        assert_eq!(
            fail(".if 1\n.else \"unterminated\n.endif\n"),
            ErrorKind::MalformedCondition
        );
    }

    #[test]
    fn lexer_error_on_directive_line_is_invalid_expression() {
        assert_eq!(
            fail(".ifeqs \"unterminated\n.endif\n"),
            ErrorKind::InvalidExpression
        );
    }

    #[test]
    fn lexer_error_on_evaluated_elseif_line_is_invalid_expression() {
        assert_eq!(
            fail(".if 0\n.elseif \"unterminated\n.endif\n"),
            ErrorKind::InvalidExpression
        );
    }

    #[test]
    fn error_span_points_at_the_offending_directive() {
        let error = resolve("nop\n.endif\n", &Environment::new()).unwrap_err();
        assert_eq!(error.span.start(), 4);
        assert_eq!(error.span.end(), 10);
    }

    #[test]
    fn unterminated_span_points_at_open_directive() {
        let error = resolve(".if 1\n", &Environment::new()).unwrap_err();
        assert_eq!(error.span.start(), 0);
        assert_eq!(error.span.end(), 3);
    }

    #[test]
    fn repeated_elseif_after_taken_branch_and_block_comment_syntax_toggle() {
        let env = Environment::new();
        let rendered = resolve(".if 1\na\n.elseif 1\nb\n.elseif 1\nc\n.endif\n", &env).unwrap();
        assert_eq!(rendered, "a\n");

        let mut resolver = Resolver::new();
        assert_eq!(
            resolver
                .process_segment_with_syntax("/* open\n", &env, Syntax::gnu_default())
                .unwrap(),
            Some(String::from("/* open\n"))
        );
        let no_block = Syntax {
            block_comments: false,
            ..Syntax::gnu_default()
        };
        assert_eq!(
            resolver
                .process_segment_with_syntax("*/\n", &env, no_block)
                .unwrap(),
            Some(String::from("*/\n"))
        );
    }
}
