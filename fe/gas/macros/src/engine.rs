//! The macro-expansion engine.
//!
//! [`Macros`] drives the whole source-to-source pass: it splits the input into statements,
//! records `.macro` definitions, expands invocations and `.irp`/`.irpc`/`.rept` blocks, and
//! re-processes expansion output to a fixed point under recursion and budget guards. For
//! one-shot expansion use [`expand`] or [`expand_with_syntax`].

use crate::args::{
    RawArg, block_comments_as_blanks, eval_expr_with_symbols, no_symbols,
    scan_with_syntax_budgeted_observing,
};
use crate::error::{Error, ErrorKind, Result, expansion_limit_from_reserve};
use crate::subst::Subst;
use crate::text::{
    Leading, char_at, default_macro_syntax, ident_end, skip_blanks, split_leading_with_syntax,
    split_statements_with_syntax, without_line_comment,
};
use alloc::collections::BTreeMap;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
use alloc::string::{String, ToString};
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(target_has_atomic = "ptr")]
use core::sync::atomic::{AtomicUsize, Ordering};
use stratum_gas_expr::EvalWarning;
use stratum_gas_lexer::Syntax;

#[cfg(test)]
use crate::args::scan;

/// The maximum macro/iteration nesting depth before expansion is aborted.
const DEPTH_LIMIT: u32 = 256;

/// The maximum number of iteration steps one expansion may execute.
const ITERATION_LIMIT: u64 = 1_000_000;

/// The maximum number of textual bytes one expansion may emit, including line terminators.
const OUTPUT_LIMIT: usize = 64 * 1024 * 1024;

/// The maximum retained storage charged to active macro definitions.
const DEFINITION_LIMIT: usize = 64 * 1024 * 1024;

/// The maximum cumulative argument-scanning and binding work in one translation unit.
const BINDING_WORK_LIMIT: usize = 8 * 1024 * 1024;

/// The maximum aggregate storage retained by rewritten bodies on the active recursion stack.
///
/// Each recursive macro or iteration level materializes its rewritten statements before feeding
/// them back through the engine. Charging those simultaneously-live buffers prevents deeply
/// nested one-iteration blocks from multiplying a small source into quadratic transient storage
/// even when the final emitted output remains small.
const LIVE_TEMPORARY_LIMIT: usize = 64 * 1024 * 1024;

/// The maximum cumulative statement bytes inspected while finding balanced macro/repeat ends.
const CAPTURE_WORK_LIMIT: usize = 64 * 1024 * 1024;

/// Maximum recoverable evaluator warnings retained by one macro stream.
///
/// One final slot is reserved for the expansion-limit error raised when the cap is crossed.
const MAX_MACRO_DIAGNOSTICS: usize = 100;

#[derive(Clone, Copy, Debug)]
struct ExpansionLimits {
    iterations: u64,
    output_bytes: usize,
}

impl ExpansionLimits {
    const DEFAULT: Self = Self {
        iterations: ITERATION_LIMIT,
        output_bytes: OUTPUT_LIMIT,
    };
}

struct Expansion<'a> {
    resolve_symbol: &'a dyn Fn(&str) -> Option<i128>,
    output: String,
    origins: Vec<ExpansionOriginRun>,
    warnings: Vec<MacroWarning>,
    warning_slots: usize,
    remaining: ExpansionLimits,
    live_temporary_remaining: usize,
}

type ActivityObserver<'a> = Option<&'a mut dyn FnMut(&str) -> bool>;
type SourceInjector<'a> = Option<&'a mut dyn FnMut(&str, u32) -> Option<InjectedSource>>;

/// Source injected at an active macro-expansion barrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectedSource {
    /// Text processed immediately with the current macro state.
    pub source: String,
    /// Opaque origin tag copied to every statement emitted from this source.
    pub origin: u32,
}

/// One contiguous origin-tag run in macro-expanded output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExpansionOriginRun {
    /// Exclusive byte end in [`ExpandedSource::text`].
    pub output_end: usize,
    /// Opaque source-origin tag supplied by the caller or injector.
    pub origin: u32,
}

/// Macro-expanded source together with its injected-source origin runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpandedSource {
    /// Expanded assembly text.
    pub text: String,
    /// Contiguous origin runs covering `text` exactly.
    pub origins: Vec<ExpansionOriginRun>,
    /// Recoverable evaluator warnings observed while expanding this source.
    pub warnings: Vec<MacroWarning>,
}

/// A recoverable expression warning observed during macro expansion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacroWarning {
    /// The evaluator warning kind and canonical message.
    pub kind: EvalWarning,
    /// Opaque origin tag supplied by the caller or source injector.
    pub origin: u32,
    /// Start byte of the expression within the source identified by `origin`.
    pub start: u32,
    /// Exclusive end byte of the expression within the source identified by `origin`.
    pub end: u32,
}

impl Expansion<'_> {
    fn new(limits: ExpansionLimits, live_temporary_limit: usize, warning_slots: usize) -> Self {
        Self {
            resolve_symbol: &no_symbols,
            output: String::new(),
            origins: Vec::new(),
            warnings: Vec::new(),
            warning_slots,
            remaining: limits,
            live_temporary_remaining: live_temporary_limit,
        }
    }

    fn consume_iterations(&mut self, count: u64) -> Result<()> {
        self.remaining.iterations = self
            .remaining
            .iterations
            .checked_sub(count)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        Ok(())
    }

    fn emit(&mut self, statement: &str, origin: u32) -> Result<()> {
        let bytes = statement.len().saturating_add(1);
        self.remaining.output_bytes = self
            .remaining
            .output_bytes
            .checked_sub(bytes)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        self.output.push_str(statement);
        self.output.push('\n');
        let output_end = self.output.len();
        if let Some(previous) = self.origins.last_mut()
            && previous.origin == origin
        {
            previous.output_end = output_end;
        } else {
            self.origins
                .try_reserve(1)
                .map_err(expansion_limit_from_reserve)?;
            self.origins.push(ExpansionOriginRun { output_end, origin });
        }
        Ok(())
    }

    fn retain_live_temporary(&mut self, bytes: usize) -> Result<()> {
        self.live_temporary_remaining = self
            .live_temporary_remaining
            .checked_sub(bytes)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        Ok(())
    }

    fn release_live_temporary(&mut self, bytes: usize) {
        self.live_temporary_remaining = self.live_temporary_remaining.saturating_add(bytes);
    }

    fn warn(&mut self, kind: EvalWarning, origin: u32, start: usize, end: usize) -> Result<()> {
        if self.warning_slots == 0 {
            return Err(Error::new(ErrorKind::ExpansionLimit));
        }
        reserve_macro_warnings(&mut self.warnings, 1)?;
        self.warnings.push(MacroWarning {
            kind,
            origin,
            start: u32::try_from(start).unwrap_or(u32::MAX),
            end: u32::try_from(end.max(start)).unwrap_or(u32::MAX),
        });
        self.warning_slots -= 1;
        Ok(())
    }
}

const EXPANSION_LIMIT: Error = Error::new(ErrorKind::ExpansionLimit);
const UNTERMINATED_MACRO: Error = Error::new(ErrorKind::UnterminatedMacro);
const UNTERMINATED_BLOCK: Error = Error::new(ErrorKind::UnterminatedBlock);

/// A recognized macro-system directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dir {
    MacroDef,
    Endm,
    Endr,
    Exitm,
    Purgem,
    Altmacro,
    NoAltmacro,
    Irp,
    Irpc,
    Rept,
}

/// The two kinds of balanced bodies that are captured verbatim.
#[derive(Clone, Copy, Debug)]
enum BlockKind {
    Macro,
    Rept,
}

/// Control flow signalled out of [`Macros::run`].
#[derive(Clone, Copy, Debug)]
enum Flow {
    Normal,
    ExitMacro,
}

/// The outcome of dispatching one statement.
#[derive(Clone, Copy, Debug)]
enum Step {
    /// Continue at the given statement index.
    Next(usize),
    /// Unwind the current macro body (an `.exitm` or a propagated exit).
    Exit,
}

/// One formal macro parameter.
#[derive(Clone, Debug)]
struct Param {
    name: String,
    default: Option<String>,
    required: bool,
    vararg: bool,
}

/// Storage still available while validating a macro's formal declarations.
///
/// Every retained formal slot, sorted-index slot, name, and default is charged during a
/// non-materializing validation pass. Only a completely valid, in-budget header reaches the
/// allocation pass.
#[derive(Debug)]
struct DefinitionParseBudget {
    remaining: usize,
    #[cfg(test)]
    inspected_formals: usize,
    #[cfg(test)]
    materialized_formals: usize,
    #[cfg(test)]
    materialization_limit: usize,
}

impl DefinitionParseBudget {
    const fn new(remaining: usize) -> Self {
        Self {
            remaining,
            #[cfg(test)]
            inspected_formals: 0,
            #[cfg(test)]
            materialized_formals: 0,
            #[cfg(test)]
            materialization_limit: usize::MAX,
        }
    }

    fn consume_formal(&mut self, spec: ParamSpec<'_>) -> Result<()> {
        let work = size_of::<Param>()
            .checked_add(size_of::<usize>())
            .and_then(|work| work.checked_add(spec.name.len()))
            .and_then(|work| work.checked_add(spec.default.map_or(0, str::len)))
            .ok_or(EXPANSION_LIMIT)?;
        self.remaining = self
            .remaining
            .checked_sub(work)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        #[cfg(test)]
        {
            self.inspected_formals += 1;
        }
        Ok(())
    }
}

#[cfg(target_has_atomic = "ptr")]
#[derive(Debug)]
struct InvocationCounter(AtomicUsize);

#[cfg(target_has_atomic = "ptr")]
impl InvocationCounter {
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn load(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }

    fn increment(&self) {
        let _previous = self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn decrement(&self) {
        let _previous = self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(not(target_has_atomic = "ptr"))]
#[derive(Debug)]
struct InvocationCounter(core::cell::Cell<usize>);

#[cfg(not(target_has_atomic = "ptr"))]
impl InvocationCounter {
    const fn new() -> Self {
        Self(core::cell::Cell::new(0))
    }

    fn load(&self) -> usize {
        self.0.get()
    }

    fn increment(&self) {
        self.0.set(self.0.get().wrapping_add(1));
    }

    fn decrement(&self) {
        self.0.set(self.0.get().wrapping_sub(1));
    }
}

/// A recorded macro definition.
#[derive(Debug)]
struct Macro {
    params: Vec<Param>,
    param_index: Vec<usize>,
    body: Vec<String>,
    retained_bytes: usize,
    active_invocations: InvocationCounter,
}

/// A reusable GAS macro-expansion engine.
///
/// Construct one with [`Macros::new`] and call [`Macros::expand`]. State (defined macros, the
/// `\@` counter, altmacro mode, remaining expansion budget, and retained-definition accounting)
/// persists across calls so a driver can feed one bounded translation unit in pieces.
#[derive(Clone, Debug)]
pub struct Macros {
    defined: BTreeMap<String, Arc<Macro>>,
    retired_definitions: Vec<Arc<Macro>>,
    altmacro: bool,
    counter: u64,
    syntax: Syntax,
    remaining: ExpansionLimits,
    definition_bytes: usize,
    definition_limit: usize,
    binding_work_remaining: usize,
    live_temporary_limit: usize,
    capture_work_remaining: usize,
    warning_slots: usize,
    #[cfg(test)]
    body_reserve_override: Option<usize>,
    #[cfg(test)]
    retained_binding_capacity_override: Option<usize>,
}

impl Default for Macros {
    fn default() -> Self {
        Self {
            defined: BTreeMap::new(),
            retired_definitions: Vec::new(),
            altmacro: false,
            counter: 0,
            syntax: default_macro_syntax(),
            remaining: ExpansionLimits::DEFAULT,
            definition_bytes: 0,
            definition_limit: DEFINITION_LIMIT,
            binding_work_remaining: BINDING_WORK_LIMIT,
            live_temporary_limit: LIVE_TEMPORARY_LIMIT,
            capture_work_remaining: CAPTURE_WORK_LIMIT,
            warning_slots: MAX_MACRO_DIAGNOSTICS.saturating_sub(1),
            #[cfg(test)]
            body_reserve_override: None,
            #[cfg(test)]
            retained_binding_capacity_override: None,
        }
    }
}

impl Macros {
    /// Creates an engine with no macros defined and altmacro mode off.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Expands every macro and iteration construct in `source`, returning the rewritten text.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] for a malformed definition or invocation, an unterminated body, a
    /// bad expression, expansion that nests beyond the recursion guard, or expansion that
    /// exceeds the iteration, output, retained-definition, or argument-binding resource budget.
    pub fn expand(&mut self, source: &str) -> Result<String> {
        self.expand_with_syntax(source, default_macro_syntax())
    }

    /// Expands `source` using the target-specific lexical `syntax`.
    ///
    /// # Errors
    ///
    /// Returns the same macro definition, argument, expression, and recursion errors as
    /// [`Self::expand`].
    pub fn expand_with_syntax(&mut self, source: &str, syntax: Syntax) -> Result<String> {
        self.expand_current(source, syntax)
    }

    /// Expands with target syntax while retaining output completed before the first error.
    ///
    /// This is intended for assembler keep-going modes. The returned output and the engine's
    /// state include every statement completed before `error`; callers can emit that prefix and
    /// resume with later source without losing successful same-line statements.
    pub fn expand_with_syntax_recovering(
        &mut self,
        source: &str,
        syntax: Syntax,
    ) -> (String, Option<Error>) {
        self.expand_current_recovering(source, syntax)
    }

    /// Expands with target syntax while consulting `is_active` before executing macro-system
    /// actions and known macro invocations.
    ///
    /// Logical statements generated by macro and repeat bodies are observed in expansion order.
    /// Top-level input is assumed to have already passed the driver's activity filter. Generated
    /// statements rejected by the observer remain available to ordinary text filtering, but
    /// cannot define, purge, or invoke macros or change macro modes. This lets a driver interleave
    /// conditional assembly with recursive macro expansion without allowing an inactive generated
    /// branch to mutate persistent macro state.
    pub fn expand_with_syntax_recovering_observed(
        &mut self,
        source: &str,
        syntax: Syntax,
        is_active: &mut dyn FnMut(&str) -> bool,
    ) -> (String, Option<Error>) {
        self.expand_current_recovering_observed(source, syntax, Some(is_active))
    }

    /// Expands with conditional observation and immediate active-source injection.
    ///
    /// `inject` is consulted for active, otherwise ordinary statements before macro lookup. When
    /// it returns a source, that source is processed immediately with this same macro engine and
    /// its persistent definitions before expansion resumes after the barrier.
    pub fn expand_with_syntax_recovering_injected(
        &mut self,
        source: &str,
        syntax: Syntax,
        origin: u32,
        is_active: &mut dyn FnMut(&str) -> bool,
        inject: &mut dyn FnMut(&str, u32) -> Option<InjectedSource>,
    ) -> (ExpandedSource, Option<Error>) {
        self.expand_current_recovering_injected(
            source,
            syntax,
            origin,
            Some(is_active),
            Some(inject),
            &no_symbols,
        )
    }

    /// Expands with activity, injection, and current absolute-symbol lookup.
    pub fn expand_with_syntax_recovering_resolved(
        &mut self,
        source: &str,
        syntax: Syntax,
        origin: u32,
        is_active: &mut dyn FnMut(&str) -> bool,
        inject: &mut dyn FnMut(&str, u32) -> Option<InjectedSource>,
        resolve_symbol: &dyn Fn(&str) -> Option<i128>,
    ) -> (ExpandedSource, Option<Error>) {
        self.expand_current_recovering_injected(
            source,
            syntax,
            origin,
            Some(is_active),
            Some(inject),
            resolve_symbol,
        )
    }

    #[cfg(test)]
    fn expand_with_limits(
        &mut self,
        source: &str,
        syntax: Syntax,
        limits: ExpansionLimits,
    ) -> Result<String> {
        self.remaining = limits;
        self.expand_current(source, syntax)
    }

    fn expand_current(&mut self, source: &str, syntax: Syntax) -> Result<String> {
        let (output, error) = self.expand_current_recovering(source, syntax);
        if let Some(error) = error {
            Err(error)
        } else {
            Ok(output)
        }
    }

    fn expand_current_recovering(
        &mut self,
        source: &str,
        syntax: Syntax,
    ) -> (String, Option<Error>) {
        self.expand_current_recovering_observed(source, syntax, None)
    }

    fn expand_current_recovering_observed(
        &mut self,
        source: &str,
        syntax: Syntax,
        observer: ActivityObserver<'_>,
    ) -> (String, Option<Error>) {
        let (expanded, error) =
            self.expand_current_recovering_injected(source, syntax, 0, observer, None, &no_symbols);
        (expanded.text, error)
    }

    fn expand_current_recovering_injected(
        &mut self,
        source: &str,
        syntax: Syntax,
        origin: u32,
        mut observer: ActivityObserver<'_>,
        mut injector: SourceInjector<'_>,
        resolve_symbol: &dyn Fn(&str) -> Option<i128>,
    ) -> (ExpandedSource, Option<Error>) {
        self.syntax = syntax;
        let stmts = split_statements_with_syntax(source, syntax);
        let mut expansion = Expansion::new(
            self.remaining,
            self.live_temporary_limit,
            self.warning_slots,
        );
        expansion.resolve_symbol = resolve_symbol;
        let error = self
            .run(
                &stmts,
                false,
                0,
                origin,
                &mut expansion,
                &mut observer,
                &mut injector,
                Some(source),
            )
            .err();
        self.remaining = expansion.remaining;
        self.warning_slots = expansion.warning_slots;
        (
            ExpandedSource {
                text: expansion.output,
                origins: expansion.origins,
                warnings: expansion.warnings,
            },
            error,
        )
    }

    /// Processes `stmts`, appending expanded statements to `expansion`.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "recursive expansion keeps dispatch, source origins, and recovery ordering explicit"
    )]
    fn run(
        &mut self,
        stmts: &[String],
        in_macro: bool,
        depth: u32,
        origin: u32,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
        source: Option<&str>,
    ) -> Result<Flow> {
        if depth > DEPTH_LIMIT {
            return Err(Error::new(ErrorKind::RecursionLimit));
        }
        let mut i = 0;
        let mut source_cursor = 0;
        while let Some(stmt) = stmts.get(i) {
            let statement_start = statement_source_start(source, &mut source_cursor, stmt);
            let active = depth == 0 || observer.as_deref_mut().is_none_or(|observe| observe(stmt));
            let lead = split_leading_with_syntax(stmt, self.syntax);
            let Some(mnemonic) = lead.mnemonic else {
                expansion.emit(stmt, origin)?;
                i += 1;
                continue;
            };
            let dir = directive_kind(mnemonic);
            let Some(dir) = dir else {
                let injected = if active {
                    injector
                        .as_deref_mut()
                        .and_then(|inject| inject(stmt, origin))
                } else {
                    None
                };
                if let Some(injected) = injected {
                    if depth == 0 && !lead.prefix.is_empty() {
                        observe_prefix(lead.prefix, observer);
                    }
                    if !lead.prefix.is_empty() {
                        expansion.emit(lead.prefix, origin)?;
                    }
                    let injected_statements =
                        split_statements_with_syntax(&injected.source, self.syntax);
                    let flow = self.run(
                        &injected_statements,
                        in_macro,
                        depth + 1,
                        injected.origin,
                        expansion,
                        observer,
                        injector,
                        Some(&injected.source),
                    )?;
                    if matches!(flow, Flow::ExitMacro) {
                        return Ok(flow);
                    }
                    i += 1;
                    continue;
                }
                let mac = self.defined.get(mnemonic).cloned();
                let Some(mac) = mac else {
                    expansion.emit(stmt, origin)?;
                    i += 1;
                    continue;
                };
                if !active {
                    expansion.emit(stmt, origin)?;
                    i += 1;
                    continue;
                }
                if depth == 0 && !lead.prefix.is_empty() {
                    observe_prefix(lead.prefix, observer);
                }
                if !lead.prefix.is_empty() {
                    expansion.emit(lead.prefix, origin)?;
                }
                self.invoke_shared(
                    mac,
                    lead.rest,
                    depth,
                    origin,
                    statement_start.saturating_add(stmt.len().saturating_sub(lead.rest.len())),
                    expansion,
                    observer,
                    injector,
                )?;
                i += 1;
                continue;
            };
            if !active {
                expansion.emit(stmt, origin)?;
                i += 1;
                continue;
            }
            if depth == 0
                && matches!(dir, Dir::Rept | Dir::Irp | Dir::Irpc)
                && !lead.prefix.is_empty()
            {
                observe_prefix(lead.prefix, observer);
            }
            if !lead.prefix.is_empty() {
                expansion.emit(lead.prefix, origin)?;
            }
            match self.dispatch(
                dir,
                &lead,
                stmts,
                i,
                in_macro,
                depth,
                origin,
                statement_start.saturating_add(stmt.len().saturating_sub(lead.rest.len())),
                expansion,
                observer,
                injector,
            )? {
                Step::Next(next) => i = next,
                Step::Exit => return Ok(Flow::ExitMacro),
            }
        }
        Ok(Flow::Normal)
    }

    /// Acts on one recognized directive, returning the next statement index or an exit signal.
    #[expect(
        clippy::too_many_arguments,
        reason = "the dispatcher threads the full run context to keep `run` itself small"
    )]
    fn dispatch(
        &mut self,
        dir: Dir,
        lead: &Leading<'_>,
        stmts: &[String],
        i: usize,
        in_macro: bool,
        depth: u32,
        origin: u32,
        operand_start: usize,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<Step> {
        match dir {
            Dir::MacroDef => {
                let next = capture_end(
                    stmts,
                    i + 1,
                    BlockKind::Macro,
                    self.syntax,
                    &mut self.capture_work_remaining,
                )?;
                let body_end = next.checked_sub(1).ok_or(UNTERMINATED_MACRO)?;
                let body = clone_body(
                    stmts
                        .get(i.saturating_add(1)..body_end)
                        .ok_or(UNTERMINATED_MACRO)?,
                    {
                        #[cfg(test)]
                        {
                            self.body_reserve_override
                        }
                        #[cfg(not(test))]
                        #[expect(
                            clippy::cfg_not_test,
                            reason = "test-only reserve override falls back to None outside tests"
                        )]
                        {
                            None
                        }
                    },
                )?;
                self.define(lead.rest, body)?;
                Ok(Step::Next(next))
            }
            Dir::Endm => Err(Error::new(ErrorKind::EndmWithoutMacro)),
            Dir::Endr => Err(Error::new(ErrorKind::EndrWithoutBlock)),
            Dir::Exitm => {
                if in_macro {
                    Ok(Step::Exit)
                } else {
                    Err(Error::new(ErrorKind::ExitmOutsideMacro))
                }
            }
            Dir::Purgem => {
                self.purge(lead.rest)?;
                Ok(Step::Next(i + 1))
            }
            Dir::Altmacro => {
                self.altmacro = true;
                Ok(Step::Next(i + 1))
            }
            Dir::NoAltmacro => {
                self.altmacro = false;
                Ok(Step::Next(i + 1))
            }
            kind @ (Dir::Rept | Dir::Irp | Dir::Irpc) => {
                let next = capture_end(
                    stmts,
                    i + 1,
                    BlockKind::Rept,
                    self.syntax,
                    &mut self.capture_work_remaining,
                )?;
                let body_end = next.checked_sub(1).ok_or(UNTERMINATED_BLOCK)?;
                let body = stmts
                    .get(i.saturating_add(1)..body_end)
                    .ok_or(UNTERMINATED_BLOCK)?;
                match self.expand_block(
                    kind,
                    lead.rest,
                    body,
                    in_macro,
                    depth,
                    origin,
                    operand_start,
                    expansion,
                    observer,
                    injector,
                )? {
                    Flow::ExitMacro => Ok(Step::Exit),
                    Flow::Normal => Ok(Step::Next(next)),
                }
            }
        }
    }

    /// Finds a defined macro by exact name.
    fn find(&self, name: &str) -> Option<&Macro> {
        self.defined.get(name).map(Arc::as_ref)
    }

    /// Records a macro defined by `header` with the given verbatim `body`.
    fn define(&mut self, header: &str, body: Vec<String>) -> Result<()> {
        self.release_retired_definitions()?;
        let normalized = block_comments_as_blanks(header, self.syntax)?;
        let header = without_line_comment(normalized.as_ref(), self.syntax);
        let (borrowed_name, _) = header_name(header)?;
        if self.find(borrowed_name).is_some() {
            return Err(Error::with(
                ErrorKind::DuplicateMacro,
                fallible_string(borrowed_name)?,
            ));
        }
        let available = self
            .definition_limit
            .checked_sub(self.definition_bytes)
            .ok_or(EXPANSION_LIMIT)?;
        let fixed_storage = definition_fixed_storage(borrowed_name.len(), body.capacity(), &body)?;
        let formal_storage = available
            .checked_sub(fixed_storage)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        let mut budget = DefinitionParseBudget::new(formal_storage);
        let (name, params) = parse_header_budgeted(header, &mut budget)?;
        let param_index = build_parameter_index(&params)?;
        let mut definition = Macro {
            params,
            param_index,
            body,
            retained_bytes: 0,
            active_invocations: InvocationCounter::new(),
        };
        definition.retained_bytes = definition_storage(name.capacity(), &definition)?;
        let next = self
            .definition_bytes
            .checked_add(definition.retained_bytes)
            .filter(|bytes| *bytes <= self.definition_limit)
            .ok_or(EXPANSION_LIMIT)?;
        let replaced = self.defined.insert(name, Arc::new(definition));
        debug_assert!(replaced.is_none());
        self.definition_bytes = next;
        Ok(())
    }

    /// Removes the macro named in `header`, if any.
    fn purge(&mut self, header: &str) -> Result<()> {
        let normalized = block_comments_as_blanks(header, self.syntax)?;
        let name = first_token(without_line_comment(normalized.as_ref(), self.syntax))
            .ok_or_else(|| Error::new(ErrorKind::MissingPurgemName))?;
        if let Some(definition) = self.defined.remove(name) {
            if definition.active_invocations.load() == 0 {
                self.definition_bytes = self
                    .definition_bytes
                    .checked_sub(definition.retained_bytes)
                    .ok_or(EXPANSION_LIMIT)?;
            } else {
                self.retired_definitions
                    .try_reserve(1)
                    .map_err(expansion_limit_from_reserve)?;
                self.retired_definitions.push(definition);
            }
        }
        Ok(())
    }

    fn release_retired_definitions(&mut self) -> Result<()> {
        let mut released = 0_usize;
        self.retired_definitions.retain(|definition| {
            if definition.active_invocations.load() == 0 {
                released = released.saturating_add(definition.retained_bytes);
                false
            } else {
                true
            }
        });
        self.definition_bytes = self
            .definition_bytes
            .checked_sub(released)
            .ok_or(EXPANSION_LIMIT)?;
        Ok(())
    }

    /// Expands a single macro invocation.
    #[expect(
        clippy::too_many_arguments,
        reason = "macro invocation threads recursive activity, injection, origin, and output state"
    )]
    fn invoke(
        &mut self,
        mac: &Macro,
        header: &str,
        depth: u32,
        origin: u32,
        operand_start: usize,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<()> {
        let normalized = block_comments_as_blanks(header, self.syntax)?;
        let header = normalized.as_ref();
        self.consume_binding_work(header.len())?;
        let lookup_depth = usize::try_from(mac.params.len().bit_width())
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let parameter_work = mac.params.len().checked_mul(2).ok_or(EXPANSION_LIMIT)?;
        self.consume_binding_work(parameter_work)?;
        let mut warning_error = None;
        let args = scan_with_syntax_budgeted_observing(
            header,
            self.altmacro,
            self.syntax,
            &mut self.binding_work_remaining,
            lookup_depth,
            expansion.resolve_symbol,
            &mut |warning, start, end| {
                if warning_error.is_none() {
                    warning_error = expansion
                        .warn(
                            warning,
                            origin,
                            operand_start.saturating_add(start),
                            operand_start.saturating_add(end),
                        )
                        .err();
                }
            },
        )?;
        if let Some(error) = warning_error {
            return Err(error);
        }
        let (bindings, binding_bytes) =
            bind(mac, args, header, expansion.live_temporary_remaining, {
                #[cfg(test)]
                {
                    self.retained_binding_capacity_override
                }
                #[cfg(not(test))]
                #[expect(
                    clippy::cfg_not_test,
                    reason = "test-only capacity override falls back to None outside tests"
                )]
                {
                    None
                }
            })?;
        expansion.retain_live_temporary(binding_bytes)?;
        let counter = self.counter;
        self.counter += 1;
        let result = self.expand_body(
            &mac.body,
            &bindings,
            Some(&mac.param_index),
            counter,
            None,
            true,
            depth,
            origin,
            expansion,
            observer,
            injector,
        );
        expansion.release_live_temporary(binding_bytes);
        result?;
        Ok(())
    }

    /// Invokes a shared definition while tracking active storage across `.purgem`.
    #[expect(
        clippy::too_many_arguments,
        reason = "shared invocation threads recursive activity, injection, origin, and output state"
    )]
    fn invoke_shared(
        &mut self,
        mac: Arc<Macro>,
        header: &str,
        depth: u32,
        origin: u32,
        operand_start: usize,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<()> {
        mac.active_invocations.increment();
        let result = self.invoke(
            mac.as_ref(),
            header,
            depth,
            origin,
            operand_start,
            expansion,
            observer,
            injector,
        );
        mac.active_invocations.decrement();
        drop(mac);
        self.release_retired_definitions()?;
        result
    }

    fn consume_binding_work(&mut self, amount: usize) -> Result<()> {
        self.binding_work_remaining = self
            .binding_work_remaining
            .checked_sub(amount)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        Ok(())
    }

    /// Expands a `.rept`, `.irp`, or `.irpc` block.
    #[expect(
        clippy::too_many_arguments,
        reason = "block expansion threads recursive activity and control-flow state"
    )]
    fn expand_block(
        &mut self,
        kind: Dir,
        header: &str,
        body: &[String],
        in_macro: bool,
        depth: u32,
        origin: u32,
        operand_start: usize,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<Flow> {
        match kind {
            Dir::Rept => self.expand_rept(
                header,
                body,
                in_macro,
                depth,
                origin,
                operand_start,
                expansion,
                observer,
                injector,
            ),
            Dir::Irpc => self.expand_irp(
                header,
                body,
                true,
                in_macro,
                depth,
                origin,
                operand_start,
                expansion,
                observer,
                injector,
            ),
            _ => self.expand_irp(
                header,
                body,
                false,
                in_macro,
                depth,
                origin,
                operand_start,
                expansion,
                observer,
                injector,
            ),
        }
    }

    /// Expands a `.rept COUNT` block.
    #[expect(
        clippy::too_many_arguments,
        reason = "repeat expansion threads recursive activity, injection, origin, and output state"
    )]
    fn expand_rept(
        &mut self,
        header: &str,
        body: &[String],
        in_macro: bool,
        depth: u32,
        origin: u32,
        operand_start: usize,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<Flow> {
        let (expression_start, expression_end) = macro_expression_bounds(header, self.syntax);
        let mut warning_error = None;
        let count = eval_expr_with_symbols(
            header,
            self.syntax,
            expansion.resolve_symbol,
            &mut |warning| {
                if warning_error.is_none() {
                    warning_error = expansion
                        .warn(
                            warning,
                            origin,
                            operand_start.saturating_add(expression_start),
                            operand_start.saturating_add(expression_end),
                        )
                        .err();
                }
            },
        )?;
        if let Some(error) = warning_error {
            return Err(error);
        }
        let iters = u64::try_from(count).map_err(|_| Error::new(ErrorKind::ExpansionLimit))?;
        expansion.consume_iterations(iters)?;
        let at = self.counter;
        for k in 0..iters {
            if matches!(
                self.expand_body(
                    body,
                    &[],
                    None,
                    at,
                    Some(k),
                    in_macro,
                    depth,
                    origin,
                    expansion,
                    observer,
                    injector,
                )?,
                Flow::ExitMacro
            ) {
                return Ok(Flow::ExitMacro);
            }
        }
        Ok(Flow::Normal)
    }

    /// Expands a `.irp`/`.irpc` block (`chars` selects per-character iteration).
    #[expect(
        clippy::too_many_arguments,
        reason = "iteration expansion threads recursive activity and substitution state"
    )]
    fn expand_irp(
        &mut self,
        header: &str,
        body: &[String],
        chars: bool,
        in_macro: bool,
        depth: u32,
        origin: u32,
        operand_start: usize,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<Flow> {
        self.consume_binding_work(header.len())?;
        let mut warning_error = None;
        let args = scan_with_syntax_budgeted_observing(
            header,
            self.altmacro,
            self.syntax,
            &mut self.binding_work_remaining,
            1,
            expansion.resolve_symbol,
            &mut |warning, start, end| {
                if warning_error.is_none() {
                    warning_error = expansion
                        .warn(
                            warning,
                            origin,
                            operand_start.saturating_add(start),
                            operand_start.saturating_add(end),
                        )
                        .err();
                }
            },
        )?;
        if let Some(error) = warning_error {
            return Err(error);
        }
        let sym = args.first().map_or_default(|a| a.value.clone());
        let count = iteration_count(&args, chars);
        expansion.consume_iterations(u64::try_from(count).unwrap_or(u64::MAX))?;
        let at = self.counter;

        if chars {
            let value = args.get(1).map_or("", |arg| arg.value.as_str());
            if value.is_empty() {
                return self.expand_irp_item(
                    body,
                    &sym,
                    String::new(),
                    0,
                    at,
                    in_macro,
                    depth,
                    origin,
                    expansion,
                    observer,
                    injector,
                );
            }
            for (k, ch) in value.chars().enumerate() {
                let flow = self.expand_irp_item(
                    body,
                    &sym,
                    ch.to_string(),
                    k,
                    at,
                    in_macro,
                    depth,
                    origin,
                    expansion,
                    observer,
                    injector,
                )?;
                if matches!(flow, Flow::ExitMacro) {
                    return Ok(Flow::ExitMacro);
                }
            }
        } else if args.len() <= 1 {
            return self.expand_irp_item(
                body,
                &sym,
                String::new(),
                0,
                at,
                in_macro,
                depth,
                origin,
                expansion,
                observer,
                injector,
            );
        } else {
            for (k, arg) in args.iter().skip(1).enumerate() {
                let flow = self.expand_irp_item(
                    body,
                    &sym,
                    arg.value.clone(),
                    k,
                    at,
                    in_macro,
                    depth,
                    origin,
                    expansion,
                    observer,
                    injector,
                )?;
                if matches!(flow, Flow::ExitMacro) {
                    return Ok(Flow::ExitMacro);
                }
            }
        }
        Ok(Flow::Normal)
    }

    /// Expands one already-budgeted `.irp`/`.irpc` value without retaining prior values.
    #[expect(
        clippy::too_many_arguments,
        reason = "one iteration threads the shared body, binding, control-flow, and budget state"
    )]
    fn expand_irp_item(
        &mut self,
        body: &[String],
        sym: &str,
        item: String,
        k: usize,
        at: u64,
        in_macro: bool,
        depth: u32,
        origin: u32,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<Flow> {
        let bindings = [(sym.to_string(), item)];
        let plus = Some(u64::try_from(k).unwrap_or(u64::MAX));
        self.expand_body(
            body,
            bindings.as_slice(),
            None,
            at,
            plus,
            in_macro,
            depth,
            origin,
            expansion,
            observer,
            injector,
        )
    }

    /// Substitutes `bindings` into `body` and runs the result.
    #[expect(
        clippy::too_many_arguments,
        reason = "expansion threads the full run context through one shared helper"
    )]
    fn expand_body(
        &mut self,
        body: &[String],
        bindings: &[(String, String)],
        parameter_index: Option<&[usize]>,
        at: u64,
        plus: Option<u64>,
        in_macro: bool,
        depth: u32,
        origin: u32,
        expansion: &mut Expansion<'_>,
        observer: &mut ActivityObserver<'_>,
        injector: &mut SourceInjector<'_>,
    ) -> Result<Flow> {
        let subst = Subst {
            params: bindings,
            parameter_index,
            at,
            plus,
            altmacro: self.altmacro,
        };
        let requested_metadata_bytes = body
            .len()
            .checked_mul(size_of::<String>())
            .ok_or(EXPANSION_LIMIT)?;
        expansion
            .live_temporary_remaining
            .checked_sub(requested_metadata_bytes)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        let mut expanded = Vec::new();
        expanded
            .try_reserve_exact(body.len())
            .map_err(expansion_limit_from_reserve)?;
        let metadata_bytes = expanded
            .capacity()
            .checked_mul(size_of::<String>())
            .ok_or(EXPANSION_LIMIT)?;
        let temporary_payload_limit = expansion
            .live_temporary_remaining
            .checked_sub(metadata_bytes)
            .ok_or(EXPANSION_LIMIT)?;
        let mut construction_bytes = expansion
            .remaining
            .output_bytes
            .min(temporary_payload_limit);
        let mut retained_bytes = metadata_bytes;
        for statement in body {
            let rewritten = subst.apply(statement, construction_bytes)?;
            construction_bytes = construction_bytes
                .checked_sub(rewritten.capacity())
                .ok_or(EXPANSION_LIMIT)?;
            retained_bytes = retained_bytes
                .checked_add(rewritten.capacity())
                .ok_or(EXPANSION_LIMIT)?;
            expanded.push(rewritten);
        }
        expansion.retain_live_temporary(retained_bytes)?;
        let result = self.run(
            &expanded,
            in_macro,
            depth + 1,
            origin,
            expansion,
            observer,
            injector,
            None,
        );
        expansion.release_live_temporary(retained_bytes);
        result
    }
}

fn statement_source_start(source: Option<&str>, cursor: &mut usize, statement: &str) -> usize {
    let Some(source) = source else {
        return 0;
    };
    let Some(relative) = source.get(*cursor..).and_then(|rest| rest.find(statement)) else {
        return 0;
    };
    let start = cursor.saturating_add(relative);
    *cursor = start.saturating_add(statement.len()).min(source.len());
    start
}

fn macro_expression_bounds(expression: &str, syntax: Syntax) -> (usize, usize) {
    let expression = without_line_comment(expression, syntax);
    let start = expression
        .len()
        .saturating_sub(expression.trim_start().len());
    let end = expression.trim_end().len().max(start);
    (start, end)
}

fn reserve_macro_warnings(warnings: &mut Vec<MacroWarning>, additional: usize) -> Result<()> {
    warnings
        .try_reserve(additional)
        .map_err(expansion_limit_from_reserve)
}

fn observe_prefix(prefix: &str, observer: &mut ActivityObserver<'_>) {
    if let Some(observe) = observer.as_deref_mut() {
        let _ = observe(prefix);
    }
}

/// Builds a name-sorted formal-parameter index once, avoiding linear scans on every invocation.
fn build_parameter_index(params: &[Param]) -> Result<Vec<usize>> {
    let mut index = Vec::new();
    index
        .try_reserve_exact(params.len())
        .map_err(expansion_limit_from_reserve)?;
    index.extend(0..params.len());
    index.sort_unstable_by(|left, right| {
        let left_name = params.get(*left).map_or("", |param| param.name.as_str());
        let right_name = params.get(*right).map_or("", |param| param.name.as_str());
        left_name.cmp(right_name).then_with(|| left.cmp(right))
    });
    Ok(index)
}

/// Computes the retained heap and structural storage charged to one active definition.
fn definition_storage(name_capacity: usize, definition: &Macro) -> Result<usize> {
    let mut bytes =
        definition_fixed_storage(name_capacity, definition.body.capacity(), &definition.body)?;
    bytes = bytes
        .checked_add(
            definition
                .params
                .capacity()
                .checked_mul(size_of::<Param>())
                .ok_or(EXPANSION_LIMIT)?,
        )
        .ok_or(EXPANSION_LIMIT)?;
    bytes = bytes
        .checked_add(
            definition
                .param_index
                .capacity()
                .checked_mul(size_of::<usize>())
                .ok_or(EXPANSION_LIMIT)?,
        )
        .ok_or(EXPANSION_LIMIT)?;
    for param in &definition.params {
        bytes = bytes
            .checked_add(param.name.capacity())
            .ok_or(EXPANSION_LIMIT)?;
        if let Some(default) = &param.default {
            bytes = bytes
                .checked_add(default.capacity())
                .ok_or(EXPANSION_LIMIT)?;
        }
    }
    Ok(bytes)
}

/// Computes definition storage that is known before formal parameters are materialized.
fn definition_fixed_storage(
    name_capacity: usize,
    body_capacity: usize,
    body: &[String],
) -> Result<usize> {
    // Conservatively cover partially occupied B-tree nodes as well as their keys, values, and
    // parent/child links. Heap buffers owned by the key/value are charged separately below.
    let mut bytes = size_of::<Macro>()
        .checked_add(size_of::<String>())
        .and_then(|bytes| bytes.checked_mul(3))
        .and_then(|bytes| bytes.checked_add(16 * size_of::<usize>()))
        .ok_or(EXPANSION_LIMIT)?;
    bytes = bytes.checked_add(name_capacity).ok_or(EXPANSION_LIMIT)?;
    bytes = bytes
        .checked_add(
            body_capacity
                .checked_mul(size_of::<String>())
                .ok_or(EXPANSION_LIMIT)?,
        )
        .ok_or(EXPANSION_LIMIT)?;
    for statement in body {
        bytes = bytes
            .checked_add(statement.capacity())
            .ok_or(EXPANSION_LIMIT)?;
    }
    Ok(bytes)
}

/// Counts `.irp`/`.irpc` values before any per-value strings are materialized.
fn iteration_count(args: &[RawArg], chars: bool) -> usize {
    if chars {
        args.get(1)
            .map_or(0, |second| second.value.chars().count())
            .max(1)
    } else {
        args.len().saturating_sub(1).max(1)
    }
}

/// Maps a mnemonic to a recognized directive, case-insensitively.
fn directive_kind(mnemonic: &str) -> Option<Dir> {
    let table = [
        (".macro", Dir::MacroDef),
        (".endm", Dir::Endm),
        (".endr", Dir::Endr),
        (".exitm", Dir::Exitm),
        (".purgem", Dir::Purgem),
        (".altmacro", Dir::Altmacro),
        (".noaltmacro", Dir::NoAltmacro),
        (".irp", Dir::Irp),
        (".irpc", Dir::Irpc),
        (".rept", Dir::Rept),
    ];
    table
        .iter()
        .find(|(name, _)| mnemonic.eq_ignore_ascii_case(name))
        .map(|(_, dir)| *dir)
}

/// Finds the end of a balanced body from `stmts[start..]`, returning the index past its closer.
///
/// Repeat bodies remain borrowed from their already-owned statement list. This avoids cloning the
/// whole remaining body at every recursive nesting level before the live rewritten-body budget
/// can be applied.
fn capture_end(
    stmts: &[String],
    start: usize,
    kind: BlockKind,
    syntax: Syntax,
    remaining_work: &mut usize,
) -> Result<usize> {
    let mut depth = 0u32;
    let mut i = start;
    while let Some(stmt) = stmts.get(i) {
        let work = stmt.len().checked_add(1).ok_or(EXPANSION_LIMIT)?;
        *remaining_work = remaining_work
            .checked_sub(work)
            .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
        let dir = split_leading_with_syntax(stmt, syntax)
            .mnemonic
            .and_then(directive_kind);
        if kind.is_closer(dir) {
            if depth == 0 {
                return Ok(i + 1);
            }
            depth -= 1;
        } else if kind.is_opener(dir) {
            depth += 1;
        }
        i += 1;
    }
    Err(Error::new(kind.unterminated()))
}

/// Fallibly owns a macro definition body after its balanced extent has been validated.
fn clone_body(statements: &[String], reserve_override: Option<usize>) -> Result<Vec<String>> {
    let mut body = Vec::new();
    body.try_reserve_exact(reserve_override.unwrap_or(statements.len()))
        .map_err(expansion_limit_from_reserve)?;
    for statement in statements {
        let mut owned = String::new();
        owned
            .try_reserve_exact(statement.len())
            .map_err(expansion_limit_from_reserve)?;
        owned.push_str(statement);
        body.push(owned);
    }
    Ok(body)
}

impl BlockKind {
    fn is_opener(self, dir: Option<Dir>) -> bool {
        match self {
            Self::Macro => matches!(dir, Some(Dir::MacroDef)),
            Self::Rept => matches!(dir, Some(Dir::Rept | Dir::Irp | Dir::Irpc)),
        }
    }

    fn is_closer(self, dir: Option<Dir>) -> bool {
        match self {
            Self::Macro => matches!(dir, Some(Dir::Endm)),
            Self::Rept => matches!(dir, Some(Dir::Endr)),
        }
    }

    fn unterminated(self) -> ErrorKind {
        match self {
            Self::Macro => ErrorKind::UnterminatedMacro,
            Self::Rept => ErrorKind::UnterminatedBlock,
        }
    }
}

/// A validated formal declaration that still borrows all of its source text.
#[derive(Clone, Copy, Debug)]
struct ParamSpec<'a> {
    name: &'a str,
    default: Option<&'a str>,
    required: bool,
    vararg: bool,
}

impl ParamSpec<'_> {
    fn materialize(self) -> Result<Param> {
        Ok(Param {
            name: fallible_string(self.name)?,
            default: self.default.map(fallible_string).transpose()?,
            required: self.required,
            vararg: self.vararg,
        })
    }
}

/// Returns the macro name and the offset immediately after it.
fn header_name(header: &str) -> Result<(&str, usize)> {
    let start = skip_blanks(header, 0);
    let name_end = header
        .get(start..)
        .and_then(|rest| {
            rest.find(|c: char| c.is_whitespace() || c == ',')
                .or(Some(rest.len()))
        })
        .map_or(start, |len| start + len);
    let name = header
        .get(start..name_end)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Error::new(ErrorKind::MissingMacroName))?;
    Ok((name, name_end))
}

/// Visits every formal declaration without retaining any parsed representation.
fn visit_param_specs<'a>(
    header: &'a str,
    mut pos: usize,
    mut visit: impl FnMut(ParamSpec<'a>) -> Result<()>,
) -> Result<()> {
    let mut comma = false;
    let mut seen_param = false;
    loop {
        pos = skip_blanks(header, pos);
        match char_at(header, pos) {
            None => break,
            Some(',') => {
                if comma || !seen_param {
                    return Err(Error::new(ErrorKind::InvalidMacroHeader));
                }
                comma = true;
                pos += 1;
            }
            Some(_) => {
                let (param, next) = parse_param_spec_at(header, pos)?;
                visit(param)?;
                pos = next;
                comma = false;
                seen_param = true;
            }
        }
    }
    if comma {
        return Err(Error::new(ErrorKind::InvalidMacroHeader));
    }
    Ok(())
}

/// Parses a `.macro` header after charging every formal's retained representation.
fn parse_header_budgeted(
    header: &str,
    budget: &mut DefinitionParseBudget,
) -> Result<(String, Vec<Param>)> {
    let (name, name_end) = header_name(header)?;
    let mut param_count = 0usize;
    visit_param_specs(header, name_end, |spec| {
        budget.consume_formal(spec)?;
        param_count = param_count.checked_add(1).ok_or(EXPANSION_LIMIT)?;
        Ok(())
    })?;

    let name = fallible_string(name)?;
    let mut params = Vec::new();
    params
        .try_reserve_exact(param_count)
        .map_err(expansion_limit_from_reserve)?;
    visit_param_specs(header, name_end, |spec| {
        #[cfg(test)]
        {
            if budget.materialized_formals >= budget.materialization_limit {
                return Err(Error::new(ErrorKind::ExpansionLimit));
            }
            budget.materialized_formals += 1;
        }
        params.push(spec.materialize()?);
        Ok(())
    })?;
    debug_assert_eq!(params.len(), param_count);
    Ok((name, params))
}

/// Parses a header without a production definition-storage limit.
#[cfg(test)]
fn parse_header(header: &str) -> Result<(String, Vec<Param>)> {
    parse_header_budgeted(header, &mut DefinitionParseBudget::new(usize::MAX))
}

/// Parses one parameter declaration from `src[start..]`, returning it and the next separator.
#[cfg(test)]
fn parse_param_at(src: &str, start: usize) -> Result<(Param, usize)> {
    let (spec, next) = parse_param_spec_at(src, start)?;
    Ok((spec.materialize()?, next))
}

/// Validates one parameter declaration while retaining only borrowed source slices.
fn parse_param_spec_at(src: &str, start: usize) -> Result<(ParamSpec<'_>, usize)> {
    let name_end = ident_end(src, start);
    let name = src
        .get(start..name_end)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| Error::new(ErrorKind::InvalidMacroHeader))?;
    match char_at(src, name_end) {
        Some('=') => {
            let (default, next) = read_default(src, name_end + 1)?;
            Ok((
                ParamSpec {
                    name,
                    default: Some(default),
                    required: false,
                    vararg: false,
                },
                next,
            ))
        }
        Some(':') => {
            let (qual, next) = read_qualifier(src, name_end + 1)?;
            if qual.eq_ignore_ascii_case("req") {
                Ok((
                    ParamSpec {
                        name,
                        default: None,
                        required: true,
                        vararg: false,
                    },
                    next,
                ))
            } else if qual.eq_ignore_ascii_case("vararg") {
                Ok((
                    ParamSpec {
                        name,
                        default: None,
                        required: false,
                        vararg: true,
                    },
                    next,
                ))
            } else {
                Err(Error::new(ErrorKind::InvalidMacroHeader))
            }
        }
        Some(c) if c == ',' || c.is_whitespace() => Ok((
            ParamSpec {
                name,
                default: None,
                required: false,
                vararg: false,
            },
            name_end,
        )),
        None => Ok((
            ParamSpec {
                name,
                default: None,
                required: false,
                vararg: false,
            },
            name_end,
        )),
        Some(_) => Err(Error::new(ErrorKind::InvalidMacroHeader)),
    }
}

/// Reads a `:req`/`:vararg` qualifier.
fn read_qualifier(src: &str, start: usize) -> Result<(&str, usize)> {
    let mut pos = start;
    while let Some(ch) = char_at(src, pos) {
        if ch == ',' || ch.is_whitespace() {
            break;
        }
        pos += ch.len_utf8();
    }
    let qualifier = src.get(start..pos).unwrap_or("");
    if qualifier.is_empty() {
        Err(Error::new(ErrorKind::InvalidMacroHeader))
    } else {
        Ok((qualifier, pos))
    }
}

/// Reads a default value, preserving quotes/groups so commas and blanks can be part of the value.
fn read_default(src: &str, start: usize) -> Result<(&str, usize)> {
    let mut pos = start;
    let mut stack = Vec::new();
    let mut in_quote = false;
    while let Some(ch) = char_at(src, pos) {
        if in_quote {
            pos += ch.len_utf8();
            if ch == '\\' {
                if let Some(next) = char_at(src, pos) {
                    pos += next.len_utf8();
                }
                continue;
            }
            if ch == '"' {
                if char_at(src, pos) == Some('"') {
                    pos += 1;
                } else {
                    in_quote = false;
                }
            }
            continue;
        }
        match ch {
            '"' => {
                in_quote = true;
                pos += 1;
            }
            '(' => {
                stack.try_reserve(1).map_err(expansion_limit_from_reserve)?;
                stack.push(')');
                pos += 1;
            }
            '[' => {
                stack.try_reserve(1).map_err(expansion_limit_from_reserve)?;
                stack.push(']');
                pos += 1;
            }
            '<' => {
                stack.try_reserve(1).map_err(expansion_limit_from_reserve)?;
                stack.push('>');
                pos += 1;
            }
            ')' | ']' | '>' => {
                if stack.last() == Some(&ch) {
                    let _ = stack.pop();
                }
                pos += 1;
            }
            ',' if stack.is_empty() => return Ok((trimmed_range(src, start, pos), pos)),
            c if c.is_whitespace() && stack.is_empty() => {
                let next = skip_blanks(src, pos);
                if starts_param(src, next) {
                    return Ok((trimmed_range(src, start, pos), pos));
                }
                pos += c.len_utf8();
            }
            _ => {
                pos += ch.len_utf8();
            }
        }
    }
    if in_quote || !stack.is_empty() {
        Err(Error::new(ErrorKind::UnterminatedQuote))
    } else {
        Ok((trimmed_range(src, start, pos), pos))
    }
}

fn trimmed_range(src: &str, start: usize, end: usize) -> &str {
    src.get(start..end).unwrap_or("").trim_end()
}

fn fallible_string(text: &str) -> Result<String> {
    let mut output = String::new();
    output
        .try_reserve_exact(text.len())
        .map_err(expansion_limit_from_reserve)?;
    output.push_str(text);
    Ok(output)
}

/// Returns true if `pos` appears to begin another formal parameter declaration.
fn starts_param(src: &str, pos: usize) -> bool {
    let name_end = ident_end(src, pos);
    if name_end == pos {
        return false;
    }
    match char_at(src, name_end) {
        None | Some(':' | '=') => true,
        Some(',') => false,
        Some(c) if c.is_whitespace() => true,
        Some(_) => false,
    }
}

/// Returns the first whitespace/comma-delimited token of `s`, if any.
fn first_token(s: &str) -> Option<&str> {
    s.split(|c: char| c.is_whitespace() || c == ',')
        .find(|t| !t.is_empty())
}

/// Finds the first formal parameter with `name` through the definition's sorted index.
fn parameter_index(mac: &Macro, name: &str) -> Option<usize> {
    let position = mac.param_index.partition_point(|index| {
        mac.params
            .get(*index)
            .is_some_and(|param| param.name.as_str() < name)
    });
    let index = *mac.param_index.get(position)?;
    mac.params
        .get(index)
        .filter(|param| param.name == name)
        .map(|_| index)
}

/// Binds scanned arguments to a macro's parameters, applying defaults and `:req`/`:vararg`.
fn bind(
    mac: &Macro,
    raw: Vec<RawArg>,
    header: &str,
    temporary_limit: usize,
    retained_capacity_override: Option<usize>,
) -> Result<(Vec<(String, String)>, usize)> {
    let params = &mac.params;
    let requested_value_metadata = params
        .len()
        .checked_mul(size_of::<Option<String>>())
        .ok_or(EXPANSION_LIMIT)?;
    if requested_value_metadata > temporary_limit {
        return Err(Error::new(ErrorKind::ExpansionLimit));
    }
    let mut values: Vec<Option<String>> = Vec::new();
    values
        .try_reserve_exact(params.len())
        .map_err(expansion_limit_from_reserve)?;
    values.resize_with(params.len(), || None);
    let mut pos = 0usize;
    for arg in raw {
        if let Some(key) = arg.key {
            let idx = parameter_index(mac, &key)
                .ok_or_else(|| Error::with(ErrorKind::UnknownKeywordArgument, key))?;
            *values.get_mut(idx).ok_or(EXPANSION_LIMIT)? = Some(arg.value);
        } else {
            let Some(param) = params.get(pos) else {
                return Err(Error::new(ErrorKind::TooManyArguments));
            };
            if param.vararg {
                let rem = fallible_string(header.get(arg.offset..).unwrap_or("").trim())?;
                *values.get_mut(pos).ok_or(EXPANSION_LIMIT)? = Some(rem);
                break;
            }
            *values.get_mut(pos).ok_or(EXPANSION_LIMIT)? = Some(arg.value);
            pos += 1;
        }
    }
    let value_metadata = values
        .capacity()
        .checked_mul(size_of::<Option<String>>())
        .ok_or(EXPANSION_LIMIT)?;
    let requested_bindings = requested_binding_storage(params, &values)?;
    if value_metadata
        .checked_add(requested_bindings)
        .is_none_or(|bytes| bytes > temporary_limit)
    {
        return Err(Error::new(ErrorKind::ExpansionLimit));
    }
    let bindings = finalize_bindings(params, values)?;
    let retained = retained_binding_storage(
        &bindings,
        retained_capacity_override.unwrap_or_else(|| bindings.capacity()),
    )?;
    if retained > temporary_limit {
        return Err(Error::new(ErrorKind::ExpansionLimit));
    }
    Ok((bindings, retained))
}

/// Fills in defaults and enforces `:req` after positional/keyword binding.
fn finalize_bindings(
    params: &[Param],
    mut values: Vec<Option<String>>,
) -> Result<Vec<(String, String)>> {
    let mut bound = Vec::new();
    bound
        .try_reserve_exact(params.len())
        .map_err(expansion_limit_from_reserve)?;
    for (idx, param) in params.iter().enumerate() {
        let value = match values.get_mut(idx).and_then(Option::take) {
            Some(v) if param.required && v.is_empty() => {
                return Err(Error::with(
                    ErrorKind::MissingRequiredArgument,
                    fallible_string(&param.name)?,
                ));
            }
            Some(v) => v,
            None => {
                if let Some(def) = &param.default {
                    fallible_string(def)?
                } else if param.required {
                    return Err(Error::with(
                        ErrorKind::MissingRequiredArgument,
                        fallible_string(&param.name)?,
                    ));
                } else {
                    String::new()
                }
            }
        };
        bound.push((fallible_string(&param.name)?, value));
    }
    Ok(bound)
}

fn requested_binding_storage(params: &[Param], values: &[Option<String>]) -> Result<usize> {
    let mut bytes = params
        .len()
        .checked_mul(size_of::<(String, String)>())
        .ok_or(EXPANSION_LIMIT)?;
    for (index, param) in params.iter().enumerate() {
        let value_len = values.get(index).and_then(Option::as_ref).map_or_else(
            || param.default.as_ref().map_or(0, String::len),
            String::len,
        );
        bytes = bytes
            .checked_add(param.name.len())
            .and_then(|bytes| bytes.checked_add(value_len))
            .ok_or(EXPANSION_LIMIT)?;
    }
    Ok(bytes)
}

fn retained_binding_storage(
    bindings: &[(String, String)],
    binding_capacity: usize,
) -> Result<usize> {
    let mut bytes = binding_capacity
        .checked_mul(size_of::<(String, String)>())
        .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
    for (name, value) in bindings {
        bytes = bytes
            .checked_add(name.capacity())
            .and_then(|bytes| bytes.checked_add(value.capacity()))
            .ok_or(EXPANSION_LIMIT)?;
    }
    Ok(bytes)
}

/// Convenience entry point: expands `source` with a fresh [`Macros`] engine.
///
/// # Errors
///
/// Returns an [`Error`] for any malformed or run-away macro construct; see [`Macros::expand`].
pub fn expand(source: &str) -> Result<String> {
    Macros::new().expand(source)
}

/// Convenience entry point using target-specific lexical `syntax`.
///
/// # Errors
///
/// Returns an [`Error`] for any malformed or run-away macro construct; see
/// [`Macros::expand_with_syntax`].
pub fn expand_with_syntax(source: &str, syntax: Syntax) -> Result<String> {
    Macros::new().expand_with_syntax(source, syntax)
}

#[cfg(test)]
mod tests {
    include!("engine_tests.rs");
}
