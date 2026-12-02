//! Constant folding for parsed GAS expressions.
//!
//! Use [`eval`] for silent folding, [`eval_with_warnings`] to observe recoverable GNU
//! arithmetic warnings ([`EvalWarning`]), and [`eval_with_location`] or
//! [`try_eval_with_location`] when expressions may reference the current location counter (`.`)
//! or section-relative symbols ([`FoldValue`]).

use crate::ast::{BinaryOp, Expr, UnaryOp};
use crate::error::ErrorKind;
use stratum_asm::AsmSectionId;

/// A recoverable exceptional operation encountered while evaluating a GAS expression.
///
/// GNU `as` warns for these operations but still produces a deterministic value, so callers that
/// surface diagnostics can use [`eval_with_warnings`] while callers interested only in the value
/// can continue using [`eval`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvalWarning {
    /// Division by zero; GAS substitutes the numerator.
    DivideByZero,
    /// Remainder by zero; GAS substitutes zero.
    RemainderByZero,
    /// A shift count was outside the inclusive range `0..=63`; GAS substitutes zero.
    ShiftCountOutOfRange,
    /// The left operand of a binary expression was a bignum; GAS substitutes zero.
    LeftOperandIsBignum,
    /// The right operand of a binary expression was a bignum; GAS substitutes zero.
    RightOperandIsBignum,
}

impl EvalWarning {
    /// Returns a short diagnostic message matching the exceptional operation.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::DivideByZero => "division by zero",
            Self::RemainderByZero => "remainder by zero",
            Self::ShiftCountOutOfRange => "shift count out of range",
            Self::LeftOperandIsBignum => "left operand is a bignum; integer 0 assumed",
            Self::RightOperandIsBignum => "right operand is a bignum; integer 0 assumed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Evaluated {
    value: i128,
    bignum: bool,
}

impl Evaluated {
    fn integer(value: i128) -> Self {
        Self {
            value,
            bignum: value > i128::from(u64::MAX),
        }
    }

    const fn regular(value: i128) -> Self {
        Self {
            value,
            bignum: false,
        }
    }

    const fn big(value: u128) -> Self {
        Self {
            value: i128::from_le_bytes(value.to_le_bytes()),
            bignum: true,
        }
    }
}

/// A partially folded GAS expression value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldValue {
    /// An absolute integer value.
    Absolute(i128),
    /// A byte offset relative to a section.
    SectionRelative {
        /// The section the value is relative to.
        section: AsmSectionId,
        /// The signed byte offset within that section.
        offset: i128,
    },
}

impl FoldValue {
    const fn absolute(self) -> Option<i128> {
        match self {
            Self::Absolute(value) => Some(value),
            Self::SectionRelative { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocatedEvaluated {
    value: FoldValue,
    bignum: bool,
}

impl LocatedEvaluated {
    fn integer(value: i128) -> Self {
        Self {
            value: FoldValue::Absolute(value),
            bignum: value > i128::from(u64::MAX),
        }
    }

    const fn regular(value: FoldValue) -> Self {
        Self {
            value,
            bignum: false,
        }
    }

    const fn big(value: u128) -> Self {
        Self {
            value: FoldValue::Absolute(i128::from_le_bytes(value.to_le_bytes())),
            bignum: true,
        }
    }
}

/// Folds `expr` to a constant value using `resolve` to look up symbol values.
///
/// `resolve` maps a symbol name to its absolute value, or returns `None` if the symbol is not
/// yet known. The result distinguishes three outcomes:
///
/// - `Some(value)` — the expression folded to a fully-known constant.
/// - `None` — the expression depends on an unresolved symbol, the location counter, or a
///   relocation, and therefore has no constant value yet. This is not an error.
///
/// Comparison operators yield `-1` for true and `0` for false (signed, matching GAS). Logical
/// `&&` and `||` instead yield `1`/`0`; both operands must be absolute, while both are visited for
/// warnings even when the first value determines the mathematical result.
///
/// Recoverable exceptional operations use GNU values: division by zero yields the numerator,
/// remainder by zero yields zero, and an invalid shift count yields zero. Use
/// [`eval_with_warnings`] to observe those warnings.
///
#[must_use]
pub fn eval(expr: &Expr, resolve: &dyn Fn(&str) -> Option<i128>) -> Option<i128> {
    eval_with_warnings(expr, resolve, &mut |_| {})
}

/// Returns whether `expr` contains the GAS location counter (`.`).
#[must_use]
pub fn contains_location(expr: &Expr) -> bool {
    match expr {
        Expr::Dot(_) => true,
        Expr::Unary { expr, .. } | Expr::Reloc { expr, .. } => contains_location(expr),
        Expr::Binary { lhs, rhs, .. } => contains_location(lhs) || contains_location(rhs),
        Expr::Integer(_) | Expr::BigInteger(_) | Expr::Symbol { .. } => false,
    }
}

/// Evaluates the location-independent offset in `.` plus or minus constant expressions.
///
/// Expressions whose value depends on the actual section offset, unresolved symbols, relocation
/// modifiers, unsupported operations on `.`, or signed overflow return `None`.
#[must_use]
pub fn eval_dot_relative(expr: &Expr, resolve: &dyn Fn(&str) -> Option<i128>) -> Option<i128> {
    match expr {
        Expr::Dot(_) => Some(0),
        Expr::Unary {
            op: UnaryOp::Pos,
            expr,
        } => eval_dot_relative(expr, resolve),
        Expr::Binary {
            op: BinaryOp::Add,
            lhs,
            rhs,
        } if contains_location(lhs) && !contains_location(rhs) => {
            eval_dot_relative(lhs, resolve)?.checked_add(eval(rhs, resolve)?)
        }
        Expr::Binary {
            op: BinaryOp::Add,
            lhs,
            rhs,
        } if !contains_location(lhs) && contains_location(rhs) => {
            eval(lhs, resolve)?.checked_add(eval_dot_relative(rhs, resolve)?)
        }
        Expr::Binary {
            op: BinaryOp::Sub,
            lhs,
            rhs,
        } if contains_location(lhs) && !contains_location(rhs) => {
            eval_dot_relative(lhs, resolve)?.checked_sub(eval(rhs, resolve)?)
        }
        _ => None,
    }
}

/// Folds `expr` like [`eval`] and reports every recoverable exceptional operation to `warn`.
///
/// Both operands of logical expressions are visited so an exception on a result-irrelevant right
/// side is still diagnosed, matching GNU `as`.
///
#[must_use]
pub fn eval_with_warnings(
    expr: &Expr,
    resolve: &dyn Fn(&str) -> Option<i128>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Option<i128> {
    eval_number_with_warnings(expr, resolve, warn).map(|value| value.value)
}

fn eval_number_with_warnings(
    expr: &Expr,
    resolve: &dyn Fn(&str) -> Option<i128>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Option<Evaluated> {
    match expr {
        Expr::Integer(value) => Some(Evaluated::integer(*value)),
        Expr::BigInteger(value) => Some(Evaluated::big(*value)),
        Expr::Symbol { name, .. } => resolve(name).map(Evaluated::regular),
        Expr::Dot(_) | Expr::Reloc { .. } => None,
        Expr::Unary { op, expr } => eval_number_with_warnings(expr, resolve, warn)
            .map(|value| apply_evaluated_unary(*op, value)),
        Expr::Binary {
            op: op @ (BinaryOp::LogicalAnd | BinaryOp::LogicalOr),
            lhs,
            rhs,
        } => eval_logical(*op, lhs, rhs, resolve, warn),
        Expr::Binary { op, lhs, rhs } => {
            let left = eval_number_with_warnings(lhs, resolve, warn);
            let right = eval_number_with_warnings(rhs, resolve, warn);
            let left = left.map(|value| normalize_binary_operand(value, BinarySide::Left, warn));
            let right = right.map(|value| normalize_binary_operand(value, BinarySide::Right, warn));
            match exceptional_result(*op, left, right, warn) {
                ExceptionalResult::NotExceptional => {}
                ExceptionalResult::Resolved(value) => {
                    return Some(Evaluated::regular(value));
                }
            }
            if let Some(value) = structural_relocatable_result(
                *op,
                relocatable_form(lhs, &|name| resolve(name).is_none(), &|part| {
                    eval(part, resolve)
                }),
                relocatable_form(rhs, &|name| resolve(name).is_none(), &|part| {
                    eval(part, resolve)
                }),
                left.is_some(),
                right.is_some(),
            ) {
                return Some(Evaluated::regular(value));
            }
            match (left, right) {
                (Some(a), Some(b)) => Some(Evaluated::regular(combine(*op, a, b))),
                _ => None,
            }
        }
    }
}

/// Evaluates `expr` as one direct operand of a binary expression.
///
/// This is used by lowering to retain symbolic expression structure while still applying GAS's
/// bignum-to-zero rule to any constant operand at the boundary where it is consumed.
pub(crate) fn eval_binary_operand(
    expr: &Expr,
    resolve: &dyn Fn(&str) -> Option<i128>,
) -> Option<i128> {
    let mut ignore_warning = |_| {};
    let value = eval_number_with_warnings(expr, resolve, &mut ignore_warning);
    value.map(|value| normalize_binary_operand(value, BinarySide::Left, &mut ignore_warning))
}

/// Folds `expr` while treating the location counter as `current_section:current_offset`.
///
/// Symbols are resolved by `resolve`; an unresolved symbol or relocation modifier makes the result
/// unresolved (`None`). Section-relative arithmetic follows GAS-style relocation folding for
/// the supported cases: relative plus/minus absolute remains relative, and subtracting two values
/// from the same section yields an absolute difference.
#[must_use]
pub fn eval_with_location(
    expr: &Expr,
    current_section: AsmSectionId,
    current_offset: u64,
    resolve: &dyn Fn(&str) -> Option<FoldValue>,
) -> Option<FoldValue> {
    try_eval_with_location(expr, current_section, current_offset, resolve)
        .ok()
        .flatten()
}

/// Folds `expr` like [`eval_with_location`], while distinguishing an unresolved expression from
/// an invalid operation on values belonging to different sections.
///
/// # Errors
///
/// Returns [`ErrorKind::DifferentSections`] when subtraction or comparison combines two known
/// section-relative values from different sections.
pub fn try_eval_with_location(
    expr: &Expr,
    current_section: AsmSectionId,
    current_offset: u64,
    resolve: &dyn Fn(&str) -> Option<FoldValue>,
) -> Result<Option<FoldValue>, ErrorKind> {
    try_eval_with_location_and_warnings(expr, current_section, current_offset, resolve, &mut |_| {})
}

/// Folds with a concrete location like [`eval_with_location`] and reports recoverable warnings.
///
#[must_use]
pub fn eval_with_location_and_warnings(
    expr: &Expr,
    current_section: AsmSectionId,
    current_offset: u64,
    resolve: &dyn Fn(&str) -> Option<FoldValue>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Option<FoldValue> {
    try_eval_with_location_and_warnings(expr, current_section, current_offset, resolve, warn)
        .ok()
        .flatten()
}

/// Checked form of [`eval_with_location_and_warnings`].
///
/// # Errors
///
/// Returns [`ErrorKind::DifferentSections`] for invalid cross-section subtraction or comparison.
pub fn try_eval_with_location_and_warnings(
    expr: &Expr,
    current_section: AsmSectionId,
    current_offset: u64,
    resolve: &dyn Fn(&str) -> Option<FoldValue>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Result<Option<FoldValue>, ErrorKind> {
    eval_number_with_location_and_warnings(expr, current_section, current_offset, resolve, warn)
        .map(|value| value.map(|value| value.value))
}

fn eval_number_with_location_and_warnings(
    expr: &Expr,
    current_section: AsmSectionId,
    current_offset: u64,
    resolve: &dyn Fn(&str) -> Option<FoldValue>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Result<Option<LocatedEvaluated>, ErrorKind> {
    match expr {
        Expr::Integer(value) => Ok(Some(LocatedEvaluated::integer(*value))),
        Expr::BigInteger(value) => Ok(Some(LocatedEvaluated::big(*value))),
        Expr::Symbol { name, .. } => Ok(resolve(name).map(LocatedEvaluated::regular)),
        Expr::Dot(_) => Ok(Some(LocatedEvaluated::regular(
            FoldValue::SectionRelative {
                section: current_section,
                offset: i128::from(current_offset),
            },
        ))),
        Expr::Reloc { .. } => Ok(None),
        Expr::Unary { op, expr } => Ok(eval_number_with_location_and_warnings(
            expr,
            current_section,
            current_offset,
            resolve,
            warn,
        )?
        .and_then(|value| apply_located_unary(*op, value))),
        Expr::Binary {
            op: op @ (BinaryOp::LogicalAnd | BinaryOp::LogicalOr),
            lhs,
            rhs,
        } => eval_logical_with_location(
            *op,
            lhs,
            rhs,
            current_section,
            current_offset,
            resolve,
            warn,
        ),
        Expr::Binary { op, lhs, rhs } => {
            let left = eval_number_with_location_and_warnings(
                lhs,
                current_section,
                current_offset,
                resolve,
                warn,
            )?;
            let right = eval_number_with_location_and_warnings(
                rhs,
                current_section,
                current_offset,
                resolve,
                warn,
            )?;
            let left =
                left.map(|value| normalize_located_binary_operand(value, BinarySide::Left, warn));
            let right =
                right.map(|value| normalize_located_binary_operand(value, BinarySide::Right, warn));
            match exceptional_result(*op, absolute_value(left), absolute_value(right), warn) {
                ExceptionalResult::NotExceptional => {}
                ExceptionalResult::Resolved(value) => {
                    return Ok(Some(LocatedEvaluated::regular(FoldValue::Absolute(value))));
                }
            }
            let resolve_absolute = |name: &str| resolve(name).and_then(FoldValue::absolute);
            let left_form = relocatable_form(lhs, &|name| resolve(name).is_none(), &|part| {
                eval(part, &resolve_absolute)
            });
            let right_form = relocatable_form(rhs, &|name| resolve(name).is_none(), &|part| {
                eval(part, &resolve_absolute)
            });
            if let Some(value) = structural_relocatable_result(
                *op,
                left_form,
                right_form,
                matches!(left, Some(FoldValue::Absolute(_))),
                matches!(right, Some(FoldValue::Absolute(_))),
            ) {
                return Ok(Some(LocatedEvaluated::regular(FoldValue::Absolute(value))));
            }
            combine_fold(*op, left, right).map(|value| value.map(LocatedEvaluated::regular))
        }
    }
}

fn eval_logical(
    op: BinaryOp,
    lhs: &Expr,
    rhs: &Expr,
    resolve: &dyn Fn(&str) -> Option<i128>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Option<Evaluated> {
    let left = eval_number_with_warnings(lhs, resolve, warn);
    let right = eval_number_with_warnings(rhs, resolve, warn);
    let left = left.map(|value| normalize_binary_operand(value, BinarySide::Left, warn));
    let right = right.map(|value| normalize_binary_operand(value, BinarySide::Right, warn));
    let (Some(left), Some(right)) = (left, right) else {
        return None;
    };
    Some(Evaluated::regular(combine(op, left, right)))
}

fn eval_logical_with_location(
    op: BinaryOp,
    lhs: &Expr,
    rhs: &Expr,
    current_section: AsmSectionId,
    current_offset: u64,
    resolve: &dyn Fn(&str) -> Option<FoldValue>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Result<Option<LocatedEvaluated>, ErrorKind> {
    let left = eval_number_with_location_and_warnings(
        lhs,
        current_section,
        current_offset,
        resolve,
        warn,
    )?;
    let right = eval_number_with_location_and_warnings(
        rhs,
        current_section,
        current_offset,
        resolve,
        warn,
    )?;
    let left = left.map(|value| normalize_located_binary_operand(value, BinarySide::Left, warn));
    let right = right.map(|value| normalize_located_binary_operand(value, BinarySide::Right, warn));
    combine_fold(op, left, right).map(|value| value.map(LocatedEvaluated::regular))
}

fn combine_fold(
    op: BinaryOp,
    left: Option<FoldValue>,
    right: Option<FoldValue>,
) -> Result<Option<FoldValue>, ErrorKind> {
    match (left, right) {
        (Some(a), Some(b)) => combine_values(op, a, b),
        _ => Ok(None),
    }
}

fn combine_values(
    op: BinaryOp,
    a: FoldValue,
    b: FoldValue,
) -> Result<Option<FoldValue>, ErrorKind> {
    match (a, b) {
        (FoldValue::Absolute(left), FoldValue::Absolute(right)) => {
            Ok(Some(FoldValue::Absolute(combine(op, left, right))))
        }
        (FoldValue::SectionRelative { section, offset }, FoldValue::Absolute(absolute)) => {
            Ok(combine_relative_absolute(op, section, offset, absolute))
        }
        (
            FoldValue::SectionRelative {
                section: left_section,
                offset: left_offset,
            },
            FoldValue::SectionRelative {
                section: right_section,
                offset: right_offset,
            },
        ) => combine_relative_relative(op, left_section, left_offset, right_section, right_offset),
        (FoldValue::Absolute(absolute), FoldValue::SectionRelative { section, offset }) => {
            Ok(combine_absolute_relative(op, absolute, section, offset))
        }
    }
}

fn combine_relative_absolute(
    op: BinaryOp,
    section: AsmSectionId,
    offset: i128,
    absolute: i128,
) -> Option<FoldValue> {
    match op {
        BinaryOp::Add => Some(FoldValue::SectionRelative {
            section,
            offset: gas_add(offset, absolute),
        }),
        BinaryOp::Sub => Some(FoldValue::SectionRelative {
            section,
            offset: gas_sub(offset, absolute),
        }),
        BinaryOp::Eq => Some(FoldValue::Absolute(0)),
        BinaryOp::Ne => Some(FoldValue::Absolute(-1)),
        _ => None,
    }
}

fn combine_absolute_relative(
    op: BinaryOp,
    absolute: i128,
    section: AsmSectionId,
    offset: i128,
) -> Option<FoldValue> {
    match op {
        BinaryOp::Add => Some(FoldValue::SectionRelative {
            section,
            offset: gas_add(offset, absolute),
        }),
        BinaryOp::Eq => Some(FoldValue::Absolute(0)),
        BinaryOp::Ne => Some(FoldValue::Absolute(-1)),
        _ => None,
    }
}

fn combine_relative_relative(
    op: BinaryOp,
    left_section: AsmSectionId,
    left_offset: i128,
    right_section: AsmSectionId,
    right_offset: i128,
) -> Result<Option<FoldValue>, ErrorKind> {
    let combines_sections = matches!(
        op,
        BinaryOp::Sub
            | BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::Lt
            | BinaryOp::Gt
            | BinaryOp::Le
            | BinaryOp::Ge
    );
    if left_section != right_section {
        return if combines_sections {
            Err(ErrorKind::DifferentSections)
        } else {
            Ok(None)
        };
    }
    Ok(combines_sections.then(|| FoldValue::Absolute(combine(op, left_offset, right_offset))))
}

fn absolute_value(value: Option<FoldValue>) -> Option<i128> {
    value.and_then(FoldValue::absolute)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinarySide {
    Left,
    Right,
}

fn normalize_binary_operand(
    value: Evaluated,
    side: BinarySide,
    warn: &mut dyn FnMut(EvalWarning),
) -> i128 {
    if value.bignum {
        warn(bignum_warning(side));
        0
    } else {
        value.value
    }
}

fn normalize_located_binary_operand(
    value: LocatedEvaluated,
    side: BinarySide,
    warn: &mut dyn FnMut(EvalWarning),
) -> FoldValue {
    match value.value {
        FoldValue::Absolute(_) if value.bignum => {
            warn(bignum_warning(side));
            FoldValue::Absolute(0)
        }
        other => other,
    }
}

const fn bignum_warning(side: BinarySide) -> EvalWarning {
    match side {
        BinarySide::Left => EvalWarning::LeftOperandIsBignum,
        BinarySide::Right => EvalWarning::RightOperandIsBignum,
    }
}

fn apply_evaluated_unary(op: UnaryOp, value: Evaluated) -> Evaluated {
    let result = match op {
        UnaryOp::LogicalNot => return Evaluated::regular(bool_value(value.value == 0)),
        UnaryOp::Neg => value.value.wrapping_neg(),
        UnaryOp::BitNot => !value.value,
        UnaryOp::Pos => value.value,
    };
    Evaluated {
        value: result,
        bignum: value.bignum,
    }
}

fn apply_located_unary(op: UnaryOp, value: LocatedEvaluated) -> Option<LocatedEvaluated> {
    let absolute = value.value.absolute()?;
    let result = apply_evaluated_unary(
        op,
        Evaluated {
            value: absolute,
            bignum: value.bignum,
        },
    );
    Some(LocatedEvaluated {
        value: FoldValue::Absolute(result.value),
        bignum: result.bignum,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExceptionalResult {
    NotExceptional,
    Resolved(i128),
}

fn exceptional_result(
    op: BinaryOp,
    left: Option<i128>,
    right: Option<i128>,
    warn: &mut dyn FnMut(EvalWarning),
) -> ExceptionalResult {
    let (Some(left), Some(right)) = (left, right) else {
        return ExceptionalResult::NotExceptional;
    };
    let right = gas_i64(right);
    match op {
        BinaryOp::Div if right == 0 => {
            warn(EvalWarning::DivideByZero);
            ExceptionalResult::Resolved(i128::from(gas_i64(left)))
        }
        BinaryOp::Rem if right == 0 => {
            warn(EvalWarning::RemainderByZero);
            ExceptionalResult::Resolved(0)
        }
        BinaryOp::Shl | BinaryOp::Shr if shift_amount(i128::from(right)).is_none() => {
            warn(EvalWarning::ShiftCountOutOfRange);
            ExceptionalResult::Resolved(0)
        }
        _ => ExceptionalResult::NotExceptional,
    }
}

fn combine(op: BinaryOp, a: i128, b: i128) -> i128 {
    let a = gas_i64(a);
    let b = gas_i64(b);
    match op {
        BinaryOp::Mul => i128::from(a.wrapping_mul(b)),
        BinaryOp::Div => i128::from(if b == 0 { a } else { a.wrapping_div(b) }),
        BinaryOp::Rem => i128::from(if b == 0 { 0 } else { a.wrapping_rem(b) }),
        BinaryOp::Shl => shift_amount(i128::from(b)).map_or(0, |amount| {
            i128::from(a.cast_unsigned().wrapping_shl(amount).cast_signed())
        }),
        BinaryOp::Shr => shift_amount(i128::from(b)).map_or(0, |amount| {
            i128::from(a.cast_unsigned().wrapping_shr(amount).cast_signed())
        }),
        BinaryOp::BitOr => i128::from(a | b),
        BinaryOp::BitAnd => i128::from(a & b),
        BinaryOp::BitXor => i128::from(a ^ b),
        BinaryOp::OrNot => i128::from(a | !b),
        BinaryOp::Add => i128::from(a.wrapping_add(b)),
        BinaryOp::Sub => i128::from(a.wrapping_sub(b)),
        BinaryOp::Eq => bool_compare(a == b),
        BinaryOp::Ne => bool_compare(a != b),
        BinaryOp::Lt => bool_compare(a < b),
        BinaryOp::Gt => bool_compare(a > b),
        BinaryOp::Le => bool_compare(a <= b),
        BinaryOp::Ge => bool_compare(a >= b),
        BinaryOp::LogicalAnd => bool_value(a != 0 && b != 0),
        BinaryOp::LogicalOr => bool_value(a != 0 || b != 0),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelocatableBase<'a> {
    Symbol(&'a str),
    Location,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RelocatableForm<'a> {
    base: RelocatableBase<'a>,
    addend: i128,
}

fn relocatable_form<'a>(
    expr: &'a Expr,
    is_unresolved: &dyn Fn(&str) -> bool,
    eval_absolute: &dyn Fn(&Expr) -> Option<i128>,
) -> Option<RelocatableForm<'a>> {
    match expr {
        Expr::Symbol { name, .. } if is_unresolved(name) => Some(RelocatableForm {
            base: RelocatableBase::Symbol(name),
            addend: 0,
        }),
        Expr::Dot(_) => Some(RelocatableForm {
            base: RelocatableBase::Location,
            addend: 0,
        }),
        Expr::Unary {
            op: UnaryOp::Pos,
            expr,
        } => relocatable_form(expr, is_unresolved, eval_absolute),
        Expr::Binary {
            op: BinaryOp::Add,
            lhs,
            rhs,
        } => {
            if let (Some(mut form), Some(addend)) = (
                relocatable_form(lhs, is_unresolved, eval_absolute),
                eval_absolute(rhs),
            ) {
                form.addend = gas_add(form.addend, addend);
                Some(form)
            } else if let (Some(addend), Some(mut form)) = (
                eval_absolute(lhs),
                relocatable_form(rhs, is_unresolved, eval_absolute),
            ) {
                form.addend = gas_add(addend, form.addend);
                Some(form)
            } else {
                None
            }
        }
        Expr::Binary {
            op: BinaryOp::Sub,
            lhs,
            rhs,
        } => {
            let mut form = relocatable_form(lhs, is_unresolved, eval_absolute)?;
            form.addend = gas_sub(form.addend, eval_absolute(rhs)?);
            Some(form)
        }
        Expr::Integer(_)
        | Expr::BigInteger(_)
        | Expr::Symbol { .. }
        | Expr::Unary { .. }
        | Expr::Binary { .. }
        | Expr::Reloc { .. } => None,
    }
}

fn structural_relocatable_result(
    op: BinaryOp,
    left: Option<RelocatableForm<'_>>,
    right: Option<RelocatableForm<'_>>,
    left_absolute: bool,
    right_absolute: bool,
) -> Option<i128> {
    match (left, right) {
        (Some(left), Some(right)) if left.base == right.base => match op {
            BinaryOp::Sub => Some(gas_sub(left.addend, right.addend)),
            BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::Lt
            | BinaryOp::Gt
            | BinaryOp::Le
            | BinaryOp::Ge => Some(combine(op, left.addend, right.addend)),
            _ => None,
        },
        (Some(_), Some(_)) => match op {
            BinaryOp::Eq => Some(0),
            BinaryOp::Ne => Some(-1),
            _ => None,
        },
        (Some(_), None) if right_absolute => match op {
            BinaryOp::Eq => Some(0),
            BinaryOp::Ne => Some(-1),
            _ => None,
        },
        (None, Some(_)) if left_absolute => match op {
            BinaryOp::Eq => Some(0),
            BinaryOp::Ne => Some(-1),
            _ => None,
        },
        _ => None,
    }
}

fn shift_amount(value: i128) -> Option<u32> {
    u32::try_from(value).ok().filter(|amount| *amount < 64)
}

fn gas_i64(value: i128) -> i64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = value.to_le_bytes();
    i64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

fn gas_add(left: i128, right: i128) -> i128 {
    i128::from(gas_i64(left).wrapping_add(gas_i64(right)))
}

fn gas_sub(left: i128, right: i128) -> i128 {
    i128::from(gas_i64(left).wrapping_sub(gas_i64(right)))
}

fn bool_value(condition: bool) -> i128 {
    i128::from(condition)
}

fn bool_compare(condition: bool) -> i128 {
    if condition { -1 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::{
        EvalWarning, FoldValue, contains_location, eval, eval_binary_operand, eval_dot_relative,
        eval_with_location, eval_with_location_and_warnings, eval_with_warnings,
        try_eval_with_location,
    };
    use crate::alloc_prelude::*;
    use crate::ast::{BinaryOp, Expr, UnaryOp};
    use stratum_asm::AsmSectionId;
    use stratum_diagnostics::{FileId, Span};

    fn none(_name: &str) -> Option<i128> {
        None
    }

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 0, 1)
    }

    fn fold(expr: &Expr) -> Option<i128> {
        eval(expr, &none)
    }

    fn no_fold_value(_name: &str) -> Option<FoldValue> {
        None
    }

    fn section(raw: u32) -> AsmSectionId {
        AsmSectionId::from_raw(raw)
    }

    fn integer(value: i128) -> Expr {
        Expr::Integer(value)
    }

    #[test]
    fn dot_relative_offsets_cover_supported_and_unresolved_shapes() {
        let dot = || Expr::Dot(span());
        let hidden_dot = || Expr::binary(BinaryOp::Mul, dot(), integer(2));
        assert!(contains_location(&dot()));
        assert!(contains_location(&Expr::unary(UnaryOp::Pos, dot())));
        assert!(contains_location(&Expr::reloc(
            String::from("got"),
            dot(),
            span()
        )));
        assert!(contains_location(&Expr::binary(
            BinaryOp::Add,
            integer(1),
            dot()
        )));
        assert!(!contains_location(&integer(1)));

        for (expr, expected) in [
            (dot(), Some(0)),
            (Expr::unary(UnaryOp::Pos, dot()), Some(0)),
            (Expr::binary(BinaryOp::Add, dot(), integer(4)), Some(4)),
            (Expr::binary(BinaryOp::Add, integer(4), dot()), Some(4)),
            (Expr::binary(BinaryOp::Sub, dot(), integer(4)), Some(-4)),
            (Expr::binary(BinaryOp::Add, hidden_dot(), integer(1)), None),
            (Expr::binary(BinaryOp::Add, integer(1), hidden_dot()), None),
            (Expr::binary(BinaryOp::Sub, hidden_dot(), integer(1)), None),
            (
                Expr::binary(
                    BinaryOp::Add,
                    dot(),
                    Expr::Symbol {
                        name: String::from("missing"),
                        span: span(),
                    },
                ),
                None,
            ),
            (
                Expr::binary(BinaryOp::Add, dot(), integer(i128::MAX)),
                Some(i128::MAX),
            ),
            (
                Expr::binary(
                    BinaryOp::Add,
                    Expr::binary(BinaryOp::Add, dot(), integer(i128::MAX)),
                    integer(1),
                ),
                None,
            ),
            (Expr::binary(BinaryOp::Add, dot(), dot()), None),
        ] {
            assert_eq!(eval_dot_relative(&expr, &none), expected, "{expr:?}");
        }
    }

    #[test]
    fn integers_symbols_dot_and_reloc() {
        assert_eq!(fold(&integer(5)), Some(5));
        assert_eq!(fold(&integer(1_i128 << 64)), Some(1_i128 << 64));
        let resolve_k = |name: &str| (name == "k").then_some(11);
        assert_eq!(
            eval(
                &Expr::Symbol {
                    name: String::from("k"),
                    span: span(),
                },
                &resolve_k,
            ),
            Some(11)
        );
        assert_eq!(
            eval(
                &Expr::Symbol {
                    name: String::from("u"),
                    span: span(),
                },
                &resolve_k,
            ),
            None
        );
        assert_eq!(fold(&Expr::Dot(span())), None);
        assert_eq!(
            fold(&Expr::reloc(String::from("plt"), integer(3), span())),
            None
        );
    }

    #[test]
    fn unary_operators() {
        assert_eq!(fold(&Expr::unary(UnaryOp::Neg, integer(4))), Some(-4));
        assert_eq!(fold(&Expr::unary(UnaryOp::BitNot, integer(0))), Some(-1));
        assert_eq!(fold(&Expr::unary(UnaryOp::LogicalNot, integer(0))), Some(1));
        assert_eq!(fold(&Expr::unary(UnaryOp::LogicalNot, integer(9))), Some(0));
        assert_eq!(
            fold(&Expr::unary(UnaryOp::LogicalNot, integer(1_i128 << 64))),
            Some(0)
        );
        assert_eq!(
            fold(&Expr::unary(
                UnaryOp::LogicalNot,
                Expr::BigInteger(u128::MAX)
            )),
            Some(0)
        );
        assert_eq!(fold(&Expr::unary(UnaryOp::Pos, integer(7))), Some(7));
        let oversized = 1_i128 << 64;
        assert_eq!(
            fold(&Expr::unary(UnaryOp::Neg, integer(oversized))),
            Some(-oversized)
        );
        assert_eq!(
            fold(&Expr::unary(UnaryOp::Pos, integer(oversized))),
            Some(oversized)
        );
        let below_i64_min_magnitude = i128::from(i64::MAX) + 2;
        assert_eq!(
            fold(&Expr::unary(UnaryOp::Neg, integer(below_i64_min_magnitude))),
            Some(-9_223_372_036_854_775_809)
        );
        // Unresolved operand propagates.
        assert_eq!(
            fold(&Expr::unary(
                UnaryOp::Neg,
                Expr::Symbol {
                    name: String::from("x"),
                    span: span(),
                }
            )),
            None
        );
    }

    #[test]
    fn arithmetic_bitwise_and_shifts() {
        let cases = [
            (BinaryOp::Mul, 6, 7, 42),
            (BinaryOp::Div, 20, 4, 5),
            (BinaryOp::Rem, 20, 6, 2),
            (BinaryOp::Shl, 1, 4, 16),
            (BinaryOp::Shr, 256, 2, 64),
            (BinaryOp::BitOr, 0b1000, 0b0001, 0b1001),
            (BinaryOp::BitAnd, 0b1100, 0b0110, 0b0100),
            (BinaryOp::BitXor, 0b1010, 0b0110, 0b1100),
            (BinaryOp::OrNot, 0, 0, -1),
            (BinaryOp::Add, 2, 3, 5),
            (BinaryOp::Sub, 9, 4, 5),
        ];
        for (op, a, b, expected) in cases {
            assert_eq!(
                fold(&Expr::binary(op, integer(a), integer(b))),
                Some(expected),
                "op: {op:?}"
            );
        }
    }

    #[test]
    fn comparisons_yield_minus_one_or_zero() {
        let cases = [
            (BinaryOp::Eq, 1, 1, -1),
            (BinaryOp::Eq, 1, 2, 0),
            (BinaryOp::Ne, 1, 2, -1),
            (BinaryOp::Ne, 2, 2, 0),
            (BinaryOp::Lt, 1, 2, -1),
            (BinaryOp::Lt, 2, 1, 0),
            (BinaryOp::Gt, 2, 1, -1),
            (BinaryOp::Gt, 1, 2, 0),
            (BinaryOp::Le, 2, 2, -1),
            (BinaryOp::Le, 3, 2, 0),
            (BinaryOp::Ge, 2, 2, -1),
            (BinaryOp::Ge, 1, 2, 0),
        ];
        for (op, a, b, expected) in cases {
            assert_eq!(
                fold(&Expr::binary(op, integer(a), integer(b))),
                Some(expected),
                "op: {op:?}"
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the table verifies every normalized unresolved-symbol relation and unsupported wrapper in one semantic matrix"
    )]
    fn same_unresolved_symbol_subtraction_and_comparisons_are_determined() {
        let symbol = Expr::Symbol {
            name: String::from("external"),
            span: span(),
        };
        for (op, expected) in [
            (BinaryOp::Sub, 0),
            (BinaryOp::Eq, -1),
            (BinaryOp::Ne, 0),
            (BinaryOp::Lt, 0),
            (BinaryOp::Gt, 0),
            (BinaryOp::Le, -1),
            (BinaryOp::Ge, -1),
        ] {
            assert_eq!(
                fold(&Expr::binary(op, symbol.clone(), symbol.clone())),
                Some(expected),
                "op: {op:?}"
            );
        }
        let other = Expr::Symbol {
            name: String::from("other"),
            span: span(),
        };
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Sub, symbol.clone(), other.clone())),
            None
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Eq, symbol.clone(), other.clone())),
            Some(0)
        );
        assert_eq!(fold(&Expr::binary(BinaryOp::Ne, symbol, other)), Some(-1));

        let wrapped = |name: &str, addend| {
            Expr::binary(
                BinaryOp::Add,
                Expr::unary(
                    UnaryOp::Pos,
                    Expr::Symbol {
                        name: String::from(name),
                        span: span(),
                    },
                ),
                integer(addend),
            )
        };
        for (op, lhs, rhs, expected) in [
            (BinaryOp::Eq, wrapped("external", 0), wrapped("other", 0), 0),
            (
                BinaryOp::Ne,
                wrapped("external", 0),
                wrapped("other", 0),
                -1,
            ),
            (
                BinaryOp::Eq,
                wrapped("external", 0),
                wrapped("external", 0),
                -1,
            ),
            (
                BinaryOp::Ne,
                wrapped("external", 0),
                wrapped("external", 0),
                0,
            ),
            (
                BinaryOp::Sub,
                wrapped("external", 0),
                wrapped("external", 0),
                0,
            ),
            (
                BinaryOp::Sub,
                wrapped("external", 4),
                wrapped("external", 1),
                3,
            ),
            (
                BinaryOp::Lt,
                wrapped("external", 1),
                wrapped("external", 4),
                -1,
            ),
        ] {
            assert_eq!(
                fold(&Expr::binary(op, lhs, rhs)),
                Some(expected),
                "op: {op:?}"
            );
        }

        let unresolved = Expr::Symbol {
            name: String::from("relocatable"),
            span: span(),
        };
        for relocatable in [
            Expr::unary(UnaryOp::Pos, unresolved.clone()),
            Expr::binary(BinaryOp::Add, unresolved.clone(), integer(1)),
            Expr::binary(BinaryOp::Add, integer(1), unresolved.clone()),
            Expr::binary(BinaryOp::Sub, unresolved.clone(), integer(1)),
        ] {
            assert_eq!(
                fold(&Expr::binary(BinaryOp::Ne, relocatable, integer(0))),
                Some(-1)
            );
        }
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::Ne,
                Expr::unary(UnaryOp::Neg, unresolved),
                integer(0),
            )),
            None
        );
    }

    #[test]
    fn logical_operators_with_both_operands_defined() {
        assert_eq!(
            fold(&Expr::binary(BinaryOp::LogicalAnd, integer(1), integer(2))),
            Some(1)
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::LogicalAnd, integer(1), integer(0))),
            Some(0)
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::LogicalOr, integer(0), integer(0))),
            Some(0)
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::LogicalOr, integer(0), integer(5))),
            Some(1)
        );
    }

    #[test]
    fn logical_operators_require_both_operands_to_be_absolute() {
        let unresolved = Expr::Symbol {
            name: String::from("x"),
            span: span(),
        };
        // GAS rejects logical operations on relocatable operands even when the other operand
        // determines the mathematical result.
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalAnd,
                integer(0),
                unresolved.clone()
            )),
            None
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalAnd,
                unresolved.clone(),
                integer(0)
            )),
            None
        );
        // 1 && x is unknown.
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalAnd,
                integer(1),
                unresolved.clone()
            )),
            None
        );
        // Normalizing a bignum does not make the unresolved operand absolute.
        let wrapped_zero = integer(1_i128 << 64);
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalAnd,
                wrapped_zero.clone(),
                unresolved.clone(),
            )),
            None
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalAnd,
                unresolved.clone(),
                wrapped_zero,
            )),
            None
        );
        // Logical-or follows the same absolute-operand rule.
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalOr,
                integer(1),
                unresolved.clone()
            )),
            None
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalOr,
                unresolved.clone(),
                integer(1)
            )),
            None
        );
        // 0 || x is unknown.
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::LogicalOr,
                integer(0),
                unresolved.clone()
            )),
            None
        );
        // A non-logical operator with an unresolved operand is unknown.
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Add, integer(1), unresolved)),
            None
        );
    }

    #[test]
    fn logical_results_still_visit_exceptional_right_operands() {
        let divide_by_zero = Expr::binary(BinaryOp::Div, integer(1), integer(0));
        let mut warnings = Vec::new();
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::LogicalAnd, integer(0), divide_by_zero.clone()),
                &none,
                &mut |warning| warnings.push(warning),
            ),
            Some(0)
        );
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::LogicalOr, integer(-1), divide_by_zero),
                &none,
                &mut |warning| warnings.push(warning),
            ),
            Some(1)
        );
        assert_eq!(
            warnings,
            [EvalWarning::DivideByZero, EvalWarning::DivideByZero]
        );
    }

    #[test]
    fn exceptional_operations_return_gnu_values_and_warnings() {
        let mut warnings = Vec::new();
        let mut collect_warning = |warning| warnings.push(warning);
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::Div, integer(7), integer(0)),
                &none,
                &mut collect_warning,
            ),
            Some(7)
        );
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::Rem, integer(7), integer(0)),
                &none,
                &mut collect_warning,
            ),
            Some(0)
        );
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::Shl, integer(7), integer(64)),
                &none,
                &mut collect_warning,
            ),
            Some(0)
        );
        let unresolved = Expr::Symbol {
            name: String::from("external"),
            span: span(),
        };
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::Div, unresolved.clone(), integer(0)),
                &none,
                &mut collect_warning,
            ),
            None
        );
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::Rem, unresolved.clone(), integer(0)),
                &none,
                &mut collect_warning,
            ),
            None
        );
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(BinaryOp::Shl, unresolved, integer(64)),
                &none,
                &mut collect_warning,
            ),
            None
        );
        assert_eq!(
            warnings,
            [
                EvalWarning::DivideByZero,
                EvalWarning::RemainderByZero,
                EvalWarning::ShiftCountOutOfRange,
            ]
        );
        assert_eq!(EvalWarning::DivideByZero.message(), "division by zero");
        assert_eq!(EvalWarning::RemainderByZero.message(), "remainder by zero");
        assert_eq!(
            EvalWarning::ShiftCountOutOfRange.message(),
            "shift count out of range"
        );
        assert_eq!(
            EvalWarning::LeftOperandIsBignum.message(),
            "left operand is a bignum; integer 0 assumed"
        );
        assert_eq!(
            EvalWarning::RightOperandIsBignum.message(),
            "right operand is a bignum; integer 0 assumed"
        );
    }

    #[test]
    fn bignum_binary_operands_warn_and_become_zero() {
        assert_eq!(
            eval_binary_operand(&Expr::BigInteger(u128::MAX), &none),
            Some(0)
        );
        let mut warnings = Vec::new();
        let mut evaluate =
            |expr: &Expr| eval_with_warnings(expr, &none, &mut |warning| warnings.push(warning));

        assert_eq!(
            evaluate(&Expr::binary(
                BinaryOp::Eq,
                Expr::BigInteger(u128::MAX),
                integer(0),
            )),
            Some(-1)
        );
        assert_eq!(
            evaluate(&Expr::binary(
                BinaryOp::Shl,
                integer(1),
                Expr::BigInteger(u128::MAX),
            )),
            Some(1)
        );
        assert_eq!(
            evaluate(&Expr::binary(
                BinaryOp::Add,
                integer(1_i128 << 64),
                integer(5),
            )),
            Some(5)
        );
        assert_eq!(
            evaluate(&Expr::binary(
                BinaryOp::Add,
                Expr::unary(
                    UnaryOp::Neg,
                    integer(i128::from(i64::MAX).saturating_add(2)),
                ),
                integer(6),
            )),
            Some(-9_223_372_036_854_775_803)
        );
        assert_eq!(
            evaluate(&Expr::binary(
                BinaryOp::Div,
                integer(7),
                Expr::BigInteger(u128::MAX),
            )),
            Some(7)
        );
        assert_eq!(
            warnings,
            [
                EvalWarning::LeftOperandIsBignum,
                EvalWarning::RightOperandIsBignum,
                EvalWarning::LeftOperandIsBignum,
                EvalWarning::RightOperandIsBignum,
                EvalWarning::DivideByZero,
            ]
        );
    }

    #[test]
    fn bignum_markers_propagate_through_bitwise_unary_but_not_logical_not() {
        let warnings = core::cell::RefCell::new(Vec::new());
        let mut record_warning = |warning| warnings.borrow_mut().push(warning);
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(
                    BinaryOp::Eq,
                    Expr::unary(UnaryOp::BitNot, Expr::BigInteger(u128::MAX)),
                    integer(-1),
                ),
                &none,
                &mut record_warning,
            ),
            Some(0)
        );
        assert_eq!(
            warnings.borrow().as_slice(),
            [EvalWarning::LeftOperandIsBignum]
        );

        warnings.borrow_mut().clear();
        assert_eq!(
            eval_with_warnings(
                &Expr::binary(
                    BinaryOp::Eq,
                    Expr::unary(UnaryOp::LogicalNot, Expr::BigInteger(u128::MAX)),
                    integer(0),
                ),
                &none,
                &mut record_warning,
            ),
            Some(-1)
        );
        assert!(warnings.borrow().is_empty());
    }

    #[test]
    fn logical_operators_visit_and_normalize_bignum_operands() {
        for (op, left, expected, warning) in [
            (
                BinaryOp::LogicalAnd,
                integer(0),
                0,
                EvalWarning::RightOperandIsBignum,
            ),
            (
                BinaryOp::LogicalOr,
                integer(1),
                1,
                EvalWarning::RightOperandIsBignum,
            ),
            (
                BinaryOp::LogicalOr,
                Expr::BigInteger(u128::MAX),
                0,
                EvalWarning::LeftOperandIsBignum,
            ),
        ] {
            let mut warnings = Vec::new();
            assert_eq!(
                eval_with_warnings(
                    &Expr::binary(op, left, Expr::BigInteger(u128::MAX)),
                    &none,
                    &mut |value| warnings.push(value),
                ),
                Some(expected),
            );
            let expected_warnings = if op == BinaryOp::LogicalOr && expected == 0 {
                vec![
                    EvalWarning::LeftOperandIsBignum,
                    EvalWarning::RightOperandIsBignum,
                ]
            } else {
                vec![warning]
            };
            assert_eq!(warnings, expected_warnings);
        }
    }

    #[test]
    fn shifts_are_logical_64_bit_and_out_of_range_yields_zero() {
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Shl, integer(1), integer(128))),
            Some(0)
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Shr, integer(-4), integer(1))),
            Some(i128::from(i64::MAX - 1))
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Shr, integer(-1), integer(1))),
            Some(i128::from(i64::MAX))
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Shr, integer(-1), integer(64))),
            Some(0)
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Shr, integer(-1), integer(-1))),
            Some(0)
        );
    }

    #[test]
    fn binary_arithmetic_uses_signed_64_bit_operands() {
        let all_ones = integer(0xffff_ffff_ffff_ffff);
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Div, all_ones.clone(), integer(2))),
            Some(0)
        );
        assert_eq!(
            fold(&Expr::binary(BinaryOp::Rem, all_ones, integer(2))),
            Some(-1)
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::Eq,
                integer(1_i128 << 64),
                integer(0)
            )),
            Some(-1)
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::Add,
                integer(i64::MAX.into()),
                integer(1)
            )),
            Some(i128::from(i64::MIN))
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::Sub,
                integer(i64::MIN.into()),
                integer(1)
            )),
            Some(i128::from(i64::MAX))
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::Mul,
                integer(i64::MAX.into()),
                integer(2)
            )),
            Some(-2)
        );
        assert_eq!(
            fold(&Expr::binary(
                BinaryOp::Div,
                integer(i64::MIN.into()),
                integer(-1)
            )),
            Some(i128::from(i64::MIN))
        );
    }

    #[test]
    fn nested_expression_folds() {
        // (2 + 3) * 4 == 20
        let expr = Expr::binary(
            BinaryOp::Mul,
            Expr::binary(BinaryOp::Add, integer(2), integer(3)),
            integer(4),
        );
        assert_eq!(fold(&expr), Some(20));
    }

    #[test]
    fn location_counter_folds_to_section_relative_value() {
        assert_eq!(
            eval_with_location(&Expr::Dot(span()), section(1), 9, &no_fold_value),
            Some(FoldValue::SectionRelative {
                section: section(1),
                offset: 9,
            })
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Add, Expr::Dot(span()), integer(4)),
                section(1),
                9,
                &no_fold_value,
            ),
            Some(FoldValue::SectionRelative {
                section: section(1),
                offset: 13,
            })
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Sub, Expr::Dot(span()), integer(4)),
                section(1),
                9,
                &no_fold_value,
            ),
            Some(FoldValue::SectionRelative {
                section: section(1),
                offset: 5,
            })
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Add, integer(4), Expr::Dot(span())),
                section(1),
                9,
                &no_fold_value,
            ),
            Some(FoldValue::SectionRelative {
                section: section(1),
                offset: 13,
            })
        );
    }

    #[test]
    fn section_relative_difference_folds_within_same_section() {
        let resolver = |name: &str| {
            if name == "label" {
                Some(FoldValue::SectionRelative {
                    section: section(2),
                    offset: 3,
                })
            } else if name == "far" {
                Some(FoldValue::SectionRelative {
                    section: section(3),
                    offset: 5,
                })
            } else {
                None
            }
        };
        assert_eq!(
            eval_with_location(
                &Expr::binary(
                    BinaryOp::Sub,
                    Expr::Dot(span()),
                    Expr::Symbol {
                        name: String::from("label"),
                        span: span(),
                    },
                ),
                section(2),
                11,
                &resolver,
            ),
            Some(FoldValue::Absolute(8))
        );
        for (op, expected) in [
            (BinaryOp::Eq, 0),
            (BinaryOp::Ne, -1),
            (BinaryOp::Lt, 0),
            (BinaryOp::Gt, -1),
            (BinaryOp::Le, 0),
            (BinaryOp::Ge, -1),
        ] {
            assert_eq!(
                eval_with_location(
                    &Expr::binary(
                        op,
                        Expr::Dot(span()),
                        Expr::Symbol {
                            name: String::from("label"),
                            span: span(),
                        },
                    ),
                    section(2),
                    11,
                    &resolver,
                ),
                Some(FoldValue::Absolute(expected)),
                "op: {op:?}"
            );
        }
        assert_eq!(
            eval_with_location(
                &Expr::binary(
                    BinaryOp::Sub,
                    Expr::Dot(span()),
                    Expr::Symbol {
                        name: String::from("other"),
                        span: span(),
                    },
                ),
                section(2),
                11,
                &resolver,
            ),
            None
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(
                    BinaryOp::Sub,
                    Expr::Dot(span()),
                    Expr::Symbol {
                        name: String::from("far"),
                        span: span(),
                    },
                ),
                section(2),
                11,
                &resolver,
            ),
            None
        );
    }

    #[test]
    fn checked_location_folding_rejects_cross_section_arithmetic_and_comparisons() {
        let resolver = |name: &str| match name {
            "text" | "text_alias" => Some(FoldValue::SectionRelative {
                section: section(1),
                offset: 4,
            }),
            "data" => Some(FoldValue::SectionRelative {
                section: section(2),
                offset: 4,
            }),
            "absolute" => Some(FoldValue::Absolute(4)),
            _ => None,
        };
        let symbol = |name: &str| Expr::Symbol {
            name: String::from(name),
            span: span(),
        };
        for op in [
            BinaryOp::Sub,
            BinaryOp::Eq,
            BinaryOp::Ne,
            BinaryOp::Lt,
            BinaryOp::Gt,
            BinaryOp::Le,
            BinaryOp::Ge,
        ] {
            assert_eq!(
                try_eval_with_location(
                    &Expr::binary(op, symbol("text"), symbol("data")),
                    section(1),
                    0,
                    &resolver,
                ),
                Err(crate::ErrorKind::DifferentSections),
                "op: {op:?}",
            );
        }
        assert_eq!(
            try_eval_with_location(
                &Expr::binary(BinaryOp::Eq, symbol("text"), symbol("text_alias")),
                section(1),
                0,
                &resolver,
            ),
            Ok(Some(FoldValue::Absolute(-1)))
        );
        assert_eq!(
            try_eval_with_location(
                &Expr::binary(BinaryOp::Eq, symbol("text"), symbol("absolute")),
                section(1),
                0,
                &resolver,
            ),
            Ok(Some(FoldValue::Absolute(0)))
        );
        assert_eq!(
            try_eval_with_location(&symbol("missing"), section(1), 0, &resolver),
            Ok(None)
        );
    }

    #[test]
    fn checked_location_errors_propagate_through_nested_and_logical_operands() {
        let resolver = |name: &str| match name {
            "text" => Some(FoldValue::SectionRelative {
                section: section(1),
                offset: 4,
            }),
            "data" => Some(FoldValue::SectionRelative {
                section: section(2),
                offset: 8,
            }),
            "absolute" => Some(FoldValue::Absolute(4)),
            _ => None,
        };
        let symbol = |name: &str| Expr::Symbol {
            name: String::from(name),
            span: span(),
        };
        let cross = || Expr::binary(BinaryOp::Sub, symbol("text"), symbol("data"));
        for expression in [
            Expr::unary(UnaryOp::Pos, cross()),
            Expr::binary(BinaryOp::Add, cross(), integer(1)),
            Expr::binary(BinaryOp::Add, integer(1), cross()),
            Expr::binary(BinaryOp::LogicalAnd, cross(), integer(1)),
            Expr::binary(BinaryOp::LogicalOr, integer(1), cross()),
        ] {
            assert_eq!(
                try_eval_with_location(&expression, section(1), 0, &resolver),
                Err(crate::ErrorKind::DifferentSections),
                "expression: {expression:?}"
            );
        }
        assert_eq!(
            try_eval_with_location(
                &Expr::binary(BinaryOp::Add, symbol("text"), symbol("data")),
                section(1),
                0,
                &resolver,
            ),
            Ok(None)
        );
        for op in [BinaryOp::Eq, BinaryOp::Ne] {
            let expected = if op == BinaryOp::Eq { 0 } else { -1 };
            for expression in [
                Expr::binary(op, symbol("absolute"), symbol("text")),
                Expr::binary(op, symbol("text"), symbol("absolute")),
                Expr::binary(op, symbol("absolute"), symbol("external")),
                Expr::binary(op, symbol("external"), symbol("absolute")),
            ] {
                assert_eq!(
                    try_eval_with_location(&expression, section(1), 0, &resolver),
                    Ok(Some(FoldValue::Absolute(expected))),
                    "op: {op:?}, expression: {expression:?}"
                );
            }
        }
        assert_eq!(
            try_eval_with_location(
                &Expr::binary(
                    BinaryOp::Eq,
                    Expr::binary(BinaryOp::Add, symbol("external"), integer(1)),
                    Expr::binary(BinaryOp::Add, symbol("external"), integer(2)),
                ),
                section(1),
                0,
                &resolver,
            ),
            Ok(Some(FoldValue::Absolute(0)))
        );
        assert_eq!(
            try_eval_with_location(&symbol("missing"), section(1), 0, &resolver),
            Ok(None)
        );
    }

    #[test]
    fn unsupported_relative_operations_remain_unresolved() {
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Mul, Expr::Dot(span()), integer(2)),
                section(1),
                9,
                &no_fold_value,
            ),
            None
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Sub, integer(2), Expr::Dot(span())),
                section(1),
                9,
                &no_fold_value,
            ),
            None
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Add, Expr::Dot(span()), Expr::Dot(span())),
                section(1),
                9,
                &no_fold_value,
            ),
            None
        );
        assert_eq!(
            eval_with_location(
                &Expr::unary(UnaryOp::Neg, Expr::Dot(span())),
                section(1),
                9,
                &no_fold_value
            ),
            None
        );
    }

    #[test]
    fn location_aware_folding_keeps_absolute_behavior() {
        let resolver = |name: &str| {
            if name == "abs" {
                Some(FoldValue::Absolute(6))
            } else {
                None
            }
        };
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Div, integer(8), integer(2)),
                section(1),
                0,
                &resolver,
            ),
            Some(FoldValue::Absolute(4))
        );
        assert_eq!(
            eval_with_location(
                &Expr::unary(UnaryOp::Neg, integer(5)),
                section(1),
                0,
                &resolver,
            ),
            Some(FoldValue::Absolute(-5))
        );
        assert_eq!(
            eval_with_location(
                &Expr::Symbol {
                    name: String::from("abs"),
                    span: span(),
                },
                section(1),
                0,
                &resolver,
            ),
            Some(FoldValue::Absolute(6))
        );
        assert_eq!(
            eval_with_location(
                &Expr::Symbol {
                    name: String::from("missing"),
                    span: span(),
                },
                section(1),
                0,
                &resolver,
            ),
            None
        );
        assert_eq!(
            eval_with_location(
                &Expr::Symbol {
                    name: String::from("unresolved"),
                    span: span(),
                },
                section(1),
                0,
                &no_fold_value,
            ),
            None
        );
    }

    #[test]
    fn location_aware_logical_folding_keeps_absolute_behavior() {
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::LogicalAnd, integer(0), Expr::Dot(span())),
                section(1),
                0,
                &no_fold_value,
            ),
            None
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::LogicalOr, integer(1), Expr::Dot(span())),
                section(1),
                0,
                &no_fold_value,
            ),
            None
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::LogicalAnd, integer(1), integer(2)),
                section(1),
                0,
                &no_fold_value,
            ),
            Some(FoldValue::Absolute(1))
        );
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::LogicalOr, integer(0), integer(0)),
                section(1),
                0,
                &no_fold_value,
            ),
            Some(FoldValue::Absolute(0))
        );
    }

    #[test]
    fn location_aware_relocs_and_exceptional_values_are_preserved() {
        assert_eq!(
            eval_with_location(
                &Expr::binary(BinaryOp::Div, integer(1), integer(0)),
                section(1),
                0,
                &no_fold_value,
            ),
            Some(FoldValue::Absolute(1))
        );
        assert_eq!(
            eval_with_location(
                &Expr::reloc(String::from("plt"), integer(1), span()),
                section(1),
                0,
                &no_fold_value,
            ),
            None
        );
        let mut warnings = Vec::new();
        {
            let mut record_warning = |warning| warnings.push(warning);
            assert_eq!(
                eval_with_location_and_warnings(
                    &Expr::binary(BinaryOp::Div, integer(1), integer(0)),
                    section(1),
                    0,
                    &no_fold_value,
                    &mut record_warning,
                ),
                Some(FoldValue::Absolute(1))
            );
            assert_eq!(
                eval_with_location_and_warnings(
                    &Expr::binary(
                        BinaryOp::Div,
                        Expr::Symbol {
                            name: String::from("missing"),
                            span: span(),
                        },
                        integer(0),
                    ),
                    section(1),
                    0,
                    &no_fold_value,
                    &mut record_warning,
                ),
                None
            );
        }
        assert_eq!(warnings, [EvalWarning::DivideByZero]);
    }

    #[test]
    fn location_aware_folding_preserves_raw_bignums_and_normalizes_binary_operands() {
        assert_eq!(
            eval_with_location(&Expr::BigInteger(u128::MAX), section(1), 0, &no_fold_value,),
            Some(FoldValue::Absolute(-1))
        );

        let mut warnings = Vec::new();
        assert_eq!(
            eval_with_location_and_warnings(
                &Expr::binary(BinaryOp::Eq, Expr::BigInteger(u128::MAX), integer(0),),
                section(1),
                0,
                &no_fold_value,
                &mut |warning| warnings.push(warning),
            ),
            Some(FoldValue::Absolute(-1))
        );
        assert_eq!(warnings, [EvalWarning::LeftOperandIsBignum]);
    }

    #[test]
    fn dot_relative_structural_relocatable_and_combine_zero_edge_cases() {
        let none = |_: &str| None;
        let sym = |name: &str| Expr::Symbol {
            name: String::from(name),
            span: span(),
        };

        // eval_dot_relative non-matching Add/Sub combinations.
        assert_eq!(
            eval_dot_relative(&Expr::binary(BinaryOp::Add, integer(1), integer(2)), &none),
            None
        );
        assert_eq!(
            eval_dot_relative(
                &Expr::binary(BinaryOp::Sub, integer(1), Expr::Dot(span())),
                &none
            ),
            None
        );
        assert_eq!(
            eval_dot_relative(
                &Expr::binary(BinaryOp::Sub, Expr::Dot(span()), Expr::Dot(span())),
                &none
            ),
            None
        );

        // Relocatable difference with a resolved symbol inside the addend exercises
        // `resolve_absolute` in location-aware evaluation.
        let expr = Expr::binary(
            BinaryOp::Sub,
            Expr::binary(BinaryOp::Add, sym("u"), sym("k")),
            sym("u"),
        );
        assert_eq!(
            eval_with_location(&expr, section(1), 0, &|name| {
                (name == "k").then_some(FoldValue::Absolute(5))
            }),
            Some(FoldValue::Absolute(5))
        );

        // Non-relocatable non-absolute LHS compared with a relocatable RHS stays unresolved.
        let non_reloc_lhs = Expr::binary(BinaryOp::Add, sym("a"), sym("b"));
        assert_eq!(
            eval(&Expr::binary(BinaryOp::Eq, non_reloc_lhs, sym("x")), &none),
            None
        );

        // Direct defensive zero-divisor behavior of `combine`.
        assert_eq!(super::combine(BinaryOp::Div, 7, 0), 7);
        assert_eq!(super::combine(BinaryOp::Rem, 7, 0), 0);
    }
}
