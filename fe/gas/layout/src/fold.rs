//! Constant folding for neutral assembly expressions.

use crate::error::Result;
use stratum_arena::Symbol;
use stratum_asm::{BinaryOp, Expr, UnaryOp};

/// Folds `expr` to a constant value, using `resolve` to look up internal symbol values.
///
/// `resolve` maps an interned symbol name to its resolved value, or returns `None` when the
/// symbol is not a defined, internal label. The result distinguishes three outcomes:
///
/// - `Ok(Some(value))` — the expression folded to a fully-known constant.
/// - `Ok(None)` — the expression references an unresolved or external symbol, or a relocation
///   modifier, and therefore has no constant value yet. This is not an error; such values become
///   relocations.
/// - `Err(_)` — reserved for evaluation failures added by future expression forms.
///
/// A [`SectionOffset`](Expr::SectionOffset) folds to its byte offset within the section (its
/// section base is resolved later by the object writer), so a same-section difference such as
/// `here - there` folds to a constant.
///
/// Recoverable GNU exceptional operations have already been diagnosed by the frontend: division
/// by zero retains the numerator, remainder by zero yields zero, and invalid shifts yield zero.
///
/// # Errors
///
/// The current expression forms do not produce an error. The `Result` is retained so callers can
/// propagate future evaluation failures without an API change.
pub fn fold(expr: &Expr, resolve: &dyn Fn(Symbol) -> Option<i128>) -> Result<Option<i128>> {
    match expr {
        Expr::Integer(value) => Ok(Some(*value)),
        Expr::Symbol(name) => Ok(resolve(*name)),
        Expr::SectionOffset { offset, .. } => Ok(Some(i128::from(*offset))),
        Expr::RelocModifier { .. } => Ok(None),
        Expr::Unary { op, expr } => Ok(fold(expr, resolve)?.map(|value| apply_unary(*op, value))),
        Expr::Binary { op, lhs, rhs } => {
            let left = fold(lhs, resolve)?;
            let right = fold(rhs, resolve)?;
            match (left, right) {
                (Some(a), Some(b)) => Ok(Some(combine(*op, a, b))),
                _ => Ok(None),
            }
        }
    }
}

/// The outcome of partially folding an expression for relocation generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelocFold {
    /// The expression folded to a fully-known constant; no relocation is needed.
    Const(i128),
    /// A single unresolved symbol reference plus a constant addend (`symbol + addend`).
    Symbol {
        /// The unresolved symbol the relocation targets.
        symbol: Symbol,
        /// The constant addend applied to the symbol.
        addend: i128,
    },
    /// Unresolved in a way that is not a simple `symbol +/- constant` (for example a relocation
    /// modifier, or a combination of several symbols). The caller keeps the original expression.
    Other,
}

/// Partially folds `expr` for relocation generation, splitting a `symbol +/- constant` reference
/// into its target [`Symbol`] and constant addend.
///
/// `resolve` maps an interned symbol name to its resolved internal value, mirroring [`fold`]. A
/// fully resolvable expression returns [`RelocFold::Const`]; an expression reducible to one
/// unresolved symbol plus a constant returns [`RelocFold::Symbol`]; anything else (relocation
/// modifiers, multiple symbols, unsupported operators on a symbol) returns [`RelocFold::Other`].
///
/// # Errors
///
/// The current expression forms do not produce an error. The `Result` is retained for parity with
/// [`fold`] and future expression forms.
pub fn reloc_fold(expr: &Expr, resolve: &dyn Fn(Symbol) -> Option<i128>) -> Result<RelocFold> {
    match expr {
        Expr::Integer(value) => Ok(RelocFold::Const(*value)),
        Expr::SectionOffset { offset, .. } => Ok(RelocFold::Const(i128::from(*offset))),
        Expr::Symbol(name) => Ok(match resolve(*name) {
            Some(value) => RelocFold::Const(value),
            None => RelocFold::Symbol {
                symbol: *name,
                addend: 0,
            },
        }),
        Expr::RelocModifier { .. } => Ok(RelocFold::Other),
        Expr::Unary { op, expr } => Ok(match reloc_fold(expr, resolve)? {
            RelocFold::Const(value) => RelocFold::Const(apply_unary(*op, value)),
            _ => RelocFold::Other,
        }),
        Expr::Binary { op, lhs, rhs } => {
            let left = reloc_fold(lhs, resolve)?;
            let right = reloc_fold(rhs, resolve)?;
            Ok(combine_reloc(*op, left, right))
        }
    }
}

fn combine_reloc(op: BinaryOp, left: RelocFold, right: RelocFold) -> RelocFold {
    match (left, right) {
        (RelocFold::Const(a), RelocFold::Const(b)) => RelocFold::Const(combine(op, a, b)),
        (RelocFold::Symbol { symbol, addend }, RelocFold::Const(b)) => match op {
            BinaryOp::Add => RelocFold::Symbol {
                symbol,
                addend: combine(BinaryOp::Add, addend, b),
            },
            BinaryOp::Sub => RelocFold::Symbol {
                symbol,
                addend: combine(BinaryOp::Sub, addend, b),
            },
            _ => RelocFold::Other,
        },
        (RelocFold::Const(a), RelocFold::Symbol { symbol, addend }) => match op {
            BinaryOp::Add => RelocFold::Symbol {
                symbol,
                addend: combine(BinaryOp::Add, a, addend),
            },
            _ => RelocFold::Other,
        },
        _ => RelocFold::Other,
    }
}

fn apply_unary(op: UnaryOp, value: i128) -> i128 {
    match op {
        UnaryOp::Neg => value.wrapping_neg(),
        UnaryOp::BitNot => !value,
        UnaryOp::LogicalNot => i128::from(value == 0),
    }
}

fn combine(op: BinaryOp, a: i128, b: i128) -> i128 {
    let a = gas_i64(a);
    let b = gas_i64(b);
    match op {
        BinaryOp::Add => i128::from(a.wrapping_add(b)),
        BinaryOp::Sub => i128::from(a.wrapping_sub(b)),
        BinaryOp::Mul => i128::from(a.wrapping_mul(b)),
        BinaryOp::Div => i128::from(if b == 0 { a } else { a.wrapping_div(b) }),
        BinaryOp::Rem => i128::from(if b == 0 { 0 } else { a.wrapping_rem(b) }),
        BinaryOp::BitAnd => i128::from(a & b),
        BinaryOp::BitOr => i128::from(a | b),
        BinaryOp::BitXor => i128::from(a ^ b),
        BinaryOp::Shl => shift_amount(i128::from(b)).map_or(0, |amount| {
            i128::from(a.cast_unsigned().wrapping_shl(amount).cast_signed())
        }),
        BinaryOp::Shr => shift_amount(i128::from(b)).map_or(0, |amount| {
            i128::from(a.cast_unsigned().wrapping_shr(amount).cast_signed())
        }),
        BinaryOp::Eq => {
            if a == b {
                -1
            } else {
                0
            }
        }
        BinaryOp::Ne => {
            if a == b {
                0
            } else {
                -1
            }
        }
        BinaryOp::Lt => {
            if a < b {
                -1
            } else {
                0
            }
        }
        BinaryOp::Gt => {
            if a > b {
                -1
            } else {
                0
            }
        }
        BinaryOp::Le => {
            if a <= b {
                -1
            } else {
                0
            }
        }
        BinaryOp::Ge => {
            if a >= b {
                -1
            } else {
                0
            }
        }
    }
}

fn shift_amount(value: i128) -> Option<u32> {
    u32::try_from(value).ok().filter(|amount| *amount < 64)
}

fn gas_i64(value: i128) -> i64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = value.to_le_bytes();
    i64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

#[cfg(test)]
mod tests {
    use super::{RelocFold, fold, reloc_fold};
    use stratum_arena::Symbol;
    use stratum_asm::{BinaryOp, Expr, UnaryOp};

    fn no_symbols(_: Symbol) -> Option<i128> {
        None
    }

    fn module() -> stratum_asm::AsmModule {
        stratum_asm::AsmModule::from_target_spec(stratum_oir::TargetSpec::x86_64())
    }

    #[test]
    fn folds_integers_and_section_offsets() {
        assert_eq!(fold(&Expr::Integer(42), &no_symbols).unwrap(), Some(42));
        let section = stratum_asm::AsmSectionId::from_raw(0);
        let offset = Expr::SectionOffset {
            section,
            offset: 12,
        };
        assert_eq!(fold(&offset, &no_symbols).unwrap(), Some(12));
    }

    #[test]
    fn resolves_internal_symbols_and_label_differences() {
        let mut module = module();
        let here = module.intern("here").unwrap();
        let there = module.intern("there").unwrap();
        let resolve = move |name: Symbol| {
            if name == here {
                Some(20)
            } else if name == there {
                Some(8)
            } else {
                None
            }
        };
        let difference = Expr::binary(BinaryOp::Sub, Expr::Symbol(here), Expr::Symbol(there));
        assert_eq!(fold(&difference, &resolve).unwrap(), Some(12));
        let other = module.intern("other").unwrap();
        assert_eq!(fold(&Expr::Symbol(other), &resolve).unwrap(), None);
    }

    #[test]
    fn unresolved_symbols_and_reloc_modifiers_are_not_foldable() {
        let mut module = module();
        let name = module.intern("ext").unwrap();
        assert_eq!(fold(&Expr::Symbol(name), &no_symbols).unwrap(), None);
        let modifier = Expr::reloc_modifier(name, Expr::Integer(1));
        assert_eq!(fold(&modifier, &no_symbols).unwrap(), None);
        let partial = Expr::binary(BinaryOp::Add, Expr::Symbol(name), Expr::Integer(1));
        assert_eq!(fold(&partial, &no_symbols).unwrap(), None);
    }

    #[test]
    fn applies_unary_operators() {
        let neg = Expr::unary(UnaryOp::Neg, Expr::Integer(5));
        assert_eq!(fold(&neg, &no_symbols).unwrap(), Some(-5));
        let bit_not = Expr::unary(UnaryOp::BitNot, Expr::Integer(0));
        assert_eq!(fold(&bit_not, &no_symbols).unwrap(), Some(-1));
        let logical = Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0));
        assert_eq!(fold(&logical, &no_symbols).unwrap(), Some(1));
        let logical_oversized = Expr::unary(UnaryOp::LogicalNot, Expr::Integer(1_i128 << 64));
        assert_eq!(fold(&logical_oversized, &no_symbols).unwrap(), Some(0));
        let oversized = 1_i128 << 64;
        let raw_negation = Expr::unary(UnaryOp::Neg, Expr::Integer(oversized));
        assert_eq!(fold(&raw_negation, &no_symbols).unwrap(), Some(-oversized));
        let below_i64_min_magnitude = i128::from(i64::MAX) + 2;
        let below_i64_min = Expr::unary(UnaryOp::Neg, Expr::Integer(below_i64_min_magnitude));
        assert_eq!(
            fold(&below_i64_min, &no_symbols).unwrap(),
            Some(-9_223_372_036_854_775_809)
        );
    }

    #[test]
    fn evaluates_every_binary_operator() {
        let cases = [
            (BinaryOp::Add, 6, 4, 10),
            (BinaryOp::Sub, 6, 4, 2),
            (BinaryOp::Mul, 6, 4, 24),
            (BinaryOp::Div, 12, 4, 3),
            (BinaryOp::Rem, 13, 4, 1),
            (BinaryOp::BitAnd, 0b1100, 0b1010, 0b1000),
            (BinaryOp::BitOr, 0b1100, 0b1010, 0b1110),
            (BinaryOp::BitXor, 0b1100, 0b1010, 0b0110),
            (BinaryOp::Shl, 1, 4, 16),
            (BinaryOp::Shr, 256, 2, 64),
            (BinaryOp::Eq, 4, 4, -1),
            (BinaryOp::Eq, 4, 5, 0),
            (BinaryOp::Ne, 4, 4, 0),
            (BinaryOp::Ne, 4, 5, -1),
            (BinaryOp::Lt, 4, 5, -1),
            (BinaryOp::Lt, 5, 4, 0),
            (BinaryOp::Gt, 5, 4, -1),
            (BinaryOp::Gt, 4, 5, 0),
            (BinaryOp::Le, 4, 4, -1),
            (BinaryOp::Le, 5, 4, 0),
            (BinaryOp::Ge, 4, 4, -1),
            (BinaryOp::Ge, 4, 5, 0),
        ];
        for (op, a, b, expected) in cases {
            let expr = Expr::binary(op, Expr::Integer(a), Expr::Integer(b));
            assert_eq!(fold(&expr, &no_symbols).unwrap(), Some(expected));
        }
    }

    #[test]
    fn out_of_range_shift_amounts_yield_zero() {
        let expr = Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(128));
        assert_eq!(fold(&expr, &no_symbols).unwrap(), Some(0));
        let logical = Expr::binary(BinaryOp::Shr, Expr::Integer(-1), Expr::Integer(1));
        assert_eq!(
            fold(&logical, &no_symbols).unwrap(),
            Some(i128::from(i64::MAX))
        );
        for amount in [-1, 64, 65, 128] {
            let expr = Expr::binary(BinaryOp::Shr, Expr::Integer(-1), Expr::Integer(amount));
            assert_eq!(fold(&expr, &no_symbols).unwrap(), Some(0));
        }
    }

    #[test]
    fn signed_64_bit_folding_preserves_bare_oversized_literals() {
        let oversized = 1_i128 << 64;
        assert_eq!(
            fold(&Expr::Integer(oversized), &no_symbols).unwrap(),
            Some(oversized)
        );
        let cases = [
            (BinaryOp::Add, i128::from(i64::MAX), 1, i128::from(i64::MIN)),
            (BinaryOp::Sub, i128::from(i64::MIN), 1, i128::from(i64::MAX)),
            (BinaryOp::Mul, i128::from(i64::MAX), 2, -2),
            (BinaryOp::Div, 0xffff_ffff_ffff_ffff, 2, 0),
            (BinaryOp::Rem, 0xffff_ffff_ffff_ffff, 2, -1),
        ];
        for (op, left, right, expected) in cases {
            let expr = Expr::binary(op, Expr::Integer(left), Expr::Integer(right));
            assert_eq!(fold(&expr, &no_symbols).unwrap(), Some(expected));
        }

        let section = stratum_asm::AsmSectionId::from_raw(0);
        let difference = Expr::binary(
            BinaryOp::Sub,
            Expr::SectionOffset {
                section,
                offset: u64::MAX,
            },
            Expr::SectionOffset { section, offset: 0 },
        );
        assert_eq!(fold(&difference, &no_symbols).unwrap(), Some(-1));
    }

    #[test]
    fn division_and_remainder_by_zero_use_gnu_recovery_values() {
        let div = Expr::binary(BinaryOp::Div, Expr::Integer(7), Expr::Integer(0));
        assert_eq!(fold(&div, &no_symbols).unwrap(), Some(7));
        let rem = Expr::binary(BinaryOp::Rem, Expr::Integer(7), Expr::Integer(0));
        assert_eq!(fold(&rem, &no_symbols).unwrap(), Some(0));
    }

    #[test]
    fn reloc_fold_splits_symbol_and_addend() {
        let mut module = module();
        let ext = module.intern("ext").unwrap();
        let here = module.intern("here").unwrap();
        let resolve = move |name: Symbol| if name == here { Some(20) } else { None };
        // Fully resolvable expressions fold to a constant (no relocation).
        assert_eq!(
            reloc_fold(&Expr::Integer(7), &resolve).unwrap(),
            RelocFold::Const(7)
        );
        let section = stratum_asm::AsmSectionId::from_raw(0);
        let offset = Expr::SectionOffset { section, offset: 4 };
        assert_eq!(reloc_fold(&offset, &resolve).unwrap(), RelocFold::Const(4));
        assert_eq!(
            reloc_fold(&Expr::Symbol(here), &resolve).unwrap(),
            RelocFold::Const(20)
        );
        // A bare unresolved symbol relocates with a zero addend.
        assert_eq!(
            reloc_fold(&Expr::Symbol(ext), &resolve).unwrap(),
            RelocFold::Symbol {
                symbol: ext,
                addend: 0
            }
        );
        // `symbol + const`, `const + symbol`, and `symbol - const` extract the addend.
        let plus = Expr::binary(BinaryOp::Add, Expr::Symbol(ext), Expr::Integer(16));
        assert_eq!(
            reloc_fold(&plus, &resolve).unwrap(),
            RelocFold::Symbol {
                symbol: ext,
                addend: 16
            }
        );
        let rplus = Expr::binary(BinaryOp::Add, Expr::Integer(5), Expr::Symbol(ext));
        assert_eq!(
            reloc_fold(&rplus, &resolve).unwrap(),
            RelocFold::Symbol {
                symbol: ext,
                addend: 5
            }
        );
        let minus = Expr::binary(BinaryOp::Sub, Expr::Symbol(ext), Expr::Integer(4));
        assert_eq!(
            reloc_fold(&minus, &resolve).unwrap(),
            RelocFold::Symbol {
                symbol: ext,
                addend: -4
            }
        );
        let wrapped = Expr::binary(
            BinaryOp::Add,
            Expr::Symbol(ext),
            Expr::Integer(0xffff_ffff_ffff_ffff),
        );
        assert_eq!(
            reloc_fold(&wrapped, &resolve).unwrap(),
            RelocFold::Symbol {
                symbol: ext,
                addend: -1
            }
        );
        // Constant-only sub-expressions keep folding through any operator.
        let consts = Expr::binary(BinaryOp::Mul, Expr::Integer(3), Expr::Integer(4));
        assert_eq!(reloc_fold(&consts, &resolve).unwrap(), RelocFold::Const(12));
        let neg_const = Expr::unary(UnaryOp::Neg, Expr::Integer(5));
        assert_eq!(
            reloc_fold(&neg_const, &resolve).unwrap(),
            RelocFold::Const(-5)
        );
    }

    #[test]
    fn reloc_fold_rejects_non_simple_relocations() {
        let mut module = module();
        let a = module.intern("a").unwrap();
        let b = module.intern("b").unwrap();
        // A relocation modifier is not a simple `symbol +/- constant`.
        let modifier = Expr::reloc_modifier(a, Expr::Integer(1));
        assert_eq!(
            reloc_fold(&modifier, &no_symbols).unwrap(),
            RelocFold::Other
        );
        // Two distinct unresolved symbols cannot share one relocation.
        let two = Expr::binary(BinaryOp::Add, Expr::Symbol(a), Expr::Symbol(b));
        assert_eq!(reloc_fold(&two, &no_symbols).unwrap(), RelocFold::Other);
        // `const - symbol` would need a negated symbol relocation.
        let neg = Expr::binary(BinaryOp::Sub, Expr::Integer(1), Expr::Symbol(a));
        assert_eq!(reloc_fold(&neg, &no_symbols).unwrap(), RelocFold::Other);
        // `symbol * const` is not a representable relocation.
        let scaled = Expr::binary(BinaryOp::Mul, Expr::Symbol(a), Expr::Integer(2));
        assert_eq!(reloc_fold(&scaled, &no_symbols).unwrap(), RelocFold::Other);
        // A unary operator applied to a symbol relocation is unsupported.
        let neg_sym = Expr::unary(UnaryOp::Neg, Expr::Symbol(a));
        assert_eq!(reloc_fold(&neg_sym, &no_symbols).unwrap(), RelocFold::Other);
    }

    #[test]
    fn reloc_fold_uses_gnu_exception_recovery_values() {
        let div = Expr::binary(BinaryOp::Div, Expr::Integer(1), Expr::Integer(0));
        assert_eq!(reloc_fold(&div, &no_symbols).unwrap(), RelocFold::Const(1));
        let rem = Expr::binary(BinaryOp::Rem, Expr::Integer(1), Expr::Integer(0));
        assert_eq!(reloc_fold(&rem, &no_symbols).unwrap(), RelocFold::Const(0));
    }
}
