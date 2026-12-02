//! Lowering from the GAS expression AST to the canonical [`stratum_asm::Expr`].

use crate::ast::{BinaryOp, Expr, UnaryOp};
use crate::eval::{eval, eval_binary_operand};
use stratum_arena::Symbol;
use stratum_asm::{AsmSectionId, BinaryOp as AsmBinaryOp, Expr as AsmExpr, UnaryOp as AsmUnaryOp};

/// Lowers `expr` to the representable subset of [`stratum_asm::Expr`].
///
/// `intern` turns a name (a symbol or a relocation modifier) into an arena [`Symbol`].
///
/// Constant-only GAS expressions are folded first, including comparison, logical, *bitwise
/// or-not*, and unary-plus forms that canonical IR cannot represent directly. A remaining
/// non-constant expression using an unrepresentable operator returns `None`.
#[must_use]
pub fn lower(expr: &Expr, intern: &mut dyn FnMut(&str) -> Symbol) -> Option<AsmExpr> {
    lower_inner(expr, None, intern)
}

/// Lowers `expr` to [`stratum_asm::Expr`] with a concrete current-location value.
///
/// The GAS location counter (`.` or a parsed `$` location atom) becomes a
/// [`stratum_asm::Expr::SectionOffset`] using `current_section` and `current_offset`. Other
/// constructs follow [`lower`].
#[must_use]
pub fn lower_with_location(
    expr: &Expr,
    current_section: AsmSectionId,
    current_offset: u64,
    intern: &mut dyn FnMut(&str) -> Symbol,
) -> Option<AsmExpr> {
    lower_inner(expr, Some((current_section, current_offset)), intern)
}

fn lower_inner(
    expr: &Expr,
    location: Option<(AsmSectionId, u64)>,
    intern: &mut dyn FnMut(&str) -> Symbol,
) -> Option<AsmExpr> {
    match expr {
        Expr::Integer(value) => Some(AsmExpr::Integer(*value)),
        Expr::BigInteger(value) => Some(AsmExpr::Integer(i128::from_le_bytes(value.to_le_bytes()))),
        Expr::Symbol { name, .. } => Some(AsmExpr::Symbol(intern(name))),
        Expr::Dot(_) => {
            location.map(|(section, offset)| AsmExpr::SectionOffset { section, offset })
        }
        Expr::Reloc { modifier, expr, .. } => {
            let inner = lower_inner(expr, location, intern)?;
            Some(AsmExpr::reloc_modifier(intern(modifier), inner))
        }
        unary @ Expr::Unary { op, expr } => {
            let Some(op) = lower_unary(*op) else {
                return fold_determined(unary);
            };
            let inner = lower_inner(expr, location, intern)?;
            Some(AsmExpr::unary(op, inner))
        }
        Expr::Binary { op, lhs, rhs } => {
            if let Some(value) = same_symbol_result(*op, lhs, rhs) {
                return Some(AsmExpr::Integer(value));
            }
            if (lhs.has_unconsumed_bignum() || rhs.has_unconsumed_bignum())
                && let Some(value) = eval(expr, &|_| None)
            {
                return Some(AsmExpr::Integer(value));
            }
            let Some(op) = lower_binary(*op) else {
                return fold_determined(expr);
            };
            let lhs = lower_binary_operand(lhs, location, intern)?;
            let rhs = lower_binary_operand(rhs, location, intern)?;
            Some(AsmExpr::binary(op, lhs, rhs))
        }
    }
}

fn same_symbol_result(op: BinaryOp, left: &Expr, right: &Expr) -> Option<i128> {
    let (Expr::Symbol { name: left, .. }, Expr::Symbol { name: right, .. }) = (left, right) else {
        return None;
    };
    let same = left == right;
    match op {
        BinaryOp::Eq => Some(if same { -1 } else { 0 }),
        BinaryOp::Ne => Some(if same { 0 } else { -1 }),
        BinaryOp::Sub | BinaryOp::Lt | BinaryOp::Gt if same => Some(0),
        BinaryOp::Le | BinaryOp::Ge if same => Some(-1),
        _ => None,
    }
}

fn lower_binary_operand(
    expr: &Expr,
    location: Option<(AsmSectionId, u64)>,
    intern: &mut dyn FnMut(&str) -> Symbol,
) -> Option<AsmExpr> {
    if let Some(value) = eval_binary_operand(expr, &|_| None) {
        Some(AsmExpr::Integer(value))
    } else {
        lower_inner(expr, location, intern)
    }
}

fn fold_determined(expr: &Expr) -> Option<AsmExpr> {
    eval(expr, &|_| None).map(AsmExpr::Integer)
}

fn lower_unary(op: UnaryOp) -> Option<AsmUnaryOp> {
    match op {
        UnaryOp::Neg => Some(AsmUnaryOp::Neg),
        UnaryOp::BitNot => Some(AsmUnaryOp::BitNot),
        UnaryOp::LogicalNot => Some(AsmUnaryOp::LogicalNot),
        UnaryOp::Pos => None,
    }
}

fn lower_binary(op: BinaryOp) -> Option<AsmBinaryOp> {
    match op {
        BinaryOp::Mul => Some(AsmBinaryOp::Mul),
        BinaryOp::Div => Some(AsmBinaryOp::Div),
        BinaryOp::Rem => Some(AsmBinaryOp::Rem),
        BinaryOp::Shl => Some(AsmBinaryOp::Shl),
        BinaryOp::Shr => Some(AsmBinaryOp::Shr),
        BinaryOp::BitOr => Some(AsmBinaryOp::BitOr),
        BinaryOp::BitAnd => Some(AsmBinaryOp::BitAnd),
        BinaryOp::BitXor => Some(AsmBinaryOp::BitXor),
        BinaryOp::Add => Some(AsmBinaryOp::Add),
        BinaryOp::Sub => Some(AsmBinaryOp::Sub),
        BinaryOp::Eq => Some(AsmBinaryOp::Eq),
        BinaryOp::Ne => Some(AsmBinaryOp::Ne),
        BinaryOp::Lt => Some(AsmBinaryOp::Lt),
        BinaryOp::Gt => Some(AsmBinaryOp::Gt),
        BinaryOp::Le => Some(AsmBinaryOp::Le),
        BinaryOp::Ge => Some(AsmBinaryOp::Ge),
        BinaryOp::OrNot | BinaryOp::LogicalAnd | BinaryOp::LogicalOr => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{lower, lower_with_location};
    use crate::alloc_prelude::*;
    use crate::ast::{BinaryOp, Expr, UnaryOp};
    use stratum_arena::{Interner, Symbol};
    use stratum_asm::{
        AsmSectionId, BinaryOp as AsmBinaryOp, Expr as AsmExpr, UnaryOp as AsmUnaryOp,
    };
    use stratum_diagnostics::{FileId, Span};

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 0, 1)
    }

    fn integer(value: i128) -> Expr {
        Expr::Integer(value)
    }

    fn symbol(name: &str) -> Expr {
        Expr::Symbol {
            name: String::from(name),
            span: span(),
        }
    }

    /// A reusable interning callback for tests that do not inspect the resulting symbols.
    fn intern_stub(_name: &str) -> Symbol {
        Symbol::default()
    }

    #[test]
    fn lowers_integer_and_symbol() {
        // Exercise lowering against a real interner so symbol identity is preserved.
        let mut interner = Interner::new();
        let main = interner.intern("main").unwrap_or_default();
        let mut intern = |name: &str| interner.intern(name).unwrap_or_default();
        assert_eq!(lower(&integer(9), &mut intern), Some(AsmExpr::Integer(9)));
        assert_eq!(
            lower(&symbol("main"), &mut intern),
            Some(AsmExpr::Symbol(main))
        );
    }

    #[test]
    fn lowers_representable_unary_and_binary() {
        let mut intern = intern_stub as fn(&str) -> Symbol;
        assert_eq!(
            lower(&Expr::unary(UnaryOp::Neg, integer(1)), &mut intern),
            Some(AsmExpr::unary(AsmUnaryOp::Neg, AsmExpr::Integer(1)))
        );
        assert_eq!(
            lower(&Expr::unary(UnaryOp::BitNot, integer(1)), &mut intern),
            Some(AsmExpr::unary(AsmUnaryOp::BitNot, AsmExpr::Integer(1)))
        );
        assert_eq!(
            lower(&Expr::unary(UnaryOp::LogicalNot, integer(1)), &mut intern),
            Some(AsmExpr::unary(AsmUnaryOp::LogicalNot, AsmExpr::Integer(1)))
        );

        let pairs = [
            (BinaryOp::Mul, AsmBinaryOp::Mul),
            (BinaryOp::Div, AsmBinaryOp::Div),
            (BinaryOp::Rem, AsmBinaryOp::Rem),
            (BinaryOp::Shl, AsmBinaryOp::Shl),
            (BinaryOp::Shr, AsmBinaryOp::Shr),
            (BinaryOp::BitOr, AsmBinaryOp::BitOr),
            (BinaryOp::BitAnd, AsmBinaryOp::BitAnd),
            (BinaryOp::BitXor, AsmBinaryOp::BitXor),
            (BinaryOp::Add, AsmBinaryOp::Add),
            (BinaryOp::Sub, AsmBinaryOp::Sub),
            (BinaryOp::Eq, AsmBinaryOp::Eq),
            (BinaryOp::Ne, AsmBinaryOp::Ne),
            (BinaryOp::Lt, AsmBinaryOp::Lt),
            (BinaryOp::Gt, AsmBinaryOp::Gt),
            (BinaryOp::Le, AsmBinaryOp::Le),
            (BinaryOp::Ge, AsmBinaryOp::Ge),
        ];
        for (gas, asm) in pairs {
            assert_eq!(
                lower(&Expr::binary(gas, integer(1), integer(2)), &mut intern),
                Some(AsmExpr::binary(
                    asm,
                    AsmExpr::Integer(1),
                    AsmExpr::Integer(2)
                )),
                "op: {gas:?}"
            );
        }
    }

    #[test]
    fn lowers_reloc_modifier() {
        let mut intern = intern_stub as fn(&str) -> Symbol;
        let lowered = lower(
            &Expr::reloc(String::from("plt"), symbol("foo"), span()),
            &mut intern,
        );
        assert!(matches!(lowered, Some(AsmExpr::RelocModifier { .. })));
    }

    #[test]
    fn lowers_location_counter_with_context() {
        let mut intern = intern_stub as fn(&str) -> Symbol;
        let section = AsmSectionId::from_raw(3);
        assert_eq!(
            lower_with_location(&Expr::Dot(span()), section, 42, &mut intern),
            Some(AsmExpr::SectionOffset {
                section,
                offset: 42
            })
        );
        assert_eq!(
            lower_with_location(
                &Expr::binary(BinaryOp::Add, Expr::Dot(span()), integer(4)),
                section,
                42,
                &mut intern,
            ),
            Some(AsmExpr::binary(
                AsmBinaryOp::Add,
                AsmExpr::SectionOffset {
                    section,
                    offset: 42
                },
                AsmExpr::Integer(4),
            ))
        );
        assert!(matches!(
            lower_with_location(
                &Expr::reloc(String::from("plt"), Expr::Dot(span()), span()),
                section,
                7,
                &mut intern,
            ),
            Some(AsmExpr::RelocModifier { .. })
        ));
    }

    #[test]
    fn constant_unrepresentable_nodes_fold_before_lowering() {
        let mut intern = intern_stub as fn(&str) -> Symbol;

        // Bare location counter.
        assert_eq!(lower(&Expr::Dot(span()), &mut intern), None);
        // Unary plus is folded because its operand is constant.
        assert_eq!(
            lower(&Expr::unary(UnaryOp::Pos, integer(1)), &mut intern),
            Some(AsmExpr::Integer(1))
        );

        let unsupported = [BinaryOp::OrNot, BinaryOp::LogicalAnd, BinaryOp::LogicalOr];
        for op in unsupported {
            assert!(lower(&Expr::binary(op, integer(1), integer(2)), &mut intern).is_some());
        }

        assert!(matches!(
            lower(
                &Expr::binary(BinaryOp::Eq, symbol("left"), integer(1)),
                &mut intern
            ),
            Some(AsmExpr::Binary {
                op: AsmBinaryOp::Eq,
                ..
            })
        ));
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Sub, symbol("same"), symbol("same")),
                &mut intern,
            ),
            Some(AsmExpr::Integer(0))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Eq, symbol("same"), symbol("same")),
                &mut intern,
            ),
            Some(AsmExpr::Integer(-1))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Ne, symbol("same"), symbol("same")),
                &mut intern,
            ),
            Some(AsmExpr::Integer(0))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Ne, symbol("left"), symbol("right")),
                &mut intern,
            ),
            Some(AsmExpr::Integer(-1))
        );
        for op in [BinaryOp::Le, BinaryOp::Ge] {
            assert_eq!(
                lower(
                    &Expr::binary(op, symbol("same"), symbol("same")),
                    &mut intern
                ),
                Some(AsmExpr::Integer(-1)),
                "op: {op:?}"
            );
        }

        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Eq, integer(1_i128 << 64), integer(0)),
                &mut intern,
            ),
            Some(AsmExpr::Integer(-1))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::LogicalAnd, integer(2), integer(3)),
                &mut intern,
            ),
            Some(AsmExpr::Integer(1))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::LogicalOr, integer(0), integer(3)),
                &mut intern,
            ),
            Some(AsmExpr::Integer(1))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::OrNot, integer(0), integer(0)),
                &mut intern,
            ),
            Some(AsmExpr::Integer(-1))
        );
    }

    #[test]
    fn lowering_preserves_raw_literals_and_symbolic_representable_operations() {
        let mut intern = intern_stub as fn(&str) -> Symbol;
        let oversized = 1_i128 << 64;
        assert_eq!(
            lower(&integer(oversized), &mut intern),
            Some(AsmExpr::Integer(oversized))
        );
        assert_eq!(
            lower(&Expr::BigInteger(u128::MAX), &mut intern),
            Some(AsmExpr::Integer(-1))
        );
        assert_eq!(
            lower(
                &Expr::binary(
                    BinaryOp::Add,
                    symbol("external"),
                    Expr::binary(BinaryOp::Eq, integer(1), integer(1)),
                ),
                &mut intern,
            ),
            Some(AsmExpr::binary(
                AsmBinaryOp::Add,
                AsmExpr::Symbol(Symbol::default()),
                AsmExpr::Integer(-1),
            ))
        );

        assert_eq!(
            lower(
                &Expr::binary(
                    BinaryOp::Add,
                    symbol("external"),
                    Expr::BigInteger(u128::MAX),
                ),
                &mut intern,
            ),
            Some(AsmExpr::binary(
                AsmBinaryOp::Add,
                AsmExpr::Symbol(Symbol::default()),
                AsmExpr::Integer(0),
            ))
        );
    }

    #[test]
    fn non_representable_child_poisons_parent() {
        let mut intern = intern_stub as fn(&str) -> Symbol;
        // A representable binary whose operand is a non-representable node.
        let expr = Expr::binary(BinaryOp::Add, integer(1), Expr::Dot(span()));
        assert_eq!(lower(&expr, &mut intern), None);
        // A reloc wrapping a non-representable node.
        let expr = Expr::reloc(String::from("plt"), Expr::Dot(span()), span());
        assert_eq!(lower(&expr, &mut intern), None);
        // A representable unary whose operand is non-representable.
        let expr = Expr::unary(UnaryOp::Neg, Expr::Dot(span()));
        assert_eq!(lower(&expr, &mut intern), None);
        // The right operand of a binary being non-representable.
        let expr = Expr::binary(BinaryOp::Mul, integer(2), Expr::Dot(span()));
        assert_eq!(lower(&expr, &mut intern), None);
    }

    #[test]
    fn distinct_symbol_comparisons_and_differences_stay_symbolic_or_fold_false() {
        let mut intern = intern_stub as fn(&str) -> Symbol;
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Eq, symbol("a"), symbol("b")),
                &mut intern
            ),
            Some(AsmExpr::Integer(0))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Sub, symbol("a"), symbol("b")),
                &mut intern
            ),
            Some(AsmExpr::binary(
                AsmBinaryOp::Sub,
                AsmExpr::Symbol(Symbol::default()),
                AsmExpr::Symbol(Symbol::default()),
            ))
        );
        assert_eq!(
            lower(
                &Expr::binary(BinaryOp::Le, symbol("a"), symbol("b")),
                &mut intern
            ),
            Some(AsmExpr::binary(
                AsmBinaryOp::Le,
                AsmExpr::Symbol(Symbol::default()),
                AsmExpr::Symbol(Symbol::default()),
            ))
        );
    }
}
