//! Assembly expressions used by immediates, data directives, and fixups.

use crate::alloc_prelude::*;
use crate::model::AsmSectionId;
use stratum_arena::Symbol;

/// Unary assembly expression operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnaryOp {
    /// Arithmetic negation.
    Neg,
    /// Bitwise complement.
    BitNot,
    /// Logical negation.
    LogicalNot,
}

/// Binary assembly expression operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinaryOp {
    /// Addition.
    Add,
    /// Subtraction.
    Sub,
    /// Multiplication.
    Mul,
    /// Integer division.
    Div,
    /// Integer remainder.
    Rem,
    /// Bitwise and.
    BitAnd,
    /// Bitwise or.
    BitOr,
    /// Bitwise exclusive-or.
    BitXor,
    /// Left shift.
    Shl,
    /// Right shift.
    Shr,
    /// Equal comparison, yielding all bits set for true and zero for false.
    Eq,
    /// Not-equal comparison, yielding all bits set for true and zero for false.
    Ne,
    /// Signed less-than comparison, yielding all bits set for true and zero for false.
    Lt,
    /// Signed greater-than comparison, yielding all bits set for true and zero for false.
    Gt,
    /// Signed less-than-or-equal comparison, yielding all bits set for true and zero for false.
    Le,
    /// Signed greater-than-or-equal comparison, yielding all bits set for true and zero for false.
    Ge,
}

/// A target-neutral assembly expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    /// Absolute integer value.
    Integer(i128),
    /// Reference to a symbol.
    Symbol(Symbol),
    /// Absolute offset within a section.
    SectionOffset {
        /// Referenced section.
        section: AsmSectionId,
        /// Byte offset within the section.
        offset: u64,
    },
    /// Unary expression.
    Unary {
        /// Operator.
        op: UnaryOp,
        /// Operand.
        expr: Box<Self>,
    },
    /// Binary expression.
    Binary {
        /// Operator.
        op: BinaryOp,
        /// Left operand.
        lhs: Box<Self>,
        /// Right operand.
        rhs: Box<Self>,
    },
    /// Target relocation modifier applied to another expression.
    RelocModifier {
        /// Modifier name, such as a GOT or page-relative selector.
        modifier: Symbol,
        /// Modified expression.
        expr: Box<Self>,
    },
}

impl Expr {
    /// Creates a unary expression.
    #[must_use]
    pub fn unary(op: UnaryOp, expr: Self) -> Self {
        Self::Unary {
            op,
            expr: Box::new(expr),
        }
    }

    /// Creates a binary expression.
    #[must_use]
    pub fn binary(op: BinaryOp, lhs: Self, rhs: Self) -> Self {
        Self::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
        }
    }

    /// Creates a relocation-modified expression.
    #[must_use]
    pub fn reloc_modifier(modifier: Symbol, expr: Self) -> Self {
        Self::RelocModifier {
            modifier,
            expr: Box::new(expr),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BinaryOp, Expr, UnaryOp};
    use stratum_arena::Symbol;

    #[test]
    fn expression_helpers_build_structured_trees() {
        let expr = Expr::binary(
            BinaryOp::Add,
            Expr::unary(UnaryOp::Neg, Expr::Integer(4)),
            Expr::Integer(9),
        );
        assert!(matches!(
            expr,
            Expr::Binary {
                op: BinaryOp::Add,
                ..
            }
        ));

        let expr = Expr::reloc_modifier(Symbol::default(), Expr::Integer(1));
        assert!(matches!(expr, Expr::RelocModifier { .. }));
    }
}
