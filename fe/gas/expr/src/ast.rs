//! The GAS-faithful expression AST produced by the parser.
//!
//! GAS expressions support more operators than the canonical [`stratum_asm::Expr`], so this
//! crate defines its own tree. Comparison and logical operators, the *bitwise or-not* operator,
//! the current-location counter, and per-target relocation operators (`@plt`, `@got`, ...) all
//! have dedicated representations here.

use alloc::boxed::Box;
use alloc::string::String;
use stratum_diagnostics::Span;

/// A prefix unary operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnaryOp {
    /// Arithmetic negation, `-`.
    Neg,
    /// Bitwise complement, `~`.
    BitNot,
    /// Logical negation, `!`.
    LogicalNot,
    /// Unary plus, `+` (a no-op that preserves its operand).
    Pos,
}

/// An infix binary operator, including operators that the canonical IR cannot represent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryOp {
    /// Multiplication, `*`.
    Mul,
    /// Truncating division, `/`.
    Div,
    /// Remainder, `%`.
    Rem,
    /// Left shift, `<<`.
    Shl,
    /// Right shift, `>>`.
    Shr,
    /// Bitwise inclusive or, `|`.
    BitOr,
    /// Bitwise and, `&`.
    BitAnd,
    /// Bitwise exclusive or, `^`.
    BitXor,
    /// Bitwise or-not, `!`, computing `lhs | !rhs`.
    OrNot,
    /// Addition, `+`.
    Add,
    /// Subtraction, `-`.
    Sub,
    /// Equality, `==`.
    Eq,
    /// Inequality, `<>` or `!=`.
    Ne,
    /// Less than, `<`.
    Lt,
    /// Greater than, `>`.
    Gt,
    /// Less than or equal, `<=`.
    Le,
    /// Greater than or equal, `>=`.
    Ge,
    /// Logical and, `&&`.
    LogicalAnd,
    /// Logical or, `||`.
    LogicalOr,
}

/// A parsed GAS expression.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    /// An absolute integer constant.
    Integer(i128),
    /// A raw unsigned integer that exceeds GAS's ordinary 64-bit word range.
    ///
    /// GAS preserves such leaves for wide data directives, but diagnoses them as bignum operands
    /// and substitutes zero when they participate directly in a binary expression.
    BigInteger(u128),
    /// A reference to a named symbol.
    Symbol {
        /// The symbol's spelling.
        name: String,
        /// The source span the name covers.
        span: Span,
    },
    /// The current-location counter, spelled `.` (or `$` on targets/syntaxes that use `$` as a
    /// location atom rather than as an immediate prefix or symbol character).
    Dot(Span),
    /// A prefix unary application.
    Unary {
        /// The operator.
        op: UnaryOp,
        /// The operand.
        expr: Box<Self>,
    },
    /// An infix binary application.
    Binary {
        /// The operator.
        op: BinaryOp,
        /// The left operand.
        lhs: Box<Self>,
        /// The right operand.
        rhs: Box<Self>,
    },
    /// A relocation operator (`@name`) applied to a sub-expression.
    Reloc {
        /// The relocation modifier name, without the leading `@`.
        modifier: String,
        /// The modified expression.
        expr: Box<Self>,
        /// The span covering `@name`.
        span: Span,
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

    /// Creates a relocation-modified expression covering `span`.
    #[must_use]
    pub fn reloc(modifier: String, expr: Self, span: Span) -> Self {
        Self::Reloc {
            modifier,
            expr: Box::new(expr),
            span,
        }
    }

    /// Returns whether this expression still carries an unconsumed GAS bignum value.
    ///
    /// A binary operator consumes bignum operands by warning and substituting zero. Unary `+`,
    /// `-`, and `~` preserve bignum provenance, while logical `!` consumes it.
    #[must_use]
    pub fn has_unconsumed_bignum(&self) -> bool {
        match self {
            Self::BigInteger(_) => true,
            Self::Integer(value) => *value > i128::from(u64::MAX),
            Self::Unary {
                op: UnaryOp::Pos | UnaryOp::Neg | UnaryOp::BitNot,
                expr,
            } => expr.has_unconsumed_bignum(),
            Self::Symbol { .. }
            | Self::Dot(_)
            | Self::Reloc { .. }
            | Self::Unary {
                op: UnaryOp::LogicalNot,
                ..
            }
            | Self::Binary { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BinaryOp, Expr, UnaryOp};
    use crate::alloc_prelude::*;
    use stratum_diagnostics::{FileId, Span};

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 0, 1)
    }

    #[test]
    fn helpers_build_nested_trees() {
        let unary = Expr::unary(UnaryOp::Neg, Expr::Integer(3));
        assert_eq!(
            unary,
            Expr::Unary {
                op: UnaryOp::Neg,
                expr: Box::new(Expr::Integer(3)),
            }
        );

        let binary = Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Integer(2));
        assert!(matches!(
            binary,
            Expr::Binary {
                op: BinaryOp::Add,
                ..
            }
        ));

        let reloc = Expr::reloc(String::from("plt"), Expr::Integer(7), span());
        assert!(matches!(reloc, Expr::Reloc { .. }));
    }

    #[test]
    fn big_integer_preserves_all_bits() {
        assert_eq!(Expr::BigInteger(u128::MAX), Expr::BigInteger(u128::MAX));
        assert!(Expr::BigInteger(u128::MAX).has_unconsumed_bignum());
        assert!(Expr::Integer(i128::from(u64::MAX) + 1).has_unconsumed_bignum());
        assert!(!Expr::Integer(i128::from(u64::MAX)).has_unconsumed_bignum());
        assert!(Expr::unary(UnaryOp::Neg, Expr::BigInteger(u128::MAX)).has_unconsumed_bignum());
        assert!(
            !Expr::unary(UnaryOp::LogicalNot, Expr::BigInteger(u128::MAX)).has_unconsumed_bignum()
        );
        assert!(
            !Expr::binary(BinaryOp::Add, Expr::BigInteger(u128::MAX), Expr::Integer(1),)
                .has_unconsumed_bignum()
        );
    }

    #[test]
    fn symbol_and_dot_carry_spans() {
        let symbol = Expr::Symbol {
            name: String::from("main"),
            span: span(),
        };
        assert!(format!("{symbol:?}").contains("main"));

        let dot = Expr::Dot(span());
        assert!(format!("{dot:?}").contains("Dot"));
    }

    #[test]
    fn operators_are_copy_and_debug() {
        let op = BinaryOp::Mul;
        let copy = op;
        assert_eq!(op, copy);
        assert!(format!("{:?}", UnaryOp::Pos).contains("Pos"));
    }
}
