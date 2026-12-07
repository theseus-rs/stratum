//! A precedence-climbing (Pratt) parser over the GAS lexer's token stream.
//!
//! Call [`parse`] to parse a single [`Expr`] from the front of a token slice, [`parse_one`]
//! when a statement parser also needs the number of consumed tokens, or [`Parser`] directly
//! for reusable parsing state.

use crate::ast::{BinaryOp, Expr, UnaryOp};
use crate::error::{Error, ErrorKind, Result};
use alloc::boxed::Box;
use alloc::string::String;
use stratum_diagnostics::{FileId, Span};
use stratum_gas_lexer::{Token, TokenKind, decode_char, decode_integer};

/// Parses a single GAS expression from the front of `tokens`.
///
/// Parsing stops at the first token that cannot continue an expression (for example a comma,
/// newline, end of input, or an unmatched `)`). Any remaining tokens are ignored; use
/// [`parse_one`] to learn how many tokens were consumed.
///
/// # Errors
///
/// Returns an [`Error`] if the leading tokens do not form a valid expression, for example a
/// malformed numeric literal, an unclosed parenthesis, or a dangling `@` relocation operator.
pub fn parse(tokens: &[Token], source: &str, file: FileId) -> Result<Expr> {
    let (expr, _consumed) = parse_one(tokens, source, file)?;
    Ok(expr)
}

/// Parses a single GAS expression and reports how many tokens it consumed.
///
/// The returned count is the number of leading tokens that formed the expression, allowing a
/// statement parser to resume scanning from `tokens[count..]`.
///
/// # Errors
///
/// Returns an [`Error`] if the leading tokens do not form a valid expression.
pub fn parse_one(tokens: &[Token], source: &str, file: FileId) -> Result<(Expr, usize)> {
    let mut parser = Parser::new(tokens, source, file);
    let expr = parser.parse()?;
    Ok((expr, parser.position()))
}

/// A reusable expression parser over a borrowed token slice.
#[derive(Clone, Debug)]
pub struct Parser<'a> {
    tokens: &'a [Token],
    source: &'a str,
    file: FileId,
    pos: usize,
    nesting_depth: usize,
    remaining_work: usize,
}

impl<'a> Parser<'a> {
    /// Creates a parser for `tokens`, recovering lexemes from `source` and tagging synthetic
    /// spans with `file`.
    #[must_use]
    pub const fn new(tokens: &'a [Token], source: &'a str, file: FileId) -> Self {
        Self {
            tokens,
            source,
            file,
            pos: 0,
            nesting_depth: 0,
            remaining_work: WORK_LIMIT,
        }
    }

    /// Returns the number of tokens consumed so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Parses one expression from the current position.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] if the tokens do not form a valid expression.
    pub fn parse(&mut self) -> Result<Expr> {
        self.parse_binary(LOWEST_PRECEDENCE)
    }

    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.pos).copied()
    }

    fn following(&self) -> Option<Token> {
        self.tokens.get(self.pos.saturating_add(1)).copied()
    }

    fn advance(&mut self) -> Result<()> {
        self.remaining_work = self
            .remaining_work
            .checked_sub(1)
            .ok_or_else(|| self.error(ErrorKind::ExpressionTooComplex))?;
        self.pos = self.pos.saturating_add(1);
        Ok(())
    }

    fn parse_nested<T>(&mut self, parse: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.nesting_depth >= NESTING_LIMIT {
            return Err(self.error(ErrorKind::ExpressionTooComplex));
        }
        self.nesting_depth += 1;
        let result = parse(self);
        self.nesting_depth -= 1;
        result
    }

    fn error(&self, kind: ErrorKind) -> Error {
        let span = self
            .peek()
            .or_else(|| self.tokens.last().copied())
            .map_or_else(|| Span::point(self.file, 0), |token| token.span);
        Error::new(kind, span)
    }

    fn parse_binary(&mut self, min_precedence: u8) -> Result<Expr> {
        let mut lhs = self.parse_unary()?;
        while let Some((op, precedence)) = self.peek().and_then(|token| binary_op(token.kind)) {
            if precedence < min_precedence {
                break;
            }
            self.advance()?;
            let rhs = self.parse_nested(|parser| parser.parse_binary(precedence + 1))?;
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if let Some(token) = self.peek()
            && let Some(op) = prefix_op(token.kind)
        {
            self.advance()?;
            let operand = self.parse_nested(Self::parse_unary)?;
            return Ok(Expr::Unary {
                op,
                expr: Box::new(operand),
            });
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut expr = self.parse_primary()?;
        while let Some(token) = self.peek() {
            if token.kind != TokenKind::At {
                break;
            }
            match self.following() {
                Some(name) if name.kind == TokenKind::Symbol => {
                    let span = token.span.to(name.span);
                    let modifier = String::from(name.lexeme(self.source));
                    self.advance()?;
                    self.advance()?;
                    expr = Expr::Reloc {
                        modifier,
                        expr: Box::new(expr),
                        span,
                    };
                }
                _ => return Err(Error::new(ErrorKind::MissingRelocName, token.span)),
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        let token = self
            .peek()
            .ok_or_else(|| self.error(ErrorKind::ExpectedExpression))?;
        match token.kind {
            TokenKind::Integer => {
                self.advance()?;
                if let Some(span) = self.consume_dollar_local_label(token)? {
                    let mut name = String::from(token.lexeme(self.source));
                    name.push('$');
                    return Ok(Expr::Symbol { name, span });
                }
                let value = decode_integer(token.lexeme(self.source))
                    .map_err(|kind| Error::new(ErrorKind::from_lexer(kind), token.span))?;
                // GAS accepts the complete unsigned 128-bit literal space. Values through
                // `u64::MAX` are ordinary word-sized constants; larger values carry explicit
                // bignum provenance so unary operators can preserve it until a binary boundary.
                Ok(u64::try_from(value)
                    .map(|value| Expr::Integer(i128::from(value)))
                    .unwrap_or(Expr::BigInteger(value)))
            }
            TokenKind::Char => {
                self.advance()?;
                let value = decode_char(token.lexeme(self.source))
                    .map_err(|kind| Error::new(ErrorKind::from_lexer(kind), token.span))?;
                Ok(Expr::Integer(i128::from(value)))
            }
            TokenKind::Symbol => {
                self.advance()?;
                let lexeme = token.lexeme(self.source);
                if lexeme == "." {
                    Ok(Expr::Dot(token.span))
                } else {
                    Ok(Expr::Symbol {
                        name: String::from(lexeme),
                        span: token.span,
                    })
                }
            }
            TokenKind::LocalLabelRef => {
                self.advance()?;
                Ok(Expr::Symbol {
                    name: String::from(token.lexeme(self.source)),
                    span: token.span,
                })
            }
            TokenKind::Dollar => {
                self.advance()?;
                Ok(Expr::Dot(token.span))
            }
            TokenKind::LParen => {
                self.advance()?;
                let inner = self.parse_nested(|parser| parser.parse_binary(LOWEST_PRECEDENCE))?;
                match self.peek() {
                    Some(close) if close.kind == TokenKind::RParen => {
                        self.advance()?;
                        Ok(inner)
                    }
                    _ => Err(self.error(ErrorKind::UnclosedParen)),
                }
            }
            _ => Err(Error::new(ErrorKind::ExpectedExpression, token.span)),
        }
    }

    fn consume_dollar_local_label(&mut self, integer: Token) -> Result<Option<Span>> {
        let is_single_decimal_digit = is_single_decimal_digit(integer.lexeme(self.source));
        if is_single_decimal_digit
            && let Some(dollar) = self.peek()
            && dollar.kind == TokenKind::Dollar
        {
            self.advance()?;
            return Ok(Some(integer.span.to(dollar.span)));
        }
        Ok(None)
    }
}

fn is_single_decimal_digit(lexeme: &str) -> bool {
    matches!(
        lexeme,
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
    )
}

const LOWEST_PRECEDENCE: u8 = 1;

/// Maximum recursive parser nesting from parentheses, unary operators, and precedence levels.
const NESTING_LIMIT: usize = 256;

/// Maximum number of expression tokens consumed by one parser invocation.
const WORK_LIMIT: usize = 4 * 1024;

fn prefix_op(kind: TokenKind) -> Option<UnaryOp> {
    match kind {
        TokenKind::Minus => Some(UnaryOp::Neg),
        TokenKind::Tilde => Some(UnaryOp::BitNot),
        TokenKind::Bang => Some(UnaryOp::LogicalNot),
        TokenKind::Plus => Some(UnaryOp::Pos),
        _ => None,
    }
}

fn binary_op(kind: TokenKind) -> Option<(BinaryOp, u8)> {
    let pair = match kind {
        TokenKind::Star => (BinaryOp::Mul, 5),
        TokenKind::Slash => (BinaryOp::Div, 5),
        TokenKind::Percent => (BinaryOp::Rem, 5),
        TokenKind::ShiftLeft => (BinaryOp::Shl, 5),
        TokenKind::ShiftRight => (BinaryOp::Shr, 5),
        TokenKind::Pipe => (BinaryOp::BitOr, 4),
        TokenKind::Amp => (BinaryOp::BitAnd, 4),
        TokenKind::Caret => (BinaryOp::BitXor, 4),
        TokenKind::Bang => (BinaryOp::OrNot, 4),
        TokenKind::Plus => (BinaryOp::Add, 3),
        TokenKind::Minus => (BinaryOp::Sub, 3),
        TokenKind::EqualEqual => (BinaryOp::Eq, 3),
        TokenKind::LessGreater | TokenKind::BangEqual => (BinaryOp::Ne, 3),
        TokenKind::Less => (BinaryOp::Lt, 3),
        TokenKind::Greater => (BinaryOp::Gt, 3),
        TokenKind::LessEqual => (BinaryOp::Le, 3),
        TokenKind::GreaterEqual => (BinaryOp::Ge, 3),
        TokenKind::AmpAmp => (BinaryOp::LogicalAnd, 2),
        TokenKind::PipePipe => (BinaryOp::LogicalOr, 1),
        _ => return None,
    };
    Some(pair)
}

#[cfg(test)]
mod tests {
    use super::{Parser, parse, parse_one};
    use crate::alloc_prelude::*;
    use crate::ast::{BinaryOp, Expr, UnaryOp};
    use crate::error::ErrorKind;
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

    fn file() -> FileId {
        FileId::from_raw(0)
    }

    fn tokens(source: &str) -> Vec<Token> {
        lex(source, file(), Syntax::gnu_default()).unwrap()
    }

    fn parse_src(source: &str) -> Expr {
        let toks = tokens(source);
        parse(&toks, source, file()).unwrap()
    }

    fn dollar_operator_tokens(source: &str) -> Vec<Token> {
        let syntax = Syntax {
            symbol_start_chars: "",
            symbol_continue_chars: "$",
            ..Syntax::gnu_default()
        };
        lex(source, file(), syntax).unwrap()
    }

    fn parse_dollar_operator_src(source: &str) -> Expr {
        let toks = dollar_operator_tokens(source);
        parse(&toks, source, file()).unwrap()
    }

    fn parse_err(source: &str) -> ErrorKind {
        match lex(source, file(), Syntax::gnu_default()) {
            Ok(toks) => parse(&toks, source, file()).unwrap_err().kind,
            Err(error) => ErrorKind::from_lexer(error.kind),
        }
    }

    #[test]
    fn integer_radices_and_char() {
        assert_eq!(parse_src("42"), Expr::Integer(42));
        assert_eq!(parse_src("0x1f"), Expr::Integer(0x1f));
        assert_eq!(parse_src("0b1010"), Expr::Integer(10));
        assert_eq!(parse_src("0755"), Expr::Integer(0o755));
        assert_eq!(parse_src("'A"), Expr::Integer(i128::from(b'A')));
        assert_eq!(
            parse_src("0xffffffffffffffff"),
            Expr::Integer(i128::from(u64::MAX))
        );
        assert_eq!(
            parse_src("0x10000000000000000"),
            Expr::BigInteger(1_u128 << 64)
        );
    }

    #[test]
    fn symbol_and_dot() {
        assert_eq!(
            parse_src("main"),
            Expr::Symbol {
                name: String::from("main"),
                span: tokens("main").first().unwrap().span,
            }
        );
        assert!(matches!(parse_src("."), Expr::Dot(_)));
        // A dotted name is a symbol, not the location counter.
        assert!(matches!(parse_src(".text"), Expr::Symbol { .. }));
    }

    #[test]
    fn local_label_references_parse_as_symbols() {
        let toks = tokens("1f + 2b");
        assert_eq!(
            parse_src("1f + 2b"),
            Expr::binary(
                BinaryOp::Add,
                Expr::Symbol {
                    name: String::from("1f"),
                    span: toks.first().unwrap().span,
                },
                Expr::Symbol {
                    name: String::from("2b"),
                    span: toks.get(2).unwrap().span,
                },
            )
        );
        assert_eq!(
            parse_dollar_operator_src("1$ + 2"),
            Expr::binary(
                BinaryOp::Add,
                Expr::Symbol {
                    name: String::from("1$"),
                    span: dollar_operator_tokens("1$")
                        .first()
                        .unwrap()
                        .span
                        .to(dollar_operator_tokens("1$").get(1).unwrap().span),
                },
                Expr::Integer(2),
            )
        );
        assert!(matches!(
            parse_dollar_operator_src("$ + 4"),
            Expr::Binary { .. }
        ));
    }

    #[test]
    fn unary_stacking() {
        assert_eq!(
            parse_src("-~!+1"),
            Expr::unary(
                UnaryOp::Neg,
                Expr::unary(
                    UnaryOp::BitNot,
                    Expr::unary(
                        UnaryOp::LogicalNot,
                        Expr::unary(UnaryOp::Pos, Expr::Integer(1))
                    ),
                ),
            )
        );
    }

    #[test]
    fn every_binary_operator_parses() {
        let cases = [
            ("1*2", BinaryOp::Mul),
            ("1/2", BinaryOp::Div),
            ("1%2", BinaryOp::Rem),
            ("1<<2", BinaryOp::Shl),
            ("1>>2", BinaryOp::Shr),
            ("1|2", BinaryOp::BitOr),
            ("1&2", BinaryOp::BitAnd),
            ("1^2", BinaryOp::BitXor),
            ("1!2", BinaryOp::OrNot),
            ("1+2", BinaryOp::Add),
            ("1-2", BinaryOp::Sub),
            ("1==2", BinaryOp::Eq),
            ("1<>2", BinaryOp::Ne),
            ("1!=2", BinaryOp::Ne),
            ("1<2", BinaryOp::Lt),
            ("1>2", BinaryOp::Gt),
            ("1<=2", BinaryOp::Le),
            ("1>=2", BinaryOp::Ge),
            ("1&&2", BinaryOp::LogicalAnd),
            ("1||2", BinaryOp::LogicalOr),
        ];
        for (source, op) in cases {
            assert_eq!(
                parse_src(source),
                Expr::binary(op, Expr::Integer(1), Expr::Integer(2)),
                "source: {source}"
            );
        }
    }

    #[test]
    fn precedence_chain_groups_correctly() {
        // GAS precedence high->low: * / % << >>  |  & ^ !  ( + - == <> < > <= >= )  &&  ||
        assert_eq!(
            parse_src("1 + 2 * 3"),
            Expr::binary(
                BinaryOp::Add,
                Expr::Integer(1),
                Expr::binary(BinaryOp::Mul, Expr::Integer(2), Expr::Integer(3)),
            )
        );
        // Bitwise `|` (level 4) binds tighter than additive `+` (level 3).
        assert_eq!(
            parse_src("1 | 2 + 3"),
            Expr::binary(
                BinaryOp::Add,
                Expr::binary(BinaryOp::BitOr, Expr::Integer(1), Expr::Integer(2)),
                Expr::Integer(3),
            )
        );
        // `==` and `+` share the additive level, associating left to right: (1 == 2) + 3.
        assert_eq!(
            parse_src("1 == 2 + 3"),
            Expr::binary(
                BinaryOp::Add,
                Expr::binary(BinaryOp::Eq, Expr::Integer(1), Expr::Integer(2)),
                Expr::Integer(3),
            )
        );
        // Comparison (level 3) binds tighter than logical `&&` (level 2).
        assert_eq!(
            parse_src("1 && 2 == 3"),
            Expr::binary(
                BinaryOp::LogicalAnd,
                Expr::Integer(1),
                Expr::binary(BinaryOp::Eq, Expr::Integer(2), Expr::Integer(3)),
            )
        );
        // `&&` (level 2) binds tighter than `||` (level 1).
        assert_eq!(
            parse_src("1 || 2 && 3"),
            Expr::binary(
                BinaryOp::LogicalOr,
                Expr::Integer(1),
                Expr::binary(BinaryOp::LogicalAnd, Expr::Integer(2), Expr::Integer(3)),
            )
        );
    }

    #[test]
    fn same_precedence_operators_group_left_to_right() {
        assert_eq!(
            parse_src("1 * 2 << 3 % 4"),
            Expr::binary(
                BinaryOp::Rem,
                Expr::binary(
                    BinaryOp::Shl,
                    Expr::binary(BinaryOp::Mul, Expr::Integer(1), Expr::Integer(2)),
                    Expr::Integer(3),
                ),
                Expr::Integer(4),
            )
        );
        assert_eq!(
            parse_src("1 | 2 & 3 ^ 4 ! 5"),
            Expr::binary(
                BinaryOp::OrNot,
                Expr::binary(
                    BinaryOp::BitXor,
                    Expr::binary(
                        BinaryOp::BitAnd,
                        Expr::binary(BinaryOp::BitOr, Expr::Integer(1), Expr::Integer(2)),
                        Expr::Integer(3),
                    ),
                    Expr::Integer(4),
                ),
                Expr::Integer(5),
            )
        );
        assert_eq!(
            parse_src("1 + 2 == 3 <= 4 - 5"),
            Expr::binary(
                BinaryOp::Sub,
                Expr::binary(
                    BinaryOp::Le,
                    Expr::binary(
                        BinaryOp::Eq,
                        Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Integer(2)),
                        Expr::Integer(3),
                    ),
                    Expr::Integer(4),
                ),
                Expr::Integer(5),
            )
        );
    }

    #[test]
    fn unary_and_binary_operator_boundaries() {
        assert_eq!(
            parse_src("1!-2"),
            Expr::binary(
                BinaryOp::OrNot,
                Expr::Integer(1),
                Expr::unary(UnaryOp::Neg, Expr::Integer(2)),
            )
        );
        assert_eq!(
            parse_src("!1!2"),
            Expr::binary(
                BinaryOp::OrNot,
                Expr::unary(UnaryOp::LogicalNot, Expr::Integer(1)),
                Expr::Integer(2),
            )
        );
        assert_eq!(
            parse_src("1+-~2"),
            Expr::binary(
                BinaryOp::Add,
                Expr::Integer(1),
                Expr::unary(UnaryOp::Neg, Expr::unary(UnaryOp::BitNot, Expr::Integer(2)),),
            )
        );
    }

    #[test]
    fn left_associativity_and_parentheses() {
        assert_eq!(
            parse_src("1 - 2 - 3"),
            Expr::binary(
                BinaryOp::Sub,
                Expr::binary(BinaryOp::Sub, Expr::Integer(1), Expr::Integer(2)),
                Expr::Integer(3),
            )
        );
        assert_eq!(
            parse_src("(1 - 2) - 3"),
            Expr::binary(
                BinaryOp::Sub,
                Expr::binary(BinaryOp::Sub, Expr::Integer(1), Expr::Integer(2)),
                Expr::Integer(3),
            )
        );
        assert_eq!(
            parse_src("1 * (2 + 3)"),
            Expr::binary(
                BinaryOp::Mul,
                Expr::Integer(1),
                Expr::binary(BinaryOp::Add, Expr::Integer(2), Expr::Integer(3)),
            )
        );
    }

    #[test]
    fn reloc_operator_wraps_primary() {
        let toks = tokens("foo@plt");
        let expr = parse_src("foo@plt");
        assert_eq!(
            expr,
            Expr::reloc(
                String::from("plt"),
                Expr::Symbol {
                    name: String::from("foo"),
                    span: toks.first().unwrap().span,
                },
                toks.get(1).unwrap().span.to(toks.get(2).unwrap().span),
            )
        );
        // Relocations may chain.
        assert!(matches!(parse_src("foo@got@plt"), Expr::Reloc { .. }));
    }

    #[test]
    fn parse_one_reports_consumed_tokens() {
        let source = "1 + 2 , 3";
        let toks = tokens(source);
        let (expr, consumed) = parse_one(&toks, source, file()).unwrap();
        assert_eq!(
            expr,
            Expr::binary(BinaryOp::Add, Expr::Integer(1), Expr::Integer(2))
        );
        // 1, +, 2 — stops at the comma.
        assert_eq!(consumed, 3);
    }

    #[test]
    fn parser_can_be_driven_directly() {
        let source = "7 + 8";
        let toks = tokens(source);
        let mut parser = Parser::new(&toks, source, file());
        let expr = parser.parse().unwrap();
        assert_eq!(
            expr,
            Expr::binary(BinaryOp::Add, Expr::Integer(7), Expr::Integer(8))
        );
        assert_eq!(parser.position(), 3);
    }

    #[test]
    fn error_paths() {
        assert_eq!(parse_err(""), ErrorKind::ExpectedExpression);
        assert_eq!(parse_err(","), ErrorKind::ExpectedExpression);
        assert_eq!(parse_err("(1 + 2"), ErrorKind::UnclosedParen);
        assert_eq!(parse_err("089"), ErrorKind::InvalidDigit);
        // The complete u128 space is preserved as raw bignum bits.
        assert_eq!(
            parse_src("170141183460469231731687303715884105728"),
            Expr::BigInteger(1_u128 << 127)
        );
        assert_eq!(
            parse_src("0xffffffffffffffffffffffffffffffff"),
            Expr::BigInteger(u128::MAX)
        );
        assert_eq!(
            parse_err("0x100000000000000000000000000000000"),
            ErrorKind::Overflow
        );
        assert_eq!(parse_err("'\\x"), ErrorKind::InvalidEscape);
        assert_eq!(parse_err("1@2"), ErrorKind::MissingRelocName);
    }

    #[test]
    fn malformed_char_token_reports_decoder_error() {
        let source = "'\\x";
        let token = Token::new(TokenKind::Char, Span::new(file(), 0, 3));
        let kind = parse(&[token], source, file()).unwrap_err().kind;
        assert_eq!(kind, ErrorKind::InvalidEscape);
    }

    #[test]
    fn dangling_reloc_at_end_of_input_errors() {
        let source = "foo@";
        let toks = tokens(source);
        let kind = parse(&toks, source, file()).unwrap_err().kind;
        assert_eq!(kind, ErrorKind::MissingRelocName);
    }

    #[test]
    fn error_without_tokens_uses_synthetic_span() {
        // An empty slice has no tokens to borrow a span from.
        let kind = parse(&[], "", file()).unwrap_err().kind;
        assert_eq!(kind, ErrorKind::ExpectedExpression);
    }

    #[test]
    fn deeply_nested_unary_operators_report_complexity_error() {
        let mut source = "-".repeat(100_000);
        source.push('1');
        assert_eq!(parse_err(&source), ErrorKind::ExpressionTooComplex);
    }

    #[test]
    fn deeply_nested_parentheses_report_complexity_error() {
        let mut source = "(".repeat(100_000);
        source.push('1');
        source.push_str(&")".repeat(100_000));
        assert_eq!(parse_err(&source), ErrorKind::ExpressionTooComplex);
    }

    #[test]
    fn long_flat_expressions_report_complexity_error() {
        let mut source = String::from("1");
        for _ in 0..100_000 {
            source.push_str("+1");
        }
        assert_eq!(parse_err(&source), ErrorKind::ExpressionTooComplex);
    }
}
