//! The typed RISC-V operand model and its parser.

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{Register, lookup, lookup_gpr};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use stratum_diagnostics::{FileId, Span};
use stratum_gas_expr::{Expr, parse_one};
use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

/// A parsed RISC-V memory operand of the form `offset(base)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    offset: Option<Expr>,
    base: Register,
}

impl Mem {
    pub(crate) const fn base_only(base: Register) -> Self {
        Self { offset: None, base }
    }

    /// Returns the offset expression, if any.
    #[must_use]
    pub const fn offset(&self) -> Option<&Expr> {
        self.offset.as_ref()
    }

    /// Returns the base register.
    #[must_use]
    pub const fn base(&self) -> Register {
        self.base
    }
}

/// A single parsed RISC-V operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand (`a0`, `x10`, `fa0`, `v1`, `v0.t`).
    Register(Register),
    /// A bare immediate, symbol, relocation-modified expression (`%hi(sym)`), CSR name,
    /// rounding mode, fence flag, or `vsetvli` configuration keyword.
    Immediate(Expr),
    /// A memory operand `offset(base)` (including `%lo(sym)(base)`).
    Memory(Mem),
}

const RELOC_MODIFIERS: &[&str] = &[
    "hi",
    "lo",
    "pcrel_hi",
    "pcrel_lo",
    "tprel_hi",
    "tprel_lo",
    "tprel_add",
    "got_pcrel_hi",
];

fn is_known_reloc_modifier(name: &str) -> bool {
    RELOC_MODIFIERS.contains(&name)
}

/// Parses the operand text following a mnemonic into a list of [`Operand`]s.
///
/// # Errors
///
/// Returns an [`Error`] if the text cannot be tokenized, names an unknown register, contains a
/// malformed memory or relocation-modifier operand, or has trailing tokens.
pub fn parse(operands: &str) -> Result<Vec<Operand>> {
    let file = FileId::from_raw(0);
    let tokens = lex(operands, file, Syntax::gnu_default())?;
    let mut parser = Parser {
        tokens,
        source: operands,
        file,
        pos: 0,
    };
    parser.parse_all()
}

struct Parser<'a> {
    tokens: Vec<Token>,
    source: &'a str,
    file: FileId,
    pos: usize,
}

impl Parser<'_> {
    fn kind(&self) -> TokenKind {
        match self.tokens.get(self.pos) {
            Some(token) => token.kind,
            None => TokenKind::Eof,
        }
    }

    fn span(&self) -> Span {
        match self.tokens.get(self.pos) {
            Some(token) => token.span,
            None => Span::point(self.file, 0),
        }
    }

    fn lexeme(&self) -> &str {
        match self.tokens.get(self.pos) {
            Some(token) => token.lexeme(self.source),
            None => "",
        }
    }

    fn advance(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn at_end(&self) -> bool {
        matches!(self.kind(), TokenKind::Eof | TokenKind::Newline)
    }

    fn parse_all(&mut self) -> Result<Vec<Operand>> {
        let mut operands = Vec::new();
        if self.at_end() {
            return Ok(operands);
        }
        operands.push(self.parse_operand()?);
        while self.kind() == TokenKind::Comma {
            self.advance();
            operands.push(self.parse_operand()?);
        }
        if self.at_end() {
            Ok(operands)
        } else {
            Err(Error::new(ErrorKind::InvalidOperand))
        }
    }

    fn parse_operand(&mut self) -> Result<Operand> {
        if self.kind() == TokenKind::Percent {
            let expr = self.parse_percent_reloc()?;
            return self.maybe_memory(expr);
        }
        if self.kind() == TokenKind::LParen {
            return Ok(Operand::Memory(self.parse_memory(None)?));
        }
        if self.kind() == TokenKind::Symbol {
            let next_kind = self
                .tokens
                .get(self.pos.saturating_add(1))
                .map_or(TokenKind::Eof, |t| t.kind);
            if matches!(
                next_kind,
                TokenKind::Comma | TokenKind::Eof | TokenKind::Newline
            ) && let Some(register) = lookup(self.lexeme())
            {
                self.advance();
                return Ok(Operand::Register(register));
            }
        }
        let expr = self.parse_expr()?;
        self.maybe_memory(expr)
    }

    fn parse_percent_reloc(&mut self) -> Result<Expr> {
        let start = self.span();
        self.advance(); // consume '%'
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let modifier = self.lexeme().to_ascii_lowercase();
        if !is_known_reloc_modifier(&modifier) {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let name_span = self.span();
        self.advance();
        if self.kind() != TokenKind::LParen {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        self.advance(); // consume '('
        let inner = self.parse_expr()?;
        if self.kind() != TokenKind::RParen {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        self.advance(); // consume ')'
        Ok(Expr::Reloc {
            modifier: String::from(modifier.as_str()),
            expr: Box::new(inner),
            span: start.to(name_span),
        })
    }

    fn maybe_memory(&mut self, expr: Expr) -> Result<Operand> {
        if self.kind() == TokenKind::LParen {
            Ok(Operand::Memory(self.parse_memory(Some(expr))?))
        } else {
            Ok(Operand::Immediate(expr))
        }
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        let rest = self.tokens.get(self.pos..).unwrap_or(&[]);
        let (expr, consumed) = parse_one(rest, self.source, self.file)?;
        self.pos = self.pos.saturating_add(consumed);
        Ok(expr)
    }

    fn parse_memory(&mut self, offset: Option<Expr>) -> Result<Mem> {
        self.advance();
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let base = lookup_gpr(self.lexeme()).ok_or(Error::new(ErrorKind::UnknownRegister))?;
        self.advance();
        if self.kind() != TokenKind::RParen {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        self.advance();
        Ok(Mem { offset, base })
    }
}

#[cfg(test)]
mod tests {
    use super::{Mem, Operand, parse};
    use crate::error::ErrorKind;
    use crate::reg::{RegClass, Register};
    use stratum_gas_expr::Expr;
    use stratum_gas_lexer::TokenKind;

    #[test]
    fn empty_operands() {
        assert_eq!(parse("").unwrap().len(), 0);
        assert_eq!(parse("   ").unwrap().len(), 0);
    }

    fn as_register(operand: &Operand) -> Option<Register> {
        match operand {
            Operand::Register(reg) => Some(*reg),
            _ => None,
        }
    }

    fn as_memory(operand: Operand) -> Option<Mem> {
        match operand {
            Operand::Memory(mem) => Some(mem),
            _ => None,
        }
    }

    #[test]
    fn extractors_reject_other_shapes() {
        let mem_ops = parse("(sp)").unwrap();
        assert!(as_register(mem_ops.first().unwrap()).is_none());
        let reg_ops = parse("a0").unwrap();
        assert!(as_memory(reg_ops.into_iter().next().unwrap()).is_none());
    }

    #[test]
    fn cursor_past_end_reads_as_eof() {
        use super::Parser;
        use stratum_diagnostics::FileId;
        use stratum_gas_lexer::{Syntax, lex};
        let source = "a0";
        let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        let parser = Parser {
            tokens,
            source,
            file: FileId::from_raw(0),
            pos: 1000,
        };
        assert_eq!(parser.kind(), TokenKind::Eof);
        assert_eq!(parser.lexeme(), "");
        assert_eq!(parser.span().start(), 0);
    }

    #[test]
    fn register_names_parse_across_banks() {
        let operands = parse("a0,fa1,v2,v0.t").unwrap();
        assert_eq!(operands.len(), 4);
        assert_eq!(
            operands.first().and_then(as_register).unwrap().class(),
            RegClass::Gpr
        );
        assert_eq!(
            operands.get(1).and_then(as_register).unwrap().class(),
            RegClass::Fpr
        );
        assert_eq!(
            operands.get(2).and_then(as_register).unwrap().class(),
            RegClass::Vec
        );
        assert_eq!(
            operands.get(3).and_then(as_register).unwrap().class(),
            RegClass::VecMask
        );
    }

    fn is_reloc_expr(expr: &Expr) -> bool {
        matches!(expr, Expr::Reloc { .. })
    }

    #[test]
    fn relocation_modifiers_and_memory_forms_parse() {
        for modifier in [
            "%hi(sym)",
            "%lo(sym+4)",
            "%pcrel_hi(sym)",
            "%pcrel_lo(1b)",
            "%tprel_hi(sym)",
            "%tprel_lo(sym)",
            "%tprel_add(sym)",
            "%got_pcrel_hi(sym)",
        ] {
            let ops = parse(modifier).unwrap();
            assert!(
                matches!(ops.first(), Some(Operand::Immediate(Expr::Reloc { .. }))),
                "{modifier}"
            );
        }
        assert!(!is_reloc_expr(&Expr::Integer(0)));

        let cases = [
            "8(sp)",
            "-4(t1)",
            "0(a0)",
            "(sp)",
            "sym(gp)",
            "%lo(sym)(a1)",
            "%pcrel_lo(1b)(a0)",
        ];
        for case in cases {
            let operands = parse(case).unwrap();
            assert!(
                as_memory(operands.into_iter().next().unwrap()).is_some(),
                "{case}"
            );
        }
        let mem = parse("%lo(sym)(a1)")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert!(is_reloc_expr(mem.offset().unwrap()));
        assert_eq!(mem.base().number(), 11);
    }

    fn err(text: &str) -> ErrorKind {
        parse(text).unwrap_err().kind()
    }

    #[test]
    fn parse_errors() {
        assert_eq!(err("a0 a1"), ErrorKind::InvalidOperand);
        assert_eq!(err("a0, ("), ErrorKind::InvalidMemory);
        assert_eq!(err("1 +"), ErrorKind::Expr);
        assert_eq!(err("("), ErrorKind::InvalidMemory);
        assert_eq!(err("(unknown)"), ErrorKind::UnknownRegister);
        assert_eq!(err("(fa0)"), ErrorKind::UnknownRegister);
        assert_eq!(err("8(a0"), ErrorKind::InvalidMemory);
        assert_eq!(err("8(5)"), ErrorKind::InvalidMemory);
        assert_eq!(err("\"unterminated"), ErrorKind::Lex);
        assert_eq!(err("%5(sym)"), ErrorKind::InvalidOperand);
        assert_eq!(err("%bogus(sym)"), ErrorKind::InvalidOperand);
        assert_eq!(err("%hi sym"), ErrorKind::InvalidOperand);
        assert_eq!(err("%hi(sym"), ErrorKind::InvalidOperand);
        assert_eq!(err("%hi(+)"), ErrorKind::Expr);
    }
}
