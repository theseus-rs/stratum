//! The typed PowerPC operand model and parser.

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{RegClass, Register, lookup, lookup_named};
use alloc::vec::Vec;
use stratum_diagnostics::FileId;
use stratum_gas_expr::{Expr, parse_one};
use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

/// A parsed PowerPC memory operand of the form `offset(base)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    offset: Option<Expr>,
    base: Register,
}

impl Mem {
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

/// A single parsed PowerPC operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand, for example `3`, `r3`, `%r3`, or `cr0`.
    Register(Register),
    /// A bare immediate expression.
    Immediate(Expr),
    /// A memory operand `offset(base)`.
    Memory(Mem),
}

/// Parses the operand text following a mnemonic into a list of [`Operand`]s.
///
/// # Errors
///
/// Returns an [`Error`] if the text cannot be tokenized, names an unknown register, contains a
/// malformed memory operand, or has trailing tokens that do not form an operand.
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

    fn next_kind(&self) -> TokenKind {
        match self.tokens.get(self.pos.saturating_add(1)) {
            Some(token) => token.kind,
            None => TokenKind::Eof,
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
        if self.kind() == TokenKind::LParen {
            return Ok(Operand::Memory(self.parse_memory(None)?));
        }
        if self.kind() == TokenKind::Percent {
            return Ok(Operand::Register(self.parse_percent_register()?));
        }
        if let Some(register) = self.current_register()
            && self.register_is_standalone_operand()
        {
            self.advance();
            return Ok(Operand::Register(register));
        }
        let expr = self.parse_expr()?;
        if self.kind() == TokenKind::LParen {
            Ok(Operand::Memory(self.parse_memory(Some(expr))?))
        } else {
            Ok(Operand::Immediate(expr))
        }
    }

    fn register_is_standalone_operand(&self) -> bool {
        matches!(
            self.next_kind(),
            TokenKind::Comma | TokenKind::Newline | TokenKind::Eof
        )
    }

    fn current_register(&self) -> Option<Register> {
        match self.kind() {
            TokenKind::Symbol | TokenKind::Integer => lookup(self.lexeme()),
            _ => None,
        }
    }

    fn parse_percent_register(&mut self) -> Result<Register> {
        self.advance();
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let reg = lookup_named(self.lexeme()).ok_or(Error::new(ErrorKind::InvalidOperand))?;
        self.advance();
        Ok(reg)
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        let rest = self.tokens.get(self.pos..).unwrap_or(&[]);
        let (expr, consumed) = parse_one(rest, self.source, self.file)?;
        self.pos = self.pos.saturating_add(consumed);
        Ok(expr)
    }

    fn parse_memory(&mut self, offset: Option<Expr>) -> Result<Mem> {
        self.advance();
        let base = if self.kind() == TokenKind::Percent {
            self.parse_percent_register()
                .map_err(|_| Error::new(ErrorKind::InvalidMemory))?
        } else {
            let Some(reg) = self.current_register() else {
                return Err(Error::new(ErrorKind::InvalidMemory));
            };
            self.advance();
            reg
        };
        if base.class() != RegClass::Gpr || self.kind() != TokenKind::RParen {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        self.advance();
        Ok(Mem { offset, base })
    }
}

#[cfg(test)]
mod tests {
    use super::{Mem, Operand, parse};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reg::{RegClass, Register};
    use stratum_gas_expr::{EvalWarning, eval_with_warnings};

    #[test]
    fn empty_operands() {
        assert_eq!(parse("").unwrap(), []);
        assert_eq!(parse("   ").unwrap(), []);
    }

    #[test]
    fn parser_cursor_and_helper_fallbacks_are_stable() {
        let mut parser = super::Parser {
            tokens: Vec::new(),
            source: "",
            file: stratum_diagnostics::FileId::from_raw(0),
            pos: usize::MAX,
        };
        assert_eq!(parser.kind(), stratum_gas_lexer::TokenKind::Eof);
        assert_eq!(parser.next_kind(), stratum_gas_lexer::TokenKind::Eof);
        assert_eq!(parser.lexeme(), "");
        parser.advance();
        assert_eq!(parser.pos, usize::MAX);

        let immediate = parse("42").unwrap().remove(0);
        assert!(as_register(&immediate).is_none());
        assert!(as_immediate(&immediate).is_some());
        assert!(as_memory(immediate).is_none());
        let register = parse("r1").unwrap().remove(0);
        assert!(as_immediate(&register).is_none());
        assert!(as_memory(register).is_none());
    }

    fn as_register(operand: &Operand) -> Option<Register> {
        match operand {
            Operand::Register(reg) => Some(*reg),
            Operand::Immediate(_) | Operand::Memory(_) => None,
        }
    }

    fn as_memory(operand: Operand) -> Option<Mem> {
        match operand {
            Operand::Memory(mem) => Some(mem),
            Operand::Register(_) | Operand::Immediate(_) => None,
        }
    }

    fn as_immediate(operand: &Operand) -> Option<&stratum_gas_expr::Expr> {
        match operand {
            Operand::Immediate(expression) => Some(expression),
            Operand::Register(_) | Operand::Memory(_) => None,
        }
    }

    #[test]
    fn register_names_parse() {
        let operands = parse("3,r4,R5,%r6,cr2,%cr3,%f1").unwrap();
        assert_eq!(operands.len(), 7);
        assert_eq!(operands.first().and_then(as_register).unwrap().number(), 3);
        assert_eq!(operands.get(1).and_then(as_register).unwrap().number(), 4);
        assert_eq!(operands.get(2).and_then(as_register).unwrap().number(), 5);
        assert_eq!(operands.get(3).and_then(as_register).unwrap().number(), 6);
        let cr2 = operands.get(4).and_then(as_register).unwrap();
        assert_eq!(cr2.class(), RegClass::Cr);
        assert_eq!(cr2.number(), 2);
        let cr3 = operands.get(5).and_then(as_register).unwrap();
        assert_eq!(cr3.class(), RegClass::Cr);
        assert_eq!(cr3.number(), 3);
        let f1 = operands.get(6).and_then(as_register).unwrap();
        assert_eq!(f1.class(), RegClass::Fpr);
        assert_eq!(f1.number(), 1);
    }

    #[test]
    fn memory_forms_parse() {
        let operands = parse("8(1),0(r2),(r3),16(%r1),sym@l(%r2)").unwrap();
        assert_eq!(operands.len(), 5);
        let mem = operands.into_iter().next().and_then(as_memory).unwrap();
        assert_eq!(mem.base().number(), 1);
        assert!(mem.offset().is_some());
        let mem = parse("(r3)")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert_eq!(mem.base().number(), 3);
        assert!(mem.offset().is_none());
        let pmem = parse("16(%r1)")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert_eq!(pmem.base().number(), 1);
        assert!(pmem.offset().is_some());
    }

    #[test]
    fn immediates_and_reloc_modifiers_parse() {
        let operands = parse("-1,0x1234,7/0,foo@ha,foo@l,bar@toc@l").unwrap();
        assert_eq!(operands.len(), 6);
        assert!(matches!(operands.first(), Some(Operand::Immediate(_))));
        assert!(matches!(operands.get(2), Some(Operand::Immediate(_))));
        let expression = operands.get(2).and_then(as_immediate).unwrap();
        let mut warnings = Vec::new();
        assert_eq!(
            eval_with_warnings(expression, &|_| None, &mut |warning| warnings.push(warning)),
            Some(7)
        );
        assert_eq!(warnings, [EvalWarning::DivideByZero]);
        assert_ne!(format!("{operands:?}"), "");
    }

    fn err(text: &str) -> ErrorKind {
        parse(text).unwrap_err().kind()
    }

    #[test]
    fn parse_errors() {
        assert_eq!(err("8(x)"), ErrorKind::InvalidMemory);
        assert_eq!(err("8(1"), ErrorKind::InvalidMemory);
        assert_eq!(err("8(%cr0)"), ErrorKind::InvalidMemory);
        assert_eq!(err("8(%bad)"), ErrorKind::InvalidMemory);
        assert_eq!(err("%123"), ErrorKind::InvalidOperand);
        assert_eq!(err("%bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("3 4"), ErrorKind::InvalidOperand);
        assert_eq!(err("\"unterminated"), ErrorKind::Lex);
    }
}
