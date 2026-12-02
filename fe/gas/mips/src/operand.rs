//! The typed MIPS operand model and its parser.
//!
//! [`parse`] turns the raw operand text that follows a mnemonic (for example `$t0,8($sp)` or
//! `$t0,%lo(sym)($gp)`) into a `Vec<Operand>`.

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{RegClass, Register, from_number, lookup};
use alloc::string::String;
use alloc::vec::Vec;
use stratum_diagnostics::{FileId, Span};
use stratum_gas_expr::{Expr, parse_one};
use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

/// A parsed MIPS memory operand of the form `offset($base)`.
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

/// A single parsed MIPS operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand, for example `$t0`, `$8`, or `$f0`.
    Register(Register),
    /// A bare immediate, shift amount, or relocation-modified expression (`%hi(sym)`).
    Immediate(Expr),
    /// A memory operand `offset($base)` (including `%lo(sym)($t0)`, `%got(sym)($gp)`).
    Memory(Mem),
}

/// Parses the operand text following a mnemonic into a list of [`Operand`]s.
///
/// # Errors
///
/// Returns an [`Error`] if the text cannot be tokenized, names an unknown register, contains a
/// malformed memory or relocation operand, or has trailing tokens that do not form an operand.
pub fn parse(operands: &str) -> Result<Vec<Operand>> {
    let file = FileId::from_raw(0);
    let syntax = Syntax {
        symbol_start_chars: "",
        ..Syntax::gnu_default()
    };
    let tokens = lex(operands, file, syntax)?;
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
            None => Span::new(self.file, 0, 0),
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
        match self.kind() {
            TokenKind::Dollar => Ok(Operand::Register(self.parse_register()?)),
            TokenKind::LParen => Ok(Operand::Memory(self.parse_memory(None)?)),
            _ => {
                let expr = self.parse_expr()?;
                if self.kind() == TokenKind::LParen {
                    Ok(Operand::Memory(self.parse_memory(Some(expr))?))
                } else {
                    Ok(Operand::Immediate(expr))
                }
            }
        }
    }

    fn parse_register(&mut self) -> Result<Register> {
        self.advance();
        let register = match self.kind() {
            TokenKind::Symbol => {
                lookup(self.lexeme()).ok_or(Error::new(ErrorKind::UnknownRegister))?
            }
            TokenKind::Integer => self
                .lexeme()
                .parse::<u8>()
                .ok()
                .and_then(from_number)
                .ok_or(Error::new(ErrorKind::UnknownRegister))?,
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        };
        self.advance();
        Ok(register)
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        if self.kind() == TokenKind::Percent {
            return self.parse_reloc_expr();
        }
        let rest = self.tokens.get(self.pos..).unwrap_or(&[]);
        let (expr, consumed) = parse_one(rest, self.source, self.file)?;
        self.pos = self.pos.saturating_add(consumed);
        Ok(expr)
    }

    fn parse_reloc_expr(&mut self) -> Result<Expr> {
        let start = self.span();
        self.advance();
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let modifier = String::from(self.lexeme());
        self.advance();
        if self.kind() != TokenKind::LParen {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        self.advance();
        let inner = self.parse_expr()?;
        if self.kind() != TokenKind::RParen {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let end = self.span();
        self.advance();
        Ok(Expr::reloc(modifier, inner, start.to(end)))
    }

    fn parse_memory(&mut self, offset: Option<Expr>) -> Result<Mem> {
        self.advance();
        if self.kind() != TokenKind::Dollar {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let base = self.parse_register()?;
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
    use stratum_gas_lexer::TokenKind;

    #[test]
    fn empty_operands() {
        assert_eq!(parse("").unwrap(), []);
        assert_eq!(parse("   ").unwrap(), []);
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
        let mem_ops = parse("($sp)").unwrap();
        assert!(as_register(mem_ops.first().unwrap()).is_none());
        let reg_ops = parse("$t0").unwrap();
        assert!(as_memory(reg_ops.into_iter().next().unwrap()).is_none());
    }

    #[test]
    fn cursor_past_end_reads_as_eof() {
        use super::Parser;
        use stratum_diagnostics::FileId;
        use stratum_gas_lexer::{Syntax, lex};
        let source = "$t0";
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
    fn register_names_numbers_and_fp_parse() {
        let operands = parse("$t0,$9,$31,$f12").unwrap();
        assert_eq!(operands.len(), 4);
        assert_eq!(operands.first().and_then(as_register).unwrap().number(), 8);
        assert_eq!(operands.get(1).and_then(as_register).unwrap().number(), 9);
        assert_eq!(operands.get(2).and_then(as_register).unwrap().number(), 31);
        let fp = operands.get(3).and_then(as_register).unwrap();
        assert_eq!(fp.class(), RegClass::Fpr);
        assert_eq!(fp.number(), 12);
    }

    #[test]
    fn immediate_reloc_and_memory_forms_parse() {
        let operands =
            parse("$t0,%hi(sym),%lo(sym)($t1),%got(foo)($gp),%call16(bar)($gp)").unwrap();
        assert_eq!(operands.len(), 5);
        assert!(matches!(operands.get(1), Some(Operand::Immediate(_))));
        assert!(matches!(operands.get(2), Some(Operand::Memory(_))));
        assert!(matches!(operands.get(3), Some(Operand::Memory(_))));
        assert!(matches!(operands.get(4), Some(Operand::Memory(_))));
        assert_ne!(format!("{operands:?}"), "");

        let mem = parse("8($sp)")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert!(mem.offset().is_some());
        assert_eq!(mem.base().number(), 29);
        let bare = parse("($t0)")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert!(bare.offset().is_none());
        assert_eq!(bare.base().number(), 8);
    }

    fn err(text: &str) -> ErrorKind {
        parse(text).unwrap_err().kind()
    }

    #[test]
    fn parse_errors() {
        assert_eq!(err("$zzz"), ErrorKind::UnknownRegister);
        assert_eq!(err("$99"), ErrorKind::UnknownRegister);
        assert_eq!(err("$+"), ErrorKind::InvalidOperand);
        assert_eq!(err("$t0 $t1"), ErrorKind::InvalidOperand);
        assert_eq!(err("%123"), ErrorKind::InvalidOperand);
        assert_eq!(err("%hi"), ErrorKind::InvalidOperand);
        assert_eq!(err("%hi(sym"), ErrorKind::InvalidOperand);
        assert_eq!(err("8($t0"), ErrorKind::InvalidMemory);
        assert_eq!(err("8($f0)"), ErrorKind::InvalidMemory);
        assert_eq!(err("8(5)"), ErrorKind::InvalidMemory);
        assert_eq!(err("(5)"), ErrorKind::InvalidMemory);
        assert_eq!(err("\"unterminated"), ErrorKind::Lex);
        assert_eq!(err("1/"), ErrorKind::Expr);
    }
}
