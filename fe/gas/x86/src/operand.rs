//! The typed AT&T-syntax operand model and its parser.
//!
//! [`parse`] turns the raw operand text that follows a mnemonic (for example `-4(%rbp),%rax`)
//! into a `Vec<Operand>`. Registers are written `%name`, immediates `$expr`, and memory
//! operands use the GAS AT&T form `disp(base,index,scale)`. Immediate and displacement
//! expressions are parsed with [`stratum_gas_expr`] and folded later by the encoder.

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{Register, lookup};
use alloc::vec::Vec;
use stratum_diagnostics::FileId;
use stratum_gas_expr::{Expr, parse_one};
use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

/// A parsed AT&T-syntax memory operand of the form `disp(base,index,scale)`.
///
/// Any component may be absent. RIP-relative addressing is represented by a `base` of `%rip`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    disp: Option<Expr>,
    base: Option<Register>,
    index: Option<Register>,
    scale: u8,
}

impl Mem {
    /// Builds the displacement-only absolute addressing form used by bare memory operands.
    pub(crate) const fn absolute(disp: Expr) -> Self {
        Self {
            disp: Some(disp),
            base: None,
            index: None,
            scale: 1,
        }
    }

    /// Returns the displacement expression, if any.
    #[must_use]
    pub const fn disp(&self) -> Option<&Expr> {
        self.disp.as_ref()
    }

    /// Returns the base register, if any.
    #[must_use]
    pub const fn base(&self) -> Option<Register> {
        self.base
    }

    /// Returns the index register, if any.
    #[must_use]
    pub const fn index(&self) -> Option<Register> {
        self.index
    }

    /// Returns the index scale factor (`1`, `2`, `4`, or `8`); `1` when no index is present.
    #[must_use]
    pub const fn scale(&self) -> u8 {
        self.scale
    }
}

/// A single parsed AT&T operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand, for example `%rax`.
    Register(Register),
    /// An immediate operand `$expr`.
    Immediate(Expr),
    /// A memory operand `disp(base,index,scale)`.
    Memory(Mem),
    /// A bare expression operand, such as a `call`/`jmp` branch target.
    Target(Expr),
}

/// Parses the operand text following a mnemonic into a list of [`Operand`]s.
///
/// `operands` is the raw AT&T operand string (everything after the mnemonic); an empty or
/// whitespace-only string yields an empty list.
///
/// # Errors
///
/// Returns an [`Error`] if the text cannot be tokenized, names an unknown register, contains a
/// malformed memory operand, or has trailing tokens that do not form an operand.
pub fn parse(operands: &str) -> Result<Vec<Operand>> {
    parse_with_symbols(operands, &|_| None)
}

pub(crate) fn parse_with_symbols<'a>(
    operands: &'a str,
    resolve: &'a dyn Fn(&str) -> Option<i128>,
) -> Result<Vec<Operand>> {
    let file = FileId::from_raw(0);
    // In AT&T x86 syntax `$` is the immediate prefix. GNU permits it inside a symbol after the
    // first character, but treating it as a symbol starter would swallow `$1` before the operand
    // parser can classify the immediate.
    let syntax = Syntax {
        symbol_start_chars: "",
        ..Syntax::gnu_default()
    };
    let tokens = lex(operands, file, syntax)?;
    let mut parser = Parser {
        tokens,
        source: operands,
        resolve,
        file,
        pos: 0,
    };
    parser.parse_all()
}

struct Parser<'a> {
    tokens: Vec<Token>,
    source: &'a str,
    resolve: &'a dyn Fn(&str) -> Option<i128>,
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
            TokenKind::Percent => Ok(Operand::Register(self.parse_register()?)),
            TokenKind::Dollar => {
                self.advance();
                Ok(Operand::Immediate(self.parse_expr()?))
            }
            TokenKind::LParen => Ok(Operand::Memory(self.parse_memory(None)?)),
            _ => {
                let expr = self.parse_expr()?;
                if self.kind() == TokenKind::LParen {
                    Ok(Operand::Memory(self.parse_memory(Some(expr))?))
                } else {
                    Ok(Operand::Target(expr))
                }
            }
        }
    }

    fn parse_register(&mut self) -> Result<Register> {
        self.advance();
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let register = lookup(self.lexeme()).ok_or(Error::new(ErrorKind::UnknownRegister))?;
        self.advance();
        Ok(register)
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        let rest = self.tokens.get(self.pos..).unwrap_or(&[]);
        let (mut expr, consumed) = parse_one(rest, self.source, self.file)?;
        bind_symbols(&mut expr, self.resolve);
        self.pos = self.pos.saturating_add(consumed);
        Ok(expr)
    }

    fn parse_memory(&mut self, disp: Option<Expr>) -> Result<Mem> {
        self.advance();
        let base = self.parse_mem_register()?;
        let mut index = None;
        let mut scale = 1_u8;
        if self.kind() == TokenKind::Comma {
            self.advance();
            index = self.parse_mem_register()?;
            if self.kind() == TokenKind::Comma {
                self.advance();
                scale = self.parse_scale()?;
            }
        }
        if self.kind() != TokenKind::RParen {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        self.advance();
        if base.is_none() && index.is_none() {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        Ok(Mem {
            disp,
            base,
            index,
            scale,
        })
    }

    fn parse_mem_register(&mut self) -> Result<Option<Register>> {
        if self.kind() == TokenKind::Percent {
            Ok(Some(self.parse_register()?))
        } else {
            Ok(None)
        }
    }

    fn parse_scale(&mut self) -> Result<u8> {
        let expr = self
            .parse_expr()
            .map_err(|_| Error::new(ErrorKind::InvalidMemory))?;
        match stratum_gas_expr::eval(&expr, self.resolve) {
            Some(1) => Ok(1),
            Some(2) => Ok(2),
            Some(4) => Ok(4),
            Some(8) => Ok(8),
            _ => Err(Error::new(ErrorKind::InvalidMemory)),
        }
    }
}

fn bind_symbols(expr: &mut Expr, resolve: &dyn Fn(&str) -> Option<i128>) {
    match expr {
        Expr::Symbol { name, .. } => {
            if let Some(value) = resolve(name) {
                *expr = Expr::Integer(value);
            }
        }
        Expr::Unary { expr, .. } => bind_symbols(expr, resolve),
        Expr::Binary { lhs, rhs, .. } => {
            bind_symbols(lhs, resolve);
            bind_symbols(rhs, resolve);
        }
        // Explicit relocation modifiers retain symbol identity.
        Expr::Reloc { .. } | Expr::Integer(_) | Expr::BigInteger(_) | Expr::Dot(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{Mem, Operand, parse};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reg::Register;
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
        let mem_ops = parse("(%rax)").unwrap();
        assert!(as_register(mem_ops.first().unwrap()).is_none());
        let reg_ops = parse("%rax").unwrap();
        assert!(as_memory(reg_ops.into_iter().next().unwrap()).is_none());
    }

    #[test]
    fn cursor_past_end_reads_as_eof() {
        use super::Parser;
        use stratum_diagnostics::FileId;
        use stratum_gas_lexer::{Syntax, lex};
        let source = "%rax";
        let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        let parser = Parser {
            tokens,
            source,
            resolve: &|_| None,
            file: FileId::from_raw(0),
            pos: 1000,
        };
        assert_eq!(parser.kind(), TokenKind::Eof);
        assert_eq!(parser.lexeme(), "");
    }

    #[test]
    fn register_and_immediate() {
        let operands = parse("$5,%rax").unwrap();
        assert_eq!(operands.len(), 2);
        assert!(matches!(operands.first(), Some(Operand::Immediate(_))));
        let reg = operands.get(1).and_then(as_register).unwrap();
        assert_eq!(reg.name(), "rax");
    }

    #[test]
    fn memory_forms_parse() {
        let cases = [
            "(%rax)",
            "-4(%rbp)",
            "8(%rsp)",
            "(%rax,%rbx,2)",
            "16(%rax,%rbx,4)",
            "sym(%rip)",
            "(,%rbx,4)",
        ];
        for case in cases {
            let operands = parse(case).unwrap();
            assert!(
                matches!(operands.first(), Some(Operand::Memory(_))),
                "{case}"
            );
            assert_ne!(format!("{operands:?}"), "");
        }
        let mem = parse("16(%rax,%rbx,4)")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert!(mem.disp().is_some());
        assert_eq!(mem.base().unwrap().name(), "rax");
        assert_eq!(mem.index().unwrap().name(), "rbx");
        assert_eq!(mem.scale(), 4);
        let bare = parse("(%rax)")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert!(bare.disp().is_none());
        assert_eq!(bare.scale(), 1);
        assert!(bare.index().is_none());
    }

    #[test]
    fn target_expression() {
        let operands = parse("foo").unwrap();
        assert!(matches!(operands.first(), Some(Operand::Target(_))));
        let operands = parse("foo+4").unwrap();
        assert!(matches!(operands.first(), Some(Operand::Target(_))));
    }

    fn err(text: &str) -> ErrorKind {
        parse(text).unwrap_err().kind()
    }

    #[test]
    fn parse_errors() {
        assert_eq!(err("%zzz"), ErrorKind::UnknownRegister);
        assert_eq!(err("%5"), ErrorKind::InvalidOperand);
        assert_eq!(err("%rax %rbx"), ErrorKind::InvalidOperand);
        assert_eq!(err("(%rax"), ErrorKind::InvalidMemory);
        assert_eq!(err("()"), ErrorKind::InvalidMemory);
        assert_eq!(err("(%rax,%rbx,3)"), ErrorKind::InvalidMemory);
        assert_eq!(err("(%rax,%rbx,foo)"), ErrorKind::InvalidMemory);
        assert_eq!(err("(%rax,%rbx,)"), ErrorKind::InvalidMemory);
        assert_eq!(err("\"unterminated"), ErrorKind::Lex);
        assert_eq!(err("$"), ErrorKind::Expr);
    }

    #[test]
    fn parse_with_symbols_resolves_bound_symbols() {
        let operands =
            super::parse_with_symbols("$sym+1,-sym(%rax)", &|name| (name == "sym").then_some(4))
                .unwrap();
        assert_eq!(operands.len(), 2);
        assert!(matches!(operands.first(), Some(Operand::Immediate(_))));
        assert!(matches!(operands.get(1), Some(Operand::Memory(_))));
    }
}
