//! The typed `AArch64` operand model and its parser.
//!
//! [`parse`] turns the raw operand text that follows a mnemonic (for example
//! `x0, [x1, #8]`) into a `Vec<Operand>`. Registers include GPRs (`x0`, `wsp`, `xzr`),
//! FP/SIMD (`b0`, `h0`, `s0`, `d0`, `q0`, `v0.16b`), SVE (`z0.s`, `p0`), and vector register
//! lists (`{v0.16b, v1.16b}`). Immediates support `#expr`, relocation modifiers (`:lo12:sym`,
//! `:got:sym`, `:got_lo12:sym`, `:tprel_hi12:sym`, `:tprel_lo12:sym`, `:tprel_lo12_nc:sym`),
//! shifts (`lsl`, `lsr`, `asr`, `ror`), and register extends (`uxtb`..`sxtx`). Memory operands
//! support offset, pre-index, post-index, and register-offset addressing.

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{RegKind, Register, lookup};
use alloc::string::String;
use alloc::vec::Vec;
use stratum_diagnostics::{FileId, Span};
use stratum_gas_expr::{Expr, parse_one};
use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

/// The kind of a shift or extend modifier applied to a register or immediate operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShiftKind {
    /// Logical shift left (`lsl`).
    Lsl,
    /// Logical shift right (`lsr`).
    Lsr,
    /// Arithmetic shift right (`asr`).
    Asr,
    /// Rotate right (`ror`).
    Ror,
    /// Unsigned extend byte (`uxtb`).
    Uxtb,
    /// Unsigned extend halfword (`uxth`).
    Uxth,
    /// Unsigned extend word (`uxtw`).
    Uxtw,
    /// Unsigned extend doubleword (`uxtx`).
    Uxtx,
    /// Signed extend byte (`sxtb`).
    Sxtb,
    /// Signed extend halfword (`sxth`).
    Sxth,
    /// Signed extend word (`sxtw`).
    Sxtw,
    /// Signed extend doubleword (`sxtx`).
    Sxtx,
}

impl ShiftKind {
    pub(crate) const fn is_extend(self) -> bool {
        matches!(
            self,
            Self::Uxtb
                | Self::Uxth
                | Self::Uxtw
                | Self::Uxtx
                | Self::Sxtb
                | Self::Sxth
                | Self::Sxtw
                | Self::Sxtx
        )
    }

    pub(crate) const fn extend_option(self) -> Option<u32> {
        match self {
            Self::Uxtb => Some(0b000),
            Self::Uxth => Some(0b001),
            Self::Uxtw => Some(0b010),
            Self::Uxtx => Some(0b011),
            Self::Sxtb => Some(0b100),
            Self::Sxth => Some(0b101),
            Self::Sxtw => Some(0b110),
            Self::Sxtx => Some(0b111),
            Self::Lsl | Self::Lsr | Self::Asr | Self::Ror => None,
        }
    }
}

/// A trailing shift or extend modifier, such as `lsl #12` or `sxtw #2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shift {
    kind: ShiftKind,
    amount: Expr,
    explicit_amount: bool,
}

impl Shift {
    /// Returns the shift or extend operation.
    #[must_use]
    pub const fn kind(&self) -> ShiftKind {
        self.kind
    }

    /// Returns the shift-amount expression (defaults to `0` for bare extend modifiers).
    #[must_use]
    pub const fn amount(&self) -> &Expr {
        &self.amount
    }

    pub(crate) const fn has_explicit_amount(&self) -> bool {
        self.explicit_amount
    }
}

/// The addressing mode of a bracketed memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexMode {
    /// `[base{, #offset}]` or `[base, index{, extend}]`.
    Offset,
    /// `[base, #offset]!`: the offset is added to `base` and written back before the access.
    PreIndex,
    /// `[base], #offset` or `[base], index`: `base` is used as-is, then updated afterwards.
    PostIndex,
}

/// A parsed bracketed memory operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    base: Register,
    offset: Option<Expr>,
    index: Option<Register>,
    index_extend: Option<Shift>,
    mode: IndexMode,
}

impl Mem {
    /// Returns the base register.
    #[must_use]
    pub const fn base(&self) -> Register {
        self.base
    }

    /// Returns the immediate offset expression, if any.
    #[must_use]
    pub const fn offset(&self) -> Option<&Expr> {
        self.offset.as_ref()
    }

    /// Returns the addressing mode.
    #[must_use]
    pub const fn mode(&self) -> IndexMode {
        self.mode
    }

    pub(crate) const fn index(&self) -> Option<Register> {
        self.index
    }

    pub(crate) const fn index_extend(&self) -> Option<&Shift> {
        self.index_extend.as_ref()
    }
}

/// A single parsed `AArch64` operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand (or vector register list), optionally shifted/extended.
    Register {
        /// The register.
        reg: Register,
        /// An optional trailing shift or extend modifier.
        shift: Option<Shift>,
    },
    /// An immediate, symbolic, condition, barrier, or system-register operand.
    Immediate {
        /// The immediate or symbol expression.
        expr: Expr,
        /// An optional trailing shift modifier.
        shift: Option<Shift>,
    },
    /// A bracketed memory operand.
    Memory(Mem),
}

/// Parses the operand text following a mnemonic into a list of [`Operand`]s.
///
/// # Errors
///
/// Returns an [`Error`] if the text cannot be tokenized, names an unknown register, contains a
/// malformed memory operand or shift, or has trailing tokens that do not form an operand.
pub fn parse(operands: &str) -> Result<Vec<Operand>> {
    let cleaned = strip_hashes(operands);
    if !operands.trim().is_empty() && cleaned.trim().is_empty() {
        return Err(Error::new(ErrorKind::Expr));
    }
    let file = FileId::from_raw(0);
    let tokens = lex(&cleaned, file, Syntax::gnu_default())?;
    let mut parser = Parser {
        tokens,
        source: &cleaned,
        file,
        pos: 0,
    };
    parser.parse_all()
}

/// Removes the cosmetic `#` immediate prefixes so the shared GAS lexer (where `#` starts a
/// comment) does not discard the rest of the line.
fn strip_hashes(text: &str) -> String {
    text.chars().filter(|&ch| ch != '#').collect()
}

fn shift_kind(name: &str) -> Option<ShiftKind> {
    if name.eq_ignore_ascii_case("lsl") {
        Some(ShiftKind::Lsl)
    } else if name.eq_ignore_ascii_case("lsr") {
        Some(ShiftKind::Lsr)
    } else if name.eq_ignore_ascii_case("asr") {
        Some(ShiftKind::Asr)
    } else if name.eq_ignore_ascii_case("ror") {
        Some(ShiftKind::Ror)
    } else if name.eq_ignore_ascii_case("uxtb") {
        Some(ShiftKind::Uxtb)
    } else if name.eq_ignore_ascii_case("uxth") {
        Some(ShiftKind::Uxth)
    } else if name.eq_ignore_ascii_case("uxtw") {
        Some(ShiftKind::Uxtw)
    } else if name.eq_ignore_ascii_case("uxtx") {
        Some(ShiftKind::Uxtx)
    } else if name.eq_ignore_ascii_case("sxtb") {
        Some(ShiftKind::Sxtb)
    } else if name.eq_ignore_ascii_case("sxth") {
        Some(ShiftKind::Sxth)
    } else if name.eq_ignore_ascii_case("sxtw") {
        Some(ShiftKind::Sxtw)
    } else if name.eq_ignore_ascii_case("sxtx") {
        Some(ShiftKind::Sxtx)
    } else {
        None
    }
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

    fn lexeme(&self) -> &str {
        match self.tokens.get(self.pos) {
            Some(token) => token.lexeme(self.source),
            None => "",
        }
    }

    fn lexeme_at(&self, pos: usize) -> &str {
        match self.tokens.get(pos) {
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
        loop {
            let mut operand = self.parse_operand()?;
            if self.kind() == TokenKind::Comma && self.next_is_shift() {
                self.advance();
                let shift = self.parse_shift()?;
                operand = attach_shift(operand, shift)?;
            }
            operands.push(operand);
            if self.kind() == TokenKind::Comma {
                self.advance();
            } else {
                break;
            }
        }
        if self.at_end() {
            Ok(operands)
        } else {
            Err(Error::new(ErrorKind::InvalidOperand))
        }
    }

    /// Returns `true` when the token after the current comma names a shift or extend operator.
    fn next_is_shift(&self) -> bool {
        let next = self.pos.saturating_add(1);
        matches!(
            self.tokens.get(next).map(|token| token.kind),
            Some(TokenKind::Symbol)
        ) && shift_kind(self.lexeme_at(next)).is_some()
    }

    fn parse_operand(&mut self) -> Result<Operand> {
        match self.kind() {
            TokenKind::LBracket => Ok(Operand::Memory(self.parse_memory()?)),
            TokenKind::LBrace => self.parse_vector_list(),
            TokenKind::Symbol => {
                if let Some(reg) = lookup(self.lexeme()) {
                    self.advance();
                    Ok(Operand::Register { reg, shift: None })
                } else {
                    Ok(Operand::Immediate {
                        expr: self.parse_expr()?,
                        shift: None,
                    })
                }
            }
            _ => Ok(Operand::Immediate {
                expr: self.parse_expr()?,
                shift: None,
            }),
        }
    }

    fn parse_vector_list(&mut self) -> Result<Operand> {
        self.advance(); // consume '{'
        let first = self.parse_vec_reg()?;
        let count = if self.kind() == TokenKind::Minus {
            self.advance();
            let last = self.parse_vec_reg()?;
            if last.arrangement() != first.arrangement() {
                return Err(Error::new(ErrorKind::InvalidOperand));
            }
            let diff = last.enc().wrapping_sub(first.enc()) & 31;
            if diff == 0 || diff > 3 {
                return Err(Error::new(ErrorKind::InvalidOperand));
            }
            diff + 1
        } else {
            let mut count = 1_u8;
            while self.kind() == TokenKind::Comma {
                self.advance();
                let next = self.parse_vec_reg()?;
                if next.arrangement() != first.arrangement()
                    || next.enc() != ((first.enc() + count) & 31)
                    || count >= 4
                {
                    return Err(Error::new(ErrorKind::InvalidOperand));
                }
                count += 1;
            }
            count
        };
        if self.kind() != TokenKind::RBrace {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        self.advance();
        Ok(Operand::Register {
            reg: first.with_list_len(count),
            shift: None,
        })
    }

    fn parse_vec_reg(&mut self) -> Result<Register> {
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let reg = lookup(self.lexeme()).ok_or(Error::new(ErrorKind::InvalidOperand))?;
        if reg.kind() != RegKind::Vec || reg.arrangement().is_none() {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        self.advance();
        Ok(reg)
    }

    fn parse_shift(&mut self) -> Result<Shift> {
        let kind = shift_kind(self.lexeme()).ok_or(Error::new(ErrorKind::InvalidShift))?;
        self.advance();
        if kind.is_extend()
            && matches!(
                self.kind(),
                TokenKind::Comma | TokenKind::RBracket | TokenKind::Eof | TokenKind::Newline
            )
        {
            return Ok(Shift {
                kind,
                amount: Expr::Integer(0),
                explicit_amount: false,
            });
        }
        let amount = self.parse_expr()?;
        Ok(Shift {
            kind,
            amount,
            explicit_amount: true,
        })
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        // Handle AArch64 relocation modifiers `:lo12:sym`, `:got:sym`, etc.
        if self.kind() == TokenKind::Colon {
            self.advance();
            if self.kind() != TokenKind::Symbol {
                return Err(Error::new(ErrorKind::Expr));
            }
            let modifier = self.lexeme().to_ascii_lowercase();
            self.advance();
            if self.kind() != TokenKind::Colon {
                return Err(Error::new(ErrorKind::Expr));
            }
            self.advance();
            let inner = self.parse_expr()?;
            return Ok(Expr::reloc(modifier, inner, Span::new(self.file, 0, 0)));
        }
        // Handle `0.0` floating-point zero immediate for `fcmp Rn, #0.0`.
        if self.kind() == TokenKind::Float && self.lexeme() == "0.0" {
            self.advance();
            return Ok(Expr::Integer(0));
        }
        let rest = self.tokens.get(self.pos..).unwrap_or(&[]);
        let (expr, consumed) = parse_one(rest, self.source, self.file)?;
        self.pos = self.pos.saturating_add(consumed);
        Ok(expr)
    }

    fn parse_memory(&mut self) -> Result<Mem> {
        self.advance();
        let base = self.parse_mem_register()?;
        let mut offset = None;
        let mut index = None;
        let mut index_extend = None;
        if self.kind() == TokenKind::Comma {
            self.advance();
            if self.kind() == TokenKind::Symbol
                && let Some(idx_reg) = lookup(self.lexeme())
            {
                self.advance();
                index = Some(idx_reg);
                if self.kind() == TokenKind::Comma {
                    self.advance();
                    index_extend = Some(self.parse_shift()?);
                }
            } else {
                offset = Some(self.parse_expr()?);
            }
        }
        if self.kind() != TokenKind::RBracket {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        self.advance();
        let mode = if self.kind() == TokenKind::Bang {
            self.advance();
            if offset.is_none() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            IndexMode::PreIndex
        } else if self.kind() == TokenKind::Comma && !self.next_is_shift() {
            self.advance();
            if offset.is_some() || index.is_some() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            if self.kind() == TokenKind::Symbol
                && let Some(idx_reg) = lookup(self.lexeme())
            {
                self.advance();
                index = Some(idx_reg);
            } else {
                offset = Some(self.parse_expr()?);
            }
            IndexMode::PostIndex
        } else {
            IndexMode::Offset
        };
        Ok(Mem {
            base,
            offset,
            index,
            index_extend,
            mode,
        })
    }

    fn parse_mem_register(&mut self) -> Result<Register> {
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let register = lookup(self.lexeme()).ok_or(Error::new(ErrorKind::InvalidMemory))?;
        self.advance();
        Ok(register)
    }
}

fn attach_shift(operand: Operand, shift: Shift) -> Result<Operand> {
    match operand {
        Operand::Register { reg, .. } => Ok(Operand::Register {
            reg,
            shift: Some(shift),
        }),
        Operand::Immediate { expr, .. } => Ok(Operand::Immediate {
            expr,
            shift: Some(shift),
        }),
        Operand::Memory(_) => Err(Error::new(ErrorKind::InvalidShift)),
    }
}

#[cfg(test)]
mod tests {
    use super::{IndexMode, Mem, Operand, Shift, ShiftKind, parse};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reg::Register;

    fn as_register(operand: &Operand) -> Option<Register> {
        match operand {
            Operand::Register { reg, .. } => Some(*reg),
            _ => None,
        }
    }

    fn reg_shift_kind(operand: &Operand) -> Option<ShiftKind> {
        reg_shift(operand).map(Shift::kind)
    }

    fn reg_shift(operand: &Operand) -> Option<&Shift> {
        match operand {
            Operand::Register {
                shift: Some(shift), ..
            } => Some(shift),
            _ => None,
        }
    }

    fn as_memory(operand: &Operand) -> Option<&Mem> {
        match operand {
            Operand::Memory(mem) => Some(mem),
            _ => None,
        }
    }

    #[test]
    fn empty_operands() {
        assert_eq!(parse("").unwrap().len(), 0);
        assert_eq!(parse("   ").unwrap().len(), 0);
    }

    #[test]
    fn registers_and_immediates() {
        let ops = parse("x0, #5").unwrap();
        assert_eq!(ops.len(), 2);
        assert_eq!(as_register(ops.first().unwrap()).unwrap().name(), "x0");
        assert!(reg_shift(ops.first().unwrap()).is_none());
        assert!(as_register(ops.get(1).unwrap()).is_none());
        assert!(matches!(ops.get(1), Some(Operand::Immediate { .. })));
        assert_ne!(format!("{ops:?}"), "");
    }

    #[test]
    fn shifted_and_extended_operands() {
        let ops = parse("x0, x1, x2, lsl #3").unwrap();
        assert_eq!(ops.len(), 3);
        assert_eq!(reg_shift_kind(ops.get(2).unwrap()), Some(ShiftKind::Lsl));
        assert_eq!(reg_shift_kind(ops.first().unwrap()), None);
        let shift = reg_shift(ops.get(2).unwrap()).unwrap();
        assert!(shift.has_explicit_amount());
        assert_ne!(format!("{:?}", shift.amount()), "");
        assert_ne!(format!("{:?}", shift.kind()), "");
        assert_eq!(ShiftKind::Lsl.extend_option(), None);

        let imm = parse("x0, x1, #1, lsl #12").unwrap();
        assert!(matches!(
            imm.get(2),
            Some(Operand::Immediate { shift: Some(_), .. })
        ));
        assert!(reg_shift_kind(imm.get(2).unwrap()).is_none());

        for text in [
            "x0, x1, x2, lsr #1",
            "x0, x1, x2, asr #1",
            "x0, x1, x2, ror #1",
            "x0, x1, w2, uxtb",
            "x0, x1, w2, uxth #1",
            "x0, x1, w2, uxtw #2",
            "x0, x1, x2, uxtx #3",
            "x0, x1, w2, sxtb",
            "x0, x1, w2, sxth #1",
            "x0, x1, w2, sxtw #2",
            "x0, x1, x2, sxtx #3",
        ] {
            let parsed = parse(text).unwrap();
            let s = reg_shift(parsed.get(2).unwrap()).unwrap();
            if s.kind().is_extend() {
                assert!(s.kind().extend_option().is_some());
            }
        }
    }

    #[test]
    fn memory_and_vector_list_forms_parse() {
        let offset = parse("x0, [x1, #8]").unwrap();
        let mem = as_memory(offset.get(1).unwrap()).unwrap();
        assert_eq!(mem.base().name(), "x1");
        assert!(mem.offset().is_some());
        assert_eq!(mem.mode(), IndexMode::Offset);

        let bare = parse("x0, [x1]").unwrap();
        let bare_mem = as_memory(bare.get(1).unwrap()).unwrap();
        assert!(bare_mem.offset().is_none());
        assert_eq!(bare_mem.mode(), IndexMode::Offset);
        assert!(as_memory(bare.first().unwrap()).is_none());

        let pre = parse("x0, x1, [sp, #-16]!").unwrap();
        assert_eq!(
            as_memory(pre.get(2).unwrap()).unwrap().mode(),
            IndexMode::PreIndex
        );
        let post = parse("x0, x1, [sp], #16").unwrap();
        assert_eq!(
            as_memory(post.get(2).unwrap()).unwrap().mode(),
            IndexMode::PostIndex
        );
        let reg_off = parse("x0, [x1, x2, lsl #3]").unwrap();
        let reg_mem = as_memory(reg_off.get(1).unwrap()).unwrap();
        assert_eq!(reg_mem.index().unwrap().name(), "x2");
        assert_eq!(reg_mem.index_extend().unwrap().kind(), ShiftKind::Lsl);

        let post_reg = parse("{v0.16b}, [x1], x2").unwrap();
        let pm = as_memory(post_reg.get(1).unwrap()).unwrap();
        assert_eq!(pm.mode(), IndexMode::PostIndex);
        assert_eq!(pm.index().unwrap().name(), "x2");

        let sym_off = parse("x0, [x1, sym]").unwrap();
        let sym_mem = as_memory(sym_off.get(1).unwrap()).unwrap();
        assert!(sym_mem.offset().is_some());
        assert!(sym_mem.index().is_none());

        let post_sym = parse("x0, [x1], sym").unwrap();
        let post_sym_mem = as_memory(post_sym.get(1).unwrap()).unwrap();
        assert_eq!(post_sym_mem.mode(), IndexMode::PostIndex);
        assert!(post_sym_mem.offset().is_some());

        let vlist = parse("{v0.16b, v1.16b}, [x0]").unwrap();
        assert_eq!(as_register(vlist.first().unwrap()).unwrap().list_len(), 2);
        let vrange = parse("{v0.4s-v3.4s}, [x0]").unwrap();
        assert_eq!(as_register(vrange.first().unwrap()).unwrap().list_len(), 4);

        let rel = parse("x0, x1, :lo12:foo").unwrap();
        assert!(matches!(rel.get(2), Some(Operand::Immediate { .. })));

        let fzero = parse("d0, #0.0").unwrap();
        assert!(matches!(fzero.get(1), Some(Operand::Immediate { .. })));
    }

    #[test]
    fn symbol_operand_is_immediate() {
        let ops = parse("x0, foo").unwrap();
        assert!(matches!(ops.get(1), Some(Operand::Immediate { .. })));
    }

    fn err(text: &str) -> ErrorKind {
        parse(text).unwrap_err().kind()
    }

    #[test]
    fn parse_errors() {
        assert_eq!(err("x0 x1"), ErrorKind::InvalidOperand);
        assert_eq!(err("[x1"), ErrorKind::InvalidMemory);
        assert_eq!(err("[#5]"), ErrorKind::InvalidMemory);
        assert_eq!(err("[bogus]"), ErrorKind::InvalidMemory);
        assert_eq!(err("[x1]!"), ErrorKind::InvalidMemory);
        assert_eq!(err("[x1, x2]!"), ErrorKind::InvalidMemory);
        assert_eq!(err("[x1, #8], #8"), ErrorKind::InvalidMemory);
        assert_eq!(err("[x1, x2], #8"), ErrorKind::InvalidMemory);
        assert_eq!(err("\"unterminated"), ErrorKind::Lex);
        assert_eq!(err("#"), ErrorKind::Expr);
        assert_eq!(err("d0, #1.5"), ErrorKind::Expr);
        assert_eq!(err(":123:foo"), ErrorKind::Expr);
        assert_eq!(err(":lo12 foo"), ErrorKind::Expr);
        assert_eq!(err("{#1}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{x0}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{v0}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{bogus}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{v0.16b-v1.8b}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{v0.16b-v0.16b}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{v0.16b-v5.16b}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{v0.16b, v1.8b}"), ErrorKind::InvalidOperand);
        assert_eq!(err("{v0.16b, v2.16b}"), ErrorKind::InvalidOperand);
        assert_eq!(
            err("{v0.16b, v1.16b, v2.16b, v3.16b, v4.16b}"),
            ErrorKind::InvalidOperand
        );
        assert_eq!(err("{v0.16b"), ErrorKind::InvalidOperand);
        assert_eq!(err("x0, [x1, #8]!, lsl #1"), ErrorKind::InvalidShift);
        assert_eq!(err("x0, [x1, #8], lsl #1"), ErrorKind::InvalidShift);
    }

    #[test]
    fn cursor_past_end_reads_as_eof() {
        use super::Parser;
        use stratum_diagnostics::FileId;
        use stratum_gas_lexer::{Syntax, TokenKind, lex};
        let source = "x0";
        let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        let parser = Parser {
            tokens,
            source,
            file: FileId::from_raw(0),
            pos: 1000,
        };
        assert_eq!(parser.kind(), TokenKind::Eof);
        assert_eq!(parser.lexeme(), "");
        assert_eq!(parser.lexeme_at(1000), "");
    }
}
