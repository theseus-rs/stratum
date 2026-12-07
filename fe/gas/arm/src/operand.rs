//! The typed ARM (A32/T32) operand model and its parser.

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{RegBank, Register, lookup};
use alloc::vec::Vec;
use stratum_diagnostics::FileId;
use stratum_gas_expr::{Expr, parse_one};
use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

const fn arm_syntax() -> Syntax {
    Syntax {
        comment_chars: "@",
        line_comment_chars: "@",
        statement_separators: ";",
        symbol_start_chars: "",
        symbol_continue_chars: "",
        block_comments: true,
        slash_slash_comments: false,
    }
}

/// Shift kind for ARM barrel shifter operands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShiftKind {
    Lsl,
    Lsr,
    Asr,
    Ror,
    Rrx,
}

impl ShiftKind {
    pub(crate) const fn bits(self) -> u32 {
        match self {
            Self::Lsl => 0,
            Self::Lsr => 1,
            Self::Asr => 2,
            Self::Ror | Self::Rrx => 3,
        }
    }
}

/// Shift amount (immediate, register, or none for RRX).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ShiftAmount {
    Immediate(Expr),
    Register(Register),
    None,
}

/// Parsed barrel shift specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Shift {
    pub(crate) kind: ShiftKind,
    pub(crate) amount: ShiftAmount,
}

/// Addressing mode for bracketed ARM memory operands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemMode {
    Offset,
    PreIndex,
    PostIndex,
}

/// A parsed ARM memory operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    base: Register,
    offset: Option<Expr>,
    index: Option<Register>,
    index_add: bool,
    index_shift: Option<Shift>,
    mode: MemMode,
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

    pub(crate) const fn index(&self) -> Option<Register> {
        self.index
    }

    pub(crate) const fn index_add(&self) -> bool {
        self.index_add
    }

    pub(crate) const fn index_shift(&self) -> Option<&Shift> {
        self.index_shift.as_ref()
    }

    pub(crate) const fn mode(&self) -> MemMode {
        self.mode
    }
}

/// A parsed `{...}` register list (GPR bitmask or VFP contiguous range).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegList {
    mask: u16,
    vfp_bank: Option<RegBank>,
    vfp_start: u8,
    vfp_count: u8,
}

impl RegList {
    /// Returns the raw GPR bitmask (bit `n` set means `rn` is present).
    #[must_use]
    pub const fn mask(self) -> u16 {
        self.mask
    }

    /// Returns the number of registers in the list.
    #[must_use]
    pub const fn len(self) -> u32 {
        if self.vfp_bank.is_some() {
            self.vfp_count as u32
        } else {
            self.mask.count_ones()
        }
    }

    /// Returns `true` if the list contains no registers.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.len() == 0
    }

    /// Returns the number of the lowest register in the list, if any.
    #[must_use]
    pub const fn lowest(self) -> Option<u8> {
        if self.vfp_bank.is_some() {
            Some(self.vfp_start)
        } else if self.mask == 0 {
            None
        } else {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "trailing_zeros of a non-zero u16 is at most 15, which fits in u8"
            )]
            Some(self.mask.trailing_zeros() as u8)
        }
    }

    pub(crate) const fn vfp(self) -> Option<(RegBank, u8, u8)> {
        match self.vfp_bank {
            Some(bank) => Some((bank, self.vfp_start, self.vfp_count)),
            None => None,
        }
    }
}

/// A single parsed ARM operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand, for example `r0` or `sp`.
    Register(Register),
    /// An immediate operand `#expr`.
    Immediate(Expr),
    /// A memory operand `[base{, #offset}]`.
    Memory(Mem),
    /// A `{...}` register list.
    List(RegList),
    /// A bare expression operand, such as a `b`/`bl` branch target.
    Target(Expr),
}

/// Internal rich operand including barrel-shifted registers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RichOperand {
    Register { reg: Register, shift: Option<Shift> },
    Immediate(Expr),
    Memory(Mem),
    List(RegList),
    Target(Expr),
}

/// Parses the operand text following a mnemonic into a list of [`Operand`]s.
///
/// # Errors
///
/// Returns an [`Error`] if the text cannot be tokenized, names an unknown register, contains a
/// malformed memory operand or register list, or has trailing tokens that do not form an
/// operand.
pub fn parse(operands: &str) -> Result<Vec<Operand>> {
    let rich = parse_rich(operands)?;
    let mut out = Vec::with_capacity(rich.len());
    for item in rich {
        match item {
            RichOperand::Register { reg, shift } => {
                out.push(Operand::Register(reg));
                if let Some(Shift {
                    amount: ShiftAmount::Immediate(expr),
                    ..
                }) = shift
                {
                    out.push(Operand::Immediate(expr));
                }
            }
            RichOperand::Immediate(expr) => out.push(Operand::Immediate(expr)),
            RichOperand::Memory(mem) => out.push(Operand::Memory(mem)),
            RichOperand::List(list) => out.push(Operand::List(list)),
            RichOperand::Target(expr) => out.push(Operand::Target(expr)),
        }
    }
    Ok(out)
}

pub(crate) fn parse_rich(operands: &str) -> Result<Vec<RichOperand>> {
    let rewritten = operands.replace('#', "$");
    let file = FileId::from_raw(0);
    let tokens = lex(&rewritten, file, arm_syntax())?;
    let mut parser = Parser {
        tokens,
        source: &rewritten,
        file,
        pos: 0,
    };
    parser.parse_all()
}

fn shift_kind(name: &str) -> Option<ShiftKind> {
    if name.eq_ignore_ascii_case("lsl") || name.eq_ignore_ascii_case("asl") {
        Some(ShiftKind::Lsl)
    } else if name.eq_ignore_ascii_case("lsr") {
        Some(ShiftKind::Lsr)
    } else if name.eq_ignore_ascii_case("asr") {
        Some(ShiftKind::Asr)
    } else if name.eq_ignore_ascii_case("ror") {
        Some(ShiftKind::Ror)
    } else if name.eq_ignore_ascii_case("rrx") {
        Some(ShiftKind::Rrx)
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

    fn next_is_shift(&self) -> bool {
        let next = self.pos.saturating_add(1);
        matches!(
            self.tokens.get(next).map(|t| t.kind),
            Some(TokenKind::Symbol)
        ) && shift_kind(self.lexeme_at(next)).is_some()
    }

    fn parse_all(&mut self) -> Result<Vec<RichOperand>> {
        let mut operands = Vec::new();
        if self.at_end() {
            return Ok(operands);
        }
        loop {
            let mut op = self.parse_operand()?;
            if self.kind() == TokenKind::Comma && self.next_is_shift() {
                self.advance();
                let shift = self.parse_shift()?;
                op = match op {
                    RichOperand::Register { reg, shift: None } => RichOperand::Register {
                        reg,
                        shift: Some(shift),
                    },
                    _ => return Err(Error::new(ErrorKind::InvalidOperand)),
                };
            }
            operands.push(op);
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

    fn parse_operand(&mut self) -> Result<RichOperand> {
        match self.kind() {
            TokenKind::Symbol => {
                if lookup(self.lexeme()).is_some() {
                    let mut reg = self.parse_register()?;
                    if self.kind() == TokenKind::Bang {
                        self.advance();
                        reg = reg.with_writeback();
                    }
                    Ok(RichOperand::Register { reg, shift: None })
                } else {
                    Ok(RichOperand::Target(self.parse_expr()?))
                }
            }
            TokenKind::Integer | TokenKind::LocalLabelRef | TokenKind::Minus | TokenKind::Plus => {
                Ok(RichOperand::Target(self.parse_expr()?))
            }
            TokenKind::Dollar => {
                self.advance();
                Ok(RichOperand::Immediate(self.parse_expr()?))
            }
            TokenKind::LBracket => Ok(RichOperand::Memory(self.parse_memory()?)),
            TokenKind::LBrace => Ok(RichOperand::List(self.parse_reglist()?)),
            _ => Err(Error::new(ErrorKind::InvalidOperand)),
        }
    }

    fn parse_shift(&mut self) -> Result<Shift> {
        let kind = shift_kind(self.lexeme()).ok_or(Error::new(ErrorKind::InvalidOperand))?;
        self.advance();
        if kind == ShiftKind::Rrx {
            return Ok(Shift {
                kind,
                amount: ShiftAmount::None,
            });
        }
        if self.kind() == TokenKind::Dollar {
            self.advance();
            return Ok(Shift {
                kind,
                amount: ShiftAmount::Immediate(self.parse_expr()?),
            });
        }
        if self.kind() == TokenKind::Symbol
            && let Some(reg) = lookup(self.lexeme())
        {
            self.advance();
            return Ok(Shift {
                kind,
                amount: ShiftAmount::Register(reg),
            });
        }
        Err(Error::new(ErrorKind::InvalidOperand))
    }

    fn parse_register(&mut self) -> Result<Register> {
        if self.kind() != TokenKind::Symbol {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        let register = lookup(self.lexeme()).ok_or(Error::new(ErrorKind::UnknownRegister))?;
        self.advance();
        Ok(register)
    }

    fn parse_expr(&mut self) -> Result<Expr> {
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
        let base = self.parse_register()?;
        let mut offset = None;
        let mut index = None;
        let mut index_add = true;
        let mut index_shift = None;
        if self.kind() == TokenKind::Comma {
            self.advance();
            self.parse_mem_displacement(&mut offset, &mut index, &mut index_add, &mut index_shift)?;
        }
        if self.kind() != TokenKind::RBracket {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        self.advance();
        let mode = if self.kind() == TokenKind::Bang {
            self.advance();
            if offset.is_none() && index.is_none() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            MemMode::PreIndex
        } else if self.kind() == TokenKind::Comma && !self.next_is_shift() {
            self.advance();
            if offset.is_some() || index.is_some() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            self.parse_mem_displacement(&mut offset, &mut index, &mut index_add, &mut index_shift)?;
            MemMode::PostIndex
        } else {
            MemMode::Offset
        };
        Ok(Mem {
            base,
            offset,
            index,
            index_add,
            index_shift,
            mode,
        })
    }

    fn parse_mem_displacement(
        &mut self,
        offset: &mut Option<Expr>,
        index: &mut Option<Register>,
        index_add: &mut bool,
        index_shift: &mut Option<Shift>,
    ) -> Result<()> {
        if self.kind() == TokenKind::Dollar {
            self.advance();
            *offset = Some(self.parse_expr()?);
            return Ok(());
        }
        let mut add = true;
        if self.kind() == TokenKind::Minus {
            add = false;
            self.advance();
        } else if self.kind() == TokenKind::Plus {
            self.advance();
        }
        if self.kind() == TokenKind::Symbol
            && let Some(reg) = lookup(self.lexeme())
        {
            self.advance();
            *index = Some(reg);
            *index_add = add;
            if self.kind() == TokenKind::Comma && self.next_is_shift() {
                self.advance();
                *index_shift = Some(self.parse_shift()?);
            }
            return Ok(());
        }
        Err(Error::new(ErrorKind::InvalidMemory))
    }

    fn parse_reglist(&mut self) -> Result<RegList> {
        self.advance();
        let mut mask = 0u16;
        let mut vfp_bank: Option<RegBank> = None;
        let mut vfp_regs: Vec<u8> = Vec::new();
        if self.kind() != TokenKind::RBrace {
            self.parse_reglist_item(&mut mask, &mut vfp_bank, &mut vfp_regs)?;
            while self.kind() == TokenKind::Comma {
                self.advance();
                self.parse_reglist_item(&mut mask, &mut vfp_bank, &mut vfp_regs)?;
            }
        }
        if self.kind() != TokenKind::RBrace {
            return Err(Error::new(ErrorKind::InvalidRegisterList));
        }
        self.advance();
        if let Some(bank) = vfp_bank {
            let first = *vfp_regs
                .first()
                .ok_or(Error::new(ErrorKind::InvalidRegisterList))?;
            for (i, &num) in vfp_regs.iter().enumerate() {
                let expected = first.saturating_add(u8::try_from(i).unwrap_or(255));
                if num != expected {
                    return Err(Error::new(ErrorKind::InvalidRegisterList));
                }
            }
            let count = u8::try_from(vfp_regs.len()).unwrap_or(u8::MAX);
            return Ok(RegList {
                mask: 0,
                vfp_bank: Some(bank),
                vfp_start: first,
                vfp_count: count,
            });
        }
        if mask == 0 {
            return Err(Error::new(ErrorKind::InvalidRegisterList));
        }
        Ok(RegList {
            mask,
            vfp_bank: None,
            vfp_start: 0,
            vfp_count: 0,
        })
    }

    fn parse_reglist_item(
        &mut self,
        mask: &mut u16,
        vfp_bank: &mut Option<RegBank>,
        vfp_regs: &mut Vec<u8>,
    ) -> Result<()> {
        let first = self.parse_register()?;
        if first.is_gpr() {
            if vfp_bank.is_some() {
                return Err(Error::new(ErrorKind::InvalidRegisterList));
            }
            if self.kind() == TokenKind::Minus {
                self.advance();
                let last = self.parse_register()?;
                if !last.is_gpr() || first.number() > last.number() {
                    return Err(Error::new(ErrorKind::InvalidRegisterList));
                }
                for number in first.number()..=last.number() {
                    *mask |= 1u16 << number;
                }
            } else {
                *mask |= 1u16 << first.number();
            }
            return Ok(());
        }
        if *mask != 0 || !matches!(first.bank(), RegBank::FpS | RegBank::FpD) {
            return Err(Error::new(ErrorKind::InvalidRegisterList));
        }
        if let Some(prev) = *vfp_bank {
            if prev != first.bank() {
                return Err(Error::new(ErrorKind::InvalidRegisterList));
            }
        } else {
            *vfp_bank = Some(first.bank());
        }
        if self.kind() == TokenKind::Minus {
            self.advance();
            let last = self.parse_register()?;
            if last.bank() != first.bank() || first.number() > last.number() {
                return Err(Error::new(ErrorKind::InvalidRegisterList));
            }
            for number in first.number()..=last.number() {
                vfp_regs.push(number);
            }
        } else {
            vfp_regs.push(first.number());
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::needless_pass_by_value,
    reason = "test helpers consume iterator-owned operands directly"
)]
mod tests {
    use super::{Mem, MemMode, Operand, RegList, ShiftKind, parse, parse_rich};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reg::{RegBank, Register};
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

    fn as_list(operand: Operand) -> Option<RegList> {
        match operand {
            Operand::List(list) => Some(list),
            _ => None,
        }
    }

    fn as_symbol_target(operand: &Operand) -> Option<&str> {
        match operand {
            Operand::Target(stratum_gas_expr::Expr::Symbol { name, .. }) => Some(name),
            _ => None,
        }
    }

    #[test]
    fn cursor_past_end_reads_as_eof() {
        use super::Parser;
        use super::arm_syntax;
        use stratum_diagnostics::FileId;
        use stratum_gas_lexer::lex;
        let source = String::from("r0");
        let tokens = lex(&source, FileId::from_raw(0), arm_syntax()).unwrap();
        let parser = Parser {
            tokens,
            source: &source,
            file: FileId::from_raw(0),
            pos: 1000,
        };
        assert_eq!(parser.kind(), TokenKind::Eof);
        assert_eq!(parser.lexeme(), "");
        assert_eq!(parser.lexeme_at(1000), "");
    }

    #[test]
    fn register_shift_and_immediate() {
        let operands = parse("r0, #5").unwrap();
        assert_eq!(operands.len(), 2);
        let reg = operands.first().and_then(as_register).unwrap();
        assert_eq!(reg.name(), "r0");
        assert!(matches!(operands.get(1), Some(Operand::Immediate(_))));
        assert_ne!(format!("{operands:?}"), "");

        let shifted = parse("r0, r1, r2, lsl #3").unwrap();
        assert_eq!(shifted.len(), 4);
        assert!(parse_rich("r0, r1, r2, asl #3").is_ok());
        assert!(parse_rich("r0, r1, r2, lsr r3").is_ok());
        assert!(parse_rich("r0, r1, r2, asr #1").is_ok());
        assert!(parse_rich("r0, r1, r2, ror #4").is_ok());
        assert!(parse_rich("r0, r1, rrx").is_ok());
        assert!(parse("r0!, {r1-r3}").is_ok());
        assert!(parse("s0, #0.0").is_ok());
        assert_eq!(ShiftKind::Lsl.bits(), 0);
        assert_eq!(ShiftKind::Lsr.bits(), 1);
        assert_eq!(ShiftKind::Asr.bits(), 2);
        assert_eq!(ShiftKind::Ror.bits(), 3);
        assert_eq!(ShiftKind::Rrx.bits(), 3);
    }

    #[test]
    fn branch_targets_parse_as_expressions() {
        let symbol = parse("foo").unwrap();
        assert_eq!(symbol.first().and_then(as_symbol_target).unwrap(), "foo");
        assert!(matches!(
            parse("foo+4").unwrap().first(),
            Some(Operand::Target(_))
        ));
        assert!(matches!(
            parse(".").unwrap().first(),
            Some(Operand::Target(_))
        ));
        assert!(matches!(
            parse("-4").unwrap().first(),
            Some(Operand::Target(_))
        ));
        assert!(as_register(symbol.first().unwrap()).is_none());
        assert!(as_memory(symbol.first().unwrap().clone()).is_none());
        assert!(as_list(symbol.first().unwrap().clone()).is_none());
        let register = parse("r0").unwrap();
        assert!(as_symbol_target(register.first().unwrap()).is_none());
    }

    #[test]
    fn memory_forms_parse() {
        let bare = parse("[r1]")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert_eq!(bare.base().name(), "r1");
        assert!(bare.offset().is_none());
        assert_eq!(bare.mode(), MemMode::Offset);

        let with_offset = parse("[sp, #8]")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert_eq!(with_offset.base().number(), 13);
        assert!(with_offset.offset().is_some());

        let pre = parse("[r1, #4]!")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert_eq!(pre.mode(), MemMode::PreIndex);

        let post = parse("[r1], #-4")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert_eq!(post.mode(), MemMode::PostIndex);

        let reg_off = parse("[r1, -r2, lsl #2]")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert_eq!(reg_off.index().unwrap().number(), 2);
        assert!(!reg_off.index_add());
        assert!(reg_off.index_shift().is_some());

        let plus_reg = parse("[r1, +r2]")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_memory)
            .unwrap();
        assert!(plus_reg.index_add());
    }

    #[test]
    fn register_lists_parse() {
        let list = parse("{r4, r5, lr}")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_list)
            .unwrap();
        assert_eq!(list.mask(), (1 << 4) | (1 << 5) | (1 << 14));
        assert_eq!(list.len(), 3);
        assert!(!list.is_empty());
        assert_eq!(list.lowest(), Some(4));
        assert!(list.vfp().is_none());

        let range = parse("{r4-r7}")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_list)
            .unwrap();
        assert_eq!(range.mask(), 0b1111_0000);

        let vfp = parse("{d0-d2}")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_list)
            .unwrap();
        assert_eq!(vfp.len(), 3);
        assert_eq!(vfp.lowest(), Some(0));
        assert_eq!(vfp.vfp(), Some((RegBank::FpD, 0, 3)));

        let vfp_single = parse("{s2, s3}")
            .unwrap()
            .into_iter()
            .next()
            .and_then(as_list)
            .unwrap();
        assert_eq!(vfp_single.vfp(), Some((RegBank::FpS, 2, 2)));
    }

    #[test]
    fn empty_list_is_empty_mask() {
        let list = RegList {
            mask: 0,
            vfp_bank: None,
            vfp_start: 0,
            vfp_count: 0,
        };
        assert!(list.is_empty());
        assert_eq!(list.len(), 0);
        assert!(list.lowest().is_none());
    }

    fn err(text: &str) -> ErrorKind {
        parse(text).unwrap_err().kind()
    }

    #[test]
    fn parse_errors() {
        assert_eq!(err("[r16]"), ErrorKind::UnknownRegister);
        assert_eq!(err("{r16}"), ErrorKind::UnknownRegister);
        assert_eq!(err("#"), ErrorKind::Expr);
        assert_eq!(err("r0 r1"), ErrorKind::InvalidOperand);
        assert_eq!(err("\\"), ErrorKind::InvalidOperand);
        assert_eq!(err("[r1"), ErrorKind::InvalidMemory);
        assert_eq!(err("[r1]!"), ErrorKind::InvalidMemory);
        assert_eq!(err("[r1, #4], #4"), ErrorKind::InvalidMemory);
        assert_eq!(err("[r1, r2], #4"), ErrorKind::InvalidMemory);
        assert_eq!(err("[r1], lsl #2"), ErrorKind::InvalidOperand);
        assert_eq!(err("[r1, bogus]"), ErrorKind::InvalidMemory);
        assert_eq!(err("[r1, 4]"), ErrorKind::InvalidMemory);
        assert_eq!(err("[r1, r2, #4]"), ErrorKind::InvalidMemory);
        assert_eq!(err("[#4]"), ErrorKind::InvalidOperand);
        assert_eq!(err("#1, lsl #2"), ErrorKind::InvalidOperand);
        assert_eq!(err("r0, lsl bogus"), ErrorKind::InvalidOperand);
        assert_eq!(err("r0, lsl 1"), ErrorKind::InvalidOperand);
        assert_eq!(err("s0, #1.5"), ErrorKind::Expr);
        assert_eq!(err("{r4"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{r7-r4}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{r0-s0}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{q0}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{d0, r0}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{r0, d0}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{d0, s0}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{s0-d0}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{d3-d1}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("{d0, d2}"), ErrorKind::InvalidRegisterList);
        assert_eq!(err("\"unterminated"), ErrorKind::Lex);
    }
}
