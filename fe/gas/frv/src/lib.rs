#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};

/// A classification of an FR-V GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is unsupported.
    UnsupportedForm,
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::OperandCount => "wrong number of operands",
            Self::UnsupportedForm => "unsupported instruction form",
            Self::Backend => "backend encoding failed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// An FR-V GAS adapter failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Creates an error of `kind`.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// Returns the classification of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

impl From<stratum_asm::Error> for Error {
    fn from(error: stratum_asm::Error) -> Self {
        match error {
            stratum_asm::Error::Malformed(what) => {
                if what.contains("operand count") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("instruction") {
                    Self::new(ErrorKind::UnknownMnemonic)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_)
            | stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible FR-V GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single FR-V instruction line.
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`], [`ErrorKind::OperandCount`],
/// [`ErrorKind::UnsupportedForm`], or [`ErrorKind::Backend`] if parsing or encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    if mnemonic.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }
    let parts = split_top_level(operands)?;
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Frv));
    let mut ops = Vec::with_capacity(parts.len());
    for part in parts {
        ops.push(parse_operand(&mut module, part)?);
    }
    let mnem_id = module.intern(&mnemonic)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = ops;
    stratum_asm_frv::backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}

fn split_top_level(text: &str) -> Result<Vec<&str>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                let item = trimmed.get(start..idx).unwrap_or_default().trim();
                if item.is_empty() {
                    return Err(Error::new(ErrorKind::OperandCount));
                }
                out.push(item);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let tail = trimmed.get(start..).unwrap_or_default().trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    out.push(tail);
    Ok(out)
}

fn is_ident(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_alphanumeric())
}

fn make_ident_reg(module: &mut AsmModule, text: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(&text.to_ascii_lowercase())?,
        class: None,
        index: None,
    })
}

fn parse_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix('@') {
        return parse_memory_operand(module, rest.trim());
    }
    if is_ident(text) {
        return Ok(Operand::Register(make_ident_reg(module, text)?));
    }
    let val = parse_integer(text)?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn parse_memory_operand(module: &mut AsmModule, rest: &str) -> Result<Operand> {
    let inner = rest
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let parts = split_top_level(inner)?;
    let [lhs, rhs] = parts.as_slice() else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !is_ident(lhs) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let base = make_ident_reg(module, lhs)?;
    if is_ident(rhs) {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: Some(make_ident_reg(module, rhs)?),
            scale: 1,
            displacement: None,
        }));
    }
    let disp = parse_integer(rhs)?;
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(disp)),
    }))
}

fn parse_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let raw = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    let no_pct = raw.strip_prefix('%').unwrap_or(raw);
    let lower = no_pct.to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix("hi(").and_then(|s| s.strip_suffix(')')) {
        let val = eval_expr(inner)?;
        return Ok((val >> 16) & 0xFFFF);
    }
    if let Some(inner) = lower.strip_prefix("lo(").and_then(|s| s.strip_suffix(')')) {
        let val = eval_expr(inner)?;
        return Ok(val & 0xFFFF);
    }
    eval_expr(raw)
}

struct ExprParser<'a> {
    rest: &'a str,
}

impl<'a> ExprParser<'a> {
    fn new(text: &'a str) -> Self {
        Self { rest: text.trim() }
    }

    fn skip_ws(&mut self) {
        self.rest = self.rest.trim_start();
    }

    fn eat(&mut self, prefix: &str) -> bool {
        self.skip_ws();
        if let Some(next) = self.rest.strip_prefix(prefix) {
            self.rest = next;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Result<i128> {
        let mut lhs = self.parse_xor()?;
        while self.eat("|") {
            lhs |= self.parse_xor()?;
        }
        Ok(lhs)
    }

    fn parse_xor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_and()?;
        while self.eat("^") {
            lhs ^= self.parse_and()?;
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<i128> {
        let mut lhs = self.parse_add()?;
        while self.eat("&") {
            lhs &= self.parse_add()?;
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i128> {
        let mut lhs = self.parse_unary()?;
        loop {
            if self.eat("+") {
                lhs = lhs.wrapping_add(self.parse_unary()?);
            } else if self.eat("-") {
                lhs = lhs.wrapping_sub(self.parse_unary()?);
            } else {
                return Ok(lhs);
            }
        }
    }

    fn parse_unary(&mut self) -> Result<i128> {
        if self.eat("-") {
            let val = self.parse_unary()?;
            return Ok(val.wrapping_neg());
        }
        if self.eat("+") {
            return self.parse_unary();
        }
        if self.eat("~") {
            let val = self.parse_unary()?;
            return Ok((!val) & 0xFFFF_FFFF);
        }
        if self.eat("(") {
            let val = self.parse_or()?;
            if !self.eat(")") {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            return Ok(val);
        }
        self.parse_literal()
    }

    fn parse_literal(&mut self) -> Result<i128> {
        self.skip_ws();
        let len = self
            .rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(self.rest.len());
        let (token, rest) = self.rest.split_at(len);
        self.rest = rest;
        let (radix, digits) = if let Some(hex) = token.strip_prefix("0x") {
            (16, hex)
        } else if let Some(hex) = token.strip_prefix("0X") {
            (16, hex)
        } else {
            (10, token)
        };
        i128::from_str_radix(digits, radix).map_err(|_| Error::new(ErrorKind::UnsupportedForm))
    }
}

fn eval_expr(text: &str) -> Result<i128> {
    let mut parser = ExprParser::new(text);
    let value = parser.parse_or()?;
    parser.skip_ws();
    if !parser.rest.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, is_ident};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_integer_alu_and_immediates_and_aliases() {
        // 3-reg ALU, cc variants, aliases, and .p packing
        assert_eq!(
            encode("add", "gr1, gr2, gr3"),
            Ok(vec![0x86, 0x00, 0x10, 0x02])
        );
        assert_eq!(
            encode("add.p", "sp, fp, gr3"),
            Ok(vec![0x06, 0x00, 0x10, 0x02])
        );
        assert_eq!(
            encode("addcc", "gr1, gr2, gr3, icc2"),
            Ok(vec![0x86, 0x00, 0x18, 0x42])
        );
        assert_eq!(
            encode("cmp", "gr4, gr5, icc1"),
            Ok(vec![0x80, 0x00, 0x45, 0x45])
        );
        assert_eq!(
            encode("cmp", "gr4, gr5, icc1"),
            encode("subcc", "gr4, gr5, gr0, icc1")
        );
        assert_eq!(encode("not", "gr5, gr6"), Ok(vec![0x8C, 0x04, 0x01, 0x85]));
        assert_eq!(encode("smu", "gr7, gr8"), Ok(vec![0x81, 0x18, 0x71, 0x48]));
        assert_eq!(
            encode("scan", "gr1, gr2, gr3"),
            Ok(vec![0x86, 0x2C, 0x10, 0x02])
        );
        assert_eq!(
            encode("addss", "gr1, gr2, gr3"),
            Ok(vec![0x87, 0x18, 0x10, 0x02])
        );
        assert_eq!(
            encode("scutss", "gr2, gr3"),
            Ok(vec![0x87, 0x18, 0x01, 0x02])
        );

        // Immediates, #, hex, signed, #hi/#lo, nop, mov, cmpi
        assert_eq!(
            encode("addi", "gr1, #-1, gr2"),
            Ok(vec![0x84, 0x40, 0x1F, 0xFF])
        );
        assert_eq!(
            encode("addi", "gr1, +16, gr2"),
            Ok(vec![0x84, 0x40, 0x10, 0x10])
        );
        assert_eq!(
            encode("addi", "gr1, 0x10, gr2"),
            Ok(vec![0x84, 0x40, 0x10, 0x10])
        );
        assert_eq!(
            encode("addi", "gr1, #0X10, gr2"),
            Ok(vec![0x84, 0x40, 0x10, 0x10])
        );
        assert_eq!(
            encode("cmpi", "gr2, #-5, icc3"),
            encode("subicc", "gr2, -5, gr0, icc3")
        );
        assert_eq!(encode("mov", "gr3, gr4"), encode("ori", "gr3, 0, gr4"));
        assert_eq!(encode("nop", ""), Ok(vec![0x80, 0x88, 0x00, 0x00]));
        assert_eq!(encode("nop.p", ""), Ok(vec![0x00, 0x88, 0x00, 0x00]));
        assert_eq!(
            encode("sethi", "#hi(0x2A4C6E80), gr5"),
            Ok(vec![0x8A, 0xF8, 0x2A, 0x4C])
        );
        assert_eq!(
            encode("setlo", "#lo(0x2A4C6E80), gr5"),
            Ok(vec![0x8A, 0xF4, 0x6E, 0x80])
        );
        assert_eq!(
            encode("setlos", "#-1, gr6"),
            Ok(vec![0x8C, 0xFC, 0xFF, 0xFF])
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive FR-V instruction encoding test suite"
    )]
    #[test]
    fn encodes_loads_stores_spr_cache_tlb_and_control_flow() {
        // Indexed & displacement loads/stores across GR, FR, CPR
        assert_eq!(
            encode("ld", "@(gr1, gr2), gr3"),
            Ok(vec![0x86, 0x08, 0x11, 0x02])
        );
        assert_eq!(
            encode("nlddfu", "@(sp, fp), fr4"),
            Ok(vec![0x88, 0x08, 0x1E, 0xC2])
        );
        assert_eq!(
            encode("ldqc", "@(gr1, gr2), cpr8"),
            Ok(vec![0x90, 0x08, 0x13, 0xC2])
        );
        assert_eq!(
            encode("st", "gr3, @(gr1, gr2)"),
            Ok(vec![0x86, 0x0C, 0x10, 0x82])
        );
        assert_eq!(
            encode("stqcu", "cpr4, @(gr1, gr2)"),
            Ok(vec![0x88, 0x0C, 0x1B, 0xC2])
        );
        assert_eq!(
            encode("ldi", "@(fp, #-16), gr5"),
            Ok(vec![0x8A, 0xC8, 0x2F, 0xF0])
        );
        assert_eq!(
            encode("stfi", "fr6, @(sp, #0x20)"),
            Ok(vec![0x8D, 0x54, 0x10, 0x20])
        );
        assert_eq!(
            encode("swap", "@(gr1, gr2), gr3"),
            Ok(vec![0x86, 0x0C, 0x11, 0x42])
        );
        assert_eq!(
            encode("swapi", "@(gr1, 8), gr3"),
            Ok(vec![0x87, 0x34, 0x10, 0x08])
        );

        // SPR, FP/GR moves, TLB, cache, barriers, rei, rett
        assert_eq!(encode("movgs", "gr3, lr"), Ok(vec![0x88, 0x0D, 0x01, 0x83]));
        assert_eq!(
            encode("movsg", "0x110, gr3"),
            Ok(vec![0x88, 0x0D, 0x01, 0xC3])
        );
        assert_eq!(
            encode("movsg", "damlr11, gr4"),
            encode("movsg", "0x70B, gr4")
        );
        assert_eq!(
            encode("movfg", "fr2, gr3"),
            Ok(vec![0x84, 0x0C, 0x03, 0x43])
        );
        assert_eq!(
            encode("movgf", "gr3, fr2"),
            Ok(vec![0x84, 0x0C, 0x05, 0x43])
        );
        assert_eq!(
            encode("lrai", "gr1, gr2, 1, 0, 1"),
            Ok(vec![0x84, 0x0C, 0x18, 0x28])
        );
        assert_eq!(
            encode("tlbpr", "gr1, gr2, 1, 0"),
            Ok(vec![0x84, 0x0C, 0x19, 0x02])
        );
        assert_eq!(
            encode("icpl", "gr1, gr2, 1"),
            Ok(vec![0x82, 0x0C, 0x1C, 0x02])
        );
        assert_eq!(encode("icul", "gr5"), Ok(vec![0x80, 0x0C, 0x5C, 0x40]));
        assert_eq!(
            encode("ici", "@(gr1, gr2)"),
            Ok(vec![0x80, 0x0C, 0x1E, 0x02])
        );
        assert_eq!(
            encode("dcei", "@(gr1, gr2), 1"),
            Ok(vec![0x82, 0x0C, 0x1E, 0x82])
        );
        assert_eq!(encode("bar", ""), Ok(vec![0x80, 0x0C, 0x0F, 0x80]));
        assert_eq!(encode("membar", ""), Ok(vec![0x80, 0x0C, 0x0F, 0xC0]));
        assert_eq!(encode("rei", "#3"), Ok(vec![0x80, 0xDC, 0x30, 0x00]));
        assert_eq!(encode("rett", "#1"), Ok(vec![0x82, 0x14, 0x00, 0x00]));

        // Branches, calls, jumps, traps, ck/fck, CR logic
        assert_eq!(encode("bno", ""), Ok(vec![0x80, 0x18, 0x00, 0x00]));
        assert_eq!(encode("bra", "16"), Ok(vec![0xC0, 0x1A, 0x00, 0x04]));
        assert_eq!(
            encode("beq", "icc0, 2, -4"),
            Ok(vec![0xA0, 0x1A, 0xFF, 0xFF])
        );
        assert_eq!(encode("fbra", "0"), Ok(vec![0xF8, 0x1E, 0x00, 0x00]));
        assert_eq!(encode("ret", ""), Ok(vec![0xC0, 0x3A, 0x40, 0x00]));
        assert_eq!(encode("bralr", ""), Ok(vec![0xC0, 0x3A, 0x40, 0x00]));
        assert_eq!(encode("fbralr", ""), Ok(vec![0xF8, 0x3A, 0xC0, 0x00]));
        assert_eq!(encode("bcralr", "1"), Ok(vec![0xC0, 0x3A, 0x70, 0x00]));
        assert_eq!(encode("bctrlr", "1, 2"), Ok(vec![0x80, 0x3A, 0x30, 0x00]));
        assert_eq!(encode("call", "64"), Ok(vec![0x80, 0x3C, 0x00, 0x10]));
        assert_eq!(
            encode("jmpl", "@(gr1, gr2)"),
            Ok(vec![0x80, 0x30, 0x10, 0x02])
        );
        assert_eq!(
            encode("callil", "@(gr1, 4)"),
            Ok(vec![0x82, 0x34, 0x10, 0x04])
        );
        assert_eq!(encode("tra", "gr1, gr2"), Ok(vec![0xC0, 0x10, 0x10, 0x02]));
        assert_eq!(encode("tira", "gr1, #4"), Ok(vec![0xC0, 0x70, 0x10, 0x04]));
        assert_eq!(encode("mtrap", ""), Ok(vec![0x80, 0x10, 0x00, 0x80]));
        assert_eq!(encode("break", ""), Ok(vec![0x80, 0x10, 0x00, 0xC0]));
        assert_eq!(encode("ckra", "cc4"), Ok(vec![0xC0, 0x20, 0x00, 0x00]));
        assert_eq!(
            encode("fckeq", "fcc1, cc2"),
            Ok(vec![0xC4, 0x24, 0x00, 0x01])
        );
        assert_eq!(
            encode("andcr", "cc1, cc2, cc3"),
            Ok(vec![0x86, 0x28, 0x12, 0x02])
        );
        assert_eq!(encode("clrgr", "gr5"), Ok(vec![0x8A, 0x28, 0x00, 0x00]));
    }

    #[test]
    fn encodes_predicated_fp_media_coprocessor_and_raw() {
        // Predicated
        assert_eq!(
            encode("cadd", "gr1, gr2, gr3, cc4, 1"),
            Ok(vec![0x87, 0x60, 0x19, 0x02])
        );
        assert_eq!(
            encode("ccmp", "gr1, gr2, cc5, 0"),
            encode("csubcc", "gr1, gr2, gr0, cc5, 0")
        );
        assert_eq!(
            encode("cmov", "gr1, gr3, cc6, 1"),
            encode("cor", "gr1, gr0, gr3, cc6, 1")
        );
        assert_eq!(
            encode("cckeq", "icc1, cc5, cc4, 1"),
            Ok(vec![0xA3, 0xA8, 0x09, 0x01])
        );
        assert_eq!(
            encode("cmexpdhd", "fr2, #3, fr4, cc0, 1"),
            Ok(vec![0x89, 0xD8, 0x21, 0xC3])
        );

        // FP single, dual, non-faulting, double
        assert_eq!(
            encode("fadds", "fr1, fr2, fr3"),
            Ok(vec![0x87, 0xE4, 0x11, 0x82])
        );
        assert_eq!(
            encode("fcmps", "fr2, fr4, fcc3"),
            Ok(vec![0x87, 0xE4, 0x22, 0x84])
        );
        assert_eq!(encode("fnop", ""), Ok(vec![0x81, 0xE4, 0x03, 0x40]));
        assert_eq!(
            encode("faddd", "fr2, fr4, fr6"),
            Ok(vec![0x8D, 0xE8, 0x21, 0x84])
        );
        assert_eq!(
            encode("fdmas", "fr2, fr4, fr6"),
            Ok(vec![0x8D, 0xE4, 0x27, 0x04])
        );
        assert_eq!(
            encode("fdsads", "fr2, fr4, fr6"),
            Ok(vec![0x8D, 0xE4, 0x27, 0x84])
        );

        // Media SIMD & Coprocessor & raw fallback
        assert_eq!(
            encode("mmachs", "fr2, fr4, acc6"),
            Ok(vec![0x8D, 0xEC, 0x25, 0x84])
        );
        assert_eq!(
            encode("mcuti", "acc2, #-8, fr4"),
            Ok(vec![0x89, 0xEC, 0x2B, 0xB8])
        );
        assert_eq!(
            encode("mhsetlos", "#-1, fr4"),
            Ok(vec![0x89, 0xE3, 0xF8, 0x3F])
        );
        assert_eq!(
            encode("mrdaccg", "accg3, fr4"),
            Ok(vec![0x89, 0xEC, 0x3F, 0x80])
        );
        assert_eq!(encode("mnop", ""), Ok(vec![0xFF, 0xEE, 0x0E, 0xC0]));
        assert_eq!(
            encode("mcop1", "fr1, fr2, fr3"),
            Ok(vec![0x87, 0xF0, 0x10, 0x02])
        );
        assert_eq!(
            encode("cop2", "#7, cpr1, cpr2, cpr3"),
            Ok(vec![0x87, 0xFC, 0x11, 0xC2])
        );
        assert_eq!(
            encode("insn32", "0x80880000"),
            Ok(vec![0x80, 0x88, 0x00, 0x00])
        );
        assert_eq!(encode("insn8", "0xAB"), Ok(vec![0xAB]));
    }

    #[test]
    fn encodes_fdmas_and_media_shift_bounds() {
        // 1. Double-precision FP multiply-add/sub with ope bit 7 = 0
        assert_eq!(
            encode("fdmas", "fr0, fr0, fr0"),
            Ok(vec![0x81, 0xE4, 0x07, 0x00])
        );
        assert_eq!(
            encode("fdmas.p", "fr0, fr0, fr0"),
            Ok(vec![0x01, 0xE4, 0x07, 0x00])
        );
        assert_eq!(
            encode("fdmas", "fr2, fr4, fr6"),
            Ok(vec![0x8D, 0xE4, 0x27, 0x04])
        );
        assert_eq!(
            encode("fdmss", "fr0, fr0, fr0"),
            Ok(vec![0x81, 0xE4, 0x07, 0x40])
        );
        assert_eq!(
            encode("fdmss.p", "fr0, fr0, fr0"),
            Ok(vec![0x01, 0xE4, 0x07, 0x40])
        );
        assert_eq!(
            encode("fdmss", "fr2, fr4, fr6"),
            Ok(vec![0x8D, 0xE4, 0x27, 0x44])
        );
        assert_eq!(
            encode("nfdmas", "fr0, fr0, fr0"),
            Ok(vec![0x81, 0xE4, 0x0F, 0x00])
        );
        assert_eq!(
            encode("nfdmas", "fr2, fr4, fr6"),
            Ok(vec![0x8D, 0xE4, 0x2F, 0x04])
        );
        assert_eq!(
            encode("nfdmss", "fr0, fr0, fr0"),
            Ok(vec![0x81, 0xE4, 0x0F, 0x40])
        );
        assert_eq!(
            encode("nfdmss", "fr2, fr4, fr6"),
            Ok(vec![0x8D, 0xE4, 0x2F, 0x44])
        );

        // 2. Media quad/dual immediate shifts uimm6 [0, 63]
        assert_eq!(
            encode("mqsllhi", "fr0, #0, fr0"),
            Ok(vec![0x81, 0xE0, 0x04, 0x40])
        );
        assert_eq!(
            encode("mqsllhi", "fr0, #15, fr0"),
            Ok(vec![0x81, 0xE0, 0x04, 0x4F])
        );
        assert_eq!(
            encode("mqsllhi", "fr0, #31, fr0"),
            Ok(vec![0x81, 0xE0, 0x04, 0x5F])
        );
        assert_eq!(
            encode("mqsllhi", "fr0, #63, fr0"),
            Ok(vec![0x81, 0xE0, 0x04, 0x7F])
        );
        assert_eq!(
            encode("mqsrahi", "fr0, #0, fr0"),
            Ok(vec![0x81, 0xE0, 0x04, 0xC0])
        );
        assert_eq!(
            encode("mqsrahi", "fr0, #63, fr0"),
            Ok(vec![0x81, 0xE0, 0x04, 0xFF])
        );
        assert_eq!(
            encode("msllhi", "fr0, #63, fr0"),
            Ok(vec![0x81, 0xEC, 0x02, 0x7F])
        );
        assert_eq!(
            encode("msrahi", "fr0, #63, fr0"),
            Ok(vec![0x81, 0xEC, 0x02, 0xFF])
        );
        assert_eq!(
            encode("mqsllhi", "fr0, #64, fr0").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("mqsllhi", "fr0, #-1, fr0").unwrap_err().kind(),
            ErrorKind::Backend
        );
    }

    #[test]
    fn encodes_hi_expr_setlos_and_tlbpr() {
        // sethi %hi/%lo with 32-bit bitwise expressions
        assert_eq!(
            encode("sethi.p", "%hi(~(0x40000000 | 0x20000000)), gr4"),
            Ok(vec![0x08, 0xF8, 0x9F, 0xFF])
        );
        assert_eq!(
            encode("sethi", "%hi(0x1fffffff), gr4"),
            Ok(vec![0x88, 0xF8, 0x1F, 0xFF])
        );
        assert_eq!(
            encode(
                "setlo",
                "%lo((0x2A4C0000 ^ 0x00006E80) & 0xFFFF + 2 - 2), gr4"
            ),
            Ok(vec![0x88, 0xF4, 0x6E, 0x80])
        );
        assert_eq!(
            encode("sethi", "%hi((1 + 2 3)), gr4").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("sethi", "%hi(1 2), gr4").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );

        // 4. setlos vs setlo immediate ranges
        assert_eq!(
            encode("setlos", "#0xffffe000, gr3"),
            Ok(vec![0x86, 0xFC, 0xE0, 0x00])
        );
        assert_eq!(
            encode("setlos", "#0xffff8000, gr3"),
            Ok(vec![0x86, 0xFC, 0x80, 0x00])
        );
        assert_eq!(
            encode("setlos", "#-1, gr3"),
            Ok(vec![0x86, 0xFC, 0xFF, 0xFF])
        );
        assert_eq!(
            encode("setlos", "#0x7fff, gr3"),
            Ok(vec![0x86, 0xFC, 0x7F, 0xFF])
        );
        assert_eq!(
            encode("setlos", "#0x8000, gr3").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("setlos", "#0xffff, gr3").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("setlos", "#0xffff7fff, gr3").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("setlo", "#0x8000, gr3"),
            Ok(vec![0x86, 0xF4, 0x80, 0x00])
        );
        assert_eq!(
            encode("setlo", "#0xffff, gr3"),
            Ok(vec![0x86, 0xF4, 0xFF, 0xFF])
        );
        assert_eq!(
            encode("setlo", "#0xffffe000, gr3").unwrap_err().kind(),
            ErrorKind::Backend
        );

        // 5. tlbpr ae in [0, 7], f in [0, 1]
        assert_eq!(
            encode("tlbpr", "gr0, gr0, #0, #0"),
            Ok(vec![0x80, 0x0C, 0x09, 0x00])
        );
        assert_eq!(
            encode("tlbpr", "gr0, gr0, #1, #0"),
            Ok(vec![0x84, 0x0C, 0x09, 0x00])
        );
        assert_eq!(
            encode("tlbpr", "gr0, gr0, #7, #0"),
            Ok(vec![0x9C, 0x0C, 0x09, 0x00])
        );
        assert_eq!(
            encode("tlbpr", "gr0, gr0, #7, #1"),
            Ok(vec![0x9E, 0x0C, 0x09, 0x00])
        );
        assert_eq!(
            encode("tlbpr", "gr1, gr2, #3, #1"),
            Ok(vec![0x8E, 0x0C, 0x19, 0x02])
        );
        assert_eq!(
            encode("tlbpr", "gr0, gr0, #8, #0").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("tlbpr", "gr0, gr0, #0, #2").unwrap_err().kind(),
            ErrorKind::Backend
        );
    }

    #[test]
    fn covers_error_paths_and_contract() {
        assert!(!is_ident(""));
        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("bogus", "", ErrorKind::UnknownMnemonic),
            ("add", "gr1, gr2", ErrorKind::OperandCount),
            ("add", "gr1, ", ErrorKind::OperandCount),
            ("add", ", gr1", ErrorKind::OperandCount),
            ("add", "gr1), gr2", ErrorKind::UnsupportedForm),
            ("add", "(gr1, gr2", ErrorKind::UnsupportedForm),
            ("ld", "@gr1, gr2", ErrorKind::UnsupportedForm),
            ("ld", "@(gr1), gr2", ErrorKind::UnsupportedForm),
            ("ld", "@(123, gr1), gr2", ErrorKind::UnsupportedForm),
            ("add", "gr64, gr1, gr2", ErrorKind::UnsupportedForm),
            (
                "addi",
                "gr1, --170141183460469231731687303715884105728, gr2",
                ErrorKind::UnsupportedForm,
            ),
            (
                "addi",
                "gr1, -170141183460469231731687303715884105728, gr2",
                ErrorKind::UnsupportedForm,
            ),
            ("addi", "gr1, #0xZZ, gr2", ErrorKind::UnsupportedForm),
            ("addi", "gr1, 4096, gr2", ErrorKind::Backend),
        ] {
            assert_eq!(
                encode(mnem, ops).unwrap_err().kind(),
                expected,
                "{mnem} {ops}"
            );
        }

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ] {
            let error = Error::new(kind);
            assert_eq!(kind.message(), message);
            assert_eq!(format!("{kind}"), message);
            assert_eq!(format!("{error}"), message);
            assert_eq!(error.kind(), kind);
            assert!(error.source().is_some());
        }
        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand count"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("form"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}
