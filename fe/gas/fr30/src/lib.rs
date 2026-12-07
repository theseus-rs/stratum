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

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an FR30 GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the available instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is not supported.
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

/// An FR30 GAS adapter failure.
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

/// Convenience result alias for fallible FR30 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single FR30 instruction line.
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
    let mut module = AsmModule::from_target_spec(TargetSpec::fr30());

    let ops = match mnemonic.as_str() {
        "ldm0" => vec![Operand::Immediate(Expr::Integer(parse_reglist(
            &parts, 0, false,
        )?))],
        "ldm1" => vec![Operand::Immediate(Expr::Integer(parse_reglist(
            &parts, 8, false,
        )?))],
        "stm0" => vec![Operand::Immediate(Expr::Integer(parse_reglist(
            &parts, 0, true,
        )?))],
        "stm1" => vec![Operand::Immediate(Expr::Integer(parse_reglist(
            &parts, 8, true,
        )?))],
        _ => {
            let mut parsed = Vec::with_capacity(parts.len());
            for part in parts {
                parsed.push(parse_operand(&mut module, part)?);
            }
            parsed
        }
    };

    let mnem_id = module.intern(&mnemonic)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = ops;
    stratum_asm_fr30::backend()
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
                let item = trimmed.split_at(idx).0.split_at(start).1.trim();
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
    let tail = trimmed.split_at(start).1.trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    out.push(tail);
    Ok(out)
}

fn parse_reglist(parts: &[&str], base_reg: u8, reverse: bool) -> Result<i128> {
    let [list] = parts else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let inner = list
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?
        .trim();
    if inner.is_empty() {
        return Ok(0);
    }
    let mut mask = 0_u8;
    for token in inner.split(',') {
        let item = token.trim();
        let reg = parse_gpr_index(item).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if reg < base_reg || reg >= base_reg + 8 {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let offset = reg - base_reg;
        let bit = if reverse { 7 - offset } else { offset };
        mask |= 1_u8 << bit;
    }
    Ok(i128::from(mask))
}

fn parse_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix('@') {
        return parse_memory_operand(module, rest.trim());
    }
    if is_register_name(text) {
        return Ok(Operand::Register(Register {
            name: module.intern(&text.to_ascii_lowercase())?,
            class: None,
            index: None,
        }));
    }
    let val = parse_integer(text)?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn parse_memory_operand(module: &mut AsmModule, rest: &str) -> Result<Operand> {
    if let Some(inner) = rest.strip_prefix('(') {
        let inner = inner
            .strip_suffix(')')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let parts = split_top_level(inner)?;
        let [lhs, rhs] = parts.as_slice() else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        let base_idx = parse_gpr_index(lhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let base = reg_sym(module, lhs, base_idx)?;
        if let Some(idx_reg) = parse_gpr_index(rhs) {
            return Ok(Operand::Memory(MemoryOperand {
                base: Some(base),
                index: Some(reg_sym(module, rhs, idx_reg)?),
                scale: 1,
                displacement: None,
            }));
        }
        let disp = parse_integer(rhs)?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(disp)),
        }));
    }
    if let Some(reg_str) = rest.strip_prefix('-') {
        let idx = parse_gpr_index(reg_str.trim()).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(reg_sym(module, reg_str.trim(), idx)?),
            index: None,
            scale: 3,
            displacement: None,
        }));
    }
    if let Some(reg_str) = rest.strip_suffix('+') {
        let idx = parse_gpr_index(reg_str.trim()).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(reg_sym(module, reg_str.trim(), idx)?),
            index: None,
            scale: 2,
            displacement: None,
        }));
    }
    if let Some(idx) = parse_gpr_index(rest) {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(reg_sym(module, rest, idx)?),
            index: None,
            scale: 1,
            displacement: None,
        }));
    }
    let addr = parse_integer(rest)?;
    Ok(Operand::Memory(MemoryOperand {
        base: None,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(addr)),
    }))
}

fn reg_sym(module: &mut AsmModule, text: &str, idx: u8) -> Result<Register> {
    Ok(Register {
        name: module.intern(&text.to_ascii_lowercase())?,
        class: None,
        index: Some(u16::from(idx)),
    })
}

fn parse_gpr_index(name: &str) -> Option<u8> {
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "ac" => return Some(13),
        "fp" => return Some(14),
        "sp" => return Some(15),
        _ => {}
    }
    let digits = lower.strip_prefix('r')?;
    let idx: u8 = digits.parse().ok()?;
    (idx < 16).then_some(idx)
}

fn is_register_name(text: &str) -> bool {
    if parse_gpr_index(text).is_some() {
        return true;
    }
    let lower = text.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "tbr" | "rp" | "ssp" | "usp" | "mdh" | "mdl" | "ps"
    ) {
        return true;
    }
    if let Some(digits) = lower.strip_prefix("cr")
        && let Ok(idx) = digits.parse::<u8>()
    {
        return idx < 16;
    }
    false
}

fn parse_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let raw = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    let (negative, digits) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    let (radix, digits) = if let Some(hex) = digits.strip_prefix("0x") {
        (16, hex)
    } else if let Some(hex) = digits.strip_prefix("0X") {
        (16, hex)
    } else {
        (10, digits)
    };
    let value =
        i128::from_str_radix(digits, radix).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
    if negative {
        value
            .checked_neg()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_fr30_alu_shifts_bits_and_ldi() {
        assert_eq!(encode("add", "r2, r3"), Ok(vec![0xA6, 0x23]));
        assert_eq!(encode("add", "#5, r3"), Ok(vec![0xA4, 0x53]));
        assert_eq!(encode("add", "5, r3"), Ok(vec![0xA4, 0x53]));
        assert_eq!(encode("add2", "#-16, r1"), Ok(vec![0xA5, 0x01]));
        assert_eq!(encode("add2", "-1, r1"), Ok(vec![0xA5, 0xF1]));
        assert_eq!(encode("addn2", "#-2, r4"), Ok(vec![0xA1, 0xE4]));
        assert_eq!(encode("cmp2", "#-8, r5"), Ok(vec![0xA9, 0x85]));
        assert_eq!(encode("and", "r1, @r2"), Ok(vec![0x84, 0x12]));
        assert_eq!(encode("orb", "r3, @r4"), Ok(vec![0x96, 0x34]));
        assert_eq!(encode("bandl", "#0xA, @r5"), Ok(vec![0x80, 0xA5]));
        assert_eq!(encode("btsth", "0x3, @r6"), Ok(vec![0x89, 0x36]));
        assert_eq!(encode("mul", "r7, r8"), Ok(vec![0xAF, 0x78]));
        assert_eq!(encode("div0s", "r9"), Ok(vec![0x97, 0x49]));
        assert_eq!(encode("div3", ""), Ok(vec![0x9F, 0x60]));
        assert_eq!(encode("div4s", ""), Ok(vec![0x9F, 0x70]));
        assert_eq!(encode("lsl2", "#3, r2"), Ok(vec![0xB5, 0x32]));
        assert_eq!(encode("extuh", "r10"), Ok(vec![0x97, 0xBA]));
        assert_eq!(encode("xchb", "@r4, r5"), Ok(vec![0x8A, 0x45]));
        assert_eq!(encode("ldi:8", "#0xAB, r6"), Ok(vec![0xCA, 0xB6]));
        assert_eq!(encode("ldi8", "0x05, r1"), Ok(vec![0xC0, 0x51]));
        assert_eq!(
            encode("ldi:20", "#0xB2468, r3"),
            Ok(vec![0x9B, 0xB3, 0x24, 0x68])
        );
        assert_eq!(
            encode("ldi20", "0x0FFFF, r0"),
            Ok(vec![0x9B, 0x00, 0xFF, 0xFF])
        );
        assert_eq!(
            encode("ldi:32", "#0x2A4C6E80, r4"),
            Ok(vec![0x9F, 0x84, 0x2A, 0x4C, 0x6E, 0x80])
        );
        assert_eq!(
            encode("ldi32", "-1, r2"),
            Ok(vec![0x9F, 0x82, 0xFF, 0xFF, 0xFF, 0xFF])
        );
    }

    #[test]
    fn encodes_fr30_loads_stores_moves_branches_stack_and_cop() {
        assert_eq!(encode("ld", "@r2, r3"), Ok(vec![0x04, 0x23]));
        assert_eq!(encode("lduh", "@(ac, r4), r5"), Ok(vec![0x01, 0x45]));
        assert_eq!(encode("ldub", "@(fp, #-128), r6"), Ok(vec![0x68, 0x06]));
        assert_eq!(encode("st", "r3, @(sp, 60)"), Ok(vec![0x13, 0xF3]));
        assert_eq!(encode("ld", "@sp+, r7"), Ok(vec![0x07, 0x07]));
        assert_eq!(encode("ld", "@r15+, rp"), Ok(vec![0x07, 0x81]));
        assert_eq!(encode("ld", "@r15+, ps"), Ok(vec![0x07, 0x90]));
        assert_eq!(encode("st", "tbr, @-sp"), Ok(vec![0x17, 0x80]));
        assert_eq!(encode("st", "ps, @-r15"), Ok(vec![0x17, 0x90]));

        assert_eq!(encode("mov", "r1, r2"), Ok(vec![0x8B, 0x12]));
        assert_eq!(encode("mov", "mdh, r3"), Ok(vec![0xB7, 0x43]));
        assert_eq!(encode("mov", "r3, mdl"), Ok(vec![0xB3, 0x53]));
        assert_eq!(encode("mov", "ps, r4"), Ok(vec![0x17, 0x14]));
        assert_eq!(encode("mov", "r4, ps"), Ok(vec![0x07, 0x14]));

        assert_eq!(encode("dmov", "@0x10, r13"), Ok(vec![0x08, 0x04]));
        assert_eq!(encode("dmov", "@0x10, @-r15"), Ok(vec![0x0B, 0x04]));
        assert_eq!(encode("dmovh", "@0x10, @r13+"), Ok(vec![0x0D, 0x08]));
        assert_eq!(encode("dmovb", "r13, @0xFF"), Ok(vec![0x1A, 0xFF]));
        assert_eq!(encode("dmov", "@r15+, @0x3FC"), Ok(vec![0x1B, 0xFF]));
        assert_eq!(encode("dmov", "@r13+, @0x08"), Ok(vec![0x1C, 0x02]));

        // dmov/dmovh/dmovb unaligned silent right-shift and full unsigned ranges
        assert_eq!(encode("dmov", "@r13+, @0x6"), Ok(vec![0x1C, 0x01]));
        assert_eq!(encode("dmov", "@r13+, @0x140"), Ok(vec![0x1C, 0x50]));
        assert_eq!(encode("dmov", "@r13+, @0x3ff"), Ok(vec![0x1C, 0xFF]));
        assert_eq!(encode("dmov", "@r15+, @52"), Ok(vec![0x1B, 0x0D]));
        assert_eq!(encode("dmov", "@r15+, @0x3ff"), Ok(vec![0x1B, 0xFF]));
        assert_eq!(encode("dmov", "r13, @0x2"), Ok(vec![0x18, 0x00]));
        assert_eq!(encode("dmov", "@0x2, r13"), Ok(vec![0x08, 0x00]));
        assert_eq!(encode("dmov", "@0x2, @-r15"), Ok(vec![0x0B, 0x00]));
        assert_eq!(encode("dmov", "@0x2, @r13+"), Ok(vec![0x0C, 0x00]));
        assert_eq!(encode("dmovh", "@r13+, @0x1"), Ok(vec![0x1D, 0x00]));
        assert_eq!(encode("dmovh", "@r13+, @0x2"), Ok(vec![0x1D, 0x01]));
        assert_eq!(encode("dmovh", "@r13+, @0x1ff"), Ok(vec![0x1D, 0xFF]));
        assert_eq!(encode("dmovh", "@0x2, @r13+"), Ok(vec![0x0D, 0x01]));
        assert_eq!(encode("dmovb", "@r13+, @0x1"), Ok(vec![0x1E, 0x01]));
        assert_eq!(encode("dmovb", "@r13+, @0xff"), Ok(vec![0x1E, 0xFF]));
        assert_eq!(encode("dmovb", "@0x1, @r13+"), Ok(vec![0x0E, 0x01]));
        // Range bounds and ABI alias rejections on dmov*
        for (mnem, ops) in [
            ("dmov", "@r13+, @0x400"),
            ("dmov", "@r13+, @-1"),
            ("dmovh", "@r13+, @0x200"),
            ("dmovb", "@r13+, @0x100"),
            ("dmov", "@0x10, ac"),
            ("dmov", "@0x10, @-sp"),
            ("dmovh", "@0x10, @ac+"),
            ("dmov", "@sp+, @0x3FC"),
            ("dmovh", "@0x10, @-r15"),
            ("dmovb", "@r15+, @0x10"),
        ] {
            assert!(
                encode(mnem, ops).is_err(),
                "expected error for {mnem} {ops}"
            );
        }

        assert_eq!(encode("bra", "0x12"), Ok(vec![0xE0, 0x08]));
        assert_eq!(encode("bhi:d", "-2"), Ok(vec![0xFF, 0xFE]));
        assert_eq!(encode("call", "0x22"), Ok(vec![0xD0, 0x10]));
        assert_eq!(encode("call:d", "@r5"), Ok(vec![0x9F, 0x15]));
        assert_eq!(encode("jmp", "@r6"), Ok(vec![0x97, 0x06]));
        assert_eq!(encode("jmp:d", "@r7"), Ok(vec![0x9F, 0x07]));
        assert_eq!(encode("ret", ""), Ok(vec![0x97, 0x20]));
        assert_eq!(encode("ret:d", ""), Ok(vec![0x9F, 0x20]));
        assert_eq!(encode("reti", ""), Ok(vec![0x97, 0x30]));
        assert_eq!(encode("inte", ""), Ok(vec![0x9F, 0x30]));
        assert_eq!(encode("int", "#0x40"), Ok(vec![0x1F, 0x40]));

        assert_eq!(encode("nop", ""), Ok(vec![0x9F, 0xA0]));
        assert_eq!(encode("leave", ""), Ok(vec![0x9F, 0x90]));
        assert_eq!(encode("enter", "#16"), Ok(vec![0x0F, 0x04]));
        assert_eq!(encode("addsp", "#-8"), Ok(vec![0xA3, 0xFE]));
        assert_eq!(encode("andccr", "#0x0F"), Ok(vec![0x83, 0x0F]));
        assert_eq!(encode("orccr", "#0x10"), Ok(vec![0x93, 0x10]));
        assert_eq!(encode("stilm", "#0x1F"), Ok(vec![0x87, 0x1F]));
        assert_eq!(encode("ldm0", "(r0, r7)"), Ok(vec![0x8C, 0x81]));
        assert_eq!(encode("ldm1", "(r8, sp)"), Ok(vec![0x8D, 0x81]));
        assert_eq!(encode("stm0", "(r0, r1)"), Ok(vec![0x8E, 0xC0]));
        assert_eq!(encode("stm1", "(r8, r15)"), Ok(vec![0x8F, 0x81]));
        assert_eq!(encode("ldm0", "()"), Ok(vec![0x8C, 0x00]));
        assert_eq!(encode("ldres", "@r3+, #7"), Ok(vec![0xBC, 0x73]));
        assert_eq!(encode("stres", "#5, @r4+"), Ok(vec![0xBD, 0x54]));
        assert_eq!(
            encode("copop", "#1, #0x2A, cr2, cr3"),
            Ok(vec![0x9F, 0xC1, 0x2A, 0x23])
        );
        assert_eq!(
            encode("copld", "#2, #0X10, r4, cr5"),
            Ok(vec![0x9F, 0xD2, 0x10, 0x45])
        );
        assert_eq!(
            encode("copst", "#+3, #4, cr6, r7"),
            Ok(vec![0x9F, 0xE3, 0x04, 0x67])
        );
        assert_eq!(
            encode("copsv", "#4, #5, cr8, r9"),
            Ok(vec![0x9F, 0xF4, 0x05, 0x89])
        );
    }

    #[test]
    fn covers_error_paths_and_contract() {
        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("bogus", "", ErrorKind::UnknownMnemonic),
            ("add", "r1", ErrorKind::UnsupportedForm),
            ("add", "r1, ", ErrorKind::OperandCount),
            ("add", ", r1", ErrorKind::OperandCount),
            ("add", "r1), r2", ErrorKind::UnsupportedForm),
            ("add", "(r1, r2", ErrorKind::UnsupportedForm),
            ("ldm0", "", ErrorKind::OperandCount),
            ("ldm0", "r0", ErrorKind::UnsupportedForm),
            ("ldm0", "(r8)", ErrorKind::UnsupportedForm),
            ("ldm1", "(r0)", ErrorKind::UnsupportedForm),
            ("stm0", "(r8)", ErrorKind::UnsupportedForm),
            ("stm1", "(r0)", ErrorKind::UnsupportedForm),
            ("ldm0", "(bad)", ErrorKind::UnsupportedForm),
            ("ld", "@(r14, 0, r1", ErrorKind::UnsupportedForm),
            ("ld", "@(r14), r1", ErrorKind::UnsupportedForm),
            ("ld", "@(bad, 0), r1", ErrorKind::UnsupportedForm),
            ("st", "r0, @-bad", ErrorKind::UnsupportedForm),
            ("ld", "@bad+, r0", ErrorKind::UnsupportedForm),
            ("add", "badimm, r0", ErrorKind::UnsupportedForm),
            (
                "ldi:32",
                "--170141183460469231731687303715884105728, r0",
                ErrorKind::UnsupportedForm,
            ),
            ("add", "cr16, r0", ErrorKind::UnsupportedForm),
            ("add", "crx, r0", ErrorKind::UnsupportedForm),
            ("enter", "3", ErrorKind::Backend),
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
