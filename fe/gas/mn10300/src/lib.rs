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

const RAW_MNEMONICS: &[&str] = &[
    ".byte", ".dc.b", ".short", ".2byte", ".hword", ".dc", ".dc.w", ".word", ".long", ".int",
    ".4byte", ".dc.l", ".quad", ".8byte",
];

/// A classification of an MN10300 GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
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

/// An MN10300 GAS adapter failure.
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

/// Convenience result alias for fallible MN10300 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single MN10300 / AM30 / AM33 / `AM33_2` instruction line or raw-data directive.
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`], [`ErrorKind::OperandCount`],
/// [`ErrorKind::UnsupportedForm`], or [`ErrorKind::Backend`] if parsing or encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let lower = mnemonic.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }
    if RAW_MNEMONICS.contains(&lower.as_str()) {
        let operand_text = operands.trim();
        if operand_text.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return encode_raw(&lower, parse_integer(operand_text)?);
    }

    let parts = split_top_level(operands)?;
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10300));
    let mut parsed = Vec::with_capacity(parts.len());
    for part in parts {
        parsed.push(parse_operand(&mut module, part)?);
    }

    let mnem_id = module.intern(&lower)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = parsed;
    stratum_asm_mn10300::backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}

fn encode_raw(mnemonic: &str, value: i128) -> Result<Vec<u8>> {
    let out_of_range = |_| Error::new(ErrorKind::Backend);
    match mnemonic {
        ".byte" | ".dc.b" => Ok(u8::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".short" | ".2byte" | ".hword" | ".dc" | ".dc.w" | ".word" => Ok(u16::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".long" | ".int" | ".4byte" | ".dc.l" => Ok(u32::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".quad" | ".8byte" => Ok(u64::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn split_top_level(text: &str) -> Result<Vec<&str>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut paren_depth = 0_u32;
    let mut bracket_depth = 0_u32;
    let mut start = 0_usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => paren_depth += 1,
            ')' => {
                if paren_depth == 0 {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                paren_depth -= 1;
            }
            '[' => bracket_depth += 1,
            ']' => {
                if bracket_depth == 0 {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                bracket_depth -= 1;
            }
            ',' if paren_depth == 0 && bracket_depth == 0 => {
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
    if paren_depth != 0 || bracket_depth != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let tail = trimmed.get(start..).unwrap_or_default().trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    out.push(tail);
    Ok(out)
}

fn parse_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some(inner) = text.strip_prefix('[') {
        let inner = inner
            .strip_suffix(']')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(Operand::Immediate(Expr::Integer(parse_reglist(inner)?)));
    }
    if let Some(inner) = text.strip_prefix('(') {
        let inner = inner
            .strip_suffix(')')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return parse_memory_operand(module, inner);
    }
    if let Some(reg_name) = normalize_register_name(text) {
        return Ok(Operand::Register(make_reg(module, &reg_name)?));
    }
    let val = parse_integer(text)?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn parse_reglist(inner: &str) -> Result<i128> {
    let inner = inner.trim();
    if inner.is_empty() {
        return Ok(0);
    }
    let mut mask = 0_u8;
    for token in inner.split(',') {
        let item = token.trim().to_ascii_lowercase();
        let bit = match item.as_str() {
            "d2" => 0x80,
            "d3" => 0x40,
            "a2" => 0x20,
            "a3" => 0x10,
            "other" => 0x08,
            "exreg0" => 0x04,
            "exreg1" => 0x02,
            "exother" => 0x01,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        mask |= bit;
    }
    Ok(i128::from(mask))
}

fn parse_memory_operand(module: &mut AsmModule, inner: &str) -> Result<Operand> {
    let parts = split_top_level(inner)?;
    match parts.as_slice() {
        [only] => {
            if let Some(base_str) = only.strip_suffix('+') {
                let base_name = normalize_register_name(base_str)
                    .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(make_reg(module, &base_name)?),
                    index: None,
                    scale: 2,
                    displacement: None,
                }));
            }
            if let Some(base_name) = normalize_register_name(only) {
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(make_reg(module, &base_name)?),
                    index: None,
                    scale: 1,
                    displacement: None,
                }));
            }
            let addr = parse_integer(only)?;
            Ok(Operand::Memory(MemoryOperand {
                base: None,
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(addr)),
            }))
        }
        [lhs, rhs] => {
            if let Some(base_str) = lhs.strip_suffix('+') {
                let base_name = normalize_register_name(base_str)
                    .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                let disp = parse_integer(rhs)?;
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(make_reg(module, &base_name)?),
                    index: None,
                    scale: 2,
                    displacement: Some(Expr::Integer(disp)),
                }));
            }
            let base_name =
                normalize_register_name(rhs).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            if let Some(idx_name) = normalize_register_name(lhs) {
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(make_reg(module, &base_name)?),
                    index: Some(make_reg(module, &idx_name)?),
                    scale: 1,
                    displacement: None,
                }));
            }
            let disp = parse_integer(lhs)?;
            Ok(Operand::Memory(MemoryOperand {
                base: Some(make_reg(module, &base_name)?),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(disp)),
            }))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn make_reg(module: &mut AsmModule, name: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    })
}

fn normalize_register_name(text: &str) -> Option<alloc::string::String> {
    let trimmed = text.trim();
    let raw = trimmed.strip_prefix('%').unwrap_or(trimmed);
    let lower = raw.to_ascii_lowercase();
    is_known_register(&lower).then_some(lower)
}

fn is_known_register(name: &str) -> bool {
    if matches!(
        name,
        "sp" | "usp"
            | "ssp"
            | "msp"
            | "pc"
            | "mdr"
            | "psw"
            | "epsw"
            | "xr0"
            | "xr1"
            | "xr2"
            | "xr3"
            | "mdrq"
            | "mcrh"
            | "mcrl"
            | "fpcr"
    ) {
        return true;
    }
    if let Some(rest) = name.strip_prefix("fs") {
        return rest.parse::<u8>().is_ok_and(|idx| idx < 32);
    }
    if let Some(rest) = name.strip_prefix("fd") {
        return rest
            .parse::<u8>()
            .is_ok_and(|idx| idx < 32 && idx.is_multiple_of(2));
    }
    match name.as_bytes() {
        [b'd' | b'a', c] => (b'0'..=b'3').contains(c),
        [b'e', c] => (b'0'..=b'7').contains(c),
        [b'r', ..] => name
            .get(1..)
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|idx| idx < 16),
        _ => false,
    }
}

fn parse_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let raw = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    let (negative, digits) = match raw.as_bytes().first() {
        Some(b'-') => (true, raw.get(1..).unwrap_or_default()),
        Some(b'+') => (false, raw.get(1..).unwrap_or_default()),
        _ => (false, raw),
    };
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |hex| (16, hex));
    let value =
        i128::from_str_radix(digits, radix).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
    if negative {
        value
            .checked_neg()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, encode_raw, parse_integer};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_literal_data_directives() {
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".dc.b", "18"), Ok(vec![0x12]));
        assert_eq!(encode(".short", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".2byte", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".hword", "4660"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".dc", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".dc.w", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".word", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(
            encode(".long", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode(".int", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode(".4byte", "305419896"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode(".dc.l", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode(".quad", "0x1122334455667788"),
            Ok(vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        );
        assert_eq!(encode(".8byte", "1"), Ok(vec![1, 0, 0, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn encodes_am30_base_branches_calls_and_bit_ops() {
        assert_eq!(encode("nop", ""), Ok(vec![0xCB]));
        assert_eq!(encode("setlb", ""), Ok(vec![0xDB]));
        assert_eq!(encode("break", ""), Ok(vec![0xFF]));
        assert_eq!(encode("rets", ""), Ok(vec![0xF0, 0xFC]));
        assert_eq!(encode("rti", ""), Ok(vec![0xF0, 0xFD]));
        assert_eq!(encode("trap", ""), Ok(vec![0xF0, 0xFE]));
        assert_eq!(encode("rtm", ""), Ok(vec![0xF0, 0xFF]));
        assert_eq!(encode("syscall", ""), Ok(vec![0xF0, 0xC0]));
        assert_eq!(encode("syscall", "7"), Ok(vec![0xF0, 0xE7]));

        assert_eq!(encode("ADD", "D1, D0"), Ok(vec![0xE4]));
        assert_eq!(encode("add", "%d1, %d0"), Ok(vec![0xE4]));
        assert_eq!(encode("mov", "16, d1"), Ok(vec![0x85, 0x10]));
        assert_eq!(encode("mov", "0x2A4C, d2"), Ok(vec![0x2E, 0x4C, 0x2A]));
        assert_eq!(encode("mov", "0x100, a1"), Ok(vec![0x25, 0x00, 0x01]));
        assert_eq!(
            encode("mov", "0x2A4C6E80, d0"),
            Ok(vec![0xFC, 0xCC, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(encode("clr", "d3"), Ok(vec![0x0C]));
        assert_eq!(encode("extb", "d1"), Ok(vec![0x11]));
        assert_eq!(encode("inc4", "a2"), Ok(vec![0x52]));
        assert_eq!(encode("asl2", "d0"), Ok(vec![0x54]));
        assert_eq!(encode("mov", "(a1), d2"), Ok(vec![0x79]));
        assert_eq!(encode("mov", "(16, a2), d1"), Ok(vec![0xF8, 0x06, 0x10]));
        assert_eq!(encode("mov", "(d1, a2), d3"), Ok(vec![0xF3, 0x36]));
        assert_eq!(encode("movbu", "(0x2A4C), d0"), Ok(vec![0x34, 0x4C, 0x2A]));
        assert_eq!(encode("movhu", "d1, (8, sp)"), Ok(vec![0xF8, 0x97, 0x08]));
        assert_eq!(encode("mov", "psw, d0"), Ok(vec![0xF2, 0xE4]));
        assert_eq!(
            encode("and", "0x00FF, psw"),
            Ok(vec![0xFA, 0xFC, 0xFF, 0x00])
        );
        assert_eq!(
            encode("or", "0x00002A4C, epsw"),
            Ok(vec![0xFC, 0xFD, 0x4C, 0x2A, 0x00, 0x00])
        );

        assert_eq!(encode("beq", "-4"), Ok(vec![0xC8, 0xFC]));
        assert_eq!(encode("bvc", "12"), Ok(vec![0xF8, 0xE8, 0x0C]));
        assert_eq!(encode("lne", ""), Ok(vec![0xD9]));
        assert_eq!(encode("jmp", "256"), Ok(vec![0xCC, 0x00, 0x01]));
        assert_eq!(encode("jmp", "(a3)"), Ok(vec![0xF0, 0xF7]));
        assert_eq!(encode("calls", "(a0)"), Ok(vec![0xF0, 0xF0]));
        assert_eq!(
            encode("call", "256, [d2, d3, a2, a3], 127"),
            Ok(vec![0xCD, 0x00, 0x01, 0xF0, 0x7F])
        );
        assert_eq!(
            encode("movm", "(sp), [d2, other, exreg0, exreg1, exother]"),
            Ok(vec![0xCE, 0x8F])
        );
        assert_eq!(encode("movm", "[], (usp)"), Ok(vec![0xF8, 0xCF, 0x00]));
        assert_eq!(encode("ret", "[d2, d3], 16"), Ok(vec![0xDF, 0xC0, 0x10]));
        assert_eq!(encode("retf", "[a2, a3], 8"), Ok(vec![0xDE, 0x30, 0x08]));

        assert_eq!(encode("bset", "d1, (a2)"), Ok(vec![0xF0, 0x86]));
        assert_eq!(
            encode("bclr", "0x0F, (4, a1)"),
            Ok(vec![0xFA, 0xF5, 0x04, 0x0F])
        );
        assert_eq!(
            encode("btst", "0x80, (0x2A4C)"),
            Ok(vec![0xFE, 0x82, 0x4C, 0x2A, 0x80])
        );
        assert_eq!(encode("putx", "d1"), Ok(vec![0xF5, 0x05]));
        assert_eq!(encode("getx", "d2"), Ok(vec![0xF6, 0xFA]));
        assert_eq!(encode("mulq", "d1, d2"), Ok(vec![0xF6, 0x06]));
        assert_eq!(encode("udf20", "d0, d1"), Ok(vec![0xF5, 0x01]));
    }

    #[test]
    fn encodes_am33_am33_2_fpu_mac_and_dual_issue() {
        // AM33 unified GPR, special XR, post-increment, MAC, DSP, prefetch
        assert_eq!(encode("mov", "a1, e3"), Ok(vec![0xF5, 0x13]));
        assert_eq!(encode("mov", "e4, e5"), Ok(vec![0xF9, 0x08, 0x45]));
        assert_eq!(encode("mov", "r0, r7"), Ok(vec![0xF9, 0x08, 0x07]));
        assert_eq!(encode("mov", "mdrq, e1"), Ok(vec![0xF9, 0xE8, 0x11]));
        assert_eq!(encode("mov", "e2, mcrh"), Ok(vec![0xF9, 0xF8, 0x22]));
        assert_eq!(encode("mov", "(e1+), e2"), Ok(vec![0xF9, 0x6A, 0x21]));
        assert_eq!(
            encode("mov", "(e1+, 8), e2"),
            Ok(vec![0xFB, 0x6A, 0x21, 0x08])
        );
        assert_eq!(
            encode("mov", "(e3, e4), e5"),
            Ok(vec![0xFB, 0x8E, 0x34, 0x50])
        );
        assert_eq!(
            encode("add", "e0, e1, e2"),
            Ok(vec![0xFB, 0x7C, 0x01, 0x20])
        );
        assert_eq!(
            encode("mul", "e0, e1, e2, e3"),
            Ok(vec![0xFB, 0xAD, 0x01, 0x23])
        );
        assert_eq!(encode("mac", "e4, e5"), Ok(vec![0xF9, 0x0B, 0x45]));
        assert_eq!(encode("sat24", "e0, e1"), Ok(vec![0xFB, 0xAF, 0x01, 0x00]));
        assert_eq!(encode("dcpf", "(e2)"), Ok(vec![0xF9, 0xA6, 0x20]));
        assert_eq!(encode("dcpf", "(sp)"), Ok(vec![0xF9, 0xA7, 0x00]));

        // AM33 `0xF7` dual-issue parallel pairs
        assert_eq!(
            encode("add_mov", "e0, e1, 3, e2"),
            Ok(vec![0xF7, 0x70, 0x01, 0x32])
        );
        assert_eq!(
            encode("lra_mov", "(e1+, 4), e2"),
            Ok(vec![0xF7, 0xE0, 0x21, 0x4A])
        );

        // AM33_2 FPU
        assert_eq!(encode("fmov", "(e1), fs16"), Ok(vec![0xF9, 0x21, 0x10]));
        assert_eq!(
            encode("fmov", "(e1+, -4), fd2"),
            Ok(vec![0xFB, 0xA2, 0x12, 0xFC])
        );
        assert_eq!(encode("fmov", "e0, fpcr"), Ok(vec![0xF9, 0xB5, 0x00]));
        assert_eq!(encode("fmov", "fpcr, e1"), Ok(vec![0xF9, 0xB7, 0x01]));
        assert_eq!(
            encode("fadd", "fs6, fs5, fs4"),
            Ok(vec![0xFB, 0x60, 0x65, 0x40])
        );
        assert_eq!(encode("fsub", "fd2, fd4"), Ok(vec![0xF9, 0xE4, 0x24]));
        assert_eq!(
            encode("fmadd", "fs1, fs2, fs3, fs4"),
            Ok(vec![0xFB, 0x80, 0x12, 0x31])
        );
        assert_eq!(encode("fabs", "fs3"), Ok(vec![0xF9, 0x44, 0x03]));
        assert_eq!(encode("ftod", "fs2, fd4"), Ok(vec![0xFB, 0x52, 0x20, 0x40]));
        assert_eq!(encode("fcmp", "fs0, fs1"), Ok(vec![0xF9, 0x54, 0x01]));
        assert_eq!(encode("fbeq", "8"), Ok(vec![0xF8, 0xD0, 0x08]));
        assert_eq!(encode("flne", ""), Ok(vec![0xF0, 0xD1]));
    }

    #[test]
    fn encodes_special_moves_and_abs_addressing() {
        // 1. Special stack & PC moves (`usp`, `ssp`, `msp`, `pc` with `a0`..`a3`)
        assert_eq!(encode("mov", "usp, a0"), Ok(vec![0xF0, 0x20]));
        assert_eq!(encode("mov", "usp, a1"), Ok(vec![0xF0, 0x21]));
        assert_eq!(encode("mov", "usp, a2"), Ok(vec![0xF0, 0x22]));
        assert_eq!(encode("mov", "usp, a3"), Ok(vec![0xF0, 0x23]));
        assert_eq!(encode("mov", "ssp, a0"), Ok(vec![0xF0, 0x24]));
        assert_eq!(encode("mov", "ssp, a3"), Ok(vec![0xF0, 0x27]));
        assert_eq!(encode("mov", "msp, a0"), Ok(vec![0xF0, 0x28]));
        assert_eq!(encode("mov", "msp, a3"), Ok(vec![0xF0, 0x2B]));
        assert_eq!(encode("mov", "pc, a0"), Ok(vec![0xF0, 0x2C]));
        assert_eq!(encode("mov", "pc, a3"), Ok(vec![0xF0, 0x2F]));
        assert_eq!(encode("mov", "a0, usp"), Ok(vec![0xF0, 0x30]));
        assert_eq!(encode("mov", "a1, usp"), Ok(vec![0xF0, 0x34]));
        assert_eq!(encode("mov", "a1, ssp"), Ok(vec![0xF0, 0x35]));
        assert_eq!(encode("mov", "a2, ssp"), Ok(vec![0xF0, 0x39]));
        assert_eq!(encode("mov", "a1, msp"), Ok(vec![0xF0, 0x36]));
        assert_eq!(encode("mov", "a3, msp"), Ok(vec![0xF0, 0x3E]));
        assert_eq!(
            encode("mov", "a0, pc").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "usp, d0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "usp, r0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );

        // 2. Absolute addressing (abs) width boundaries for r0..r7 vs d0..d3 / a0..a3
        assert_eq!(encode("mov", "(127), r2"), Ok(vec![0xFB, 0x0E, 0x20, 0x7F]));
        assert_eq!(encode("mov", "(128), r2"), Ok(vec![0xFB, 0x0E, 0x20, 0x80]));
        assert_eq!(encode("mov", "(255), r2"), Ok(vec![0xFB, 0x0E, 0x20, 0xFF]));
        assert_eq!(encode("mov", "r5, (128)"), Ok(vec![0xFB, 0x1E, 0x50, 0x80]));
        assert_eq!(
            encode("movbu", "(128), r2"),
            Ok(vec![0xFB, 0x2E, 0x20, 0x80])
        );
        assert_eq!(
            encode("movbu", "r5, (128)"),
            Ok(vec![0xFB, 0x3E, 0x50, 0x80])
        );
        assert_eq!(
            encode("movhu", "(128), r2"),
            Ok(vec![0xFB, 0x4E, 0x20, 0x80])
        );
        assert_eq!(
            encode("movhu", "r5, (128)"),
            Ok(vec![0xFB, 0x5E, 0x50, 0x80])
        );
        assert_eq!(
            encode("mov", "(256), r2"),
            Ok(vec![0xFD, 0x0E, 0x20, 0x00, 0x01, 0x00])
        );
        assert_eq!(
            encode("mov", "(0x10000), r2"),
            Ok(vec![0xFD, 0x0E, 0x20, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("mov", "(0xffffff), r2"),
            Ok(vec![0xFD, 0x0E, 0x20, 0xFF, 0xFF, 0xFF])
        );
        assert_eq!(
            encode("mov", "(0x1000000), r2"),
            Ok(vec![0xFE, 0x0E, 0x20, 0x00, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("mov", "(-1), r2"),
            Ok(vec![0xFE, 0x0E, 0x20, 0xFF, 0xFF, 0xFF, 0xFF])
        );
        assert_eq!(
            encode("mov", "(0x10000), d0"),
            Ok(vec![0xFD, 0x0E, 0xC0, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("mov", "(0x1000000), d0"),
            Ok(vec![0xFC, 0xA4, 0x00, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("mov", "(0x10000), a1"),
            Ok(vec![0xFD, 0x0E, 0x90, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("mov", "d0, (0x10000)"),
            Ok(vec![0xFD, 0x1E, 0xC0, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("mov", "a1, (0x10000)"),
            Ok(vec![0xFD, 0x1E, 0x90, 0x00, 0x00, 0x01])
        );
    }

    #[test]
    fn encodes_sp_indirect_displacement_moves() {
        // 3. sp indirect-displacement moves
        assert_eq!(encode("mov", "(8, a3), sp"), Ok(vec![0xF8, 0xF3, 0x08]));
        assert_eq!(encode("mov", "(-128, a3), sp"), Ok(vec![0xF8, 0xF3, 0x80]));
        assert_eq!(encode("mov", "(0, a3), sp"), Ok(vec![0xF8, 0xF3, 0x00]));
        assert_eq!(encode("mov", "sp, (8, a0)"), Ok(vec![0xF8, 0xF4, 0x08]));
        assert_eq!(encode("mov", "sp, (8, a3)"), Ok(vec![0xF8, 0xF7, 0x08]));
        assert_eq!(
            encode("mov", "(a3), sp").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "(128, a3), sp").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("mov", "(8, r0), sp").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "sp, (128, a3)").unwrap_err().kind(),
            ErrorKind::Backend
        );
    }

    #[test]
    fn encodes_xr_shifts_and_bitops() {
        // mov imm, xrN & shift immediates (asr/lsr/asl)
        assert_eq!(encode("mov", "127, xr1"), Ok(vec![0xFB, 0xF8, 0x11, 0x7F]));
        assert_eq!(encode("mov", "255, xr1"), Ok(vec![0xFB, 0xF8, 0x11, 0xFF]));
        assert_eq!(encode("mov", "127, xr0"), Ok(vec![0xFB, 0xF8, 0x00, 0x7F]));
        assert_eq!(encode("mov", "127, xr2"), Ok(vec![0xFB, 0xF8, 0x22, 0x7F]));
        assert_eq!(encode("mov", "127, xr3"), Ok(vec![0xFB, 0xF8, 0x33, 0x7F]));
        assert_eq!(
            encode("mov", "0x1A2B3C, xr1"),
            Ok(vec![0xFD, 0xF8, 0x11, 0x3C, 0x2B, 0x1A])
        );
        assert_eq!(
            encode("mov", "0x2A4C6E80, xr1"),
            Ok(vec![0xFE, 0xF8, 0x11, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("mov", "-128, xr1"),
            Ok(vec![0xFE, 0xF8, 0x11, 0x80, 0xFF, 0xFF, 0xFF])
        );
        assert_eq!(encode("asr", "1, r1"), Ok(vec![0xFB, 0x49, 0x11, 0x01]));
        assert_eq!(encode("asr", "255, r1"), Ok(vec![0xFB, 0x49, 0x11, 0xFF]));
        assert_eq!(
            encode("asr", "0x1A2B3C, r1"),
            Ok(vec![0xFD, 0x49, 0x11, 0x3C, 0x2B, 0x1A])
        );
        assert_eq!(
            encode("asr", "0x2A4C6E80, r1"),
            Ok(vec![0xFE, 0x49, 0x11, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("lsr", "0x1A2B3C, r1"),
            Ok(vec![0xFD, 0x59, 0x11, 0x3C, 0x2B, 0x1A])
        );
        assert_eq!(
            encode("asl", "0x2A4C6E80, r1"),
            Ok(vec![0xFE, 0x69, 0x11, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(encode("asr", "128, d1"), Ok(vec![0xF8, 0xC9, 0x80]));
        assert_eq!(
            encode("asr", "0x1A2B3C, d1"),
            Ok(vec![0xFD, 0x49, 0xDD, 0x3C, 0x2B, 0x1A])
        );
        assert_eq!(
            encode("asr", "0x2A4C6E80, d1"),
            Ok(vec![0xFE, 0x49, 0xDD, 0x80, 0x6E, 0x4C, 0x2A])
        );

        // btst/bset/bclr low-8-bit FA truncation
        assert_eq!(
            encode("btst", "127, (256, a0)"),
            Ok(vec![0xFA, 0xF8, 0x00, 0x7F])
        );
        assert_eq!(
            encode("btst", "127, (0x2A4C6E80, a0)"),
            Ok(vec![0xFA, 0xF8, 0x80, 0x7F])
        );
        assert_eq!(
            encode("bset", "0x0f, (0x2A4C, a2)"),
            Ok(vec![0xFA, 0xF2, 0x4C, 0x0F])
        );
        assert_eq!(
            encode("bclr", "0x0f, (0x2A4C, a3)"),
            Ok(vec![0xFA, 0xF7, 0x4C, 0x0F])
        );
    }

    #[test]
    fn encodes_fmov_and_f6_short_forms() {
        // AM33_2 fmov i32, fpcr & 32-bit double-store byte1 switch on 0xFE
        assert_eq!(
            encode("fmov", "0x2A4C6E80, fpcr"),
            Ok(vec![0xFD, 0xB5, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("fmov", "0x2A4C, fpcr"),
            Ok(vec![0xFD, 0xB5, 0x4C, 0x2A, 0x00, 0x00])
        );
        assert_eq!(encode("fmov", "fd6, (r3)"), Ok(vec![0xF9, 0xB0, 0x63]));
        assert_eq!(
            encode("fmov", "fd6, (8, r3)"),
            Ok(vec![0xFB, 0xB0, 0x63, 0x08])
        );
        assert_eq!(
            encode("fmov", "fd6, (0x1000, r3)"),
            Ok(vec![0xFD, 0xB0, 0x63, 0x00, 0x10, 0x00])
        );
        assert_eq!(
            encode("fmov", "fd6, (0x2A4C6E80, r3)"),
            Ok(vec![0xFE, 0x50, 0x63, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("fmov", "fd20, (0x2A4C6E80, r3)"),
            Ok(vec![0xFE, 0x52, 0x43, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("fmov", "fd6, (r3+, 0x2A4C6E80)"),
            Ok(vec![0xFE, 0x51, 0x63, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("fmov", "fd20, (r3+, 0x2A4C6E80)"),
            Ok(vec![0xFE, 0x53, 0x43, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("fmov", "fd6, (0x2A4C6E80, sp)"),
            Ok(vec![0xFE, 0x54, 0x60, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("fmov", "fd20, (0x2A4C6E80, sp)"),
            Ok(vec![0xFE, 0x56, 0x40, 0x80, 0x6E, 0x4C, 0x2A])
        );

        // 7. sat16 / sat24 / bsch 2-byte F6 short form for d0..d3 vs AM33 unified form
        assert_eq!(encode("sat16", "d1, d0"), Ok(vec![0xF6, 0x44]));
        assert_eq!(encode("sat16", "d0, d1"), Ok(vec![0xF6, 0x41]));
        assert_eq!(encode("sat16", "d2, d3"), Ok(vec![0xF6, 0x4B]));
        assert_eq!(encode("sat24", "d1, d0"), Ok(vec![0xF6, 0x54]));
        assert_eq!(encode("sat24", "d0, d1"), Ok(vec![0xF6, 0x51]));
        assert_eq!(encode("sat24", "d2, d3"), Ok(vec![0xF6, 0x5B]));
        assert_eq!(encode("bsch", "d1, d0"), Ok(vec![0xF6, 0x74]));
        assert_eq!(encode("bsch", "d0, d1"), Ok(vec![0xF6, 0x71]));
        assert_eq!(encode("bsch", "d2, d3"), Ok(vec![0xF6, 0x7B]));
        assert_eq!(encode("sat16", "r1, r0"), Ok(vec![0xF9, 0xAB, 0x10]));
        assert_eq!(encode("sat24", "r1, r0"), Ok(vec![0xFB, 0xAF, 0x10, 0x00]));
        assert_eq!(encode("bsch", "r1, r0"), Ok(vec![0xF9, 0xFB, 0x10]));
    }

    #[test]
    fn covers_error_paths_and_contract() {
        assert_eq!(parse_integer(" #+0X2a "), Ok(42));
        assert_eq!(parse_integer("-42"), Ok(-42));
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("--170141183460469231731687303715884105728").is_err());
        assert_eq!(
            encode_raw("unknown", 0).unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );

        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("unknown", "", ErrorKind::UnknownMnemonic),
            (".byte", "", ErrorKind::OperandCount),
            (".byte", "256", ErrorKind::Backend),
            ("add", "d0, ", ErrorKind::OperandCount),
            ("add", ", d0", ErrorKind::OperandCount),
            ("add", "d0), d1", ErrorKind::UnsupportedForm),
            ("add", "(d0, d1", ErrorKind::UnsupportedForm),
            ("ret", "[d2, 0", ErrorKind::UnsupportedForm),
            ("ret", "d2], 0", ErrorKind::UnsupportedForm),
            ("ret", "[d2]extra, 0", ErrorKind::UnsupportedForm),
            ("mov", "(a0)extra, d0", ErrorKind::UnsupportedForm),
            ("ret", "[bad], 0", ErrorKind::UnsupportedForm),
            ("mov", "(bad+), d0", ErrorKind::UnsupportedForm),
            ("mov", "(bad+, 4), d0", ErrorKind::UnsupportedForm),
            ("mov", "(4, bad), d0", ErrorKind::UnsupportedForm),
            ("mov", "(1, 2, 3), d0", ErrorKind::UnsupportedForm),
            ("mov", "(), d0", ErrorKind::UnsupportedForm),
            ("add", "fd1, d0", ErrorKind::UnsupportedForm),
            ("add", "fd32, d0", ErrorKind::UnsupportedForm),
            ("add", "fs32, d0", ErrorKind::UnsupportedForm),
            ("add", "r16, d0", ErrorKind::UnsupportedForm),
            ("beq", "200", ErrorKind::Backend),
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
