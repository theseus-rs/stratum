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
use stratum_asm::{AsmModule, Expr, Instruction, Operand, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an IA-64 GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// An operand was syntactically malformed.
    InvalidOperand,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// An immediate value did not fit its encodable field.
    ImmediateOutOfRange,
    /// The operand combination is outside the covered seed.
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
            Self::InvalidOperand => "malformed operand",
            Self::OperandCount => "wrong number of operands",
            Self::ImmediateOutOfRange => "immediate out of range",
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

/// An IA-64 GAS adapter failure.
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
                if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(_) => Self::new(ErrorKind::UnsupportedForm),
            stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible IA-64 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

// Intel Itanium Architecture SDM Vol. 3 bundle templates & 41-bit slot constants.
const TEMPLATE_MII_STOP: u8 = 0x01;
const TEMPLATE_MLX_STOP: u8 = 0x05;
const TEMPLATE_MFI_STOP: u8 = 0x0d;
const TEMPLATE_MIB_STOP: u8 = 0x11;

const SLOT_NOP_MIFX: u64 = 1_u64 << 27;

fn pack_bundle(template: u8, slot0: u64, slot1: u64, slot2: u64) -> [u8; 16] {
    let mask41 = (1_u128 << 41) - 1;
    let value = u128::from(template & 0x1f)
        | ((u128::from(slot0) & mask41) << 5)
        | ((u128::from(slot1) & mask41) << 46)
        | ((u128::from(slot2) & mask41) << 87);
    value.to_le_bytes()
}

fn encode_imm21_slot(major: u64, x6: u64, imm21: u32) -> u64 {
    let i_bit = u64::from((imm21 >> 20) & 1);
    let imm20 = u64::from(imm21 & 0x000f_ffff);
    (major << 37) | (i_bit << 36) | (x6 << 27) | (imm20 << 6)
}

const fn encode_a1_slot(r1: u64, r2: u64, r3: u64, x4: u64, x2b: u64) -> u64 {
    (8_u64 << 37) | (x4 << 29) | (x2b << 27) | (r3 << 20) | (r2 << 13) | (r1 << 6)
}

fn encode_a4_adds_slot(r1: u64, imm14: i16, r3: u64) -> u64 {
    let raw = imm14.cast_unsigned();
    let sign = u64::from((raw >> 13) & 1);
    let hi6 = u64::from((raw >> 7) & 0x3f);
    let lo7 = u64::from(raw & 0x7f);
    (8_u64 << 37)
        | (sign << 36)
        | (2_u64 << 34)
        | (hi6 << 27)
        | (r3 << 20)
        | (lo7 << 13)
        | (r1 << 6)
}

fn encode_a5_addl_slot(r1: u64, value: i32) -> u64 {
    let raw = value.cast_unsigned();
    let sign = u64::from((raw >> 21) & 1);
    let mid5 = u64::from((raw >> 16) & 0x1f);
    let hi9 = u64::from((raw >> 7) & 0x1ff);
    let lo7 = u64::from(raw & 0x7f);
    (9_u64 << 37) | (sign << 36) | (hi9 << 27) | (mid5 << 22) | (lo7 << 13) | (r1 << 6)
}

const fn encode_m1_load_slot(r1: u64, r3: u64, x6: u64) -> u64 {
    (4_u64 << 37) | (x6 << 30) | (r3 << 20) | (r1 << 6)
}

const fn encode_m4_store_slot(r3: u64, r2: u64, x6: u64) -> u64 {
    (4_u64 << 37) | (x6 << 30) | (r3 << 20) | (r2 << 13)
}

const fn encode_b4_ret_slot(b2: u64) -> u64 {
    (0x21_u64 << 27) | (b2 << 13) | (1_u64 << 12) | (4_u64 << 6)
}

/// Encodes a single IA-64 instruction bundle into the byte order emitted by GNU `as`.
///
/// Supports M/I/F/B/X `nop`, `break`, and `hint` instructions with full 21-bit immediates,
/// A1 integer ALU (`add`, `sub`, `and`, `andcm`, `or`, `xor`), A4 `adds`/`mov`, M1/M4 memory
/// loads & stores (`ld1`/`ld2`/`ld4`/`ld8`, `st1`/`st2`/`st4`/`st8`), and B4 `br.ret.sptk.many`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an immediate
/// is out of range, or the requested operand combination is unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let bytes = encode_bundle_bytes(mnemonic, operands)?;
    let mut module = AsmModule::from_target_spec(TargetSpec::ia64());
    let mnemonic = module.intern("bundle")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = bytes
        .into_iter()
        .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
        .collect();
    Ok(stratum_asm_ia64::backend().encode_instruction(&module, &instruction)?)
}

fn parse_gr(token: &str) -> Result<u64> {
    let s = token.trim();
    if s == "gp" {
        return Ok(1);
    }
    if s == "sp" {
        return Ok(12);
    }
    if s == "tp" {
        return Ok(13);
    }
    let Some(rest) = s.strip_prefix('r') else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let Ok(num) = rest.parse::<u64>() else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    if num > 127 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(num)
}

fn parse_br(token: &str) -> Result<u64> {
    let s = token.trim();
    if s == "rp" {
        return Ok(0);
    }
    let Some(rest) = s.strip_prefix('b') else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let Ok(num) = rest.parse::<u64>() else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    if num > 7 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(num)
}

fn parse_mem_reg(token: &str) -> Result<u64> {
    let s = token.trim();
    let Some(inner) = s.strip_prefix('[').and_then(|t| t.strip_suffix(']')) else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    parse_gr(inner)
}

fn split_eq_operands(operands: &str) -> Result<(&str, &str)> {
    let Some((lhs, rhs)) = operands.split_once('=') else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    Ok((lhs.trim(), rhs.trim()))
}

fn split_pair(rhs: &str) -> Result<(&str, &str)> {
    let mut parts = rhs.split(',');
    let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    Ok((a.trim(), b.trim()))
}

fn encode_imm21_bundle(mnemonic: &str, operands: &str) -> Option<Result<[u8; 16]>> {
    let (kind, unit) = match mnemonic {
        "nop.m" => (0u8, 'm'),
        "nop.i" => (0u8, 'i'),
        "nop.f" => (0u8, 'f'),
        "nop.b" => (0u8, 'b'),
        "nop.x" => (0u8, 'x'),
        "break.m" => (1u8, 'm'),
        "break.i" => (1u8, 'i'),
        "break.f" => (1u8, 'f'),
        "break.b" => (1u8, 'b'),
        "break.x" => (1u8, 'x'),
        "hint.m" => (2u8, 'm'),
        "hint.i" => (2u8, 'i'),
        "hint.f" => (2u8, 'f'),
        "hint.b" => (2u8, 'b'),
        "hint.x" => (2u8, 'x'),
        _ => return None,
    };
    let raw = match single_operand(operands) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let Ok(imm21) = u32::try_from(raw) else {
        return Some(Err(Error::new(ErrorKind::ImmediateOutOfRange)));
    };
    if imm21 > 0x001f_ffff {
        return Some(Err(Error::new(ErrorKind::ImmediateOutOfRange)));
    }
    let slot = match (kind, unit) {
        (0, 'b') => encode_imm21_slot(2, 0, imm21),
        (0, _) => encode_imm21_slot(0, 1, imm21),
        (1, _) => encode_imm21_slot(0, 0, imm21),
        (_, 'b') => encode_imm21_slot(2, 1, imm21),
        _ => encode_imm21_slot(0, 1, imm21) | (1_u64 << 26),
    };
    let bundle = match unit {
        'm' => pack_bundle(TEMPLATE_MII_STOP, slot, SLOT_NOP_MIFX, SLOT_NOP_MIFX),
        'i' => pack_bundle(TEMPLATE_MII_STOP, SLOT_NOP_MIFX, slot, SLOT_NOP_MIFX),
        'f' => pack_bundle(TEMPLATE_MFI_STOP, SLOT_NOP_MIFX, slot, SLOT_NOP_MIFX),
        'b' => pack_bundle(TEMPLATE_MIB_STOP, SLOT_NOP_MIFX, SLOT_NOP_MIFX, slot),
        _ => pack_bundle(TEMPLATE_MLX_STOP, SLOT_NOP_MIFX, 0, slot),
    };
    Some(Ok(bundle))
}

fn encode_bundle_bytes(mnemonic: &str, operands: &str) -> Result<[u8; 16]> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    if let Some(res) = encode_imm21_bundle(&mnem, operands) {
        return res;
    }
    let slot = match mnem.as_str() {
        "add" | "sub" | "and" | "andcm" | "or" | "xor" => {
            let (lhs, rhs) = split_eq_operands(operands)?;
            let (a, b) = split_pair(rhs)?;
            let (r1, r2, r3) = (parse_gr(lhs)?, parse_gr(a)?, parse_gr(b)?);
            let (x4, x2b) = match mnem.as_str() {
                "add" => (0, 0),
                "sub" => (1, 1),
                "and" => (3, 0),
                "andcm" => (3, 1),
                "or" => (3, 2),
                _ => (3, 3),
            };
            encode_a1_slot(r1, r2, r3, x4, x2b)
        }
        "adds" => {
            let (lhs, rhs) = split_eq_operands(operands)?;
            let (imm_s, reg_s) = split_pair(rhs)?;
            let r1 = parse_gr(lhs)?;
            let r3 = parse_gr(reg_s)?;
            let imm = parse_integer(imm_s)?;
            let Ok(imm14) = i16::try_from(imm) else {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            };
            if !(-8192..=8191).contains(&imm14) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            encode_a4_adds_slot(r1, imm14, r3)
        }
        "mov" => {
            let (lhs, rhs) = split_eq_operands(operands)?;
            let r1 = parse_gr(lhs)?;
            if let Ok(r3) = parse_gr(rhs) {
                encode_a4_adds_slot(r1, 0, r3)
            } else {
                let imm = parse_integer(rhs)?;
                let Ok(imm22) = i32::try_from(imm) else {
                    return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                };
                if !(-2_097_152..=2_097_151).contains(&imm22) {
                    return Err(Error::new(ErrorKind::ImmediateOutOfRange));
                }
                encode_a5_addl_slot(r1, imm22)
            }
        }
        "ld1" | "ld2" | "ld4" | "ld8" => {
            let (lhs, rhs) = split_eq_operands(operands)?;
            let x6 = match mnem.as_str() {
                "ld1" => 0x00,
                "ld2" => 0x01,
                "ld4" => 0x02,
                _ => 0x03,
            };
            encode_m1_load_slot(parse_gr(lhs)?, parse_mem_reg(rhs)?, x6)
        }
        "st1" | "st2" | "st4" | "st8" => {
            let (lhs, rhs) = split_eq_operands(operands)?;
            let x6 = match mnem.as_str() {
                "st1" => 0x30,
                "st2" => 0x31,
                "st4" => 0x32,
                _ => 0x33,
            };
            encode_m4_store_slot(parse_mem_reg(lhs)?, parse_gr(rhs)?, x6)
        }
        "br.ret.sptk.many" | "br.ret" => {
            let b2 = parse_br(operands)?;
            return Ok(pack_bundle(
                TEMPLATE_MIB_STOP,
                SLOT_NOP_MIFX,
                SLOT_NOP_MIFX,
                encode_b4_ret_slot(b2),
            ));
        }
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    Ok(pack_bundle(
        TEMPLATE_MII_STOP,
        slot,
        SLOT_NOP_MIFX,
        SLOT_NOP_MIFX,
    ))
}

fn single_operand(operands: &str) -> Result<i128> {
    let mut tokens = operands.split(|ch: char| ch == ',' || ch.is_whitespace());
    let Some(first) = tokens.find(|token| !token.is_empty()) else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    if tokens.any(|token| !token.is_empty()) {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    parse_integer(first)
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let (negative, raw) = match text.strip_prefix('-') {
        Some(raw) => (true, raw),
        None => match text.strip_prefix('+') {
            Some(raw) => (false, raw),
            None => (false, text),
        },
    };
    if raw.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let (radix, digits) =
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (16, hex)
        } else if let Some(binary) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
            (2, binary)
        } else if let Some(octal) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
            (8, octal)
        } else if let Some(octal) = raw.strip_prefix('0')
            && !octal.is_empty()
        {
            (8, octal)
        } else {
            (10, raw)
        };
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, parse_integer};
    use crate::alloc_prelude::*;
    use alloc::format;
    use core::error::Error as _;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push(nibble(byte >> 4));
            out.push(nibble(byte & 0x0f));
        }
        out
    }

    fn nibble(value: u8) -> char {
        match value {
            0..=9 => char::from(b'0' + value),
            10..=15 => char::from(b'a' + (value - 10)),
            _ => '?',
        }
    }

    fn enc(mnemonic: &str, operands: &str) -> String {
        hex(&encode(mnemonic, operands).unwrap())
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands).unwrap_err().kind()
    }

    #[test]
    fn seeded_single_bundle_forms_encode() {
        assert_eq!(enc("nop.m", "0"), "01000000010000000002000000000400");
        assert_eq!(enc("nop.i", "0"), "01000000010000000002000000000400");
        assert_eq!(enc("nop.f", "0"), "0d000000010000000002000000000400");
        assert_eq!(enc("nop.b", "0"), "11000000010000000002000000000020");
        assert_eq!(enc("nop.x", "0"), "05000000010000000000000000000400");
        assert_eq!(enc("break.i", "0"), "01000000010000000000000000000400");
        assert_eq!(enc("break.x", "0"), "05000000010000000000000000000000");
        assert_eq!(enc("hint.i", "0"), "01000000010000000003000000000400");
        assert_eq!(enc("hint.m", "0"), "01000080010000000002000000000400");
        for mnem in [
            "break.m", "break.f", "break.b", "hint.f", "hint.b", "hint.x",
        ] {
            assert_eq!(encode(mnem, "0x1234").unwrap().len(), 16);
        }
    }

    #[test]
    fn alu_memory_and_branch_bundles_encode() {
        for mnem in ["add", "sub", "and", "andcm", "or", "xor"] {
            assert_eq!(encode(mnem, "r8 = r9, r10").unwrap().len(), 16);
        }
        assert_eq!(encode("adds", "gp = -4, sp").unwrap().len(), 16);
        assert_eq!(encode("mov", "r8 = tp").unwrap().len(), 16);
        assert_eq!(encode("mov", "r8 = 42").unwrap().len(), 16);
        for mnem in ["ld1", "ld2", "ld4", "ld8"] {
            assert_eq!(encode(mnem, "r8 = [r9]").unwrap().len(), 16);
        }
        for mnem in ["st1", "st2", "st4", "st8"] {
            assert_eq!(encode(mnem, "[r9] = r8").unwrap().len(), 16);
        }
        assert_eq!(encode("br.ret.sptk.many", "b0").unwrap().len(), 16);
        assert_eq!(encode("br.ret", "rp").unwrap().len(), 16);
    }

    #[test]
    fn malformed_forms_report_stable_error_kinds() {
        assert_eq!(err("not_an_instruction", "0"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("nop.m", ""), ErrorKind::OperandCount);
        assert_eq!(err("nop.m", "0, 1"), ErrorKind::OperandCount);
        assert_eq!(err("nop.m", "bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("nop.m", "-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("nop.m", "0x200000"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("add", "r1, r2"), ErrorKind::InvalidOperand);
        assert_eq!(err("add", "r1 = r2"), ErrorKind::OperandCount);
        assert_eq!(err("add", "x1 = r2, r3"), ErrorKind::InvalidOperand);
        assert_eq!(err("add", "r128 = r2, r3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("adds", "r1 = 9000, r2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("mov", "r1 = 2097152"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ld8", "r1 = r2"), ErrorKind::InvalidOperand);
        assert_eq!(err("br.ret", "x0"), ErrorKind::InvalidOperand);
        assert_eq!(err("br.ret", "b8"), ErrorKind::ImmediateOutOfRange);
    }

    #[test]
    fn integer_and_error_contract_covers_every_boundary() {
        for (text, expected) in [
            ("+42", 42),
            ("-42", -42),
            ("0", 0),
            ("0x2a", 42),
            ("0X2A", 42),
            ("0b101010", 42),
            ("0B101010", 42),
            ("0o52", 42),
            ("0O52", 42),
            ("052", 42),
        ] {
            assert_eq!(parse_integer(text).unwrap(), expected);
        }
        for text in [
            "",
            "+",
            "-",
            "++1",
            "0x+1",
            "0x80000000000000000000000000000000",
            "0xg",
            "0b2",
            "0o8",
            "08",
            "bad",
        ] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
        assert_eq!(
            super::parse_gr("rx").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            super::parse_br("bx").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("adds", "r1 = 100000, r2").unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            encode("mov", "r1 = 5000000000").unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(nibble(16), '?');

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::InvalidOperand, "malformed operand"),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::ImmediateOutOfRange, "immediate out of range"),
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
                stratum_asm::Error::Malformed("operand"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::InvalidOperand,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}
