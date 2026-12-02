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

/// A classification of an MN10200 GAS adapter failure.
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

/// An MN10200 GAS adapter failure.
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

/// Convenience result alias for fallible MN10200 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single MN10200 instruction or raw-data directive.
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`], [`ErrorKind::OperandCount`],
/// [`ErrorKind::UnsupportedForm`], or [`ErrorKind::Backend`] if parsing or encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    if mnem.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }
    if RAW_MNEMONICS.contains(&mnem.as_str()) {
        let operand_text = operands.trim();
        if operand_text.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return encode_raw(&mnem, parse_integer(operand_text)?);
    }

    let parts = split_top_level(operands)?;
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mn10200));
    let mut parsed = Vec::with_capacity(parts.len());
    for part in parts {
        parsed.push(parse_operand(&mut module, part)?);
    }
    let mnem_id = module.intern(&mnem)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = parsed;
    stratum_asm_mn10200::backend()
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
                let item = trimmed
                    .get(start..idx)
                    .ok_or(Error::new(ErrorKind::UnsupportedForm))?
                    .trim();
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
    let tail = trimmed
        .get(start..)
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?
        .trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    out.push(tail);
    Ok(out)
}

fn parse_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some(inner) = text.strip_prefix('(') {
        let inner = inner
            .strip_suffix(')')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return parse_memory_operand(module, inner);
    }
    if is_register_name(text) {
        return Ok(Operand::Register(make_reg(module, text)?));
    }
    let val = parse_integer(text)?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn parse_memory_operand(module: &mut AsmModule, inner: &str) -> Result<Operand> {
    let parts = split_top_level(inner)?;
    match parts.as_slice() {
        [single] => {
            if is_register_name(single) {
                Ok(Operand::Memory(MemoryOperand {
                    base: Some(make_reg(module, single)?),
                    index: None,
                    scale: 1,
                    displacement: None,
                }))
            } else {
                let addr = parse_integer(single)?;
                Ok(Operand::Memory(MemoryOperand {
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(addr)),
                }))
            }
        }
        [first, second] => {
            if !is_register_name(second) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let base = make_reg(module, second)?;
            if is_register_name(first) {
                Ok(Operand::Memory(MemoryOperand {
                    base: Some(base),
                    index: Some(make_reg(module, first)?),
                    scale: 1,
                    displacement: None,
                }))
            } else {
                let disp = parse_integer(first)?;
                Ok(Operand::Memory(MemoryOperand {
                    base: Some(base),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(disp)),
                }))
            }
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn make_reg(module: &mut AsmModule, text: &str) -> Result<Register> {
    let lower = text.trim().to_ascii_lowercase();
    Ok(Register {
        name: module.intern(&lower)?,
        class: None,
        index: None,
    })
}

fn is_register_name(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "d0" | "d1" | "d2" | "d3" | "a0" | "a1" | "a2" | "a3" | "mdr" | "psw"
    )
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
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |hex| (16, hex));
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
    use super::{Error, ErrorKind, encode, encode_raw, parse_integer};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_literal_data_directives() {
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".dc.b", "18"), Ok(vec![0x12]));
        assert_eq!(encode(".short", "0x1234"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".2byte", "0x1234"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".hword", "4660"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".dc", "0x1234"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".dc.w", "0x1234"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".word", "0x1234"), Ok(vec![0x34, 0x12]));
        assert_eq!(
            encode(".long", "0x12345678"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode(".int", "0x12345678"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode(".4byte", "305419896"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode(".dc.l", "0x12345678"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode(".quad", "0x1122334455667788"),
            Ok(vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        );
        assert_eq!(
            encode(".8byte", "1"),
            Ok(vec![0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        );
    }

    #[test]
    fn encodes_memory_transfer_and_register_move_forms() {
        // Indirect (no displacement)
        assert_eq!(encode("mov", "d1, (a2)"), Ok(vec![0x09]));
        assert_eq!(encode("movb", "d2, (a1)"), Ok(vec![0x16]));
        assert_eq!(encode("mov", "(a3), d0"), Ok(vec![0x2C]));
        assert_eq!(encode("movbu", "(a0), d3"), Ok(vec![0x33]));
        assert_eq!(encode("mov", "a1, (a2)"), Ok(vec![0x59, 0x00]));
        assert_eq!(encode("mov", "(a2), a1"), Ok(vec![0x79, 0x00]));
        assert_eq!(encode("movb", "(a1), d2"), Ok(vec![0xF5, 0x26, 0x00]));
        assert_eq!(encode("movx", "d1, (a0)"), Ok(vec![0xF5, 0x51, 0x00]));
        assert_eq!(encode("movx", "(a3), d2"), Ok(vec![0xF5, 0x7E, 0x00]));

        // 8-bit, 16-bit, and 24-bit displacement
        assert_eq!(encode("mov", "d0, (0, a0)"), Ok(vec![0x40, 0x00]));
        assert_eq!(encode("mov", "d1, (-16, a2)"), Ok(vec![0x49, 0xF0]));
        assert_eq!(encode("mov", "a2, (127, a3)"), Ok(vec![0x5E, 0x7F]));
        assert_eq!(encode("mov", "(-128, a1), d3"), Ok(vec![0x67, 0x80]));
        assert_eq!(encode("mov", "(4, a0), a1"), Ok(vec![0x71, 0x04]));
        assert_eq!(encode("movb", "d1, (8, a2)"), Ok(vec![0xF5, 0x19, 0x08]));
        assert_eq!(encode("movb", "(-8, a1), d0"), Ok(vec![0xF5, 0x24, 0xF8]));
        assert_eq!(encode("movbu", "(12, a3), d2"), Ok(vec![0xF5, 0x3E, 0x0C]));
        assert_eq!(encode("movx", "d3, (16, a0)"), Ok(vec![0xF5, 0x53, 0x10]));
        assert_eq!(encode("movx", "(-4, a2), d1"), Ok(vec![0xF5, 0x79, 0xFC]));

        assert_eq!(
            encode("mov", "d1, (0x1234, a2)"),
            Ok(vec![0xF7, 0x89, 0x34, 0x12])
        );
        assert_eq!(
            encode("movb", "d2, (-200, a1)"),
            Ok(vec![0xF7, 0x96, 0x38, 0xFF])
        );
        assert_eq!(
            encode("mov", "a0, (0x0100, a3)"),
            Ok(vec![0xF7, 0xAC, 0x00, 0x01])
        );
        assert_eq!(
            encode("mov", "(0x0200, a1), a2"),
            Ok(vec![0xF7, 0xB6, 0x00, 0x02])
        );
        assert_eq!(
            encode("mov", "(0x0300, a2), d3"),
            Ok(vec![0xF7, 0xCB, 0x00, 0x03])
        );
        assert_eq!(
            encode("movb", "(0x0400, a0), d1"),
            Ok(vec![0xF7, 0xD1, 0x00, 0x04])
        );
        assert_eq!(
            encode("movbu", "(0x0500, a1), d2"),
            Ok(vec![0xF7, 0x56, 0x00, 0x05])
        );
        assert_eq!(
            encode("movx", "d0, (0x0600, a2)"),
            Ok(vec![0xF7, 0x68, 0x00, 0x06])
        );
        assert_eq!(
            encode("movx", "(0x0700, a3), d1"),
            Ok(vec![0xF7, 0x7D, 0x00, 0x07])
        );

        assert_eq!(
            encode("mov", "d1, (0x12345, a2)"),
            Ok(vec![0xF4, 0x09, 0x45, 0x23, 0x01])
        );
        assert_eq!(
            encode("mov", "(0x23456, a1), a3"),
            Ok(vec![0xF4, 0xF7, 0x56, 0x34, 0x02])
        );
    }

    #[test]
    fn encodes_indexed_absolute_and_register_move_forms() {
        // Indexed (di, am)
        assert_eq!(encode("mov", "(d1, a2), a3"), Ok(vec![0xF1, 0x1B]));
        assert_eq!(encode("mov", "(d2, a1), d0"), Ok(vec![0xF1, 0x64]));
        assert_eq!(encode("mov", "a1, (d3, a0)"), Ok(vec![0xF1, 0xB1]));
        assert_eq!(encode("mov", "d2, (d0, a3)"), Ok(vec![0xF1, 0xCE]));
        assert_eq!(encode("movb", "(d1, a0), d2"), Ok(vec![0xF0, 0x52]));
        assert_eq!(encode("movbu", "(d2, a3), d1"), Ok(vec![0xF0, 0xAD]));
        assert_eq!(encode("movb", "d3, (d1, a2)"), Ok(vec![0xF0, 0xDB]));

        // Absolute 16-bit and 24-bit
        assert_eq!(encode("mov", "d1, (0x1234)"), Ok(vec![0xC1, 0x34, 0x12]));
        assert_eq!(encode("movb", "d2, (0x2345)"), Ok(vec![0xC6, 0x45, 0x23]));
        assert_eq!(encode("mov", "(0x3456), d3"), Ok(vec![0xCB, 0x56, 0x34]));
        assert_eq!(encode("movbu", "(0x4567), d0"), Ok(vec![0xCC, 0x67, 0x45]));
        assert_eq!(
            encode("mov", "a1, (0x5678)"),
            Ok(vec![0xF7, 0x21, 0x78, 0x56])
        );
        assert_eq!(
            encode("mov", "(0x6789), a2"),
            Ok(vec![0xF7, 0x32, 0x89, 0x67])
        );
        assert_eq!(
            encode("movb", "(0x0100), d1"),
            Ok(vec![0xF4, 0xC5, 0x00, 0x01, 0x00])
        );
        assert_eq!(
            encode("mov", "d0, (0x123456)"),
            Ok(vec![0xF4, 0x40, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode("mov", "(0x234567), a3"),
            Ok(vec![0xF4, 0xD3, 0x67, 0x45, 0x23])
        );

        // Register moves & immediates
        assert_eq!(encode("mov", "d1, d2"), Ok(vec![0x86]));
        assert_eq!(encode("mov", "8, d1"), Ok(vec![0x85, 0x08]));
        assert_eq!(encode("mov", "#-128, d3"), Ok(vec![0x8F, 0x80]));
        assert_eq!(encode("mov", "0x1234, d2"), Ok(vec![0xFA, 0x34, 0x12]));
        assert_eq!(
            encode("mov", "0x123456, d0"),
            Ok(vec![0xF4, 0x70, 0x56, 0x34, 0x12])
        );
        assert_eq!(encode("mov", "0x1234, a1"), Ok(vec![0xDD, 0x34, 0x12]));
        assert_eq!(
            encode("mov", "-1, a1"),
            Ok(vec![0xF4, 0x75, 0xFF, 0xFF, 0xFF])
        );
        assert_eq!(encode("mov", "d1, a2"), Ok(vec![0xF2, 0x36]));
        assert_eq!(encode("mov", "a1, a2"), Ok(vec![0xF2, 0x76]));
        assert_eq!(encode("mov", "a1, d2"), Ok(vec![0xF2, 0xF6]));
        assert_eq!(encode("mov", "d2, mdr"), Ok(vec![0xF3, 0xC8]));
        assert_eq!(encode("mov", "d3, psw"), Ok(vec![0xF3, 0xDC]));
        assert_eq!(encode("mov", "mdr, d1"), Ok(vec![0xF3, 0xE1]));
        assert_eq!(encode("mov", "psw, d0"), Ok(vec![0xF3, 0xF0]));
    }

    #[test]
    fn encodes_alu_logic_shifts_bits_branches_and_control() {
        // Case-insensitive mnemonics & registers
        assert_eq!(encode("ADD", "D1, D2"), Ok(vec![0x96]));
        assert_eq!(encode("sub", "d2, d3"), Ok(vec![0xAB]));
        assert_eq!(encode("add", "d0, a1"), Ok(vec![0xF2, 0x01]));
        assert_eq!(encode("sub", "a2, a3"), Ok(vec![0xF2, 0x5B]));
        assert_eq!(encode("cmp", "a1, d0"), Ok(vec![0xF2, 0xE4]));
        assert_eq!(encode("addc", "d1, d2"), Ok(vec![0xF2, 0x86]));
        assert_eq!(encode("subc", "d3, d0"), Ok(vec![0xF2, 0x9C]));
        assert_eq!(encode("add", "10, a1"), Ok(vec![0xD1, 0x0A]));
        assert_eq!(encode("add", "-10, d2"), Ok(vec![0xD6, 0xF6]));
        assert_eq!(encode("cmp", "5, d3"), Ok(vec![0xDB, 0x05]));
        assert_eq!(encode("cmp", "0x2000, a0"), Ok(vec![0xEC, 0x00, 0x20]));
        assert_eq!(
            encode("add", "0x0200, a1"),
            Ok(vec![0xF7, 0x09, 0x00, 0x02])
        );
        assert_eq!(
            encode("sub", "0x0100, a2"),
            Ok(vec![0xF7, 0x0E, 0x00, 0x01])
        );
        assert_eq!(
            encode("sub", "-1, d0"),
            Ok(vec![0xF4, 0x68, 0xFF, 0xFF, 0xFF])
        );
        assert_eq!(encode("addnf", "-4, a3"), Ok(vec![0xF5, 0x0F, 0xFC]));

        // Logic, shifts, multiply/divide, extensions, bit ops
        assert_eq!(encode("and", "d0, d1"), Ok(vec![0xF3, 0x01]));
        assert_eq!(encode("or", "d1, d2"), Ok(vec![0xF3, 0x16]));
        assert_eq!(encode("xor", "d2, d3"), Ok(vec![0xF3, 0x2B]));
        assert_eq!(encode("and", "0x55, d1"), Ok(vec![0xF5, 0x01, 0x55]));
        assert_eq!(
            encode("and", "0x1234, d1"),
            Ok(vec![0xF7, 0x01, 0x34, 0x12])
        );
        assert_eq!(encode("btst", "0x80, d2"), Ok(vec![0xF5, 0x06, 0x80]));
        assert_eq!(encode("or", "0x0F, d3"), Ok(vec![0xF5, 0x0B, 0x0F]));
        assert_eq!(
            encode("xor", "0x00FF, d0"),
            Ok(vec![0xF7, 0x4C, 0xFF, 0x00])
        );
        assert_eq!(
            encode("and", "0xFF00, psw"),
            Ok(vec![0xF7, 0x10, 0x00, 0xFF])
        );
        assert_eq!(
            encode("or", "0x0010, psw"),
            Ok(vec![0xF7, 0x14, 0x10, 0x00])
        );
        assert_eq!(encode("rol", "d0"), Ok(vec![0xF3, 0x30]));
        assert_eq!(encode("ror", "d1"), Ok(vec![0xF3, 0x35]));
        assert_eq!(encode("asr", "d2"), Ok(vec![0xF3, 0x3A]));
        assert_eq!(encode("lsr", "d3"), Ok(vec![0xF3, 0x3F]));
        assert_eq!(encode("mul", "d1, d2"), Ok(vec![0xF3, 0x46]));
        assert_eq!(encode("mulu", "d2, d3"), Ok(vec![0xF3, 0x5B]));
        assert_eq!(encode("divu", "d3, d0"), Ok(vec![0xF3, 0x6C]));
        assert_eq!(encode("cmp", "d0, d1"), Ok(vec![0xF3, 0x91]));
        assert_eq!(encode("ext", "d2"), Ok(vec![0xF3, 0xC9]));
        assert_eq!(encode("not", "d3"), Ok(vec![0xF3, 0xE7]));
        assert_eq!(encode("extx", "d0"), Ok(vec![0xB0]));
        assert_eq!(encode("extxu", "d1"), Ok(vec![0xB5]));
        assert_eq!(encode("extxb", "d2"), Ok(vec![0xBA]));
        assert_eq!(encode("extxbu", "d3"), Ok(vec![0xBF]));
        assert_eq!(encode("bset", "d1, (a2)"), Ok(vec![0xF0, 0x29]));
        assert_eq!(encode("bclr", "d2, (a3)"), Ok(vec![0xF0, 0x3E]));

        // Branches, jumps, calls, control
        assert_eq!(encode("blt", "-2"), Ok(vec![0xE0, 0xFE]));
        assert_eq!(encode("beq", "10"), Ok(vec![0xE8, 0x0A]));
        assert_eq!(encode("bra", "0"), Ok(vec![0xEA, 0x00]));
        assert_eq!(encode("bltx", "-4"), Ok(vec![0xF5, 0xE0, 0xFC]));
        assert_eq!(encode("bns", "12"), Ok(vec![0xF5, 0xFF, 0x0C]));
        assert_eq!(encode("jmp", "(a2)"), Ok(vec![0xF0, 0x08]));
        assert_eq!(encode("jsr", "(a3)"), Ok(vec![0xF0, 0x0D]));
        assert_eq!(encode("jmp", "100"), Ok(vec![0xFC, 0x64, 0x00]));
        assert_eq!(encode("jsr", "-100"), Ok(vec![0xFD, 0x9C, 0xFF]));
        assert_eq!(
            encode("jmp", "131071"),
            Ok(vec![0xF4, 0xE0, 0xFF, 0xFF, 0x01])
        );
        assert_eq!(
            encode("jsr", "0x10000"),
            Ok(vec![0xF4, 0xE1, 0x00, 0x00, 0x01])
        );
        assert_eq!(encode("nop", ""), Ok(vec![0xF6]));
        assert_eq!(encode("rti", ""), Ok(vec![0xEB]));
        assert_eq!(encode("rts", ""), Ok(vec![0xFE]));
        assert_eq!(encode("break", ""), Ok(vec![0xFF]));
        assert_eq!(encode("syscall", ""), Ok(vec![0xF0, 0x10]));
    }

    #[test]
    fn covers_integer_parser_and_error_contracts() {
        assert_eq!(parse_integer(" #+0X2a ").unwrap(), 42);
        assert_eq!(parse_integer("-42").unwrap(), -42);
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("--170141183460469231731687303715884105728").is_err());

        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("unknown", "", ErrorKind::UnknownMnemonic),
            (".byte", "", ErrorKind::OperandCount),
            (".byte", "256", ErrorKind::Backend),
            ("nop", "d0", ErrorKind::OperandCount),
            ("add", "d0", ErrorKind::OperandCount),
            ("add", ", d0", ErrorKind::OperandCount),
            ("add", "d0, ", ErrorKind::OperandCount),
            ("add", "d0), d1", ErrorKind::UnsupportedForm),
            ("add", "(d0, d1", ErrorKind::UnsupportedForm),
            ("mov", "(a0, d0", ErrorKind::UnsupportedForm),
            ("mov", "(a0)extra, d0", ErrorKind::UnsupportedForm),
            ("mov", "(), d0", ErrorKind::UnsupportedForm),
            ("mov", "(1, 2), d0", ErrorKind::UnsupportedForm),
            ("mov", "(1, a0, a1), d0", ErrorKind::UnsupportedForm),
            ("mov", "d0, d0", ErrorKind::UnsupportedForm),
            ("bra", "200", ErrorKind::Backend),
        ] {
            assert_eq!(
                encode(mnem, ops).unwrap_err().kind(),
                expected,
                "{mnem} {ops}"
            );
        }

        assert_eq!(
            encode_raw("unknown", 0).unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_error_contract();
    }

    fn assert_error_contract() {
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
