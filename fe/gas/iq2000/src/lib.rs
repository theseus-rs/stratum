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
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const RAW_MNEMONICS: &[&str] = &[".byte", ".short", ".word", ".long", ".int"];
const MEM_MNEMONICS: &[&str] = &[
    "lb", "lh", "lw", "lbu", "lhu", "sb", "sh", "sw", "ldw", "sdw",
];
const BBI_MNEMONICS: &[&str] = &["bbi", "bbin"];
const PC_REL_BRANCHES: &[&str] = &[
    "beq", "bne", "beql", "bnel", "bmb0", "bmb1", "bmb2", "bmb3", "bmb", "bbv", "bbvn", "bbi",
    "bbin", "bltz", "bgez", "bltzl", "bgezl", "bctxt", "bltzal", "bgezal", "bltzall", "bgezall",
    "blez", "bgtz", "blezl", "bgtzl", "bc0f", "bc0t", "bc0fl", "bc0tl", "bc3f", "bc3t", "bc3fl",
    "bc3tl",
];

/// A classification of an IQ2000 GAS adapter failure.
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

/// An IQ2000 GAS adapter failure.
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

/// Convenience result alias for fallible IQ2000 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes an IQ2000 machine instruction or literal data directive.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid, or an
/// immediate or register operand is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    if RAW_MNEMONICS.contains(&mnemonic.as_str()) {
        return encode_raw(&mnemonic, operands);
    }

    let mut module = AsmModule::from_target_spec(TargetSpec::iq2000());
    let parsed = parse_operands(&mut module, &mnemonic, operands)?;
    let sym = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(0, sym);
    instruction.operands = parsed;
    Ok(stratum_asm_iq2000::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<Operand>> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parts = split_operands(trimmed)?;
    let is_mem = MEM_MNEMONICS.contains(&mnemonic);
    let is_bbi = BBI_MNEMONICS.contains(&mnemonic);
    let is_branch = PC_REL_BRANCHES.contains(&mnemonic);
    let last_idx = parts.len() - 1;
    let mut out = Vec::new();
    for (idx, part) in parts.iter().enumerate() {
        let token = *part;
        if is_bbi && idx == 0 {
            let (reg, bit) = parse_reg_bit(module, token)?;
            out.push(Operand::Register(reg));
            out.push(Operand::Immediate(Expr::Integer(bit)));
        } else if is_mem && idx == 1 {
            out.push(Operand::Memory(parse_memory(module, token)?));
        } else if is_branch && idx == last_idx {
            out.push(parse_branch_operand(module, token)?);
        } else if let Some(reg) = parse_register(module, token)? {
            out.push(Operand::Register(reg));
        } else {
            let value = parse_imm_or_reloc(token)?;
            out.push(Operand::Immediate(Expr::Integer(value)));
        }
    }
    Ok(out)
}

fn split_operands(operands: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (idx, ch) in operands.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let piece = operands.get(start..idx).map_or_default(str::trim);
                if piece.is_empty() {
                    return Err(Error::new(ErrorKind::OperandCount));
                }
                parts.push(piece);
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = operands.get(start..).map_or_default(str::trim);
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    parts.push(tail);
    Ok(parts)
}

fn parse_register(module: &mut AsmModule, token: &str) -> Result<Option<Register>> {
    let digits = token
        .strip_prefix('%')
        .or_else(|| token.strip_prefix('r'))
        .or_else(|| token.strip_prefix('R'));
    let Some(digits) = digits else {
        return Ok(None);
    };
    let Ok(idx) = digits.parse::<u16>() else {
        return Ok(None);
    };
    if idx >= 32 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let lower = token.to_ascii_lowercase();
    Ok(Some(Register {
        name: module.intern(&lower)?,
        class: Some(module.intern("gpr")?),
        index: Some(idx),
    }))
}

fn parse_reg_bit(module: &mut AsmModule, token: &str) -> Result<(Register, i128)> {
    let (reg_part, rest) = token
        .split_once('(')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let bit_part = rest
        .strip_suffix(')')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let reg =
        parse_register(module, reg_part.trim())?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let bit = parse_bare_integer(bit_part.trim())?;
    Ok((reg, bit))
}

fn parse_memory(module: &mut AsmModule, token: &str) -> Result<MemoryOperand> {
    let (offset_part, rest) = token
        .split_once('(')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let base_part = rest
        .strip_suffix(')')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let base =
        parse_register(module, base_part.trim())?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let disp = if offset_part.trim().is_empty() {
        0
    } else {
        parse_imm_or_reloc(offset_part.trim())?
    };
    Ok(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(disp)),
    })
}

fn is_symbol_name(token: &str) -> bool {
    let [first, rest @ ..] = token.as_bytes() else {
        return false;
    };
    (first.is_ascii_alphabetic() || matches!(first, b'_' | b'.' | b'$'))
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
}

fn parse_branch_operand(module: &mut AsmModule, token: &str) -> Result<Operand> {
    if token == "." {
        return Ok(Operand::Expression(Expr::Integer(-4)));
    }
    if let Some(rest) = token.strip_prefix('.') {
        let rest_trim = rest.trim();
        if rest_trim.starts_with('+') || rest_trim.starts_with('-') {
            let dot_offset = parse_bare_integer(rest_trim)?;
            return Ok(Operand::Expression(Expr::Integer(dot_offset - 4)));
        }
    }
    if let Ok(disp) = parse_bare_integer(token) {
        return Ok(Operand::Expression(Expr::Integer(disp)));
    }
    if is_symbol_name(token) {
        return Ok(Operand::Expression(Expr::Symbol(module.intern(token)?)));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn parse_imm_or_reloc(token: &str) -> Result<i128> {
    let lower = token.to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix("%hi(").and_then(|s| s.strip_suffix(')')) {
        let value = parse_bare_integer(inner.trim())?;
        return Ok((value >> 16) & 0xFFFF);
    }
    if let Some(inner) = lower.strip_prefix("%lo(").and_then(|s| s.strip_suffix(')')) {
        let value = parse_bare_integer(inner.trim())?;
        return Ok(value & 0xFFFF);
    }
    parse_bare_integer(token)
}

fn encode_raw(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let operand = single_operand(operands)?;
    let value = parse_integer(operand)?;
    match mnemonic {
        ".byte" => {
            let byte = u8::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok([byte].to_vec())
        }
        ".short" => {
            let word = u16::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok(word.to_be_bytes().to_vec())
        }
        ".word" | ".long" | ".int" => {
            let word = u32::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok(word.to_be_bytes().to_vec())
        }
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn single_operand(operands: &str) -> Result<&str> {
    let mut operands = operands.split(',').map(str::trim);
    let operand = operands.next().unwrap_or_default();
    if operand.is_empty() || operands.next().is_some() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    Ok(operand)
}

fn parse_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    parse_bare_integer(stripped)
}

fn parse_bare_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |digits| (16, digits));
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
    use super::{Error, ErrorKind, encode, encode_raw, is_symbol_name, parse_integer};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn serializes_literal_data_directives() {
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".short", "0x2A4C"), Ok(vec![0x2A, 0x4C]));
        assert_eq!(encode(".word", "0x2A4C"), Ok(vec![0x00, 0x00, 0x2A, 0x4C]));
        assert_eq!(
            encode(".long", "0x2A4C6E80"),
            Ok(vec![0x2A, 0x4C, 0x6E, 0x80])
        );
    }

    #[test]
    fn encodes_alu_shifts_ram_memory_branches_and_coprocessor() {
        assert_eq!(
            encode("nop", ""),
            Ok(0x0000_0000_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("add", "%3,%1,%2"),
            Ok(0x0022_1820_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("sll", "r4,r5,3"),
            Ok(0x0005_20C0_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("ram", "%1,%2,3,4,5"),
            Ok(
                (0x9C00_0000_u32 | (5 << 21) | (2 << 16) | (1 << 11) | (3 << 6) | 4)
                    .to_be_bytes()
                    .to_vec()
            )
        );
        assert_eq!(
            encode("move", "%2,%3"),
            Ok(0x0003_1025_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("lui", "%4,%hi(0x2A4C6E80)"),
            Ok(0x3C04_2A4C_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("ori", "%4,%4,%lo(0x2A4C6E80)"),
            Ok(0x3484_6E80_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("lw", "%1,16(%2)"),
            Ok(0x8C41_0010_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("sw", "%1,(%2)"),
            Ok(0xAC41_0000_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("ldw", "%2,-8(%3)"),
            Ok(0xC062_FFF8_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("beq", "%1,%2,."),
            Ok(0x1022_FFFF_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("bne", "%1,%2,.+12"),
            Ok(0x1422_0002_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("bbi", "%3(7),16"),
            Ok(0x7067_0004_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("j", "0x40"),
            Ok(0x0800_0010_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("mfc0", "%1,%2"),
            Ok(0x4001_1000_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("wb", "%1,%2"),
            Ok(0x4C22_0800_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("wbr1", "%3,100,25"),
            Ok((0x4E00_0000_u32 | (3 << 16) | (25 << 9) | 0x64)
                .to_be_bytes()
                .to_vec())
        );
    }

    #[test]
    fn encodes_all_34_branches_with_symbolic_and_numeric_targets() {
        assert!(!is_symbol_name(""));
        let cases: &[(&str, &str, [u8; 4])] = &[
            ("bbi", "%1(3), stratum_target", [0x70, 0x23, 0x00, 0x00]),
            ("bbin", "%1(3), stratum_target", [0x78, 0x23, 0x00, 0x00]),
            ("bbv", "%1, %2, stratum_target", [0x74, 0x22, 0x00, 0x00]),
            ("bbvn", "%1, %2, stratum_target", [0x7C, 0x22, 0x00, 0x00]),
            ("beq", "%1, %2, stratum_target", [0x10, 0x22, 0x00, 0x00]),
            ("beql", "%1, %2, stratum_target", [0x50, 0x22, 0x00, 0x00]),
            ("bne", "%1, %2, stratum_target", [0x14, 0x22, 0x00, 0x00]),
            ("bnel", "%1, %2, stratum_target", [0x54, 0x22, 0x00, 0x00]),
            ("blez", "%1, stratum_target", [0x18, 0x20, 0x00, 0x00]),
            ("blezl", "%1, stratum_target", [0x58, 0x20, 0x00, 0x00]),
            ("bgtz", "%1, stratum_target", [0x1C, 0x20, 0x00, 0x00]),
            ("bgtzl", "%1, stratum_target", [0x5C, 0x20, 0x00, 0x00]),
            ("bltz", "%1, stratum_target", [0x04, 0x20, 0x00, 0x00]),
            ("bgez", "%1, stratum_target", [0x04, 0x21, 0x00, 0x00]),
            ("bltzl", "%1, stratum_target", [0x04, 0x22, 0x00, 0x00]),
            ("bgezl", "%1, stratum_target", [0x04, 0x23, 0x00, 0x00]),
            ("bltzal", "%1, stratum_target", [0x04, 0x30, 0x00, 0x00]),
            ("bgezal", "%1, stratum_target", [0x04, 0x31, 0x00, 0x00]),
            ("bltzall", "%1, stratum_target", [0x04, 0x32, 0x00, 0x00]),
            ("bgezall", "%1, stratum_target", [0x04, 0x33, 0x00, 0x00]),
            ("bctxt", "%1, stratum_target", [0x04, 0x26, 0x00, 0x00]),
            ("bmb", "%1, %2, stratum_target", [0xB4, 0x22, 0x00, 0x00]),
            ("bmb0", "%1, %2, stratum_target", [0x60, 0x22, 0x00, 0x00]),
            ("bmb1", "%1, %2, stratum_target", [0x64, 0x22, 0x00, 0x00]),
            ("bmb2", "%1, %2, stratum_target", [0x68, 0x22, 0x00, 0x00]),
            ("bmb3", "%1, %2, stratum_target", [0x6C, 0x22, 0x00, 0x00]),
            ("bc0f", "stratum_target", [0x41, 0x00, 0x00, 0x00]),
            ("bc0t", "stratum_target", [0x41, 0x01, 0x00, 0x00]),
            ("bc0fl", "stratum_target", [0x41, 0x02, 0x00, 0x00]),
            ("bc0tl", "stratum_target", [0x41, 0x03, 0x00, 0x00]),
            ("bc3f", "stratum_target", [0x4D, 0x00, 0x00, 0x00]),
            ("bc3t", "stratum_target", [0x4D, 0x01, 0x00, 0x00]),
            ("bc3fl", "stratum_target", [0x4D, 0x02, 0x00, 0x00]),
            ("bc3tl", "stratum_target", [0x4D, 0x03, 0x00, 0x00]),
        ];
        assert_eq!(cases.len(), 34);
        for &(mnem, ops, expected) in cases {
            assert_eq!(encode(mnem, ops), Ok(expected.to_vec()), "{mnem} {ops}");
        }
        // Local dot-prefixed label and numeric constant targets
        assert_eq!(
            encode("beq", "%1, %2, .Ltarget"),
            Ok(vec![0x10, 0x22, 0x00, 0x00])
        );
        assert_eq!(
            encode("beq", "%1, %2, .-4"),
            Ok(vec![0x10, 0x22, 0xFF, 0xFE])
        );
        assert_eq!(encode("beq", "%1, %2, 0"), Ok(vec![0x10, 0x22, 0x00, 0x00]));
        assert_eq!(encode("beq", "%1, %2, 4"), Ok(vec![0x10, 0x22, 0x00, 0x01]));
        assert_eq!(encode("beq", "%1, %2, 8"), Ok(vec![0x10, 0x22, 0x00, 0x02]));
        assert_eq!(
            encode("beq", "%1, %2, -4"),
            Ok(vec![0x10, 0x22, 0xFF, 0xFF])
        );
        assert_eq!(
            encode("beq", "%1, %2, 0x100"),
            Ok(vec![0x10, 0x22, 0x00, 0x40])
        );
        assert_eq!(encode("bgez", "%1, 4"), Ok(vec![0x04, 0x21, 0x00, 0x01]));
        assert_eq!(encode("bc0f", "8"), Ok(vec![0x41, 0x00, 0x00, 0x02]));
        assert_eq!(
            encode("beq", "%1, %2, 1bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn rejects_invalid_mnemonics_registers_and_syntax() {
        assert_eq!(
            encode("unknown", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("add", "%32,%0,%0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add", "%sp,%0,%0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldw", "%1,0(%2)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add", "%1,,%2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("add", "%1,%2,").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("bbi", "%1,0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("lw", "%1,bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("lw", "%1,(%2,0)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn covers_literal_and_error_boundaries() {
        assert_eq!(
            encode(".byte", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode(".short", "65536").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(parse_integer(" #+0X2a ").unwrap(), 42);
        assert_eq!(parse_integer("-42").unwrap(), -42);
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("--170141183460469231731687303715884105728").is_err());
        assert_eq!(
            encode(".byte", "1,2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        for operands in [",1", "1,", "1,,2", ","] {
            assert_eq!(
                encode(".byte", operands).unwrap_err().kind(),
                ErrorKind::OperandCount,
                "{operands}"
            );
        }
        for (mnemonic, value) in [
            (".byte", "256"),
            (".short", "65536"),
            (".long", "4294967296"),
        ] {
            assert_eq!(
                encode(mnemonic, value).unwrap_err().kind(),
                ErrorKind::UnsupportedForm
            );
        }
        assert_eq!(
            encode_raw("unknown", "0").unwrap_err().kind(),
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
