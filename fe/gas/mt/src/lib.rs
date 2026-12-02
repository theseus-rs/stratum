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
use stratum_asm::{AsmModule, Expr, Instruction, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const RAW_MNEMONICS: &[&str] = &[
    ".byte", ".dc.b", ".short", ".2byte", ".hword", ".dc", ".dc.w", ".word", ".long", ".int",
    ".4byte", ".dc.l", ".quad", ".8byte",
];

/// A classification of a Morpho MT GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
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

/// A Morpho MT GAS adapter failure.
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

/// Convenience result alias for fallible MT GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a Morpho MT instruction or raw-data directive.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid, or an
/// immediate or register operand is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let raw_mnemonic = mnemonic.trim().to_ascii_lowercase();
    if RAW_MNEMONICS.contains(&raw_mnemonic.as_str()) {
        let operand_text = operands.trim();
        if operand_text.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return encode_raw(&raw_mnemonic, parse_raw_integer(operand_text)?);
    }

    let mut module = AsmModule::from_target_spec(TargetSpec::mt());
    let target_index = branch_target_index(&raw_mnemonic);
    let parsed = parse_operands(&mut module, operands, target_index)?;
    let sym = module.intern(&raw_mnemonic)?;
    let mut instruction = Instruction::new(0, sym);
    instruction.operands = parsed;
    Ok(stratum_asm_mt::backend().encode_instruction(&module, &instruction)?)
}

fn branch_target_index(mnemonic: &str) -> Option<usize> {
    match mnemonic {
        "jmp" => Some(0),
        "dbnz" | "loop" | "loopi" => Some(1),
        "brlt" | "brle" | "breq" | "brne" => Some(2),
        _ => None,
    }
}

fn parse_operands(
    module: &mut AsmModule,
    operands: &str,
    target_index: Option<usize>,
) -> Result<Vec<Operand>> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for (idx, part) in trimmed.split(',').enumerate() {
        let token = part.trim();
        if token.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        if target_index == Some(idx) {
            if token.starts_with('#') {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let value = parse_integer_expr(token)?;
            out.push(Operand::Expression(Expr::Integer(value)));
        } else if let Some(imm_text) = token.strip_prefix('#') {
            let value = parse_imm_or_reloc(imm_text.trim())?;
            out.push(Operand::Immediate(Expr::Integer(value)));
        } else if let Some(reg_idx) = parse_register(token) {
            let lower = token.to_ascii_lowercase();
            out.push(Operand::Register(Register {
                name: module.intern(&lower)?,
                class: Some(module.intern("gpr")?),
                index: Some(reg_idx),
            }));
        } else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
    }
    Ok(out)
}

fn parse_register(token: &str) -> Option<u16> {
    if token.eq_ignore_ascii_case("fp") {
        return Some(12);
    }
    if token.eq_ignore_ascii_case("sp") {
        return Some(13);
    }
    if token.eq_ignore_ascii_case("ra") {
        return Some(14);
    }
    if token.eq_ignore_ascii_case("ira") {
        return Some(15);
    }
    let digits = token
        .strip_prefix('r')
        .or_else(|| token.strip_prefix('R'))?;
    let idx: u16 = digits.parse().ok()?;
    (idx < 16).then_some(idx)
}

fn parse_imm_or_reloc(text: &str) -> Result<i128> {
    let lower = text.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("%hi16(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let value = parse_integer_expr(inner.trim())?;
        return Ok((value >> 16) & 0xFFFF);
    }
    if let Some(inner) = lower
        .strip_prefix("%lo16(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let value = parse_integer_expr(inner.trim())?;
        return Ok(value & 0xFFFF);
    }
    parse_integer_expr(text)
}

fn encode_raw(mnemonic: &str, value: i128) -> Result<Vec<u8>> {
    let out_of_range = |_| Error::new(ErrorKind::Backend);
    match mnemonic {
        ".byte" | ".dc.b" => Ok(u8::try_from(value)
            .map_err(out_of_range)?
            .to_be_bytes()
            .to_vec()),
        ".short" | ".2byte" | ".hword" | ".dc" | ".dc.w" => Ok(u16::try_from(value)
            .map_err(out_of_range)?
            .to_be_bytes()
            .to_vec()),
        ".word" | ".long" | ".int" | ".4byte" | ".dc.l" => Ok(u32::try_from(value)
            .map_err(out_of_range)?
            .to_be_bytes()
            .to_vec()),
        ".quad" | ".8byte" => Ok(u64::try_from(value)
            .map_err(out_of_range)?
            .to_be_bytes()
            .to_vec()),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn parse_raw_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    parse_integer_expr(stripped)
}

fn parse_integer_expr(text: &str) -> Result<i128> {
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
    use super::{Error, ErrorKind, encode, encode_raw, parse_raw_integer};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_literal_data_directives() {
        assert_eq!(encode(".dc.w", "0x1234"), Ok(vec![0x12, 0x34]));
        assert_eq!(encode(".word", "0x1234"), Ok(vec![0x00, 0x00, 0x12, 0x34]));
        assert_eq!(
            encode(".long", "0x12345678"),
            Ok(vec![0x12, 0x34, 0x56, 0x78])
        );
        assert_eq!(
            encode(".quad", "0x1122334455667788"),
            Ok(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        );
    }

    #[test]
    fn encodes_core_mrisc_and_coprocessor_instructions() {
        assert_eq!(
            encode("nop", ""),
            Ok(0x1200_0000_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("ADD", "R3,R1,R2"),
            Ok(0x0012_3000_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("mul", "ra,fp,sp"),
            Ok(0x08CD_E000_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("addi", "R1, R2, #-1"),
            Ok(0x0121_FFFF_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("ldui", "ira, #%hi16(0x12345678)"),
            Ok(0x1D0F_1234_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("ori", "r1, r1, #%lo16(0x12345678)"),
            Ok(0x1311_5678_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("ldw", "r4, r5, #16"),
            Ok(0x4154_0010_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("stw", "r4, r5, #-4"),
            Ok(0x4354_FFFC_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("breq", "r1, r2, 12"),
            Ok(0x3512_000C_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("jmp", "-8"),
            Ok(0x3700_FFF8_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("jal", "ra, r3"),
            Ok(0x3830_E000_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("dbnz", "r1, -4"),
            Ok(0x3D10_FFFC_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("loop", "r2, 16"),
            Ok(0x3E20_0004_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("loopi", "#10, 8"),
            Ok(0x3F00_0A02_u32.to_be_bytes().to_vec())
        );
        assert_eq!(
            encode("dfbc", "#1,#2,#-1,#3,#1,#0,#5"),
            Ok(
                (0x8000_0000_u32 | (1 << 23) | (2 << 20) | (0x3F << 14) | (3 << 8) | (1 << 7) | 5)
                    .to_be_bytes()
                    .to_vec()
            )
        );
        assert_eq!(
            encode("ldctxt", "r1,r2,#1,#3,#7"),
            Ok(0x8012_B007_u32.to_be_bytes().to_vec())
        );
    }

    #[test]
    fn rejects_invalid_syntax_and_unknown_mnemonics() {
        assert_eq!(
            encode("unknown", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        // Non-branch immediate without '#' must be rejected
        assert_eq!(
            encode("addi", "r1,r2,1").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        // Branch target with '#' must be rejected
        assert_eq!(
            encode("jmp", "#4").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        // Empty comma-separated operand
        assert_eq!(
            encode("add", "r1,,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        // Out of range register
        assert_eq!(
            encode("add", "r16,r0,r0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn raw_widths_integer_boundaries_and_errors_are_checked() {
        for (mnemonic, value, width) in [
            (".byte", "0x12", 1),
            (".dc.b", "18", 1),
            (".short", "0x1234", 2),
            (".hword", "4660", 2),
            (".long", "0x12345678", 4),
            (".4byte", "305419896", 4),
            (".quad", "1", 8),
            (".8byte", "1", 8),
        ] {
            assert_eq!(encode(mnemonic, value).unwrap().len(), width);
        }
        assert_eq!(parse_raw_integer(" #+0X2a ").unwrap(), 42);
        assert_eq!(parse_raw_integer("-42").unwrap(), -42);
        assert!(parse_raw_integer("invalid").is_err());
        assert!(parse_raw_integer("--170141183460469231731687303715884105728").is_err());
        assert_eq!(
            encode(".byte", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode(".byte", "256").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode_raw("unknown", 0).unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );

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
