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

const COND_MNEMONICS: &[&str] = &["jmpc", "callc", "jmpic"];

/// A classification of an FT32 GAS adapter failure.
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

/// An FT32 GAS adapter failure.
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
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("instruction") {
                    Self::new(ErrorKind::UnknownMnemonic)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible FT32 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single FT32 instruction or raw-word directive.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid, or an
/// immediate or register operand is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::ft32());
    let mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let is_cond = COND_MNEMONICS.contains(&mnemonic_text.as_str());
    let parsed = parse_operands(&mut module, operands, is_cond)?;
    let sym = module.intern(&mnemonic_text)?;
    let mut instruction = Instruction::new(0, sym);
    instruction.operands = parsed;
    Ok(stratum_asm_ft32::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(
    module: &mut AsmModule,
    operands: &str,
    first_is_cond: bool,
) -> Result<Vec<Operand>> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut result = Vec::new();
    for (idx, part) in trimmed.split(',').enumerate() {
        let token = part.trim();
        if token.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        if idx == 0 && first_is_cond {
            let cond = token.to_ascii_lowercase();
            result.push(Operand::ConditionCode(module.intern(&cond)?));
        } else if token.starts_with('$') {
            let reg_idx = parse_register(token).ok_or(Error::new(ErrorKind::InvalidOperand))?;
            result.push(Operand::Register(Register {
                name: module.intern(token)?,
                class: Some(module.intern("gpr")?),
                index: Some(reg_idx),
            }));
        } else {
            let value = parse_integer(token)?;
            result.push(Operand::Immediate(Expr::Integer(value)));
        }
    }
    Ok(result)
}

fn parse_register(token: &str) -> Option<u16> {
    match token {
        "$fp" => Some(29),
        "$cc" => Some(30),
        "$sp" => Some(31),
        _ => {
            let digits = token.strip_prefix("$r")?;
            let index: u16 = digits.parse().ok()?;
            (index < 32).then_some(index)
        }
    }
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
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_raw_word_directives_and_core_instructions() {
        assert_eq!(
            encode(".word", "0x12345678"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(encode(".inst", "1"), Ok(vec![1, 0, 0, 0]));
        assert_eq!(
            encode("nop", ""),
            Ok(0x4000_4000_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("return", ""),
            Ok(0xA000_0000_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("reti", ""),
            Ok(0xA400_0000_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("halt", ""),
            Ok(0x7800_0000_u32.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn encodes_alu_compare_extended_memory_and_control_flow() {
        // Primary ALU & move alias & register aliases ($fp, $cc, $sp)
        assert_eq!(
            encode("move", "$r0,$sp"),
            Ok((0x4400_4000_u32 | (31 << 15)).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("add", "$r1,$r2,$r4"),
            Ok((0x4400_0000_u32 | (1 << 20) | (2 << 15) | (4 << 4))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("sub.s", "$fp,$cc,-1"),
            Ok((0x4200_4002_u32 | (29 << 20) | (30 << 15) | (0x3FF << 4))
                .to_le_bytes()
                .to_vec())
        );
        // Compare
        assert_eq!(
            encode("cmp.b", "$r3,10"),
            Ok((0x59E0_4002_u32 | (3 << 15) | (10 << 4))
                .to_le_bytes()
                .to_vec())
        );
        // Extended
        assert_eq!(
            encode("mul", "$r1,$r2,$r3"),
            Ok((0xF400_0008_u32 | (1 << 20) | (2 << 15) | (3 << 4))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("strlen.b", "$r1,$r2"),
            Ok((0xF000_4006_u32 | (1 << 20) | (2 << 15))
                .to_le_bytes()
                .to_vec())
        );
        // Memory & LDK
        assert_eq!(
            encode("ldi.l", "$r1,$r2,-4"),
            Ok((0xAC00_0000_u32 | (1 << 20) | (2 << 15) | 0xFC)
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("sti.b", "$r2,8,$r3"),
            Ok((0xB000_0000_u32 | (2 << 20) | (3 << 15) | 8)
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("sta.l", "0x100,$r4"),
            Ok((0xBC00_0000_u32 | (4 << 20) | 0x100).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("lda.s", "$r5,0x200"),
            Ok((0xC200_0000_u32 | (5 << 20) | 0x200).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("lpm.l", "$r6,0x10"),
            Ok((0x6C00_0000_u32 | (6 << 20) | 4).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ldk", "$r7,-1"),
            Ok((0x6400_0000_u32 | (7 << 20) | 0xF_FFFF)
                .to_le_bytes()
                .to_vec())
        );
    }

    #[test]
    fn encodes_control_flow_and_stack_instructions() {
        assert_eq!(
            encode("jmp", "8"),
            Ok((0x0030_0002_u32).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("jmpc", "nz,8"),
            Ok((0x0020_0002_u32).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("callc", "gt,12"),
            Ok((0x0024_0000_u32 | (5 << 22) | (1 << 19) | 3)
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("jmpx", "3,$r28,1,16"),
            Ok(((3_u32 << 22) | (1 << 19) | 4).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("jmpi", "$r5"),
            Ok((0x0830_0000_u32 | (5 << 4)).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("jmpic", "c,$r6"),
            Ok((0x0820_0000_u32 | (1 << 22) | (1 << 19) | (6 << 4))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("jmpix", "2,$fp,0,$r7"),
            Ok((0x0800_0000_u32 | (2 << 22) | (1 << 20) | (7 << 4))
                .to_le_bytes()
                .to_vec())
        );
        // Stack / frame
        assert_eq!(
            encode("push", "$fp"),
            Ok((0x8400_0000_u32 | (29 << 15)).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("link", "$fp,32"),
            Ok((0x9400_0000_u32 | (29 << 20) | 32).to_le_bytes().to_vec())
        );
    }

    #[test]
    fn validates_errors_and_operand_boundaries() {
        assert_eq!(
            encode("unknown", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("add", "$r32,$r0,$r1").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("add", "$R0,$r1,$r2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode(".word", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode(".word", "0x1_0000_0000").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode(".word", "4294967296").unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            encode(".word", "1,2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        for operands in [",1", "1,", "1,,2", ","] {
            assert_eq!(
                encode(".word", operands).unwrap_err().kind(),
                ErrorKind::OperandCount
            );
        }
        assert_eq!(
            encode(".word", "-1").unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );
    }

    #[test]
    fn integer_syntax_and_error_contract_are_complete() {
        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0b101010", Ok(42)),
            ("0o52", Ok(42)),
            ("052", Ok(42)),
            ("0", Ok(0)),
        ] {
            assert_eq!(parse_integer(text), expected);
        }
        for text in [
            "",
            "+",
            "-",
            "++1",
            "0x+1",
            "0x80000000000000000000000000000000",
            "0xgg",
            "0b2",
            "0o8",
            "09",
            "bad",
        ] {
            assert_eq!(
                parse_integer(text).err().map(|error| error.kind()),
                Some(ErrorKind::InvalidOperand)
            );
        }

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
                stratum_asm::Error::Malformed("operand count"),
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
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("mode"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}
