#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of a BPF GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// A register reference named no known register.
    UnknownRegister,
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
            Self::UnknownRegister => "unknown register",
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

/// A BPF GAS adapter failure.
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
            stratum_asm::Error::Unsupported(_) => Self::new(ErrorKind::UnknownMnemonic),
            stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible BPF GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single BPF instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, or the requested operand combination is outside the covered seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
    let mnemonic = mnemonic.to_ascii_lowercase();
    let operands = parse_operands(&mut module, operands)?;
    let (mnemonic, operands) = normalize_instruction(&mnemonic, operands)?;
    let mnemonic = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_bpf::backend().encode_instruction(&module, &instruction)?)
}

fn normalize_instruction(mnemonic: &str, operands: Vec<Operand>) -> Result<(String, Vec<Operand>)> {
    if let Some(mapped) = gas_mnemonic_alias(mnemonic) {
        return Ok((mapped.to_string(), operands));
    }
    if matches!(mnemonic, "endle" | "endbe" | "bswap") {
        return normalize_sized_unary(mnemonic, &operands);
    }
    if matches!(mnemonic, "movs" | "movs32") {
        return normalize_movs(mnemonic, &operands);
    }
    Ok((mnemonic.to_string(), operands))
}

fn gas_mnemonic_alias(mnemonic: &str) -> Option<&'static str> {
    match mnemonic {
        "add" => Some("add64"),
        "sub" => Some("sub64"),
        "mul" => Some("mul64"),
        "div" => Some("div64"),
        "sdiv" => Some("sdiv64"),
        "or" => Some("or64"),
        "and" => Some("and64"),
        "lsh" => Some("lsh64"),
        "rsh" => Some("rsh64"),
        "mod" => Some("mod64"),
        "smod" => Some("smod64"),
        "xor" => Some("xor64"),
        "mov" => Some("mov64"),
        "arsh" => Some("arsh64"),
        "neg" => Some("neg64"),
        "jal" => Some("gotol"),
        "aadd" => Some("atomic_adddw"),
        "aadd32" => Some("atomic_addw"),
        "aand" => Some("atomic_anddw"),
        "aand32" => Some("atomic_andw"),
        "aor" => Some("atomic_ordw"),
        "aor32" => Some("atomic_orw"),
        "axor" => Some("atomic_xordw"),
        "axor32" => Some("atomic_xorw"),
        "afadd" => Some("atomic_fetch_adddw"),
        "afadd32" => Some("atomic_fetch_addw"),
        "afand" => Some("atomic_fetch_anddw"),
        "afand32" => Some("atomic_fetch_andw"),
        "afor" => Some("atomic_fetch_ordw"),
        "afor32" => Some("atomic_fetch_orw"),
        "afxor" => Some("atomic_fetch_xordw"),
        "afxor32" => Some("atomic_fetch_xorw"),
        "acmp" => Some("atomic_cmpxchgdw"),
        "acmp32" => Some("atomic_cmpxchgw"),
        "axchg" => Some("atomic_xchgdw"),
        "axchg32" => Some("atomic_xchgw"),
        _ => None,
    }
}

fn normalize_sized_unary(mnemonic: &str, operands: &[Operand]) -> Result<(String, Vec<Operand>)> {
    let [register, bits] = operands else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let bits = immediate_value(bits)?;
    let prefix = match mnemonic {
        "endle" => "le",
        "endbe" => "be",
        "bswap" => "bswap",
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    if !matches!(bits, 16 | 32 | 64) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok((format!("{prefix}{bits}"), vec![register.clone()]))
}

fn normalize_movs(mnemonic: &str, operands: &[Operand]) -> Result<(String, Vec<Operand>)> {
    let [dst, src, bits] = operands else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let bits = immediate_value(bits)?;
    let width = match mnemonic {
        "movs" => 64,
        "movs32" => 32,
        _ => return Err(Error::new(ErrorKind::UnknownMnemonic)),
    };
    if !matches!(bits, 8 | 16 | 32) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    if mnemonic == "movs32" && bits == 32 {
        let dst = register_number(dst)?;
        let src = register_number(src)?;
        let register_byte = dst | (src << 4);
        let raw = 0xbc_u64 | (u64::from(register_byte) << 8) | (32_u64 << 16);
        return Ok((
            "insn".to_string(),
            vec![Operand::Immediate(Expr::Integer(i128::from(raw)))],
        ));
    }
    Ok((
        format!("movsx{bits}_{width}"),
        vec![dst.clone(), src.clone()],
    ))
}

fn register_number(operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    register
        .index
        .and_then(|index| u8::try_from(index).ok())
        .filter(|index| *index <= 10)
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))
}

fn parse_operands(module: &mut AsmModule, operands: &str) -> Result<Vec<Operand>> {
    let operands = operands.trim();
    if operands.is_empty() {
        return Ok(Vec::new());
    }
    operands
        .split(',')
        .map(str::trim)
        .map(|operand| parse_operand(module, operand))
        .collect()
}

fn parse_operand(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    if operand.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    if operand.starts_with('[') {
        return parse_memory(module, operand);
    }
    if let Some((index, width)) = register_index(operand) {
        return register(module, operand, index, width).map(Operand::Register);
    }
    let value = parse_integer(operand)?;
    Ok(Operand::Immediate(Expr::Integer(value)))
}

fn parse_memory(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    let inner = operand
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?
        .trim();
    let (base, displacement) = split_memory(inner)?;
    let Some((index, width)) = register_index(base.trim()) else {
        return Err(Error::new(ErrorKind::UnknownRegister));
    };
    let base = register(module, base.trim(), index, width)?;
    let displacement = if let Some(displacement) = displacement {
        let value = parse_integer(displacement.trim())?;
        (value != 0).then_some(Expr::Integer(value))
    } else {
        None
    };
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement,
    }))
}

fn split_memory(inner: &str) -> Result<(&str, Option<&str>)> {
    if inner.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let split = inner
        .char_indices()
        .skip(1)
        .find(|(_, ch)| matches!(ch, '+' | '-'))
        .map(|(index, _)| index);
    let Some(split) = split else {
        return Ok((inner, None));
    };
    let (base, displacement) = inner.split_at(split);
    let displacement = displacement
        .strip_prefix('+')
        .unwrap_or(displacement)
        .trim();
    if base.trim().is_empty() || displacement.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    Ok((base, Some(displacement)))
}

fn register(
    module: &mut AsmModule,
    name: &str,
    index: u16,
    width: RegisterWidth,
) -> Result<Register> {
    let name = name.trim_start_matches('%').to_ascii_lowercase();
    let class = match width {
        RegisterWidth::Bits32 => "gpr32",
        RegisterWidth::Bits64 => "gpr64",
    };
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class)?),
        index: Some(index),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegisterWidth {
    Bits32,
    Bits64,
}

fn register_index(name: &str) -> Option<(u16, RegisterWidth)> {
    let lower = name.trim_start_matches('%').to_ascii_lowercase();
    if lower == "fp" {
        return Some((10, RegisterWidth::Bits64));
    }
    if let Some(raw) = lower.strip_prefix('r') {
        let value = raw.parse::<u16>().ok()?;
        return (value <= 10).then_some((value, RegisterWidth::Bits64));
    }
    if let Some(raw) = lower.strip_prefix('w') {
        let value = raw.parse::<u16>().ok()?;
        return (value <= 10).then_some((value, RegisterWidth::Bits32));
    }
    None
}

fn immediate_value(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) => Ok(*value),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn parse_integer(text: &str) -> Result<i128> {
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
    use super::*;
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
        encode(mnemonic, operands)
            .ok()
            .map_or_default(|bytes| hex(&bytes))
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands)
            .err()
            .map_or(ErrorKind::Backend, |error| error.kind())
    }

    #[test]
    fn alu_aliases_encode() {
        assert_eq!(enc("exit", ""), "9500000000000000");
        assert_eq!(enc("add", "%r2, 666"), "070200009a020000");
        assert_eq!(enc("sdiv", "%r2, 7"), "3702010007000000");
        assert_eq!(enc("add32", "%r5, %r6"), "0c65000000000000");
        assert_eq!(enc("neg", "%r2"), "8702000000000000");
    }

    #[test]
    fn sized_aliases_encode() {
        assert_eq!(enc("endle", "%r9,16"), "d409000010000000");
        assert_eq!(enc("endbe", "%r6,16"), "dc06000010000000");
        assert_eq!(enc("movs32", "%r1,%r2,8"), "bc21080000000000");
        assert_eq!(enc("movs32", "%r1,%r2,32"), "bc21200000000000");
        assert_eq!(enc("movs32", "%r10,%r0,32"), "bc0a200000000000");
        assert_eq!(enc("bswap", "%r3, 64"), "d703000040000000");
    }

    #[test]
    fn memory_and_atomic_forms_encode() {
        assert_eq!(enc("ldxsdw", "%r2, [%r1+0x7eef]"), "9912ef7e00000000");
        assert_eq!(enc("stdw", "[%r1-2], 0x11223344"), "7a01feff44332211");
        assert_eq!(enc("afadd", "[%r1+0x1eef], %r2"), "db21ef1e01000000");
        assert_eq!(enc("acmp32", "[%r2+4], %r3"), "c3320400f1000000");
    }

    #[test]
    fn wide_and_jump_forms_encode() {
        assert_eq!(
            enc("lddw", "%r5, 0x1122334455667788"),
            "18050000887766550000000044332211"
        );
        assert_eq!(enc("call", "-2"), "85000000feffffff");
        assert_eq!(enc("jal", "1"), "0600000001000000");
        assert_eq!(enc("jge32", "%r3,%r4,-1"), "3e43ffff00000000");
    }

    #[test]
    fn parse_and_backend_errors_are_classified() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("add", "%r2"), ErrorKind::OperandCount);
        assert_eq!(err("add", "%r11,1"), ErrorKind::InvalidOperand);
        assert_eq!(err("add", "%r1,not_int"), ErrorKind::InvalidOperand);
        assert_eq!(err("movs32", "1,%r2,32"), ErrorKind::InvalidOperand);
        assert_eq!(err("endle", "%r1,128"), ErrorKind::ImmediateOutOfRange);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table-driven proof covers the complete parser and error taxonomy"
    )]
    fn parser_normalization_and_error_contract_are_complete() {
        assert_eq!(nibble(16), '?');
        assert_eq!(gas_mnemonic_alias("unknown"), None);
        for alias in [
            "sub", "mul", "div", "or", "and", "lsh", "rsh", "mod", "smod", "xor", "mov", "arsh",
            "jal", "aadd", "aadd32", "aand", "aand32", "aor", "aor32", "axor", "axor32", "afadd",
            "afadd32", "afand", "afand32", "afor", "afor32", "afxor", "afxor32", "acmp", "acmp32",
            "axchg", "axchg32",
        ] {
            assert!(gas_mnemonic_alias(alias).is_some(), "{alias}");
        }

        let immediate = |value| Operand::Immediate(Expr::Integer(value));
        assert_eq!(
            normalize_sized_unary("endle", &[])
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            normalize_sized_unary("unknown", &[immediate(0), immediate(16)])
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert_eq!(
            normalize_movs("movs", &[]).err().map(|error| error.kind()),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            normalize_movs("unknown", &[immediate(0), immediate(0), immediate(8)])
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert_eq!(
            normalize_movs("movs", &[immediate(0), immediate(0), immediate(64)])
                .err()
                .map(|error| error.kind()),
            Some(ErrorKind::ImmediateOutOfRange)
        );
        assert!(immediate_value(&Operand::Opaque(stratum_asm::Symbol::default())).is_err());
        let invalid_register = Operand::Register(Register {
            name: stratum_asm::Symbol::default(),
            class: None,
            index: Some(11),
        });
        assert!(register_number(&invalid_register).is_err());

        let mut module = AsmModule::from_target_spec(TargetSpec::bpf());
        assert!(parse_operand(&mut module, "").is_err());
        for text in ["[", "[]", "[bad+1]", "[%r1+]", "[%r1+bad]"] {
            assert!(parse_memory(&mut module, text).is_err(), "{text}");
        }
        assert_eq!(split_memory("%r1").ok(), Some(("%r1", None)));
        assert!(split_memory(" +1").is_err());
        assert!(parse_memory(&mut module, "[%r1]").is_ok());
        assert!(matches!(
            parse_operand(&mut module, "%w1"),
            Ok(Operand::Register(_))
        ));
        let movs_operands = parse_operands(&mut module, "%r1,%r2,8").unwrap_or_default();
        assert_eq!(
            normalize_movs("movs", &movs_operands)
                .ok()
                .map(|(mnemonic, _)| mnemonic),
            Some(String::from("movsx8_64"))
        );
        assert_eq!(register_index("fp"), Some((10, RegisterWidth::Bits64)));
        assert_eq!(register_index("%w10"), Some((10, RegisterWidth::Bits32)));
        for text in ["r", "r11", "w", "w11", "other"] {
            assert_eq!(register_index(text), None, "{text}");
        }

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("42", Ok(42)),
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
            "bad",
        ] {
            assert!(parse_integer(text).is_err());
        }

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::UnknownRegister, "unknown register"),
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
                stratum_asm::Error::Unsupported("anything"),
                ErrorKind::UnknownMnemonic,
            ),
            (stratum_asm::Error::UnknownSymbol, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}
