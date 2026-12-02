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

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an `HPPA` GAS adapter failure.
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

/// An `HPPA` GAS adapter failure.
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
                if what.contains("register") {
                    Self::new(ErrorKind::UnknownRegister)
                } else if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("register") {
                    Self::new(ErrorKind::UnknownRegister)
                } else if what.contains("operand") {
                    Self::new(ErrorKind::UnsupportedForm)
                } else {
                    Self::new(ErrorKind::UnknownMnemonic)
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

/// Convenience result alias for fallible `HPPA` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `HPPA` instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, or the requested operand combination is outside the supported ISA.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::parisc());
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let operands = parse_operands(&mut module, operands)?;
    let operands = normalize_operands(&mut module, operands)?;
    let mnemonic = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_parisc::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(module: &mut AsmModule, operands: &str) -> Result<Vec<Operand>> {
    let operands = operands.trim();
    if operands.is_empty() {
        return Ok(Vec::new());
    }
    split_operands(operands)
        .into_iter()
        .map(|operand| parse_operand(module, operand.trim()))
        .collect()
}

fn split_operands(operands: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0;
    for (index, ch) in operands.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(operands.split_at(index).0.split_at(start).1);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(operands.split_at(start).1);
    parts
}

fn parse_operand(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    if operand.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    if let Some(memory) = parse_memory(module, operand)? {
        return Ok(memory);
    }
    if let Some(register) = parse_register(operand) {
        return register_operand(module, &register).map(Operand::Register);
    }
    Ok(Operand::Immediate(Expr::Integer(parse_immediate(operand)?)))
}

fn parse_memory(module: &mut AsmModule, operand: &str) -> Result<Option<Operand>> {
    let text = operand.trim();
    if text.starts_with('(') {
        let inner = text
            .strip_prefix('(')
            .and_then(|text| text.strip_suffix(')'))
            .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
        let base = parse_register(inner).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
        let mut memory = MemoryOperand::new();
        memory.base = Some(register_operand(module, &base)?);
        return Ok(Some(Operand::Memory(memory)));
    }

    let Some((left, rest)) = text.split_once('(') else {
        return Ok(None);
    };
    let inner = rest
        .strip_suffix(')')
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let left = left.trim();

    if let Some((sr_text, base_text)) = inner.split_once(',') {
        let disp = parse_immediate(left)?;
        let sr = parse_register(sr_text).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
        let base =
            parse_register(base_text).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
        return Ok(Some(Operand::TargetSpecific {
            kind: module.intern("hppa_expand")?,
            fields: alloc_prelude::vec![
                Operand::Immediate(Expr::Integer(disp)),
                Operand::Register(register_operand(module, &sr)?),
                Operand::Register(register_operand(module, &base)?),
            ],
        }));
    }

    let base = parse_register(inner).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
    if let Some(index_reg) = parse_register(left) {
        return Ok(Some(Operand::TargetSpecific {
            kind: module.intern("hppa_expand")?,
            fields: alloc_prelude::vec![
                Operand::Register(register_operand(module, &index_reg)?),
                Operand::Register(register_operand(module, &base)?),
            ],
        }));
    }
    let disp = parse_immediate(left).map_err(|_| Error::new(ErrorKind::UnknownRegister))?;
    let mut memory = MemoryOperand::new();
    memory.base = Some(register_operand(module, &base)?);
    memory.displacement = Some(Expr::Integer(disp));
    Ok(Some(Operand::Memory(memory)))
}

fn normalize_operands(module: &mut AsmModule, operands: Vec<Operand>) -> Result<Vec<Operand>> {
    let expand_kind = module.intern("hppa_expand")?;
    let mut normalized = Vec::new();
    for operand in operands {
        match operand {
            Operand::TargetSpecific { kind, fields } if kind == expand_kind => {
                normalized.extend(fields);
            }
            operand => normalized.push(operand),
        }
    }
    Ok(normalized)
}

fn register_operand(module: &mut AsmModule, register: &ParsedRegister) -> Result<Register> {
    Ok(Register {
        name: module.intern(&register.name)?,
        class: Some(module.intern(register.class)?),
        index: Some(register.index),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedRegister {
    name: String,
    class: &'static str,
    index: u16,
}

fn parse_register(text: &str) -> Option<ParsedRegister> {
    let name = text
        .trim()
        .trim_start_matches(['$', '%'])
        .to_ascii_lowercase();
    if let Some(index) = parse_numbered(&name, "sr", 8) {
        return Some(parsed_register(format!("sr{index}"), "space", index));
    }
    control_alias(&name)
        .or_else(|| parse_numbered(&name, "cr", 32).or_else(|| parse_numbered(&name, "c", 32)))
        .map(|index| parsed_register(control_name(index), "control", index))
        .or_else(|| {
            gpr_alias(&name)
                .or_else(|| parse_numbered(&name, "r", 32))
                .map(|index| parsed_register(gpr_name(index), "gpr", index))
        })
}

fn parsed_register(name: String, class: &'static str, index: u16) -> ParsedRegister {
    ParsedRegister { name, class, index }
}

fn parse_numbered(name: &str, prefix: &str, limit: u16) -> Option<u16> {
    let raw = name.strip_prefix(prefix)?;
    if raw.is_empty() {
        return None;
    }
    let value = raw.parse::<u16>().ok()?;
    (value < limit).then_some(value)
}

fn gpr_alias(name: &str) -> Option<u16> {
    Some(match name {
        "flags" => 0,
        "rp" => 2,
        "arg3" => 23,
        "arg2" => 24,
        "arg1" => 25,
        "arg0" => 26,
        "dp" => 27,
        "ret0" => 28,
        "ret1" => 29,
        "sp" => 30,
        _ => return None,
    })
}

fn control_alias(name: &str) -> Option<u16> {
    Some(match name {
        "rctr" => 0,
        "pidr1" => 8,
        "pidr2" => 9,
        "ccr" => 10,
        "sar" => 11,
        "iva" => 14,
        "eiem" => 15,
        "itmr" => 16,
        "pcsq" => 17,
        "pcoq" => 18,
        "iir" => 19,
        "isr" => 20,
        "ior" => 21,
        "ipsw" => 22,
        "eirr" => 23,
        _ => return None,
    })
}

fn gpr_name(index: u16) -> String {
    match index {
        0 => String::from("flags"),
        2 => String::from("rp"),
        23 => String::from("arg3"),
        24 => String::from("arg2"),
        25 => String::from("arg1"),
        26 => String::from("arg0"),
        27 => String::from("dp"),
        28 => String::from("ret0"),
        29 => String::from("ret1"),
        30 => String::from("sp"),
        _ => format!("r{index}"),
    }
}

fn control_name(index: u16) -> String {
    match index {
        0 => String::from("rctr"),
        8 => String::from("pidr1"),
        9 => String::from("pidr2"),
        10 => String::from("ccr"),
        11 => String::from("sar"),
        14 => String::from("iva"),
        15 => String::from("eiem"),
        16 => String::from("itmr"),
        17 => String::from("pcsq"),
        18 => String::from("pcoq"),
        19 => String::from("iir"),
        20 => String::from("isr"),
        21 => String::from("ior"),
        22 => String::from("ipsw"),
        23 => String::from("eirr"),
        _ => format!("cr{index}"),
    }
}

fn parse_immediate(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed
        .strip_prefix("L%")
        .or_else(|| trimmed.strip_prefix("l%"))
    {
        let value = parse_integer(rest)?;
        return Ok(value & !0x7ff_i128);
    }
    if let Some(rest) = trimmed
        .strip_prefix("R%")
        .or_else(|| trimmed.strip_prefix("r%"))
    {
        let value = parse_integer(rest)?;
        return Ok(value & 0x7ff_i128);
    }
    parse_integer(trimmed)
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
    use super::{
        Error, ErrorKind, control_name, encode, gpr_name, normalize_operands, parse_immediate,
        parse_integer, parse_memory, parse_numbered, parse_operand, parse_register,
    };
    use crate::alloc_prelude::*;
    use core::error::Error as _;
    use stratum_asm::{AsmModule, Operand};
    use stratum_oir::TargetSpec;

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
    fn register_control_memory_and_raw_forms_encode() {
        assert_eq!(enc("nop", ""), "08000240");
        assert_eq!(enc("sync", ""), "00000400");
        assert_eq!(enc("copy", "r4,sp"), "0804025e");
        assert_eq!(enc("or", "r4,r5,r6"), "08a40246");
        assert_eq!(enc("add", "r13,r14,r15"), "09cd060f");
        assert_eq!(enc("mtctl", "r4,sar"), "01641840");
        assert_eq!(enc("mfctl", "sar,r5"), "016008a5");
        assert_eq!(enc("ldsid", "(r6),r7"), "00c010a7");
        assert_eq!(enc("ldbx", "r8(r9),r10"), "0d28000a");
        assert_eq!(enc(".word", "0x12345678"), "12345678");
    }

    #[test]
    fn full_parisc_gas_syntax_forms_encode() {
        assert_eq!(enc("ldi", "55, %arg0"), "341a006e");
        assert_eq!(enc("ldil", "L%0x12337, %r1"), "20290000");
        assert_eq!(enc("ldo", "R%0x12337(%r1), %r1"), "3421066e");
        assert_eq!(enc("ldw", "-16(%sp), %ret0"), "4bdc3fe1");
        assert_eq!(enc("ldh", "4(%sp), %ret1"), "47dd0008");
        assert_eq!(enc("ldb", "1(%sp), %arg1"), "43d90002");
        assert_eq!(enc("stw", "%arg0, 0(%sp)"), "6bda0000");
        assert_eq!(enc("sth", "%arg2, 2(%sp)"), "67d80004");
        assert_eq!(enc("stb", "%arg3, 3(%sp)"), "63d70006");
        assert_eq!(enc("addl", "%r1, %r2, %r3"), "08410a03");
        assert_eq!(enc("shladd", "%r1, 2, %r2, %r3"), "08410683");
        assert_eq!(enc("shladd,l", "%r1, 1, %r2, %r3"), "08410a43");
        assert_eq!(enc("zdep", "%r1, 27, 4, %r2"), "d441089c");
        assert_eq!(enc("extrw,u", "%r1, 31, 8, %arg0"), "d03a1bf8");
        assert_eq!(enc("combt,=,n", "%r1, %r2, -16"), "80413fe7");
        assert_eq!(enc("combf,<>,n", "%r1, %r2, 16"), "80412022");
        assert_eq!(enc("comib,=,n", "0, %r3, -24"), "84603fd7");
        assert_eq!(enc("b,n", "-8"), "e81f1ff7");
        assert_eq!(enc("bl", "16, %rp"), "e8400020");
        assert_eq!(enc("bv,n", "%r0(%rp)"), "e840c002");
        assert_eq!(enc("ble", "0x100(%sr2, %r0)"), "e4008200");
        assert_eq!(enc("break", "4, 8"), "00010004");
    }

    #[test]
    fn assembles_standalone_fib10_linux_program() {
        let program = [
            ("ldi", "0, %r1"),
            ("ldi", "1, %r2"),
            ("ldi", "10, %r3"),
            ("addl", "%r1, %r2, %r4"),
            ("copy", "%r2, %r1"),
            ("copy", "%r4, %r2"),
            ("ldo", "-1(%r3), %r3"),
            ("comib,<>,n", "0, %r3, -24"),
            ("nop", ""),
            ("copy", "%r1, %arg0"),
            ("ble", "0x100(%sr2, %r0)"),
            ("ldi", "1, %r20"),
        ];
        let mut bytes = Vec::new();
        for (mnem, ops) in program {
            bytes.extend(encode(mnem, ops).ok().unwrap_or_default());
        }
        assert_eq!(bytes.len(), 48);
        assert_eq!(
            hex(&bytes),
            "34010000340200023403001408410a04080202410804024234633fff8c603fd7080002400801025ae400820034140002"
        );
    }

    #[test]
    fn malformed_forms_report_stable_error_kinds() {
        assert_eq!(err("not_an_instruction", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("copy", "bad,r4"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldsid", "(bad),r4"), ErrorKind::UnknownRegister);
        assert_eq!(err(".word", "0x1_0000_0000"), ErrorKind::InvalidOperand);
    }

    #[test]
    fn parses_all_register_alias_and_numbered_forms() {
        for name in [
            "flags", "rp", "arg0", "arg1", "arg2", "arg3", "dp", "ret0", "ret1", "sp", "r1", "r31",
            "sr0", "sr7", "rctr", "pidr1", "pidr2", "ccr", "sar", "iva", "eiem", "itmr", "pcsq",
            "pcoq", "iir", "isr", "ior", "ipsw", "eirr", "cr1", "c31", "%R4", "$CR2", "%sr2",
        ] {
            assert!(parse_register(name).is_some(), "{name}");
        }
        for name in ["", "r", "rx", "r32", "sr8", "cr", "cr32", "c32", "unknown"] {
            assert!(parse_register(name).is_none(), "{name}");
        }
        assert!(parse_numbered("r", "r", 32).is_none());
        assert!(parse_numbered("rx", "r", 32).is_none());
        assert!(parse_numbered("r32", "r", 32).is_none());

        for (index, expected) in [
            (0, "flags"),
            (2, "rp"),
            (23, "arg3"),
            (24, "arg2"),
            (25, "arg1"),
            (26, "arg0"),
            (27, "dp"),
            (28, "ret0"),
            (29, "ret1"),
            (30, "sp"),
            (1, "r1"),
        ] {
            assert_eq!(gpr_name(index), expected);
        }
        for (index, expected) in [
            (0, "rctr"),
            (8, "pidr1"),
            (9, "pidr2"),
            (10, "ccr"),
            (11, "sar"),
            (14, "iva"),
            (15, "eiem"),
            (16, "itmr"),
            (17, "pcsq"),
            (18, "pcoq"),
            (19, "iir"),
            (20, "isr"),
            (21, "ior"),
            (22, "ipsw"),
            (23, "eirr"),
            (1, "cr1"),
        ] {
            assert_eq!(control_name(index), expected);
        }
    }

    #[test]
    fn parser_boundaries_cover_memory_selectors_and_integer_forms() {
        let mut module = AsmModule::from_target_spec(TargetSpec::parisc());
        for operand in [
            "r1",
            "42",
            "L%0x12345",
            "R%0x12345",
            "(r2)",
            "r3(r4)",
            "-16(%sp)",
            "0x100(%sr2, %r0)",
        ] {
            assert!(parse_operand(&mut module, operand).is_ok(), "{operand}");
        }
        for operand in [
            "",
            "(",
            "(bad)",
            "r1(r2",
            "bad(r2)",
            "r1(bad)",
            "bad(%sr2, %r0)",
            "0(bad, %r0)",
            "0(%sr2, bad)",
        ] {
            assert!(parse_operand(&mut module, operand).is_err(), "{operand}");
        }
        assert!(parse_memory(&mut module, "plain").ok().flatten().is_none());
        let other_kind = module.intern("other").unwrap();
        let passthrough = Operand::TargetSpecific {
            kind: other_kind,
            fields: Vec::new(),
        };
        assert_eq!(
            normalize_operands(&mut module, vec![passthrough.clone()]),
            Ok(vec![passthrough])
        );
        assert_eq!(parse_immediate("L%0x12345"), Ok(0x12000));
        assert_eq!(parse_immediate("l%0x12345"), Ok(0x12000));
        assert_eq!(parse_immediate("R%0x12345"), Ok(0x345));
        assert_eq!(parse_immediate("r%0x12345"), Ok(0x345));

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0", Ok(0)),
            ("0x2a", Ok(42)),
            ("0X2A", Ok(42)),
            ("0b101010", Ok(42)),
            ("0B101010", Ok(42)),
            ("0o52", Ok(42)),
            ("0O52", Ok(42)),
            ("052", Ok(42)),
        ] {
            assert_eq!(parse_integer(text), expected);
        }
        for text in [
            "",
            "+",
            "-",
            "++1",
            "0x+1",
            "0xg",
            "0b2",
            "0o8",
            "08",
            "bad",
            "0x80000000000000000000000000000000",
        ] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
        assert_eq!(nibble(16), '?');
    }

    #[test]
    fn error_contract_covers_every_classification() {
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
            assert_eq!(error.kind(), kind);
            assert!(error.source().is_some());
        }
        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("register"),
                ErrorKind::UnknownRegister,
            ),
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
                stratum_asm::Error::Unsupported("register"),
                ErrorKind::UnknownRegister,
            ),
            (
                stratum_asm::Error::Unsupported("operand"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}
