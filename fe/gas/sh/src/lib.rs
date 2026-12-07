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

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of a `SuperH` GAS adapter failure.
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

/// A `SuperH` GAS adapter failure.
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
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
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

/// Convenience result alias for fallible `SuperH` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `SuperH` instruction into the byte order emitted by little-endian GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, or the requested operand combination is outside the covered seed.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::superh());
    let lower = mnemonic.trim().to_ascii_lowercase();
    let canonical = if lower == "fmov.d" { "fmov" } else { &lower };
    let operands = parse_operands(&mut module, operands)?;
    let mnemonic = module.intern(canonical)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_superh::backend().encode_instruction(&module, &instruction)?)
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
    if let Some(rest) = operand.strip_prefix('#') {
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(
            rest.trim(),
        )?)));
    }
    if let Some(memory) = operand.strip_prefix('@') {
        return parse_memory(module, memory.trim());
    }
    if let Some((name, class, index)) = register(operand) {
        return register_operand(module, name, class, index).map(Operand::Register);
    }
    Ok(Operand::Immediate(Expr::Integer(parse_integer(operand)?)))
}

fn parse_memory(module: &mut AsmModule, memory: &str) -> Result<Operand> {
    if let Some(rest) = memory.strip_prefix('-') {
        let (name, class, index) =
            register(rest.trim()).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
        return target_register(module, "predec", (name, class, index));
    }
    if let Some(rest) = memory.strip_suffix('+') {
        let (name, class, index) =
            register(rest.trim()).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;
        return target_register(module, "postinc", (name, class, index));
    }
    if let Some((name, class, index)) = register(memory) {
        let mut operand = MemoryOperand::new();
        operand.base = Some(register_operand(module, name, class, index)?);
        return Ok(Operand::Memory(operand));
    }
    if let Some(inner) = memory
        .strip_prefix('(')
        .and_then(|text| text.strip_suffix(')'))
    {
        return parse_parenthesized_memory(module, inner.trim());
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

fn parse_parenthesized_memory(module: &mut AsmModule, inner: &str) -> Result<Operand> {
    let parts = split_operands(inner);
    let [first, second] = parts.as_slice() else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let first = first.trim();
    let second = second.trim();
    let (base_name, base_class, base_index) =
        register(second).ok_or_else(|| Error::new(ErrorKind::UnknownRegister))?;

    let mut operand = MemoryOperand::new();
    operand.base = Some(register_operand(module, base_name, base_class, base_index)?);
    if let Some((index_name, index_class, index_index)) = register(first) {
        let index = register_operand(module, index_name, index_class, index_index)?;
        operand.index = Some(index);
    } else {
        operand.displacement = Some(Expr::Integer(parse_integer(first)?));
    }
    Ok(Operand::Memory(operand))
}

fn target_register(
    module: &mut AsmModule,
    kind: &str,
    register: (&'static str, &'static str, Option<u16>),
) -> Result<Operand> {
    let (name, class, index) = register;
    let kind = module.intern(kind)?;
    let register = register_operand(module, name, class, index)?;
    Ok(Operand::TargetSpecific {
        kind,
        fields: vec![Operand::Register(register)],
    })
}

fn register_operand(
    module: &mut AsmModule,
    name: &'static str,
    class: &'static str,
    index: Option<u16>,
) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern(class)?),
        index,
    })
}

fn register(name: &str) -> Option<(&'static str, &'static str, Option<u16>)> {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "sp" {
        return Some(("r15", "gpr", Some(15)));
    }
    if lower == "fp" {
        return Some(("r14", "gpr", Some(14)));
    }
    find_indexed(&lower, GPRS, "gpr")
        .or_else(|| find_indexed(&lower, FPRS, "fpr"))
        .or_else(|| find_indexed(&lower, DRS, "dr"))
        .or_else(|| find_indexed(&lower, XDS, "xd"))
        .or_else(|| find_indexed(&lower, FVS, "fv"))
        .or_else(|| find_indexed(&lower, BANKS, "bank"))
        .or_else(|| find_special(&lower))
}

fn find_indexed(
    name: &str,
    names: &'static [(&'static str, u16)],
    class: &'static str,
) -> Option<(&'static str, &'static str, Option<u16>)> {
    names
        .iter()
        .find(|(candidate, _)| name == *candidate)
        .map(|(candidate, index)| (*candidate, class, Some(*index)))
}

fn find_special(name: &str) -> Option<(&'static str, &'static str, Option<u16>)> {
    SPECIALS
        .iter()
        .find(|(candidate, _)| name == *candidate)
        .map(|(candidate, class)| (*candidate, *class, None))
}

const GPRS: &[(&str, u16)] = &[
    ("r0", 0),
    ("r1", 1),
    ("r2", 2),
    ("r3", 3),
    ("r4", 4),
    ("r5", 5),
    ("r6", 6),
    ("r7", 7),
    ("r8", 8),
    ("r9", 9),
    ("r10", 10),
    ("r11", 11),
    ("r12", 12),
    ("r13", 13),
    ("r14", 14),
    ("r15", 15),
];

const FPRS: &[(&str, u16)] = &[
    ("fr0", 0),
    ("fr1", 1),
    ("fr2", 2),
    ("fr3", 3),
    ("fr4", 4),
    ("fr5", 5),
    ("fr6", 6),
    ("fr7", 7),
    ("fr8", 8),
    ("fr9", 9),
    ("fr10", 10),
    ("fr11", 11),
    ("fr12", 12),
    ("fr13", 13),
    ("fr14", 14),
    ("fr15", 15),
];

const DRS: &[(&str, u16)] = &[
    ("dr0", 0),
    ("dr2", 2),
    ("dr4", 4),
    ("dr6", 6),
    ("dr8", 8),
    ("dr10", 10),
    ("dr12", 12),
    ("dr14", 14),
];

const XDS: &[(&str, u16)] = &[
    ("xd0", 0),
    ("xd2", 2),
    ("xd4", 4),
    ("xd6", 6),
    ("xd8", 8),
    ("xd10", 10),
    ("xd12", 12),
    ("xd14", 14),
];

const FVS: &[(&str, u16)] = &[("fv0", 0), ("fv4", 4), ("fv8", 8), ("fv12", 12)];

const BANKS: &[(&str, u16)] = &[
    ("r0_bank", 0),
    ("r1_bank", 1),
    ("r2_bank", 2),
    ("r3_bank", 3),
    ("r4_bank", 4),
    ("r5_bank", 5),
    ("r6_bank", 6),
    ("r7_bank", 7),
];

const SPECIALS: &[(&str, &str)] = &[
    ("sr", "control"),
    ("gbr", "control"),
    ("vbr", "control"),
    ("tbr", "control"),
    ("ssr", "control"),
    ("spc", "control"),
    ("sgr", "control"),
    ("dbr", "control"),
    ("mach", "system"),
    ("macl", "system"),
    ("pr", "system"),
    ("fpscr", "system"),
    ("fpul", "system"),
    ("pc", "pc"),
    ("xmtrx", "matrix"),
];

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
    use super::{Error, ErrorKind, encode, parse_integer, register, split_operands};
    use crate::alloc_prelude::*;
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
    fn fixed_register_and_immediate_forms_encode() {
        assert_eq!(enc("nop", ""), "0900");
        assert_eq!(enc("mov", "#5,r1"), "05e1");
        assert_eq!(enc("mov", "#-4,r2"), "fce2");
        assert_eq!(enc("add", "r1,r2"), "1c32");
        assert_eq!(enc("cmp/eq", "#7,r0"), "0788");
        assert_eq!(enc("bf", "-4"), "fe8b");
    }

    #[test]
    fn memory_and_control_forms_encode() {
        assert_eq!(enc("mov.l", "r5,@-r6"), "5626");
        assert_eq!(enc("mov.w", "@r3+,r4"), "3564");
        assert_eq!(enc("mov.b", "r2,@(r0,r3)"), "2403");
        assert_eq!(enc("mov.l", "@(12,r3),r4"), "3354");
        assert_eq!(enc("mov.w", "@(0,pc),r1"), "0091");
        assert_eq!(enc("ldc", "r7,r0_bank"), "8e47");
        assert_eq!(enc("sts.l", "pr,@-r8"), "2248");
    }

    #[test]
    fn fpu_and_vector_forms_encode() {
        assert_eq!(enc("fldi0", "fr1"), "8df1");
        assert_eq!(enc("fmov.s", "@(r0,r3),fr4"), "36f4");
        assert_eq!(enc("fmov.d", "dr0,dr2"), "0cf2");
        assert_eq!(enc("fadd", "fr1,fr2"), "10f2");
        assert_eq!(enc("fsub", "fr1,fr2"), "11f2");
        assert_eq!(enc("fmul", "fr1,fr2"), "12f2");
        assert_eq!(enc("fdiv", "fr1,fr2"), "13f2");
        assert_eq!(enc("fmac", "fr0,fr13,fr14"), "defe");
        assert_eq!(enc("fmov", "dr6,xd8"), "6cf9");
        assert_eq!(enc("fipr", "fv4,fv8"), "edf9");
        assert_eq!(enc("ftrv", "xmtrx,fv0"), "fdf1");
    }

    #[test]
    fn full_sh4_gas_aliases_and_mnemonics_encode() {
        assert_eq!(enc("mov", "sp,fp"), "f36e");
        assert_eq!(enc("mov.l", "r4,@-sp"), "462f");
        assert_eq!(enc("mov.l", "@sp+,r4"), "f664");
        assert_eq!(enc("mov.l", "@(8,fp),r1"), "e251");
        assert_eq!(enc("mova", "@(8,pc),r0"), "02c7");
        assert_eq!(enc("movt", "r3"), "2903");
        assert_eq!(enc("addc", "r1,r2"), "1e32");
        assert_eq!(enc("addv", "r1,r2"), "1f32");
        assert_eq!(enc("sub", "r1,r2"), "1832");
        assert_eq!(enc("subc", "r1,r2"), "1a32");
        assert_eq!(enc("subv", "r1,r2"), "1b32");
        assert_eq!(enc("and", "r1,r2"), "1922");
        assert_eq!(enc("or", "r1,r2"), "1b22");
        assert_eq!(enc("xor", "r1,r2"), "1a22");
        assert_eq!(enc("not", "r1,r2"), "1762");
        assert_eq!(enc("neg", "r1,r2"), "1b62");
        assert_eq!(enc("shll", "r1"), "0041");
        assert_eq!(enc("shll2", "r1"), "0841");
        assert_eq!(enc("shll8", "r1"), "1841");
        assert_eq!(enc("shll16", "r1"), "2841");
        assert_eq!(enc("shlr", "r1"), "0141");
        assert_eq!(enc("shlr2", "r1"), "0941");
        assert_eq!(enc("shlr8", "r1"), "1941");
        assert_eq!(enc("shlr16", "r1"), "2941");
        assert_eq!(enc("shal", "r1"), "2041");
        assert_eq!(enc("shar", "r1"), "2141");
        assert_eq!(enc("rotl", "r1"), "0441");
        assert_eq!(enc("rotr", "r1"), "0541");
        assert_eq!(enc("rotcl", "r1"), "2441");
        assert_eq!(enc("rotcr", "r1"), "2541");
        assert_eq!(enc("cmp/ge", "r1,r2"), "1332");
        assert_eq!(enc("cmp/gt", "r1,r2"), "1732");
        assert_eq!(enc("cmp/hi", "r1,r2"), "1632");
        assert_eq!(enc("cmp/hs", "r1,r2"), "1232");
        assert_eq!(enc("cmp/pl", "r1"), "1541");
        assert_eq!(enc("cmp/pz", "r1"), "1141");
        assert_eq!(enc("bt", "4"), "0289");
        assert_eq!(enc("bt/s", "4"), "028d");
        assert_eq!(enc("bf/s", "-4"), "fe8f");
        assert_eq!(enc("bra", "8"), "04a0");
        assert_eq!(enc("bsr", "8"), "04b0");
        assert_eq!(enc("jmp", "@r1"), "2b41");
        assert_eq!(enc("jsr", "@r1"), "0b41");
        assert_eq!(enc("rts", ""), "0b00");
        assert_eq!(enc("rte", ""), "2b00");
        assert_eq!(enc("trapa", "#0x10"), "10c3");
        assert_eq!(enc("mul.l", "r1,r2"), "1702");
        assert_eq!(enc("dmuls.l", "r1,r2"), "1d32");
        assert_eq!(enc("dmulu.l", "r1,r2"), "1532");
        assert_eq!(enc("sts", "macl,r0"), "1a00");
        assert_eq!(enc("sts", "mach,r0"), "0a00");
        assert_eq!(enc("lds", "r0,pr"), "2a40");
        assert_eq!(enc("lds", "r0,fpul"), "5a40");
        assert_eq!(enc("stc", "tbr,r0"), "4a00");
        assert_eq!(enc("ldc", "r0,tbr"), "4a40");
        assert_eq!(enc("stc", "gbr,r0"), "1200");
        assert_eq!(enc("stc", "sr,r0"), "0200");
        assert_eq!(enc("stc", "vbr,r0"), "2200");
    }

    #[test]
    fn assembles_standalone_fib10_linux_program() {
        let program = [
            ("mov", "#0, r4"),
            ("mov", "#1, r5"),
            ("mov", "#10, r6"),
            ("mov", "r4, r7"),
            ("add", "r5, r7"),
            ("mov", "r5, r4"),
            ("mov", "r7, r5"),
            ("dt", "r6"),
            ("bf", "-14"),
            ("mov", "#1, r3"),
            ("trapa", "#0x11"),
            ("nop", ""),
        ];
        let mut bytes = Vec::new();
        for (mnem, ops) in program {
            bytes.extend(encode(mnem, ops).ok().unwrap_or_default());
        }
        assert_eq!(bytes.len(), 24);
        assert_eq!(
            hex(&bytes),
            "00e401e50ae643675c37536473651046f98b01e311c30900"
        );
    }

    #[test]
    fn parse_and_backend_errors_are_classified() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("mov", "r1"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("mov", "bad,r1"), ErrorKind::InvalidOperand);
        assert_eq!(err("mov", "#not_int,r1"), ErrorKind::InvalidOperand);
        assert_eq!(err(".inst", "0x10000"), ErrorKind::ImmediateOutOfRange);
    }

    #[test]
    fn parser_and_error_contract_are_complete() {
        assert_eq!(nibble(16), '?');
        assert_eq!(split_operands("r1,@(4,r2),r3"), ["r1", "@(4,r2)", "r3"]);
        assert_eq!(err("mov", "r1,"), ErrorKind::InvalidOperand);
        assert_eq!(err("mov.l", "r1,@-bad"), ErrorKind::UnknownRegister);
        assert_eq!(err("mov.l", "@bad+,r1"), ErrorKind::UnknownRegister);
        assert_eq!(err("mov.l", "r1,@bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("mov.l", "r1,@(0)"), ErrorKind::InvalidOperand);
        assert_eq!(err("mov.l", "r1,@(0,bad)"), ErrorKind::UnknownRegister);
        assert_eq!(err("mov.l", "r1,@(bad,r2)"), ErrorKind::InvalidOperand);
        assert_eq!(enc("mov.l", "r1,@r2"), "1222");

        for name in [
            "r0", "R15", "fr0", "fr15", "dr0", "dr14", "xd0", "xd14", "fv0", "fv12", "r0_bank",
            "r7_bank", "sr", "gbr", "vbr", "ssr", "spc", "sgr", "dbr", "mach", "macl", "pr",
            "fpscr", "fpul", "pc", "xmtrx",
        ] {
            assert!(register(name).is_some(), "{name}");
        }
        assert_eq!(register("bad"), None);

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0X2A", Ok(42)),
            ("0b101010", Ok(42)),
            ("0B101010", Ok(42)),
            ("0o52", Ok(42)),
            ("0O52", Ok(42)),
            ("052", Ok(42)),
            ("0", Ok(0)),
        ] {
            assert_eq!(parse_integer(text), expected, "{text}");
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
            assert!(parse_integer(text).is_err(), "{text}");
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
                stratum_asm::Error::ValueOutOfRange("immediate"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("operand"),
                ErrorKind::OperandCount,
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
