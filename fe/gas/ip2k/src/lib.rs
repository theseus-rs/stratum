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
use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};

const RAW_MNEMONICS: &[&str] = &[".byte", ".short", ".word", ".long", ".int"];

const ZERO_OPS: &[&str] = &[
    "nop", "break", "retnp", "ferase", "cwdt", "breakx", "int", "ret", "iwrite", "iread", "fwrite",
    "fread", "iwritei", "ireadi", "system",
];

const BIT_OPS: &[&str] = &["clrb", "setb", "snb", "sb"];

const SFR_ADDRS: &[(&str, i128)] = &[
    ("iph", 0x04),
    ("ipl", 0x05),
    ("sph", 0x06),
    ("spl", 0x07),
    ("pch", 0x08),
    ("pcl", 0x09),
    ("wreg", 0x0A),
    ("status", 0x0B),
    ("dph", 0x0C),
    ("dpl", 0x0D),
    ("mulh", 0x0F),
    ("callh", 0x7E),
    ("calll", 0x7F),
];

/// A classification of an IP2K GAS adapter failure.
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

/// An IP2K GAS adapter failure.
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

/// Convenience result alias for fallible IP2K GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes an IP2K instruction or literal data directive.
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`] if `mnemonic` is unrecognized,
/// [`ErrorKind::OperandCount`] if the operand count does not match,
/// [`ErrorKind::UnsupportedForm`] if operand syntax or ranges are invalid, or
/// [`ErrorKind::Backend`] if the IP2K backend rejects the instruction.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    if RAW_MNEMONICS.contains(&mnemonic.as_str()) {
        return encode_raw(&mnemonic, operands);
    }

    let parts = split_operands(operands)?;
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ip2k));
    let ops = parse_instruction_operands(&mut module, &mnemonic, &parts)?;
    let mnem_id = module.intern(&mnemonic)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = ops;
    stratum_asm_ip2k::backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}

fn named_reg(module: &mut AsmModule, name: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    })
}

fn parse_instruction_operands(
    module: &mut AsmModule,
    mnemonic: &str,
    parts: &[&str],
) -> Result<Vec<Operand>> {
    if ZERO_OPS.contains(&mnemonic) {
        if !parts.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return Ok(Vec::new());
    }

    match mnemonic {
        "reti" => {
            let [op] = parts else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let imm = parse_hash_integer(op)?;
            if !(0..=7).contains(&imm) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            Ok(vec![Operand::Immediate(Expr::Integer(imm))])
        }
        "page" | "call" | "jmp" => {
            let [op] = parts else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let addr = parse_bare_u32(op)?;
            Ok(vec![Operand::Immediate(Expr::Integer(i128::from(addr)))])
        }
        "speed" => {
            let [op] = parts else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let imm = parse_hash_integer(op)?;
            if !(0..=255).contains(&imm) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            Ok(vec![Operand::Immediate(Expr::Integer(imm))])
        }
        "loadh" | "loadl" => {
            let [op] = parts else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let k8 = parse_load_hl_operand(mnemonic == "loadh", op)?;
            Ok(vec![Operand::Immediate(Expr::Integer(k8))])
        }
        "retw" => {
            let [op] = parts else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let k8 = parse_hash_lit8(op)?;
            Ok(vec![Operand::Immediate(Expr::Integer(k8))])
        }
        _ if BIT_OPS.contains(&mnemonic) => {
            let [fr_str, bit_str] = parts else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let fr = parse_fr(module, fr_str)?;
            let bit = parse_bit3(bit_str)?;
            Ok(vec![fr, Operand::Immediate(Expr::Integer(bit))])
        }
        _ => parse_general_operands(module, mnemonic, parts),
    }
}

fn parse_general_operands(
    module: &mut AsmModule,
    mnemonic: &str,
    parts: &[&str],
) -> Result<Vec<Operand>> {
    match (mnemonic, parts) {
        ("push", [op]) => {
            if op.starts_with('#') {
                let k8 = parse_hash_lit8(op)?;
                Ok(vec![Operand::Immediate(Expr::Integer(k8))])
            } else {
                Ok(vec![parse_fr(module, op)?])
            }
        }
        (
            "clr" | "dec" | "test" | "not" | "inc" | "decsz" | "rr" | "rl" | "swap" | "incsz"
            | "pop" | "decsnz" | "incsnz",
            [op],
        ) => Ok(vec![parse_fr(module, op)?]),
        (
            "mov" | "cmp" | "sub" | "dec" | "or" | "and" | "xor" | "add" | "not" | "inc" | "decsz"
            | "rr" | "rl" | "swap" | "incsz" | "csne" | "cse" | "subc" | "decsnz" | "mulu" | "muls"
            | "incsnz" | "addc",
            [lhs, rhs],
        ) => {
            if lhs.eq_ignore_ascii_case("w") {
                let w = Operand::Register(named_reg(module, "w")?);
                if rhs.starts_with('#') {
                    let k8 = parse_hash_lit8(rhs)?;
                    Ok(vec![w, Operand::Immediate(Expr::Integer(k8))])
                } else {
                    Ok(vec![w, parse_fr(module, rhs)?])
                }
            } else if rhs.eq_ignore_ascii_case("w") {
                let fr = parse_fr(module, lhs)?;
                let w = Operand::Register(named_reg(module, "w")?);
                Ok(vec![fr, w])
            } else {
                Err(Error::new(ErrorKind::UnsupportedForm))
            }
        }
        (
            "mov" | "cmp" | "clr" | "sub" | "dec" | "or" | "and" | "xor" | "add" | "test" | "not"
            | "inc" | "decsz" | "rr" | "rl" | "swap" | "incsz" | "csne" | "cse" | "push" | "pop"
            | "subc" | "decsnz" | "mulu" | "muls" | "incsnz" | "addc",
            _,
        ) => Err(Error::new(ErrorKind::OperandCount)),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn parse_load_hl_operand(is_high: bool, text: &str) -> Result<i128> {
    if text.starts_with('#') {
        return parse_hash_lit8(text);
    }
    let addr = if let Some(sfr) = lookup_sfr(text) {
        sfr
    } else {
        let val = parse_bare_integer(text)?;
        if !(0..=0xFFFF).contains(&val) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        val
    };
    Ok(if is_high {
        (addr >> 8) & 0xFF
    } else {
        addr & 0xFF
    })
}

fn parse_fr(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some((off_raw, rest)) = text.split_once('(') {
        let Some(inner) = rest.strip_suffix(')') else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        let off_str = off_raw.trim();
        let ptr = inner.trim();
        if ptr.eq_ignore_ascii_case("ip") {
            if !off_str.is_empty() {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let ip = named_reg(module, "ip")?;
            return Ok(Operand::Memory(MemoryOperand {
                base: Some(ip),
                index: None,
                scale: 1,
                displacement: None,
            }));
        }
        let ptr_name = if ptr.eq_ignore_ascii_case("dp") {
            "dp"
        } else if ptr.eq_ignore_ascii_case("sp") {
            "sp"
        } else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        let displacement = if off_str.is_empty() {
            None
        } else {
            let off = parse_bare_integer(off_str)?;
            if !(0..=127).contains(&off) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            Some(Expr::Integer(off))
        };
        let base = named_reg(module, ptr_name)?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement,
        }));
    }

    if let Some(sfr) = lookup_sfr(text) {
        return Ok(Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(sfr)),
        }));
    }

    let addr = parse_bare_integer(text)?;
    if !(1..=255).contains(&addr) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(Operand::Memory(MemoryOperand {
        base: None,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(addr)),
    }))
}

fn lookup_sfr(text: &str) -> Option<i128> {
    for &(name, addr) in SFR_ADDRS {
        if text.eq_ignore_ascii_case(name) {
            return Some(addr);
        }
    }
    None
}

fn parse_hash_lit8(text: &str) -> Result<i128> {
    let val = parse_hash_integer(text)?;
    if !(-128..=255).contains(&val) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(val & 0xFF)
}

fn parse_hash_integer(text: &str) -> Result<i128> {
    let Some(rest) = text.trim().strip_prefix('#') else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    parse_bare_integer(rest)
}

fn parse_bit3(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let raw = trimmed.strip_prefix('#').unwrap_or(trimmed);
    let val = parse_bare_integer(raw)?;
    if !(0..=7).contains(&val) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(val)
}

fn parse_bare_u32(text: &str) -> Result<u32> {
    let val = parse_bare_integer(text)?;
    u32::try_from(val).map_err(|_| Error::new(ErrorKind::UnsupportedForm))
}

fn split_operands(operands: &str) -> Result<Vec<&str>> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        out.push(item);
    }
    Ok(out)
}

fn encode_raw(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let operand = single_operand(operands)?;
    let value = parse_integer(operand)?;
    match mnemonic {
        ".byte" => {
            let byte = u8::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok([byte, 0].to_vec())
        }
        ".short" | ".word" => {
            let word = u16::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok(word.to_be_bytes().to_vec())
        }
        ".long" | ".int" => {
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
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed);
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
    use super::{Error, ErrorKind, encode, encode_raw, parse_integer};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_literal_directives() {
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12, 0x00]));
        assert_eq!(encode(".short", "0x1234"), Ok(vec![0x12, 0x34]));
        assert_eq!(encode(".word", "0x1234"), Ok(vec![0x12, 0x34]));
        assert_eq!(
            encode(".long", "0x12345678"),
            Ok(vec![0x12, 0x34, 0x56, 0x78])
        );
        assert_eq!(
            encode(".int", "0x01020304"),
            Ok(vec![0x01, 0x02, 0x03, 0x04])
        );
    }

    #[test]
    fn encodes_all_ip2k_instruction_families() {
        assert_eq!(encode("nop", ""), Ok(vec![0x00, 0x00]));
        assert_eq!(encode("break", ""), Ok(vec![0x00, 0x01]));
        assert_eq!(encode("retnp", ""), Ok(vec![0x00, 0x02]));
        assert_eq!(encode("ferase", ""), Ok(vec![0x00, 0x03]));
        assert_eq!(encode("cwdt", ""), Ok(vec![0x00, 0x04]));
        assert_eq!(encode("breakx", ""), Ok(vec![0x00, 0x05]));
        assert_eq!(encode("int", ""), Ok(vec![0x00, 0x06]));
        assert_eq!(encode("ret", ""), Ok(vec![0x00, 0x07]));
        assert_eq!(encode("iwrite", ""), Ok(vec![0x00, 0x18]));
        assert_eq!(encode("iread", ""), Ok(vec![0x00, 0x19]));
        assert_eq!(encode("fwrite", ""), Ok(vec![0x00, 0x1A]));
        assert_eq!(encode("fread", ""), Ok(vec![0x00, 0x1B]));
        assert_eq!(encode("iwritei", ""), Ok(vec![0x00, 0x1C]));
        assert_eq!(encode("ireadi", ""), Ok(vec![0x00, 0x1D]));
        assert_eq!(encode("system", ""), Ok(vec![0x00, 0xFF]));
        assert_eq!(encode("reti", "#5"), Ok(vec![0x00, 0x0D]));
        assert_eq!(encode("page", "0x14000"), Ok(vec![0x00, 0x15]));
        assert_eq!(encode("speed", "#0x3C"), Ok(vec![0x01, 0x3C]));

        assert_eq!(encode("mov", "(IP), W"), Ok(vec![0x02, 0x00]));
        assert_eq!(encode("mov", "W, 0x20"), Ok(vec![0x20, 0x20]));
        assert_eq!(encode("mov", "W, STATUS"), Ok(vec![0x20, 0x0B]));
        assert_eq!(encode("add", "W, (DP)"), Ok(vec![0x1D, 0x00]));
        assert_eq!(encode("add", "3(DP), W"), Ok(vec![0x1F, 0x03]));
        assert_eq!(encode("sub", "W, (SP)"), Ok(vec![0x09, 0x80]));
        assert_eq!(encode("sub", "127(SP), W"), Ok(vec![0x0B, 0xFF]));
        assert_eq!(encode("clr", "WREG"), Ok(vec![0x06, 0x0A]));
        assert_eq!(encode("push", "0x30"), Ok(vec![0x44, 0x30]));
        assert_eq!(encode("pop", "0x30"), Ok(vec![0x46, 0x30]));
        assert_eq!(encode("test", "0x10"), Ok(vec![0x22, 0x10]));
        assert_eq!(encode("addc", "W, 0x40"), Ok(vec![0x5C, 0x40]));
        assert_eq!(encode("addc", "0x40, W"), Ok(vec![0x5E, 0x40]));

        assert_eq!(encode("loadh", "#0x12"), Ok(vec![0x70, 0x12]));
        assert_eq!(encode("loadh", "0x1234"), Ok(vec![0x70, 0x12]));
        assert_eq!(encode("loadl", "#0x34"), Ok(vec![0x71, 0x34]));
        assert_eq!(encode("loadl", "0x1234"), Ok(vec![0x71, 0x34]));
        assert_eq!(encode("loadl", "CALLH"), Ok(vec![0x71, 0x7E]));
        assert_eq!(encode("mulu", "W, #0x05"), Ok(vec![0x72, 0x05]));
        assert_eq!(encode("muls", "W, #-1"), Ok(vec![0x73, 0xFF]));
        assert_eq!(encode("push", "#0x99"), Ok(vec![0x74, 0x99]));
        assert_eq!(encode("csne", "W, #1"), Ok(vec![0x76, 0x01]));
        assert_eq!(encode("cse", "W, #2"), Ok(vec![0x77, 0x02]));
        assert_eq!(encode("retw", "#0xAA"), Ok(vec![0x78, 0xAA]));
        assert_eq!(encode("cmp", "W, #0x10"), Ok(vec![0x79, 0x10]));
        assert_eq!(encode("sub", "W, #0x01"), Ok(vec![0x7A, 0x01]));
        assert_eq!(encode("add", "W, #0x02"), Ok(vec![0x7B, 0x02]));
        assert_eq!(encode("mov", "W, #0x55"), Ok(vec![0x7C, 0x55]));
        assert_eq!(encode("or", "W, #0x0F"), Ok(vec![0x7D, 0x0F]));
        assert_eq!(encode("and", "W, #0xF0"), Ok(vec![0x7E, 0xF0]));
        assert_eq!(encode("xor", "W, #0xFF"), Ok(vec![0x7F, 0xFF]));

        assert_eq!(encode("clrb", "0x20, 3"), Ok(vec![0x86, 0x20]));
        assert_eq!(encode("setb", "(DP), #7"), Ok(vec![0x9F, 0x00]));
        assert_eq!(encode("snb", "4(SP), 0"), Ok(vec![0xA1, 0x84]));
        assert_eq!(encode("sb", "(IP), 2"), Ok(vec![0xB4, 0x00]));

        assert_eq!(encode("call", "0x0024"), Ok(vec![0xC0, 0x12]));
        assert_eq!(encode("jmp", "0x3FFE"), Ok(vec![0xFF, 0xFF]));
    }

    #[test]
    fn covers_error_paths_and_boundaries() {
        assert_eq!(parse_integer(" #+0X2a ").unwrap(), 42);
        assert_eq!(parse_integer("-42").unwrap(), -42);
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("--170141183460469231731687303715884105728").is_err());

        for (mnem, ops, expected) in [
            ("unknown", "", ErrorKind::UnknownMnemonic),
            ("nop", "1", ErrorKind::OperandCount),
            ("reti", "", ErrorKind::OperandCount),
            ("reti", "3", ErrorKind::UnsupportedForm),
            ("reti", "#8", ErrorKind::UnsupportedForm),
            ("page", "", ErrorKind::OperandCount),
            ("page", "#0", ErrorKind::UnsupportedForm),
            ("speed", "", ErrorKind::OperandCount),
            ("speed", "#256", ErrorKind::UnsupportedForm),
            ("loadh", "", ErrorKind::OperandCount),
            ("loadh", "0x10000", ErrorKind::UnsupportedForm),
            ("retw", "", ErrorKind::OperandCount),
            ("retw", "#256", ErrorKind::UnsupportedForm),
            ("call", "", ErrorKind::OperandCount),
            ("call", "-1", ErrorKind::UnsupportedForm),
            ("clrb", "0x20", ErrorKind::OperandCount),
            ("clrb", "0x20, 8", ErrorKind::UnsupportedForm),
            ("clr", "1, 2", ErrorKind::OperandCount),
            ("clr", "0", ErrorKind::UnsupportedForm),
            ("clr", "256", ErrorKind::UnsupportedForm),
            ("clr", "1(IP)", ErrorKind::UnsupportedForm),
            ("clr", "1(IP", ErrorKind::UnsupportedForm),
            ("clr", "1(XX)", ErrorKind::UnsupportedForm),
            ("clr", "128(DP)", ErrorKind::UnsupportedForm),
            ("mov", "0x10, 0x20", ErrorKind::UnsupportedForm),
            ("mov", "W, 0x10, 0x20", ErrorKind::OperandCount),
            ("mov", "W, ", ErrorKind::OperandCount),
            ("cmp", "0x10, W", ErrorKind::UnsupportedForm),
            (".byte", "", ErrorKind::OperandCount),
            (".byte", "1,2", ErrorKind::OperandCount),
            (".byte", "256", ErrorKind::UnsupportedForm),
            (".short", "65536", ErrorKind::UnsupportedForm),
            (".long", "4294967296", ErrorKind::UnsupportedForm),
        ] {
            assert_eq!(
                encode(mnem, ops).unwrap_err().kind(),
                expected,
                "{mnem} {ops}"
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
