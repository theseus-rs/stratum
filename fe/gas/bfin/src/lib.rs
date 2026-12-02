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

mod encode;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const RAW_MNEMONICS: &[&str] = &[
    "insn16", ".short", "insn32", ".word", ".long", "insn", ".insn", ".inst",
];

/// A classification of a Blackfin GAS adapter failure.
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

/// A Blackfin GAS adapter failure.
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

/// Convenience result alias for fallible Blackfin GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single Blackfin instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the instruction is unknown or uses an unsupported operand form.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let mut operand_text = operands.trim().to_ascii_lowercase();
    let full = if operand_text.is_empty() {
        mnemonic_text.clone()
    } else {
        format!("{mnemonic_text} {operand_text}")
    };
    if let Ok(bytes) = encode_via_backend(&mut mnemonic_text, &mut operand_text) {
        return Ok(bytes);
    }
    encode::encode_statement(&full)
}

fn encode_via_backend(mnemonic_text: &mut String, operand_text: &mut String) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::bfin());
    normalize_gas_form(mnemonic_text, operand_text);
    let mnemonic = module.intern(mnemonic_text)?;
    let mut instruction = Instruction::new(0, mnemonic);
    if !operand_text.is_empty() {
        instruction
            .operands
            .push(parse_operand(&mut module, mnemonic_text, operand_text)?);
    }
    Ok(stratum_asm_bfin::backend().encode_instruction(&module, &instruction)?)
}

fn normalize_gas_form(mnemonic: &mut String, operand: &mut String) {
    let compact: String = operand
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    *operand = compact;
    if matches!(mnemonic.as_str(), "jump" | "call")
        && operand
            .strip_prefix('(')
            .and_then(|text| text.strip_suffix(')'))
            .is_some_and(|text| text.starts_with("pc+"))
    {
        mnemonic.push_str("_pc");
        *operand = operand
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim_start_matches("pc+")
            .into();
    }
    let postincrement = operand
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix("++]"))
        .map(String::from);
    if matches!(
        mnemonic.as_str(),
        "prefetch" | "flushinv" | "flush" | "iflush"
    ) && let Some(postincrement) = postincrement
    {
        mnemonic.push_str("_postinc");
        *operand = postincrement;
    }
}

fn parse_operand(module: &mut AsmModule, mnemonic: &str, operand: &str) -> Result<Operand> {
    if RAW_MNEMONICS.contains(&mnemonic) || matches!(mnemonic, "raise" | "excpt") {
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(operand)?)));
    }
    let operand = operand
        .strip_prefix('(')
        .and_then(|text| text.strip_suffix(')'))
        .or_else(|| {
            operand
                .strip_prefix('[')
                .and_then(|text| text.strip_suffix(']'))
        })
        .unwrap_or(operand);
    let (prefix, class) = match mnemonic {
        "cli" | "sti" | "dreg_from_cc" | "cc_from_dreg" => ('r', "dreg"),
        "jump" | "call" | "call_pc" | "jump_pc" | "testset" | "prefetch" | "flushinv" | "flush"
        | "iflush" | "prefetch_postinc" | "flushinv_postinc" | "flush_postinc"
        | "iflush_postinc" => ('p', "preg"),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let index = operand
        .strip_prefix(prefix)
        .and_then(|index| index.parse::<u16>().ok())
        .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
    Ok(Operand::Register(Register {
        name: module.intern(operand)?,
        class: Some(module.intern(class)?),
        index: Some(index),
    }))
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text
        .strip_prefix('#')
        .or_else(|| text.strip_prefix('$'))
        .unwrap_or(text);
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text), |digits| (true, digits));
    let (radix, digits) = digits
        .strip_prefix("0x")
        .map_or((10, digits), |digits| (16, digits));
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, normalize_gas_form, parse_integer};
    use alloc::{format, string::String, vec};
    use core::error::Error as _;

    const BFIN_CORE_FIXTURE: &str = include_str!("../../../../fixtures/gas/bfin/insn/core.txt");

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

    #[test]
    fn replays_all_bfin_core_fixtures() {
        let mut count = 0_usize;
        for (line_number, raw_line) in BFIN_CORE_FIXTURE.lines().enumerate() {
            let line = raw_line.trim();
            if line.starts_with('#') {
                continue;
            }
            let (expected_hex, insn) = line.split_once('\t').unwrap();
            let mut parts = insn.splitn(2, char::is_whitespace);
            let mnemonic = parts.next().unwrap_or("");
            let operands = parts.next().unwrap_or("").trim();
            let actual = hex(&encode(mnemonic, operands).unwrap());
            let line_no = line_number + 1;
            assert_eq!(actual, expected_hex, "fixture line {line_no}: `{insn}`");
            count += 1;
        }
        assert!(count > 0);
    }

    #[test]
    fn encodes_source_derived_bfin_forms() {
        assert_eq!(encode("nop", ""), Ok(vec![0x00, 0x00]));
        assert_eq!(encode("jump", "(p5)"), Ok(vec![0x55, 0x00]));
        assert_eq!(encode("prefetch", "[p5]"), Ok(vec![0x45, 0x02]));
        assert_eq!(encode("flushinv", "[p4++]"), Ok(vec![0x6c, 0x02]));
        assert_eq!(encode("r0", "= r1"), Ok(vec![0x01, 0x30]));
        assert!(encode("jump.l", "(4)").is_ok());
        assert!(encode("call", "(8)").is_ok());
        assert!(encode("if", "cc jump (4) (bp)").is_ok());
        assert!(encode("if", "cc r0 = r1").is_ok());
        assert!(encode("if", "!cc p0 = p1").is_ok());
        assert!(encode("r0", ">>>= r1").is_ok());
        assert!(encode("r0", ">>>= 4").is_ok());
        assert!(encode("r0", "+= -4").is_ok());
        assert!(encode("p0", "+= 4").is_ok());
        assert!(encode("p0", "-= p1").is_ok());
        assert!(encode("r0", "*= r1").is_ok());
        assert!(encode("cc", "= r0 < r1 (iu)").is_ok());
        assert!(encode("cc", "= r0 <= 7 (iu)").is_ok());
        assert!(encode("cc", "= p0 == p1").is_ok());
        assert!(encode("r0", "= -r1").is_ok());
        assert!(encode("r0", "= 1000 (x)").is_ok());
        assert!(encode("r0", "= -1000 (x)").is_ok());
        assert!(encode("i0", "= 0 (x)").is_ok());
        assert!(encode("jump", "(bad)").is_err());
        assert!(encode("call", "(bad)").is_err());
        assert!(encode("r0", "== r1").is_err());
        assert!(encode("r0", "= r1 <<< 3").is_ok());
        assert!(encode("r0", "= r1 >> 3").is_ok());
        assert!(encode("p0", "= p1 << 2").is_ok());
        assert!(encode("p0", "= p1 >> 2").is_ok());
        assert!(encode("p0", "= p1 + p2").is_ok());
        assert!(encode("r0", "= r1 + r2").is_ok());
        assert!(encode("r0.l", "= w [i0]").is_ok());
        assert!(encode("r0.h", "= w [i1++]").is_ok());
        assert!(encode("r0", "= [i2--]").is_ok());
        assert!(encode("[i0]", "= r0").is_ok());
        assert!(encode("w[p0]", "= r0").is_ok());
        assert!(encode("r0", "= w[p0] (z)").is_ok());
        assert!(encode("r0", "= b[p0] (z)").is_ok());
        assert!(encode("b[p0]", "= r0").is_ok());
        assert!(encode("rets", "= [sp++]").is_ok());
        assert!(encode("[--sp]", "= (r7:4)").is_ok());
        assert!(encode("[--sp]", "= (p5:2)").is_ok());
        for reg in [
            "r7", "p4", "p5", "i3", "m0", "m1", "m2", "m3", "b0", "b1", "b2", "b3", "l0", "l1",
            "l2", "l3", "a0.x", "a0.w", "a1.x", "a1.w", "astat", "lc0", "lt0", "lb0", "lc1", "lt1",
            "lb1", "cycles", "cycles2", "usp", "seqstat", "syscfg", "reti", "retx", "retn", "rete",
            "emudat",
        ] {
            assert!(encode("dbg", reg).is_ok(), "{reg}");
        }
    }

    #[test]
    fn rejects_invalid_and_unseeded_forms() {
        assert_eq!(
            encode("trap", "").err().map(|error| error.kind()),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert!(encode("link", "3").is_err());
        assert!(encode("dbg", "bad").is_err());
        assert!(encode("if", "bad jump (0)").is_err());
        assert!(encode("if", "cc jump (1)").is_err());
        assert!(encode("if", "cc bogus").is_err());
        assert!(encode("jump.s", "(1)").is_err());
        assert!(encode("jump.l", "(1)").is_err());
        assert!(encode("r0", ">>>= 32").is_err());
        assert!(encode("r0", "+= 100").is_err());
        assert!(encode("i0", "+= 1").is_err());
        assert!(encode("cc", "= r0 != r1").is_err());
        assert!(encode("cc", "= r0 == 9").is_err());
        assert!(encode("cc", "= i0 == i1").is_err());
        assert!(encode("[--sp]", "= ()").is_err());
        assert!(encode("[--sp]", "= (bad)").is_err());
        assert!(encode("r0", "= [p0] (z)").is_err());
        assert!(encode("i0", "= [p0]").is_err());
        assert!(encode("[p0]", "= i0").is_err());
        assert!(encode("r0", "= rot r1 by 40").is_err());
        assert!(encode("r0", "= 0x10000 (z)").is_err());
        assert!(encode("r0", "= r1 >>> 33").is_err());
        assert!(encode("r0", "= r1 <<< 32").is_err());
        assert!(encode("p0", "= p1 << 3").is_err());
        assert!(encode("r0", "= r1 << 32").is_err());
        assert!(encode("p0", "= p1 >> 3").is_err());
        assert!(encode("r0", "= r1 >> 33").is_err());
        assert!(encode("r0", "= r1 * r2").is_err());
        assert!(encode("r0", "= r1 * r2 (ns)").is_err());
        assert!(encode("r0", "= [m0]").is_err());
        assert!(encode("link", "+4").is_err());
        assert!(encode("link", "0x80000000000000000000000000000000").is_err());
        assert!(encode("link", "-4").is_err());
        assert!(encode("link", "0x40000").is_err());
        assert!(encode("jump.s", "(4096)").is_err());
        assert!(encode("jump.l", "(0x1000000)").is_err());
        assert!(encode("if", "cc jump (1024)").is_err());
        assert!(encode("rets", "= [sp]").is_err());
        assert!(encode("r0", "= -p0").is_err());
        assert_eq!(nibble(16), '?');
    }

    #[test]
    fn normalization_parsing_and_error_contract_are_complete() {
        for (input, expected) in [("jump", "2"), ("call", "4")] {
            let mut mnemonic = String::from(input);
            let mut operand = format!("(pc+{expected})");
            normalize_gas_form(&mut mnemonic, &mut operand);
            assert_eq!(mnemonic, format!("{input}_pc"));
            assert_eq!(operand, expected);
        }
        assert!(encode("cli", "r3").is_ok());
        assert!(encode("raise", "#2").is_ok());
        assert!(encode("insn16", "$0x1234").is_ok());
        assert!(encode("cli", "x3").is_err());

        for (text, expected) in [
            ("#42", Ok(42)),
            ("$0x2a", Ok(42)),
            ("-0x2a", Ok(-42)),
            ("+42", Err(Error::new(ErrorKind::UnsupportedForm))),
            (
                "0x80000000000000000000000000000000",
                Err(Error::new(ErrorKind::UnsupportedForm)),
            ),
            ("invalid", Err(Error::new(ErrorKind::UnsupportedForm))),
        ] {
            assert_eq!(parse_integer(text), expected);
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
                stratum_asm::Error::Unsupported("mode"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::Backend,
            ),
            (stratum_asm::Error::UnknownItem, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}
