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

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an ARC GAS adapter failure.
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

/// An ARC GAS adapter failure.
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

/// Convenience result alias for fallible ARC GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

const BACKEND_CONTROL_MNEMONICS: &[&str] = &[
    "nop", "nop_s", "brk", "brk_s", "rtie", "sync", "sleep", "j", "jl", "j_s", "jl_s", "insn16",
    ".short", "insn32", ".word", ".long", "insn", ".insn", ".inst",
];

/// Encodes a single ARC instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown or the operand form is unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let operand_text = operands.trim();
    if BACKEND_CONTROL_MNEMONICS.contains(&mnemonic_text.as_str())
        && let Ok(bytes) = encode_via_backend(&mnemonic_text, operand_text)
    {
        return Ok(bytes);
    }
    let parsed = parse_operands(operand_text)?;
    encode::encode_arcv2(&mnemonic_text, &parsed)
}

fn encode_via_backend(mnemonic_text: &str, operand_text: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::arc());
    let mnemonic = module.intern(mnemonic_text)?;
    let mut instruction = Instruction::new(0, mnemonic);
    if !operand_text.is_empty() {
        let lower = operand_text.to_ascii_lowercase();
        let inner = lower
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'))
            .map_or(lower.as_str(), str::trim);
        if let Some(index) = register_index(inner) {
            instruction.operands.push(Operand::Register(Register {
                name: module.intern(inner)?,
                class: Some(module.intern("gpr")?),
                index: Some(u16::from(index)),
            }));
        } else {
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(parse_integer(inner)?)));
        }
    }
    Ok(stratum_asm_arc::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(text: &str) -> Result<Vec<encode::Operand>> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0;
    for (index, ch) in text.char_indices() {
        match ch {
            '[' => depth = depth.saturating_add(1),
            ']' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
            }
            ',' if depth == 0 => {
                parts.push(text.split_at(index).0.split_at(start).1.trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    parts.push(text.split_at(start).1.trim());
    parts.into_iter().map(parse_operand).collect()
}

fn parse_operand(text: &str) -> Result<encode::Operand> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let mut items = inner.split(',').map(str::trim);
        let first = items.next().ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let base = register_index(first).ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
        let second = items.next();
        if items.next().is_some() {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return match second {
            None => Ok(encode::Operand::Mem { base, offset: 0 }),
            Some(off_str) => {
                if let Some(index) = register_index(off_str) {
                    Ok(encode::Operand::MemReg { base, index })
                } else {
                    Ok(encode::Operand::Mem {
                        base,
                        offset: parse_integer(off_str)?,
                    })
                }
            }
        };
    }
    if let Some(reg) = register_index(&lower) {
        return Ok(encode::Operand::Reg(reg));
    }
    Ok(encode::Operand::Imm(parse_integer(&lower)?))
}

fn register_index(name: &str) -> Option<u8> {
    let name = name.trim().trim_start_matches('%');
    Some(match name {
        "gp" => 26,
        "fp" => 27,
        "sp" => 28,
        "ilink" | "ilink1" => 29,
        "ilink2" => 30,
        "blink" => 31,
        "lp_count" => 60,
        "pcl" => 63,
        _ => {
            let digits = name.strip_prefix('r')?;
            let index = digits.parse::<u8>().ok()?;
            if index <= 31 { index } else { return None }
        }
    })
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text
        .trim()
        .strip_prefix('#')
        .or_else(|| text.trim().strip_prefix('$'))
        .unwrap_or_else(|| text.trim());
    let (negative, digits) = text
        .strip_prefix('-')
        .map_or((false, text), |digits| (true, digits));
    let (radix, digits) = digits
        .strip_prefix("0x")
        .map_or((10, digits), |digits| (16, digits));
    let value =
        i128::from_str_radix(digits, radix).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
    if negative {
        value
            .checked_neg()
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorKind, encode, parse_integer, parse_operand, parse_operands, register_index,
    };
    use alloc::{format, string::String, vec::Vec};
    use core::error::Error as _;

    const ARC_CORE_FIXTURE: &str = include_str!("../../../../fixtures/gas/arc/insn/core.txt");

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
    fn replays_all_arc_core_fixtures() {
        let mut count = 0_usize;
        for (line_number, raw_line) in ARC_CORE_FIXTURE.lines().enumerate() {
            let line = raw_line.trim();
            if matches!(line.as_bytes().first(), None | Some(b'#')) {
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
    fn encodes_extended_arcv2_and_compact_forms() {
        assert_eq!(encode("nop", "").unwrap(), [0x4a, 0x26, 0x00, 0x70]);
        assert_eq!(encode("j", "[r0]").unwrap(), [0x20, 0x20, 0x00, 0x00]);
        assert_eq!(encode("sleep", "0").unwrap(), [0x6f, 0x21, 0x3f, 0x00]);
        assert!(encode("add.f", "r0,r1,r2").is_ok());
        assert!(encode("add.eq", "r0,r0,r1").is_ok());
        assert!(encode("add.ne", "r0,r0,5").is_ok());
        assert!(encode("add.gt", "r0,r0,0x123456").is_ok());
        assert!(encode("add", "r0,r0,-10").is_ok());
        assert!(encode("add", "r0,r1,0x123456").is_ok());
        assert!(encode("mov.f", "r0,5").is_ok());
        assert!(encode("mov", "r0,-10").is_ok());
        assert!(encode("mov", "r0,0x123456").is_ok());
        assert!(encode("mov.eq", "r0,r1").is_ok());
        assert!(encode("mov.eq", "r0,5").is_ok());
        assert!(encode("mov.eq", "r0,0x123456").is_ok());
        assert!(encode("cmp", "r0,5").is_ok());
        assert!(encode("cmp", "r0,-10").is_ok());
        assert!(encode("cmp", "r0,0x123456").is_ok());
        assert!(encode("cmp.eq", "r0,r1").is_ok());
        assert!(encode("cmp.eq", "r0,5").is_ok());
        assert!(encode("cmp.eq", "r0,0x123456").is_ok());
        assert!(encode("rcmp", "r0,r1").is_ok());
        assert!(encode("btst", "r0,3").is_ok());
        assert!(encode("flag", "r1").is_ok());
        assert!(encode("flag", "-10").is_ok());
        assert!(encode("flag", "0x123456").is_ok());
        assert!(encode("flag.eq", "r1").is_ok());
        assert!(encode("flag.eq", "1").is_ok());
        assert!(encode("lp.eq", "4").is_ok());
        assert!(encode("j.d", "[blink]").is_ok());
        assert!(encode("j.d", "4").is_ok());
        assert!(encode("jl.d", "0x123456").is_ok());
        assert!(encode("j.eq", "[r1]").is_ok());
        assert!(encode("j.eq", "4").is_ok());
        assert!(encode("j.eq", "0x123456").is_ok());
        assert!(encode("j", "0x123456").is_ok());
        assert!(encode("ld.x.ab.di", "r0,[r1,4]").is_ok());
        assert!(encode("ldh.aw", "r0,[r1,-4]").is_ok());
        assert!(encode("st.as", "r0,[sp,4]").is_ok());
        assert!(encode("bl.d", "8").is_ok());
        assert!(encode("bleq", "8").is_ok());
        assert!(encode("bl.ne", "8").is_ok());
        assert!(encode("b.ge", "4").is_ok());
        assert!(encode("bpl", "4").is_ok());
        assert!(encode("bmi", "4").is_ok());
        assert!(encode("bcs", "4").is_ok());
        assert!(encode("bcc", "4").is_ok());
        assert!(encode("bvs", "4").is_ok());
        assert!(encode("bvc", "4").is_ok());
        assert!(encode("bgt", "4").is_ok());
        assert!(encode("blt", "4").is_ok());
        assert!(encode("ble", "4").is_ok());
        assert!(encode("bhi", "4").is_ok());
        assert!(encode("bls", "4").is_ok());
        assert!(encode("bpnz", "4").is_ok());
        assert!(encode("bal", "4").is_ok());
        for mnemonic in [
            "adc", "sbc", "rsub", "bset", "bclr", "bxor", "bmsk", "add1", "add2", "add3", "sub1",
            "sub2", "sub3", "mpy", "mpym", "mpymu", "mpyu", "div", "divu", "rem", "remu",
        ] {
            assert!(encode(mnemonic, "r0,r1,r2").is_ok(), "{mnemonic}");
        }
        for mnemonic in [
            "asl", "asr", "lsr", "ror", "rrc", "sexb", "sexh", "extb", "exth", "rlc", "rol",
        ] {
            assert!(encode(mnemonic, "r0,r1").is_ok(), "{mnemonic}");
        }
        assert!(encode("abs", "r0,5").is_ok());
        assert!(encode("abs", "r0,0x123456").is_ok());
    }

    #[test]
    fn encodes_extended_arcv2_compact_forms() {
        // Compact 16-bit forms
        assert!(encode("add_s", "r0,r0,r20").is_ok());
        assert!(encode("add_s", "sp,sp,4").is_ok());
        assert!(encode("add_s", "r0,sp,4").is_ok());
        assert!(encode("add_s", "r0,r0,32").is_ok());
        assert!(encode("add_s", "r0,r1,3").is_ok());
        assert!(encode("sub_s", "r0,r0,r1").is_ok());
        assert!(encode("sub_s", "sp,sp,4").is_ok());
        assert!(encode("sub_s", "r0,r0,8").is_ok());
        assert!(encode("sub_s", "r0,r1,3").is_ok());
        assert!(encode("mov_s", "r0,lp_count").is_ok());
        assert!(encode("mov_s", "lp_count,r0").is_ok());
        assert!(encode("mov_s", "r0,42").is_ok());
        assert!(encode("cmp_s", "r0,42").is_ok());
        assert!(encode("ld_s", "r0,[r1,r2]").is_ok());
        assert!(encode("ldb_s", "r0,[r1,r2]").is_ok());
        assert!(encode("ldh_s", "r0,[r1,r2]").is_ok());
        assert!(encode("ld_s", "r0,[sp,4]").is_ok());
        assert!(encode("ldb_s", "r0,[sp,4]").is_ok());
        assert!(encode("ld_s", "r1,[r2,4]").is_ok());
        assert!(encode("ldb_s", "r1,[r2,3]").is_ok());
        assert!(encode("ldh_s", "r1,[r2,2]").is_ok());
        assert!(encode("ldh_s.x", "r1,[r2,2]").is_ok());
        assert!(encode("st_s", "r0,[sp,4]").is_ok());
        assert!(encode("stb_s", "r0,[sp,4]").is_ok());
        assert!(encode("stb_s", "r0,[r1,3]").is_ok());
        assert!(encode("sth_s", "r0,[r1,2]").is_ok());
        assert!(encode("push_s", "blink").is_ok());
        assert!(encode("pop_s", "blink").is_ok());
        assert!(encode("beq_s", "4").is_ok());
        assert!(encode("bne_s", "4").is_ok());
        assert!(encode("bl_s", "4").is_ok());
        for m in [
            "tst_s", "sexb_s", "sexh_s", "extb_s", "exth_s", "abs_s", "not_s", "neg_s", "asl_s",
            "asr_s", "lsr_s",
        ] {
            assert!(encode(m, "r0,r1").is_ok(), "{m}");
        }
        for m in ["and_s", "or_s", "bic_s", "xor_s", "asl_s", "lsr_s", "asr_s"] {
            assert!(encode(m, "r0,r0,r1").is_ok(), "{m}");
        }
        for m in ["asl_s", "lsr_s", "asr_s"] {
            assert!(encode(m, "r0,r0,3").is_ok(), "{m}");
        }
    }

    #[test]
    fn rejects_invalid_and_unseeded_forms() {
        assert_eq!(
            encode("trap0", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("add.bad", "r0,r1,r2").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("bogus_s", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert!(encode("add_s.f", "r0,r1,r2").is_err());
        assert!(encode("b", "1").is_err());
        assert!(encode("b", "r0").is_err());
        assert!(encode("bl", "2").is_err());
        assert!(encode("b", "0x2000000").is_err());
        assert!(encode("beq", "0x200000").is_err());
        assert!(encode("bl", "0x2000000").is_err());
        assert!(encode("bleq", "0x200000").is_err());
        assert!(encode("ld", "r0,[r1,500]").is_err());
        assert!(encode("ld", "r0,r1").is_err());
        assert!(encode("add.eq", "r0,r1,r2").is_err());
        assert!(encode("add", "r0,r1,[r2]").is_err());
        assert!(encode("add.eq", "r0,r0,[r2]").is_err());
        assert!(encode("mov", "r0,[r1]").is_err());
        assert!(encode("mov.eq", "r0,[r1]").is_err());
        assert!(encode("mov", "r0").is_err());
        assert!(encode("neg", "r0").is_err());
        assert!(encode("cmp", "r0").is_err());
        assert!(encode("cmp", "r0,[r1]").is_err());
        assert!(encode("cmp.eq", "r0,[r1]").is_err());
        assert!(encode("abs", "r0,[r1]").is_err());
        assert!(encode("abs", "[r0],r1").is_err());
        assert!(encode("flag", "").is_err());
        assert!(encode("flag", "[r0]").is_err());
        assert!(encode("flag.eq", "[r0]").is_err());
        assert!(encode("lp", "1").is_err());
        assert!(encode("lp", "r0").is_err());
        assert!(encode("j.d", "").is_err());
        assert!(encode("j.d", "[r0,4]").is_err());
        assert!(encode("add", "r0,r1").is_err());
        assert!(encode("add_s", "r4,r5,r6").is_err());
        assert!(encode("add_s", "r0,r1,100").is_err());
        assert!(encode("add_s", "r0").is_err());
        assert!(encode("sub_s", "r0,r1,100").is_err());
        assert!(encode("sub_s", "r0").is_err());
        assert!(encode("mov_s", "r0").is_err());
        assert!(encode("cmp_s", "r0").is_err());
        assert!(encode("ld_s", "r0").is_err());
        assert!(encode("ldh_s", "r0,[sp,4]").is_err());
        assert!(encode("ld_s.x", "r1,[r2,4]").is_err());
        assert!(encode("ld_s", "r1,[r2,3]").is_err());
        assert!(encode("st_s", "r0").is_err());
        assert!(encode("sth_s", "r0,[sp,4]").is_err());
        assert!(encode("st_s", "r0,[r1,3]").is_err());
        assert!(encode("push_s", "4").is_err());
        assert!(encode("b_s", "1").is_err());
        assert!(encode("b_s", "600").is_err());
        assert!(encode("beq_s", "600").is_err());
        assert!(encode("bne_s", "600").is_err());
        assert!(encode("bl_s", "2").is_err());
        assert!(encode("b_s", "r0").is_err());
        assert!(encode("and_s", "r0,r1").is_err());
        assert!(encode("tst_s", "r0,r0,r1").is_err());
        assert!(encode("and_s", "r0,r0,1").is_err());
        assert!(encode("and_s", "r0").is_err());
        assert!(encode("add", "r0,r1,0x100000000").is_err());
        assert!(encode("add", "r0,r1,-2147483648").is_ok());
    }

    #[test]
    fn operand_integer_and_error_contracts_cover_every_path() {
        assert_eq!(encode(" J ", " [ R0 ] ").unwrap(), [0x20, 0x20, 0x00, 0x00]);
        assert_eq!(encode("ld_s", "r1, [sp, 4]").unwrap(), [0x01, 0xc1]);
        assert!(parse_operands("[r0").is_err());
        assert!(parse_operands("r0]").is_err());
        assert!(parse_operand("[r0,1,2]").is_err());
        assert!(parse_operand("[bad]").is_err());
        assert!(parse_operand("bad").is_err());
        assert_eq!(register_index("gp"), Some(26));
        assert_eq!(register_index("fp"), Some(27));
        assert_eq!(register_index("sp"), Some(28));
        assert_eq!(register_index("ilink"), Some(29));
        assert_eq!(register_index("ilink2"), Some(30));
        assert_eq!(register_index("blink"), Some(31));
        assert_eq!(register_index("lp_count"), Some(60));
        assert_eq!(register_index("pcl"), Some(63));
        assert_eq!(register_index("r32"), None);
        assert_eq!(nibble(16), '?');

        for (text, expected) in [
            ("42", 42),
            ("#42", 42),
            ("$42", 42),
            ("-42", -42),
            ("0x2a", 42),
        ] {
            assert_eq!(parse_integer(text).unwrap(), expected);
        }
        for text in [
            "",
            "bad",
            "0xg",
            "--170141183460469231731687303715884105728",
            "-170141183460469231731687303715884105728",
        ] {
            assert!(parse_integer(text).is_err(), "{text}");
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
                stratum_asm::Error::Unsupported("operand"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::Backend,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
        let _keep: Vec<u8> = Vec::new();
    }

    #[test]
    fn covers_remaining_arcv2_and_compact_branches() {
        assert_eq!(
            encode("add_s.aw", "r0,r1,r2").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add_s.eq", "r0,r1,r2").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(encode("add", "r0,r0,0x123456").unwrap().len(), 8);
        assert!(encode("add_s", "sp,sp,128").is_err());
        assert!(encode("add_s", "sp,sp,2").is_err());
        assert!(encode("add_s", "r0,r0,200").is_err());
        assert!(encode("sub_s", "sp,r0,4").is_err());
        assert!(encode("sub_s", "sp,sp,128").is_err());
        assert!(encode("sub_s", "sp,sp,2").is_err());
        assert!(encode("sub_s", "r0,r0,40").is_err());
        assert!(encode("ld_s", "r0,[pcl,0]").is_err());
        assert_eq!(encode("ld_s", "r0,[r1,32]").unwrap(), [0x08, 0x81]);
        assert!(encode("ld_s", "r0,[r1,2]").is_err());
        assert!(encode("ldh_s.x", "r0,[sp,4]").is_err());
        assert!(encode("ld_s", "r1,[sp,2]").is_err());
        assert!(encode("ld_s", "r1,[sp,-4]").is_err());
        assert!(encode("ld_s", "r1,[sp,128]").is_err());
        assert!(encode("ld_s", "r1,[r2,-4]").is_err());
        assert!(encode("st_s", "r0,[sp,2]").is_err());
        assert!(encode("st_s", "r0,[sp,-4]").is_err());
        assert!(encode("st_s", "r0,[sp,128]").is_err());
        assert!(encode("st_s", "r0,[r1,-4]").is_err());
        assert!(encode("bl_s", "4096").is_err());
        assert!(encode("and_s", "r0,r1,r2").is_err());
        assert!(encode("asl_s", "r0,r1,3").is_err());
    }
}
