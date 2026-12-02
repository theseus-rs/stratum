#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod h8sx;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Instruction, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an H8/300 GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is outside the covered ISA forms.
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

/// An H8/300 GAS adapter failure.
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

/// Convenience result alias for fallible H8/300 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes an H8/300, H8/300H, H8S, or H8SX GAS instruction into machine bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic or operand syntax cannot be encoded as a valid H8SX
/// instruction.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let lower = mnemonic.trim().to_ascii_lowercase();
    if operands.trim().is_empty()
        && matches!(lower.as_str(), "nop" | "sleep" | "rts" | "rte" | "eepmov")
    {
        let mut module = AsmModule::from_target_spec(TargetSpec::h8300());
        let sym = module.intern(&lower)?;
        let instruction = Instruction::new(0, sym);
        return Ok(stratum_asm_h8300::backend().encode_instruction(&module, &instruction)?);
    }
    h8sx::encode_instruction(&lower, operands)
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, h8sx};
    use alloc::{format, vec, vec::Vec};
    use core::error::Error as _;

    #[test]
    fn encodes_representative_h8300_forms() {
        assert_eq!(encode("nop", ""), Ok(vec![0x00, 0x00]));
        assert_eq!(encode("sleep", ""), Ok(vec![0x01, 0x80]));
        assert_eq!(encode("eepmov", ""), Ok(vec![0x7b, 0x5c, 0x59, 0x8f]));
        assert_eq!(encode("rts", ""), Ok(vec![0x54, 0x70]));
        assert_eq!(encode("rte", ""), Ok(vec![0x56, 0x70]));
        assert_eq!(encode("mov.b", "#0x12:8,r3h"), Ok(vec![0xf3, 0x12]));
    }

    #[test]
    fn rejects_unseeded_forms() {
        let error = encode("unknown", "");
        assert_eq!(
            error.err().map(|err| err.kind()),
            Some(ErrorKind::UnknownMnemonic)
        );
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/h8300/insn/core.txt");
        let mut total = 0_usize;
        for (expected_hex, insn) in fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
        {
            let (mnemonic, operands) = insn
                .split_once(char::is_whitespace)
                .map_or((insn, ""), |(m, o)| (m, o.trim()));
            total += 1;
            let expected: Vec<u8> = (0..expected_hex.len())
                .step_by(2)
                .map(|idx| {
                    u8::from_str_radix(expected_hex.get(idx..idx + 2).unwrap_or(""), 16)
                        .unwrap_or(0)
                })
                .collect();
            assert_eq!(encode(mnemonic, operands), Ok(expected), "{insn}");
        }
        assert_eq!(total, 93);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all H8SX edge and error paths in one test"
    )]
    fn covers_h8sx_edge_and_error_paths() {
        assert_eq!(
            encode("nop", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("eepmov.l", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("movmd", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode(".byte", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("mov.q", "r0,r1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert_eq!(
            encode("bra", "r0.q").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "badop,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "@(0,r0.q),r0l")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(encode("mov.w", "e0,e1"), Ok(vec![0x0d, 0x89]));
        assert_eq!(
            encode("mov.b", "r0x,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "r0,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "@(0x10000,er0),r0l"),
            Ok(vec![0x78, 0x00, 0x6a, 0x28, 0x00, 0x01, 0x00, 0x00])
        );
        assert_eq!(
            encode("mov.b", "@0x100,r0l"),
            Ok(vec![0x6a, 0x08, 0x01, 0x00])
        );
        assert_eq!(
            encode("mov.b", "@0x100000,r0l"),
            Ok(vec![0x6a, 0x28, 0x00, 0x10, 0x00, 0x00])
        );
        assert_eq!(
            encode("mov.l", "@0x100000:32,er0"),
            Ok(vec![0x01, 0x00, 0x6b, 0x20, 0x00, 0x10, 0x00, 0x00])
        );
        assert_eq!(
            encode("mov.l", "er0,@0x100000:32"),
            Ok(vec![0x01, 0x00, 0x6b, 0xa0, 0x00, 0x10, 0x00, 0x00])
        );
        assert_eq!(
            encode("mov.b", "@(0:2,er0),r0l")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "@(0:7,er0),r0l")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "@0:7,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "@(0:7,r0l.b),r0l")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.b", "@(0x10000,r0l.b),r0l"),
            Ok(vec![0x78, 0x01, 0x6a, 0x28, 0x00, 0x01, 0x00, 0x00])
        );
        assert_eq!(
            encode("mov.b", "@0x12:8,@er0")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("sub.b", "#1,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add", "@er0,@er1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(encode("add", "r0,r1"), Ok(vec![0x09, 0x01]));
        assert_eq!(
            encode("add.l", "#1:3,@er0"),
            Ok(vec![0x01, 0x04, 0x69, 0x08, 0x0a, 0x98])
        );
        assert_eq!(
            encode("sub.l", "#1:3,@er0"),
            Ok(vec![0x01, 0x04, 0x69, 0x08, 0x1a, 0x98])
        );
        assert_eq!(
            encode("cmp.l", "#1:3,@er0"),
            Ok(vec![0x01, 0x04, 0x69, 0x08, 0x1f, 0x98])
        );
        assert_eq!(
            encode("mov.b", "#1:4,@0x10:8")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.w", "#1:4,@0x10:8")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add.w", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add.l", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.w", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.l", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("addx.b", "r0,r1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("addx.w", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("addx.l", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("adds", "#3,er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("adds", "er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("inc.w", "#3,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("inc.l", "#3,er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("inc", "er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("daa.w", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("daa", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("neg.b", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("exts.l", "#3,er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("exts.b", "r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("exts.w", "r0,r1,r2").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("shll.b", "#32,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("shll.b", "@er0,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("shll.b", "r0l,r1l,r2l")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("shll.b", "#5:5,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("shll.b", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("bset", "#8,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("bset", "r0,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("bset", "#0,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("band", "#8,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("band", "r0l,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("band", "#0,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("bstz", "#8,@er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("bstz", "#0,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("bfld", "r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("bfst", "r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mulxu.b", "r0,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mulxu.l", "r0,er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mulu.b", "r0l,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mulu.w", "r0l,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add.w", "x0,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mac", "@er0,@er1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ldmac", "er0,ccr").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ldmac", "r0,mach").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("stmac", "ccr,er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("stmac", "mach,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("andc", "#1,mach").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("andc", "r0l,ccr").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ldc", "#1,mach").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ldc", "r0,ccr").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ldc", "r0l,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("stc", "mach,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("stc", "ccr,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("stc", "r0l,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("push", "r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("stm", "er0-er4,@-sp")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("stm", "er0-er1,@er0")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ldm", "@er0,er0-er1")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("rts/l", "er0-er4").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("rts/l", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("jmp", "er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("bra", "er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("movfpe", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("movtpe", "r0l,r1l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("tas", "er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("trapa", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("trapa", "#4").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(encode("add.l", "#1,er0").err(), None);
        assert_eq!(
            encode("mov.b", "r8h,r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.w", "x0,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.l", "er8,er0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("neg.b", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("add.b", "r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert!(encode("mov.b", "@(16,r0l.b),r1l").is_ok());
        assert_eq!(
            encode("neg.w", "@0x10:8").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add.w", "@0x10:8,@er1")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add.w", "@0x10:8,r0")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("addx.b", "@(16:16,er0),r0l")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add.b", "r0,r1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(encode("and.w", "#1:3,r0").map(|b| b.len()), Ok(4));
        assert_eq!(
            encode("mov.w", "@0x10:8,r0")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mov.w", "r0,@0x10:8")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("exts.w", "r0l").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(encode("shll.b", "#1,r0l"), Ok(vec![0x10, 0x08]));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all H8SX instruction forms and addressing modes"
    )]
    fn encodes_all_h8sx_forms_and_addressing_modes() {
        // Zero-operand forms directly via h8sx and encode
        assert_eq!(h8sx::encode_instruction("nop", ""), Ok(vec![0x00, 0x00]));
        assert_eq!(h8sx::encode_instruction("sleep", ""), Ok(vec![0x01, 0x80]));
        assert_eq!(h8sx::encode_instruction("rts", ""), Ok(vec![0x54, 0x70]));
        assert_eq!(h8sx::encode_instruction("rte", ""), Ok(vec![0x56, 0x70]));
        assert_eq!(encode("clrmac", ""), Ok(vec![0x01, 0xa0]));
        assert_eq!(encode("movmd.b", ""), Ok(vec![0x7b, 0x94]));
        assert_eq!(encode("movmd.w", ""), Ok(vec![0x7b, 0xa4]));
        assert_eq!(encode("movmd.l", ""), Ok(vec![0x7b, 0xb4]));

        // Raw directives
        assert_eq!(encode(".short", "0x1234"), Ok(vec![0x12, 0x34]));
        assert_eq!(encode(".word", "0x5678"), Ok(vec![0x56, 0x78]));
        assert_eq!(
            encode(".long", "0x12345678"),
            Ok(vec![0x12, 0x34, 0x56, 0x78])
        );
        assert_eq!(
            encode(".int", "0x9abcdef0"),
            Ok(vec![0x9a, 0xbc, 0xde, 0xf0])
        );

        // Register lists, returns, stm/ldm, bra/bsr
        assert!(encode("rts/l", "er0").is_ok());
        assert!(encode("rts/l", "(er0)").is_ok());
        assert!(encode("rte/l", "(er0-er2)").is_ok());
        assert!(encode("stm", "(er0-er2),@-sp").is_ok());
        assert!(encode("ldm", "@sp+,(er0-er2)").is_ok());
        assert!(encode("bra", "r0l.b").is_ok());
        assert!(encode("bra", "r0.w").is_ok());
        assert!(encode("bsr", "er0.l").is_ok());

        // DAA/DAS, INC/DEC, unary, EXT
        assert!(encode("daa", "r0l").is_ok());
        assert!(encode("das", "r0l").is_ok());
        assert!(encode("inc.w", "#2,r0").is_ok());
        assert!(encode("inc.l", "#2,er0").is_ok());
        assert!(encode("dec.w", "#1,r0").is_ok());
        assert!(encode("dec.l", "#1,er0").is_ok());
        assert!(encode("exts.l", "#2,er0").is_ok());
        assert!(encode("extu.w", "@er0").is_ok());

        // Shifts and rotates (all counts, register counts, memory target)
        for mnem in ["rotxl.b", "rotxr.b", "shal.b", "shar.b", "rotl.b", "rotr.b"] {
            assert!(encode(mnem, "r0l").is_ok(), "{mnem}");
        }
        for (mnem, ops) in [
            ("shll.b", "#2,r0l"),
            ("shll.b", "#4,r0l"),
            ("shll.w", "#4,r0"),
            ("shll.l", "#4,er0"),
            ("shll.w", "#8,r0"),
            ("shll.l", "#8,er0"),
            ("shll.l", "#16,er0"),
            ("shll.b", "#5,r0l"),
            ("shll.w", "#5,r0"),
            ("shll.l", "#5,er0"),
            ("shll.b", "r1l,r0l"),
            ("shll.w", "r1l,r0"),
            ("shll.l", "r1l,er0"),
            ("shll.b", "#1,@er0"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }

        // Bit operations and bitfield ops
        for (mnem, ops) in [
            ("bset", "r0l,r1l"),
            ("bset", "#0,@er0"),
            ("btst", "#0,@er0"),
            ("bset/eq", "#0,@er0"),
            ("bset/ne", "#0,@er0"),
            ("bclr/eq", "#0,@er0"),
            ("bclr/ne", "#0,@er0"),
            ("bor", "#0,r0l"),
            ("bor", "#0,@er0"),
            ("bior", "#0,r0l"),
            ("bxor", "#0,r0l"),
            ("bixor", "#0,r0l"),
            ("biand", "#0,r0l"),
            ("bld", "#0,r0l"),
            ("bild", "#0,r0l"),
            ("bst", "#0,r0l"),
            ("bst", "#0,@er0"),
            ("bist", "#0,r0l"),
            ("bstz", "#0,@er0"),
            ("bistz", "#0,@er0"),
            ("bfld", "#0x0f,@er0,r0l"),
            ("bfst", "r0l,#0x0f,@er0"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }

        // Mul/div/mac/control/misc
        for (mnem, ops) in [
            ("mulxu.b", "#3,r0"),
            ("mulxs.b", "#3,r0"),
            ("mulxs.b", "r0l,r1"),
            ("mulxs.w", "r0,er1"),
            ("mulu.w", "#3,r0"),
            ("mulu.w", "r0,r1"),
            ("mulu.l", "er0,er1"),
            ("muls.w", "r0,r1"),
            ("muls.l", "#3,er0"),
            ("muls.l", "er0,er1"),
            ("mulu/u.l", "er0,er1"),
            ("muls/u.l", "er0,er1"),
            ("divxs.b", "r0l,r1"),
            ("divxs.w", "r0,er1"),
            ("divu.w", "r0,r1"),
            ("divs.l", "er0,er1"),
            ("mac", "@er0+,@er1+"),
            ("ldmac", "er0,mach"),
            ("ldmac", "er0,macl"),
            ("stmac", "mach,er0"),
            ("stmac", "macl,er0"),
            ("andc", "#1,ccr"),
            ("orc", "#1,exr"),
            ("xorc", "#1,ccr"),
            ("ldc", "#1,ccr"),
            ("ldc", "#1,exr"),
            ("ldc", "r0l,ccr"),
            ("ldc", "@er0,exr"),
            ("stc", "ccr,r0l"),
            ("stc", "exr,@er0"),
            ("movfpe", "@0x100:16,r0l"),
            ("movtpe", "r0l,@0x100:16"),
            ("tas", "@er0"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }

        // ALU byte/word/long forms + AluOp::code + infer_alu_size(Reg32)
        for (mnem, ops) in [
            ("add", "er0,er1"),
            ("cmp.w", "#1,r0"),
            ("sub.w", "#1,r0"),
            ("or.w", "#1,r0"),
            ("xor.w", "#1,r0"),
            ("add.b", "#1,@er0"),
            ("sub.b", "#1,@er0"),
            ("add.b", "r0l,@er0"),
            ("add.b", "r0l,@(1,er0)"),
            ("add.b", "@er0,r0l"),
            ("add.b", "@(1,er0),r0l"),
            ("add.b", "@er0,@er1"),
            ("add.w", "#1:3,r0"),
            ("add.w", "#1:3,@er0"),
            ("add.w", "#0x100,@er0"),
            ("add.w", "r0,@er0"),
            ("add.w", "r0,@(2,er0)"),
            ("add.w", "@er0,r0"),
            ("add.w", "@(2,er0),r0"),
            ("add.w", "@er0,@er1"),
            ("add.l", "#1:3,er0"),
            ("add.l", "#0x100:16,er0"),
            ("add.l", "#0x100:32,er0"),
            ("add.l", "#0x10000,er0"),
            ("add.l", "#0x100,@er0"),
            ("add.l", "#0x10000,@er0"),
            ("add.l", "er0,@er1"),
            ("add.l", "@er0,er1"),
            ("add.l", "@er0,@er1"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }

        // ADDX/SUBX byte/word/long
        for (mnem, ops) in [
            ("addx.b", "#1,@er0"),
            ("subx.b", "r0l,@er0"),
            ("addx.b", "@er0,r0l"),
            ("addx.b", "@er0-,r0l"),
            ("addx.b", "@0x10:8,r0l"),
            ("addx.b", "@0x100:16,r0l"),
            ("addx.b", "@0x10000:32,r0l"),
            ("addx.b", "@er0,@er1"),
            ("addx.w", "#1,r0"),
            ("addx.w", "#1,@er0"),
            ("addx.w", "r0,r1"),
            ("addx.w", "r0,@er0"),
            ("addx.w", "@er0,r0"),
            ("addx.w", "@er0,@er1"),
            ("addx.l", "#1,er0"),
            ("addx.l", "#1,@er0"),
            ("addx.l", "er0,er1"),
            ("addx.l", "er0,@er0"),
            ("addx.l", "@er0,er0"),
            ("addx.l", "@er0,@er1"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }

        // MOV byte/word/long imm/mem/load/store covering all EA modes
        for (mnem, ops) in [
            ("mov.b", "#1:4,@0x100:16"),
            ("mov.b", "#1:4,@0x10000:32"),
            ("mov.b", "#1,@er0"),
            ("mov.b", "#1,@(1:2,er0)"),
            ("mov.b", "#1,@(0x10:16,er0)"),
            ("mov.b", "#1,@(0x10:32,er0)"),
            ("mov.b", "#1,@(0x10:16,r0l.b)"),
            ("mov.b", "#1,@(0x10:32,r0.w)"),
            ("mov.b", "#1,@(0x10,er0.l)"),
            ("mov.b", "#1,@er0+"),
            ("mov.b", "#1,@+er0"),
            ("mov.b", "#1,@er0-"),
            ("mov.b", "#1,@-er0"),
            ("mov.b", "#1,@0x100:16"),
            ("mov.b", "#1,@0x10000:32"),
            ("mov.b", "@er0,@er1"),
            ("mov.w", "#1,r0"),
            ("mov.w", "#1:4,@0x100:16"),
            ("mov.w", "#1:4,@0x10000:32"),
            ("mov.w", "#1:8,@er0"),
            ("mov.w", "#1:16,@er0"),
            ("mov.w", "#1,@er0"),
            ("mov.w", "#0x1000,@er0"),
            ("mov.w", "@er0,@er1"),
            ("mov.l", "#1:3,er0"),
            ("mov.l", "#1,er0"),
            ("mov.l", "#1:8,@er0"),
            ("mov.l", "#1:16,@er0"),
            ("mov.l", "#1:32,@er0"),
            ("mov.l", "#1,@er0"),
            ("mov.l", "#0x1000,@er0"),
            ("mov.l", "#0x100000,@er0"),
            ("mov.l", "@er0,@er1"),
            // mov_load variants
            ("mov.b", "@(1,er0),r0l"),
            ("mov.b", "@(0x10,r0),r0l"),
            ("mov.w", "@(2,er0),r0"),
            ("mov.l", "@(4,er0),er0"),
            ("mov.l", "@(0x100,er0),er0"),
            ("mov.l", "@(0x10000,er0),er0"),
            ("mov.l", "@(0x10000,er0.l),er0"),
            ("mov.b", "@er0+,r0l"),
            ("mov.l", "@er0+,er0"),
            ("mov.b", "@+er0,r0l"),
            ("mov.b", "@er0-,r0l"),
            ("mov.b", "@-er0,r0l"),
            ("mov.b", "@0x10:8,r0l"),
            ("mov.l", "@0x100:16,er0"),
            // mov_store variants
            ("mov.b", "r0l,@(1,er0)"),
            ("mov.b", "r0l,@(0x100,er0)"),
            ("mov.l", "er0,@(0x100,er0)"),
            ("mov.b", "r0l,@(0x10000,er0)"),
            ("mov.l", "er0,@(0x10000,er0)"),
            ("mov.b", "r0l,@(0x10,r0l.b)"),
            ("mov.b", "r0l,@(0x10000,r0.w)"),
            ("mov.l", "er0,@(0x10000,er0.l)"),
            ("mov.b", "r0l,@-er0"),
            ("mov.l", "er0,@-er0"),
            ("mov.b", "r0l,@er0-"),
            ("mov.b", "r0l,@+er0"),
            ("mov.b", "r0l,@er0+"),
            ("mov.b", "r0l,@0x10:8"),
            ("mov.b", "r0l,@0x100:16"),
            ("mov.l", "er0,@0x100:16"),
            ("mov.b", "r0l,@0x10000:32"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }

        // RMW prefix across all EA modes & sizes (via neg)
        for (mnem, ops) in [
            ("neg.b", "@er0"),
            ("neg.w", "@er0"),
            ("neg.l", "@er0"),
            ("neg.b", "@(1,er0)"),
            ("neg.w", "@(0x100,er0)"),
            ("neg.b", "@(0x10000,er0)"),
            ("neg.l", "@(0x10000,er0)"),
            ("neg.b", "@(0x10,r0l.b)"),
            ("neg.b", "@(0x10000,r0.w)"),
            ("neg.l", "@(0x10000,er0.l)"),
            ("neg.b", "@er0+"),
            ("neg.b", "@+er0"),
            ("neg.b", "@er0-"),
            ("neg.b", "@-er0"),
            ("neg.b", "@0x10:8"),
            ("neg.b", "@0x100:16"),
            ("neg.l", "@0x100:16"),
            ("neg.b", "@0x10000:32"),
            ("neg.l", "@0x10000:32"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }

        // EA1 prefix across all EA modes & sizes (via add mem->mem)
        for (mnem, ops) in [
            ("add.b", "@(1,er0),@er1"),
            ("add.b", "@(0x100,er0),@er1"),
            ("add.b", "@(0x10000,er0),@er1"),
            ("add.l", "@(0x10000,er0),@er1"),
            ("add.b", "@(0x10,r0l.b),@er1"),
            ("add.b", "@(0x10000,r0.w),@er1"),
            ("add.l", "@(0x10000,er0.l),@er1"),
            ("add.b", "@er0+,@er1"),
            ("add.b", "@+er0,@er1"),
            ("add.b", "@er0-,@er1"),
            ("add.b", "@-er0,@er1"),
            ("add.b", "@0x100:16,@er1"),
            ("add.l", "@0x100:16,@er1"),
            ("add.b", "@0x10000:32,@er1"),
            ("add.l", "@0x10000:32,@er1"),
        ] {
            assert!(encode(mnem, ops).is_ok(), "{mnem} {ops}");
        }
    }

    #[test]
    fn covers_adapter_boundaries_and_error_contract() {
        assert_eq!(encode(".byte", "0x2a"), Ok(vec![0x2a]));
        assert_eq!(h8sx::parse_int(" #+0X2a "), Ok(42));
        assert_eq!(h8sx::parse_int("-0x2a"), Ok(-42));
        assert_eq!(
            h8sx::parse_int("invalid").err().map(|err| err.kind()),
            Some(ErrorKind::UnsupportedForm)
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
            assert!(error.source().is_some());
        }

        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand count"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("operand syntax"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction name"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("target mode"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("immediate"),
                ErrorKind::Backend,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn encodes_h8sx_branch_edge_forms() {
        let cases: &[(&str, &str, &[u8])] = &[
            // Signed absolute addresses falling through @+/@- pre-inc/pre-dec register checks
            ("mov.b", "@+0x100:16,r0l", &[0x6a, 0x08, 0x01, 0x00]),
            ("mov.b", "@-0x10:16,r0l", &[0x6a, 0x08, 0xff, 0xf0]),
            // Implicit displacement width fallback (zero and unaligned displacements -> disp:16)
            ("mov.b", "@(0,er0),r0l", &[0x6e, 0x08, 0x00, 0x00]),
            ("mov.w", "@(1,er0),r0", &[0x6f, 0x00, 0x00, 0x01]),
            // Carry-bit memory-to-memory absolute EA1 prefixes (byte W16 and W32)
            (
                "addx.b",
                "@0x100:16,@er1",
                &[0x01, 0x74, 0x6a, 0x0d, 0x01, 0x00, 0x01, 0x10],
            ),
            (
                "addx.b",
                "@0x10000:32,@er1",
                &[0x01, 0x74, 0x6a, 0x2d, 0x00, 0x01, 0x00, 0x00, 0x01, 0x10],
            ),
            // Out-of-range :3 and :4 immediate widths falling back to general encodings
            ("add.w", "#8:3,r0", &[0x79, 0x10, 0x00, 0x08]),
            (
                "mov.b",
                "#16:4,@0x100:16",
                &[0x01, 0x7d, 0x40, 0x10, 0x01, 0x00],
            ),
            ("mov.b", "#1:4,@er0", &[0x01, 0x7d, 0x00, 0x01]),
            (
                "mov.w",
                "#16:4,@0x100:16",
                &[0x01, 0x5d, 0x40, 0x10, 0x01, 0x00],
            ),
            ("mov.w", "#1:4,@er0", &[0x01, 0x5d, 0x00, 0x01]),
            ("mov.l", "#8:3,er0", &[0x7a, 0x08, 0x00, 0x08]),
            // Word and long SUBX forms
            ("subx.w", "r0,r1", &[0x01, 0x51, 0x19, 0x01]),
            ("subx.l", "er0,er1", &[0x01, 0x01, 0x1a, 0x81]),
            // Shift #4/#8/#16 falling through to general #imm5 prefix
            ("shal.b", "#4,r0l", &[0x03, 0x84, 0x10, 0x88]),
            ("shal.w", "#8,r0", &[0x03, 0x88, 0x10, 0x90]),
            ("shll.b", "#8,r0l", &[0x03, 0x88, 0x10, 0x08]),
            ("shal.l", "#16,er0", &[0x03, 0x90, 0x10, 0xb0]),
            ("shll.w", "#16,r0", &[0x03, 0x90, 0x10, 0x10]),
        ];
        for &(mnem, ops, expected) in cases {
            assert_eq!(encode(mnem, ops), Ok(expected.to_vec()), "{mnem} {ops}");
        }
    }

    #[test]
    fn rejects_h8sx_branch_mismatch_forms() {
        let cases = [
            // Non-er hyphenated operand and overlong er register name
            ("mov.b", "r0-r1,r0l"),
            ("mov.l", "er10,er0"),
            // Invalid explicit :2 short displacements (unaligned and step > 3)
            ("mov.w", "@(1:2,er0),r0"),
            ("mov.b", "@(4:2,er0),r0l"),
            // Unary / ext / shift register-width mismatches
            ("neg.w", "r0l"),
            ("neg.b", "er0"),
            ("exts.l", "r0"),
            ("exts.w", "er0"),
            ("shll.w", "r0l"),
            ("shll.b", "er0"),
            // Conditional bit op on register target
            ("bset/eq", "#0,r0l"),
            // Mul/div operand width and /u size mismatches
            ("mulxu.w", "r0l,er1"),
            ("mulu/u.w", "r0,r1"),
            ("mulu.l", "r0,er1"),
            ("mulu.w", "er0,r1"),
            // Reversed register list ranges
            ("stm", "er1-er0,@-sp"),
            ("rts/l", "er2-er0"),
        ];
        for (mnem, ops) in cases {
            assert_eq!(
                encode(mnem, ops).err().as_ref().map(Error::kind),
                Some(ErrorKind::UnsupportedForm),
                "{mnem} {ops}"
            );
        }
    }
}
