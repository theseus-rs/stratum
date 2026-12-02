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

mod lower;

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::AsmModule;
use stratum_oir::TargetSpec;

/// A classification of a CR16 GAS adapter failure.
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

/// A CR16 GAS adapter failure.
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

/// Convenience result alias for fallible CR16 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single CR16 instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown or the operand form is unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::cr16());
    let mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let operand_text = operands.trim().to_ascii_lowercase();
    lower::lower_and_encode(&mut module, &mnemonic_text, &operand_text)
}

#[cfg(test)]
mod tests {
    use super::lower::{
        PROCESSOR_REGISTERS, gpr_index, parse_gpr, parse_integer, parse_processor_register,
        parse_register_pair, split_top_level,
    };
    use super::{Error, ErrorKind, encode};
    use alloc::{format, string::String, vec};
    use core::error::Error as _;
    use stratum_asm::AsmModule;
    use stratum_oir::TargetSpec;

    const CR16_CORE_FIXTURE: &str = include_str!("../../../../fixtures/gas/cr16/insn/core.txt");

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
    fn replays_cr16_core_fixtures() {
        let mut exact = 0_usize;
        for (line_number, raw_line) in CR16_CORE_FIXTURE.lines().enumerate() {
            let line = raw_line.trim();
            if line.starts_with('#') {
                continue;
            }
            let (expected_hex, insn) = line.split_once('\t').unwrap();
            let mut parts = insn.splitn(2, char::is_whitespace);
            let mnemonic = parts.next().unwrap_or("");
            let operands = parts.next().unwrap_or("").trim();
            let actual_bytes = encode(mnemonic, operands).unwrap();
            let actual_hex = hex(&actual_bytes);
            let line_no = line_number + 1;
            assert_eq!(
                actual_hex, expected_hex,
                "fixture line {line_no}: `{insn}` expected {expected_hex}, got {actual_hex}"
            );
            exact += 1;
        }
        assert_eq!(exact, 113);
    }

    #[test]
    fn encodes_typed_cr16_forms() {
        assert_eq!(encode("nop", ""), Ok(vec![0x00, 0x2c]));
        assert_eq!(encode("addb", "$0xf,r1"), Ok(vec![0xf1, 0x30]));
        assert_eq!(encode("addd", "$0xf,(r2,r1)"), Ok(vec![0xf1, 0x60]));
        assert_eq!(
            encode("addd", "$0xffff,(r2,r1)"),
            Ok(vec![0x10, 0x04, 0xff, 0xff])
        );
        assert_eq!(
            encode("addd", "$0xfffff,(r2,r1)"),
            Ok(vec![0x1f, 0x04, 0xff, 0xff])
        );
        assert_eq!(encode("addd", "(r4,r3),(r2,r1)"), Ok(vec![0x31, 0x61]));
        assert_eq!(encode("jump", "(r6,r5)"), Ok(vec![0xe5, 0x0a]));
        assert_eq!(encode("lpr", "r1,psr"), Ok(vec![0x14, 0x00, 0x91, 0x00]));
        assert_eq!(encode("ADDB", " $0xF, R1 "), Ok(vec![0xf1, 0x30]));
        assert_eq!(
            encode("andd", "$0xffffffff,(r2,r1)"),
            Ok(vec![0x41, 0x00, 0xff, 0xff, 0xff, 0xff])
        );
        assert_eq!(
            encode("ord", "$0xffffffff,(r2,r1)"),
            Ok(vec![0x51, 0x00, 0xff, 0xff, 0xff, 0xff])
        );
        assert_eq!(
            encode("xord", "$0xffffffff,(r2,r1)"),
            Ok(vec![0x61, 0x00, 0xff, 0xff, 0xff, 0xff])
        );
        assert_eq!(
            encode("subd", "$0xffffffff,(r2,r1)"),
            Ok(vec![0x31, 0x00, 0xff, 0xff, 0xff, 0xff])
        );
        assert!(encode("bal", "*+0x20").is_ok());
        assert!(encode("lshb", "$-1,r1").is_ok());
        assert!(encode("excp", "5").is_ok());
        assert!(encode("loadb", "0x4(r2),r1").is_ok());
        assert!(encode("loadb", "[r13]0x4(r12),r1").is_ok());
        assert!(encode("loadb", "[r12]0x0(r13),r1").is_ok());
        assert!(encode("loadw", "(r1,r0),r0").is_ok());
        assert!(encode("addw", "$0xffff,r1").is_ok());
    }

    #[test]
    fn rejects_unseeded_and_malformed_forms() {
        assert_eq!(
            encode("trap", "").err().map(|error| error.kind()),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert!(encode("cinv", "bad").is_err());
        assert!(encode("cinv", "[z]").is_err());
        assert!(encode("push", "$0,r1").is_err());
        assert!(encode("push", "$9,r1,ra").is_err());
        assert!(encode("push", "r1").is_err());
        assert!(encode("loadm", "$0").is_err());
        assert!(encode("bal", "r1,r2,r3").is_err());
        assert!(encode("jal", "r1,r2,r3").is_err());
        assert!(encode("loadw", "[r11]0x0(r1,r0),r0").is_err());
        assert!(encode("loadw", "[r12]0x0(r2,r1),r0").is_err());
        assert!(encode("loadw", "[r12]0x0(r1),r0").is_err());
        assert!(encode("loadw", "[r12",).is_err());
        assert!(encode("loadw", "0(r1,r0",).is_err());
        assert!(encode("lprd", "(r1,r0),bad").is_err());
        assert_eq!(nibble(16), '?');
    }

    #[test]
    fn parser_boundaries_and_error_contract_are_complete() {
        assert_eq!(encode(".short", "0x2c00"), Ok(vec![0x00, 0x2c]));
        assert_eq!(
            encode("insn32", "0x12345678"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode("insn48", "0x123456789abc"),
            Ok(vec![0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12])
        );

        assert_eq!(split_top_level::<2>("r1,(r2,r3)"), Ok(["r1", "(r2,r3)"]));
        for text in ["r1", "r1,r2,r3", "r1),r2", "(r1,r2"] {
            assert!(split_top_level::<2>(text).is_err(), "{text}");
        }

        let mut module = AsmModule::from_target_spec(TargetSpec::cr16());
        assert!(parse_gpr(&mut module, "r0").is_ok());
        assert_eq!(gpr_index("ra"), Ok(14));
        assert_eq!(gpr_index("sp"), Ok(15));
        for text in ["bad", "r16"] {
            assert!(parse_gpr(&mut module, text).is_err(), "{text}");
        }
        assert!(parse_register_pair(&mut module, "(r2,r1)").is_ok());
        for text in ["r2,r1", "(r1)", "(r1,r2)", "(bad,r1)", "(r2,bad)"] {
            assert!(parse_register_pair(&mut module, text).is_err(), "{text}");
        }
        assert_eq!(gpr_index("r15"), Ok(15));
        assert!(gpr_index("r16").is_err());
        assert!(gpr_index("bad").is_err());
        for name in PROCESSOR_REGISTERS {
            assert!(
                parse_processor_register(&mut module, name).is_ok(),
                "{name}"
            );
        }
        assert!(parse_processor_register(&mut module, "bad").is_err());
        assert!(encode("jusr", "(r6,r5)").is_ok());
        assert_eq!(
            encode("lpr", "r1,bad"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("unknown_typed", "r1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert!(encode("addb", "r1,$1").is_err());
        assert_eq!(
            encode("addb", "r1,(r2,r1)"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );

        for (text, expected) in [
            ("42", Ok(42)),
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("#42", Ok(42)),
            ("$42", Ok(42)),
            ("0x2a", Ok(42)),
            ("#-0x2a", Ok(-42)),
        ] {
            assert_eq!(parse_integer(text), expected, "{text}");
        }
        for text in [
            "",
            "-",
            "0x",
            "++1",
            "0x80000000000000000000000000000000",
            "bad",
        ] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
    }

    #[test]
    fn covers_remaining_lowering_branches() {
        assert_eq!(
            encode("jbad", "(r2,r1)"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            encode("bbad", "*+4"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert!(encode("br", "*+0xfffffe").is_ok());
        assert!(encode("loadw", "[r12]0x0(r1,r0),r0").is_ok());
        assert_eq!(
            encode("loadw", "[r12]0x0(r13,r12),r0"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert!(encode("storb", "$0x3,0x4(r2)").is_ok());
        assert!(encode("storw", "#0x3,0x4(r2)").is_ok());
        assert!(encode("lshw", "$-1,r1").is_ok());
        assert!(encode("lshd", "$-1,(r2,r1)").is_ok());
        assert_eq!(encode("addb", "#0xf,r1"), Ok(vec![0xf1, 0x30]));
    }

    #[test]
    fn error_contract_covers_every_classification() {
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
                stratum_asm::Error::Malformed("operand"),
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
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::Backend,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}
