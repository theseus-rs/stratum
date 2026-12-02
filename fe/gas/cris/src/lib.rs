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

/// A classification of a CRIS GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Legacy placeholder error variant retained for public API compatibility.
    Pending,
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is outside the covered ISA.
    UnsupportedForm,
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Pending => "CRIS GAS encoding is pending an independent implementation",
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

/// A CRIS GAS adapter failure.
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

/// Convenience result alias for fallible CRIS GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single CRIS v10 (`criself`) instruction into little-endian machine bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown or the operand form is unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    encode::encode_v10(mnemonic, operands)
}

/// Encodes a single CRIS v32 instruction into little-endian machine bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown or the operand form is unsupported.
pub fn encode_v32(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    encode::encode_v32(mnemonic, operands)
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, encode_v32};
    use alloc::string::{String, ToString};
    use alloc::vec;
    use alloc::vec::Vec;
    use core::error::Error as _;

    const CRIS_CORE_FIXTURE: &str = include_str!("../../../../fixtures/gas/cris/insn/core.txt");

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
    fn fib10_program_assembles_cleanly() {
        let program = [
            ("moveq", "0, r0"),
            ("moveq", "1, r1"),
            ("moveq", "10, r2"),
            ("cmpq", "0, r2"),
            ("beq", ".+16"),
            ("nop", ""),
            ("move.d", "r0, r3"),
            ("add.d", "r1, r3"),
            ("move.d", "r1, r0"),
            ("move.d", "r3, r1"),
            ("ba", ".-14"),
            ("subq", "1, r2"),
            ("move.d", "r0, r10"),
            ("moveq", "1, r9"),
            ("break", "13"),
        ];
        let mut bytes = Vec::new();
        for (mnem, ops) in program {
            bytes.extend_from_slice(&encode(mnem, ops).unwrap());
        }
        assert_eq!(bytes.len(), 30);
        assert_eq!(
            hex(&bytes),
            "400241124a22c0220e300f056036213661066316f1e0812260a641923de9"
        );
    }

    #[test]
    fn replays_cris_core_fixtures() {
        let mut exact = 0_usize;
        for (line_number, raw_line) in CRIS_CORE_FIXTURE.lines().enumerate() {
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
        assert_eq!(exact, 144);
    }

    #[test]
    fn encodes_extended_cris_v10_and_v32_forms() {
        assert_eq!(encode("nop", ""), Ok(vec![0x0f, 0x05]));
        assert_eq!(encode_v32("nop", ""), Ok(vec![0xb0, 0x05]));
        assert_eq!(encode_v32("ba", "4"), Ok(vec![0x04, 0xe0]));
        assert_eq!(encode_v32("addq", "1,r3"), Ok(vec![0x01, 0x32]));
        assert_eq!(encode("ret", ""), Ok(vec![0x7f, 0xb6]));
        assert_eq!(encode("not", "r1"), Ok(vec![0x71, 0x87]));
        assert_eq!(encode("xor", "r1,r2"), Ok(vec![0xb1, 0x27]));
        assert_eq!(encode("btst", "r1,r2"), Ok(vec![0xf1, 0x24]));
        assert_eq!(encode("test.b", "r3"), Ok(vec![0x33, 0x06]));
        assert_eq!(encode("test.w", "r4"), Ok(vec![0x34, 0x46]));
        assert_eq!(encode("test.d", "r5"), Ok(vec![0x35, 0x86]));
        assert!(encode("mulu.d", "r1,r2").is_ok());
        assert!(encode("muls.w", "r1,r2").is_ok());
        assert!(encode("addu.b", "r1,r2").is_ok());
        assert!(encode("adds.w", "r1,r2").is_ok());
        assert!(encode("movu.b", "[r1+],r2").is_ok());
        assert!(encode("movs.w", "[r1],r2").is_ok());
        assert!(encode("subu.b", "r1,r2").is_ok());
        assert!(encode("subs.w", "r1,r2").is_ok());
        assert!(encode("move.d", "[sp+4],r0").is_ok());
        assert!(encode("move.d", "[sp-8],r0").is_ok());
        assert!(encode("move.d", "[sp+300],r0").is_ok());
        assert!(encode("move.d", "[sp+0x20000],r0").is_ok());
        assert!(encode("move.d", "r0,[sp+]").is_ok());
        assert!(encode("move.d", "r0,[r1+r2.d]").is_ok());
        assert!(encode("move.d", "r0,[r1+[r2].w]").is_ok());
        assert!(encode("move.d", "r0,[r1+[r2+].b]").is_ok());
        assert!(encode("move.d", "r0,[sp+12]").is_ok());
        assert!(encode("jump", "[r1]").is_ok());
        assert!(encode("jump", "[r1+]").is_ok());
        assert!(encode("jump", "0x1000").is_ok());
        assert!(encode("jsr", "0x1000").is_ok());
        assert!(encode("ba", ".+300").is_ok());
        assert!(encode("ba", ".").is_ok());
        assert!(encode("setf", "x i u p").is_ok());
        assert!(encode("setf", "").is_ok());
        assert!(encode("moveq", "-1,r0").is_ok());
        assert!(encode("move.d", "-1,r0").is_ok());
        for spec in [
            "bz", "vr", "pid", "srs", "wz", "exs", "mof", "dz", "irp", "bar", "dccr", "usp", "p0",
            "p15",
        ] {
            assert!(
                encode("move", &alloc::format!("$r1,${spec}")).is_ok(),
                "{spec}"
            );
        }
        assert!(encode("move.d", "$pc,$sp").is_ok());

        // Remaining branch condition codes and zero-disp8 fallback to 16-bit branch.
        assert_eq!(encode("bvc", ".+4"), Ok(vec![0x02, 0x40]));
        assert_eq!(encode("bvs", ".+4"), Ok(vec![0x02, 0x50]));
        assert_eq!(encode("bls", ".+4"), Ok(vec![0x02, 0x80]));
        assert_eq!(encode("bhi", ".+4"), Ok(vec![0x02, 0x90]));
        assert_eq!(encode("bwf", ".+4"), Ok(vec![0x02, 0xf0]));
        assert_eq!(encode("bext", ".+4"), Ok(vec![0x02, 0xf0]));
        assert_eq!(encode("ba", ".+2"), Ok(vec![0x00, 0xe0, 0xfe, 0xff]));

        // Special-register-to-GPR moves covering ccr, ibr, and brp.
        assert_eq!(encode("move", "ccr, r0"), Ok(vec![0x70, 0x56]));
        assert_eq!(encode("move", "ibr, r1"), Ok(vec![0x71, 0x96]));
        assert_eq!(encode("move", "brp, r2"), Ok(vec![0x72, 0xe6]));

        // Indexed and double-indirect source operands across sizes and post-increment modes.
        assert_eq!(
            encode("move.d", "[r1+r2.b], r0"),
            Ok(vec![0x41, 0x25, 0x60, 0x0a])
        );
        assert_eq!(
            encode("move.d", "[r1+r2.w], r0"),
            Ok(vec![0x51, 0x25, 0x60, 0x0a])
        );
        assert_eq!(
            encode("move.d", "[r1+r2.d], r0"),
            Ok(vec![0x61, 0x25, 0x60, 0x0a])
        );
        assert_eq!(
            encode("move.d", "[r1+[r2].d], r0"),
            Ok(vec![0x62, 0x19, 0x60, 0x0a])
        );
        assert_eq!(
            encode("move.d", "[r1+[r2+].b], r0"),
            Ok(vec![0x42, 0x1d, 0x60, 0x0a])
        );
    }

    #[test]
    fn rejects_invalid_and_unknown_forms() {
        assert_eq!(
            encode("bogus", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("bogus.d", "r1,r2").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert!(encode("nop", "r0").is_err());
        assert!(encode_v32("nop", "r0").is_err());
        assert!(encode_v32("ba", "3").is_err());
        assert!(encode("ret", "r0").is_err());
        assert!(encode("break", "16").is_err());
        assert!(encode("setf", "q").is_err());
        assert!(encode("ba", ".+3").is_err());
        assert!(encode("ba", ".+0x20000").is_err());
        assert!(encode("jump", "").is_err());
        assert!(encode("jump", "srp").is_err());
        assert!(encode("swapz", "r0").is_err());
        assert!(encode("swapbb", "r0").is_err());
        assert!(encode("swap", "r0").is_err());
        assert!(encode("swapr", "").is_err());
        assert!(encode("not", "").is_err());
        assert!(encode("addq", "64,r0").is_err());
        assert!(encode("addq", "1").is_err());
        assert!(encode("moveq", "32,r0").is_err());
        assert!(encode("btstq", "32,r0").is_err());
        assert!(encode("xor", "r0").is_err());
        assert!(encode("move", "r0,r1").is_err());
        assert!(encode("clear.d", "").is_err());
        assert!(encode("test.d", "").is_err());
        assert!(encode("neg.d", "r0").is_err());
        assert!(encode("addu.d", "r0,r1").is_err());
        assert!(encode("addu.b", "r0").is_err());
        assert!(encode("add.d", "r0").is_err());
        assert!(encode("add.d", "srp,r0").is_err());
        assert!(encode("move.d", "r0,123").is_err());
        assert!(encode("add.b", "300,r0").is_err());
        assert!(encode("add.w", "70000,r0").is_err());
        assert!(encode("add.d", "0x100000000,r0").is_err());
        assert!(encode("add.d", "[r0,r1").is_err());
        assert!(encode("add.d", "r0],r1").is_err());
        assert!(encode("add.d", "[bad+],r1").is_err());
        assert!(encode("add.d", "[bad],r1").is_err());
        assert!(encode("add.d", "[r0+[r1].q],r2").is_err());
        assert!(encode("add.d", "[r0+r1.q],r2").is_err());
        assert!(encode("add.d", "[r0++],r1").is_err());
        assert!(encode("add.q", "r0,r1").is_err());
        assert!(encode("addq", "+,r0").is_err());
        assert!(encode("add.d", "r16,r0").is_err());
        assert!(encode("move", "r0,p16").is_err());
        assert_eq!(
            encode_v32("ba", "256").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode_v32("ba", "-258").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add.d", "[r0+foo.b], r1").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("addq", "++1, r0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add.d", "0x80000000000000000000000000000000, r0")
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(nibble(16), '?');
    }

    #[test]
    fn error_contract_remains_descriptive() {
        for (kind, message) in [
            (
                ErrorKind::Pending,
                "CRIS GAS encoding is pending an independent implementation",
            ),
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ] {
            assert_eq!(kind.message(), message);
            assert_eq!(kind.to_string(), message);
            let error = Error::new(kind);
            assert_eq!(error.kind(), kind);
            assert_eq!(error.to_string(), message);
            assert!(error.source().is_some());
        }
    }
}
