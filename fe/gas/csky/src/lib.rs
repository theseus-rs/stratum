#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod encode;
mod parse;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use encode::{Profile, encode_with_profile};

/// Classification of errors produced by the C-SKY GAS parser and encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Unrecognized instruction mnemonic.
    InvalidMnemonic,
    /// Malformed operand syntax or wrong operand count.
    InvalidSyntax,
    /// Unrecognized register name or invalid register class.
    InvalidRegister,
    /// Malformed immediate or branch expression.
    InvalidImmediate,
    /// Numeric immediate, shift, or displacement outside valid bounds/alignment.
    OutOfRange,
    /// Valid syntax that is unsupported in the selected target profile.
    Unsupported,
}

/// Error returned when parsing or encoding a C-SKY GAS instruction fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// Creates a new [`Error`] with the given [`ErrorKind`] and diagnostic message.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the error classification.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the human-readable error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl core::error::Error for Error {}

/// Result type used throughout `stratum_gas_csky`.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes one C-SKY V2 instruction under the baseline `ck800` integer profile
/// in little-endian halfword-stream byte order.
///
/// Rejects `btsti16` and `CK860F` floating-point extensions with `"unsupported instruction form"`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic or operands are invalid, out of range, or unsupported in
/// the baseline `ck800` profile.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    encode_with_profile(mnemonic, operands, Profile::Ck800)
}

/// Encodes one C-SKY V2 instruction under the full `CK860F` union profile
/// in little-endian halfword-stream byte order.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic or operands are invalid or out of range.
pub fn encode_ck860f_union(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    encode_with_profile(mnemonic, operands, Profile::FullCk860f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};

    fn le16(hw: u16) -> Vec<u8> {
        hw.to_le_bytes().to_vec()
    }

    fn hw32(word: u32) -> Vec<u8> {
        let [b2, b3, b0, b1] = word.to_le_bytes();
        vec![b0, b1, b2, b3]
    }

    fn assert_err(res: Result<Vec<u8>>, expected: ErrorKind) {
        let err = res.unwrap_err();
        assert_eq!(err.kind(), expected);
        assert_ne!(err.message(), "");
        assert_eq!(format!("{err}"), err.message());
    }

    #[test]
    fn encodes_baseline_and_ck860f_profiles() {
        assert_eq!(encode("nop", "").unwrap(), vec![0x03, 0x6c]);
        assert_eq!(encode("nop32", "").unwrap(), vec![0x00, 0xc4, 0x20, 0x48]);
        assert_eq!(encode("mov", "a0, a1").unwrap(), vec![0x07, 0x6c]);
        assert_eq!(
            encode("mov", "r0, r16").unwrap(),
            vec![0x10, 0xc4, 0x20, 0x48]
        );

        // btsti16 is rejected on baseline ck800, while unsuffixed btsti uses btsti32.
        let err = encode("btsti16", "r0, 3").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert_eq!(err.message(), "unsupported instruction form");
        assert_eq!(
            encode("btsti", "r0, 3").unwrap(),
            vec![0x60, 0xc4, 0x80, 0x28]
        );

        // btsti16 and FPU are accepted in ck860f union profile.
        assert_eq!(
            encode_ck860f_union("btsti16", "r0, 3").unwrap(),
            vec![0xc3, 0x38]
        );
        assert_eq!(
            encode_ck860f_union("btsti", "r0, 3").unwrap(),
            vec![0xc3, 0x38]
        );
        assert_eq!(
            encode_ck860f_union("fadds", "vr0, vr1, vr2").unwrap(),
            vec![0x41, 0xf4, 0x00, 0x00]
        );
        assert!(encode("fadds", "vr0, vr1, vr2").is_err());
    }

    #[test]
    fn encodes_pseudos_memory_and_bitfields() {
        assert_eq!(
            encode("ldr.w", "r0, (r1, r2 << 2)").unwrap(),
            vec![0x41, 0xd0, 0x80, 0x08]
        );
        assert_eq!(
            encode("ins32", "r2, r3, 7, 4").unwrap(),
            vec![0x43, 0xc4, 0x64, 0x5c]
        );
        assert_eq!(
            encode("bgeni", "r0, 5").unwrap(),
            vec![0x00, 0xea, 0x20, 0x00]
        );
        assert_eq!(
            encode("bgeni", "r0, 20").unwrap(),
            vec![0x20, 0xea, 0x10, 0x00]
        );
        assert_eq!(encode("not", "r1").unwrap(), vec![0x46, 0x6c]);
        assert_eq!(
            encode("not", "r0, r1").unwrap(),
            vec![0x21, 0xc4, 0x80, 0x24]
        );
        assert_eq!(encode("push", "r4-r7, lr").unwrap(), vec![0xd4, 0x14]);
        assert_eq!(
            encode("push", "r4-r6, r16-r17, r28, lr").unwrap(),
            vec![0xe0, 0xeb, 0x53, 0x01]
        );
        assert_eq!(
            encode("ldm", "r4-r6, (r1)").unwrap(),
            vec![0x81, 0xd0, 0x22, 0x1c]
        );
        assert_eq!(
            encode("grs", "r0, . + 8").unwrap(),
            vec![0x0c, 0xcc, 0x04, 0x00]
        );
        assert_eq!(encode("ld.w", "r0, (sp, 4)").unwrap(), vec![0x01, 0x98]);
        assert_eq!(encode("addi", "sp, 508").unwrap(), vec![0x1f, 0x17]);
        assert_eq!(encode("addi16", "sp, sp, 16").unwrap(), vec![0x04, 0x14]);
        assert_eq!(encode("subi16", "sp, sp, 16").unwrap(), vec![0x24, 0x14]);
        assert_eq!(encode("bkpt", "").unwrap(), vec![0x00, 0x00]);
        assert_eq!(encode("trap32", "1").unwrap(), vec![0x00, 0xc0, 0x20, 0x24]);
        assert_eq!(
            encode("movih32", "r0, 0x12340000").unwrap(),
            vec![0x20, 0xea, 0x34, 0x12]
        );
        assert_eq!(encode(".short", "0x6c03").unwrap(), vec![0x03, 0x6c]);
        assert_eq!(
            encode(".word", "0xc0000420").unwrap(),
            vec![0x00, 0xc0, 0x20, 0x04]
        );
        assert_eq!(
            encode_ck860f_union("fadd.32", "vr0, vr1, vr2").unwrap(),
            vec![0x41, 0xf4, 0x00, 0x00]
        );
        assert_eq!(
            encode_ck860f_union("fsqrt.64", "vr0, vr1").unwrap(),
            vec![0x01, 0xf4, 0x40, 0x0b]
        );
    }

    #[test]
    fn error_api_and_profile_gate() {
        let e_str = Error::new(ErrorKind::InvalidMnemonic, "bad op");
        assert_eq!(e_str.kind(), ErrorKind::InvalidMnemonic);
        assert_eq!(e_str.message(), "bad op");
        assert_eq!(format!("{e_str}"), "bad op");

        let e_owned = Error::new(ErrorKind::OutOfRange, String::from("too big"));
        assert_eq!(e_owned.kind(), ErrorKind::OutOfRange);
        assert_eq!(format!("{e_owned}"), "too big");

        // Profile gate: ck800 rejects btsti16 and f* except ff1; rejects unknown mnemonic.
        assert_err(encode("btsti16", "r0, 3"), ErrorKind::Unsupported);
        assert_err(encode("fadds", "vr0, vr1, vr2"), ErrorKind::Unsupported);
        assert_err(encode("unknown_op", ""), ErrorKind::Unsupported);
        assert_eq!(encode("ff1", "r2, r3").unwrap(), hw32(0xc403_7c42));
        assert_eq!(
            encode_ck860f_union("ff1", "r2, r3").unwrap(),
            hw32(0xc403_7c42)
        );
    }

    #[test]
    fn parser_operand_splitting_and_immediates() {
        assert_err(encode("mov", "r0)"), ErrorKind::InvalidSyntax);
        assert_err(encode("mov", ", r0"), ErrorKind::InvalidSyntax);
        assert_err(encode("mov", "r0, , r1"), ErrorKind::InvalidSyntax);
        assert_err(encode("mov", "r0, (r1"), ErrorKind::InvalidSyntax);
        assert_err(encode("mov", "r0,"), ErrorKind::InvalidSyntax);
        assert_err(encode("mov", "r0,   "), ErrorKind::InvalidSyntax);

        assert_err(encode("mov", "r32, r0"), ErrorKind::InvalidRegister);
        assert_err(
            encode_ck860f_union("fadds", "vr32, vr0, vr1"),
            ErrorKind::InvalidRegister,
        );
        assert_err(encode("mfcr", "r0, cr32"), ErrorKind::InvalidRegister);

        assert_eq!(encode(".short", "+0x12").unwrap(), le16(0x0012));
        assert_eq!(encode(".short", "0X12").unwrap(), le16(0x0012));
        assert_eq!(encode(".short", "0b1010").unwrap(), le16(0x000a));
        assert_eq!(encode(".short", "0B1011").unwrap(), le16(0x000b));
        assert_eq!(encode(".short", "0o17").unwrap(), le16(0x000f));
        assert_eq!(encode(".short", "0O20").unwrap(), le16(0x0010));
        assert_eq!(encode(".short", "-1").unwrap(), le16(0xffff));
        assert_eq!(encode(".short", "-32768").unwrap(), le16(0x8000));
        assert_eq!(encode(".short", "65535").unwrap(), le16(0xffff));
        assert_err(encode(".short", "-32769"), ErrorKind::OutOfRange);
        assert_err(encode(".short", "65536"), ErrorKind::OutOfRange);

        assert_eq!(encode(".word", "-1").unwrap(), hw32(0xffff_ffff));
        assert_eq!(encode(".word", "-2147483648").unwrap(), hw32(0x8000_0000));
        assert_eq!(encode(".word", "4294967295").unwrap(), hw32(0xffff_ffff));
        assert_err(encode(".word", "-2147483649"), ErrorKind::OutOfRange);
        assert_err(encode(".word", "4294967296"), ErrorKind::OutOfRange);

        assert_err(encode(".short", "-"), ErrorKind::InvalidImmediate);
        assert_err(encode(".short", "+"), ErrorKind::InvalidImmediate);
        assert_err(encode(".short", "0xzz"), ErrorKind::InvalidImmediate);
        assert_err(encode(".short", "xyz"), ErrorKind::InvalidImmediate);
        assert_err(
            encode(".short", "0x80000000000000000000000000000000"),
            ErrorKind::OutOfRange,
        );
        assert_err(encode("ld.b", "r0, (r1, )"), ErrorKind::InvalidImmediate);
        assert_err(encode("br16", ". + "), ErrorKind::InvalidImmediate);
    }

    #[test]
    fn parser_branch_memory_push_pop_and_ldm_errors() {
        assert_eq!(encode("br16", ".").unwrap(), le16(0x0400));
        assert_eq!(encode("br16", ". + 4").unwrap(), le16(0x0402));
        assert_eq!(encode("br16", ". - 4").unwrap(), le16(0x07fe));
        assert_eq!(encode("br16", "8").unwrap(), le16(0x0404));
        assert_err(encode("br16", ". * 4"), ErrorKind::InvalidSyntax);
        assert_err(encode("br16", "-1026"), ErrorKind::OutOfRange);
        assert_err(encode("br16", "1024"), ErrorKind::OutOfRange);
        assert_err(encode("br16", "3"), ErrorKind::OutOfRange);

        assert_eq!(encode("ld16.b", "r0, (r1)").unwrap(), le16(0x8100));
        assert_err(encode("ld16.b", "r0, r1"), ErrorKind::InvalidSyntax);
        assert_err(encode("ld16.b", "r0, (r1)x"), ErrorKind::InvalidSyntax);

        assert_err(encode("ldr.w", "r0, r1"), ErrorKind::InvalidSyntax);
        assert_err(
            encode("ldr.w", "r0, (r1, r2 << 2)x"),
            ErrorKind::InvalidSyntax,
        );
        assert_err(encode("ldr.w", "r0, (r1)"), ErrorKind::InvalidSyntax);
        assert_err(encode("ldr.w", "r0, (r1, r2)"), ErrorKind::InvalidSyntax);
        assert_err(encode("ldr.w", "r0, (r1, r2 << -1)"), ErrorKind::OutOfRange);
        assert_err(encode("ldr.w", "r0, (r1, r2 << 4)"), ErrorKind::OutOfRange);

        assert_err(encode("push", ""), ErrorKind::InvalidSyntax);
        assert_err(encode("push", "r7-r4"), ErrorKind::InvalidSyntax);
        assert_err(encode("push", "r0"), ErrorKind::InvalidRegister);
        assert_err(encode("push", "r12"), ErrorKind::InvalidRegister);
        assert_err(encode("push", "r5"), ErrorKind::InvalidSyntax);
        assert_err(encode("push", "r4, r6"), ErrorKind::InvalidSyntax);
        assert_err(encode("push", "r4, r17"), ErrorKind::InvalidSyntax);
        assert_err(encode("push16", "r4, r16"), ErrorKind::OutOfRange);
        assert_err(encode("push16", "r4, r28"), ErrorKind::OutOfRange);

        assert_err(encode("ldm", "r4-r6"), ErrorKind::InvalidSyntax);
        assert_err(encode("ldm", "r4, (r1)"), ErrorKind::InvalidSyntax);
        assert_err(encode("ldm", "r6-r4, (r1)"), ErrorKind::InvalidSyntax);
        assert_err(encode("ldm", "r4-r6, r1"), ErrorKind::InvalidSyntax);
        assert_err(encode("ldm", "r4-r6, (r1)x"), ErrorKind::InvalidSyntax);

        assert_err(encode("nop", "r0"), ErrorKind::InvalidSyntax);
        assert_err(encode("jmp16", ""), ErrorKind::InvalidSyntax);
        assert_err(encode("mov16", "r0"), ErrorKind::InvalidSyntax);
        assert_err(encode("addu32", "r0, r1"), ErrorKind::InvalidSyntax);
        assert_err(encode("ins32", "r0, r1, 7"), ErrorKind::InvalidSyntax);
        assert_err(encode("mov16", "r16, r0"), ErrorKind::OutOfRange);
        assert_err(encode("movi16", "r8, 1"), ErrorKind::OutOfRange);
        assert_err(encode("trap", "-1"), ErrorKind::OutOfRange);
        assert_err(encode("trap", "4"), ErrorKind::OutOfRange);
        assert_err(encode("ld16.h", "r0, (r1, 1)"), ErrorKind::OutOfRange);
    }

    #[test]
    fn zero_operand_and_one_operand_instructions() {
        let zero_op_16 = [
            ("nop16", 0x6c03_u16),
            ("nop", 0x6c03),
            ("rts16", 0x783c),
            ("rts", 0x783c),
            ("bkpt16", 0x0000),
            ("bkpt", 0x0000),
            ("nie", 0x1460),
            ("nir", 0x1461),
            ("ipush16", 0x1462),
            ("ipush", 0x1462),
            ("ipop16", 0x1463),
            ("ipop", 0x1463),
        ];
        for (mnem, expected) in zero_op_16 {
            assert_eq!(encode(mnem, "").unwrap(), le16(expected), "{mnem}");
        }

        let zero_op_32 = [
            ("nop32", 0xc400_4820_u32),
            ("rts32", 0xe8cf_0000),
            ("rte32", 0xc000_4020),
            ("rte", 0xc000_4020),
            ("rfi32", 0xc000_4420),
            ("rfi", 0xc000_4420),
            ("sync32", 0xc000_0420),
            ("sync", 0xc000_0420),
            ("wait", 0xc000_4c20),
            ("doze", 0xc000_5020),
            ("stop", 0xc000_4820),
            ("idly4", 0xc060_1c20),
        ];
        for (mnem, expected) in zero_op_32 {
            assert_eq!(encode(mnem, "").unwrap(), hw32(expected), "{mnem}");
        }

        assert_eq!(encode("jmp16", "r3").unwrap(), le16(0x7800 | (3 << 2)));
        assert_eq!(encode("jsr16", "r3").unwrap(), le16(0x7bc1 | (3 << 2)));
        assert_eq!(encode("tstnbz16", "r3").unwrap(), le16(0x6803 | (3 << 2)));
        assert_eq!(
            encode("jmp32", "r20").unwrap(),
            hw32(0xe8c0_0000 | (20 << 16))
        );
        assert_eq!(
            encode("jsr32", "r20").unwrap(),
            hw32(0xe8e0_0000 | (20 << 16))
        );
        assert_eq!(encode("mvc32", "r5").unwrap(), hw32(0xc400_0505));
        assert_eq!(encode("mvc", "r5").unwrap(), hw32(0xc400_0505));
        assert_eq!(encode("mvcv32", "r5").unwrap(), hw32(0xc400_0605));
        assert_eq!(encode("clrf", "r5").unwrap(), hw32(0xc400_2c20 | (5 << 21)));
        assert_eq!(encode("clrt", "r5").unwrap(), hw32(0xc400_2c40 | (5 << 21)));
        assert_eq!(
            encode("tstnbz32", "r5").unwrap(),
            hw32(0xc400_2100 | (5 << 16))
        );

        assert_eq!(encode("jmp", "r3").unwrap(), le16(0x780c));
        assert_eq!(encode("jmp", "r16").unwrap(), hw32(0xe8d0_0000));
        assert_eq!(encode("jsr", "r3").unwrap(), le16(0x7bcd));
        assert_eq!(encode("jsr", "r16").unwrap(), hw32(0xe8f0_0000));
        assert_eq!(encode("tstnbz", "r3").unwrap(), le16(0x680f));
        assert_eq!(encode("tstnbz", "r16").unwrap(), hw32(0xc410_2100));
        assert_eq!(encode("mvcv", "r3").unwrap(), le16(0x6403 | (3 << 6)));
        assert_eq!(encode("mvcv", "r16").unwrap(), hw32(0xc400_0610));
        assert_eq!(encode("trap", "2").unwrap(), hw32(0xc000_2020 | (2 << 10)));
    }

    #[test]
    fn branch_instructions() {
        assert_eq!(encode("br16", "16").unwrap(), le16(0x0408));
        assert_eq!(encode("bt16", "16").unwrap(), le16(0x0808));
        assert_eq!(encode("bf16", "16").unwrap(), le16(0x0c08));
        assert_eq!(encode("br32", "16").unwrap(), hw32(0xe800_0008));
        assert_eq!(encode("bt32", "16").unwrap(), hw32(0xe860_0008));
        assert_eq!(encode("bf32", "16").unwrap(), hw32(0xe840_0008));

        assert_eq!(encode("br", "16").unwrap(), le16(0x0408));
        assert_eq!(encode("br", "2048").unwrap(), hw32(0xe800_0400));
        assert_eq!(encode("bt", "16").unwrap(), le16(0x0808));
        assert_eq!(encode("bt", "2048").unwrap(), hw32(0xe860_0400));
        assert_eq!(encode("bf", "16").unwrap(), le16(0x0c08));
        assert_eq!(encode("bf", "-2048").unwrap(), hw32(0xe840_fc00));
        assert_eq!(encode("bsr32", "32").unwrap(), hw32(0xe000_0010));
        assert_eq!(encode("bsr", "32").unwrap(), hw32(0xe000_0010));

        let cond_zero = [
            ("bez32", 0xe900_0000_u32),
            ("bez", 0xe900_0000),
            ("bnez32", 0xe920_0000),
            ("bnez", 0xe920_0000),
            ("bhz32", 0xe940_0000),
            ("bhz", 0xe940_0000),
            ("blsz32", 0xe960_0000),
            ("blsz", 0xe960_0000),
            ("blz32", 0xe980_0000),
            ("blz", 0xe980_0000),
        ];
        for (mnem, base) in cond_zero {
            assert_eq!(
                encode(mnem, "r3, 16").unwrap(),
                hw32(base | (3 << 16) | 8),
                "{mnem}"
            );
        }
    }

    #[test]
    fn two_op_move_extend_and_compare_instructions() {
        assert_eq!(
            encode("mov16", "r1, r2").unwrap(),
            le16(0x6c03 | (1 << 6) | (2 << 2))
        );
        assert_eq!(encode("mov32", "r1, r2").unwrap(), hw32(0xc402_4821));
        assert_eq!(encode("mov", "r1, r2").unwrap(), le16(0x6c4b));
        assert_eq!(encode("mov", "r1, r16").unwrap(), hw32(0xc410_4821));
        assert_eq!(encode("mov", "r16, r1").unwrap(), hw32(0xc401_4830));

        assert_eq!(
            encode("movt32", "r1, r2").unwrap(),
            hw32(0xc400_0c40 | (1 << 21) | (2 << 16))
        );
        assert_eq!(
            encode("movf32", "r1, r2").unwrap(),
            hw32(0xc400_0c20 | (1 << 21) | (2 << 16))
        );
        assert_eq!(encode("abs32", "r1, r2").unwrap(), hw32(0xc402_0201));
        assert_eq!(encode("brev32", "r1, r2").unwrap(), hw32(0xc402_6201));

        let pair_alu = [
            ("revb16", "revb32", "revb", 0x7802_u16, 0xc400_6080_u32),
            ("revh16", "revh32", "revh", 0x7803, 0xc400_6100),
            ("zextb16", "zextb32", "zextb", 0x7400, 0xc400_54e0),
            ("zexth16", "zexth32", "zexth", 0x7401, 0xc400_55e0),
            ("sextb16", "sextb32", "sextb", 0x7402, 0xc400_58e0),
            ("sexth16", "sexth32", "sexth", 0x7403, 0xc400_59e0),
        ];
        for (m16, m32, auto, op16, op32) in pair_alu {
            assert_eq!(
                encode(m16, "r1, r2").unwrap(),
                le16(op16 | (1 << 6) | (2 << 2))
            );
            assert_eq!(encode(m32, "r1, r2").unwrap(), hw32(op32 | (2 << 16) | 1));
            assert_eq!(
                encode(auto, "r1, r2").unwrap(),
                le16(op16 | (1 << 6) | (2 << 2))
            );
            assert_eq!(
                encode(auto, "r1, r16").unwrap(),
                hw32(op32 | (16 << 16) | 1)
            );
            assert_eq!(
                encode(auto, "r16, r1").unwrap(),
                hw32(op32 | (1 << 16) | 16)
            );
        }

        let pair_cmp = [
            ("cmphs16", "cmphs32", "cmphs", 0x6400_u16, 0xc400_0420_u32),
            ("cmplt16", "cmplt32", "cmplt", 0x6401, 0xc400_0440),
            ("cmpne16", "cmpne32", "cmpne", 0x6402, 0xc400_0480),
            ("tst16", "tst32", "tst", 0x6802, 0xc400_2080),
        ];
        for (m16, m32, auto, op16, op32) in pair_cmp {
            assert_eq!(
                encode(m16, "r1, r2").unwrap(),
                le16(op16 | (2 << 6) | (1 << 2))
            );
            assert_eq!(
                encode(m32, "r1, r2").unwrap(),
                hw32(op32 | (2 << 21) | (1 << 16))
            );
            assert_eq!(
                encode(auto, "r1, r2").unwrap(),
                le16(op16 | (2 << 6) | (1 << 2))
            );
            assert_eq!(
                encode(auto, "r1, r16").unwrap(),
                hw32(op32 | (16 << 21) | (1 << 16))
            );
            assert_eq!(
                encode(auto, "r16, r1").unwrap(),
                hw32(op32 | (1 << 21) | (16 << 16))
            );
        }
    }

    #[test]
    fn register_alu_and_shift_instructions() {
        assert_eq!(
            encode("addu16", "r1, r2").unwrap(),
            le16(0x6000 | (1 << 6) | (2 << 2))
        );
        assert_eq!(
            encode("addu16", "r1, r2, r3").unwrap(),
            le16(0x5800 | (2 << 8) | (1 << 5) | (3 << 2))
        );
        assert_err(encode("addu16", "r1"), ErrorKind::InvalidSyntax);

        assert_eq!(
            encode("subu16", "r1, r2").unwrap(),
            le16(0x6002 | (1 << 6) | (2 << 2))
        );
        assert_eq!(
            encode("subu16", "r1, r2, r3").unwrap(),
            le16(0x5801 | (2 << 8) | (1 << 5) | (3 << 2))
        );
        assert_err(encode("subu16", "r1"), ErrorKind::InvalidSyntax);

        let alu16 = [
            ("addc16", 0x6001_u16),
            ("subc16", 0x6003),
            ("and16", 0x6800),
            ("or16", 0x6c00),
            ("xor16", 0x6c01),
            ("nor16", 0x6c02),
            ("andn16", 0x6801),
            ("mult16", 0x7c00),
            ("lsl16", 0x7000),
            ("lsr16", 0x7001),
            ("asr16", 0x7002),
            ("rotl16", 0x7003),
        ];
        for (mnem, op16) in alu16 {
            assert_eq!(
                encode(mnem, "r1, r2").unwrap(),
                le16(op16 | (1 << 6) | (2 << 2))
            );
        }

        let alu32 = [
            ("addu32", 0xc400_0020_u32),
            ("subu32", 0xc400_0080),
            ("addc32", 0xc400_0040),
            ("subc32", 0xc400_0100),
            ("and32", 0xc400_2020),
            ("or32", 0xc400_2420),
            ("xor32", 0xc400_2440),
            ("nor32", 0xc400_2480),
            ("andn32", 0xc400_2040),
            ("lsl32", 0xc400_4020),
            ("lsr32", 0xc400_4040),
            ("asr32", 0xc400_4080),
            ("rotl32", 0xc400_4100),
            ("mult32", 0xc400_8420),
            ("mul.s32", 0xf800_8200),
            ("mul.s", 0xf800_8200),
            ("mul.u32", 0xf800_8000),
            ("mul.u", 0xf800_8000),
            ("mula.s32", 0xf800_8280),
            ("mula.s", 0xf800_8280),
            ("mula.u32", 0xf800_8080),
            ("mula.u", 0xf800_8080),
            ("divs32", 0xc400_8040),
            ("divs", 0xc400_8040),
            ("divu32", 0xc400_8020),
            ("divu", 0xc400_8020),
            ("ixh32", 0xc400_0820),
            ("ixh", 0xc400_0820),
            ("ixw32", 0xc400_0840),
            ("ixw", 0xc400_0840),
            ("ixd32", 0xc400_0880),
            ("ixd", 0xc400_0880),
        ];
        for (mnem, base) in alu32 {
            assert_eq!(
                encode(mnem, "r1, r2, r3").unwrap(),
                hw32(base | (3 << 21) | (2 << 16) | 1),
                "{mnem}"
            );
        }
    }

    #[test]
    fn unsuffixed_alu_auto_selection_branches() {
        for (mnem, op16_2, op16_3, op32) in [
            ("addu", 0x6000_u16, 0x5800_u16, 0xc400_0020_u32),
            ("subu", 0x6002, 0x5801, 0xc400_0080),
        ] {
            assert_eq!(
                encode(mnem, "r1, r2").unwrap(),
                le16(op16_2 | (1 << 6) | (2 << 2))
            );
            assert_eq!(
                encode(mnem, "r1, r16").unwrap(),
                hw32(op32 | (16 << 21) | (1 << 16) | 1)
            );
            assert_eq!(
                encode(mnem, "r16, r1").unwrap(),
                hw32(op32 | (1 << 21) | (16 << 16) | 16)
            );
            assert_eq!(
                encode(mnem, "r1, r2, r3").unwrap(),
                le16(op16_3 | (2 << 8) | (1 << 5) | (3 << 2))
            );
            assert_eq!(
                encode(mnem, "r8, r1, r2").unwrap(),
                hw32(op32 | (2 << 21) | (1 << 16) | 8)
            );
            assert_eq!(
                encode(mnem, "r1, r8, r2").unwrap(),
                hw32(op32 | (2 << 21) | (8 << 16) | 1)
            );
            assert_eq!(
                encode(mnem, "r1, r1, r8").unwrap(),
                le16(op16_2 | (1 << 6) | (8 << 2))
            );
            assert_eq!(
                encode(mnem, "r16, r16, r1").unwrap(),
                hw32(op32 | (1 << 21) | (16 << 16) | 16)
            );
            assert_eq!(
                encode(mnem, "r8, r8, r16").unwrap(),
                hw32(op32 | (16 << 21) | (8 << 16) | 8)
            );
            assert_err(encode(mnem, "r1"), ErrorKind::InvalidSyntax);
        }

        let unsuffixed = [
            ("addc", 0x6001_u16, 0xc400_0040_u32),
            ("subc", 0x6003, 0xc400_0100),
            ("and", 0x6800, 0xc400_2020),
            ("or", 0x6c00, 0xc400_2420),
            ("xor", 0x6c01, 0xc400_2440),
            ("nor", 0x6c02, 0xc400_2480),
            ("andn", 0x6801, 0xc400_2040),
            ("mult", 0x7c00, 0xc400_8420),
            ("lsl", 0x7000, 0xc400_4020),
            ("lsr", 0x7001, 0xc400_4040),
            ("asr", 0x7002, 0xc400_4080),
            ("rotl", 0x7003, 0xc400_4100),
        ];
        for (mnem, op16, op32) in unsuffixed {
            assert_eq!(
                encode(mnem, "r1, r2").unwrap(),
                le16(op16 | (1 << 6) | (2 << 2))
            );
            assert_eq!(
                encode(mnem, "r1, r16").unwrap(),
                hw32(op32 | (16 << 21) | (1 << 16) | 1)
            );
            assert_eq!(
                encode(mnem, "r16, r1").unwrap(),
                hw32(op32 | (1 << 21) | (16 << 16) | 16)
            );
            assert_eq!(
                encode(mnem, "r1, r1, r2").unwrap(),
                le16(op16 | (1 << 6) | (2 << 2))
            );
            assert_eq!(
                encode(mnem, "r1, r2, r3").unwrap(),
                hw32(op32 | (3 << 21) | (2 << 16) | 1)
            );
            assert_eq!(
                encode(mnem, "r16, r16, r2").unwrap(),
                hw32(op32 | (2 << 21) | (16 << 16) | 16)
            );
            assert_eq!(
                encode(mnem, "r1, r1, r16").unwrap(),
                hw32(op32 | (16 << 21) | (1 << 16) | 1)
            );
            assert_err(encode(mnem, "r1"), ErrorKind::InvalidSyntax);
        }
    }

    #[test]
    fn immediate_alu_addi_subi_and_logic() {
        assert_eq!(encode("addi16", "sp, 16").unwrap(), le16(0x1404));
        assert_eq!(encode("addi16", "r1, 16").unwrap(), le16(0x210f));
        assert_eq!(encode("addi16", "sp, sp, 16").unwrap(), le16(0x1404));
        assert_err(encode("addi16", "sp, r0, 4"), ErrorKind::OutOfRange);
        assert_eq!(encode("addi16", "r1, sp, 16").unwrap(), le16(0x1824));
        assert_err(encode("addi16", "r8, sp, 16"), ErrorKind::OutOfRange);
        assert_eq!(encode("addi16", "r1, r2, 4").unwrap(), le16(0x5a2e));
        assert_err(encode("addi16", "r1"), ErrorKind::InvalidSyntax);

        assert_eq!(encode("subi16", "sp, 16").unwrap(), le16(0x1424));
        assert_eq!(encode("subi16", "r1, 16").unwrap(), le16(0x290f));
        assert_eq!(encode("subi16", "sp, sp, 16").unwrap(), le16(0x1424));
        assert_err(encode("subi16", "sp, r0, 4"), ErrorKind::OutOfRange);
        assert_eq!(encode("subi16", "r1, r2, 4").unwrap(), le16(0x5a2f));
        assert_err(encode("subi16", "r1"), ErrorKind::InvalidSyntax);

        assert_eq!(encode("addi32", "r1, r2, 16").unwrap(), hw32(0xe422_000f));
        assert_eq!(encode("subi32", "r1, r2, 16").unwrap(), hw32(0xe422_100f));

        assert_eq!(encode("addi", "sp, 16").unwrap(), le16(0x1404));
        assert_eq!(encode("addi", "sp, 512").unwrap(), hw32(0xe5ce_01ff));
        assert_eq!(encode("addi", "sp, 6").unwrap(), hw32(0xe5ce_0005));
        assert_eq!(encode("addi", "r1, 16").unwrap(), le16(0x210f));
        assert_eq!(encode("addi", "r8, 16").unwrap(), hw32(0xe508_000f));
        assert_eq!(encode("addi", "r1, 300").unwrap(), hw32(0xe421_012b));

        assert_eq!(encode("addi", "sp, sp, 16").unwrap(), le16(0x1404));
        assert_eq!(encode("addi", "sp, r0, 4").unwrap(), hw32(0xe5c0_0003));
        assert_eq!(encode("addi", "sp, sp, 512").unwrap(), hw32(0xe5ce_01ff));
        assert_eq!(encode("addi", "sp, sp, 6").unwrap(), hw32(0xe5ce_0005));
        assert_eq!(encode("addi", "r1, sp, 16").unwrap(), le16(0x1824));
        assert_eq!(encode("addi", "r8, sp, 16").unwrap(), hw32(0xe50e_000f));
        assert_eq!(encode("addi", "r1, sp, 1024").unwrap(), hw32(0xe42e_03ff));
        assert_eq!(encode("addi", "r1, sp, 6").unwrap(), hw32(0xe42e_0005));
        assert_eq!(encode("addi", "r1, r1, 16").unwrap(), le16(0x210f));
        assert_eq!(encode("addi", "r8, r8, 16").unwrap(), hw32(0xe508_000f));
        assert_eq!(encode("addi", "r1, r1, 300").unwrap(), hw32(0xe421_012b));
        assert_eq!(encode("addi", "r1, r2, 4").unwrap(), le16(0x5a2e));
        assert_eq!(encode("addi", "r8, r1, 4").unwrap(), hw32(0xe501_0003));
        assert_eq!(encode("addi", "r1, r8, 4").unwrap(), hw32(0xe428_0003));
        assert_eq!(encode("addi", "r1, r2, 16").unwrap(), hw32(0xe422_000f));
        assert_err(encode("addi", "r1"), ErrorKind::InvalidSyntax);

        assert_eq!(encode("subi", "sp, 16").unwrap(), le16(0x1424));
        assert_eq!(encode("subi", "sp, 512").unwrap(), hw32(0xe5ce_11ff));
        assert_eq!(encode("subi", "sp, 6").unwrap(), hw32(0xe5ce_1005));
        assert_eq!(encode("subi", "r1, 16").unwrap(), le16(0x290f));
        assert_eq!(encode("subi", "r8, 16").unwrap(), hw32(0xe508_100f));
        assert_eq!(encode("subi", "r1, 300").unwrap(), hw32(0xe421_112b));

        assert_eq!(encode("subi", "sp, sp, 16").unwrap(), le16(0x1424));
        assert_eq!(encode("subi", "sp, r0, 4").unwrap(), hw32(0xe5c0_1003));
        assert_eq!(encode("subi", "sp, sp, 512").unwrap(), hw32(0xe5ce_11ff));
        assert_eq!(encode("subi", "sp, sp, 6").unwrap(), hw32(0xe5ce_1005));
        assert_eq!(encode("subi", "r1, r1, 16").unwrap(), le16(0x290f));
        assert_eq!(encode("subi", "r8, r8, 16").unwrap(), hw32(0xe508_100f));
        assert_eq!(encode("subi", "r1, r1, 300").unwrap(), hw32(0xe421_112b));
        assert_eq!(encode("subi", "r1, r2, 4").unwrap(), le16(0x5a2f));
        assert_eq!(encode("subi", "r8, r1, 4").unwrap(), hw32(0xe501_1003));
        assert_eq!(encode("subi", "r1, r8, 4").unwrap(), hw32(0xe428_1003));
        assert_eq!(encode("subi", "r1, r2, 16").unwrap(), hw32(0xe422_100f));
        assert_err(encode("subi", "r1"), ErrorKind::InvalidSyntax);

        assert_eq!(encode("andi32", "r1, r2, 15").unwrap(), hw32(0xe422_200f));
        assert_eq!(encode("andni32", "r1, r2, 15").unwrap(), hw32(0xe422_300f));
        assert_eq!(
            encode("ori32", "r1, r2, 0x1234").unwrap(),
            hw32(0xec22_1234)
        );
        assert_eq!(encode("xori32", "r1, r2, 15").unwrap(), hw32(0xe422_400f));
    }

    #[test]
    fn shift_and_bit_immediate_instructions() {
        assert_eq!(encode("lsli16", "r1, r2, 5").unwrap(), le16(0x4225));
        assert_eq!(encode("lsri16", "r1, r2, 5").unwrap(), le16(0x4a25));
        assert_eq!(encode("asri16", "r1, r2, 5").unwrap(), le16(0x5225));
        assert_eq!(encode("lsli32", "r1, r2, 5").unwrap(), hw32(0xc4a2_4821));
        assert_eq!(encode("lsri32", "r1, r2, 5").unwrap(), hw32(0xc4a2_4841));
        assert_eq!(encode("asri32", "r1, r2, 5").unwrap(), hw32(0xc4a2_4881));
        assert_eq!(encode("rotli", "r1, 5").unwrap(), hw32(0xc4a1_4901));
        assert_eq!(encode("rotli32", "r1, r2, 5").unwrap(), hw32(0xc4a2_4901));
        assert_err(encode("rotli", "r1"), ErrorKind::InvalidSyntax);

        for (mnem, op16, op32) in [
            ("lsli", 0x4000_u16, 0xc400_4820_u32),
            ("lsri", 0x4800, 0xc400_4840),
            ("asri", 0x5000, 0xc400_4880),
        ] {
            assert_eq!(
                encode(mnem, "r1, 5").unwrap(),
                le16(op16 | (1 << 8) | (1 << 5) | 5)
            );
            assert_eq!(
                encode(mnem, "r1, r2, 5").unwrap(),
                le16(op16 | (2 << 8) | (1 << 5) | 5)
            );
            assert_eq!(
                encode(mnem, "r8, r1, 5").unwrap(),
                hw32(op32 | (5 << 21) | (1 << 16) | 8)
            );
            assert_eq!(
                encode(mnem, "r1, r8, 5").unwrap(),
                hw32(op32 | (5 << 21) | (8 << 16) | 1)
            );
            assert_err(encode(mnem, "r1"), ErrorKind::InvalidSyntax);
        }

        assert_eq!(encode("bseti16", "r1, 3").unwrap(), le16(0x39a3));
        assert_eq!(encode("bclri16", "r1, 3").unwrap(), le16(0x3983));
        assert_eq!(
            encode_ck860f_union("btsti16", "r1, 3").unwrap(),
            le16(0x39c3)
        );
        assert_eq!(encode("bseti32", "r1, r2, 3").unwrap(), hw32(0xc462_2841));
        assert_eq!(encode("bclri32", "r1, r2, 3").unwrap(), hw32(0xc462_2821));
        assert_eq!(encode("btsti32", "r1, 3").unwrap(), hw32(0xc461_2880));

        for (mnem, op16, op32) in [
            ("bseti", 0x38a0_u16, 0xc400_2840_u32),
            ("bclri", 0x3880, 0xc400_2820),
        ] {
            assert_eq!(encode(mnem, "r1, 3").unwrap(), le16(op16 | (1 << 8) | 3));
            assert_eq!(
                encode(mnem, "r8, 3").unwrap(),
                hw32(op32 | (3 << 21) | (8 << 16) | 8)
            );
            assert_eq!(
                encode(mnem, "r1, r1, 3").unwrap(),
                le16(op16 | (1 << 8) | 3)
            );
            assert_eq!(
                encode(mnem, "r1, r2, 3").unwrap(),
                hw32(op32 | (3 << 21) | (2 << 16) | 1)
            );
            assert_eq!(
                encode(mnem, "r8, r8, 3").unwrap(),
                hw32(op32 | (3 << 21) | (8 << 16) | 8)
            );
            assert_err(encode(mnem, "r1"), ErrorKind::InvalidSyntax);
        }

        assert_eq!(encode("btsti", "r1, 3").unwrap(), hw32(0xc461_2880));
        assert_eq!(encode_ck860f_union("btsti", "r1, 3").unwrap(), le16(0x39c3));
        assert_eq!(
            encode_ck860f_union("btsti", "r8, 3").unwrap(),
            hw32(0xc468_2880)
        );
    }

    #[test]
    fn movi_dec_bitfield_and_cr_instructions() {
        assert_eq!(encode("cmpnei16", "r1, 3").unwrap(), le16(0x3943));
        assert_eq!(encode("movi16", "r1, 42").unwrap(), le16(0x312a));
        assert_eq!(encode("cmpnei32", "r1, 300").unwrap(), hw32(0xeb41_012c));
        assert_eq!(encode("movi32", "r1, 300").unwrap(), hw32(0xea01_012c));

        assert_eq!(encode("cmpnei", "r1, 3").unwrap(), le16(0x3943));
        assert_eq!(encode("cmpnei", "r8, 3").unwrap(), hw32(0xeb48_0003));
        assert_eq!(encode("cmpnei", "r1, 40").unwrap(), hw32(0xeb41_0028));

        assert_eq!(encode("movi", "r1, 42").unwrap(), le16(0x312a));
        assert_eq!(encode("movi", "r8, 42").unwrap(), hw32(0xea08_002a));
        assert_eq!(encode("movi", "r1, 300").unwrap(), hw32(0xea01_012c));

        assert_eq!(encode("movih", "r1, 0x1234").unwrap(), hw32(0xea21_1234));
        assert_eq!(
            encode("movih32", "r1, 0x12340000").unwrap(),
            hw32(0xea21_1234)
        );
        assert_err(encode("movih", "r1, 0x10001"), ErrorKind::OutOfRange);
        assert_err(encode("movih", "r1, -1"), ErrorKind::OutOfRange);
        assert_err(encode("movih", "r1, 0x100000000"), ErrorKind::OutOfRange);

        assert_eq!(encode("decgt", "r1, r2, 3").unwrap(), hw32(0xc462_1021));
        assert_eq!(encode("declt", "r1, r2, 3").unwrap(), hw32(0xc462_1041));
        assert_eq!(encode("decne", "r1, r2, 3").unwrap(), hw32(0xc462_1081));

        assert_eq!(
            encode("zext", "r1, r2, 7, 4").unwrap(),
            hw32(0xc400_5400 | (4 << 21) | (2 << 16) | (7 << 5) | 1)
        );
        assert_err(encode("zext", "r1, r2, 3, 4"), ErrorKind::OutOfRange);
        assert_eq!(
            encode("sext", "r1, r2, 7, 4").unwrap(),
            hw32(0xc400_5800 | (4 << 21) | (2 << 16) | (7 << 5) | 1)
        );
        assert_err(encode("sext", "r1, r2, 3, 4"), ErrorKind::OutOfRange);
        assert_eq!(
            encode("ins", "r1, r2, 7, 4").unwrap(),
            hw32(0xc400_5c00 | (1 << 21) | (2 << 16) | (3 << 5) | 4)
        );
        assert_err(encode("ins", "r1, r2, 3, 4"), ErrorKind::OutOfRange);

        assert_eq!(encode("mfcr", "r1, psr").unwrap(), hw32(0xc000_6021));
        assert_eq!(encode("mtcr", "r1, vbr").unwrap(), hw32(0xc001_6421));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive load/store indexed and pseudo instruction test matrix"
    )]
    fn load_store_indexed_and_pseudo_instructions() {
        assert_eq!(encode("ld16.b", "r1, (r2, 5)").unwrap(), le16(0x8225));
        assert_eq!(encode("ld16.h", "r1, (r2, 6)").unwrap(), le16(0x8a23));
        assert_eq!(encode("ld16.w", "r1, (sp, 8)").unwrap(), le16(0x9822));
        assert_eq!(encode("ld16.w", "r1, (r2, 8)").unwrap(), le16(0x9222));
        assert_eq!(encode("st16.b", "r1, (r2, 5)").unwrap(), le16(0xa225));
        assert_eq!(encode("st16.h", "r1, (r2, 6)").unwrap(), le16(0xaa23));
        assert_eq!(encode("st16.w", "r1, (sp, 8)").unwrap(), le16(0xb822));
        assert_eq!(encode("st16.w", "r1, (r2, 8)").unwrap(), le16(0xb222));

        let ldst32 = [
            (
                "ld32.b",
                "(r2, 5)",
                0xd800_0000_u32 | (1 << 21) | (2 << 16) | 5,
            ),
            ("ld32.h", "(r2, 6)", 0xd800_1000 | (1 << 21) | (2 << 16) | 3),
            ("ld32.w", "(r2, 8)", 0xd800_2000 | (1 << 21) | (2 << 16) | 2),
            ("ld32.d", "(r2, 8)", 0xd800_3000 | (1 << 21) | (2 << 16) | 2),
            (
                "ld32.bs",
                "(r2, 5)",
                0xd800_4000 | (1 << 21) | (2 << 16) | 5,
            ),
            (
                "ld32.hs",
                "(r2, 6)",
                0xd800_5000 | (1 << 21) | (2 << 16) | 3,
            ),
            ("st32.b", "(r2, 5)", 0xdc00_0000 | (1 << 21) | (2 << 16) | 5),
            ("st32.h", "(r2, 6)", 0xdc00_1000 | (1 << 21) | (2 << 16) | 3),
            ("st32.w", "(r2, 8)", 0xdc00_2000 | (1 << 21) | (2 << 16) | 2),
            ("st32.d", "(r2, 8)", 0xdc00_3000 | (1 << 21) | (2 << 16) | 2),
            ("ldex.w", "(r2, 8)", 0xd800_7000 | (1 << 21) | (2 << 16) | 2),
            ("stex.w", "(r2, 8)", 0xdc00_7000 | (1 << 21) | (2 << 16) | 2),
        ];
        for (mnem, mem, word) in ldst32 {
            assert_eq!(
                encode(mnem, &format!("r1, {mem}")).unwrap(),
                hw32(word),
                "{mnem}"
            );
        }

        assert_eq!(encode("ld.b", "r1, (r2, 5)").unwrap(), le16(0x8225));
        assert_eq!(encode("st.b", "r1, (r2, 5)").unwrap(), le16(0xa225));
        assert_eq!(encode("ld.b", "r8, (r2, 5)").unwrap(), hw32(0xd902_0005));
        assert_eq!(encode("ld.b", "r1, (r8, 5)").unwrap(), hw32(0xd828_0005));
        assert_eq!(encode("ld.b", "r1, (r2, 40)").unwrap(), hw32(0xd822_0028));

        assert_eq!(encode("ld.h", "r1, (r2, 6)").unwrap(), le16(0x8a23));
        assert_eq!(encode("st.h", "r1, (r2, 6)").unwrap(), le16(0xaa23));
        assert_eq!(encode("ld.h", "r8, (r2, 6)").unwrap(), hw32(0xd902_1003));
        assert_eq!(encode("ld.h", "r1, (r8, 6)").unwrap(), hw32(0xd828_1003));
        assert_eq!(encode("ld.h", "r1, (r2, 64)").unwrap(), hw32(0xd822_1020));
        assert_err(encode("ld.h", "r1, (r2, 3)"), ErrorKind::OutOfRange);

        assert_eq!(encode("ld.w", "r1, (sp, 8)").unwrap(), le16(0x9822));
        assert_eq!(encode("st.w", "r1, (sp, 8)").unwrap(), le16(0xb822));
        assert_eq!(encode("ld.w", "r8, (sp, 8)").unwrap(), hw32(0xd90e_2002));
        assert_eq!(encode("ld.w", "r1, (sp, 1024)").unwrap(), hw32(0xd82e_2100));
        assert_err(encode("ld.w", "r1, (sp, 2)"), ErrorKind::OutOfRange);
        assert_eq!(encode("ld.w", "r1, (r2, 8)").unwrap(), le16(0x9222));
        assert_eq!(encode("ld.w", "r8, (r2, 8)").unwrap(), hw32(0xd902_2002));
        assert_eq!(encode("ld.w", "r1, (r8, 8)").unwrap(), hw32(0xd828_2002));
        assert_eq!(encode("ld.w", "r1, (r2, 128)").unwrap(), hw32(0xd822_2020));
        assert_err(encode("ld.w", "r1, (r2, 2)"), ErrorKind::OutOfRange);

        let indexed = [
            ("ldr.b", 0xd000_0000_u32),
            ("ldr.h", 0xd000_0400),
            ("ldr.w", 0xd000_0800),
            ("ldr.bs", 0xd000_1000),
            ("ldr.hs", 0xd000_1400),
            ("str.b", 0xd400_0000),
            ("str.h", 0xd400_0400),
            ("str.w", 0xd400_0800),
        ];
        for (mnem, base) in indexed {
            assert_eq!(
                encode(mnem, "r1, (r2, r3 << 2)").unwrap(),
                hw32(base | (3 << 21) | (2 << 16) | (4 << 5) | 1),
                "{mnem}"
            );
        }

        assert_eq!(encode("bgeni", "r1, 3").unwrap(), hw32(0xea01_0008));
        assert_eq!(encode("bgeni", "r1, 20").unwrap(), hw32(0xea21_0010));
        assert_err(encode("bgeni", "r1, 32"), ErrorKind::OutOfRange);

        assert_eq!(encode("not16", "r1").unwrap(), le16(0x6c46));
        assert_eq!(encode("not32", "r1, r2").unwrap(), hw32(0xc442_2481));
        assert_eq!(encode("not", "r1").unwrap(), le16(0x6c46));
        assert_eq!(encode("not", "r16").unwrap(), hw32(0xc610_2490));
        assert_eq!(encode("not", "r1, r1").unwrap(), le16(0x6c46));
        assert_eq!(encode("not", "r1, r2").unwrap(), hw32(0xc442_2481));
        assert_eq!(encode("not", "r16, r16").unwrap(), hw32(0xc610_2490));
        assert_err(encode("not", ""), ErrorKind::InvalidSyntax);

        assert_eq!(encode("push16", "r4-r7, lr").unwrap(), le16(0x14d4));
        assert_eq!(encode("pop16", "r4-r7, lr").unwrap(), le16(0x1494));
        assert_eq!(encode("push32", "r4, r16").unwrap(), hw32(0xebe0_0021));
        assert_eq!(encode("pop32", "r4, r16").unwrap(), hw32(0xebc0_0021));
        assert_eq!(encode("push", "r4-r7, lr").unwrap(), le16(0x14d4));
        assert_eq!(encode("push", "r4, r16").unwrap(), hw32(0xebe0_0021));
        assert_eq!(encode("push", "r4, r28").unwrap(), hw32(0xebe0_0101));
        assert_eq!(encode("pop", "r4-r7, lr").unwrap(), le16(0x1494));
        assert_eq!(encode("pop", "r4, r16").unwrap(), hw32(0xebc0_0021));
        assert_eq!(encode("pop", "r4, r28").unwrap(), hw32(0xebc0_0101));

        assert_eq!(encode("ldm", "r4-r6, (r1)").unwrap(), hw32(0xd081_1c22));
        assert_eq!(encode("stm", "r4-r6, (r1)").unwrap(), hw32(0xd481_1c22));
        assert_eq!(encode("grs", "r1, . + 8").unwrap(), hw32(0xcc2c_0004));
    }

    #[test]
    fn ck860f_fpu_arithmetic_and_conversions() {
        let fpu_3op = [
            ("fadds", 0xf400_0000_u32),
            ("fadd.32", 0xf400_0000),
            ("faddd", 0xf400_0800),
            ("fadd.64", 0xf400_0800),
            ("fsubs", 0xf400_0020),
            ("fsub.32", 0xf400_0020),
            ("fsubd", 0xf400_0820),
            ("fsub.64", 0xf400_0820),
            ("fmuls", 0xf400_0200),
            ("fmul.32", 0xf400_0200),
            ("fmuld", 0xf400_0a00),
            ("fmul.64", 0xf400_0a00),
            ("fdivs", 0xf400_0300),
            ("fdiv.32", 0xf400_0300),
            ("fdivd", 0xf400_0b00),
            ("fdiv.64", 0xf400_0b00),
            ("fmacs", 0xf400_0280),
            ("fmacd", 0xf400_0a80),
            ("fnmacs", 0xf400_02c0),
            ("fnmacd", 0xf400_0ac0),
            ("fmscs", 0xf400_02a0),
            ("fmscd", 0xf400_0aa0),
            ("fnmscs", 0xf400_02e0),
            ("fnmscd", 0xf400_0ae0),
        ];
        for (mnem, base) in fpu_3op {
            assert_eq!(
                encode_ck860f_union(mnem, "vr1, vr2, vr3").unwrap(),
                hw32(base | (3 << 21) | (2 << 16) | 1),
                "{mnem}"
            );
        }

        let fpu_2op = [
            ("fnegs", 0xf400_00e0_u32),
            ("fnegd", 0xf400_08e0),
            ("fabss", 0xf400_00c0),
            ("fabsd", 0xf400_08c0),
            ("fsqrts", 0xf400_0340),
            ("fsqrtd", 0xf400_0b40),
            ("fmovs", 0xf400_0080),
            ("fmovd", 0xf400_0880),
            ("fsitod", 0xf400_4ba0),
            ("fsitos", 0xf400_4b60),
            ("fuitod", 0xf400_4b80),
            ("fuitos", 0xf400_4b40),
            ("fdtos", 0xf400_1ac0),
            ("fstod", 0xf400_1ae0),
            ("fdtosi.rn", 0xf400_1900),
            ("fdtosi.rz", 0xf400_1920),
            ("fdtosi.rpi", 0xf400_1940),
            ("fdtosi.rni", 0xf400_1960),
            ("fdtoui.rn", 0xf400_1980),
            ("fdtoui.rz", 0xf400_19a0),
            ("fdtoui.rpi", 0xf400_19c0),
            ("fdtoui.rni", 0xf400_19e0),
            ("fstosi.rn", 0xf400_1800),
            ("fstosi.rz", 0xf400_1820),
            ("fstosi.rpi", 0xf400_1840),
            ("fstosi.rni", 0xf400_1860),
            ("fstoui.rn", 0xf400_1880),
            ("fstoui.rz", 0xf400_18a0),
            ("fstoui.rpi", 0xf400_18c0),
            ("fstoui.rni", 0xf400_18e0),
        ];
        for (mnem, base) in fpu_2op {
            assert_eq!(
                encode_ck860f_union(mnem, "vr1, vr2").unwrap(),
                hw32(base | (2 << 16) | 1),
                "{mnem}"
            );
        }
    }

    #[test]
    fn ck860f_fpu_compares_transfers_and_memory() {
        let fpu_cmp = [
            ("fcmphss", 0xf400_0180_u32),
            ("fcmphsd", 0xf400_0980),
            ("fcmplts", 0xf400_01a0),
            ("fcmpltd", 0xf400_09a0),
            ("fcmpnes", 0xf400_01c0),
            ("fcmpned", 0xf400_09c0),
            ("fcmpuos", 0xf400_01e0),
            ("fcmpuod", 0xf400_09e0),
        ];
        for (mnem, base) in fpu_cmp {
            assert_eq!(
                encode_ck860f_union(mnem, "vr1, vr2").unwrap(),
                hw32(base | (2 << 21) | (1 << 16)),
                "{mnem}"
            );
        }

        assert_eq!(
            encode_ck860f_union("fcmpzhss", "vr2").unwrap(),
            hw32(0xf402_0100)
        );
        assert_eq!(
            encode_ck860f_union("fcmpzhsd", "vr2").unwrap(),
            hw32(0xf402_0900)
        );
        assert_eq!(
            encode_ck860f_union("fcmpznes", "vr2").unwrap(),
            hw32(0xf402_0140)
        );
        assert_eq!(
            encode_ck860f_union("fcmpzned", "vr2").unwrap(),
            hw32(0xf402_0940)
        );

        assert_eq!(
            encode_ck860f_union("fmfvrl", "r1, vr2").unwrap(),
            hw32(0xf402_1b21)
        );
        assert_eq!(
            encode_ck860f_union("fmfvrh", "r1, vr2").unwrap(),
            hw32(0xf402_1b01)
        );
        assert_eq!(
            encode_ck860f_union("fmtvrl", "vr1, r2").unwrap(),
            hw32(0xf402_1b61)
        );
        assert_eq!(
            encode_ck860f_union("fmtvrh", "vr1, r2").unwrap(),
            hw32(0xf402_1b41)
        );

        for (mnem, base) in [
            ("flds", 0xf400_2000_u32),
            ("fldd", 0xf400_2100),
            ("fsts", 0xf400_2400),
            ("fstd", 0xf400_2500),
        ] {
            assert_eq!(
                encode_ck860f_union(mnem, "vr17, (r2, 68)").unwrap(),
                hw32(base | (1 << 25) | (1 << 21) | (2 << 16) | (1 << 4) | 1),
                "{mnem}"
            );
        }

        for (mnem, base) in [
            ("fldrs", 0xf400_2800_u32),
            ("fldrd", 0xf400_2900),
            ("fstrs", 0xf400_2c00),
            ("fstrd", 0xf400_2d00),
        ] {
            assert_eq!(
                encode_ck860f_union(mnem, "vr1, (r2, r3 << 2)").unwrap(),
                hw32(base | (3 << 21) | (2 << 16) | (2 << 5) | 1),
                "{mnem}"
            );
        }
    }
}
