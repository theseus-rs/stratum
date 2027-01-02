//! Relocation requests reported alongside a symbolic ARM (A32/T32) instruction encoding.

use alloc::string::String;
use alloc::vec::Vec;

/// The ARM relocation kinds the encoder reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_ARM_THM_CALL` (10): a Thumb-32 `bl`/`blx` target.
    ThmCall,
    /// `R_ARM_CALL` (28): a 24-bit PC-relative A32 `bl` target.
    Call,
    /// `R_ARM_JUMP24` (29): a 24-bit PC-relative A32 `b` target.
    Jump24,
    /// `R_ARM_THM_JUMP24` (30): a Thumb-32 `b.w` target.
    ThmJump24,
    /// `R_ARM_THM_JUMP19` (51): a Thumb-32 conditional branch target.
    ThmJump19,
    /// `R_ARM_THM_JUMP11` (102): a Thumb-16 unconditional `b` target.
    ThmJump11,
    /// `R_ARM_THM_JUMP8` (103): a Thumb-16 conditional `b<cond>` target.
    ThmJump8,
}

impl RelocKind {
    /// The ELF `R_ARM_*` type number for this kind.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::ThmCall => 10,
            Self::Call => 28,
            Self::Jump24 => 29,
            Self::ThmJump24 => 30,
            Self::ThmJump19 => 51,
            Self::ThmJump11 => 102,
            Self::ThmJump8 => 103,
        }
    }
}

/// A single relocation request for an encoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocReq {
    /// Byte offset of the relocated instruction word within the instruction's bytes.
    pub offset: usize,
    /// The relocation kind to apply.
    pub kind: RelocKind,
    /// The referenced symbol's spelling.
    pub symbol: String,
    /// The constant addend represented by the branch target expression.
    pub addend: i64,
}

/// An encoded instruction together with the relocations it requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// The instruction's machine-code bytes.
    pub bytes: Vec<u8>,
    /// The relocations to apply to those bytes.
    pub relocations: Vec<RelocReq>,
}

#[cfg(test)]
mod tests {
    use super::{Encoded, RelocKind, RelocReq};
    use crate::alloc_prelude::*;

    #[test]
    fn relocation_types_report_elf_numbers() {
        let cases = [
            (RelocKind::ThmCall, 10),
            (RelocKind::Call, 28),
            (RelocKind::Jump24, 29),
            (RelocKind::ThmJump24, 30),
            (RelocKind::ThmJump19, 51),
            (RelocKind::ThmJump11, 102),
            (RelocKind::ThmJump8, 103),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.elf_type(), expected);
            assert_ne!(format!("{kind:?}"), "");
        }
    }

    #[test]
    fn relocation_records_are_debuggable_and_comparable() {
        let req = RelocReq {
            offset: 0,
            kind: RelocKind::Jump24,
            symbol: String::from("target"),
            addend: 4,
        };
        let encoded = Encoded {
            bytes: vec![0xff, 0xff, 0xff, 0xea],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations.first(), Some(&req));
        assert_ne!(format!("{encoded:?}"), "");
    }
}
