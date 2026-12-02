//! Relocation requests reported alongside a symbolic MIPS instruction encoding.

use alloc::string::String;
use alloc::vec::Vec;

/// The MIPS relocation kinds the encoder reports.
///
/// Each kind names the ELF `R_MIPS_*` type the object writer materializes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_MIPS_26` (4): a 26-bit absolute jump target for `j`/`jal`.
    Mips26,
    /// `R_MIPS_HI16` (5): high 16-bit half (`%hi(sym)`).
    Hi16,
    /// `R_MIPS_LO16` (6): low 16-bit half (`%lo(sym)`).
    Lo16,
    /// `R_MIPS_GPREL16` (7): GP-relative 16-bit offset (`%gp_rel(sym)`).
    GpRel16,
    /// `R_MIPS_GOT16` (9): GOT entry offset (`%got(sym)`).
    Got16,
    /// `R_MIPS_PC16` (10): PC-relative 16-bit branch target.
    Pc16,
    /// `R_MIPS_CALL16` (11): GOT call entry offset (`%call16(sym)`).
    Call16,
    /// `R_MIPS_HIGHER` (28): bits 32..47 (`%higher(sym)`).
    Higher,
    /// `R_MIPS_HIGHEST` (29): bits 48..63 (`%highest(sym)`).
    Highest,
}

impl RelocKind {
    /// The ELF `R_MIPS_*` type number for this kind.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Mips26 => 4,
            Self::Hi16 => 5,
            Self::Lo16 => 6,
            Self::GpRel16 => 7,
            Self::Got16 => 9,
            Self::Pc16 => 10,
            Self::Call16 => 11,
            Self::Higher => 28,
            Self::Highest => 29,
        }
    }
}

/// A single relocation request for an encoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocReq {
    /// Byte offset of the patched field within the instruction's bytes.
    pub offset: usize,
    /// The relocation kind to apply.
    pub kind: RelocKind,
    /// The referenced symbol's spelling.
    pub symbol: String,
    /// The constant byte addend associated with the relocation.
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
    fn elf_types_match_mips_abi() {
        assert_eq!(RelocKind::Mips26.elf_type(), 4);
        assert_eq!(RelocKind::Hi16.elf_type(), 5);
        assert_eq!(RelocKind::Lo16.elf_type(), 6);
        assert_eq!(RelocKind::GpRel16.elf_type(), 7);
        assert_eq!(RelocKind::Got16.elf_type(), 9);
        assert_eq!(RelocKind::Pc16.elf_type(), 10);
        assert_eq!(RelocKind::Call16.elf_type(), 11);
        assert_eq!(RelocKind::Higher.elf_type(), 28);
        assert_eq!(RelocKind::Highest.elf_type(), 29);

        let req = RelocReq {
            offset: 0,
            kind: RelocKind::Hi16,
            symbol: String::from("sym"),
            addend: 0,
        };
        let encoded = Encoded {
            bytes: vec![0x3c, 0x08, 0, 0],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations, vec![req]);
        assert_ne!(format!("{encoded:?}"), "");
    }
}
