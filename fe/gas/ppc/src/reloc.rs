//! Relocation requests reported alongside a symbolic PowerPC instruction encoding.

use alloc::string::String;
use alloc::vec::Vec;

/// PowerPC ELF relocation kinds reported by the GAS encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_PPC_ADDR16_LO` (4): low 16 bits (`@l`).
    Addr16Lo,
    /// `R_PPC_ADDR16_HI` (5): high 16 bits (`@h`).
    Addr16Hi,
    /// `R_PPC_ADDR16_HA` (6): high-adjusted 16 bits (`@ha`).
    Addr16Ha,
    /// `R_PPC_REL24` (10): 24-bit PC-relative branch (`b`/`bl`).
    Rel24,
    /// `R_PPC_REL14` (11): 14-bit PC-relative conditional branch (`bc`/`beq`/...).
    Rel14,
    /// `R_PPC_PLTREL24` (18): 24-bit PLT-relative branch (`bl sym@plt`).
    PltRel24,
    /// `R_PPC64_ADDR16_HIGHER` (39): bits 32..47 (`@higher`).
    Addr16Higher,
    /// `R_PPC64_ADDR16_HIGHEST` (41): bits 48..63 (`@highest`).
    Addr16Highest,
    /// `R_PPC64_TOC16` (47): 16-bit TOC-relative offset (`@toc`).
    Toc16,
    /// `R_PPC64_TOC16_LO` (48): low 16-bit TOC-relative offset (`@toc@l`).
    Toc16Lo,
    /// `R_PPC64_TOC16_HA` (50): high-adjusted 16-bit TOC-relative offset (`@toc@ha`).
    Toc16Ha,
    /// `R_PPC64_TOC16_DS` (63): 16-bit DS-form TOC-relative offset (`@toc`).
    Toc16Ds,
    /// `R_PPC64_TOC16_LO_DS` (64): low 16-bit DS-form TOC-relative offset (`@toc@l`).
    Toc16LoDs,
}

impl RelocKind {
    /// Returns the ELF `R_PPC_*` / `R_PPC64_*` relocation type number.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Addr16Lo => 4,
            Self::Addr16Hi => 5,
            Self::Addr16Ha => 6,
            Self::Rel24 => 10,
            Self::Rel14 => 11,
            Self::PltRel24 => 18,
            Self::Addr16Higher => 39,
            Self::Addr16Highest => 41,
            Self::Toc16 => 47,
            Self::Toc16Lo => 48,
            Self::Toc16Ha => 50,
            Self::Toc16Ds => 63,
            Self::Toc16LoDs => 64,
        }
    }
}

/// A single relocation request for an encoded PowerPC instruction.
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
    /// The instruction's machine-code bytes (big-endian word).
    pub bytes: Vec<u8>,
    /// The relocations to apply to those bytes.
    pub relocations: Vec<RelocReq>,
}

#[cfg(test)]
mod tests {
    use super::{Encoded, RelocKind, RelocReq};
    use crate::alloc_prelude::*;

    #[test]
    fn elf_types_match_ppc_abi() {
        assert_eq!(RelocKind::Addr16Lo.elf_type(), 4);
        assert_eq!(RelocKind::Addr16Hi.elf_type(), 5);
        assert_eq!(RelocKind::Addr16Ha.elf_type(), 6);
        assert_eq!(RelocKind::Rel24.elf_type(), 10);
        assert_eq!(RelocKind::Rel14.elf_type(), 11);
        assert_eq!(RelocKind::PltRel24.elf_type(), 18);
        assert_eq!(RelocKind::Addr16Higher.elf_type(), 39);
        assert_eq!(RelocKind::Addr16Highest.elf_type(), 41);
        assert_eq!(RelocKind::Toc16.elf_type(), 47);
        assert_eq!(RelocKind::Toc16Lo.elf_type(), 48);
        assert_eq!(RelocKind::Toc16Ha.elf_type(), 50);
        assert_eq!(RelocKind::Toc16Ds.elf_type(), 63);
        assert_eq!(RelocKind::Toc16LoDs.elf_type(), 64);

        let req = RelocReq {
            offset: 0,
            kind: RelocKind::Rel24,
            symbol: String::from("target"),
            addend: 0,
        };
        let encoded = Encoded {
            bytes: vec![0x48, 0, 0, 1],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations, vec![req]);
        assert_ne!(format!("{encoded:?}"), "");
    }
}
