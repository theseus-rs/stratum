//! Relocation requests reported alongside a symbolic s390 / s390x instruction encoding.

use alloc::string::String;
use alloc::vec::Vec;

/// IBM Z / s390x ELF relocation kinds reported by the GAS encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelocKind {
    /// `R_390_12` (2): 12-bit unsigned displacement.
    Disp12,
    /// `R_390_32` (4): direct 32-bit address.
    Abs32,
    /// `R_390_PC32` (5): 32-bit PC-relative offset.
    Pc32,
    /// `R_390_GOT12` (6): 12-bit GOT offset (`@GOT`).
    Got12,
    /// `R_390_PC16DBL` (16): 16-bit PC-relative halfword displacement.
    Pc16Dbl,
    /// `R_390_PLT16DBL` (17): 16-bit PLT-relative halfword displacement (`@PLT`).
    Plt16Dbl,
    /// `R_390_PC32DBL` (19): 32-bit PC-relative halfword displacement (`@PCDBL`).
    Pc32Dbl,
    /// `R_390_PLT32DBL` (20): 32-bit PLT-relative halfword displacement (`@PLT`).
    Plt32Dbl,
    /// `R_390_GOTPCDBL` (21): 32-bit PC-relative halfword offset to GOT.
    GotPcDbl,
    /// `R_390_64` (22): direct 64-bit address.
    Abs64,
    /// `R_390_PC64` (23): 64-bit PC-relative offset.
    Pc64,
    /// `R_390_GOTENT` (26): 32-bit PC-relative halfword offset to GOT entry (`@GOTENT`).
    GotEnt,
    /// `R_390_GOTOFF64` (27): 64-bit GOT-relative offset (`@GOTOFF`).
    GotOff64,
    /// `R_390_20` (57): 20-bit signed long displacement.
    Disp20,
    /// `R_390_GOT20` (58): 20-bit GOT offset (`@GOT`).
    Got20,
}

impl RelocKind {
    /// Returns the ELF `R_390_*` relocation type number.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Disp12 => 2,
            Self::Abs32 => 4,
            Self::Pc32 => 5,
            Self::Got12 => 6,
            Self::Pc16Dbl => 16,
            Self::Plt16Dbl => 17,
            Self::Pc32Dbl => 19,
            Self::Plt32Dbl => 20,
            Self::GotPcDbl => 21,
            Self::Abs64 => 22,
            Self::Pc64 => 23,
            Self::GotEnt => 26,
            Self::GotOff64 => 27,
            Self::Disp20 => 57,
            Self::Got20 => 58,
        }
    }
}

/// A single relocation request for an encoded s390x instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocReq {
    /// Byte offset of the patched field within `Encoded::bytes`.
    pub offset: usize,
    /// The relocation kind to apply.
    pub kind: RelocKind,
    /// The referenced symbol's spelling.
    pub symbol: String,
    /// The constant byte addend associated with the relocation.
    pub addend: i64,
}

/// An encoded s390x instruction together with its relocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// Big-endian instruction bytes (2, 4, or 6 bytes).
    pub bytes: Vec<u8>,
    /// The relocations to apply to those bytes.
    pub relocations: Vec<RelocReq>,
}

#[cfg(test)]
mod tests {
    use super::{Encoded, RelocKind, RelocReq};
    use crate::alloc_prelude::*;

    #[test]
    fn elf_types_match_s390_abi() {
        for (kind, number) in [
            (RelocKind::Disp12, 2),
            (RelocKind::Abs32, 4),
            (RelocKind::Pc32, 5),
            (RelocKind::Got12, 6),
            (RelocKind::Pc16Dbl, 16),
            (RelocKind::Plt16Dbl, 17),
            (RelocKind::Pc32Dbl, 19),
            (RelocKind::Plt32Dbl, 20),
            (RelocKind::GotPcDbl, 21),
            (RelocKind::Abs64, 22),
            (RelocKind::Pc64, 23),
            (RelocKind::GotEnt, 26),
            (RelocKind::GotOff64, 27),
            (RelocKind::Disp20, 57),
            (RelocKind::Got20, 58),
        ] {
            assert_eq!(kind.elf_type(), number);
        }
        let req = RelocReq {
            offset: 2,
            kind: RelocKind::Plt32Dbl,
            symbol: String::from("puts"),
            addend: 0,
        };
        let encoded = Encoded {
            bytes: vec![0xc0, 0xe5, 0, 0, 0, 0],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations, vec![req]);
        assert_ne!(format!("{encoded:?}"), "");
    }
}
