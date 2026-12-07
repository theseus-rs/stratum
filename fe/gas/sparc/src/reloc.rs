//! Relocation requests reported alongside a symbolic SPARC instruction encoding.

use alloc::string::String;
use alloc::vec::Vec;

/// SPARC ELF relocation kinds reported by the GAS encoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelocKind {
    /// `R_SPARC_32` (3): direct 32-bit address.
    Abs32,
    /// `R_SPARC_WDISP30` (7): 30-bit PC-relative word displacement (`call`).
    WDisp30,
    /// `R_SPARC_WDISP22` (8): 22-bit PC-relative word displacement (`b<cc>`, `fb<cc>`).
    WDisp22,
    /// `R_SPARC_HI22` (9): high 22 bits of a 32-bit address (`%hi`).
    Hi22,
    /// `R_SPARC_LO10` (12): low 10 bits of a 32-bit address (`%lo`).
    Lo10,
    /// `R_SPARC_GOT10` (13): low 10 bits of GOT offset (`%got10`).
    Got10,
    /// `R_SPARC_GOT13` (14): 13-bit signed GOT offset (`%got13`).
    Got13,
    /// `R_SPARC_GOT22` (15): high 22 bits of GOT offset (`%got22`).
    Got22,
    /// `R_SPARC_PC10` (16): low 10 bits of PC-relative offset (`%pc10`).
    Pc10,
    /// `R_SPARC_PC22` (17): high 22 bits of PC-relative offset (`%pc22`).
    Pc22,
    /// `R_SPARC_WPLT30` (18): 30-bit PC-relative PLT call displacement.
    WPlt30,
    /// `R_SPARC_64` (32): direct 64-bit address.
    Abs64,
    /// `R_SPARC_HH22` (34): bits 63..42 of a 64-bit address (`%hh`, `%uhi`).
    Hh22,
    /// `R_SPARC_HM10` (35): bits 41..32 of a 64-bit address (`%hm`, `%ulo`).
    Hm10,
    /// `R_SPARC_LM22` (36): bits 31..10 of a 64-bit address (`%lm`).
    Lm22,
    /// `R_SPARC_WDISP16` (40): 16-bit split PC-relative word displacement (`br<rcond>`).
    WDisp16,
    /// `R_SPARC_WDISP19` (41): 19-bit PC-relative word displacement (`bp<cc>`, `fbp<cc>`).
    WDisp19,
    /// `R_SPARC_H44` (50): bits 43..22 of a 44-bit address (`%h44`).
    H44,
    /// `R_SPARC_M44` (51): bits 21..12 of a 44-bit address (`%m44`).
    M44,
    /// `R_SPARC_L44` (52): bits 11..0 of a 44-bit address (`%l44`).
    L44,
    /// `R_SPARC_GOTDATA_OP_HIX22` (82): `%gdop_hix22`.
    GdopHix22,
    /// `R_SPARC_GOTDATA_OP_LOX10` (83): `%gdop_lox10`.
    GdopLox10,
    /// `R_SPARC_GOTDATA_OP` (84): `%gdop`.
    Gdop,
}

impl RelocKind {
    /// Returns the ELF `R_SPARC_*` relocation type number.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Abs32 => 3,
            Self::WDisp30 => 7,
            Self::WDisp22 => 8,
            Self::Hi22 => 9,
            Self::Lo10 => 12,
            Self::Got10 => 13,
            Self::Got13 => 14,
            Self::Got22 => 15,
            Self::Pc10 => 16,
            Self::Pc22 => 17,
            Self::WPlt30 => 18,
            Self::Abs64 => 32,
            Self::Hh22 => 34,
            Self::Hm10 => 35,
            Self::Lm22 => 36,
            Self::WDisp16 => 40,
            Self::WDisp19 => 41,
            Self::H44 => 50,
            Self::M44 => 51,
            Self::L44 => 52,
            Self::GdopHix22 => 82,
            Self::GdopLox10 => 83,
            Self::Gdop => 84,
        }
    }
}

/// A single relocation request for an encoded SPARC instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocReq {
    /// Byte offset of the patched instruction word within `Encoded::bytes`.
    pub offset: usize,
    /// The relocation kind to apply.
    pub kind: RelocKind,
    /// The referenced symbol's spelling.
    pub symbol: String,
    /// The constant byte addend associated with the relocation.
    pub addend: i64,
}

/// An encoded instruction (or synthetic sequence) together with its relocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// The instruction machine-code bytes (big-endian 32-bit words).
    pub bytes: Vec<u8>,
    /// The relocations to apply to those bytes.
    pub relocations: Vec<RelocReq>,
}

#[cfg(test)]
mod tests {
    use super::{Encoded, RelocKind, RelocReq};
    use crate::alloc_prelude::*;

    #[test]
    fn elf_types_match_sparc_abi() {
        for (kind, number) in [
            (RelocKind::Abs32, 3),
            (RelocKind::WDisp30, 7),
            (RelocKind::WDisp22, 8),
            (RelocKind::Hi22, 9),
            (RelocKind::Lo10, 12),
            (RelocKind::Got10, 13),
            (RelocKind::Got13, 14),
            (RelocKind::Got22, 15),
            (RelocKind::Pc10, 16),
            (RelocKind::Pc22, 17),
            (RelocKind::WPlt30, 18),
            (RelocKind::Abs64, 32),
            (RelocKind::Hh22, 34),
            (RelocKind::Hm10, 35),
            (RelocKind::Lm22, 36),
            (RelocKind::WDisp16, 40),
            (RelocKind::WDisp19, 41),
            (RelocKind::H44, 50),
            (RelocKind::M44, 51),
            (RelocKind::L44, 52),
            (RelocKind::GdopHix22, 82),
            (RelocKind::GdopLox10, 83),
            (RelocKind::Gdop, 84),
        ] {
            assert_eq!(kind.elf_type(), number);
        }

        let req = RelocReq {
            offset: 0,
            kind: RelocKind::Hi22,
            symbol: String::from("sym"),
            addend: 4,
        };
        let encoded = Encoded {
            bytes: vec![0x03, 0, 0, 0],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations, vec![req]);
        assert_ne!(format!("{encoded:?}"), "");
    }
}
