//! Relocation requests reported alongside a symbolic M68K encoding.

use alloc::string::String;
use alloc::vec::Vec;

/// The core M68K ELF relocation kinds reported by [`crate::encode_with_relocs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_68K_32` (1): a 32-bit absolute reference.
    Abs32,
    /// `R_68K_PC16` (5): a 16-bit PC-relative branch displacement.
    Pc16,
}

impl RelocKind {
    /// The ELF `R_68K_*` type number for this kind.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Abs32 => 1,
            Self::Pc16 => 5,
        }
    }
}

/// Full M68K ELF ABI relocation kinds reported by [`crate::encode_elf_relocs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ElfRelocKind {
    /// `R_68K_32` (1): 32-bit absolute.
    Abs32,
    /// `R_68K_16` (2): 16-bit absolute.
    Abs16,
    /// `R_68K_8` (3): 8-bit absolute.
    Abs8,
    /// `R_68K_PC32` (4): 32-bit PC-relative.
    Pc32,
    /// `R_68K_PC16` (5): 16-bit PC-relative.
    Pc16,
    /// `R_68K_PC8` (6): 8-bit PC-relative.
    Pc8,
    /// `R_68K_GOT32` (7): 32-bit PC-relative GOT entry (`@GOTPC`).
    Got32,
    /// `R_68K_GOT16` (8): 16-bit PC-relative GOT entry.
    Got16,
    /// `R_68K_GOT8` (9): 8-bit PC-relative GOT entry.
    Got8,
    /// `R_68K_GOT32O` (10): 32-bit GOT offset (`@GOT`).
    Got32O,
    /// `R_68K_GOT16O` (11): 16-bit GOT offset.
    Got16O,
    /// `R_68K_GOT8O` (12): 8-bit GOT offset.
    Got8O,
    /// `R_68K_PLT32` (13): 32-bit PC-relative PLT entry (`@PLTPC`).
    Plt32,
    /// `R_68K_PLT16` (14): 16-bit PC-relative PLT entry.
    Plt16,
    /// `R_68K_PLT8` (15): 8-bit PC-relative PLT entry.
    Plt8,
    /// `R_68K_PLT32O` (16): 32-bit PLT offset (`@PLT`).
    Plt32O,
    /// `R_68K_PLT16O` (17): 16-bit PLT offset.
    Plt16O,
    /// `R_68K_PLT8O` (18): 8-bit PLT offset.
    Plt8O,
}

impl ElfRelocKind {
    /// Returns the ELF `R_68K_*` type number.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Abs32 => 1,
            Self::Abs16 => 2,
            Self::Abs8 => 3,
            Self::Pc32 => 4,
            Self::Pc16 => 5,
            Self::Pc8 => 6,
            Self::Got32 => 7,
            Self::Got16 => 8,
            Self::Got8 => 9,
            Self::Got32O => 10,
            Self::Got16O => 11,
            Self::Got8O => 12,
            Self::Plt32 => 13,
            Self::Plt16 => 14,
            Self::Plt8 => 15,
            Self::Plt32O => 16,
            Self::Plt16O => 17,
            Self::Plt8O => 18,
        }
    }

    /// Returns the canonical `R_68K_*` name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Abs32 => "R_68K_32",
            Self::Abs16 => "R_68K_16",
            Self::Abs8 => "R_68K_8",
            Self::Pc32 => "R_68K_PC32",
            Self::Pc16 => "R_68K_PC16",
            Self::Pc8 => "R_68K_PC8",
            Self::Got32 => "R_68K_GOT32",
            Self::Got16 => "R_68K_GOT16",
            Self::Got8 => "R_68K_GOT8",
            Self::Got32O => "R_68K_GOT32O",
            Self::Got16O => "R_68K_GOT16O",
            Self::Got8O => "R_68K_GOT8O",
            Self::Plt32 => "R_68K_PLT32",
            Self::Plt16 => "R_68K_PLT16",
            Self::Plt8 => "R_68K_PLT8",
            Self::Plt32O => "R_68K_PLT32O",
            Self::Plt16O => "R_68K_PLT16O",
            Self::Plt8O => "R_68K_PLT8O",
        }
    }

    /// Converts to a core [`RelocKind`] when representable.
    #[must_use]
    pub const fn to_core(self) -> Option<RelocKind> {
        match self {
            Self::Abs32 => Some(RelocKind::Abs32),
            Self::Pc16 => Some(RelocKind::Pc16),
            _ => None,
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
    /// The constant addend written into the relocation.
    pub addend: i64,
}

/// A full ELF relocation request for an encoded M68K instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfRelocReq {
    /// Byte offset of the patched field within the instruction's bytes.
    pub offset: usize,
    /// The ELF relocation kind to apply.
    pub kind: ElfRelocKind,
    /// The referenced symbol's spelling.
    pub symbol: String,
    /// The constant addend written into the relocation.
    pub addend: i64,
}

/// An encoded instruction together with the core relocations it requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// The instruction's machine-code bytes.
    pub bytes: Vec<u8>,
    /// The relocations to apply to those bytes.
    pub relocations: Vec<RelocReq>,
}

/// An encoded instruction together with full M68K ELF relocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfEncoded {
    /// The instruction's machine-code bytes.
    pub bytes: Vec<u8>,
    /// The ELF relocations to apply to those bytes.
    pub relocations: Vec<ElfRelocReq>,
}

#[cfg(test)]
mod tests {
    use super::{ElfEncoded, ElfRelocKind, ElfRelocReq, Encoded, RelocKind, RelocReq};
    use crate::alloc_prelude::*;

    #[test]
    fn relocation_kinds_expose_elf_numbers() {
        assert_eq!(RelocKind::Abs32.elf_type(), 1);
        assert_eq!(RelocKind::Pc16.elf_type(), 5);
        assert_ne!(format!("{:?}", RelocKind::Pc16), "");
        let req = RelocReq {
            offset: 2,
            kind: RelocKind::Pc16,
            symbol: String::from("target"),
            addend: 4,
        };
        let encoded = Encoded {
            bytes: vec![0x60, 0],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations.first(), Some(&req));
        assert_ne!(format!("{encoded:?}"), "");

        let full_cases = [
            (ElfRelocKind::Abs32, 1, "R_68K_32", Some(RelocKind::Abs32)),
            (ElfRelocKind::Abs16, 2, "R_68K_16", None),
            (ElfRelocKind::Abs8, 3, "R_68K_8", None),
            (ElfRelocKind::Pc32, 4, "R_68K_PC32", None),
            (ElfRelocKind::Pc16, 5, "R_68K_PC16", Some(RelocKind::Pc16)),
            (ElfRelocKind::Pc8, 6, "R_68K_PC8", None),
            (ElfRelocKind::Got32, 7, "R_68K_GOT32", None),
            (ElfRelocKind::Got16, 8, "R_68K_GOT16", None),
            (ElfRelocKind::Got8, 9, "R_68K_GOT8", None),
            (ElfRelocKind::Got32O, 10, "R_68K_GOT32O", None),
            (ElfRelocKind::Got16O, 11, "R_68K_GOT16O", None),
            (ElfRelocKind::Got8O, 12, "R_68K_GOT8O", None),
            (ElfRelocKind::Plt32, 13, "R_68K_PLT32", None),
            (ElfRelocKind::Plt16, 14, "R_68K_PLT16", None),
            (ElfRelocKind::Plt8, 15, "R_68K_PLT8", None),
            (ElfRelocKind::Plt32O, 16, "R_68K_PLT32O", None),
            (ElfRelocKind::Plt16O, 17, "R_68K_PLT16O", None),
            (ElfRelocKind::Plt8O, 18, "R_68K_PLT8O", None),
        ];
        for (kind, num, name, core) in full_cases {
            assert_eq!(kind.elf_type(), num);
            assert_eq!(kind.name(), name);
            assert_eq!(kind.to_core(), core);
        }
        let elf_req = ElfRelocReq {
            offset: 4,
            kind: ElfRelocKind::Got32,
            symbol: String::from("sym"),
            addend: 2,
        };
        let elf_enc = ElfEncoded {
            bytes: vec![0x20, 0x3b, 0x01, 0x70, 0, 0, 0, 0],
            relocations: vec![elf_req.clone()],
        };
        assert_eq!(elf_enc.relocations.first(), Some(&elf_req));
        assert_ne!(format!("{elf_enc:?}"), "");
    }
}
