//! Relocation requests reported alongside symbolic AVR encodings.

use alloc::string::String;
use alloc::vec::Vec;

/// AVR ELF relocation kinds defined by the AVR ELF ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelocKind {
    /// `R_AVR_7_PCREL` (2): 7-bit signed PC-relative word offset for conditional branches.
    Pcrel7,
    /// `R_AVR_13_PCREL` (3): 12-bit signed PC-relative word offset for `rjmp`/`rcall`.
    Pcrel13,
    /// `R_AVR_16` (4): 16-bit absolute address (e.g. `lds`/`sts` second word).
    Abs16,
    /// `R_AVR_16_PM` (5): 16-bit program-memory word address (`pm(...)`).
    Abs16Pm,
    /// `R_AVR_LO8_LDI` (6): low 8 bits of symbol address into high-register immediate.
    Lo8Ldi,
    /// `R_AVR_HI8_LDI` (7): bits 8..15 of symbol address into high-register immediate.
    Hi8Ldi,
    /// `R_AVR_HH8_LDI` (8): bits 16..23 of symbol address (`hh8`/`hlo8`).
    Hh8Ldi,
    /// `R_AVR_LO8_LDI_NEG` (9): low 8 bits of negated symbol address (`lo8(-sym)`).
    Lo8LdiNeg,
    /// `R_AVR_HI8_LDI_NEG` (10): bits 8..15 of negated symbol address (`hi8(-sym)`).
    Hi8LdiNeg,
    /// `R_AVR_HH8_LDI_NEG` (11): bits 16..23 of negated symbol address (`hh8(-sym)`).
    Hh8LdiNeg,
    /// `R_AVR_LO8_LDI_PM` (12): low 8 bits of program-memory word address (`pm_lo8`).
    Lo8LdiPm,
    /// `R_AVR_HI8_LDI_PM` (13): bits 8..15 of program-memory word address (`pm_hi8`).
    Hi8LdiPm,
    /// `R_AVR_HH8_LDI_PM` (14): bits 16..23 of program-memory word address (`pm_hh8`).
    Hh8LdiPm,
    /// `R_AVR_CALL` (18): 22-bit program-memory word address for `jmp`/`call`.
    Call,
    /// `R_AVR_MS8_LDI` (22): bits 24..31 of symbol address (`hhi8`).
    Ms8Ldi,
    /// `R_AVR_LO8_LDI_GS` (24): low 8 bits of generate-stub address (`lo8(gs(sym))`).
    Lo8LdiGs,
    /// `R_AVR_HI8_LDI_GS` (25): bits 8..15 of generate-stub address (`hi8(gs(sym))`).
    Hi8LdiGs,
}

impl RelocKind {
    /// Returns the ELF `R_AVR_*` relocation type number.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Pcrel7 => 2,
            Self::Pcrel13 => 3,
            Self::Abs16 => 4,
            Self::Abs16Pm => 5,
            Self::Lo8Ldi => 6,
            Self::Hi8Ldi => 7,
            Self::Hh8Ldi => 8,
            Self::Lo8LdiNeg => 9,
            Self::Hi8LdiNeg => 10,
            Self::Hh8LdiNeg => 11,
            Self::Lo8LdiPm => 12,
            Self::Hi8LdiPm => 13,
            Self::Hh8LdiPm => 14,
            Self::Call => 18,
            Self::Ms8Ldi => 22,
            Self::Lo8LdiGs => 24,
            Self::Hi8LdiGs => 25,
        }
    }

    /// Returns the canonical `R_AVR_*` name for this relocation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pcrel7 => "R_AVR_7_PCREL",
            Self::Pcrel13 => "R_AVR_13_PCREL",
            Self::Abs16 => "R_AVR_16",
            Self::Abs16Pm => "R_AVR_16_PM",
            Self::Lo8Ldi => "R_AVR_LO8_LDI",
            Self::Hi8Ldi => "R_AVR_HI8_LDI",
            Self::Hh8Ldi => "R_AVR_HH8_LDI",
            Self::Lo8LdiNeg => "R_AVR_LO8_LDI_NEG",
            Self::Hi8LdiNeg => "R_AVR_HI8_LDI_NEG",
            Self::Hh8LdiNeg => "R_AVR_HH8_LDI_NEG",
            Self::Lo8LdiPm => "R_AVR_LO8_LDI_PM",
            Self::Hi8LdiPm => "R_AVR_HI8_LDI_PM",
            Self::Hh8LdiPm => "R_AVR_HH8_LDI_PM",
            Self::Call => "R_AVR_CALL",
            Self::Ms8Ldi => "R_AVR_MS8_LDI",
            Self::Lo8LdiGs => "R_AVR_LO8_LDI_GS",
            Self::Hi8LdiGs => "R_AVR_HI8_LDI_GS",
        }
    }
}

/// A single relocation request for an encoded AVR instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocReq {
    /// Byte offset of the patched field within [`Encoded::bytes`].
    pub offset: usize,
    /// Relocation kind to apply.
    pub kind: RelocKind,
    /// Referenced symbol name.
    pub symbol: String,
    /// Constant addend associated with the relocation.
    pub addend: i64,
}

/// An encoded AVR instruction together with any required relocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// Little-endian AVR machine-code bytes.
    pub bytes: Vec<u8>,
    /// Relocations targeting fields inside [`Self::bytes`].
    pub relocations: Vec<RelocReq>,
}

#[cfg(test)]
mod tests {
    use super::{Encoded, RelocKind, RelocReq};
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    #[test]
    fn avr_relocation_numbers_and_names_match_abi() {
        let cases = [
            (RelocKind::Pcrel7, 2, "R_AVR_7_PCREL"),
            (RelocKind::Pcrel13, 3, "R_AVR_13_PCREL"),
            (RelocKind::Abs16, 4, "R_AVR_16"),
            (RelocKind::Abs16Pm, 5, "R_AVR_16_PM"),
            (RelocKind::Lo8Ldi, 6, "R_AVR_LO8_LDI"),
            (RelocKind::Hi8Ldi, 7, "R_AVR_HI8_LDI"),
            (RelocKind::Hh8Ldi, 8, "R_AVR_HH8_LDI"),
            (RelocKind::Lo8LdiNeg, 9, "R_AVR_LO8_LDI_NEG"),
            (RelocKind::Hi8LdiNeg, 10, "R_AVR_HI8_LDI_NEG"),
            (RelocKind::Hh8LdiNeg, 11, "R_AVR_HH8_LDI_NEG"),
            (RelocKind::Lo8LdiPm, 12, "R_AVR_LO8_LDI_PM"),
            (RelocKind::Hi8LdiPm, 13, "R_AVR_HI8_LDI_PM"),
            (RelocKind::Hh8LdiPm, 14, "R_AVR_HH8_LDI_PM"),
            (RelocKind::Call, 18, "R_AVR_CALL"),
            (RelocKind::Ms8Ldi, 22, "R_AVR_MS8_LDI"),
            (RelocKind::Lo8LdiGs, 24, "R_AVR_LO8_LDI_GS"),
            (RelocKind::Hi8LdiGs, 25, "R_AVR_HI8_LDI_GS"),
        ];
        for (kind, number, name) in cases {
            assert_eq!(kind.elf_type(), number);
            assert_eq!(kind.name(), name);
            assert_ne!(format!("{kind:?}"), "");
        }
        let req = RelocReq {
            offset: 0,
            kind: RelocKind::Call,
            symbol: String::from("main"),
            addend: 0,
        };
        let encoded = Encoded {
            bytes: vec![0x0e, 0x94, 0x00, 0x00],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations.first(), Some(&req));
        assert_ne!(format!("{encoded:?}"), "");
    }
}
