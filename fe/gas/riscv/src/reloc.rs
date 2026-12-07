//! Relocation requests reported alongside a symbolic RISC-V instruction encoding.

use alloc::string::String;
use alloc::vec::Vec;

/// The core RISC-V relocation kinds reported by [`crate::encode_with_relocs`].
///
/// Each kind names the ELF `R_RISCV_*` type the object writer materializes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_RISCV_BRANCH` (16): a B-type branch target.
    Branch,
    /// `R_RISCV_JAL` (17): a J-type jump target.
    Jal,
    /// `R_RISCV_CALL_PLT` (19): an AUIPC/JALR call or tail pair.
    Call,
}

impl RelocKind {
    /// The ELF `R_RISCV_*` type number for this kind.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Branch => 16,
            Self::Jal => 17,
            Self::Call => 19,
        }
    }
}

/// Complete RISC-V psABI ELF relocation kinds, including relocation modifiers (`%hi`, `%lo`,
/// `%pcrel_hi`, `%pcrel_lo`, `%tprel_*`, `%got_pcrel_hi`) and compressed branch/jump forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfRelocKind {
    /// `R_RISCV_BRANCH` (16).
    Branch,
    /// `R_RISCV_JAL` (17).
    Jal,
    /// `R_RISCV_CALL_PLT` (19).
    CallPlt,
    /// `R_RISCV_GOT_HI20` (20): `%got_pcrel_hi(sym)`.
    GotHi20,
    /// `R_RISCV_PCREL_HI20` (23): `%pcrel_hi(sym)`.
    PcrelHi20,
    /// `R_RISCV_PCREL_LO12_I` (24): `%pcrel_lo(sym)` on I-type instructions.
    PcrelLo12I,
    /// `R_RISCV_PCREL_LO12_S` (25): `%pcrel_lo(sym)` on S-type instructions.
    PcrelLo12S,
    /// `R_RISCV_HI20` (26): `%hi(sym)`.
    Hi20,
    /// `R_RISCV_LO12_I` (27): `%lo(sym)` on I-type instructions.
    Lo12I,
    /// `R_RISCV_LO12_S` (28): `%lo(sym)` on S-type instructions.
    Lo12S,
    /// `R_RISCV_TPREL_HI20` (29): `%tprel_hi(sym)`.
    TprelHi20,
    /// `R_RISCV_TPREL_LO12_I` (30): `%tprel_lo(sym)` on I-type instructions.
    TprelLo12I,
    /// `R_RISCV_TPREL_LO12_S` (31): `%tprel_lo(sym)` on S-type instructions.
    TprelLo12S,
    /// `R_RISCV_TPREL_ADD` (32): `%tprel_add(sym)` on `add`.
    TprelAdd,
    /// `R_RISCV_RVC_BRANCH` (44): compressed `c.beqz`/`c.bnez` target.
    RvcBranch,
    /// `R_RISCV_RVC_JUMP` (45): compressed `c.j`/`c.jal` target.
    RvcJump,
}

impl ElfRelocKind {
    /// The ELF `R_RISCV_*` type number for this relocation kind.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Branch => 16,
            Self::Jal => 17,
            Self::CallPlt => 19,
            Self::GotHi20 => 20,
            Self::PcrelHi20 => 23,
            Self::PcrelLo12I => 24,
            Self::PcrelLo12S => 25,
            Self::Hi20 => 26,
            Self::Lo12I => 27,
            Self::Lo12S => 28,
            Self::TprelHi20 => 29,
            Self::TprelLo12I => 30,
            Self::TprelLo12S => 31,
            Self::TprelAdd => 32,
            Self::RvcBranch => 44,
            Self::RvcJump => 45,
        }
    }

    /// Returns the instruction byte width covered by this relocation.
    #[must_use]
    pub const fn width(self) -> usize {
        match self {
            Self::CallPlt => 8,
            Self::RvcBranch | Self::RvcJump => 2,
            Self::Branch
            | Self::Jal
            | Self::GotHi20
            | Self::PcrelHi20
            | Self::PcrelLo12I
            | Self::PcrelLo12S
            | Self::Hi20
            | Self::Lo12I
            | Self::Lo12S
            | Self::TprelHi20
            | Self::TprelLo12I
            | Self::TprelLo12S
            | Self::TprelAdd => 4,
        }
    }

    /// Maps into the legacy 3-variant [`RelocKind`] when representable.
    #[must_use]
    pub const fn as_core_kind(self) -> Option<RelocKind> {
        match self {
            Self::Branch => Some(RelocKind::Branch),
            Self::Jal => Some(RelocKind::Jal),
            Self::CallPlt => Some(RelocKind::Call),
            Self::GotHi20
            | Self::PcrelHi20
            | Self::PcrelLo12I
            | Self::PcrelLo12S
            | Self::Hi20
            | Self::Lo12I
            | Self::Lo12S
            | Self::TprelHi20
            | Self::TprelLo12I
            | Self::TprelLo12S
            | Self::TprelAdd
            | Self::RvcBranch
            | Self::RvcJump => None,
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

/// A single full psABI ELF relocation request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElfRelocReq {
    /// Byte offset of the patched field within the instruction's bytes.
    pub offset: usize,
    /// The full psABI ELF relocation kind.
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
    /// The core relocations to apply to those bytes.
    pub relocations: Vec<RelocReq>,
}

/// An encoded instruction together with all psABI ELF relocations it requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullEncoded {
    /// The instruction's machine-code bytes.
    pub bytes: Vec<u8>,
    /// All ELF relocations to apply to those bytes.
    pub relocations: Vec<ElfRelocReq>,
}

#[cfg(test)]
mod tests {
    use super::{ElfRelocKind, ElfRelocReq, Encoded, FullEncoded, RelocKind, RelocReq};
    use crate::alloc_prelude::*;

    #[test]
    fn relocation_kinds_report_elf_types_and_widths() {
        assert_eq!(RelocKind::Branch.elf_type(), 16);
        assert_eq!(RelocKind::Jal.elf_type(), 17);
        assert_eq!(RelocKind::Call.elf_type(), 19);

        let all = [
            (ElfRelocKind::Branch, 16, 4, Some(RelocKind::Branch)),
            (ElfRelocKind::Jal, 17, 4, Some(RelocKind::Jal)),
            (ElfRelocKind::CallPlt, 19, 8, Some(RelocKind::Call)),
            (ElfRelocKind::GotHi20, 20, 4, None),
            (ElfRelocKind::PcrelHi20, 23, 4, None),
            (ElfRelocKind::PcrelLo12I, 24, 4, None),
            (ElfRelocKind::PcrelLo12S, 25, 4, None),
            (ElfRelocKind::Hi20, 26, 4, None),
            (ElfRelocKind::Lo12I, 27, 4, None),
            (ElfRelocKind::Lo12S, 28, 4, None),
            (ElfRelocKind::TprelHi20, 29, 4, None),
            (ElfRelocKind::TprelLo12I, 30, 4, None),
            (ElfRelocKind::TprelLo12S, 31, 4, None),
            (ElfRelocKind::TprelAdd, 32, 4, None),
            (ElfRelocKind::RvcBranch, 44, 2, None),
            (ElfRelocKind::RvcJump, 45, 2, None),
        ];
        for (kind, elf, width, core) in all {
            assert_eq!(kind.elf_type(), elf);
            assert_eq!(kind.width(), width);
            assert_eq!(kind.as_core_kind(), core);
        }
    }

    #[test]
    fn relocation_types_are_debuggable_and_comparable() {
        let req = RelocReq {
            offset: 0,
            kind: RelocKind::Jal,
            symbol: String::from("target"),
            addend: 4,
        };
        let encoded = Encoded {
            bytes: vec![0, 0, 0, 0],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations.first(), Some(&req));
        assert!(format!("{encoded:?}").contains("target"));

        let full_req = ElfRelocReq {
            offset: 0,
            kind: ElfRelocKind::Hi20,
            symbol: String::from("foo"),
            addend: 0,
        };
        let full = FullEncoded {
            bytes: vec![0, 0, 0, 0],
            relocations: vec![full_req.clone()],
        };
        assert_eq!(full.relocations.first(), Some(&full_req));
        assert!(format!("{full:?}").contains("foo"));
    }
}
