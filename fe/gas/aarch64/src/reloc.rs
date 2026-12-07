//! Relocation requests reported alongside a symbolic `AArch64` instruction encoding.
//!
//! Symbolic targets and relocation modifiers (`:lo12:`, `:got:`, `:got_lo12:`, `:tprel_hi12:`,
//! `:tprel_lo12:`, `:tprel_lo12_nc:`) encode with zero immediate fields and report the ELF
//! relocation the object writer must apply.

use alloc::string::String;
use alloc::vec::Vec;

/// The `AArch64` relocation kinds the encoder reports.
///
/// Each kind names the ELF `R_AARCH64_*` type the object writer materializes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_AARCH64_LD_PREL_LO19` (273): a 19-bit PC-relative literal load target.
    LdPrelLo19,
    /// `R_AARCH64_ADR_PREL_LO21` (274): a 21-bit PC-relative address for `adr`.
    AdrPrelLo21,
    /// `R_AARCH64_ADR_PREL_PG_HI21` (275): a 21-bit page-relative address for `adrp`.
    AdrPrelPgHi21,
    /// `R_AARCH64_ADD_ABS_LO12_NC` (277): low 12 bits for `add ... :lo12:sym`.
    AddAbsLo12Nc,
    /// `R_AARCH64_LDST8_ABS_LO12_NC` (278): low 12 bits for 8-bit load/store `:lo12:sym`.
    Ldst8AbsLo12Nc,
    /// `R_AARCH64_TSTBR14` (279): a 14-bit PC-relative branch immediate for `tbz`/`tbnz`.
    TstBr14,
    /// `R_AARCH64_CONDBR19` (280): a 19-bit PC-relative branch immediate for `b.cond`/`cbz`/`cbnz`.
    CondBr19,
    /// `R_AARCH64_JUMP26` (282): a 26-bit PC-relative branch immediate for `b`.
    Jump26,
    /// `R_AARCH64_CALL26` (283): a 26-bit PC-relative branch immediate for `bl`.
    Call26,
    /// `R_AARCH64_LDST16_ABS_LO12_NC` (284): low 12 bits for 16-bit load/store `:lo12:sym`.
    Ldst16AbsLo12Nc,
    /// `R_AARCH64_LDST32_ABS_LO12_NC` (285): low 12 bits for 32-bit load/store `:lo12:sym`.
    Ldst32AbsLo12Nc,
    /// `R_AARCH64_LDST64_ABS_LO12_NC` (286): low 12 bits for 64-bit load/store `:lo12:sym`.
    Ldst64AbsLo12Nc,
    /// `R_AARCH64_LDST128_ABS_LO12_NC` (299): low 12 bits for 128-bit load/store `:lo12:sym`.
    Ldst128AbsLo12Nc,
    /// `R_AARCH64_ADR_GOT_PAGE` (311): GOT page relocation for `adrp ... :got:sym`.
    AdrGotPage,
    /// `R_AARCH64_LD64_GOT_LO12_NC` (312): GOT low 12 bits for `ldr ... [xn, :got_lo12:sym]`.
    Ld64GotLo12Nc,
    /// `R_AARCH64_TLSLE_ADD_TPREL_HI12` (549): TLS LE high 12 bits for `:tprel_hi12:sym`.
    TlsleAddTprelHi12,
    /// `R_AARCH64_TLSLE_ADD_TPREL_LO12` (550): TLS LE low 12 bits for `:tprel_lo12:sym`.
    TlsleAddTprelLo12,
    /// `R_AARCH64_TLSLE_ADD_TPREL_LO12_NC` (551): TLS LE low 12 bits (no check) for `:tprel_lo12_nc:sym`.
    TlsleAddTprelLo12Nc,
}

impl RelocKind {
    /// The ELF `R_AARCH64_*` type number for this kind.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::LdPrelLo19 => 273,
            Self::AdrPrelLo21 => 274,
            Self::AdrPrelPgHi21 => 275,
            Self::AddAbsLo12Nc => 277,
            Self::Ldst8AbsLo12Nc => 278,
            Self::TstBr14 => 279,
            Self::CondBr19 => 280,
            Self::Jump26 => 282,
            Self::Call26 => 283,
            Self::Ldst16AbsLo12Nc => 284,
            Self::Ldst32AbsLo12Nc => 285,
            Self::Ldst64AbsLo12Nc => 286,
            Self::Ldst128AbsLo12Nc => 299,
            Self::AdrGotPage => 311,
            Self::Ld64GotLo12Nc => 312,
            Self::TlsleAddTprelHi12 => 549,
            Self::TlsleAddTprelLo12 => 550,
            Self::TlsleAddTprelLo12Nc => 551,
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
    fn relocation_kinds_expose_elf_types() {
        let cases = [
            (RelocKind::LdPrelLo19, 273),
            (RelocKind::AdrPrelLo21, 274),
            (RelocKind::AdrPrelPgHi21, 275),
            (RelocKind::AddAbsLo12Nc, 277),
            (RelocKind::Ldst8AbsLo12Nc, 278),
            (RelocKind::TstBr14, 279),
            (RelocKind::CondBr19, 280),
            (RelocKind::Jump26, 282),
            (RelocKind::Call26, 283),
            (RelocKind::Ldst16AbsLo12Nc, 284),
            (RelocKind::Ldst32AbsLo12Nc, 285),
            (RelocKind::Ldst64AbsLo12Nc, 286),
            (RelocKind::Ldst128AbsLo12Nc, 299),
            (RelocKind::AdrGotPage, 311),
            (RelocKind::Ld64GotLo12Nc, 312),
            (RelocKind::TlsleAddTprelHi12, 549),
            (RelocKind::TlsleAddTprelLo12, 550),
            (RelocKind::TlsleAddTprelLo12Nc, 551),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.elf_type(), expected);
            assert_ne!(format!("{kind:?}"), "");
        }
    }

    #[test]
    fn relocation_records_are_plain_data() {
        let req = RelocReq {
            offset: 0,
            kind: RelocKind::Jump26,
            symbol: "target".to_string(),
            addend: 4,
        };
        let encoded = Encoded {
            bytes: vec![0, 0, 0, 0],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations.first(), Some(&req));
        assert_ne!(format!("{encoded:?}"), "");
    }
}
