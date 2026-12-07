//! Relocation requests reported alongside a symbolic instruction encoding.
//!
//! When an instruction references a symbol (a `call`/`jmp` branch target or a RIP-relative
//! symbol load), the encoder emits a zero displacement field and records a [`RelocReq`]
//! describing the patch the object writer must apply.

use alloc::string::String;
use alloc::vec::Vec;

/// The x86-64 relocation kinds the encoder reports.
///
/// Each kind names the ELF `R_X86_64_*` type the object writer materializes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_X86_64_64` (1): an absolute 64-bit value.
    Abs64,
    /// `R_X86_64_32` (10): a zero-extended absolute 32-bit value.
    Abs32,
    /// `R_X86_64_PC32` (2): a 32-bit PC-relative displacement to the symbol.
    Pc32,
    /// `R_X86_64_PLT32` (4): a 32-bit PC-relative displacement to the symbol's PLT entry.
    Plt32,
    /// `R_X86_64_32S` (11): a sign-extended absolute 32-bit address displacement.
    Abs32S,
    /// `R_X86_64_16` (12): an absolute 16-bit value.
    Abs16,
    /// `R_X86_64_8` (14): an absolute 8-bit value.
    Abs8,
    /// `R_X86_64_GOTPCREL` (9): a non-relaxable 32-bit reference to a GOT entry.
    GotPcRel,
    /// `R_X86_64_TLSGD` (19): the general-dynamic TLS address sequence.
    TlsGd,
    /// `R_X86_64_TLSLD` (20): the local-dynamic TLS address sequence.
    TlsLd,
    /// `R_X86_64_GOTTPOFF` (22): the initial-exec TLS offset in the GOT.
    GotTpOff,
    /// `R_X86_64_GOTPCRELX` (41): a relaxable, non-REX GOT load.
    GotPcRelX,
    /// `R_X86_64_REX_GOTPCRELX` (42): a relaxable GOT load carrying a REX prefix.
    RexGotPcRelX,
}

impl RelocKind {
    /// The ELF `R_X86_64_*` type number for this kind.
    #[must_use]
    pub const fn elf_type(self) -> u32 {
        match self {
            Self::Abs64 => 1,
            Self::Abs32 => 10,
            Self::Pc32 => 2,
            Self::Plt32 => 4,
            Self::Abs32S => 11,
            Self::Abs16 => 12,
            Self::Abs8 => 14,
            Self::GotPcRel => 9,
            Self::TlsGd => 19,
            Self::TlsLd => 20,
            Self::GotTpOff => 22,
            Self::GotPcRelX => 41,
            Self::RexGotPcRelX => 42,
        }
    }

    /// Returns the number of bytes occupied by this relocation's encoded field.
    #[must_use]
    pub const fn field_width(self) -> u8 {
        match self {
            Self::Abs64 => 8,
            Self::Abs16 => 2,
            Self::Abs8 => 1,
            Self::Abs32
            | Self::Pc32
            | Self::Plt32
            | Self::Abs32S
            | Self::GotPcRel
            | Self::TlsGd
            | Self::TlsLd
            | Self::GotTpOff
            | Self::GotPcRelX
            | Self::RexGotPcRelX => 4,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RelocKind;

    #[test]
    fn absolute_relocation_kinds_report_elf_numbers() {
        assert_eq!(RelocKind::Abs64.elf_type(), 1);
        assert_eq!(RelocKind::Abs32.elf_type(), 10);
        assert_eq!(RelocKind::Abs16.elf_type(), 12);
        assert_eq!(RelocKind::Abs8.elf_type(), 14);
    }
}

/// A single relocation request for an encoded instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocReq {
    /// Byte offset of the patched field within the instruction's bytes.
    pub offset: usize,
    /// The relocation kind to apply.
    pub kind: RelocKind,
    /// The referenced symbol's spelling, or empty for an absolute target in the addend.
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
