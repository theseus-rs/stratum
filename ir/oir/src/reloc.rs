//! Neutral relocations: the format-independent description of "patch this offset with the
//! address of that symbol".
//!
//! Each codec maps its own relocation-type zoo (ELF `R_*`, Mach-O `*_RELOC_*`, PE
//! `IMAGE_REL_*`) onto [`RelocKind`], preserving any type it does not model through
//! [`RelocKind::Other`].

use crate::model::{SectionId, SymbolId};

/// The neutral classification of a relocation's arithmetic.
///
/// Neutral PC-relative kinds use `S + A - P`, where `P` is the address of the first byte of the
/// relocated field. A container whose raw relocation is end-relative must translate its addend
/// at the format boundary. [`Self::Other`] retains the source format's native convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelocKind {
    /// Write the symbol's absolute 64-bit address.
    Absolute64,
    /// Write the symbol's absolute 32-bit address.
    Absolute32,
    /// Write a 32-bit displacement from the start of the fixup to the symbol (PC-relative).
    Relative32,
    /// Write a 64-bit displacement from the start of the fixup to the symbol (PC-relative).
    Relative64,
    /// A Global Offset Table (GOT) relative reference.
    GotRelative,
    /// A Procedure Linkage Table (PLT) relative reference.
    PltRelative,
    /// A relocation Stratum does not model, keyed by its raw format-specific type id.
    Other(u32),
}

impl RelocKind {
    /// Returns the encoded field width implied by a neutral relocation kind.
    ///
    /// Format-specific [`Self::Other`] kinds need their source format's explicit width metadata.
    #[must_use]
    pub const fn field_width(self) -> Option<u8> {
        match self {
            Self::Absolute64 | Self::Relative64 => Some(8),
            Self::Absolute32 | Self::Relative32 | Self::GotRelative | Self::PltRelative => Some(4),
            Self::Other(_) => None,
        }
    }
}

/// A request to patch bytes in a section with a value derived from a symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relocation {
    /// Section whose bytes are patched.
    pub section: SectionId,
    /// Byte offset of the fixup within the section.
    pub offset: u64,
    /// Symbol whose address feeds the fixup.
    pub symbol: SymbolId,
    /// The arithmetic to apply.
    pub kind: RelocKind,
    /// A constant added to the symbol's value before the fixup is written.
    pub addend: i64,
}
