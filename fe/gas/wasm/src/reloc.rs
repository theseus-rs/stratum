//! Relocation requests reported alongside symbolic WebAssembly encodings.

use alloc::string::String;
use alloc::vec::Vec;

/// WebAssembly object-file relocation kinds defined by the WebAssembly Tool Conventions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RelocKind {
    /// `R_WASM_FUNCTION_INDEX_LEB` (0): 5-byte ULEB128 function index.
    FunctionIndexLeb,
    /// `R_WASM_TABLE_INDEX_SLEB` (1): 5-byte SLEB128 table element index.
    TableIndexSleb,
    /// `R_WASM_TABLE_INDEX_I32` (2): 32-bit little-endian table element index.
    TableIndexI32,
    /// `R_WASM_MEMORY_ADDR_LEB` (3): 5-byte ULEB128 linear memory offset.
    MemoryAddrLeb,
    /// `R_WASM_MEMORY_ADDR_SLEB` (4): 5-byte SLEB128 linear memory address.
    MemoryAddrSleb,
    /// `R_WASM_MEMORY_ADDR_I32` (5): 32-bit little-endian linear memory address.
    MemoryAddrI32,
    /// `R_WASM_TYPE_INDEX_LEB` (6): 5-byte ULEB128/SLEB128 signature type index.
    TypeIndexLeb,
    /// `R_WASM_GLOBAL_INDEX_LEB` (7): 5-byte ULEB128 global index.
    GlobalIndexLeb,
    /// `R_WASM_FUNCTION_OFFSET_I32` (8): 32-bit function offset in code section.
    FunctionOffsetI32,
    /// `R_WASM_SECTION_OFFSET_I32` (9): 32-bit section-relative offset.
    SectionOffsetI32,
    /// `R_WASM_TAG_INDEX_LEB` (10): 5-byte ULEB128 exception tag index.
    TagIndexLeb,
    /// `R_WASM_MEMORY_ADDR_LEB64` (14): 10-byte ULEB128 wasm64 linear memory offset.
    MemoryAddrLeb64,
    /// `R_WASM_MEMORY_ADDR_SLEB64` (15): 10-byte SLEB128 wasm64 linear memory address.
    MemoryAddrSleb64,
    /// `R_WASM_TABLE_NUMBER_LEB` (20): 5-byte ULEB128 table number.
    TableNumberLeb,
}

impl RelocKind {
    /// Returns the WebAssembly object-file relocation type number (`R_WASM_*`).
    #[must_use]
    pub const fn wasm_type(self) -> u32 {
        match self {
            Self::FunctionIndexLeb => 0,
            Self::TableIndexSleb => 1,
            Self::TableIndexI32 => 2,
            Self::MemoryAddrLeb => 3,
            Self::MemoryAddrSleb => 4,
            Self::MemoryAddrI32 => 5,
            Self::TypeIndexLeb => 6,
            Self::GlobalIndexLeb => 7,
            Self::FunctionOffsetI32 => 8,
            Self::SectionOffsetI32 => 9,
            Self::TagIndexLeb => 10,
            Self::MemoryAddrLeb64 => 14,
            Self::MemoryAddrSleb64 => 15,
            Self::TableNumberLeb => 20,
        }
    }

    /// Returns the canonical `R_WASM_*` name for this relocation kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::FunctionIndexLeb => "R_WASM_FUNCTION_INDEX_LEB",
            Self::TableIndexSleb => "R_WASM_TABLE_INDEX_SLEB",
            Self::TableIndexI32 => "R_WASM_TABLE_INDEX_I32",
            Self::MemoryAddrLeb => "R_WASM_MEMORY_ADDR_LEB",
            Self::MemoryAddrSleb => "R_WASM_MEMORY_ADDR_SLEB",
            Self::MemoryAddrI32 => "R_WASM_MEMORY_ADDR_I32",
            Self::TypeIndexLeb => "R_WASM_TYPE_INDEX_LEB",
            Self::GlobalIndexLeb => "R_WASM_GLOBAL_INDEX_LEB",
            Self::FunctionOffsetI32 => "R_WASM_FUNCTION_OFFSET_I32",
            Self::SectionOffsetI32 => "R_WASM_SECTION_OFFSET_I32",
            Self::TagIndexLeb => "R_WASM_TAG_INDEX_LEB",
            Self::MemoryAddrLeb64 => "R_WASM_MEMORY_ADDR_LEB64",
            Self::MemoryAddrSleb64 => "R_WASM_MEMORY_ADDR_SLEB64",
            Self::TableNumberLeb => "R_WASM_TABLE_NUMBER_LEB",
        }
    }
}

/// A single relocation request for an encoded WebAssembly instruction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocReq {
    /// Byte offset of the relocated field within [`Encoded::bytes`].
    pub offset: usize,
    /// Relocation kind to apply.
    pub kind: RelocKind,
    /// Referenced symbol name.
    pub symbol: String,
    /// Constant addend associated with the relocation.
    pub addend: i64,
}

/// An encoded WebAssembly instruction together with any required relocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Encoded {
    /// Encoded WebAssembly bytecode bytes.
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
    fn wasm_relocation_numbers_and_names_match_spec() {
        let cases = [
            (RelocKind::FunctionIndexLeb, 0, "R_WASM_FUNCTION_INDEX_LEB"),
            (RelocKind::TableIndexSleb, 1, "R_WASM_TABLE_INDEX_SLEB"),
            (RelocKind::TableIndexI32, 2, "R_WASM_TABLE_INDEX_I32"),
            (RelocKind::MemoryAddrLeb, 3, "R_WASM_MEMORY_ADDR_LEB"),
            (RelocKind::MemoryAddrSleb, 4, "R_WASM_MEMORY_ADDR_SLEB"),
            (RelocKind::MemoryAddrI32, 5, "R_WASM_MEMORY_ADDR_I32"),
            (RelocKind::TypeIndexLeb, 6, "R_WASM_TYPE_INDEX_LEB"),
            (RelocKind::GlobalIndexLeb, 7, "R_WASM_GLOBAL_INDEX_LEB"),
            (
                RelocKind::FunctionOffsetI32,
                8,
                "R_WASM_FUNCTION_OFFSET_I32",
            ),
            (RelocKind::SectionOffsetI32, 9, "R_WASM_SECTION_OFFSET_I32"),
            (RelocKind::TagIndexLeb, 10, "R_WASM_TAG_INDEX_LEB"),
            (RelocKind::MemoryAddrLeb64, 14, "R_WASM_MEMORY_ADDR_LEB64"),
            (RelocKind::MemoryAddrSleb64, 15, "R_WASM_MEMORY_ADDR_SLEB64"),
            (RelocKind::TableNumberLeb, 20, "R_WASM_TABLE_NUMBER_LEB"),
        ];
        for (kind, number, name) in cases {
            assert_eq!(kind.wasm_type(), number);
            assert_eq!(kind.name(), name);
            assert_ne!(format!("{kind:?}"), "");
        }
        let req = RelocReq {
            offset: 1,
            kind: RelocKind::FunctionIndexLeb,
            symbol: String::from("foo"),
            addend: 0,
        };
        let encoded = Encoded {
            bytes: vec![0x10, 0x80, 0x80, 0x80, 0x80, 0x00],
            relocations: vec![req.clone()],
        };
        assert_eq!(encoded.relocations.first(), Some(&req));
        assert_ne!(format!("{encoded:?}"), "");
    }
}
