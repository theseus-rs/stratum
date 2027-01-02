//! On-disk constants for the Portable Executable / COFF container.

/// `MZ` DOS header signature.
pub const DOS_MAGIC: u16 = 0x5A4D;
/// Offset within the DOS header holding the file offset of the PE signature.
pub const E_LFANEW_OFFSET: usize = 0x3C;
/// `PE\0\0` signature introducing the COFF header.
pub const PE_SIGNATURE: u32 = 0x0000_4550;

/// `IMAGE_FILE_MACHINE_I386`.
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
/// `IMAGE_FILE_MACHINE_ARMNT`.
pub const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01C4;
/// `IMAGE_FILE_MACHINE_AMD64`.
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
/// `IMAGE_FILE_MACHINE_ARM64`.
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

/// `IMAGE_FILE_EXECUTABLE_IMAGE`.
pub const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
/// `IMAGE_FILE_32BIT_MACHINE`.
pub const IMAGE_FILE_32BIT_MACHINE: u16 = 0x0100;
/// `IMAGE_FILE_LARGE_ADDRESS_AWARE`.
pub const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
/// `IMAGE_NT_OPTIONAL_HDR32_MAGIC` (PE32).
pub const OPTIONAL_MAGIC_PE32: u16 = 0x010B;
/// `IMAGE_NT_OPTIONAL_HDR64_MAGIC` (PE32+).
pub const OPTIONAL_MAGIC_PE32PLUS: u16 = 0x020B;
/// `IMAGE_SUBSYSTEM_WINDOWS_CUI` (console).
pub const SUBSYSTEM_WINDOWS_CUI: u16 = 3;
/// Number of data directory entries in the optional header.
pub const NUMBER_OF_DIRECTORIES: u32 = 16;
/// Index of the export table data directory.
pub const DIRECTORY_EXPORT: usize = 0;
/// Index of the import table data directory.
pub const DIRECTORY_IMPORT: usize = 1;
/// Index of the base relocation table data directory.
pub const DIRECTORY_BASERELOC: usize = 5;
/// Index of the debug table data directory.
pub const DIRECTORY_DEBUG: usize = 6;
/// Index of the thread-local storage (TLS) data directory.
pub const DIRECTORY_TLS: usize = 9;
/// `IMAGE_DEBUG_TYPE_CODEVIEW`.
pub const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
/// Byte size of `IMAGE_TLS_DIRECTORY32`.
pub const TLS_DIRECTORY_SIZE_PE32: u32 = 24;
/// Byte size of `IMAGE_TLS_DIRECTORY64`.
pub const TLS_DIRECTORY_SIZE_PE32PLUS: u32 = 40;
/// Bit mask extracting COFF object section alignment (`IMAGE_SCN_ALIGN_*BYTES`).
pub const SCN_ALIGN_MASK: u32 = 0x00F0_0000;

/// Section contains executable code.
pub const SCN_CNT_CODE: u32 = 0x0000_0020;
/// Section contains initialised data.
pub const SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
/// Section contains uninitialised data.
pub const SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
/// Section is executable.
pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
/// Section is readable.
pub const SCN_MEM_READ: u32 = 0x4000_0000;
/// Section is writable.
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// COFF external symbol storage class.
pub const SYM_CLASS_EXTERNAL: u8 = 2;
/// COFF static symbol storage class.
pub const SYM_CLASS_STATIC: u8 = 3;
/// COFF function derived type.
pub const SYM_DTYPE_FUNCTION: u16 = 0x20;

/// COFF symbol is undefined, or common when its value is nonzero.
pub const SYM_SECTION_UNDEFINED: u16 = 0;
/// COFF symbol has an absolute, non-relocatable value (`-1` as a signed section number).
pub const SYM_SECTION_ABSOLUTE: u16 = u16::MAX;
/// COFF symbol carries debugging metadata (`-2` as a signed section number).
pub const SYM_SECTION_DEBUG: u16 = u16::MAX - 1;

/// `IMAGE_REL_I386_DIR32`.
pub const PE_RELOC_I386_DIR32: u16 = 0x0006;
/// `IMAGE_REL_I386_SECREL`.
pub const PE_RELOC_I386_SECREL: u16 = 0x000B;
/// `IMAGE_REL_I386_REL32`.
pub const PE_RELOC_I386_REL32: u16 = 0x0014;
/// `IMAGE_REL_AMD64_ADDR64`.
pub const PE_RELOC_AMD64_ADDR64: u16 = 0x0001;
/// `IMAGE_REL_AMD64_ADDR32`.
pub const PE_RELOC_AMD64_ADDR32: u16 = 0x0002;
/// `IMAGE_REL_AMD64_REL32`.
pub const PE_RELOC_AMD64_REL32: u16 = 0x0004;
/// `IMAGE_REL_AMD64_REL32_1`.
pub const PE_RELOC_AMD64_REL32_1: u16 = 0x0005;
/// `IMAGE_REL_AMD64_REL32_2`.
pub const PE_RELOC_AMD64_REL32_2: u16 = 0x0006;
/// `IMAGE_REL_AMD64_REL32_3`.
pub const PE_RELOC_AMD64_REL32_3: u16 = 0x0007;
/// `IMAGE_REL_AMD64_REL32_4`.
pub const PE_RELOC_AMD64_REL32_4: u16 = 0x0008;
/// `IMAGE_REL_AMD64_REL32_5`.
pub const PE_RELOC_AMD64_REL32_5: u16 = 0x0009;
/// `IMAGE_REL_AMD64_SECREL`.
pub const PE_RELOC_AMD64_SECREL: u16 = 0x000B;
/// `IMAGE_REL_ARM_ADDR32`.
pub const PE_RELOC_ARM_ADDR32: u16 = 0x0001;
/// `IMAGE_REL_ARM_REL32`.
pub const PE_RELOC_ARM_REL32: u16 = 0x0003;
/// `IMAGE_REL_ARM64_ADDR32`.
pub const PE_RELOC_ARM64_ADDR32: u16 = 0x0001;
/// `IMAGE_REL_ARM64_ADDR64`.
pub const PE_RELOC_ARM64_ADDR64: u16 = 0x0002;
/// `IMAGE_REL_ARM64_BRANCH26`.
pub const PE_RELOC_ARM64_BRANCH26: u16 = 0x0003;
/// `IMAGE_REL_ARM64_PAGEBASE_REL21`.
pub const PE_RELOC_ARM64_PAGEBASE_REL21: u16 = 0x0004;
/// `IMAGE_REL_ARM64_PAGEOFFSET_12A`.
pub const PE_RELOC_ARM64_PAGEOFFSET_12A: u16 = 0x0006;
/// `IMAGE_REL_ARM64_SECREL`.
pub const PE_RELOC_ARM64_SECREL: u16 = 0x0008;
/// `IMAGE_REL_ARM64_REL32`.
pub const PE_RELOC_ARM64_REL32: u16 = 0x0011;

/// Returns the encoded byte width for the relocation forms this codec can round-trip exactly.
#[must_use]
pub(crate) const fn coff_reloc_width(machine: u16, raw: u16) -> Option<u8> {
    match (machine, raw) {
        (IMAGE_FILE_MACHINE_AMD64, PE_RELOC_AMD64_ADDR64)
        | (IMAGE_FILE_MACHINE_ARM64, PE_RELOC_ARM64_ADDR64) => Some(8),
        (
            IMAGE_FILE_MACHINE_AMD64,
            PE_RELOC_AMD64_ADDR32
            | PE_RELOC_AMD64_REL32
            | PE_RELOC_AMD64_REL32_1
            | PE_RELOC_AMD64_REL32_2
            | PE_RELOC_AMD64_REL32_3
            | PE_RELOC_AMD64_REL32_4
            | PE_RELOC_AMD64_REL32_5
            | PE_RELOC_AMD64_SECREL,
        )
        | (
            IMAGE_FILE_MACHINE_I386,
            PE_RELOC_I386_DIR32 | PE_RELOC_I386_REL32 | PE_RELOC_I386_SECREL,
        )
        | (IMAGE_FILE_MACHINE_ARMNT, PE_RELOC_ARM_ADDR32 | PE_RELOC_ARM_REL32)
        | (
            IMAGE_FILE_MACHINE_ARM64,
            PE_RELOC_ARM64_ADDR32
            | PE_RELOC_ARM64_BRANCH26
            | PE_RELOC_ARM64_PAGEBASE_REL21
            | PE_RELOC_ARM64_PAGEOFFSET_12A
            | PE_RELOC_ARM64_SECREL
            | PE_RELOC_ARM64_REL32,
        ) => Some(4),
        _ => None,
    }
}

/// Returns whether a supported COFF relocation encodes a PC-relative reference.
#[must_use]
pub(crate) const fn coff_reloc_pc_relative(machine: u16, raw: u16) -> Option<bool> {
    match (machine, raw) {
        (
            IMAGE_FILE_MACHINE_AMD64,
            PE_RELOC_AMD64_REL32
            | PE_RELOC_AMD64_REL32_1
            | PE_RELOC_AMD64_REL32_2
            | PE_RELOC_AMD64_REL32_3
            | PE_RELOC_AMD64_REL32_4
            | PE_RELOC_AMD64_REL32_5,
        )
        | (IMAGE_FILE_MACHINE_I386, PE_RELOC_I386_REL32)
        | (IMAGE_FILE_MACHINE_ARMNT, PE_RELOC_ARM_REL32)
        | (
            IMAGE_FILE_MACHINE_ARM64,
            PE_RELOC_ARM64_BRANCH26 | PE_RELOC_ARM64_PAGEBASE_REL21 | PE_RELOC_ARM64_REL32,
        ) => Some(true),
        (
            IMAGE_FILE_MACHINE_AMD64,
            PE_RELOC_AMD64_ADDR32 | PE_RELOC_AMD64_ADDR64 | PE_RELOC_AMD64_SECREL,
        )
        | (IMAGE_FILE_MACHINE_I386, PE_RELOC_I386_DIR32 | PE_RELOC_I386_SECREL)
        | (IMAGE_FILE_MACHINE_ARMNT, PE_RELOC_ARM_ADDR32)
        | (
            IMAGE_FILE_MACHINE_ARM64,
            PE_RELOC_ARM64_ADDR32
            | PE_RELOC_ARM64_ADDR64
            | PE_RELOC_ARM64_PAGEOFFSET_12A
            | PE_RELOC_ARM64_SECREL,
        ) => Some(false),
        _ => None,
    }
}

/// COFF relocation entry size in bytes (`IMAGE_RELOCATION`).
pub const RELOCATION_ENTRY_SIZE: u32 = 10;

/// COFF header size in bytes.
pub const COFF_HEADER_SIZE: u32 = 20;
/// PE32 optional header size in bytes (including the 16 data directories).
pub const OPTIONAL_HEADER_SIZE_PE32: u16 = 224;
/// PE32+ optional header size in bytes (including the 16 data directories).
pub const OPTIONAL_HEADER_SIZE_PE32PLUS: u16 = 240;
/// Section table entry size in bytes.
pub const SECTION_HEADER_SIZE: u32 = 40;
/// COFF symbol-table entry size in bytes.
pub const SYMBOL_TABLE_ENTRY_SIZE: u32 = 18;

/// In-file alignment of section bodies.
pub const FILE_ALIGNMENT: u32 = 0x200;
/// In-memory alignment of sections.
pub const SECTION_ALIGNMENT: u32 = 0x1000;
/// Preferred load address for PE32+ images.
pub const IMAGE_BASE64: u64 = 0x1_4000_0000;
/// Preferred load address for PE32 images.
pub const IMAGE_BASE32: u32 = 0x0040_0000;
