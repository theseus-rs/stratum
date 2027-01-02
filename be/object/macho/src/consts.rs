//! On-disk constants for the Mach-O container and its embedded code signature.
//!
//! Includes magic numbers, CPU types/subtypes, load-command identifiers, segment/section flags,
//! `nlist` symbol flags, relocation types, and `SuperBlob`/`CodeDirectory` constants used by
//! [`crate::read()`] and [`crate::write()`].

/// 32-bit little-endian Mach-O magic (`MH_MAGIC`).
pub const MH_MAGIC: u32 = 0xFEED_FACE;
/// 64-bit little-endian Mach-O magic (`MH_MAGIC_64`).
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
/// `CPU_TYPE_I386`.
pub const CPU_TYPE_I386: u32 = 0x0000_0007;
/// `CPU_TYPE_X86_64`.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// `CPU_TYPE_ARM`.
pub const CPU_TYPE_ARM: u32 = 0x0000_000C;
/// `CPU_TYPE_ARM64`.
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
/// `CPU_SUBTYPE_I386_ALL`.
pub const CPU_SUBTYPE_I386_ALL: u32 = 0x0000_0003;
/// `CPU_SUBTYPE_X86_64_ALL`.
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 0x0000_0003;
/// `CPU_SUBTYPE_ARM_ALL`.
pub const CPU_SUBTYPE_ARM_ALL: u32 = 0x0000_0000;
/// `CPU_SUBTYPE_ARM64_ALL`.
pub const CPU_SUBTYPE_ARM64_ALL: u32 = 0x0000_0000;

/// `MH_OBJECT` file type.
pub const MH_OBJECT: u32 = 0x1;
/// `MH_EXECUTE` file type.
pub const MH_EXECUTE: u32 = 0x2;

/// `LC_SEGMENT` load command.
pub const LC_SEGMENT: u32 = 0x1;
/// `LC_SYMTAB` load command.
pub const LC_SYMTAB: u32 = 0x2;
/// `LC_DYSYMTAB` load command.
pub const LC_DYSYMTAB: u32 = 0xB;
/// `LC_LOAD_DYLINKER` load command.
pub const LC_LOAD_DYLINKER: u32 = 0xE;
/// `LC_LOAD_DYLIB` load command.
pub const LC_LOAD_DYLIB: u32 = 0xC;
/// `LC_SEGMENT_64` load command.
pub const LC_SEGMENT_64: u32 = 0x19;
/// `LC_DYLD_INFO_ONLY` load command (`LC_REQ_DYLD | LC_DYLD_INFO`).
pub const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
/// `LC_MAIN` load command (`LC_REQ_DYLD | 0x28`).
pub const LC_MAIN: u32 = 0x8000_0028;
/// `LC_BUILD_VERSION` load command.
pub const LC_BUILD_VERSION: u32 = 0x32;
/// `LC_CODE_SIGNATURE` load command.
pub const LC_CODE_SIGNATURE: u32 = 0x1D;

/// `MH_NOUNDEFS`.
pub const MH_NOUNDEFS: u32 = 0x1;
/// `MH_DYLDLINK`.
pub const MH_DYLDLINK: u32 = 0x4;
/// `MH_TWOLEVEL`.
pub const MH_TWOLEVEL: u32 = 0x80;
/// `MH_PIE`.
pub const MH_PIE: u32 = 0x20_0000;
/// Default executable flags.
pub const MH_FLAGS: u32 = MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE;
/// `PLATFORM_MACOS`.
pub const PLATFORM_MACOS: u32 = 1;
/// Minimum macOS version encoded as `X.Y.Z` nibbles (11.0.0).
pub const MIN_MACOS_VERSION: u32 = 0x000B_0000;
/// Path to the dynamic linker.
pub const DYLD_PATH: &str = "/usr/lib/dyld";
/// Conventional `libSystem` install name.
pub const LIBSYSTEM_PATH: &str = "/usr/lib/libSystem.B.dylib";

/// `VM_PROT_READ`.
pub const VM_PROT_READ: u32 = 0x1;
/// `VM_PROT_WRITE`.
pub const VM_PROT_WRITE: u32 = 0x2;
/// `VM_PROT_EXECUTE`.
pub const VM_PROT_EXECUTE: u32 = 0x4;

/// `S_REGULAR`.
pub const S_REGULAR: u32 = 0x0;
/// `S_ZEROFILL`.
pub const S_ZEROFILL: u32 = 0x1;
/// `S_THREAD_LOCAL_REGULAR`.
pub const S_THREAD_LOCAL_REGULAR: u32 = 0x11;
/// `S_THREAD_LOCAL_ZEROFILL`.
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
/// `S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS`.
pub const S_TEXT_FLAGS: u32 = 0x8000_0400;

/// `N_EXT` bit.
pub const N_EXT: u8 = 0x01;
/// `N_TYPE` mask.
pub const N_TYPE: u8 = 0x0E;
/// `N_UNDF` symbol type.
pub const N_UNDF: u8 = 0x00;
/// `N_SECT` symbol type.
pub const N_SECT: u8 = 0x0E;
/// `N_WEAK_DEF` descriptor bit.
pub const N_WEAK_DEF: u16 = 0x0080;
/// `REFERENCE_FLAG_UNDEFINED_NON_LAZY`.
pub const REFERENCE_FLAG_UNDEFINED_NON_LAZY: u16 = 0x0;

/// Size of `mach_header`.
pub const MACH_HEADER_32_SIZE: u32 = 28;
/// Size of `mach_header_64`.
pub const MACH_HEADER_64_SIZE: u32 = 32;
/// Size of a `segment_command` with no sections.
pub const SEGMENT_COMMAND_32_SIZE: u32 = 56;
/// Size of a `segment_command_64` with no sections.
pub const SEGMENT_COMMAND_64_SIZE: u32 = 72;
/// Size of a `section`.
pub const SECTION_32_SIZE: u32 = 68;
/// Size of a `section_64`.
pub const SECTION_64_SIZE: u32 = 80;
/// Size of an `LC_SYMTAB` command.
pub const SYMTAB_COMMAND_SIZE: u32 = 24;
/// Size of an `LC_DYSYMTAB` command.
pub const DYSYMTAB_COMMAND_SIZE: u32 = 80;
/// Size of an `LC_DYLD_INFO_ONLY` command.
pub const DYLD_INFO_COMMAND_SIZE: u32 = 48;
/// Size of an `LC_CODE_SIGNATURE` command.
pub const CODE_SIGNATURE_COMMAND_SIZE: u32 = 16;
/// Size of an `LC_BUILD_VERSION` command with no tools.
pub const BUILD_VERSION_COMMAND_SIZE: u32 = 24;
/// Size of an `LC_MAIN` command.
pub const MAIN_COMMAND_SIZE: u32 = 24;
/// Size of the fixed `LC_LOAD_DYLINKER` command.
pub const DYLINKER_COMMAND_SIZE: u32 = 32;
/// Fixed `LC_LOAD_DYLIB` header bytes before the install-name string.
pub const DYLIB_COMMAND_HEADER_SIZE: u32 = 24;
/// Size of a 64-bit `nlist` entry.
pub const NLIST_64_SIZE: u32 = 16;
/// Size of a 32-bit `nlist` entry.
pub const NLIST_32_SIZE: u32 = 12;
/// Size of a Mach-O relocation entry.
pub const RELOCATION_INFO_SIZE: u32 = 8;

/// arm64 macOS uses 16 KiB virtual pages for segment alignment.
pub const ARM64_PAGE_SIZE: u64 = 0x4000;
/// x86 macOS uses 4 KiB virtual pages.
pub const X86_PAGE_SIZE: u64 = 0x1000;
/// Back-compatible page-size constant used by the arm64 sample.
pub const PAGE_SIZE: u64 = ARM64_PAGE_SIZE;
/// The classic 4 GiB `__PAGEZERO` for 64-bit Mach-O.
pub const PAGEZERO_SIZE: u64 = 0x1_0000_0000;
/// 32-bit `__PAGEZERO` size.
pub const PAGEZERO_32_SIZE: u64 = 0x1000;
/// Load address of 64-bit `__TEXT`.
pub const TEXT_VMADDR: u64 = PAGEZERO_SIZE;
/// Load address of 32-bit `__TEXT`.
pub const TEXT_32_VMADDR: u64 = PAGEZERO_32_SIZE;

/// `CSMAGIC_EMBEDDED_SIGNATURE`.
pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
/// `CSMAGIC_CODEDIRECTORY`.
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
/// `CSSLOT_CODEDIRECTORY`.
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
/// `CS_ADHOC` flag.
pub const CS_ADHOC: u32 = 0x0000_0002;
/// `CS_EXECSEG_MAIN_BINARY`.
pub const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
/// `CS_HASHTYPE_SHA256`.
pub const CS_HASHTYPE_SHA256: u8 = 2;
/// SHA-256 digest length.
pub const CS_HASH_SIZE_SHA256: u8 = 32;
/// Code-signature page size is fixed at 4 KiB (log2).
pub const CS_PAGE_SHIFT: u8 = 12;
/// Code-signature page size in bytes.
pub const CS_PAGE_SIZE: u64 = 1 << CS_PAGE_SHIFT;
/// `CodeDirectory` version supporting the exec-segment fields.
pub const CS_CODEDIRECTORY_VERSION: u32 = 0x0002_0400;

// Additional factual Mach-O binary-interface constants used by Stratum.

/// `MH_CORE` core file type.
pub const MH_CORE: u32 = 0x4;
/// `MH_DYLIB` dynamically bound shared library file type.
pub const MH_DYLIB: u32 = 0x6;

/// `CPU_ARCH_ABI64` 64-bit ABI flag bit.
pub const CPU_ARCH_ABI64: u32 = 0x0100_0000;
/// `CPU_TYPE_POWERPC`.
pub const CPU_TYPE_POWERPC: u32 = 0x12;
/// `CPU_TYPE_POWERPC64`.
pub const CPU_TYPE_POWERPC64: u32 = CPU_TYPE_POWERPC | CPU_ARCH_ABI64;

/// `LC_REQ_DYLD` flag bit for load commands required by the dynamic linker.
pub const LC_REQ_DYLD: u32 = 0x8000_0000;
/// `LC_THREAD` load command.
pub const LC_THREAD: u32 = 0x4;
/// `LC_UNIXTHREAD` load command.
pub const LC_UNIXTHREAD: u32 = 0x5;
/// `LC_ID_DYLIB` load command.
pub const LC_ID_DYLIB: u32 = 0xD;
/// `LC_LOAD_WEAK_DYLIB` load command.
pub const LC_LOAD_WEAK_DYLIB: u32 = LC_REQ_DYLD | 0x18;
/// `LC_REEXPORT_DYLIB` load command.
pub const LC_REEXPORT_DYLIB: u32 = LC_REQ_DYLD | 0x1F;
/// `LC_LAZY_LOAD_DYLIB` load command.
pub const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
/// `LC_LOAD_UPWARD_DYLIB` load command.
pub const LC_LOAD_UPWARD_DYLIB: u32 = LC_REQ_DYLD | 0x23;

/// `x86_THREAD_STATE32` flavor identifier.
pub const X86_THREAD_STATE32: u32 = 1;
/// 32-bit word count for `x86_THREAD_STATE32`.
pub const X86_THREAD_STATE32_COUNT: u32 = 16;
/// `x86_THREAD_STATE64` flavor identifier.
pub const X86_THREAD_STATE64: u32 = 4;
/// 32-bit word count for `x86_THREAD_STATE64`.
pub const X86_THREAD_STATE64_COUNT: u32 = 42;
/// `ARM_THREAD_STATE` flavor identifier.
pub const ARM_THREAD_STATE: u32 = 1;
/// 32-bit word count for `ARM_THREAD_STATE`.
pub const ARM_THREAD_STATE_COUNT: u32 = 17;
/// `ARM_THREAD_STATE64` flavor identifier.
pub const ARM_THREAD_STATE64: u32 = 6;
/// 32-bit word count for `ARM_THREAD_STATE64`.
pub const ARM_THREAD_STATE64_COUNT: u32 = 68;
/// Fixed header size of `LC_THREAD` / `LC_UNIXTHREAD` before the register state payload.
pub const THREAD_COMMAND_HEADER_SIZE: u32 = 16;

/// Mask extracting the low-byte section type from `section.flags`.
pub const SECTION_TYPE_MASK: u32 = 0x0000_00FF;

/// `N_STAB` debug-symbol mask in `n_type`.
pub const N_STAB: u8 = 0xE0;
/// `N_PEXT` private-external bit in `n_type`.
pub const N_PEXT: u8 = 0x10;
/// `N_ABS` absolute symbol type in `n_type`.
pub const N_ABS: u8 = 0x2;
/// Mask extracting the two-level namespace library ordinal from `n_desc`.
pub const N_DESC_LIBRARY_ORDINAL_MASK: u16 = 0xFF00;
/// `N_WEAK_REF` descriptor bit.
pub const N_WEAK_REF: u16 = 0x40;
/// Maximum two-level library ordinal.
pub const MAX_LIBRARY_ORDINAL: u8 = 0xFD;
/// `DYNAMIC_LOOKUP_ORDINAL` flat-namespace dynamic lookup ordinal.
pub const DYNAMIC_LOOKUP_ORDINAL: u8 = 0xFE;
/// `EXECUTABLE_ORDINAL` main-executable ordinal.
pub const EXECUTABLE_ORDINAL: u8 = 0xFF;
