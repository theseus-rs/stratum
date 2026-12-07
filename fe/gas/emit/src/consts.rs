//! ELF32 and ELF64 `ET_REL` constants for the GAS-faithful object writer.

/// ELF32 class identifier (`EI_CLASS`).
pub(crate) const ELFCLASS32: u8 = 1;
/// ELF64 class identifier (`EI_CLASS`).
pub(crate) const ELFCLASS64: u8 = 2;
/// Little-endian data encoding (`EI_DATA`).
pub(crate) const ELFDATA2LSB: u8 = 1;
/// Big-endian data encoding (`EI_DATA`).
pub(crate) const ELFDATA2MSB: u8 = 2;

/// Size in bytes of the ELF32 header.
pub(crate) const EHDR32_SIZE: u16 = 52;
/// Size in bytes of the ELF64 header.
pub(crate) const EHDR_SIZE: u16 = 64;
/// Size in bytes of one ELF32 section header.
pub(crate) const SHDR32_SIZE: u16 = 40;
/// Size in bytes of one ELF64 section header.
pub(crate) const SHDR_SIZE: u16 = 64;
/// Size in bytes of one ELF32 symbol-table entry.
pub(crate) const SYM32_SIZE: u64 = 16;
/// Size in bytes of one ELF64 symbol-table entry.
pub(crate) const SYM_SIZE: u64 = 24;
/// Size in bytes of one ELF32 Rel relocation entry.
pub(crate) const REL32_SIZE: u64 = 8;
/// Size in bytes of one ELF64 Rel relocation entry.
pub(crate) const REL64_SIZE: u64 = 16;
/// Size in bytes of one ELF32 Rela relocation entry.
pub(crate) const RELA32_SIZE: u64 = 12;
/// Size in bytes of one ELF64 Rela relocation entry.
pub(crate) const RELA_SIZE: u64 = 24;

/// `e_type` value for a relocatable object.
pub(crate) const ET_REL: u16 = 1;
/// Current ELF version.
pub(crate) const EV_CURRENT: u32 = 1;
/// GNU ELF OS/ABI identification used when GNU-specific section semantics are present.
pub(crate) const ELFOSABI_GNU: u8 = 3;

/// Program-defined contents.
pub(crate) const SHT_PROGBITS: u32 = 1;
/// Symbol table.
pub(crate) const SHT_SYMTAB: u32 = 2;
/// String table.
pub(crate) const SHT_STRTAB: u32 = 3;
/// Relocation entries with explicit addends.
pub(crate) const SHT_RELA: u32 = 4;
/// Note section.
pub(crate) const SHT_NOTE: u32 = 7;
/// Occupies no file space (`.bss`).
pub(crate) const SHT_NOBITS: u32 = 8;
/// Relocation entries without explicit addends.
pub(crate) const SHT_REL: u32 = 9;
/// Constructor pointer array.
pub(crate) const SHT_INIT_ARRAY: u32 = 14;
/// Destructor pointer array.
pub(crate) const SHT_FINI_ARRAY: u32 = 15;
/// Pre-constructor pointer array.
pub(crate) const SHT_PREINIT_ARRAY: u32 = 16;
/// ELF section group.
pub(crate) const SHT_GROUP: u32 = 17;
/// Extended symbol-table section-header indices.
pub(crate) const SHT_SYMTAB_SHNDX: u32 = 18;
/// Generic GNU attributes.
pub(crate) const SHT_GNU_ATTRIBUTES: u32 = 0x6fff_fff5;
/// LLVM address-significance table.
pub(crate) const SHT_LLVM_ADDRSIG: u32 = 0x6fff_4c03;
/// Target processor attributes (ARM, `AArch64`, and RISC-V).
pub(crate) const SHT_PROCESSOR_ATTRIBUTES: u32 = 0x7000_0003;
/// x86-64 unwind information.
pub(crate) const SHT_X86_64_UNWIND: u32 = 0x7000_0001;
/// MIPS register information.
pub(crate) const SHT_MIPS_REGINFO: u32 = 0x7000_0006;
/// MIPS options records.
pub(crate) const SHT_MIPS_OPTIONS: u32 = 0x7000_000d;
/// MIPS DWARF/debug payload.
pub(crate) const SHT_MIPS_DWARF: u32 = 0x7000_001e;
/// MIPS ABI flags.
pub(crate) const SHT_MIPS_ABIFLAGS: u32 = 0x7000_002a;
pub(crate) const SHT_IA64_UNWIND: u32 = 0x7000_0001;

/// Writable at run time.
pub(crate) const SHF_WRITE: u64 = 0x1;
/// Occupies memory at run time.
pub(crate) const SHF_ALLOC: u64 = 0x2;
/// Executable machine instructions.
pub(crate) const SHF_EXECINSTR: u64 = 0x4;
/// Fixed-size entries may be merged by the linker.
pub(crate) const SHF_MERGE: u64 = 0x10;
/// Entries contain NUL-terminated strings.
pub(crate) const SHF_STRINGS: u64 = 0x20;
/// Section header `sh_info` carries a section-header index.
pub(crate) const SHF_INFO_LINK: u64 = 0x40;
/// Section order follows the section referenced by `sh_link`.
pub(crate) const SHF_LINK_ORDER: u64 = 0x80;
/// Section belongs to an ELF group.
pub(crate) const SHF_GROUP: u64 = 0x200;
/// Contributes to the thread-local storage template.
pub(crate) const SHF_TLS: u64 = 0x400;
/// Keep the section during linker garbage collection.
pub(crate) const SHF_GNU_RETAIN: u64 = 0x20_0000;
/// x86-64 large code-model section.
pub(crate) const SHF_X86_64_LARGE: u64 = 0x1000_0000;
/// Exclude the section from linked output.
pub(crate) const SHF_EXCLUDE: u64 = 0x8000_0000;

/// Local-binding symbol.
pub(crate) const STB_LOCAL: u8 = 0;
/// Global-binding symbol.
pub(crate) const STB_GLOBAL: u8 = 1;
/// Weak-binding symbol.
pub(crate) const STB_WEAK: u8 = 2;
/// GNU process-unique symbol binding.
pub(crate) const STB_GNU_UNIQUE: u8 = 10;

/// Unspecified symbol type.
pub(crate) const STT_NOTYPE: u8 = 0;
/// Data-object symbol type.
pub(crate) const STT_OBJECT: u8 = 1;
/// Function symbol type.
pub(crate) const STT_FUNC: u8 = 2;
/// Section symbol type.
pub(crate) const STT_SECTION: u8 = 3;
/// Source-file marker symbol type.
pub(crate) const STT_FILE: u8 = 4;
/// Common symbol type selected by `--elf-stt-common=yes`.
pub(crate) const STT_COMMON: u8 = 5;
/// Thread-local storage symbol.
pub(crate) const STT_TLS: u8 = 6;
/// GNU indirect-function symbol type.
pub(crate) const STT_GNU_IFUNC: u8 = 10;

/// Absolute symbol section index.
pub(crate) const SHN_ABS: u16 = 0xfff1;
/// Common symbol pseudo-section index.
pub(crate) const SHN_COMMON: u16 = 0xfff2;
/// Undefined symbol section index.
pub(crate) const SHN_UNDEF: u16 = 0;
/// First reserved section-header index; larger tables require ELF extended numbering.
pub(crate) const SHN_LORESERVE: u16 = 0xff00;
/// Escape section-header index indicating the real 32-bit index is stored externally.
pub(crate) const SHN_XINDEX: u16 = 0xffff;

/// The GNU note name with its terminating NUL, padded to a 4-byte boundary.
pub(crate) const NOTE_NAME: &str = ".note.gnu.property";

/// The fixed 48-byte `.note.gnu.property` payload GAS 2.47 emits for instruction-free
/// x86-64 input: an empty `GNU_PROPERTY_X86_ISA_1_USED` and a `GNU_PROPERTY_X86_FEATURE_2_USED`
/// of `X86`.
pub(crate) const NOTE_BYTES: [u8; 48] = [
    0x04, 0x00, 0x00, 0x00, // namesz = 4 ("GNU\0")
    0x20, 0x00, 0x00, 0x00, // descsz = 32
    0x05, 0x00, 0x00, 0x00, // type = NT_GNU_PROPERTY_TYPE_0
    0x47, 0x4e, 0x55, 0x00, // "GNU\0"
    0x02, 0x00, 0x01, 0xc0, // pr_type = GNU_PROPERTY_X86_ISA_1_USED
    0x04, 0x00, 0x00, 0x00, // pr_datasz = 4
    0x00, 0x00, 0x00, 0x00, // pr_data = 0
    0x00, 0x00, 0x00, 0x00, // padding to 8
    0x01, 0x00, 0x01, 0xc0, // pr_type = GNU_PROPERTY_X86_FEATURE_2_USED
    0x04, 0x00, 0x00, 0x00, // pr_datasz = 4
    0x01, 0x00, 0x00, 0x00, // pr_data = X86
    0x00, 0x00, 0x00, 0x00, // padding to 8
];

/// The `.note.gnu.property` payload GAS 2.47 emits when at least one x86-64 instruction is
/// present (`GNU_PROPERTY_X86_ISA_1_USED = GNU_PROPERTY_X86_ISA_1_BASELINE`).
pub(crate) const NOTE_BYTES_BASELINE: [u8; 48] = [
    0x04, 0x00, 0x00, 0x00, // namesz = 4 ("GNU\0")
    0x20, 0x00, 0x00, 0x00, // descsz = 32
    0x05, 0x00, 0x00, 0x00, // type = NT_GNU_PROPERTY_TYPE_0
    0x47, 0x4e, 0x55, 0x00, // "GNU\0"
    0x02, 0x00, 0x01, 0xc0, // pr_type = GNU_PROPERTY_X86_ISA_1_USED
    0x04, 0x00, 0x00, 0x00, // pr_datasz = 4
    0x01, 0x00, 0x00, 0x00, // pr_data = GNU_PROPERTY_X86_ISA_1_BASELINE
    0x00, 0x00, 0x00, 0x00, // padding to 8
    0x01, 0x00, 0x01, 0xc0, // pr_type = GNU_PROPERTY_X86_FEATURE_2_USED
    0x04, 0x00, 0x00, 0x00, // pr_datasz = 4
    0x01, 0x00, 0x00, 0x00, // pr_data = X86
    0x00, 0x00, 0x00, 0x00, // padding to 8
];
