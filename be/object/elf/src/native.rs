//! Lossless ELF-native structures and byte parsing.

use crate::consts::{MAGIC, elf32, elf64};
use stratum_oir::{
    Architecture, BinaryFormat, ByteReader, ElfFacts, ElfSectionAttributesFact,
    ElfSectionGroupFact, ElfSectionTypeFact, Endianness, Error, FormatFacts, ObjectKind,
    ObjectModule, PtrWidth, RelocKind, Relocation, Result, Section, SectionFlags, SectionId,
    SectionKind, Segment, SymbolBinding, SymbolEntry, SymbolFlags, SymbolId, SymbolKind,
    SymbolVisibility, TargetSpec, TlsTemplate,
};
use stratum_utils::{lossless_enum, lossless_flags};

extern crate alloc;
use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;

const EI_NIDENT: usize = ElfIdentField::Nident.raw();
const PN_XNUM: u16 = 0xffff;
/// Native parsing copies section contents, so cap aggregate materialization for untrusted files.
const MAX_MATERIALIZED_ELF_SECTION_BYTES: u64 = 64 * 1024 * 1024;
/// Projection contains a few program-header/section-header cross checks. Bound their aggregate
/// Cartesian input before entering those loops so a tiny-payload ELF cannot force quadratic CPU.
const MAX_PROGRAM_SECTION_PROJECTION_PAIRS: u64 = 4 * 1024 * 1024;

// Clean-room ELF binary-interface constant definitions recording factual numeric values
// from the System V Generic ABI (gABI), the ELF-64 Object File Format specification,
// processor-specific ABIs, historic unofficial ELF machine IDs observed for binary
// interoperability (e.g. Epiphany/MT/S12Z/FR-V/DLX/Xstormy16/MeP/IQ2000), and Stratum's
// internal `Mcs48 = 0x8048` ID. Unrecognized raw values are preserved losslessly.

lossless_enum! {
    /// ELF object file type (`e_type`).
    pub enum ElfType: u16 {
        /// `ET_NONE`: no file type.
        None = 0,
        /// `ET_REL`: relocatable object file.
        Relocatable = 1,
        /// `ET_EXEC`: executable file.
        Executable = 2,
        /// `ET_DYN`: shared object file.
        Dynamic = 3,
        /// `ET_CORE`: core file.
        Core = 4,
        /// `ET_LOOS`: start of OS-specific range.
        Loos = 0xfe00,
        /// `ET_HIOS`: end of OS-specific range.
        Hios = 0xfeff,
        /// `ET_LOPROC`: start of processor-specific range.
        Loproc = 0xff00,
        /// `ET_HIPROC`: end of processor-specific range.
        Hiproc = 0xffff,
        ;
        /// Unrecognized raw `e_type` value preserved losslessly.
        Other(u16),
    }
    canonical {
        None = 0,
        Relocatable = 1,
        Executable = 2,
        Dynamic = 3,
        Core = 4,
        Loos = 0xfe00,
        Hios = 0xfeff,
        Loproc = 0xff00,
        Hiproc = 0xffff,
    }
    default 0;
}

lossless_enum! {
    /// ELF target machine architecture (`e_machine`) for Stratum's supported targets.
    pub enum ElfMachine: u16 {
        /// `EM_NONE`: no machine.
        None = 0,
        /// `EM_SPARC`: SPARC (32-bit).
        Sparc = 2,
        /// `EM_386`: Intel 80386.
        X86 = 3,
        /// `EM_68K`: Motorola 68000 family.
        X68K = 4,
        /// `EM_MIPS`: MIPS architecture.
        Mips = 8,
        /// `EM_PARISC`: Hewlett-Packard PA-RISC.
        Parisc = 15,
        /// `EM_PPC`: PowerPC (32-bit).
        PowerPc = 20,
        /// `EM_PPC64`: PowerPC (64-bit).
        PowerPc64 = 21,
        /// `EM_S390`: IBM System/390 and z/Architecture.
        S390 = 22,
        /// `EM_SPU`: IBM SPU/SPC.
        Spu = 23,
        /// `EM_MCORE`: Motorola M*Core.
        Mcore = 39,
        /// `EM_RCE`: alias for `EM_MCORE` (39).
        Rce = 39,
        /// `EM_ARM`: Arm 32-bit architecture.
        Arm = 40,
        /// `EM_ALPHA`: Digital Alpha (historic ELF registry assignment 41).
        Alpha = 41,
        /// `EM_SH`: Hitachi / Renesas SuperH.
        Sh = 42,
        /// `EM_SPARCV9`: SPARC V9 (64-bit).
        SparcV9 = 43,
        /// `EM_ARC`: Argonaut RISC Core.
        Arc = 45,
        /// `EM_H8_300`: Hitachi / Renesas H8/300.
        H8300 = 46,
        /// `EM_H8_300H`: Hitachi / Renesas H8/300H.
        H8300H = 47,
        /// `EM_H8S`: Hitachi / Renesas H8S.
        H8S = 48,
        /// `EM_IA_64`: Intel Itanium (IA-64).
        Ia64 = 50,
        /// `EM_68HC12`: Motorola 68HC12.
        X68Hc12 = 53,
        /// `EM_X86_64`: AMD x86-64.
        X86_64 = 62,
        /// `EM_68HC11`: Motorola 68HC11.
        X68Hc11 = 70,
        /// `EM_VAX`: Digital VAX.
        Vax = 75,
        /// `EM_CRIS`: Axis Communications CRIS.
        Cris = 76,
        /// `EM_MMIX`: Donald Knuth's MMIX.
        Mmix = 80,
        /// `EM_AVR`: Atmel / Microchip AVR.
        Avr = 83,
        /// `EM_FR30`: Fujitsu FR30.
        Fr30 = 84,
        /// `EM_D10V`: Mitsubishi D10V.
        D10V = 85,
        /// `EM_D30V`: Mitsubishi D30V.
        D30V = 86,
        /// `EM_V850`: NEC / Renesas V850.
        V850 = 87,
        /// `EM_M32R`: Mitsubishi / Renesas M32R.
        M32R = 88,
        /// `EM_MN10300`: Matsushita MN10300.
        Mn10300 = 89,
        /// `EM_MN10200`: Matsushita MN10200.
        Mn10200 = 90,
        /// `EM_PJ`: Sun picoJava.
        Pj = 91,
        /// `EM_OPENRISC`: OpenRISC 1000.
        Openrisc = 92,
        /// `EM_XTENSA`: Tensilica / Cadence Xtensa.
        Xtensa = 94,
        /// `EM_NS32K`: National Semiconductor 32000.
        Ns32K = 97,
        /// `EM_IP2K`: Ubicom IP2xxx.
        Ip2K = 101,
        /// `EM_MSP430`: Texas Instruments MSP430.
        Msp430 = 105,
        /// `EM_BLACKFIN`: Analog Devices Blackfin.
        Blackfin = 106,
        /// `EM_ALTERA_NIOS2`: Altera Nios II.
        AlteraNios2 = 113,
        /// `EM_CRX`: National Semiconductor CRX.
        Crx = 114,
        /// `EM_XGATE`: Motorola / Freescale XGATE.
        Xgate = 115,
        /// `EM_M32C`: Renesas M32C.
        M32C = 120,
        /// `EM_SCORE7`: Sunplus S+core7.
        Score7 = 135,
        /// `EM_LATTICEMICO32`: LatticeMico32.
        Latticemico32 = 138,
        /// `EM_TI_C6000`: Texas Instruments TMS320C6000.
        TiC6000 = 140,
        /// `EM_TI_PRU`: Texas Instruments PRU.
        TiPru = 144,
        /// `EM_QDSP6`: Qualcomm Hexagon.
        Hexagon = 164,
        /// `EM_8051`: Intel 8051 (MCS-51).
        X8051 = 165,
        /// `EM_NDS32`: Andes Technology NDS32.
        Nds32 = 167,
        /// `EM_RX`: Renesas RX.
        Rx = 173,
        /// `EM_METAG`: Imagination Technologies META.
        Metag = 174,
        /// `EM_CR16`: National Semiconductor CompactRISC CR16.
        Cr16 = 177,
        /// `EM_AARCH64`: Arm 64-bit (`AArch64`).
        Aarch64 = 183,
        /// `EM_TILEPRO`: Tilera TILEPro.
        Tilepro = 188,
        /// `EM_MICROBLAZE`: Xilinx / AMD MicroBlaze.
        Microblaze = 189,
        /// `EM_TILEGX`: Tilera TILE-Gx.
        Tilegx = 191,
        /// `EM_ARC_COMPACT2`: Synopsys ARCv2.
        ArcCompact2 = 195,
        /// `EM_RL78`: Renesas RL78.
        Rl78 = 197,
        /// `EM_Z80`: Zilog Z80.
        Z80 = 220,
        /// `EM_VISIUM`: Controls and Data Services VISIUMcore.
        Visium = 221,
        /// `EM_FT32`: FTDI Chip FT32.
        Ft32 = 222,
        /// `EM_MOXIE`: Moxie processor family.
        Moxie = 223,
        /// `EM_RISCV`: RISC-V.
        Riscv = 243,
        /// `EM_BPF`: Berkeley Packet Filter (eBPF).
        Bpf = 247,
        /// `EM_CSKY`: C-SKY.
        Csky = 252,
        /// `EM_KVX`: Kalray VLIW core.
        Kvx = 256,
        /// `EM_LOONGARCH`: LoongArch.
        LoongArch = 258,
        /// Adapteva Epiphany ELF machine assignment (`0x1223`).
        Epiphany = 0x1223,
        /// Morpho Technologies MT ELF machine assignment (`0x2530`).
        Mt = 0x2530,
        /// Freescale / NXP S12Z ELF machine assignment (`0x4def`).
        S12z = 0x4def,
        /// Fujitsu FR-V ELF machine assignment (`0x5441`).
        Frv = 0x5441,
        /// DLX ELF machine assignment (`0x5aa5`).
        Dlx = 0x5aa5,
        /// Stratum internal ELF machine id for Intel MCS-48 (`0x8048`).
        Mcs48 = 0x8048,
        /// Sanyo Xstormy16 ELF machine assignment (`0xad45`).
        Xstormy16 = 0xad45,
        /// Toshiba MeP historic unofficial ELF machine id (`0xf00d`).
        Mep = 0xf00d,
        /// Vitesse IQ2000 ELF machine assignment (`0xfeba`).
        Iq2000 = 0xfeba,
        ;
        /// Unrecognized raw `e_machine` value preserved losslessly.
        Other(u16),
    }
    canonical {
        None = 0,
        Sparc = 2,
        X86 = 3,
        X68K = 4,
        Mips = 8,
        Parisc = 15,
        PowerPc = 20,
        PowerPc64 = 21,
        S390 = 22,
        Spu = 23,
        Mcore = 39,
        Arm = 40,
        Alpha = 41,
        Sh = 42,
        SparcV9 = 43,
        Arc = 45,
        H8300 = 46,
        H8300H = 47,
        H8S = 48,
        Ia64 = 50,
        X68Hc12 = 53,
        X86_64 = 62,
        X68Hc11 = 70,
        Vax = 75,
        Cris = 76,
        Mmix = 80,
        Avr = 83,
        Fr30 = 84,
        D10V = 85,
        D30V = 86,
        V850 = 87,
        M32R = 88,
        Mn10300 = 89,
        Mn10200 = 90,
        Pj = 91,
        Openrisc = 92,
        Xtensa = 94,
        Ns32K = 97,
        Ip2K = 101,
        Msp430 = 105,
        Blackfin = 106,
        AlteraNios2 = 113,
        Crx = 114,
        Xgate = 115,
        M32C = 120,
        Score7 = 135,
        Latticemico32 = 138,
        TiC6000 = 140,
        TiPru = 144,
        Hexagon = 164,
        X8051 = 165,
        Nds32 = 167,
        Rx = 173,
        Metag = 174,
        Cr16 = 177,
        Aarch64 = 183,
        Tilepro = 188,
        Microblaze = 189,
        Tilegx = 191,
        ArcCompact2 = 195,
        Rl78 = 197,
        Z80 = 220,
        Visium = 221,
        Ft32 = 222,
        Moxie = 223,
        Riscv = 243,
        Bpf = 247,
        Csky = 252,
        Kvx = 256,
        LoongArch = 258,
        Epiphany = 0x1223,
        Mt = 0x2530,
        S12z = 0x4def,
        Frv = 0x5441,
        Dlx = 0x5aa5,
        Mcs48 = 0x8048,
        Xstormy16 = 0xad45,
        Mep = 0xf00d,
        Iq2000 = 0xfeba,
    }
    default 0;
}

lossless_enum! {
    /// ELF OS/ABI identification (`EI_OSABI`).
    pub enum ElfOsAbi: u8 {
        /// `ELFOSABI_NONE` / `ELFOSABI_SYSV`: UNIX System V ABI.
        SystemV = 0,
        /// `ELFOSABI_HPUX`: HP-UX ABI.
        HpUx = 1,
        /// `ELFOSABI_NETBSD`: NetBSD ABI.
        NetBsd = 2,
        /// `ELFOSABI_GNU` / `ELFOSABI_LINUX`: GNU/Linux ABI.
        Gnu = 3,
        /// `ELFOSABI_SOLARIS`: Sun Solaris ABI.
        Solaris = 6,
        /// `ELFOSABI_AIX`: IBM AIX ABI.
        Aix = 7,
        /// `ELFOSABI_IRIX`: SGI IRIX ABI.
        Irix = 8,
        /// `ELFOSABI_FREEBSD`: FreeBSD ABI.
        FreeBsd = 9,
        /// `ELFOSABI_TRU64`: Compaq Tru64 UNIX ABI.
        Tru64 = 10,
        /// `ELFOSABI_MODESTO`: Novell Modesto ABI.
        Modesto = 11,
        /// `ELFOSABI_OPENBSD`: OpenBSD ABI.
        OpenBsd = 12,
        /// `ELFOSABI_STANDALONE`: standalone (embedded) application.
        Standalone = 255,
        ;
        /// Unrecognized raw `EI_OSABI` value preserved losslessly.
        Other(u8),
    }
    canonical {
        SystemV = 0,
        HpUx = 1,
        NetBsd = 2,
        Gnu = 3,
        Solaris = 6,
        Aix = 7,
        Irix = 8,
        FreeBsd = 9,
        Tru64 = 10,
        Modesto = 11,
        OpenBsd = 12,
        Standalone = 255,
    }
    default 0;
}

lossless_enum! {
    /// ELF file class (`EI_CLASS`).
    pub enum ElfClass: u8 {
        /// `ELFCLASSNONE`: invalid class.
        None = 0,
        /// `ELFCLASS32`: 32-bit object format.
        Class32 = 1,
        /// `ELFCLASS64`: 64-bit object format.
        Class64 = 2,
        ;
        /// Unrecognized raw `EI_CLASS` value preserved losslessly.
        Other(u8),
    }
    canonical {
        None = 0,
        Class32 = 1,
        Class64 = 2,
    }
    default 0;
}

lossless_enum! {
    /// ELF data encoding (`EI_DATA`).
    pub enum ElfDataEncoding: u8 {
        /// `ELFDATANONE`: invalid data encoding.
        None = 0,
        /// `ELFDATA2LSB`: two's-complement little-endian encoding.
        Little = 1,
        /// `ELFDATA2MSB`: two's-complement big-endian encoding.
        Big = 2,
        ;
        /// Unrecognized raw `EI_DATA` value preserved losslessly.
        Other(u8),
    }
    canonical {
        None = 0,
        Little = 1,
        Big = 2,
    }
    default 0;
}

lossless_enum! {
    /// ELF header version (`EI_VERSION` / `e_version`).
    pub enum ElfVersion: u8 {
        /// `EV_NONE`: invalid version.
        None = 0,
        /// `EV_CURRENT`: current ELF version (1).
        Current = 1,
        ;
        /// Unrecognized raw version value preserved losslessly.
        Other(u8),
    }
    canonical {
        None = 0,
        Current = 1,
    }
    default 0;
}

lossless_enum! {
    /// Byte indices in the 16-byte ELF identification array (`e_ident`).
    pub enum ElfIdentField: usize {
        /// `EI_MAG0`: magic byte 0 (`0x7f`).
        Mag0 = 0,
        /// `EI_MAG1`: magic byte 1 (`b'E'`).
        Mag1 = 1,
        /// `EI_MAG2`: magic byte 2 (`b'L'`).
        Mag2 = 2,
        /// `EI_MAG3`: magic byte 3 (`b'F'`).
        Mag3 = 3,
        /// `EI_CLASS`: object class byte.
        Class = 4,
        /// `EI_DATA`: data encoding byte.
        Data = 5,
        /// `EI_VERSION`: file version byte.
        Version = 6,
        /// `EI_OSABI`: OS/ABI identification byte.
        OsAbi = 7,
        /// `EI_ABIVERSION`: ABI version byte.
        AbiVersion = 8,
        /// `EI_PAD`: start of padding bytes.
        Pad = 9,
        /// `EI_NIDENT`: total size of `e_ident` in bytes (16).
        Nident = 16,
        ;
        /// Unrecognized raw identification index preserved losslessly.
        Other(usize),
    }
    canonical {
        Mag0 = 0,
        Mag1 = 1,
        Mag2 = 2,
        Mag3 = 3,
        Class = 4,
        Data = 5,
        Version = 6,
        OsAbi = 7,
        AbiVersion = 8,
        Pad = 9,
        Nident = 16,
    }
    default 0;
}

lossless_enum! {
    /// ELF program header segment type (`p_type`).
    pub enum ElfSegmentType: u32 {
        /// `PT_NULL`: unused program header entry.
        Null = 0,
        /// `PT_LOAD`: loadable segment.
        Load = 1,
        /// `PT_DYNAMIC`: dynamic linking information.
        Dynamic = 2,
        /// `PT_INTERP`: program interpreter path.
        Interp = 3,
        /// `PT_NOTE`: auxiliary note information.
        Note = 4,
        /// `PT_SHLIB`: reserved segment type.
        Shlib = 5,
        /// `PT_PHDR`: program header table location.
        Phdr = 6,
        /// `PT_TLS`: thread-local storage template.
        Tls = 7,
        /// `PT_LOOS`: start of OS-specific range.
        Loos = 0x6000_0000,
        /// `PT_GNU_EH_FRAME`: GCC `.eh_frame_hdr` unwind table.
        GnuEhFrame = 0x6474_e550,
        /// `PT_GNU_STACK`: stack executability permissions.
        GnuStack = 0x6474_e551,
        /// `PT_GNU_RELRO`: read-only after relocation region.
        GnuRelro = 0x6474_e552,
        /// `PT_GNU_PROPERTY`: GNU property note segment.
        GnuProperty = 0x6474_e553,
        /// `PT_HIOS`: end of OS-specific range.
        Hios = 0x6fff_ffff,
        /// `PT_LOPROC`: start of processor-specific range.
        Loproc = 0x7000_0000,
        /// `PT_HIPROC`: end of processor-specific range.
        Hiproc = 0x7fff_ffff,
        ;
        /// Unrecognized raw `p_type` value preserved losslessly.
        Other(u32),
    }
    canonical {
        Null = 0,
        Load = 1,
        Dynamic = 2,
        Interp = 3,
        Note = 4,
        Shlib = 5,
        Phdr = 6,
        Tls = 7,
        Loos = 0x6000_0000,
        GnuEhFrame = 0x6474_e550,
        GnuStack = 0x6474_e551,
        GnuRelro = 0x6474_e552,
        GnuProperty = 0x6474_e553,
        Hios = 0x6fff_ffff,
        Loproc = 0x7000_0000,
        Hiproc = 0x7fff_ffff,
    }
    default 0;
}

lossless_enum! {
    /// ELF section header type (`sh_type`).
    pub enum ElfSectionType: u32 {
        /// `SHT_NULL`: inactive section header.
        Null = 0,
        /// `SHT_PROGBITS`: program-defined section data.
        Progbits = 1,
        /// `SHT_SYMTAB`: link-editing symbol table.
        Symtab = 2,
        /// `SHT_STRTAB`: string table.
        Strtab = 3,
        /// `SHT_RELA`: relocation entries with explicit addends.
        Rela = 4,
        /// `SHT_HASH`: symbol hash table.
        Hash = 5,
        /// `SHT_DYNAMIC`: dynamic linking table.
        Dynamic = 6,
        /// `SHT_NOTE`: auxiliary notes.
        Note = 7,
        /// `SHT_NOBITS`: uninitialized space occupying no file bytes.
        Nobits = 8,
        /// `SHT_REL`: relocation entries without explicit addends.
        Rel = 9,
        /// `SHT_SHLIB`: reserved section type.
        Shlib = 10,
        /// `SHT_DYNSYM`: minimal dynamic linking symbol table.
        Dynsym = 11,
        /// `SHT_INIT_ARRAY`: array of initialization function pointers.
        InitArray = 14,
        /// `SHT_FINI_ARRAY`: array of termination function pointers.
        FiniArray = 15,
        /// `SHT_PREINIT_ARRAY`: array of pre-initialization function pointers.
        PreinitArray = 16,
        /// `SHT_GROUP`: section group definition.
        Group = 17,
        /// `SHT_SYMTAB_SHNDX`: extended section indices for a symbol table.
        SymtabShndx = 18,
        /// `SHT_LOOS`: start of OS-specific range.
        Loos = 0x6000_0000,
        /// `SHT_LLVM_ADDRSIG`: address-significance symbol table.
        LlvmAddrsig = 0x6fff_4c03,
        /// `SHT_GNU_ATTRIBUTES`: GNU object attributes.
        GnuAttributes = 0x6fff_fff5,
        /// `SHT_GNU_HASH`: GNU-style dynamic symbol hash table.
        GnuHash = 0x6fff_fff6,
        /// `SHT_GNU_verdef`: GNU symbol version definitions.
        GnuVerdef = 0x6fff_fffd,
        /// `SHT_GNU_verneed`: GNU symbol version requirements.
        GnuVerneed = 0x6fff_fffe,
        /// `SHT_GNU_versym`: GNU symbol version table.
        GnuVersym = 0x6fff_ffff,
        /// `SHT_HIOS`: end of OS-specific range.
        Hios = 0x6fff_ffff,
        /// `SHT_LOPROC`: start of processor-specific range.
        Loproc = 0x7000_0000,
        /// `SHT_ARM_EXIDX`: Arm exception unwind index table.
        ArmExidx = 0x7000_0001,
        /// `SHT_X86_64_UNWIND`: x86-64 unwind information table.
        X8664Unwind = 0x7000_0001,
        /// `SHT_ARM_ATTRIBUTES`: Arm build attributes section.
        ArmAttributes = 0x7000_0003,
        /// `SHT_AARCH64_ATTRIBUTES`: AArch64 build attributes section.
        Aarch64Attributes = 0x7000_0003,
        /// `SHT_RISCV_ATTRIBUTES`: RISC-V build attributes section.
        RiscvAttributes = 0x7000_0003,
        /// `SHT_MSP430_ATTRIBUTES`: MSP430 build attributes section.
        Msp430Attributes = 0x7000_0003,
        /// `SHT_MIPS_REGINFO`: MIPS register usage information.
        MipsReginfo = 0x7000_0006,
        /// `SHT_MIPS_OPTIONS`: MIPS ABI options descriptor section.
        MipsOptions = 0x7000_000d,
        /// `SHT_MIPS_DWARF`: MIPS DWARF debugging section.
        MipsDwarf = 0x7000_001e,
        /// `SHT_MIPS_ABIFLAGS`: MIPS ABI flags structure.
        MipsAbiflags = 0x7000_002a,
        /// `SHT_HIPROC`: end of processor-specific range.
        Hiproc = 0x7fff_ffff,
        /// `SHT_LOUSER`: start of application-specific range.
        Louser = 0x8000_0000,
        /// `SHT_HIUSER`: end of application-specific range.
        Hiuser = 0xffff_ffff,
        ;
        /// Unrecognized raw `sh_type` value preserved losslessly.
        Other(u32),
    }
    canonical {
        Null = 0,
        Progbits = 1,
        Symtab = 2,
        Strtab = 3,
        Rela = 4,
        Hash = 5,
        Dynamic = 6,
        Note = 7,
        Nobits = 8,
        Rel = 9,
        Shlib = 10,
        Dynsym = 11,
        InitArray = 14,
        FiniArray = 15,
        PreinitArray = 16,
        Group = 17,
        SymtabShndx = 18,
        Loos = 0x6000_0000,
        LlvmAddrsig = 0x6fff_4c03,
        GnuAttributes = 0x6fff_fff5,
        GnuHash = 0x6fff_fff6,
        GnuVerdef = 0x6fff_fffd,
        GnuVerneed = 0x6fff_fffe,
        GnuVersym = 0x6fff_ffff,
        Loproc = 0x7000_0000,
        ArmExidx = 0x7000_0001,
        ArmAttributes = 0x7000_0003,
        MipsReginfo = 0x7000_0006,
        MipsOptions = 0x7000_000d,
        MipsDwarf = 0x7000_001e,
        MipsAbiflags = 0x7000_002a,
        Hiproc = 0x7fff_ffff,
        Louser = 0x8000_0000,
        Hiuser = 0xffff_ffff,
    }
    default 0;
}

lossless_enum! {
    /// Special ELF section header indices (`SHN_*`).
    pub enum ElfSectionIndex: u32 {
        /// `SHN_UNDEF`: undefined or missing section reference.
        Undef = 0,
        /// `SHN_LORESERVE`: lower bound of reserved section indices.
        Loreserve = 0xff00,
        /// `SHN_LOPROC`: start of processor-specific range.
        Loproc = 0xff00,
        /// `SHN_HIPROC`: end of processor-specific range.
        Hiproc = 0xff1f,
        /// `SHN_LOOS`: start of OS-specific range.
        Loos = 0xff20,
        /// `SHN_HIOS`: end of OS-specific range.
        Hios = 0xff3f,
        /// `SHN_ABS`: absolute symbol value not affected by relocation.
        Abs = 0xfff1,
        /// `SHN_COMMON`: common (tentative) symbol.
        Common = 0xfff2,
        /// `SHN_XINDEX`: escape value indicating extended index in `SHT_SYMTAB_SHNDX`.
        Xindex = 0xffff,
        /// `SHN_HIRESERVE`: upper bound of reserved section indices.
        Hireserve = 0xffff,
        ;
        /// Ordinary or unrecognized section index preserved losslessly.
        Other(u32),
    }
    canonical {
        Undef = 0,
        Loreserve = 0xff00,
        Hiproc = 0xff1f,
        Loos = 0xff20,
        Hios = 0xff3f,
        Abs = 0xfff1,
        Common = 0xfff2,
        Xindex = 0xffff,
    }
    default 0;
}

lossless_enum! {
    /// ELF symbol binding (`STB_*`).
    pub enum ElfSymbolBind: u8 {
        /// `STB_LOCAL`: local symbol not visible outside its object file.
        Local = 0,
        /// `STB_GLOBAL`: globally visible symbol.
        Global = 1,
        /// `STB_WEAK`: globally visible weak symbol.
        Weak = 2,
        /// `STB_LOOS`: start of OS-specific binding range.
        Loos = 10,
        /// `STB_GNU_UNIQUE`: GNU unique global symbol.
        GnuUnique = 10,
        /// `STB_HIOS`: end of OS-specific binding range.
        Hios = 12,
        /// `STB_LOPROC`: start of processor-specific binding range.
        Loproc = 13,
        /// `STB_HIPROC`: end of processor-specific binding range.
        Hiproc = 15,
        ;
        /// Unrecognized raw symbol binding preserved losslessly.
        Other(u8),
    }
    canonical {
        Local = 0,
        Global = 1,
        Weak = 2,
        GnuUnique = 10,
        Hios = 12,
        Loproc = 13,
        Hiproc = 15,
    }
    default 0;
}

lossless_enum! {
    /// ELF symbol type (`STT_*`).
    pub enum ElfSymbolType: u8 {
        /// `STT_NOTYPE`: unspecified symbol type.
        NoType = 0,
        /// `STT_OBJECT`: data object.
        Object = 1,
        /// `STT_FUNC`: executable function or code entry.
        Function = 2,
        /// `STT_SECTION`: section symbol.
        Section = 3,
        /// `STT_FILE`: source file name symbol.
        File = 4,
        /// `STT_COMMON`: uninitialized common data object.
        Common = 5,
        /// `STT_TLS`: thread-local storage entity.
        Tls = 6,
        /// `STT_LOOS`: start of OS-specific symbol type range.
        Loos = 10,
        /// `STT_GNU_IFUNC`: GNU indirect function resolver.
        GnuIfunc = 10,
        /// `STT_HIOS`: end of OS-specific symbol type range.
        Hios = 12,
        /// `STT_LOPROC`: start of processor-specific symbol type range.
        Loproc = 13,
        /// `STT_HIPROC`: end of processor-specific symbol type range.
        Hiproc = 15,
        ;
        /// Unrecognized raw symbol type preserved losslessly.
        Other(u8),
    }
    canonical {
        NoType = 0,
        Object = 1,
        Function = 2,
        Section = 3,
        File = 4,
        Common = 5,
        Tls = 6,
        GnuIfunc = 10,
        Hios = 12,
        Loproc = 13,
        Hiproc = 15,
    }
    default 0;
}

lossless_enum! {
    /// ELF symbol visibility (`STV_*`).
    pub enum ElfSymbolVisibility: u8 {
        /// `STV_DEFAULT`: visibility defined by symbol binding.
        Default = 0,
        /// `STV_INTERNAL`: processor-specific hidden class.
        Internal = 1,
        /// `STV_HIDDEN`: not visible to other components.
        Hidden = 2,
        /// `STV_PROTECTED`: visible outside component, non-preemptible internally.
        Protected = 3,
        ;
        /// Unrecognized raw visibility bits preserved losslessly.
        Other(u8),
    }
    canonical {
        Default = 0,
        Internal = 1,
        Hidden = 2,
        Protected = 3,
    }
    default 0;
}

lossless_enum! {
    /// Machine-specific ELF relocation types (`R_*`) modeled by Stratum's psABI codecs.
    ///
    /// Relocation type numbers overlap across processor ABIs; `from_raw` preserves any
    /// non-zero code in [`ElfRelocationType::Other`], and equality compares the raw value.
    pub enum ElfRelocationType: u32 {
        /// No relocation (`0`).
        None = 0,

        // x86-64 System V psABI
        /// `R_X86_64_64`: direct 64-bit (`S + A`).
        RX866464 = 1,
        /// `R_X86_64_PC32`: PC-relative 32-bit signed (`S + A - P`).
        RX8664Pc32 = 2,
        /// `R_X86_64_GOT32`: 32-bit GOT entry offset.
        RX8664Got32 = 3,
        /// `R_X86_64_PLT32`: 32-bit PLT address (`L + A - P`).
        RX8664Plt32 = 4,
        /// `R_X86_64_GOTPCREL`: 32-bit signed PC-relative offset to GOT entry.
        RX8664Gotpcrel = 9,
        /// `R_X86_64_32`: direct 32-bit zero-extended (`S + A`).
        RX866432 = 10,
        /// `R_X86_64_32S`: direct 32-bit sign-extended (`S + A`).
        RX866432S = 11,
        /// `R_X86_64_16`: direct 16-bit (`S + A`).
        RX866416 = 12,
        /// `R_X86_64_PC16`: PC-relative 16-bit (`S + A - P`).
        RX8664Pc16 = 13,
        /// `R_X86_64_8`: direct 8-bit (`S + A`).
        RX86648 = 14,
        /// `R_X86_64_PC8`: PC-relative 8-bit (`S + A - P`).
        RX8664Pc8 = 15,
        /// `R_X86_64_DTPOFF64`: 64-bit offset in TLS block.
        RX8664Dtpoff64 = 17,
        /// `R_X86_64_TPOFF64`: 64-bit offset in initial TLS block.
        RX8664Tpoff64 = 18,
        /// `R_X86_64_TLSGD`: PC-relative offset to GD GOT entry.
        RX8664Tlsgd = 19,
        /// `R_X86_64_TLSLD`: PC-relative offset to LD GOT entry.
        RX8664Tlsld = 20,
        /// `R_X86_64_DTPOFF32`: 32-bit offset in TLS block.
        RX8664Dtpoff32 = 21,
        /// `R_X86_64_GOTTPOFF`: PC-relative offset to IE GOT entry.
        RX8664Gottpoff = 22,
        /// `R_X86_64_TPOFF32`: 32-bit offset in initial TLS block.
        RX8664Tpoff32 = 23,
        /// `R_X86_64_GOTOFF64`: 64-bit offset from GOT.
        RX8664Gotoff64 = 25,
        /// `R_X86_64_GOT64`: 64-bit GOT entry offset.
        RX8664Got64 = 27,
        /// `R_X86_64_GOTPCREL64`: 64-bit PC-relative offset to GOT entry.
        RX8664Gotpcrel64 = 28,
        /// `R_X86_64_GOTPLT64`: 64-bit GOT entry offset (PLT variant).
        RX8664Gotplt64 = 30,
        /// `R_X86_64_PLTOFF64`: 64-bit GOT-relative offset to PLT entry.
        RX8664Pltoff64 = 31,
        /// `R_X86_64_SIZE32`: 32-bit symbol size (`Z + A`).
        RX8664Size32 = 32,
        /// `R_X86_64_SIZE64`: 64-bit symbol size (`Z + A`).
        RX8664Size64 = 33,
        /// `R_X86_64_GOTPCRELX`: relaxable PC-relative GOT load.
        RX8664Gotpcrelx = 41,
        /// `R_X86_64_REX_GOTPCRELX`: relaxable REX-prefixed PC-relative GOT load.
        RX8664RexGotpcrelx = 42,

        // Arm / AArch64 ELF psABIs
        /// `R_ARM_REL32`: Arm 32-bit PC-relative relocation.
        RArmRel32 = 3,
        /// `R_AARCH64_PREL32`: AArch64 32-bit PC-relative data relocation.
        RAarch64Prel32 = 261,

        // RISC-V ELF psABI
        /// `R_RISCV_BRANCH`: 12-bit PC-relative branch offset.
        RRiscvBranch = 16,
        /// `R_RISCV_JAL`: 20-bit PC-relative jump offset.
        RRiscvJal = 17,
        /// `R_RISCV_CALL_PLT`: 32-bit PC-relative function call via PLT.
        RRiscvCallPlt = 19,
        /// `R_RISCV_ADD32`: 32-bit label addition.
        RRiscvAdd32 = 35,
        /// `R_RISCV_SUB32`: 32-bit label subtraction.
        RRiscvSub32 = 39,
        /// `R_RISCV_ALIGN`: linker alignment directive marker.
        RRiscvAlign = 43,
        /// `R_RISCV_RELAX`: linker relaxation marker.
        RRiscvRelax = 51,
        /// `R_RISCV_32_PCREL`: 32-bit PC-relative data relocation.
        RRiscv32Pcrel = 57,

        // MIPS ELF psABI
        /// `R_MIPS_32`: MIPS 32-bit direct relocation.
        RMips32 = 2,
        /// `R_MIPS_26`: MIPS 26-bit jump target relocation.
        RMips26 = 4,

        // PowerPC / PowerPC64 ELFv2 psABI
        /// `R_PPC_REL32`: PowerPC 32-bit PC-relative relocation.
        RPpcRel32 = 26,
        /// `R_PPC64_ADDR64`: PowerPC64 64-bit direct relocation.
        RPpc64Addr64 = 38,
        /// `R_PPC64_TOC`: PowerPC64 TOC base address relocation.
        RPpc64Toc = 51,

        // IBM z/Architecture (s390x) ELF psABI
        /// `R_390_PC32`: s390/s390x 32-bit PC-relative relocation.
        R390Pc32 = 5,

        // SPARC ELF psABI
        /// `R_SPARC_DISP32`: SPARC 32-bit PC-relative displacement.
        RSparcDisp32 = 6,
        ;
        /// Machine-specific raw `r_type` value preserved losslessly.
        Other(u32),
    }
    canonical {
        None = 0,
    }
    default 0;
}

lossless_enum! {
    /// ELF dynamic array tag (`d_tag`) from the System V gABI.
    pub enum ElfDynamicTag: i64 {
        /// `DT_NULL`: end of `_DYNAMIC` array.
        Null = 0,
        /// `DT_NEEDED`: string table offset of needed shared library name.
        Needed = 1,
        /// `DT_PLTRELSZ`: total byte size of PLT relocation entries.
        PltRelSz = 2,
        /// `DT_PLTGOT`: address associated with PLT or GOT.
        PltGot = 3,
        /// `DT_HASH`: address of symbol hash table.
        Hash = 4,
        /// `DT_STRTAB`: address of dynamic string table.
        StrTab = 5,
        /// `DT_SYMTAB`: address of dynamic symbol table.
        SymTab = 6,
        /// `DT_RELA`: address of `Rela` relocation table.
        Rela = 7,
        /// `DT_RELASZ`: total byte size of `Rela` table.
        RelaSz = 8,
        /// `DT_RELAENT`: byte size of one `Rela` entry.
        RelaEnt = 9,
        /// `DT_STRSZ`: byte size of dynamic string table.
        StrSz = 10,
        /// `DT_SYMENT`: byte size of one dynamic symbol entry.
        SymEnt = 11,
        /// `DT_INIT`: address of initialization function.
        Init = 12,
        /// `DT_FINI`: address of termination function.
        Fini = 13,
        /// `DT_SONAME`: string table offset of shared object name.
        SoName = 14,
        /// `DT_RPATH`: string table offset of library search path.
        RPath = 15,
        /// `DT_SYMBOLIC`: resolve symbols locally before global search.
        Symbolic = 16,
        /// `DT_REL`: address of `Rel` relocation table.
        Rel = 17,
        /// `DT_RELSZ`: total byte size of `Rel` table.
        RelSz = 18,
        /// `DT_RELENT`: byte size of one `Rel` entry.
        RelEnt = 19,
        /// `DT_PLTREL`: type of PLT relocation entries (`DT_REL` or `DT_RELA`).
        PltRel = 20,
        /// `DT_DEBUG`: reserved for debugging.
        Debug = 21,
        /// `DT_TEXTREL`: relocations may modify non-writable segments.
        TextRel = 22,
        /// `DT_JMPREL`: address of PLT-only relocation entries.
        JmpRel = 23,
        /// `DT_BIND_NOW`: process all relocations before execution.
        BindNow = 24,
        /// `DT_INIT_ARRAY`: address of initialization function pointer array.
        InitArray = 25,
        /// `DT_FINI_ARRAY`: address of termination function pointer array.
        FiniArray = 26,
        /// `DT_INIT_ARRAYSZ`: byte size of `DT_INIT_ARRAY`.
        InitArraySz = 27,
        /// `DT_FINI_ARRAYSZ`: byte size of `DT_FINI_ARRAY`.
        FiniArraySz = 28,
        /// `DT_RUNPATH`: string table offset of runtime library search path.
        RunPath = 29,
        /// `DT_FLAGS`: dynamic object flags (`DF_*`).
        Flags = 30,
        /// `DT_PREINIT_ARRAY`: address of pre-initialization function pointer array.
        PreinitArray = 32,
        /// `DT_PREINIT_ARRAYSZ`: byte size of `DT_PREINIT_ARRAY`.
        PreinitArraySz = 33,
        /// `DT_LOOS`: start of OS-specific dynamic tags.
        Loos = 0x6000_000d,
        /// `DT_HIOS`: end of OS-specific dynamic tags.
        Hios = 0x6fff_f000,
        /// `DT_LOPROC`: start of processor-specific dynamic tags.
        Loproc = 0x7000_0000,
        /// `DT_HIPROC`: end of processor-specific dynamic tags.
        Hiproc = 0x7fff_ffff,
        ;
        /// Unrecognized raw `d_tag` value preserved losslessly.
        Other(i64),
    }
    canonical {
        Null = 0,
        Needed = 1,
        PltRelSz = 2,
        PltGot = 3,
        Hash = 4,
        StrTab = 5,
        SymTab = 6,
        Rela = 7,
        RelaSz = 8,
        RelaEnt = 9,
        StrSz = 10,
        SymEnt = 11,
        Init = 12,
        Fini = 13,
        SoName = 14,
        RPath = 15,
        Symbolic = 16,
        Rel = 17,
        RelSz = 18,
        RelEnt = 19,
        PltRel = 20,
        Debug = 21,
        TextRel = 22,
        JmpRel = 23,
        BindNow = 24,
        InitArray = 25,
        FiniArray = 26,
        InitArraySz = 27,
        FiniArraySz = 28,
        RunPath = 29,
        Flags = 30,
        PreinitArray = 32,
        PreinitArraySz = 33,
        Loos = 0x6000_000d,
        Hios = 0x6fff_f000,
        Loproc = 0x7000_0000,
        Hiproc = 0x7fff_ffff,
    }
    default 0;
}

lossless_enum! {
    /// ELF note record type (`n_type`).
    pub enum ElfNoteType: u32 {
        /// `NT_GNU_ABI_TAG`: GNU OS ABI version note.
        GnuAbiTag = 1,
        /// `NT_GNU_BUILD_ID`: GNU build identifier note.
        GnuBuildId = 3,
        /// `NT_GNU_GOLD_VERSION`: GNU gold linker version note.
        GnuGoldVersion = 4,
        /// `NT_GNU_PROPERTY_TYPE_0`: GNU property list note.
        GnuPropertyType0 = 5,
        ;
        /// Unrecognized raw `n_type` value preserved losslessly.
        Other(u32),
    }
    canonical {
        GnuAbiTag = 1,
        GnuBuildId = 3,
        GnuGoldVersion = 4,
        GnuPropertyType0 = 5,
    }
    default 0;
}

lossless_enum! {
    /// MIPS ELF64 `.MIPS.options` descriptor kind (`ODK_*`).
    pub enum ElfMipsOptionKind: u64 {
        /// `ODK_NULL`: undefined option descriptor.
        Null = 0,
        /// `ODK_REGINFO`: register usage information.
        RegInfo = 1,
        /// `ODK_EXCEPTIONS`: exception processing options.
        Exceptions = 2,
        /// `ODK_PAD`: section padding options.
        Pad = 3,
        /// `ODK_HWPATCH`: hardware workaround patches.
        HwPatch = 4,
        /// `ODK_FILL`: section fill value.
        Fill = 5,
        /// `ODK_TAGS`: reserved for tool tags.
        Tags = 6,
        /// `ODK_HWAND`: hardware workaround AND flags.
        HwAnd = 7,
        /// `ODK_HWOR`: hardware workaround OR flags.
        HwOr = 8,
        ;
        /// Unrecognized raw `ODK_*` value preserved losslessly.
        Other(u64),
    }
    canonical {
        Null = 0,
        RegInfo = 1,
        Exceptions = 2,
        Pad = 3,
        HwPatch = 4,
        Fill = 5,
        Tags = 6,
        HwAnd = 7,
        HwOr = 8,
    }
    default 0;
}

lossless_flags! {
    /// ELF program header permission flags (`p_flags`).
    pub struct ElfSegmentFlags: u32 {
        /// `PF_X`: segment is executable.
        const PF_X = 0x1;
        /// `PF_W`: segment is writable.
        const PF_W = 0x2;
        /// `PF_R`: segment is readable.
        const PF_R = 0x4;
        /// `PF_MASKOS`: OS-specific segment flag mask.
        const PF_MASKOS = 0x0ff0_0000;
        /// `PF_MASKPROC`: processor-specific segment flag mask.
        const PF_MASKPROC = 0xf000_0000;
    }
}

lossless_flags! {
    /// ELF section header attribute flags (`sh_flags`).
    pub struct ElfSectionFlags: u64 {
        /// `SHF_WRITE`: section data is writable during execution.
        const SHF_WRITE = 0x1;
        /// `SHF_ALLOC`: section occupies memory during execution.
        const SHF_ALLOC = 0x2;
        /// `SHF_EXECINSTR`: section contains executable machine instructions.
        const SHF_EXECINSTR = 0x4;
        /// `SHF_MERGE`: section elements may be merged to remove duplicates.
        const SHF_MERGE = 0x10;
        /// `SHF_STRINGS`: section contains NUL-terminated character strings.
        const SHF_STRINGS = 0x20;
        /// `SHF_INFO_LINK`: `sh_info` holds a section header table index.
        const SHF_INFO_LINK = 0x40;
        /// `SHF_LINK_ORDER`: preserve ordering relative to `sh_link`.
        const SHF_LINK_ORDER = 0x80;
        /// `SHF_OS_NONCONFORMING`: section requires OS-specific handling.
        const SHF_OS_NONCONFORMING = 0x100;
        /// `SHF_GROUP`: section is a member of a section group.
        const SHF_GROUP = 0x200;
        /// `SHF_TLS`: section holds thread-local storage data.
        const SHF_TLS = 0x400;
        /// `SHF_COMPRESSED`: section data is compressed.
        const SHF_COMPRESSED = 0x800;
        /// `SHF_GNU_RETAIN`: retain section during linker garbage collection.
        const SHF_GNU_RETAIN = 0x0020_0000;
        /// `SHF_MASKOS`: OS-specific section flag mask.
        const SHF_MASKOS = 0x0ff0_0000;
        /// `SHF_MIPS_NOSTRIP`: MIPS section must not be stripped.
        const SHF_MIPS_NOSTRIP = 0x0800_0000;
        /// `SHF_ARM_ENTRYSECT`: Arm entry-point section attribute.
        const SHF_ARM_ENTRYSECT = 0x1000_0000;
        /// `SHF_HEX_GPREL`: Qualcomm Hexagon GP-relative small data section.
        const SHF_HEX_GPREL = 0x1000_0000;
        /// `SHF_X86_64_LARGE`: x86-64 large data section attribute.
        const SHF_X86_64_LARGE = 0x1000_0000;
        /// `SHF_ARM_PURECODE`: Arm execute-only code section attribute.
        const SHF_ARM_PURECODE = 0x2000_0000;
        /// `SHF_EXCLUDE`: exclude section from final link output.
        const SHF_EXCLUDE = 0x8000_0000;
        /// `SHF_ARM_COMDEF`: Arm multiply-defined section attribute.
        const SHF_ARM_COMDEF = 0x8000_0000;
        /// `SHF_MASKPROC`: processor-specific section flag mask.
        const SHF_MASKPROC = 0xf000_0000;
    }
}

lossless_flags! {
    /// ELF dynamic object flags (`DT_FLAGS` / `DF_*`).
    pub struct ElfDynamicFlags: u64 {
        /// `DF_ORIGIN`: object may reference `$ORIGIN`.
        const DF_ORIGIN = 0x1;
        /// `DF_SYMBOLIC`: search object before executable for symbol resolution.
        const DF_SYMBOLIC = 0x2;
        /// `DF_TEXTREL`: relocations may modify non-writable segments.
        const DF_TEXTREL = 0x4;
        /// `DF_BIND_NOW`: resolve all relocations at load time.
        const DF_BIND_NOW = 0x8;
        /// `DF_STATIC_TLS`: object uses static TLS model.
        const DF_STATIC_TLS = 0x10;
    }
}

lossless_flags! {
    /// ELF section-group flags (`GRP_*`).
    pub struct ElfGroupFlags: u32 {
        /// `GRP_COMDAT`: deduplicate COMDAT section group during linking.
        const GRP_COMDAT = 0x1;
        /// `GRP_MASKOS`: OS-specific group flag mask.
        const GRP_MASKOS = 0x0ff0_0000;
        /// `GRP_MASKPROC`: processor-specific group flag mask.
        const GRP_MASKPROC = 0xf000_0000;
    }
}

lossless_flags! {
    /// Processor-specific ELF file-header flags (`e_flags`).
    pub struct ElfHeaderFlags: u64 {
        /// `EF_ARC_CPU_ARCV2HS`: Synopsys ARCv2 HS processor flag value (`6`).
        const EF_ARC_CPU_ARCV2HS = 0x6;
    }
}

/// ELF identification bytes with decoded class and byte order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfIdent {
    /// Pointer width decoded from `EI_CLASS` (32-bit or 64-bit).
    pub class: PtrWidth,
    /// Byte order decoded from `EI_DATA` (little-endian or big-endian).
    pub endian: Endianness,
    /// ELF header identification version byte (`EI_VERSION`).
    pub version: u8,
    /// Target operating system and ABI identification (`EI_OSABI`).
    pub os_abi: ElfOsAbi,
    /// ABI-specific version byte (`EI_ABIVERSION`).
    pub abi_version: u8,
    /// Reserved identification padding bytes (`e_ident[9..16]`).
    pub padding: [u8; 7],
}

/// The decoded ELF file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfHeader {
    /// Object file type (`e_type`).
    pub file_type: ElfType,
    /// Target machine architecture (`e_machine`).
    pub machine: ElfMachine,
    /// Object file format version (`e_version`).
    pub version: u32,
    /// Virtual entry-point address (`e_entry`), or zero when absent.
    pub entry: u64,
    /// File offset in bytes of the program header table (`e_phoff`).
    pub program_header_offset: u64,
    /// File offset in bytes of the section header table (`e_shoff`).
    pub section_header_offset: u64,
    /// Processor-specific file header flags (`e_flags`).
    pub flags: u32,
    /// Size in bytes of the ELF file header (`e_ehsize`).
    pub header_size: u16,
    /// Size in bytes of one program header table entry (`e_phentsize`).
    pub program_header_entry_size: u16,
    /// Raw 16-bit program header count stored in `e_phnum` (may be `PN_XNUM`).
    pub program_header_count_raw: u16,
    /// Size in bytes of one section header table entry (`e_shentsize`).
    pub section_header_entry_size: u16,
    /// Raw 16-bit section header count stored in `e_shnum` (0 may indicate extended count in section 0).
    pub section_header_count_raw: u16,
    /// Raw 16-bit section name string table index stored in `e_shstrndx` (may be `SHN_XINDEX`).
    pub section_name_table_index_raw: u16,
    /// Effective program header count after resolving `PN_XNUM` overflow.
    pub program_header_count: u32,
    /// Effective section header count after resolving extended numbering in section 0.
    pub section_header_count: u32,
    /// Effective section header string table index after resolving `SHN_XINDEX`, if present.
    pub section_name_table_index: Option<u32>,
}

/// One decoded ELF program header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfProgramHeader {
    /// Zero-based index of this entry in the program header table.
    pub index: u32,
    /// Segment kind (`p_type`).
    pub segment_type: ElfSegmentType,
    /// Segment permission and attribute flags (`p_flags`).
    pub flags: ElfSegmentFlags,
    /// File offset in bytes of the segment data (`p_offset`).
    pub offset: u64,
    /// Virtual address at which the segment is mapped (`p_vaddr`).
    pub virtual_address: u64,
    /// Physical address of the segment on systems where it is relevant (`p_paddr`).
    pub physical_address: u64,
    /// Size in bytes of the segment image in the file (`p_filesz`).
    pub file_size: u64,
    /// Size in bytes of the segment image in memory (`p_memsz`).
    pub memory_size: u64,
    /// Required alignment in memory and in the file (`p_align`).
    pub align: u64,
}

/// One decoded ELF section header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSectionHeader {
    /// Zero-based index of this entry in the section header table.
    pub index: u32,
    /// Byte offset of the section name within the section header string table (`sh_name`).
    pub name_offset: u32,
    /// Resolved raw section name bytes from `.shstrtab`, if available.
    pub name: Option<Vec<u8>>,
    /// Section contents and semantics (`sh_type`).
    pub section_type: ElfSectionType,
    /// Section attribute flags (`sh_flags`).
    pub flags: ElfSectionFlags,
    /// Virtual address in memory if the section is allocated (`sh_addr`).
    pub address: u64,
    /// File offset in bytes to the section payload (`sh_offset`).
    pub offset: u64,
    /// Section size in bytes (`sh_size`).
    pub size: u64,
    /// Section header table index link whose meaning depends on `sh_type` (`sh_link`).
    pub link: u32,
    /// Auxiliary section information whose meaning depends on `sh_type` (`sh_info`).
    pub info: u32,
    /// Required section alignment in bytes (`sh_addralign`).
    pub address_align: u64,
    /// Size in bytes of each fixed-size entry for table sections (`sh_entsize`).
    pub entry_size: u64,
}

/// A section header paired with its file bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSection {
    /// Index of the corresponding [`ElfSectionHeader`] in [`ElfFile::section_headers`].
    pub header_index: u32,
    /// Raw bytes materialized from the file for this section.
    pub data: Vec<u8>,
}

/// One decoded ELF symbol table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfSymbol {
    /// Section header index of the symbol table (`SHT_SYMTAB` or `SHT_DYNSYM`) containing this entry.
    pub table_section: u32,
    /// Zero-based index of this symbol within its symbol table section.
    pub index: u32,
    /// Byte offset of the symbol name in the associated string table (`st_name`).
    pub name_offset: u32,
    /// Resolved raw symbol name bytes from the associated string table, if available.
    pub name: Option<Vec<u8>>,
    /// Symbol binding decoded from the upper nibble of `st_info`.
    pub bind: ElfSymbolBind,
    /// Symbol type decoded from the lower nibble of `st_info`.
    pub symbol_type: ElfSymbolType,
    /// Raw `st_other` byte preserving visibility and target-specific flags.
    pub other: u8,
    /// Symbol visibility decoded from the low two bits of `st_other`.
    pub visibility: ElfSymbolVisibility,
    /// Effective defining section index (`st_shndx`, or extended index from `SHT_SYMTAB_SHNDX`).
    pub section_index: u32,
    /// Symbol value or address (`st_value`).
    pub value: u64,
    /// Associated object size in bytes (`st_size`).
    pub size: u64,
}

/// One decoded ELF relocation entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfRelocation {
    /// Section header index of the relocation section (`SHT_REL` or `SHT_RELA`) containing this entry.
    pub table_section: u32,
    /// Zero-based index of this relocation within its relocation section.
    pub index: u32,
    /// Target offset or virtual address to patch (`r_offset`).
    pub offset: u64,
    /// Symbol table index extracted from `r_info`.
    pub symbol: u64,
    /// Architecture-specific relocation type extracted from `r_info`.
    pub relocation_type: ElfRelocationType,
    /// Raw packed `r_info` field preserved verbatim.
    pub info: u64,
    /// MIPS64 secondary symbol selector (`r_ssym`); zero for generic ELF relocations.
    pub mips_secondary_symbol: u8,
    /// MIPS64 tertiary relocation type (`r_type3`); zero for generic ELF relocations.
    pub mips_type3: u8,
    /// MIPS64 secondary relocation type (`r_type2`); zero for generic ELF relocations.
    pub mips_type2: u8,
    /// Explicit signed addend (`r_addend`) for `SHT_RELA` entries, or `None` for `SHT_REL`.
    pub addend: Option<i64>,
}

/// Source table for a decoded dynamic entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfDynamicSource {
    /// Dynamic entry decoded from the section with the given section header index.
    Section(u32),
    /// Dynamic entry decoded from the `PT_DYNAMIC` program header with the given index.
    ProgramHeader(u32),
}

/// One decoded ELF dynamic table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfDynamicEntry {
    /// Table (section or `PT_DYNAMIC` program header) from which this entry was decoded.
    pub source: ElfDynamicSource,
    /// Zero-based index of this entry within its dynamic table.
    pub index: u32,
    /// Dynamic array tag (`d_tag`).
    pub tag: ElfDynamicTag,
    /// Raw union value (`d_val` or `d_ptr`).
    pub value: u64,
}

/// Source table for a decoded ELF note.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfNoteSource {
    /// Note decoded from the `SHT_NOTE` section with the given section header index.
    Section(u32),
    /// Note decoded from the `PT_NOTE` program header with the given index.
    ProgramHeader(u32),
}

/// One decoded ELF note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfNote {
    /// Container (`SHT_NOTE` section or `PT_NOTE` program header) from which this note was decoded.
    pub source: ElfNoteSource,
    /// Zero-based index of this note within its source container.
    pub index: u32,
    /// Note type identifier (`n_type`).
    pub note_type: ElfNoteType,
    /// Owner namespace bytes (`name`), excluding trailing NUL terminator.
    pub name: Vec<u8>,
    /// Raw note payload bytes (`desc`).
    pub descriptor: Vec<u8>,
}

/// A lossless ELF-native representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfFile<'a> {
    /// Decoded 16-byte ELF identification header (`e_ident`).
    pub ident: ElfIdent,
    /// Decoded ELF file header.
    pub header: ElfHeader,
    /// Decoded program header table entries.
    pub program_headers: Vec<ElfProgramHeader>,
    /// Decoded section header table entries.
    pub section_headers: Vec<ElfSectionHeader>,
    /// Materialized raw byte payloads for file-backed sections.
    pub sections: Vec<ElfSection>,
    /// Decoded entries from symbol table sections.
    pub symbols: Vec<ElfSymbol>,
    /// Decoded entries from relocation sections.
    pub relocations: Vec<ElfRelocation>,
    /// Decoded entries from dynamic linking tables.
    pub dynamic_entries: Vec<ElfDynamicEntry>,
    /// Decoded entries from note sections and `PT_NOTE` segments.
    pub notes: Vec<ElfNote>,
    bytes: Cow<'a, [u8]>,
}

impl<'a> ElfFile<'a> {
    /// Parses an ELF file into its native structure while preserving the original bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the input is not a structurally valid ELF file.
    #[expect(
        clippy::too_many_lines,
        reason = "ELF header parsing keeps the on-disk field order explicit"
    )]
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let ident = parse_ident(data)?;
        let mut r = ByteReader::new(body_after_ident(data)?, ident.endian);
        let file_type = ElfType::from_raw(r.read_u16()?);
        let machine = ElfMachine::from_raw(r.read_u16()?);
        let version = r.read_u32()?;
        if version != u32::from(ElfVersion::Current.raw()) {
            return Err(Error::Unsupported("ELF header version"));
        }
        let entry = read_addr(&mut r, ident.class)?;
        let program_header_offset = read_addr(&mut r, ident.class)?;
        let section_header_offset = read_addr(&mut r, ident.class)?;
        let flags = r.read_u32()?;
        let header_size = r.read_u16()?;
        let program_header_entry_size = r.read_u16()?;
        let program_header_count_raw = r.read_u16()?;
        let section_header_entry_size = r.read_u16()?;
        let section_header_count_raw = r.read_u16()?;
        let section_name_table_index_raw = r.read_u16()?;

        validate_entry_sizes(
            ident.class,
            header_size,
            program_header_count_raw,
            program_header_entry_size,
            section_header_count_raw,
            section_header_entry_size,
        )?;

        let first_section = read_first_section_header(
            data,
            ident.endian,
            ident.class,
            section_header_offset,
            section_header_entry_size,
        )?;
        let section_header_count = section_count(
            section_header_count_raw,
            section_header_offset,
            first_section.as_ref(),
        )?;
        let program_header_count = program_count(program_header_count_raw, first_section.as_ref())?;
        let section_name_table_index =
            section_name_index(section_name_table_index_raw, first_section.as_ref());

        let section_headers_result = read_section_headers(
            data,
            ident.endian,
            ident.class,
            section_header_offset,
            section_header_entry_size,
            section_header_count,
        );
        let mut section_headers = section_headers_result?;
        apply_section_names(data, &mut section_headers, section_name_table_index)?;
        let program_headers_result = read_program_headers(
            data,
            ident.endian,
            ident.class,
            program_header_offset,
            program_header_entry_size,
            program_header_count,
        );
        let program_headers = program_headers_result?;
        let sections = read_sections(data, &section_headers)?;
        let symbols = read_native_symbols(data, ident.endian, ident.class, &section_headers)?;
        let relocations = read_native_relocations(
            data,
            ident.endian,
            ident.class,
            machine_arch(machine.raw(), ident.class),
            &section_headers,
        )?;
        let mut dynamic_entries =
            read_section_dynamic_entries(data, ident.endian, ident.class, &section_headers)?;
        let program_dynamic_entries_result =
            read_program_dynamic_entries(data, ident.endian, ident.class, &program_headers);
        let program_dynamic_entries = program_dynamic_entries_result?;
        dynamic_entries
            .try_reserve_exact(program_dynamic_entries.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF dynamic entry count"))?;
        dynamic_entries.extend(program_dynamic_entries);
        let mut notes = read_section_notes(data, ident.endian, &section_headers)?;
        let program_notes = read_program_notes(data, ident.endian, &program_headers)?;
        notes
            .try_reserve_exact(program_notes.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF note count"))?;
        notes.extend(program_notes);

        Ok(Self {
            ident,
            header: ElfHeader {
                file_type,
                machine,
                version,
                entry,
                program_header_offset,
                section_header_offset,
                flags,
                header_size,
                program_header_entry_size,
                program_header_count_raw,
                section_header_entry_size,
                section_header_count_raw,
                section_name_table_index_raw,
                program_header_count,
                section_header_count,
                section_name_table_index,
            },
            program_headers,
            section_headers,
            sections,
            symbols,
            relocations,
            dynamic_entries,
            notes,
            bytes: Cow::Borrowed(data),
        })
    }

    /// Returns the original ELF byte stream.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }

    /// Consumes the file and returns the preserved byte stream.
    #[must_use]
    pub fn into_bytes(self) -> Cow<'a, [u8]> {
        self.bytes
    }

    /// Serializes the file back to bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the stored byte buffer is no longer a valid ELF image.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let reparsed = reparse_stored_bytes(self.bytes.as_ref())?;
        if reparsed.ident != self.ident || reparsed.header != self.header {
            return Err(Error::Malformed(
                "ELF native header changed without relayout",
            ));
        }
        Ok(self.bytes.as_ref().to_vec())
    }

    /// Projects this native ELF file into the format-neutral object model.
    ///
    /// # Errors
    ///
    /// Returns an error if the ELF contains names or references that cannot be represented in OIR.
    ///
    #[expect(
        clippy::too_many_lines,
        reason = "native ELF projection keeps the validated section, symbol, relocation, and segment identity maps together"
    )]
    pub fn to_oir(&self) -> Result<ObjectModule> {
        validate_oir_projection(self)?;
        let arch = machine_arch(self.header.machine.raw(), self.ident.class);
        let target = TargetSpec::new(
            arch,
            self.ident.endian,
            target_ptr_width(self.ident.class, arch),
        );
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(match self.header.file_type {
            ElfType::Relocatable => ObjectKind::Relocatable,
            ElfType::Executable => ObjectKind::Executable,
            ElfType::Dynamic => ObjectKind::Shared,
            ElfType::Core => ObjectKind::Core,
            _ => return Err(Error::Unsupported("ELF file type")),
        });
        if self.header.entry != 0 {
            module.set_entry(self.header.entry);
        }

        let mut section_ids = Vec::new();
        let mut explicit_section_types = Vec::new();
        let mut section_attributes = Vec::new();
        for header in self
            .section_headers
            .iter()
            .filter(|header| should_project_section(header))
        {
            if header.flags.contains(ElfSectionFlags::SHF_TLS)
                && !header.flags.contains(ElfSectionFlags::SHF_ALLOC)
            {
                return Err(Error::Malformed("TLS section is not allocated"));
            }
            let name = utf8_name(header.name.as_deref())?;
            let data = section_data(self, header.index)?;
            let name = module.intern(name)?;
            let section = Section {
                name,
                kind: classify_projected_section(module.resolve(name)?, header),
                address: header.address,
                align: header.address_align,
                flags: project_section_flags(header.flags),
                size: header.size,
                data,
            };
            let id = module.add_section(section)?;
            section_ids.push((header.index, id));
            let processor_flags = if header.section_type == ElfSectionType::LlvmAddrsig {
                0
            } else {
                header.flags.raw() & processor_section_flags_mask(arch)
            };
            if matches!(
                header.section_type,
                ElfSectionType::Strtab
                    | ElfSectionType::Hash
                    | ElfSectionType::Dynamic
                    | ElfSectionType::Note
                    | ElfSectionType::Dynsym
                    | ElfSectionType::GnuHash
                    | ElfSectionType::InitArray
                    | ElfSectionType::FiniArray
                    | ElfSectionType::PreinitArray
                    | ElfSectionType::Group
                    | ElfSectionType::GnuAttributes
                    | ElfSectionType::RiscvAttributes
                    | ElfSectionType::ArmAttributes
                    | ElfSectionType::Aarch64Attributes
                    | ElfSectionType::Msp430Attributes
                    | ElfSectionType::MipsReginfo
                    | ElfSectionType::MipsOptions
                    | ElfSectionType::MipsAbiflags
                    | ElfSectionType::MipsDwarf
                    | ElfSectionType::LlvmAddrsig
            ) || matches!(
                arch,
                Architecture::Arm
                    | Architecture::X86_64
                    | Architecture::Ia64
                    | Architecture::PaRisc
                    | Architecture::PaRisc64
            ) && header.section_type.raw() == 0x7000_0001
            {
                explicit_section_types.push(ElfSectionTypeFact {
                    section: id,
                    section_type: header.section_type.raw(),
                });
            }
            if header.section_type != ElfSectionType::Group
                && (header.flags.contains(ElfSectionFlags::SHF_MERGE)
                    || header.flags.contains(ElfSectionFlags::SHF_LINK_ORDER)
                    || header.flags.contains(ElfSectionFlags::SHF_EXCLUDE)
                    || header.flags.contains(ElfSectionFlags::SHF_GNU_RETAIN)
                    || arch == Architecture::X86_64
                        && header.flags.contains(ElfSectionFlags::SHF_X86_64_LARGE)
                    || processor_flags != 0
                    || matches!(
                        arch,
                        Architecture::Arm
                            | Architecture::Ia64
                            | Architecture::PaRisc
                            | Architecture::PaRisc64
                    ) && header.section_type.raw() == 0x7000_0001
                    || header.entry_size != 0
                    || header.link != 0)
            {
                section_attributes.push(ElfSectionAttributesFact {
                    section: id,
                    merge: header.flags.contains(ElfSectionFlags::SHF_MERGE),
                    strings: header.flags.contains(ElfSectionFlags::SHF_STRINGS),
                    entry_size: header.entry_size,
                    link_order: None,
                    info_link: None,
                    link: None,
                    info: header.info,
                    exclude: (header.section_type == ElfSectionType::LlvmAddrsig
                        || processor_section_flags_mask(arch) & ElfSectionFlags::SHF_EXCLUDE.raw()
                            == 0)
                        && header.flags.contains(ElfSectionFlags::SHF_EXCLUDE),
                    retain: header.flags.contains(ElfSectionFlags::SHF_GNU_RETAIN),
                    large: arch == Architecture::X86_64
                        && header.flags.contains(ElfSectionFlags::SHF_X86_64_LARGE),
                    processor_flags,
                });
            }
        }

        for attributes in &mut section_attributes {
            let raw_index = projected_raw_section_index(&section_ids, attributes.section)?;
            let header = find_section_header(&self.section_headers, raw_index)
                .ok_or(Error::Malformed("ELF section attribute header"))?;
            if header.flags.contains(ElfSectionFlags::SHF_LINK_ORDER) {
                attributes.link_order = Some(
                    find_projected_section(&section_ids, header.link)
                        .ok_or(Error::Malformed("ELF link-order target projection"))?,
                );
            }
            if matches!(
                arch,
                Architecture::Ia64 | Architecture::PaRisc | Architecture::PaRisc64
            ) && header.section_type.raw() == 0x7000_0001
            {
                attributes.info_link = Some(
                    find_projected_section(&section_ids, header.info)
                        .ok_or(Error::Malformed("ELF info target projection"))?,
                );
                // `sh_info` is a section index for these unwind tables. Keep the
                // resolved relationship in `info_link`; the scalar field is only
                // for section types whose `sh_info` is an ordinary integer.
                attributes.info = 0;
            }
            if matches!(
                header.section_type,
                ElfSectionType::Hash
                    | ElfSectionType::Dynamic
                    | ElfSectionType::Dynsym
                    | ElfSectionType::GnuHash
            ) {
                attributes.link = Some(
                    find_projected_section(&section_ids, header.link)
                        .ok_or(Error::Malformed("ELF sh_link target projection"))?,
                );
            }
        }

        normalize_projected_dynsym_section_indices(&mut module, self, &section_ids)?;
        normalize_projected_mips_option_section_indices(&mut module, self, &section_ids)?;
        add_projected_tls_template(&mut module, self, &section_ids)?;
        add_projected_segments(&mut module, self, &section_ids)?;
        let symbol_ids = add_projected_symbols(&mut module, self, &section_ids)?;
        normalize_projected_addrsig_symbol_indices(&mut module, self, &section_ids, &symbol_ids)?;
        let section_groups =
            add_projected_section_groups(&mut module, self, &section_ids, &symbol_ids)?;
        if self.header.flags != 0
            || !explicit_section_types.is_empty()
            || !section_attributes.is_empty()
        {
            module.set_format_facts(FormatFacts::Elf(ElfFacts {
                header_flags: self.header.flags,
                section_types: explicit_section_types,
                section_attributes,
                section_groups,
            }));
        }
        add_projected_relocations(&mut module, self, &section_ids, &symbol_ids)?;
        Ok(module)
    }
}

impl ElfFile<'static> {
    /// Parses an owned ELF byte buffer into its native structure.
    ///
    /// # Errors
    ///
    /// Returns an error if the input is not a structurally valid ELF file.
    pub fn parse_owned(bytes: Vec<u8>) -> Result<Self> {
        let parsed = ElfFile::parse(bytes.as_slice())?;
        let ElfFile {
            ident,
            header,
            program_headers,
            section_headers,
            sections,
            symbols,
            relocations,
            dynamic_entries,
            notes,
            bytes: _,
        } = parsed;
        Ok(Self {
            ident,
            header,
            program_headers,
            section_headers,
            sections,
            symbols,
            relocations,
            dynamic_entries,
            notes,
            bytes: Cow::Owned(bytes),
        })
    }

    /// Builds a native ELF file from an OIR module using the crate's canonical ELF emitter.
    ///
    /// # Errors
    ///
    /// Returns an error if the module cannot be represented as ELF.
    pub fn from_oir(module: &ObjectModule) -> Result<Self> {
        Self::parse_owned(crate::write::write(module)?)
    }
}

fn body_after_ident(data: &[u8]) -> Result<&[u8]> {
    data.get(EI_NIDENT..).ok_or(Error::UnexpectedEof {
        offset: EI_NIDENT,
        needed: 0,
        len: data.len(),
    })
}

fn reparse_stored_bytes(bytes: &[u8]) -> Result<ElfFile<'_>> {
    ElfFile::parse(bytes)
}

fn parse_ident(data: &[u8]) -> Result<ElfIdent> {
    let Some(
        &[
            m0,
            m1,
            m2,
            m3,
            class_raw,
            endian_raw,
            version,
            os_abi_raw,
            abi_version,
            p0,
            p1,
            p2,
            p3,
            p4,
            p5,
            p6,
        ],
    ) = data.get(..EI_NIDENT)
    else {
        return Err(Error::UnexpectedEof {
            offset: 0,
            needed: EI_NIDENT,
            len: data.len(),
        });
    };
    if [m0, m1, m2, m3] != MAGIC {
        return Err(Error::BadMagic);
    }
    let class = match ElfClass::from_raw(class_raw) {
        ElfClass::Class32 => PtrWidth::W32,
        ElfClass::Class64 => PtrWidth::W64,
        _ => return Err(Error::Unsupported("ELF class")),
    };
    let endian = match ElfDataEncoding::from_raw(endian_raw) {
        ElfDataEncoding::Little => Endianness::Little,
        ElfDataEncoding::Big => Endianness::Big,
        _ => return Err(Error::Unsupported("ELF data encoding")),
    };
    if version != ElfVersion::Current.raw() {
        return Err(Error::Unsupported("ELF version"));
    }
    Ok(ElfIdent {
        class,
        endian,
        version,
        os_abi: ElfOsAbi::from_raw(os_abi_raw),
        abi_version,
        padding: [p0, p1, p2, p3, p4, p5, p6],
    })
}

fn validate_entry_sizes(
    width: PtrWidth,
    header_size: u16,
    phnum: u16,
    phentsize: u16,
    shnum: u16,
    shentsize: u16,
) -> Result<()> {
    let expected_header = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::EHDR_SIZE,
        PtrWidth::W64 => elf64::EHDR_SIZE,
    };
    if u64::from(header_size) < expected_header {
        return Err(Error::Malformed("ELF header size"));
    }
    let program_entry_size = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::PHDR_SIZE,
        PtrWidth::W64 => elf64::PHDR_SIZE,
    };
    if phnum != 0 && u64::from(phentsize) < program_entry_size {
        return Err(Error::Malformed("ELF program header size"));
    }
    let section_entry_size = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::SHDR_SIZE,
        PtrWidth::W64 => elf64::SHDR_SIZE,
    };
    if shnum != 0 && u64::from(shentsize) < section_entry_size {
        return Err(Error::Malformed("ELF section header size"));
    }
    Ok(())
}

fn read_first_section_header(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    shoff: u64,
    shentsize: u16,
) -> Result<Option<ElfSectionHeader>> {
    if shoff == 0 || shentsize == 0 {
        return Ok(None);
    }
    Ok(Some(read_section_header(
        data,
        endian,
        width,
        shoff,
        u64::from(shentsize),
        0,
    )?))
}

fn section_count(raw: u16, shoff: u64, first: Option<&ElfSectionHeader>) -> Result<u32> {
    if raw != 0 {
        return Ok(u32::from(raw));
    }
    if shoff == 0 {
        return Ok(0);
    }
    let header = first.ok_or(Error::Malformed("extended section count"))?;
    u32::try_from(header.size)
        .ok()
        .ok_or(Error::ValueOutOfRange("section count"))
}

fn program_count(raw: u16, first: Option<&ElfSectionHeader>) -> Result<u32> {
    if raw != PN_XNUM {
        return Ok(u32::from(raw));
    }
    first
        .map(|header| header.info)
        .ok_or(Error::Malformed("extended program header count"))
}

fn section_name_index(raw: u16, first: Option<&ElfSectionHeader>) -> Option<u32> {
    if raw == u16::MAX {
        return first.map(|header| header.link);
    }
    if raw == 0 { None } else { Some(u32::from(raw)) }
}

fn read_section_headers(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    shoff: u64,
    shentsize: u16,
    count: u32,
) -> Result<Vec<ElfSectionHeader>> {
    let entsize = u64::from(shentsize);
    if count != 0 {
        let table_size = u64::from(count)
            .checked_mul(entsize)
            .ok_or(Error::ValueOutOfRange("section header table"))?;
        read_range(data, shoff, table_size)?;
    }
    let count_usize = usize_from_u32(count)?;
    let mut headers = Vec::new();
    headers
        .try_reserve_exact(count_usize)
        .ok()
        .ok_or(Error::ValueOutOfRange("section header count"))?;
    for index in 0..count {
        let header_result = read_section_header(data, endian, width, shoff, entsize, index);
        let header = header_result?;
        headers.push(header);
    }
    Ok(headers)
}

fn read_section_header(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    shoff: u64,
    entsize: u64,
    index: u32,
) -> Result<ElfSectionHeader> {
    let offset = shoff
        .checked_add(u64::from(index) * entsize)
        .ok_or(Error::ValueOutOfRange("section header offset"))?;
    let min_size = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::SHDR_SIZE,
        PtrWidth::W64 => elf64::SHDR_SIZE,
    };
    let mut r = ByteReader::new(read_range(data, offset, min_size)?, endian);
    let name_offset = read_u32_field(&mut r)?;
    let section_type = ElfSectionType::from_raw(read_u32_field(&mut r)?);
    let (flags, address, section_offset, size) = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => (
            u64::from(read_u32_field(&mut r)?),
            u64::from(read_u32_field(&mut r)?),
            u64::from(read_u32_field(&mut r)?),
            u64::from(read_u32_field(&mut r)?),
        ),
        PtrWidth::W64 => (
            read_u64_field(&mut r)?,
            read_u64_field(&mut r)?,
            read_u64_field(&mut r)?,
            read_u64_field(&mut r)?,
        ),
    };
    let link = read_u32_field(&mut r)?;
    let info = read_u32_field(&mut r)?;
    let address_align = read_word_field(&mut r, width)?;
    let entry_size = read_word_field(&mut r, width)?;
    Ok(ElfSectionHeader {
        index,
        name_offset,
        name: None,
        section_type,
        flags: ElfSectionFlags::from_raw(flags),
        address,
        offset: section_offset,
        size,
        link,
        info,
        address_align,
        entry_size,
    })
}

fn apply_section_names(
    data: &[u8],
    headers: &mut [ElfSectionHeader],
    shstrndx: Option<u32>,
) -> Result<()> {
    let Some(index) = shstrndx else {
        return Ok(());
    };
    let table =
        find_section_header(headers, index).ok_or(Error::Malformed("section name table index"))?;
    let bytes = read_range(data, table.offset, table.size)?;
    let mut materialized = 0_u64;
    for header in headers {
        header.name = materialize_string_bytes(bytes, header.name_offset, &mut materialized)?;
    }
    Ok(())
}

fn read_program_headers(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    phoff: u64,
    phentsize: u16,
    count: u32,
) -> Result<Vec<ElfProgramHeader>> {
    if count != 0 {
        let table_size = u64::from(count)
            .checked_mul(u64::from(phentsize))
            .ok_or(Error::ValueOutOfRange("program header table"))?;
        read_range(data, phoff, table_size)?;
    }
    let count_usize = usize_from_u32(count)?;
    let mut headers = Vec::new();
    headers
        .try_reserve_exact(count_usize)
        .ok()
        .ok_or(Error::ValueOutOfRange("program header count"))?;
    let min_size = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::PHDR_SIZE,
        PtrWidth::W64 => elf64::PHDR_SIZE,
    };
    for index in 0..count {
        let offset = phoff
            .checked_add(u64::from(index) * u64::from(phentsize))
            .ok_or(Error::ValueOutOfRange("program header offset"))?;
        let mut r = ByteReader::new(read_range(data, offset, min_size)?, endian);
        let segment_type;
        let flags;
        let file_offset;
        let virtual_address;
        let physical_address;
        let file_size;
        let memory_size;
        let align;
        match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
                segment_type = read_u32_field(&mut r)?;
                file_offset = u64::from(read_u32_field(&mut r)?);
                virtual_address = u64::from(read_u32_field(&mut r)?);
                physical_address = u64::from(read_u32_field(&mut r)?);
                file_size = u64::from(read_u32_field(&mut r)?);
                memory_size = u64::from(read_u32_field(&mut r)?);
                flags = read_u32_field(&mut r)?;
                align = u64::from(read_u32_field(&mut r)?);
            }
            PtrWidth::W64 => {
                segment_type = read_u32_field(&mut r)?;
                flags = read_u32_field(&mut r)?;
                file_offset = read_u64_field(&mut r)?;
                virtual_address = read_u64_field(&mut r)?;
                physical_address = read_u64_field(&mut r)?;
                file_size = read_u64_field(&mut r)?;
                memory_size = read_u64_field(&mut r)?;
                align = read_u64_field(&mut r)?;
            }
        }
        headers.push(ElfProgramHeader {
            index,
            segment_type: ElfSegmentType::from_raw(segment_type),
            flags: ElfSegmentFlags::from_raw(flags),
            offset: file_offset,
            virtual_address,
            physical_address,
            file_size,
            memory_size,
            align,
        });
    }
    Ok(headers)
}

fn read_sections(data: &[u8], headers: &[ElfSectionHeader]) -> Result<Vec<ElfSection>> {
    let mut ranges = Vec::new();
    ranges
        .try_reserve_exact(headers.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF section count"))?;
    let mut materialized = 0_u64;
    for header in headers {
        if header.section_type == ElfSectionType::Nobits || header.size == 0 {
            continue;
        }
        let end = header
            .offset
            .checked_add(header.size)
            .ok_or(Error::ValueOutOfRange("ELF section range"))?;
        if header.size > MAX_MATERIALIZED_ELF_SECTION_BYTES - materialized {
            return Err(Error::ValueOutOfRange("ELF section materialization"));
        }
        materialized += header.size;
        read_range(data, header.offset, header.size)?;
        ranges.push((header.offset, end));
    }
    ranges.sort_unstable_by_key(|range| range.0);
    if ranges
        .windows(2)
        .any(|pair| matches!(pair, [previous, next] if next.0 < previous.1))
    {
        return Err(Error::Malformed("overlapping ELF section file ranges"));
    }

    let mut sections = Vec::new();
    sections
        .try_reserve_exact(headers.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF section count"))?;
    for header in headers {
        let data = if header.section_type == ElfSectionType::Nobits || header.size == 0 {
            Vec::new()
        } else {
            let source = read_range(data, header.offset, header.size)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(source.len())
                .ok()
                .ok_or(Error::ValueOutOfRange("ELF section materialization"))?;
            bytes.extend_from_slice(source);
            bytes
        };
        sections.push(ElfSection {
            header_index: header.index,
            data,
        });
    }
    Ok(sections)
}

fn read_native_symbols(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    headers: &[ElfSectionHeader],
) -> Result<Vec<ElfSymbol>> {
    let mut symbols = Vec::new();
    let mut materialized_names = 0_u64;
    for header in headers.iter().filter(|header| {
        header.section_type == ElfSectionType::Symtab
            || header.section_type == ElfSectionType::Dynsym
    }) {
        let strtab = linked_string_table(data, headers, header.link);
        let entsize = entry_size_or_default(header.entry_size, native_sym_size(width));
        require_entry_size(entsize, native_sym_size(width), "symbol entry size")?;
        let bytes = read_range(data, header.offset, header.size)?;
        let count = entry_count(header.size, entsize, "symbol table size")?;
        let context = NativeSymbolRead {
            endian,
            width,
            table_section: header.index,
            strtab,
        };
        symbols
            .try_reserve_exact(usize_from_u32(count)?)
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF symbol count"))?;
        for index in 0..count {
            let entry = read_range(bytes, u64::from(index) * entsize, entsize)?;
            let symbol = read_native_symbol(entry, context, index, &mut materialized_names)?;
            symbols.push(symbol);
        }
    }
    Ok(symbols)
}

#[derive(Clone, Copy)]
struct NativeSymbolRead<'a> {
    endian: Endianness,
    width: PtrWidth,
    table_section: u32,
    strtab: Option<&'a [u8]>,
}

fn read_native_symbol(
    entry: &[u8],
    context: NativeSymbolRead<'_>,
    index: u32,
    materialized_names: &mut u64,
) -> Result<ElfSymbol> {
    let mut r = ByteReader::new(entry, context.endian);
    let name_offset;
    let info;
    let other;
    let section_index;
    let value;
    let size;
    match context.width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
            name_offset = read_u32_field(&mut r)?;
            value = u64::from(read_u32_field(&mut r)?);
            size = u64::from(read_u32_field(&mut r)?);
            info = read_u8_field(&mut r)?;
            other = read_u8_field(&mut r)?;
            section_index = u32::from(read_u16_field(&mut r)?);
        }
        PtrWidth::W64 => {
            name_offset = read_u32_field(&mut r)?;
            info = read_u8_field(&mut r)?;
            other = read_u8_field(&mut r)?;
            section_index = u32::from(read_u16_field(&mut r)?);
            value = read_u64_field(&mut r)?;
            size = read_u64_field(&mut r)?;
        }
    }
    Ok(ElfSymbol {
        table_section: context.table_section,
        index,
        name_offset,
        name: match context.strtab {
            Some(table) => materialize_string_bytes(table, name_offset, materialized_names)?,
            None => None,
        },
        bind: ElfSymbolBind::from_raw(info >> 4),
        symbol_type: ElfSymbolType::from_raw(info & 0x0f),
        other,
        visibility: ElfSymbolVisibility::from_raw(other & 0x03),
        section_index,
        value,
        size,
    })
}

fn read_native_relocations(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    arch: Architecture,
    headers: &[ElfSectionHeader],
) -> Result<Vec<ElfRelocation>> {
    let mut relocations = Vec::new();
    for header in headers.iter().filter(|header| {
        header.section_type == ElfSectionType::Rel || header.section_type == ElfSectionType::Rela
    }) {
        let default_size = native_relocation_size(header.section_type, width);
        let entsize = entry_size_or_default(header.entry_size, default_size);
        require_entry_size(entsize, default_size, "relocation entry size")?;
        let bytes = read_range(data, header.offset, header.size)?;
        let count = entry_count(header.size, entsize, "relocation table size")?;
        relocations
            .try_reserve_exact(usize_from_u32(count)?)
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF relocation count"))?;
        for index in 0..count {
            let entry = read_range(bytes, u64::from(index) * entsize, entsize)?;
            let relocation_result = read_native_relocation(
                entry,
                endian,
                width,
                arch,
                header.section_type,
                header.index,
                index,
            );
            relocations.push(relocation_result?);
        }
    }
    Ok(relocations)
}

fn read_native_relocation(
    entry: &[u8],
    endian: Endianness,
    width: PtrWidth,
    arch: Architecture,
    section_type: ElfSectionType,
    table_section: u32,
    index: u32,
) -> Result<ElfRelocation> {
    let mut r = ByteReader::new(entry, endian);
    let offset;
    let addend;
    let info;
    let symbol;
    let typ;
    let mips_secondary_symbol;
    let mips_type3;
    let mips_type2;
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
            offset = u64::from(read_u32_field(&mut r)?);
            info = u64::from(read_u32_field(&mut r)?);
            (symbol, typ) = split_relocation_info(width, info);
            mips_secondary_symbol = 0;
            mips_type3 = 0;
            mips_type2 = 0;
            addend = if section_type == ElfSectionType::Rela {
                Some(i64::from(i32::from_ne_bytes(
                    read_u32_field(&mut r)?.to_ne_bytes(),
                )))
            } else {
                None
            };
        }
        PtrWidth::W64 => {
            offset = read_u64_field(&mut r)?;
            if arch == Architecture::Mips64 {
                symbol = u64::from(read_u32_field(&mut r)?);
                mips_secondary_symbol = r.read_u8()?;
                mips_type3 = r.read_u8()?;
                mips_type2 = r.read_u8()?;
                typ = u32::from(r.read_u8()?);
                info = match endian {
                    Endianness::Little => {
                        symbol
                            | (u64::from(mips_secondary_symbol) << 32)
                            | (u64::from(mips_type3) << 40)
                            | (u64::from(mips_type2) << 48)
                            | (u64::from(typ) << 56)
                    }
                    Endianness::Big => {
                        (symbol << 32)
                            | (u64::from(mips_secondary_symbol) << 24)
                            | (u64::from(mips_type3) << 16)
                            | (u64::from(mips_type2) << 8)
                            | u64::from(typ)
                    }
                };
            } else {
                info = read_u64_field(&mut r)?;
                (symbol, typ) = split_relocation_info(width, info);
                mips_secondary_symbol = 0;
                mips_type3 = 0;
                mips_type2 = 0;
            }
            addend = if section_type == ElfSectionType::Rela {
                Some(i64::from_ne_bytes(read_u64_field(&mut r)?.to_ne_bytes()))
            } else {
                None
            };
        }
    }
    Ok(ElfRelocation {
        table_section,
        index,
        offset,
        symbol,
        relocation_type: ElfRelocationType::from_raw(typ),
        info,
        mips_secondary_symbol,
        mips_type3,
        mips_type2,
        addend,
    })
}

fn read_section_dynamic_entries(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    headers: &[ElfSectionHeader],
) -> Result<Vec<ElfDynamicEntry>> {
    let mut entries = Vec::new();
    for header in headers
        .iter()
        .filter(|header| header.section_type == ElfSectionType::Dynamic)
    {
        let parsed_result = read_dynamic_entries(
            read_range(data, header.offset, header.size)?,
            endian,
            width,
            ElfDynamicSource::Section(header.index),
        );
        let parsed = parsed_result?;
        entries
            .try_reserve_exact(parsed.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF dynamic entry count"))?;
        entries.extend(parsed);
    }
    Ok(entries)
}

fn read_program_dynamic_entries(
    data: &[u8],
    endian: Endianness,
    width: PtrWidth,
    headers: &[ElfProgramHeader],
) -> Result<Vec<ElfDynamicEntry>> {
    let mut entries = Vec::new();
    let mut materialized = 0_u64;
    for header in headers
        .iter()
        .filter(|header| header.segment_type == ElfSegmentType::Dynamic)
    {
        if header.file_size > MAX_MATERIALIZED_ELF_SECTION_BYTES - materialized {
            return Err(Error::ValueOutOfRange("ELF dynamic materialization"));
        }
        materialized += header.file_size;
        let parsed_result = read_dynamic_entries(
            read_range(data, header.offset, header.file_size)?,
            endian,
            width,
            ElfDynamicSource::ProgramHeader(header.index),
        );
        let parsed = parsed_result?;
        entries
            .try_reserve_exact(parsed.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF dynamic entry count"))?;
        entries.extend(parsed);
    }
    Ok(entries)
}

fn read_dynamic_entries(
    bytes: &[u8],
    endian: Endianness,
    width: PtrWidth,
    source: ElfDynamicSource,
) -> Result<Vec<ElfDynamicEntry>> {
    let entsize = match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => 8,
        PtrWidth::W64 => 16,
    };
    let count_result = entry_count(u64_len(bytes)?, entsize, "dynamic table size");
    let count = count_result?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(usize_from_u32(count)?)
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF dynamic entry count"))?;
    for index in 0..count {
        let entry = read_range(bytes, u64::from(index) * entsize, entsize)?;
        let mut r = ByteReader::new(entry, endian);
        let tag = match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => {
                i64::from(i32::from_ne_bytes(read_u32_field(&mut r)?.to_ne_bytes()))
            }
            PtrWidth::W64 => i64::from_ne_bytes(read_u64_field(&mut r)?.to_ne_bytes()),
        };
        let value = read_word_field(&mut r, width)?;
        entries.push(ElfDynamicEntry {
            source,
            index,
            tag: ElfDynamicTag::from_raw(tag),
            value,
        });
    }
    Ok(entries)
}

fn read_section_notes(
    data: &[u8],
    endian: Endianness,
    headers: &[ElfSectionHeader],
) -> Result<Vec<ElfNote>> {
    let mut notes = Vec::new();
    for header in headers
        .iter()
        .filter(|header| header.section_type == ElfSectionType::Note)
    {
        let parsed_result = read_notes(
            read_range(data, header.offset, header.size)?,
            endian,
            ElfNoteSource::Section(header.index),
        );
        let parsed = parsed_result?;
        notes
            .try_reserve_exact(parsed.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF note count"))?;
        notes.extend(parsed);
    }
    Ok(notes)
}

fn read_program_notes(
    data: &[u8],
    endian: Endianness,
    headers: &[ElfProgramHeader],
) -> Result<Vec<ElfNote>> {
    let mut notes = Vec::new();
    let mut materialized = 0_u64;
    for header in headers
        .iter()
        .filter(|header| header.segment_type == ElfSegmentType::Note)
    {
        if header.file_size > MAX_MATERIALIZED_ELF_SECTION_BYTES - materialized {
            return Err(Error::ValueOutOfRange("ELF note materialization"));
        }
        materialized += header.file_size;
        let parsed_result = read_notes(
            read_range(data, header.offset, header.file_size)?,
            endian,
            ElfNoteSource::ProgramHeader(header.index),
        );
        let parsed = parsed_result?;
        notes
            .try_reserve_exact(parsed.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF note count"))?;
        notes.extend(parsed);
    }
    Ok(notes)
}

fn read_notes(bytes: &[u8], endian: Endianness, source: ElfNoteSource) -> Result<Vec<ElfNote>> {
    let mut offset = 0_u64;
    let mut index = 0_u32;
    let mut notes = Vec::new();
    let byte_len = u64_len(bytes)?;
    notes
        .try_reserve_exact(bytes.len() / 12)
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF note count"))?;
    while offset < byte_len {
        let mut r = ByteReader::new(read_range(bytes, offset, 12)?, endian);
        let namesz = u64::from(read_u32_field(&mut r)?);
        let descsz = u64::from(read_u32_field(&mut r)?);
        let note_type = read_u32_field(&mut r)?;
        offset = offset
            .checked_add(12)
            .ok_or(Error::ValueOutOfRange("note header offset"))?;
        let name_source = read_range(bytes, offset, namesz)?;
        let mut name = Vec::new();
        name.try_reserve_exact(name_source.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF note materialization"))?;
        name.extend_from_slice(name_source);
        offset = align_up(
            offset
                .checked_add(namesz)
                .ok_or(Error::ValueOutOfRange("note name offset"))?,
            4,
        );
        let descriptor_source = read_range(bytes, offset, descsz)?;
        let mut descriptor = Vec::new();
        descriptor
            .try_reserve_exact(descriptor_source.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF note materialization"))?;
        descriptor.extend_from_slice(descriptor_source);
        offset = align_up(
            offset
                .checked_add(descsz)
                .ok_or(Error::ValueOutOfRange("note descriptor offset"))?,
            4,
        );
        notes.push(ElfNote {
            source,
            index,
            note_type: ElfNoteType::from_raw(note_type),
            name,
            descriptor,
        });
        index = index
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("note count"))?;
    }
    Ok(notes)
}

fn linked_string_table<'a>(
    data: &'a [u8],
    headers: &[ElfSectionHeader],
    index: u32,
) -> Option<&'a [u8]> {
    let header = find_section_header(headers, index)?;
    if header.section_type != ElfSectionType::Strtab {
        return None;
    }
    read_range(data, header.offset, header.size).ok()
}

fn materialize_string_bytes(
    table: &[u8],
    offset: u32,
    materialized: &mut u64,
) -> Result<Option<Vec<u8>>> {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let Some(rest) = table.get(start..) else {
        return Ok(None);
    };
    let Some(len) = rest.iter().position(|byte| *byte == 0) else {
        return Ok(None);
    };
    // `len` came from `position` on this same slice, so the fallback is unreachable but keeps
    // this path panic-free without an untestable bounds-error branch.
    let source = rest.get(..len).unwrap_or(rest);
    let len = u64::try_from(source.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF string materialization"))?;
    if len > MAX_MATERIALIZED_ELF_SECTION_BYTES - *materialized {
        return Err(Error::ValueOutOfRange("ELF string materialization"));
    }
    let total = *materialized + len;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(source.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF string materialization"))?;
    bytes.extend_from_slice(source);
    *materialized = total;
    Ok(Some(bytes))
}

fn read_range(data: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    let start = usize_from_u64(offset, "range offset")?;
    let count = usize_from_u64(size, "range size")?;
    let end = start
        .checked_add(count)
        .ok_or(Error::ValueOutOfRange("range end"))?;
    data.get(start..end).ok_or(Error::UnexpectedEof {
        offset: start,
        needed: count,
        len: data.len(),
    })
}

fn u64_len(bytes: &[u8]) -> Result<u64> {
    u64::try_from(bytes.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("slice length"))
}

fn read_addr(r: &mut ByteReader<'_>, width: PtrWidth) -> Result<u64> {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => Ok(u64::from(r.read_u32()?)),
        PtrWidth::W64 => r.read_u64(),
    }
}

fn read_u8_field(r: &mut ByteReader<'_>) -> Result<u8> {
    r.read_u8()
}

fn read_u16_field(r: &mut ByteReader<'_>) -> Result<u16> {
    r.read_u16()
}

fn read_u32_field(r: &mut ByteReader<'_>) -> Result<u32> {
    r.read_u32()
}

fn read_u64_field(r: &mut ByteReader<'_>) -> Result<u64> {
    r.read_u64()
}

fn read_word_field(r: &mut ByteReader<'_>, width: PtrWidth) -> Result<u64> {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => Ok(u64::from(read_u32_field(r)?)),
        PtrWidth::W64 => read_u64_field(r),
    }
}

const fn native_sym_size(width: PtrWidth) -> u64 {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => elf32::SYM_SIZE,
        PtrWidth::W64 => elf64::SYM_SIZE,
    }
}

pub(crate) const fn native_symbol_section_index_offset(width: PtrWidth) -> usize {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => 14,
        PtrWidth::W64 => 6,
    }
}

pub(crate) fn read_native_symbol_section_index(
    entry: &[u8],
    width: PtrWidth,
    endian: Endianness,
) -> Result<u16> {
    let offset = native_symbol_section_index_offset(width);
    let bytes = entry
        .get(offset..offset.saturating_add(2))
        .ok_or(Error::Malformed("ELF dynamic symbol section index"))?;
    let bytes: [u8; 2] = bytes
        .try_into()
        .ok()
        .ok_or(Error::Malformed("ELF dynamic symbol section index"))?;
    Ok(match endian {
        Endianness::Little => u16::from_le_bytes(bytes),
        Endianness::Big => u16::from_be_bytes(bytes),
    })
}

const fn native_relocation_size(section_type: ElfSectionType, width: PtrWidth) -> u64 {
    match (section_type, width) {
        (ElfSectionType::Rel, PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32) => elf32::REL_SIZE,
        (ElfSectionType::Rel, PtrWidth::W64) => elf64::REL_SIZE,
        (ElfSectionType::Rela, PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32) => elf32::RELA_SIZE,
        (ElfSectionType::Rela, PtrWidth::W64) => elf64::RELA_SIZE,
        _ => 0,
    }
}

const fn entry_size_or_default(raw: u64, default: u64) -> u64 {
    if raw == 0 { default } else { raw }
}

fn require_entry_size(actual: u64, expected: u64, what: &'static str) -> Result<()> {
    if actual < expected {
        return Err(Error::Malformed(what));
    }
    Ok(())
}

fn entry_count(size: u64, entsize: u64, what: &'static str) -> Result<u32> {
    if entsize == 0 || !size.is_multiple_of(entsize) {
        return Err(Error::Malformed(what));
    }
    match u32::try_from(size / entsize) {
        Ok(count) => Ok(count),
        Err(_) => Err(Error::ValueOutOfRange(what)),
    }
}

fn split_relocation_info(width: PtrWidth, info: u64) -> (u64, u32) {
    match width {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => (info >> 8, (info & 0xff) as u32),
        PtrWidth::W64 => (info >> 32, (info & 0xffff_ffff) as u32),
    }
}

const fn align_up(value: u64, align: u64) -> u64 {
    if align <= 1 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}

fn usize_from_u64(value: u64, what: &'static str) -> Result<usize> {
    usize_from_u64_with_max(value, what, usize::MAX as u64)
}

fn usize_from_u64_with_max(value: u64, what: &'static str, max: u64) -> Result<usize> {
    if value > max {
        return Err(Error::ValueOutOfRange(what));
    }
    usize::try_from(value).or(Err(Error::ValueOutOfRange(what)))
}

fn usize_from_u32(value: u32) -> Result<usize> {
    usize_from_u64(u64::from(value), "u32 count")
}

pub(crate) fn machine_arch(machine: u16, width: PtrWidth) -> Architecture {
    match ElfMachine::from_raw(machine) {
        ElfMachine::X86 => Architecture::X86,
        ElfMachine::X86_64 => Architecture::X86_64,
        ElfMachine::Arm => Architecture::Arm,
        ElfMachine::Aarch64 => Architecture::Aarch64,
        ElfMachine::Alpha => Architecture::Alpha,
        ElfMachine::Ia64 => Architecture::Ia64,
        ElfMachine::Riscv => match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => Architecture::Riscv32,
            PtrWidth::W64 => Architecture::Riscv64,
        },
        ElfMachine::PowerPc => Architecture::PowerPc,
        ElfMachine::PowerPc64 => Architecture::PowerPc64,
        ElfMachine::Parisc => match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => Architecture::PaRisc,
            PtrWidth::W64 => Architecture::PaRisc64,
        },
        ElfMachine::S390 => Architecture::S390x,
        ElfMachine::Mips => match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => Architecture::Mips,
            PtrWidth::W64 => Architecture::Mips64,
        },
        ElfMachine::Latticemico32 => Architecture::Lm32,
        ElfMachine::Mmix => Architecture::Mmix,
        ElfMachine::Ft32 => Architecture::Ft32,
        ElfMachine::Moxie => Architecture::Moxie,
        ElfMachine::Pj => Architecture::Pj,
        ElfMachine::LoongArch => match width {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => Architecture::LoongArch32,
            PtrWidth::W64 => Architecture::LoongArch64,
        },
        ElfMachine::Sparc => Architecture::Sparc,
        ElfMachine::SparcV9 => Architecture::Sparc64,
        ElfMachine::Avr => Architecture::Avr,
        ElfMachine::Bpf => Architecture::Bpf,
        ElfMachine::Csky => Architecture::Csky,
        ElfMachine::ArcCompact2 => Architecture::Arc,
        ElfMachine::Blackfin => Architecture::Bfin,
        ElfMachine::Cr16 => Architecture::Cr16,
        ElfMachine::Cris => Architecture::Cris,
        ElfMachine::Crx => Architecture::Crx,
        ElfMachine::D10V => Architecture::D10v,
        ElfMachine::D30V => Architecture::D30v,
        ElfMachine::Dlx => Architecture::Dlx,
        ElfMachine::Epiphany => Architecture::Epiphany,
        ElfMachine::Fr30 => Architecture::Fr30,
        ElfMachine::Frv => Architecture::Frv,
        ElfMachine::H8300 | ElfMachine::H8300H | ElfMachine::H8S => Architecture::H8300,
        ElfMachine::Ip2K => Architecture::Ip2k,
        ElfMachine::Iq2000 => Architecture::Iq2000,
        ElfMachine::Kvx => Architecture::Kvx,
        ElfMachine::M32C => Architecture::M32c,
        ElfMachine::M32R => Architecture::M32r,
        ElfMachine::X68Hc11 | ElfMachine::X68Hc12 => Architecture::M68hc11,
        ElfMachine::Mcore | ElfMachine::Rce => Architecture::Mcore,
        ElfMachine::Mep => Architecture::Mep,
        ElfMachine::Metag => Architecture::Metag,
        ElfMachine::Microblaze => Architecture::Microblaze,
        ElfMachine::Mn10200 => Architecture::Mn10200,
        ElfMachine::Mn10300 => Architecture::Mn10300,
        ElfMachine::Mt => Architecture::Mt,
        ElfMachine::Hexagon => Architecture::Hexagon,
        ElfMachine::Msp430 => Architecture::Msp430,
        ElfMachine::X68K => Architecture::M68k,
        ElfMachine::X8051 => Architecture::Mcs51,
        ElfMachine::Mcs48 => Architecture::Mcs48,
        ElfMachine::Xtensa => Architecture::Xtensa,
        ElfMachine::Z80 => Architecture::Z80,
        ElfMachine::Sh => Architecture::SuperH,
        ElfMachine::Nds32 => Architecture::Nds32,
        ElfMachine::AlteraNios2 => Architecture::Nios2,
        ElfMachine::Ns32K => Architecture::Ns32k,
        ElfMachine::Openrisc => Architecture::Or1k,
        ElfMachine::TiPru => Architecture::Pru,
        ElfMachine::Rl78 => Architecture::Rl78,
        ElfMachine::Rx => Architecture::Rx,
        ElfMachine::S12z => Architecture::S12z,
        ElfMachine::Score7 => Architecture::Score,
        ElfMachine::Spu => Architecture::Spu,
        ElfMachine::TiC6000 => Architecture::Tic6x,
        ElfMachine::Tilegx => Architecture::TileGx,
        ElfMachine::Tilepro => Architecture::TilePro,
        ElfMachine::V850 => Architecture::V850,
        ElfMachine::Vax => Architecture::Vax,
        ElfMachine::Visium => Architecture::Visium,
        ElfMachine::Xgate => Architecture::Xgate,
        ElfMachine::Xstormy16 => Architecture::Xstormy16,
        other => Architecture::Other(u32::from(other.raw())),
    }
}

pub(crate) const fn target_ptr_width(class_width: PtrWidth, arch: Architecture) -> PtrWidth {
    match (class_width, arch) {
        // AVR, H8/300, IP2K, M68HC11/M68HC12, MSP430, RL78, XGATE, Xstormy16, Z80, and the Intel
        // MCS-51 / 8051 use ELFCLASS32 containers, but their OIR targets have 16-bit pointers.
        (
            PtrWidth::W32,
            Architecture::Avr
            | Architecture::H8300
            | Architecture::Ip2k
            | Architecture::M68hc11
            | Architecture::Msp430
            | Architecture::Mcs51
            | Architecture::Rl78
            | Architecture::Xgate
            | Architecture::Xstormy16
            | Architecture::Z80,
        ) => PtrWidth::W16,
        // The Intel MCS-48 / 8048 uses an ELFCLASS32 container but addresses data with 8-bit
        // pointers.
        (PtrWidth::W32, Architecture::Mcs48) => PtrWidth::W8,
        (width, _) => width,
    }
}

fn should_project_section(header: &ElfSectionHeader) -> bool {
    match header.section_type {
        ElfSectionType::Null
        | ElfSectionType::Symtab
        | ElfSectionType::Rela
        | ElfSectionType::Rel => false,
        ElfSectionType::Strtab | ElfSectionType::Dynsym => {
            header.flags.contains(ElfSectionFlags::SHF_ALLOC)
        }
        _ => true,
    }
}

/// Rewrites opaque dynamic-symbol section references into the writer's canonical section order.
///
/// The reader intentionally omits native-only section-table entries such as `.symtab`, relocation
/// sections, and nonallocated string tables. `st_shndx`, however, is an index into the original
/// table, so carrying those bytes unchanged could silently rebind a dynamic symbol after the
/// writer compacts the table. Normalize ordinary indices only after the complete raw-to-projected
/// identity map is available.
fn normalize_projected_dynsym_section_indices(
    module: &mut ObjectModule,
    file: &ElfFile<'_>,
    section_ids: &[(u32, SectionId)],
) -> Result<()> {
    let entry_size = match file.ident.class {
        PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => 16,
        PtrWidth::W64 => 24,
    };
    for header in file.section_headers.iter().filter(|header| {
        header.section_type == ElfSectionType::Dynsym && should_project_section(header)
    }) {
        let projected = find_projected_section(section_ids, header.index)
            .ok_or(Error::Malformed("ELF dynamic symbol table projection"))?;
        let data = &mut module.section_mut(projected).data;
        let mut entries = data.chunks_exact_mut(entry_size);
        for entry in &mut entries {
            normalize_projected_dynsym_entry(
                entry,
                file.ident.class,
                file.ident.endian,
                section_ids,
            )?;
        }
        if !entries.into_remainder().is_empty() {
            return Err(Error::Malformed("ELF dynamic symbol table size"));
        }
    }
    Ok(())
}

fn normalize_projected_dynsym_entry(
    entry: &mut [u8],
    width: PtrWidth,
    endian: Endianness,
    section_ids: &[(u32, SectionId)],
) -> Result<()> {
    let raw = u32::from(read_native_symbol_section_index(entry, width, endian)?);
    let canonical = canonical_dynsym_section_index(raw, section_ids)?;
    let offset = native_symbol_section_index_offset(width);
    let (_, tail) = entry.split_at_mut(offset);
    let (bytes, _) = tail.split_at_mut(2);
    let encoded = match endian {
        Endianness::Little => canonical.to_le_bytes(),
        Endianness::Big => canonical.to_be_bytes(),
    };
    bytes.copy_from_slice(&encoded);
    Ok(())
}

fn projected_raw_section_index(
    section_ids: &[(u32, SectionId)],
    section: SectionId,
) -> Result<u32> {
    let (raw, mapped) = section_ids
        .get(section.index())
        .ok_or(Error::Malformed("ELF section attribute projection"))?;
    if *mapped != section {
        return Err(Error::Malformed("ELF section attribute projection"));
    }
    Ok(*raw)
}

fn canonical_dynsym_section_index(raw: u32, section_ids: &[(u32, SectionId)]) -> Result<u16> {
    if matches!(
        raw,
        value if value == ElfSectionIndex::Undef.raw()
            || value == ElfSectionIndex::Abs.raw()
            || value == ElfSectionIndex::Common.raw()
    ) {
        return u16::try_from(raw).ok().ok_or(Error::ValueOutOfRange(
            "dynamic symbol special section index",
        ));
    }
    if raw >= ElfSectionIndex::Loreserve.raw() {
        return Err(Error::Unsupported("extended dynamic symbol section index"));
    }
    let section = section_ids
        .binary_search_by_key(&raw, |(index, _)| *index)
        .ok()
        .and_then(|position| section_ids.get(position).map(|(_, section)| *section))
        .ok_or(Error::Malformed(
            "dynamic symbol references missing section",
        ))?;
    let canonical = section
        .index()
        .checked_add(1)
        .ok_or(Error::ValueOutOfRange("dynamic symbol section index"))?;
    let canonical = u32::try_from(canonical)
        .ok()
        .ok_or(Error::ValueOutOfRange("dynamic symbol section index"))?;
    if canonical >= ElfSectionIndex::Loreserve.raw() {
        return Err(Error::Unsupported("extended dynamic symbol section index"));
    }
    u16::try_from(canonical)
        .ok()
        .ok_or(Error::ValueOutOfRange("dynamic symbol section index"))
}

/// Returns the next MIPS options descriptor's section-index field.
///
/// Each descriptor starts with `kind:u8`, `size:u8`, `section:u16`, and `info:u32`. A trailing
/// all-zero region is accepted as explicit padding for compatibility with tool-produced options
/// sections, but a non-padding descriptor must include the complete eight-byte header and make
/// forward progress within the section.
pub(crate) fn next_mips_option_section_index(
    data: &[u8],
    cursor: usize,
    endian: Endianness,
) -> Result<Option<(usize, usize, u16)>> {
    let tail = data
        .get(cursor..)
        .ok_or(Error::Malformed("MIPS options descriptor offset"))?;
    if tail.is_empty() || tail.iter().all(|byte| *byte == 0) {
        return Ok(None);
    }
    let header = tail
        .get(..8)
        .ok_or(Error::Malformed("truncated MIPS options descriptor"))?;
    let size = usize::from(
        *header
            .get(1)
            .ok_or(Error::Malformed("MIPS options descriptor size"))?,
    );
    if size < 8 {
        return Err(Error::Malformed("MIPS options descriptor size"));
    }
    let next = cursor
        .checked_add(size)
        .ok_or(Error::ValueOutOfRange("MIPS options descriptor end"))?;
    if next > data.len() {
        return Err(Error::Malformed("truncated MIPS options descriptor"));
    }
    let section_offset = cursor
        .checked_add(2)
        .ok_or(Error::ValueOutOfRange("MIPS options section index offset"))?;
    let section_bytes: [u8; 2] = header
        .get(2..4)
        .ok_or(Error::Malformed("MIPS options section index"))?
        .try_into()
        .ok()
        .ok_or(Error::Malformed("MIPS options section index"))?;
    let section = match endian {
        Endianness::Little => u16::from_le_bytes(section_bytes),
        Endianness::Big => u16::from_be_bytes(section_bytes),
    };
    Ok(Some((next, section_offset, section)))
}

/// Validates the index-free subset of an ELF object-attributes payload.
///
/// File-scoped attributes contain no native table indices and can therefore be carried opaquely.
/// Section- and symbol-scoped subsections contain ULEB128 index lists whose identities are not
/// represented in OIR, so accepting them would let canonical table compaction silently rebind
/// their meaning.
pub(crate) fn validate_file_scoped_elf_attributes(data: &[u8], endian: Endianness) -> Result<()> {
    if data.first() != Some(&b'A') {
        return Err(Error::Malformed("ELF attributes format version"));
    }
    let mut cursor = 1_usize;
    while cursor < data.len() {
        let subsection_start = cursor;
        let length = usize::try_from(read_attribute_u32(data, cursor, endian)?)
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF attributes subsection length"))?;
        if length < 4 {
            return Err(Error::Malformed("ELF attributes subsection length"));
        }
        let subsection_end = subsection_start
            .checked_add(length)
            .ok_or(Error::ValueOutOfRange("ELF attributes subsection end"))?;
        data.get(subsection_start..subsection_end)
            .ok_or(Error::Malformed("truncated ELF attributes subsection"))?;
        cursor = subsection_start
            .checked_add(4)
            .ok_or(Error::ValueOutOfRange("ELF attributes vendor offset"))?;
        let vendor = data
            .get(cursor..subsection_end)
            .ok_or(Error::Malformed("ELF attributes vendor name"))?;
        let vendor_length = vendor
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(Error::Malformed("unterminated ELF attributes vendor name"))?;
        let vendor_bytes = vendor_length
            .checked_add(1)
            .ok_or(Error::ValueOutOfRange("ELF attributes vendor size"))?;
        cursor = cursor
            .checked_add(vendor_bytes)
            .ok_or(Error::ValueOutOfRange("ELF attributes vendor end"))?;
        while cursor < subsection_end {
            let scope_start = cursor;
            let tag = *data
                .get(scope_start)
                .ok_or(Error::Malformed("ELF attribute scope tag"))?;
            if tag & 0x80 != 0 {
                return Err(Error::Unsupported("multi-byte ELF attribute scope tag"));
            }
            let size_offset = scope_start
                .checked_add(1)
                .ok_or(Error::ValueOutOfRange("ELF attribute scope size offset"))?;
            let size = usize::try_from(read_attribute_u32(data, size_offset, endian)?)
                .ok()
                .ok_or(Error::ValueOutOfRange("ELF attribute scope size"))?;
            if size < 5 {
                return Err(Error::Malformed("ELF attribute scope size"));
            }
            let scope_end = scope_start
                .checked_add(size)
                .ok_or(Error::ValueOutOfRange("ELF attribute scope end"))?;
            if scope_end > subsection_end {
                return Err(Error::Malformed("truncated ELF attribute scope"));
            }
            match tag {
                1 => {}
                2 => {
                    return Err(Error::Unsupported(
                        "section-scoped ELF attributes projection",
                    ));
                }
                3 => {
                    return Err(Error::Unsupported(
                        "symbol-scoped ELF attributes projection",
                    ));
                }
                _ => return Err(Error::Unsupported("ELF attribute scope tag")),
            }
            cursor = scope_end;
        }
        debug_assert_eq!(cursor, subsection_end);
    }
    Ok(())
}

/// Decodes the next canonical, bounded ULEB128 symbol index in an LLVM addrsig payload.
pub(crate) fn next_addrsig_symbol_index(
    data: &[u8],
    cursor: usize,
) -> Result<Option<(usize, u32)>> {
    if cursor == data.len() {
        return Ok(None);
    }
    if cursor > data.len() {
        return Err(Error::Malformed("LLVM addrsig payload offset"));
    }
    let mut value = 0_u32;
    for byte_index in 0..5_usize {
        let offset = cursor
            .checked_add(byte_index)
            .ok_or(Error::ValueOutOfRange("LLVM addrsig ULEB offset"))?;
        let byte = *data
            .get(offset)
            .ok_or(Error::Malformed("truncated LLVM addrsig ULEB"))?;
        let payload = u32::from(byte & 0x7f);
        if byte_index == 4 && payload > 0x0f {
            return Err(Error::ValueOutOfRange("LLVM addrsig symbol index"));
        }
        value |= payload << (byte_index * 7);
        if byte & 0x80 == 0 {
            if byte_index != 0 && payload == 0 {
                return Err(Error::Malformed("non-canonical LLVM addrsig ULEB"));
            }
            let next = offset
                .checked_add(1)
                .ok_or(Error::ValueOutOfRange("LLVM addrsig ULEB end"))?;
            return Ok(Some((next, value)));
        }
    }
    Err(Error::ValueOutOfRange("LLVM addrsig symbol index"))
}

fn validate_native_addrsig_payload(file: &ElfFile<'_>, section: &ElfSectionHeader) -> Result<()> {
    let data = section_data_ref(file, section.index)?;
    let mut cursor = 0;
    while let Some((next, index)) = next_addrsig_symbol_index(data, cursor)? {
        if file
            .symbols
            .binary_search_by_key(&(section.link, index), |symbol| {
                (symbol.table_section, symbol.index)
            })
            .is_err()
        {
            return Err(Error::Malformed("LLVM addrsig references missing symbol"));
        }
        cursor = next;
    }
    Ok(())
}

fn read_attribute_u32(data: &[u8], offset: usize, endian: Endianness) -> Result<u32> {
    let bytes: [u8; 4] = data
        .get(offset..offset.saturating_add(4))
        .ok_or(Error::Malformed("truncated ELF attributes length"))?
        .try_into()
        .ok()
        .ok_or(Error::Malformed("truncated ELF attributes length"))?;
    Ok(match endian {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    })
}

fn normalize_projected_mips_option_section_indices(
    module: &mut ObjectModule,
    file: &ElfFile<'_>,
    section_ids: &[(u32, SectionId)],
) -> Result<()> {
    for header in file.section_headers.iter().filter(|header| {
        header.section_type == ElfSectionType::MipsOptions && should_project_section(header)
    }) {
        let projected = find_projected_section(section_ids, header.index)
            .ok_or(Error::Malformed("MIPS options section projection"))?;
        let data = &mut module.section_mut(projected).data;
        let mut cursor = 0;
        while let Some((next, section_offset, raw)) =
            next_mips_option_section_index(data, cursor, file.ident.endian)?
        {
            let canonical = canonical_mips_option_section_index(u32::from(raw), section_ids)?;
            let encoded = match file.ident.endian {
                Endianness::Little => canonical.to_le_bytes(),
                Endianness::Big => canonical.to_be_bytes(),
            };
            data.get_mut(section_offset..section_offset.saturating_add(2))
                .ok_or(Error::Malformed("MIPS options section index"))?
                .copy_from_slice(&encoded);
            cursor = next;
        }
    }
    Ok(())
}

fn canonical_mips_option_section_index(raw: u32, section_ids: &[(u32, SectionId)]) -> Result<u16> {
    if raw == ElfSectionIndex::Undef.raw() {
        return Ok(0);
    }
    if raw >= ElfSectionIndex::Loreserve.raw() {
        return Err(Error::Unsupported("extended MIPS options section index"));
    }
    let section = find_projected_section(section_ids, raw)
        .ok_or(Error::Malformed("MIPS option references missing section"))?;
    let canonical = section
        .index()
        .checked_add(1)
        .ok_or(Error::ValueOutOfRange("MIPS options section index"))?;
    let canonical = u32::try_from(canonical)
        .ok()
        .ok_or(Error::ValueOutOfRange("MIPS options section index"))?;
    if canonical >= ElfSectionIndex::Loreserve.raw() {
        return Err(Error::Unsupported("extended MIPS options section index"));
    }
    u16::try_from(canonical)
        .ok()
        .ok_or(Error::ValueOutOfRange("MIPS options section index"))
}

#[expect(
    clippy::too_many_lines,
    reason = "the projection validator audits every ELF header table before any lossy conversion"
)]
fn validate_oir_projection(file: &ElfFile<'_>) -> Result<()> {
    validate_projection_lookup_order(file)?;
    validate_program_section_projection_work(file)?;
    let gnu_property_sections = gnu_property_note_sections(file)?;
    let arch = machine_arch(file.header.machine.raw(), file.ident.class);
    let uses_gnu_abi = file_uses_gnu_abi(file);
    let supported_os_abi = file.ident.os_abi == ElfOsAbi::SystemV && !uses_gnu_abi
        || file.ident.os_abi == ElfOsAbi::Gnu && uses_gnu_abi
        || arch == Architecture::Msp430 && file.ident.os_abi == ElfOsAbi::Standalone;
    if !supported_os_abi || file.ident.abi_version != 0 || file.ident.padding != [0; 7] {
        return Err(Error::Unsupported("ELF ABI/header flags projection"));
    }
    validate_executable_entry(file)?;
    if file.header.file_type != ElfType::Relocatable && !file.relocations.is_empty() {
        return Err(Error::Unsupported(
            "non-relocatable ELF unresolved relocations",
        ));
    }
    for program in &file.program_headers {
        if !matches!(
            program.segment_type,
            ElfSegmentType::Load
                | ElfSegmentType::Tls
                | ElfSegmentType::Dynamic
                | ElfSegmentType::Note
                | ElfSegmentType::GnuProperty
                | ElfSegmentType::GnuRelro
        ) {
            return Err(Error::Unsupported("ELF program header projection"));
        }
        if program.physical_address != program.virtual_address
            || program.flags.raw()
                & !(ElfSegmentFlags::PF_R | ElfSegmentFlags::PF_W | ElfSegmentFlags::PF_X).raw()
                != 0
        {
            return Err(Error::Unsupported("ELF program header metadata"));
        }
        if program.segment_type == ElfSegmentType::Load && program.align != crate::consts::PAGE_SIZE
        {
            return Err(Error::Unsupported("ELF PT_LOAD alignment"));
        }
        if matches!(
            program.segment_type,
            ElfSegmentType::Note | ElfSegmentType::GnuProperty
        ) {
            validate_derivable_note_segment(
                file,
                program,
                program.segment_type == ElfSegmentType::GnuProperty,
                &gnu_property_sections,
            )?;
        }
        if program.segment_type == ElfSegmentType::Dynamic {
            validate_derivable_dynamic_segment(file, program)?;
        }
        if program.segment_type == ElfSegmentType::GnuRelro {
            validate_derivable_relro_segment(file, program)?;
        }
    }
    for section in &file.section_headers {
        if section.section_type == ElfSectionType::LlvmAddrsig {
            let linked = find_section_header(&file.section_headers, section.link);
            if file.header.file_type != ElfType::Relocatable
                || section.flags != ElfSectionFlags::SHF_EXCLUDE
                || section.address != 0
                || linked.is_none_or(|linked| linked.section_type != ElfSectionType::Symtab)
                || section.info != 0
                || section.address_align != 1
                || section.entry_size != 0
            {
                return Err(Error::Unsupported(
                    "LLVM address-significance section metadata",
                ));
            }
            validate_native_addrsig_payload(file, section)?;
            continue;
        }
        if arch == Architecture::X86_64 && section.section_type.raw() == 0x7000_0001 {
            if file.header.file_type != ElfType::Relocatable
                || section.flags != ElfSectionFlags::SHF_ALLOC
                || section.address != 0
                || section.link != 0
                || section.info != 0
                || section.address_align != 8
                || section.entry_size != 0
            {
                return Err(Error::Unsupported("x86-64 unwind section metadata"));
            }
            continue;
        }
        if arch == Architecture::Arm && section.section_type.raw() == 0x7000_0001 {
            let linked = find_section_header(&file.section_headers, section.link);
            if file.header.file_type != ElfType::Relocatable
                || section.flags != ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_LINK_ORDER
                || section.address != 0
                || section.link == 0
                || section.info != 0
                || linked.is_none()
                || section.address_align != 4
                || section.entry_size != 0
                || !section.size.is_multiple_of(8)
            {
                return Err(Error::Unsupported("Arm exception index section metadata"));
            }
            continue;
        }
        if arch == Architecture::Ia64 && section.section_type.raw() == 0x7000_0001 {
            let linked = find_section_header(&file.section_headers, section.link);
            if file.header.file_type != ElfType::Relocatable
                || section.flags != ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_LINK_ORDER
                || section.address != 0
                || section.link == 0
                || section.info != section.link
                || linked.is_none()
                || section.address_align != 8
                || section.entry_size != 0
            {
                return Err(Error::Unsupported("IA-64 unwind section metadata"));
            }
            continue;
        }
        if matches!(arch, Architecture::PaRisc | Architecture::PaRisc64)
            && section.section_type.raw() == 0x7000_0001
        {
            let info = find_section_header(&file.section_headers, section.info);
            if file.header.file_type != ElfType::Relocatable
                || section.flags != ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_INFO_LINK
                || section.address != 0
                || section.link != 0
                || section.info == 0
                || info.is_none()
                || section.address_align != 4
                || section.entry_size != 4
                || !section.size.is_multiple_of(16)
            {
                return Err(Error::Unsupported("PA-RISC unwind section metadata"));
            }
            continue;
        }
        match section.section_type {
            ElfSectionType::Null
            | ElfSectionType::Symtab
            | ElfSectionType::Rela
            | ElfSectionType::Rel => {}
            ElfSectionType::Strtab | ElfSectionType::Dynsym
                if !section.flags.contains(ElfSectionFlags::SHF_ALLOC) => {}
            ElfSectionType::Strtab
            | ElfSectionType::Hash
            | ElfSectionType::Dynamic
            | ElfSectionType::Dynsym
            | ElfSectionType::GnuHash => validate_projected_dynamic_section(file, section)?,
            ElfSectionType::Progbits
            | ElfSectionType::Nobits
            | ElfSectionType::Note
            | ElfSectionType::InitArray
            | ElfSectionType::FiniArray
            | ElfSectionType::PreinitArray => {
                let supported_flags = ElfSectionFlags::SHF_ALLOC
                    | ElfSectionFlags::SHF_WRITE
                    | ElfSectionFlags::SHF_EXECINSTR
                    | ElfSectionFlags::SHF_TLS
                    | ElfSectionFlags::SHF_MERGE
                    | ElfSectionFlags::SHF_STRINGS
                    | ElfSectionFlags::SHF_GROUP
                    | ElfSectionFlags::SHF_LINK_ORDER
                    | ElfSectionFlags::SHF_EXCLUDE
                    | ElfSectionFlags::SHF_GNU_RETAIN
                    | if arch == Architecture::X86_64 {
                        ElfSectionFlags::SHF_X86_64_LARGE
                    } else {
                        ElfSectionFlags::empty()
                    }
                    | ElfSectionFlags::from_raw(processor_section_flags_mask(arch));
                let link_order = section.flags.contains(ElfSectionFlags::SHF_LINK_ORDER);
                if section.flags.raw() & !supported_flags.raw() != 0
                    || !link_order && section.link != 0
                    || link_order
                        && find_section_header(&file.section_headers, section.link).is_none()
                    || section.info != 0
                {
                    return Err(Error::Unsupported("ELF section metadata projection"));
                }
                let merge = section.flags.contains(ElfSectionFlags::SHF_MERGE);
                let strings = section.flags.contains(ElfSectionFlags::SHF_STRINGS);
                let array = matches!(
                    section.section_type,
                    ElfSectionType::InitArray
                        | ElfSectionType::FiniArray
                        | ElfSectionType::PreinitArray
                );
                if !valid_projected_section_attributes(merge, strings, section.entry_size, array) {
                    return Err(Error::Malformed("ELF merge/string section metadata"));
                }
            }
            ElfSectionType::GnuAttributes
            | ElfSectionType::RiscvAttributes
            | ElfSectionType::ArmAttributes
            | ElfSectionType::Aarch64Attributes
            | ElfSectionType::Msp430Attributes => {
                if section.section_type.raw() == 0x7000_0003
                    && !matches!(
                        arch,
                        Architecture::Arm
                            | Architecture::Aarch64
                            | Architecture::Msp430
                            | Architecture::Riscv32
                            | Architecture::Riscv64
                    )
                {
                    return Err(Error::Unsupported(
                        "processor attributes require a matching target",
                    ));
                }
                validate_file_scoped_elf_attributes(
                    section_data_ref(file, section.index)?,
                    file.ident.endian,
                )?;
                if section.flags != ElfSectionFlags::empty()
                    || section.address != 0
                    || section.link != 0
                    || section.info != 0
                    || section.entry_size != 0
                    || section.address_align != 1
                {
                    return Err(Error::Unsupported("ELF attributes section metadata"));
                }
            }
            ElfSectionType::MipsReginfo
            | ElfSectionType::MipsOptions
            | ElfSectionType::MipsAbiflags => {
                let supported_flags = ElfSectionFlags::SHF_ALLOC
                    | ElfSectionFlags::from_raw(processor_section_flags_mask(arch));
                if !matches!(arch, Architecture::Mips | Architecture::Mips64)
                    || !section.flags.contains(ElfSectionFlags::SHF_ALLOC)
                    || section.flags.raw() & !supported_flags.raw() != 0
                    || section.address != 0
                    || section.link != 0
                    || section.info != 0
                    || section.entry_size == 0
                {
                    return Err(Error::Unsupported("MIPS ABI section metadata"));
                }
            }
            ElfSectionType::MipsDwarf => {
                let supported_flags = ElfSectionFlags::SHF_MERGE
                    | ElfSectionFlags::SHF_STRINGS
                    | ElfSectionFlags::SHF_GROUP
                    | ElfSectionFlags::SHF_LINK_ORDER
                    | ElfSectionFlags::SHF_EXCLUDE
                    | ElfSectionFlags::SHF_GNU_RETAIN
                    | ElfSectionFlags::from_raw(processor_section_flags_mask(arch));
                let link_order = section.flags.contains(ElfSectionFlags::SHF_LINK_ORDER);
                if !matches!(arch, Architecture::Mips | Architecture::Mips64)
                    || section.flags.raw() & !supported_flags.raw() != 0
                    || !link_order && section.link != 0
                    || link_order
                        && find_section_header(&file.section_headers, section.link).is_none()
                    || section.info != 0
                {
                    return Err(Error::Unsupported("MIPS DWARF section metadata"));
                }
                let merge = section.flags.contains(ElfSectionFlags::SHF_MERGE);
                let strings = section.flags.contains(ElfSectionFlags::SHF_STRINGS);
                if !valid_projected_section_attributes(merge, strings, section.entry_size, false) {
                    return Err(Error::Malformed("MIPS DWARF merge/string metadata"));
                }
            }
            ElfSectionType::Group => {
                let linked = find_section_header(&file.section_headers, section.link)
                    .ok_or(Error::Malformed("ELF group symbol table"))?;
                if file.header.file_type != ElfType::Relocatable
                    || section.flags != ElfSectionFlags::empty()
                    || section.address != 0
                    || section.entry_size != 4
                    || section.address_align != 4
                    || section.size < 8
                    || !section.size.is_multiple_of(4)
                    || linked.section_type != ElfSectionType::Symtab
                {
                    return Err(Error::Unsupported("ELF section group metadata"));
                }
            }
            _ => return Err(Error::Unsupported("ELF section type projection")),
        }
    }
    for symbol in file.symbols.iter().filter(|symbol| symbol.index != 0) {
        utf8_name(symbol.name.as_deref())?;
        if symbol.symbol_type.raw() == ElfSymbolType::File.raw()
            && (symbol.bind != ElfSymbolBind::Local
                || symbol.section_index != ElfSectionIndex::Abs.raw()
                || symbol.value != 0
                || symbol.size != 0
                || symbol.visibility != ElfSymbolVisibility::Default)
        {
            return Err(Error::Malformed("ELF file symbol metadata"));
        }
        let sparc_register = arch == Architecture::Sparc64
            && symbol.symbol_type.raw() == 13
            && symbol.bind == ElfSymbolBind::Global
            && symbol.section_index == ElfSectionIndex::Undef.raw()
            && symbol.size == 0
            && symbol.visibility == ElfSymbolVisibility::Default
            && matches!(symbol.value, 2 | 3 | 6 | 7);
        let parisc_millicode = matches!(arch, Architecture::PaRisc | Architecture::PaRisc64)
            && symbol.symbol_type.raw() == 13
            && matches!(
                symbol.bind,
                ElfSymbolBind::Local | ElfSymbolBind::Global | ElfSymbolBind::Weak
            )
            && (symbol.section_index == ElfSectionIndex::Undef.raw()
                || find_section_header(&file.section_headers, symbol.section_index).is_some_and(
                    |section| {
                        section.section_type == ElfSectionType::Progbits
                            && section.flags.contains(ElfSectionFlags::SHF_EXECINSTR)
                    },
                ));
        let ppc64_local_entry = arch == Architecture::PowerPc64
            && symbol.symbol_type == ElfSymbolType::Function
            && symbol.other & !0xe3 == 0
            && find_section_header(&file.section_headers, symbol.section_index).is_some_and(
                |section| {
                    section.section_type == ElfSectionType::Progbits
                        && section.flags.contains(ElfSectionFlags::SHF_EXECINSTR)
                },
            );
        if !matches!(symbol.bind.raw(), 0..=2 | 10)
            || !(matches!(symbol.symbol_type.raw(), 0..=6 | 10)
                || sparc_register
                || parisc_millicode)
            || (symbol.other & !0x3 != 0 && !ppc64_local_entry)
            || matches!(symbol.visibility, ElfSymbolVisibility::Other(_))
        {
            return Err(Error::Unsupported("ELF symbol metadata projection"));
        }
    }
    Ok(())
}

fn validate_projection_lookup_order(file: &ElfFile<'_>) -> Result<()> {
    if file
        .section_headers
        .first()
        .is_some_and(|header| header.index != 0)
        || file.section_headers.windows(2).any(|pair| {
            matches!(pair, [previous, next] if previous.index.checked_add(1) != Some(next.index))
        })
    {
        return Err(Error::Malformed("ELF section header index order"));
    }
    if file.sections.len() != file.section_headers.len()
        || file
            .sections
            .iter()
            .zip(&file.section_headers)
            .any(|(section, header)| section.header_index != header.index)
    {
        return Err(Error::Malformed("ELF section data index order"));
    }
    if file.symbols.windows(2).any(|pair| {
        matches!(pair, [previous, next]
            if (previous.table_section, previous.index) >= (next.table_section, next.index))
    }) {
        return Err(Error::Malformed("ELF symbol table index order"));
    }
    Ok(())
}

fn validate_program_section_projection_work(file: &ElfFile<'_>) -> Result<()> {
    let programs = u64::try_from(file.program_headers.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF program header count"))?;
    let sections = u64::try_from(file.section_headers.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF section header count"))?;
    let pairs = programs
        .checked_mul(sections)
        .ok_or(Error::ValueOutOfRange("ELF projection work"))?;
    if pairs > MAX_PROGRAM_SECTION_PROJECTION_PAIRS {
        return Err(Error::ValueOutOfRange("ELF projection work limit"));
    }
    Ok(())
}

fn gnu_property_note_sections(file: &ElfFile<'_>) -> Result<Vec<u32>> {
    let count = file
        .notes
        .iter()
        .filter(|note| {
            note.note_type == ElfNoteType::GnuPropertyType0
                && note.name == b"GNU\0"
                && matches!(note.source, ElfNoteSource::Section(_))
        })
        .count();
    let mut sections = Vec::new();
    sections
        .try_reserve_exact(count)
        .ok()
        .ok_or(Error::ValueOutOfRange("GNU property note section count"))?;
    for note in &file.notes {
        if note.note_type == ElfNoteType::GnuPropertyType0
            && note.name == b"GNU\0"
            && let ElfNoteSource::Section(index) = note.source
        {
            sections.push(index);
        }
    }
    sections.sort_unstable();
    sections.dedup();
    Ok(sections)
}

/// Mirrors the writer's GNU-ABI selection from native ELF facts.
fn file_uses_gnu_abi(file: &ElfFile<'_>) -> bool {
    file.symbols.iter().any(|symbol| {
        symbol.bind == ElfSymbolBind::GnuUnique || symbol.symbol_type == ElfSymbolType::GnuIfunc
    }) || file.section_headers.iter().any(|section| {
        section.flags.contains(ElfSectionFlags::SHF_GNU_RETAIN)
            && section.section_type != ElfSectionType::MipsOptions
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "derivable note overlays validate file and virtual coverage, padding, flags, and property identity together"
)]
fn validate_derivable_note_segment(
    file: &ElfFile<'_>,
    program: &ElfProgramHeader,
    gnu_property: bool,
    gnu_property_sections: &[u32],
) -> Result<()> {
    if file.header.file_type == ElfType::Relocatable {
        return Err(Error::Malformed(
            "relocatable ELF contains a note program header",
        ));
    }
    if program.file_size == 0 || program.file_size != program.memory_size {
        return Err(Error::Unsupported("ELF note program header size"));
    }
    if program.align == 0 || !program.align.is_power_of_two() {
        return Err(Error::Malformed(
            "ELF note program alignment is not a power of two",
        ));
    }
    if program.offset % program.align != program.virtual_address % program.align {
        return Err(Error::Malformed(
            "incongruent ELF note address and file offset",
        ));
    }
    let file_end = program
        .offset
        .checked_add(program.file_size)
        .ok_or(Error::ValueOutOfRange("ELF note file end"))?;
    let memory_end = program
        .virtual_address
        .checked_add(program.memory_size)
        .ok_or(Error::ValueOutOfRange("ELF note virtual end"))?;
    let bytes = read_range(file.bytes.as_ref(), program.offset, program.file_size)?;
    let mut members = Vec::new();
    let mut expected_flags = ElfSegmentFlags::empty();
    let mut expected_align = 1_u64;
    for section in &file.section_headers {
        if section.size == 0 {
            continue;
        }
        let section_file_end = if section.section_type == ElfSectionType::Nobits {
            section.offset
        } else {
            section
                .offset
                .checked_add(section.size)
                .ok_or(Error::ValueOutOfRange("ELF note member file end"))?
        };
        let section_memory_end = section
            .address
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("ELF note member virtual end"))?;
        let file_overlap = section.section_type != ElfSectionType::Nobits
            && section.offset < file_end
            && program.offset < section_file_end;
        let memory_overlap = section.address < memory_end
            && program.virtual_address < section_memory_end
            && section.flags.contains(ElfSectionFlags::SHF_ALLOC);
        if !file_overlap && !memory_overlap {
            continue;
        }
        #[expect(
            clippy::suspicious_operation_groupings,
            reason = "section.address corresponds to program.virtual_address"
        )]
        let eligible = section.section_type == ElfSectionType::Note
            && section.flags.contains(ElfSectionFlags::SHF_ALLOC)
            && section.offset >= program.offset
            && section_file_end <= file_end
            && section.address >= program.virtual_address
            && section_memory_end <= memory_end
            && section.offset - program.offset == section.address - program.virtual_address;
        if !eligible {
            return Err(Error::Malformed(
                "ELF note program header aliases an unrelated section",
            ));
        }
        if gnu_property && gnu_property_sections.binary_search(&section.index).is_err() {
            return Err(Error::Unsupported(
                "PT_GNU_PROPERTY contains a non-property note section",
            ));
        }
        expected_flags |= ElfSegmentFlags::PF_R;
        if section.flags.contains(ElfSectionFlags::SHF_WRITE) {
            expected_flags |= ElfSegmentFlags::PF_W;
        }
        if section.flags.contains(ElfSectionFlags::SHF_EXECINSTR) {
            expected_flags |= ElfSegmentFlags::PF_X;
        }
        expected_align = expected_align.max(section.address_align.max(1));
        members.push(section);
    }
    if members.is_empty() {
        return Err(Error::Unsupported(
            "ELF note program header has no projected section",
        ));
    }
    members.sort_unstable_by_key(|section| section.offset);
    let mut cursor = program.offset;
    for section in members {
        if section.offset < cursor {
            return Err(Error::Malformed("overlapping ELF note sections"));
        }
        // `read_range` has already materialized the complete program range, so both relative
        // offsets are necessarily representable by the host `usize`.
        let gap_start = usize::try_from(cursor - program.offset).unwrap_or(bytes.len());
        let gap_end = usize::try_from(section.offset - program.offset).unwrap_or(bytes.len());
        if bytes
            .get(gap_start..gap_end)
            .ok_or(Error::Malformed("ELF note program padding"))?
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(Error::Unsupported(
                "ELF note program header contains nonzero unmodeled bytes",
            ));
        }
        cursor = section
            .offset
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("ELF note member file end"))?;
    }
    if cursor != file_end || program.flags != expected_flags || program.align != expected_align {
        return Err(Error::Unsupported("ELF note program header metadata"));
    }
    Ok(())
}

fn validate_projected_dynamic_section(
    file: &ElfFile<'_>,
    section: &ElfSectionHeader,
) -> Result<()> {
    #[derive(Clone, Copy)]
    enum DynamicSectionKind {
        Strtab,
        Hash,
        Dynamic,
        Dynsym,
        GnuHash,
    }

    if !matches!(
        file.header.file_type,
        ElfType::Executable | ElfType::Dynamic
    ) {
        return Err(Error::Unsupported(
            "ELF dynamic metadata requires a linked image",
        ));
    }
    let expected_flags = if section.section_type == ElfSectionType::Dynamic {
        ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE
    } else {
        ElfSectionFlags::SHF_ALLOC
    };
    if section.flags != expected_flags
        || section.address_align == 0
        || !section.address_align.is_power_of_two()
        || !section.address.is_multiple_of(section.address_align)
    {
        return Err(Error::Unsupported(
            "ELF dynamic metadata section flags/alignment",
        ));
    }
    let linked = (section.link != 0)
        .then(|| find_section_header(&file.section_headers, section.link))
        .flatten();
    let kind = match section.section_type {
        ElfSectionType::Strtab => DynamicSectionKind::Strtab,
        ElfSectionType::Hash => DynamicSectionKind::Hash,
        ElfSectionType::Dynamic => DynamicSectionKind::Dynamic,
        ElfSectionType::Dynsym => DynamicSectionKind::Dynsym,
        ElfSectionType::GnuHash => DynamicSectionKind::GnuHash,
        _ => return Err(Error::Malformed("dynamic metadata section type")),
    };
    let expected_entry_size = match kind {
        DynamicSectionKind::Strtab | DynamicSectionKind::GnuHash => 0,
        DynamicSectionKind::Hash => 4,
        DynamicSectionKind::Dynamic => match file.ident.class {
            PtrWidth::W8 | PtrWidth::W16 | PtrWidth::W32 => 8,
            PtrWidth::W64 => 16,
        },
        DynamicSectionKind::Dynsym => native_sym_size(file.ident.class),
    };
    if section.entry_size != expected_entry_size {
        return Err(Error::Unsupported(
            "ELF dynamic metadata section entry size",
        ));
    }
    match kind {
        DynamicSectionKind::Strtab => {
            if section.link != 0 || section.info != 0 {
                return Err(Error::Unsupported("ELF dynamic string-table metadata"));
            }
        }
        DynamicSectionKind::Hash | DynamicSectionKind::GnuHash => {
            if linked.is_none_or(|linked| {
                linked.section_type != ElfSectionType::Dynsym
                    || !linked.flags.contains(ElfSectionFlags::SHF_ALLOC)
            }) || section.info != 0
            {
                return Err(Error::Unsupported("ELF dynamic hash-table metadata"));
            }
            if matches!(kind, DynamicSectionKind::Hash)
                && (section.size < 8 || !section.size.is_multiple_of(4))
            {
                return Err(Error::Malformed("ELF hash-table size"));
            }
        }
        DynamicSectionKind::Dynamic => {
            if linked.is_none_or(|linked| {
                linked.section_type != ElfSectionType::Strtab
                    || !linked.flags.contains(ElfSectionFlags::SHF_ALLOC)
            }) || section.info != 0
                || !section.size.is_multiple_of(expected_entry_size)
            {
                return Err(Error::Unsupported("ELF dynamic-table metadata"));
            }
        }
        DynamicSectionKind::Dynsym => {
            let count = section.size / expected_entry_size;
            if linked.is_none_or(|linked| {
                linked.section_type != ElfSectionType::Strtab
                    || !linked.flags.contains(ElfSectionFlags::SHF_ALLOC)
            }) || section.info == 0
                || u64::from(section.info) > count
                || !section.size.is_multiple_of(expected_entry_size)
            {
                return Err(Error::Unsupported("ELF dynamic symbol-table metadata"));
            }
        }
    }
    Ok(())
}

fn validate_derivable_dynamic_segment(
    file: &ElfFile<'_>,
    program: &ElfProgramHeader,
) -> Result<()> {
    let mut members = file.section_headers.iter().filter(|section| {
        #[expect(
            clippy::suspicious_operation_groupings,
            reason = "section.address corresponds to program.virtual_address"
        )]
        let matches_header = section.section_type == ElfSectionType::Dynamic
            && section.flags.contains(ElfSectionFlags::SHF_ALLOC)
            && section.address == program.virtual_address
            && section.offset == program.offset;
        matches_header
    });
    let section = members
        .next()
        .ok_or(Error::Unsupported("PT_DYNAMIC has no matching section"))?;
    if members.next().is_some()
        || program.file_size != section.size
        || program.memory_size != section.size
        || program.flags.raw() != (ElfSegmentFlags::PF_R | ElfSegmentFlags::PF_W).raw()
        || program.align != section.address_align.max(1)
    {
        return Err(Error::Unsupported("PT_DYNAMIC section projection"));
    }
    Ok(())
}

fn validate_derivable_relro_segment(file: &ElfFile<'_>, program: &ElfProgramHeader) -> Result<()> {
    if program.file_size == 0
        || program.file_size != program.memory_size
        || program.flags != ElfSegmentFlags::PF_R
        || program.align != 1
    {
        return Err(Error::Unsupported("PT_GNU_RELRO metadata"));
    }
    let file_end = program
        .offset
        .checked_add(program.file_size)
        .ok_or(Error::ValueOutOfRange("PT_GNU_RELRO file end"))?;
    let memory_end = program
        .virtual_address
        .checked_add(program.memory_size)
        .ok_or(Error::ValueOutOfRange("PT_GNU_RELRO memory end"))?;
    let mut members = file
        .section_headers
        .iter()
        .filter(|section| {
            section.flags.contains(ElfSectionFlags::SHF_ALLOC)
                && section.section_type != ElfSectionType::Nobits
                && section.size != 0
                && section.offset >= program.offset
                && section
                    .offset
                    .checked_add(section.size)
                    .is_some_and(|end| end <= file_end)
                && section.address >= program.virtual_address
                && section
                    .address
                    .checked_add(section.size)
                    .is_some_and(|end| end <= memory_end)
        })
        .collect::<Vec<_>>();
    members.sort_unstable_by_key(|section| section.address);
    let Some(first) = members.first() else {
        return Err(Error::Unsupported("PT_GNU_RELRO has no projected section"));
    };
    #[expect(
        clippy::suspicious_operation_groupings,
        reason = "section.address corresponds to program.virtual_address"
    )]
    if first.address != program.virtual_address || first.offset != program.offset {
        return Err(Error::Unsupported("PT_GNU_RELRO leading bytes"));
    }
    let mut address_cursor = program.virtual_address;
    let mut file_cursor = program.offset;
    for section in members {
        if !should_project_section(section)
            || section.address != address_cursor
            || section.offset != file_cursor
        {
            return Err(Error::Unsupported("PT_GNU_RELRO section coverage"));
        }
        address_cursor = address_cursor
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("PT_GNU_RELRO section end"))?;
        file_cursor = file_cursor
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("PT_GNU_RELRO file section end"))?;
    }
    if address_cursor != memory_end {
        return Err(Error::Unsupported("PT_GNU_RELRO trailing bytes"));
    }
    Ok(())
}

const fn valid_projected_section_attributes(
    merge: bool,
    strings: bool,
    entry_size: u64,
    array: bool,
) -> bool {
    (!strings || merge) && (!merge || entry_size != 0) && (merge || entry_size == 0 || array)
}

fn validate_executable_entry(file: &ElfFile<'_>) -> Result<()> {
    if file.header.file_type != ElfType::Executable || file.header.entry == 0 {
        return Ok(());
    }
    let entry = file.header.entry;
    let mut in_executable_section = false;
    for section in &file.section_headers {
        let end = section
            .address
            .checked_add(section.size)
            .ok_or(Error::ValueOutOfRange("executable section end"))?;
        if section.section_type == ElfSectionType::Progbits
            && section.flags.contains(ElfSectionFlags::SHF_ALLOC)
            && section.flags.contains(ElfSectionFlags::SHF_EXECINSTR)
            && entry >= section.address
            && entry < end
        {
            in_executable_section = true;
            break;
        }
    }
    if !in_executable_section {
        return Err(Error::Malformed(
            "ELF entry point lies outside executable sections",
        ));
    }
    for segment in &file.program_headers {
        let end = segment
            .virtual_address
            .checked_add(segment.memory_size)
            .ok_or(Error::ValueOutOfRange("executable segment end"))?;
        if segment.segment_type == ElfSegmentType::Load
            && segment.flags.contains(ElfSegmentFlags::PF_X)
            && entry >= segment.virtual_address
            && entry < end
        {
            return Ok(());
        }
    }
    Err(Error::Malformed(
        "ELF entry point lies outside executable load segments",
    ))
}

fn utf8_name(name: Option<&[u8]>) -> Result<&str> {
    let bytes = name.ok_or(Error::Malformed("missing ELF name"))?;
    core::str::from_utf8(bytes)
        .ok()
        .ok_or(Error::Malformed("ELF name is not UTF-8"))
}

fn section_data_ref<'a>(file: &'a ElfFile<'_>, header_index: u32) -> Result<&'a [u8]> {
    usize::try_from(header_index)
        .ok()
        .and_then(|index| file.sections.get(index))
        .filter(|section| section.header_index == header_index)
        .map(|section| section.data.as_slice())
        .ok_or(Error::Malformed("section data"))
}

fn section_data(file: &ElfFile, header_index: u32) -> Result<Vec<u8>> {
    Ok(section_data_ref(file, header_index)?.to_vec())
}

fn classify_projected_section(name: &str, header: &ElfSectionHeader) -> SectionKind {
    if header.section_type == ElfSectionType::Nobits {
        return SectionKind::Bss;
    }
    if header.flags.contains(ElfSectionFlags::SHF_EXECINSTR) {
        return SectionKind::Text;
    }
    if header.flags.contains(ElfSectionFlags::SHF_ALLOC)
        && header.flags.contains(ElfSectionFlags::SHF_WRITE)
    {
        return SectionKind::Data;
    }
    if header.flags.contains(ElfSectionFlags::SHF_ALLOC) {
        return SectionKind::ReadOnlyData;
    }
    if name.starts_with(".debug") {
        return SectionKind::Debug;
    }
    SectionKind::Other
}

fn project_section_flags(flags: ElfSectionFlags) -> SectionFlags {
    SectionFlags {
        read: flags.contains(ElfSectionFlags::SHF_ALLOC),
        write: flags.contains(ElfSectionFlags::SHF_WRITE),
        execute: flags.contains(ElfSectionFlags::SHF_EXECINSTR),
        tls: flags.contains(ElfSectionFlags::SHF_TLS),
    }
}

pub(crate) const fn processor_section_flags_mask(arch: Architecture) -> u64 {
    match arch {
        Architecture::Alpha | Architecture::Hexagon | Architecture::PowerPc => 0x1000_0000,
        Architecture::Arm => {
            ElfSectionFlags::SHF_ARM_COMDEF.raw()
                | ElfSectionFlags::SHF_ARM_ENTRYSECT.raw()
                | ElfSectionFlags::SHF_ARM_PURECODE.raw()
        }
        Architecture::Ia64 => 0x3000_0000,
        Architecture::Mips | Architecture::Mips64 => 0xff00_0000,
        Architecture::PaRisc | Architecture::PaRisc64 => 0xe000_0000,
        _ => 0,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "PT_TLS projection validates address, file, ownership, alignment, and permission invariants together"
)]
fn add_projected_tls_template(
    module: &mut ObjectModule,
    file: &ElfFile,
    section_ids: &[(u32, SectionId)],
) -> Result<()> {
    let mut headers = file
        .program_headers
        .iter()
        .filter(|header| header.segment_type == ElfSegmentType::Tls);
    let Some(header) = headers.next() else {
        let has_tls_sections = file
            .section_headers
            .iter()
            .any(|section| section.flags.contains(ElfSectionFlags::SHF_TLS));
        if has_tls_sections && file.header.file_type != ElfType::Relocatable {
            return Err(Error::Malformed("TLS section has no PT_TLS header"));
        }
        return Ok(());
    };
    if file.header.file_type == ElfType::Relocatable {
        return Err(Error::Malformed("relocatable ELF contains PT_TLS"));
    }
    if headers.next().is_some() {
        return Err(Error::Malformed("multiple PT_TLS program headers"));
    }
    if header.file_size > header.memory_size {
        return Err(Error::Malformed("PT_TLS file size exceeds memory size"));
    }
    if header.align == 0 || !header.align.is_power_of_two() {
        return Err(Error::Malformed("PT_TLS alignment is not a power of two"));
    }
    if header.align > 1 && header.offset % header.align != header.virtual_address % header.align {
        return Err(Error::Malformed(
            "incongruent PT_TLS address and file offset",
        ));
    }
    let end = header
        .virtual_address
        .checked_add(header.memory_size)
        .ok_or(Error::ValueOutOfRange("PT_TLS end"))?;
    let file_end = header
        .offset
        .checked_add(header.file_size)
        .ok_or(Error::ValueOutOfRange("PT_TLS file end"))?;
    let file_len = u64::try_from(file.bytes.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF file length"))?;
    if file_end > file_len {
        return Err(Error::Malformed("PT_TLS file range exceeds input"));
    }
    module.set_tls_template(TlsTemplate {
        address: header.virtual_address,
        file_size: header.file_size,
        memory_size: header.memory_size,
        align: header.align,
    });
    let mut projected_tls_sections = 0_u32;
    let mut derived_file_size = 0_u64;
    let mut expected_flags = ElfSegmentFlags::PF_R;
    for (header_index, id) in section_ids {
        let Some(section_header) = file
            .section_headers
            .iter()
            .find(|candidate| candidate.index == *header_index)
        else {
            continue;
        };
        let section_end = section_header
            .address
            .checked_add(section_header.size)
            .ok_or(Error::ValueOutOfRange("TLS section end"))?;
        if !section_header.flags.contains(ElfSectionFlags::SHF_TLS) {
            continue;
        }
        #[expect(
            clippy::suspicious_operation_groupings,
            reason = "section_header.address corresponds to header.virtual_address"
        )]
        if section_header.address >= header.virtual_address && section_end <= end {
            if section_header.address_align.max(1) > header.align {
                return Err(Error::Malformed("TLS section alignment exceeds PT_TLS"));
            }
            let delta = section_header
                .address
                .checked_sub(header.virtual_address)
                .ok_or(Error::Malformed("TLS section precedes PT_TLS"))?;
            let expected_offset = header
                .offset
                .checked_add(delta)
                .ok_or(Error::ValueOutOfRange("PT_TLS section file offset"))?;
            if section_header.offset != expected_offset {
                return Err(Error::Malformed(
                    "PT_TLS section address/file mapping is incongruent",
                ));
            }
            if section_header.section_type == ElfSectionType::Nobits {
                if section_header.size != 0 && delta < header.file_size {
                    return Err(Error::Malformed(
                        "PT_TLS file image overlaps a NOBITS section",
                    ));
                }
            } else {
                let section_file_end = section_header
                    .offset
                    .checked_add(section_header.size)
                    .ok_or(Error::ValueOutOfRange("TLS section file end"))?;
                if section_file_end > file_end {
                    return Err(Error::Malformed("TLS section exceeds PT_TLS file range"));
                }
                derived_file_size = derived_file_size.max(
                    delta
                        .checked_add(section_header.size)
                        .ok_or(Error::ValueOutOfRange("PT_TLS section file end"))?,
                );
            }
            if section_header.flags.contains(ElfSectionFlags::SHF_WRITE) {
                expected_flags |= ElfSegmentFlags::PF_W;
            }
            if section_header
                .flags
                .contains(ElfSectionFlags::SHF_EXECINSTR)
            {
                expected_flags |= ElfSegmentFlags::PF_X;
            }
            module.section_mut(*id).flags.tls = true;
            projected_tls_sections = projected_tls_sections.saturating_add(1);
        } else {
            return Err(Error::Malformed("TLS section lies outside PT_TLS"));
        }
    }
    if derived_file_size != header.file_size {
        return Err(Error::Unsupported(
            "PT_TLS file bytes outside projected sections",
        ));
    }
    if projected_tls_sections == 0 && header.offset != header.virtual_address % header.align {
        return Err(Error::Unsupported("empty PT_TLS file offset"));
    }
    if header.flags != expected_flags {
        return Err(Error::Unsupported("PT_TLS permission projection"));
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "PT_LOAD projection validates address, file, ownership, and permission invariants together"
)]
fn add_projected_segments(
    module: &mut ObjectModule,
    file: &ElfFile,
    section_ids: &[(u32, SectionId)],
) -> Result<()> {
    let file_len = u64::try_from(file.bytes.len())
        .ok()
        .ok_or(Error::ValueOutOfRange("ELF file length"))?;
    let mut memberships = vec![0_u32; section_ids.len()];
    let mut load_ranges = Vec::new();
    let mut projected_segments = Vec::new();
    let header_prefix = file
        .header
        .program_header_offset
        .checked_add(
            u64::from(file.header.program_header_entry_size)
                .checked_mul(u64::from(file.header.program_header_count))
                .ok_or(Error::ValueOutOfRange("ELF program header table size"))?,
        )
        .ok_or(Error::ValueOutOfRange("ELF program header table end"))?;
    for phdr in file
        .program_headers
        .iter()
        .filter(|phdr| phdr.segment_type == ElfSegmentType::Load)
    {
        if phdr.file_size > phdr.memory_size {
            return Err(Error::Malformed("segment file size exceeds memory size"));
        }
        if phdr.align > 1 && phdr.offset % phdr.align != phdr.virtual_address % phdr.align {
            return Err(Error::Malformed(
                "incongruent PT_LOAD address and file offset",
            ));
        }
        let file_end = phdr
            .offset
            .checked_add(phdr.file_size)
            .ok_or(Error::ValueOutOfRange("PT_LOAD file end"))?;
        if file_end > file_len {
            return Err(Error::Malformed("PT_LOAD file range exceeds input"));
        }
        let end = phdr
            .virtual_address
            .checked_add(phdr.memory_size)
            .ok_or(Error::ValueOutOfRange("segment end"))?;
        if phdr.memory_size != 0 {
            load_ranges.push((phdr.virtual_address, end));
        }
        let mut sections = Vec::new();
        let mut member_indices = Vec::new();
        let mut derived_file_size = 0_u64;
        let mut has_file_backed_member = false;
        for (position, (shndx, id)) in section_ids.iter().enumerate() {
            let Some(header) = find_section_header(&file.section_headers, *shndx) else {
                continue;
            };
            let section_end = header
                .address
                .checked_add(header.size)
                .ok_or(Error::ValueOutOfRange("section end"))?;
            #[expect(
                clippy::suspicious_operation_groupings,
                reason = "header.address corresponds to phdr.virtual_address"
            )]
            if header.address >= phdr.virtual_address
                && section_end <= end
                && header.flags.contains(ElfSectionFlags::SHF_ALLOC)
            {
                let membership = memberships
                    .get_mut(position)
                    .ok_or(Error::Malformed("PT_LOAD section membership"))?;
                *membership = membership
                    .checked_add(1)
                    .ok_or(Error::ValueOutOfRange("PT_LOAD section membership"))?;
                if !phdr.flags.contains(ElfSegmentFlags::PF_R)
                    || (header.flags.contains(ElfSectionFlags::SHF_WRITE)
                        && !phdr.flags.contains(ElfSegmentFlags::PF_W))
                    || (header.flags.contains(ElfSectionFlags::SHF_EXECINSTR)
                        && !phdr.flags.contains(ElfSegmentFlags::PF_X))
                {
                    return Err(Error::Malformed(
                        "PT_LOAD permissions omit section permissions",
                    ));
                }
                let delta = header
                    .address
                    .checked_sub(phdr.virtual_address)
                    .ok_or(Error::Malformed("section address before PT_LOAD"))?;
                if header.section_type == ElfSectionType::Nobits {
                    if header.size != 0 && delta < phdr.file_size {
                        return Err(Error::Malformed(
                            "PT_LOAD file image overlaps a NOBITS section",
                        ));
                    }
                } else {
                    has_file_backed_member = true;
                    let expected_offset = phdr
                        .offset
                        .checked_add(delta)
                        .ok_or(Error::ValueOutOfRange("PT_LOAD section file offset"))?;
                    if header.offset != expected_offset {
                        return Err(Error::Malformed(
                            "PT_LOAD section address/file mapping is incongruent",
                        ));
                    }
                    let section_file_end = header
                        .offset
                        .checked_add(header.size)
                        .ok_or(Error::ValueOutOfRange("section file end"))?;
                    if section_file_end > file_end {
                        return Err(Error::Malformed("section exceeds PT_LOAD file range"));
                    }
                    derived_file_size = derived_file_size.max(
                        delta
                            .checked_add(header.size)
                            .ok_or(Error::ValueOutOfRange("PT_LOAD section file end"))?,
                    );
                }
                sections.push(*id);
                member_indices.push(*shndx);
            }
        }
        let derivable_header_only = sections.is_empty()
            && phdr.offset == 0
            && phdr
                .virtual_address
                .is_multiple_of(crate::consts::PAGE_SIZE)
            && phdr.file_size == header_prefix
            && phdr.memory_size == header_prefix
            && phdr.flags == ElfSegmentFlags::PF_R;
        if derived_file_size != phdr.file_size && !derivable_header_only {
            return Err(Error::Unsupported(
                "PT_LOAD file bytes outside projected sections",
            ));
        }
        if !has_file_backed_member && phdr.offset != phdr.virtual_address % crate::consts::PAGE_SIZE
        {
            return Err(Error::Unsupported("PT_LOAD zero-fill file offset"));
        }
        for header in &file.section_headers {
            if header.size == 0
                || header.section_type == ElfSectionType::Nobits
                || member_indices.binary_search(&header.index).is_ok()
            {
                continue;
            }
            let section_file_end = header
                .offset
                .checked_add(header.size)
                .ok_or(Error::ValueOutOfRange("section file end"))?;
            if header.offset < file_end && phdr.offset < section_file_end {
                return Err(Error::Malformed(
                    "PT_LOAD file image aliases an unrelated section",
                ));
            }
        }
        validate_projected_load_file_gaps(file, phdr, &member_indices, header_prefix)?;
        let name = module.intern("PT_LOAD")?;
        projected_segments.push((
            phdr.index,
            Segment {
                name,
                address: phdr.virtual_address,
                vm_size: phdr.memory_size,
                flags: SectionFlags {
                    read: phdr.flags.contains(ElfSegmentFlags::PF_R),
                    write: phdr.flags.contains(ElfSegmentFlags::PF_W),
                    execute: phdr.flags.contains(ElfSegmentFlags::PF_X),
                    tls: false,
                },
                sections,
            },
        ));
    }
    for ((shndx, _), count) in section_ids.iter().zip(memberships) {
        let header = find_section_header(&file.section_headers, *shndx)
            .ok_or(Error::Malformed("projected section header"))?;
        if file.header.file_type != ElfType::Relocatable
            && header.flags.contains(ElfSectionFlags::SHF_ALLOC)
            && count != 1
        {
            return Err(Error::Malformed(
                "allocated section must belong to exactly one PT_LOAD",
            ));
        }
    }
    load_ranges.sort_unstable_by_key(|range| range.0);
    if load_ranges
        .windows(2)
        .any(|pair| matches!(pair, [previous, next] if next.0 < previous.1))
    {
        return Err(Error::Malformed("PT_LOAD virtual ranges overlap"));
    }
    for (phdr, name) in file.program_headers.iter().filter_map(|phdr| {
        let name = match phdr.segment_type {
            ElfSegmentType::Dynamic => "PT_DYNAMIC",
            ElfSegmentType::Note => "PT_NOTE",
            ElfSegmentType::GnuProperty => "PT_GNU_PROPERTY",
            ElfSegmentType::GnuRelro => "PT_GNU_RELRO",
            _ => return None,
        };
        Some((phdr, name))
    }) {
        let sections = projected_overlay_sections(file, section_ids, phdr)?;
        let name = module.intern(name)?;
        projected_segments.push((
            phdr.index,
            Segment {
                name,
                address: phdr.virtual_address,
                vm_size: phdr.memory_size,
                flags: SectionFlags {
                    read: phdr.flags.contains(ElfSegmentFlags::PF_R),
                    write: phdr.flags.contains(ElfSegmentFlags::PF_W),
                    execute: phdr.flags.contains(ElfSegmentFlags::PF_X),
                    tls: false,
                },
                sections,
            },
        ));
    }
    projected_segments.sort_unstable_by_key(|(index, _)| *index);
    for (_, segment) in projected_segments {
        module.add_segment(segment);
    }
    Ok(())
}

/// Rejects loader-visible file bytes that have no representation in the projected model.
///
/// The ELF header and complete program-header table are regenerated by the writer when a load
/// starts at file offset zero. Every other byte in the load must either belong to a projected,
/// file-backed section or be canonical zero padding.
fn validate_projected_load_file_gaps(
    file: &ElfFile<'_>,
    phdr: &ElfProgramHeader,
    member_indices: &[u32],
    header_prefix: u64,
) -> Result<()> {
    let file_end = phdr
        .offset
        .checked_add(phdr.file_size)
        .ok_or(Error::ValueOutOfRange("PT_LOAD file end"))?;
    let mut modeled = Vec::new();
    modeled
        .try_reserve_exact(member_indices.len().saturating_add(1))
        .ok()
        .ok_or(Error::ValueOutOfRange("PT_LOAD modeled file ranges"))?;
    if phdr.offset == 0 && header_prefix <= file_end {
        modeled.push((0, header_prefix));
    }
    for index in member_indices {
        let header = find_section_header(&file.section_headers, *index)
            .ok_or(Error::Malformed("PT_LOAD member section"))?;
        if header.section_type == ElfSectionType::Nobits || header.size == 0 {
            continue;
        }
        let end = header
            .offset
            .checked_add(header.size)
            .ok_or(Error::ValueOutOfRange("PT_LOAD member file end"))?;
        modeled.push((header.offset, end));
    }
    modeled.sort_unstable_by_key(|range| range.0);

    let mut cursor = phdr.offset;
    for (start, end) in modeled {
        if end <= phdr.offset || start >= file_end {
            continue;
        }
        let start = start.max(phdr.offset);
        let end = end.min(file_end);
        if start > cursor {
            require_zero_load_gap(file, cursor, start)?;
        }
        cursor = cursor.max(end);
    }
    if cursor < file_end {
        require_zero_load_gap(file, cursor, file_end)?;
    }
    Ok(())
}

fn require_zero_load_gap(file: &ElfFile<'_>, start: u64, end: u64) -> Result<()> {
    let size = end
        .checked_sub(start)
        .ok_or(Error::ValueOutOfRange("PT_LOAD file gap"))?;
    if read_range(file.bytes.as_ref(), start, size)?
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(Error::Unsupported(
            "nonzero PT_LOAD bytes outside projected sections",
        ));
    }
    Ok(())
}

fn projected_overlay_sections(
    file: &ElfFile<'_>,
    section_ids: &[(u32, SectionId)],
    phdr: &ElfProgramHeader,
) -> Result<Vec<SectionId>> {
    let file_end = phdr
        .offset
        .checked_add(phdr.file_size)
        .ok_or(Error::ValueOutOfRange("ELF overlay file end"))?;
    let memory_end = phdr
        .virtual_address
        .checked_add(phdr.memory_size)
        .ok_or(Error::ValueOutOfRange("ELF overlay memory end"))?;
    let mut members = Vec::new();
    for (raw, id) in section_ids {
        let header = find_section_header(&file.section_headers, *raw)
            .ok_or(Error::Malformed("projected ELF overlay section"))?;
        if header.size == 0 || !header.flags.contains(ElfSectionFlags::SHF_ALLOC) {
            continue;
        }
        let section_memory_end = header
            .address
            .checked_add(header.size)
            .ok_or(Error::ValueOutOfRange("ELF overlay section end"))?;
        let section_file_end = header
            .offset
            .checked_add(header.size)
            .ok_or(Error::ValueOutOfRange("ELF overlay section file end"))?;
        #[expect(
            clippy::suspicious_operation_groupings,
            reason = "header.address corresponds to phdr.virtual_address"
        )]
        if header.address >= phdr.virtual_address
            && section_memory_end <= memory_end
            && header.section_type != ElfSectionType::Nobits
            && header.offset >= phdr.offset
            && section_file_end <= file_end
        {
            members.push((header.address, *id));
        }
    }
    members.sort_unstable_by_key(|(address, _)| *address);
    if members.is_empty() {
        return Err(Error::Unsupported("ELF overlay has no projected section"));
    }
    Ok(members.into_iter().map(|(_, id)| id).collect())
}

fn add_projected_symbols(
    module: &mut ObjectModule,
    file: &ElfFile,
    section_ids: &[(u32, SectionId)],
) -> Result<Vec<(u32, u32, SymbolId)>> {
    let mut ids = Vec::new();
    let arch = module.target().arch;
    for symbol in file.symbols.iter().filter(|symbol| {
        symbol.index != 0
            && find_section_header(&file.section_headers, symbol.table_section)
                .is_some_and(|table| table.section_type == ElfSectionType::Symtab)
    }) {
        let name = utf8_name(symbol.name.as_deref())?;
        let (undefined, common, section) = match symbol.section_index {
            index if index == ElfSectionIndex::Undef.raw() => (true, false, None),
            index if index == ElfSectionIndex::Abs.raw() => (false, false, None),
            index if index == ElfSectionIndex::Common.raw() => (false, true, None),
            index if index >= ElfSectionIndex::Loreserve.raw() => {
                return Err(Error::Unsupported(
                    "unsupported ELF special symbol section index",
                ));
            }
            index => {
                let section = find_projected_section(section_ids, index)
                    .ok_or(Error::Malformed("symbol references missing section"))?;
                (false, false, Some(section))
            }
        };
        let raw_type = symbol.symbol_type.raw();
        let processor_type = raw_type == 13
            && matches!(
                arch,
                Architecture::Sparc64 | Architecture::PaRisc | Architecture::PaRisc64
            );
        let kind =
            if raw_type == 13 && matches!(arch, Architecture::PaRisc | Architecture::PaRisc64) {
                SymbolKind::Function
            } else {
                project_symbol_kind(raw_type)
            };
        if kind == SymbolKind::Tls
            && section.is_some_and(|section| !module.section(section).flags.tls)
        {
            return Err(Error::Malformed(
                "TLS symbol is not defined in a TLS section",
            ));
        }
        let entry = SymbolEntry {
            name: module.intern(name)?,
            value: symbol.value,
            size: symbol.size,
            section,
            kind,
            binding: project_symbol_binding(symbol.bind.raw()),
            flags: SymbolFlags {
                undefined,
                imported: false,
                exported: false,
                common,
                signed_absolute: false,
                elf_type: (processor_type || kind == SymbolKind::None && raw_type != 0)
                    .then_some(raw_type),
                elf_other: symbol.other & !0x03,
                visibility: project_symbol_visibility(symbol.visibility),
            },
        };
        let id = module.add_symbol(entry)?;
        ids.push((symbol.table_section, symbol.index, id));
    }
    Ok(ids)
}

fn normalize_projected_addrsig_symbol_indices(
    module: &mut ObjectModule,
    file: &ElfFile<'_>,
    section_ids: &[(u32, SectionId)],
    symbol_ids: &[(u32, u32, SymbolId)],
) -> Result<()> {
    let mut canonical_indices = Vec::new();
    canonical_indices
        .try_reserve_exact(module.symbol_count())
        .ok()
        .ok_or(Error::ValueOutOfRange("LLVM addrsig symbol index map"))?;
    canonical_indices.resize(module.symbol_count(), 0_u32);
    for (position, (symbol, _)) in module
        .symbols()
        .filter(|(_, symbol)| {
            symbol.binding == SymbolBinding::Local && symbol.kind == SymbolKind::File
        })
        .chain(module.symbols().filter(|(_, symbol)| {
            symbol.binding == SymbolBinding::Local && symbol.kind != SymbolKind::File
        }))
        .chain(
            module
                .symbols()
                .filter(|(_, symbol)| symbol.binding != SymbolBinding::Local),
        )
        .enumerate()
    {
        let index = u32::try_from(position.saturating_add(1))
            .ok()
            .ok_or(Error::ValueOutOfRange("LLVM addrsig symbol index"))?;
        *canonical_indices
            .get_mut(symbol.index())
            .ok_or(Error::Malformed("LLVM addrsig symbol projection"))? = index;
    }

    for header in file
        .section_headers
        .iter()
        .filter(|header| header.section_type == ElfSectionType::LlvmAddrsig)
    {
        let projected = find_projected_section(section_ids, header.index)
            .ok_or(Error::Malformed("LLVM addrsig section projection"))?;
        let source = section_data_ref(file, header.index)?;
        let mut normalized = Vec::new();
        normalized
            .try_reserve_exact(source.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("LLVM addrsig payload"))?;
        let mut cursor = 0;
        while let Some((next, raw)) = next_addrsig_symbol_index(source, cursor)? {
            let canonical = if raw == 0 {
                0
            } else {
                let symbol = find_projected_symbol(symbol_ids, header.link, raw)
                    .ok_or(Error::Malformed("LLVM addrsig symbol projection"))?;
                canonical_indices
                    .get(symbol.index())
                    .copied()
                    .filter(|index| *index != 0)
                    .ok_or(Error::Malformed("LLVM addrsig symbol index"))?
            };
            append_addrsig_symbol_index(&mut normalized, canonical)?;
            cursor = next;
        }
        let section = module.section_mut(projected);
        section.size = u64::try_from(normalized.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("LLVM addrsig payload"))?;
        section.data = normalized;
    }
    Ok(())
}

fn append_addrsig_symbol_index(data: &mut Vec<u8>, mut value: u32) -> Result<()> {
    let encoded_len = addrsig_encoded_len(value);
    validate_addrsig_append_size(data.len(), encoded_len)?;
    data.try_reserve(encoded_len)
        .ok()
        .ok_or(Error::ValueOutOfRange("LLVM addrsig payload"))?;
    loop {
        let mut byte = value.to_le_bytes()[0] & 0x7f;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        data.push(byte);
        if value == 0 {
            return Ok(());
        }
    }
}

const fn addrsig_encoded_len(mut value: u32) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

fn validate_addrsig_append_size(current: usize, encoded: usize) -> Result<()> {
    const LIMIT: usize = 64 * 1024 * 1024;
    if current.checked_add(encoded).is_none_or(|end| end > LIMIT) {
        return Err(Error::ValueOutOfRange("LLVM addrsig payload limit"));
    }
    Ok(())
}

fn add_projected_section_groups(
    module: &mut ObjectModule,
    file: &ElfFile,
    section_ids: &[(u32, SectionId)],
    symbol_ids: &[(u32, u32, SymbolId)],
) -> Result<Vec<ElfSectionGroupFact>> {
    let mut facts = Vec::new();
    let mut claimed_members = vec![false; section_ids.len()];
    for header in file
        .section_headers
        .iter()
        .filter(|header| header.section_type == ElfSectionType::Group)
    {
        let group_section = find_projected_section(section_ids, header.index)
            .ok_or(Error::Malformed("ELF group section projection"))?;
        let signature = find_projected_symbol(symbol_ids, header.link, header.info)
            .ok_or(Error::Malformed("ELF group signature symbol"))?;
        let bytes = section_data(file, header.index)?;
        let mut reader = ByteReader::new(&bytes, file.ident.endian);
        let flags = ElfGroupFlags::from_raw(reader.read_u32()?);
        let unsupported = flags.raw() & !ElfGroupFlags::GRP_COMDAT.raw();
        if unsupported != 0 {
            return Err(Error::Unsupported("ELF section group flags"));
        }
        let mut members = Vec::new();
        while reader.remaining() != 0 {
            let raw_member = reader.read_u32()?;
            let member = find_projected_section(section_ids, raw_member)
                .ok_or(Error::Malformed("ELF section group member"))?;
            let claimed = claimed_members
                .get_mut(member.index())
                .ok_or(Error::Malformed("ELF group member projection"))?;
            if member == group_section || *claimed {
                return Err(Error::Malformed("duplicate ELF section group member"));
            }
            let member_header = find_section_header(&file.section_headers, raw_member)
                .ok_or(Error::Malformed("ELF section group member header"))?;
            if !member_header.flags.contains(ElfSectionFlags::SHF_GROUP) {
                return Err(Error::Malformed("ELF group member lacks SHF_GROUP"));
            }
            *claimed = true;
            members.push(member);
        }
        if members.is_empty() {
            return Err(Error::Malformed("empty ELF section group"));
        }

        let mut normalized = Vec::new();
        push_group_word(
            &mut normalized,
            u32::from(flags.contains(ElfGroupFlags::GRP_COMDAT)),
            file.ident.endian,
        );
        for member in &members {
            push_group_word(
                &mut normalized,
                u32::try_from(member.index() + 1)
                    .ok()
                    .ok_or(Error::ValueOutOfRange("ELF section group member index"))?,
                file.ident.endian,
            );
        }
        let section = module.section_mut(group_section);
        section.size = u64::try_from(normalized.len())
            .ok()
            .ok_or(Error::ValueOutOfRange("ELF section group size"))?;
        section.data = normalized;
        facts.push(ElfSectionGroupFact {
            section: group_section,
            signature,
            members,
            comdat: flags.contains(ElfGroupFlags::GRP_COMDAT),
        });
    }
    for (raw, member) in section_ids {
        let header = find_section_header(&file.section_headers, *raw)
            .ok_or(Error::Malformed("projected ELF section header"))?;
        if header.flags.contains(ElfSectionFlags::SHF_GROUP)
            && !claimed_members
                .get(member.index())
                .copied()
                .unwrap_or(false)
        {
            return Err(Error::Malformed("ungrouped ELF section carries SHF_GROUP"));
        }
    }
    Ok(facts)
}

fn push_group_word(bytes: &mut Vec<u8>, word: u32, endian: Endianness) {
    match endian {
        Endianness::Little => bytes.extend_from_slice(&word.to_le_bytes()),
        Endianness::Big => bytes.extend_from_slice(&word.to_be_bytes()),
    }
}

const fn project_symbol_visibility(visibility: ElfSymbolVisibility) -> SymbolVisibility {
    match visibility {
        ElfSymbolVisibility::Internal => SymbolVisibility::Internal,
        ElfSymbolVisibility::Hidden => SymbolVisibility::Hidden,
        ElfSymbolVisibility::Protected => SymbolVisibility::Protected,
        ElfSymbolVisibility::Default | ElfSymbolVisibility::Other(_) => SymbolVisibility::Default,
    }
}

const fn project_symbol_kind(raw: u8) -> SymbolKind {
    match raw {
        1 => SymbolKind::Object,
        2 => SymbolKind::Function,
        3 => SymbolKind::Section,
        4 => SymbolKind::File,
        5 => SymbolKind::Common,
        6 => SymbolKind::Tls,
        10 => SymbolKind::IndirectFunction,
        _ => SymbolKind::None,
    }
}

const fn project_symbol_binding(raw: u8) -> SymbolBinding {
    match raw {
        1 => SymbolBinding::Global,
        2 => SymbolBinding::Weak,
        10 => SymbolBinding::Unique,
        _ => SymbolBinding::Local,
    }
}

fn add_projected_relocations(
    module: &mut ObjectModule,
    file: &ElfFile,
    section_ids: &[(u32, SectionId)],
    symbol_ids: &[(u32, u32, SymbolId)],
) -> Result<()> {
    let mut previous_symbol = None;
    let mut riscv_align_symbols = Vec::new();
    riscv_align_symbols
        .try_reserve_exact(module.symbol_count())
        .ok()
        .ok_or(Error::ValueOutOfRange("RISC-V ALIGN section symbols"))?;
    for (symbol_id, symbol) in module.symbols() {
        if symbol.kind == SymbolKind::Section
            && symbol.binding == SymbolBinding::Local
            && let Some(section) = symbol.section
            && !riscv_align_symbols
                .iter()
                .any(|(known, _)| *known == section)
        {
            riscv_align_symbols.push((section, symbol_id));
        }
    }
    for reloc in &file.relocations {
        let Some(table) = find_section_header(&file.section_headers, reloc.table_section) else {
            return Err(Error::Malformed("relocation table section"));
        };
        let Some(section) = find_projected_section(section_ids, table.info) else {
            return Err(Error::Malformed("relocation target section"));
        };
        let Ok(symbol_index) = u32::try_from(reloc.symbol) else {
            return Err(Error::ValueOutOfRange("relocation symbol"));
        };
        let offset = if file.header.file_type == ElfType::Executable
            || file.header.file_type == ElfType::Dynamic
            || file.header.file_type == ElfType::Core
        {
            reloc
                .offset
                .checked_sub(module.section(section).address)
                .ok_or(Error::Malformed("executable relocation precedes section"))?
        } else {
            reloc.offset
        };
        let raw_kind = if module.target().arch == Architecture::Mips64 {
            reloc.relocation_type.raw()
                | (u32::from(reloc.mips_type2) << 8)
                | (u32::from(reloc.mips_type3) << 16)
                | (u32::from(reloc.mips_secondary_symbol) << 24)
        } else {
            reloc.relocation_type.raw()
        };
        let symbol = if matches!(
            module.target().arch,
            Architecture::Riscv32 | Architecture::Riscv64
        ) && raw_kind == ElfRelocationType::RRiscvAlign.raw()
            && symbol_index == 0
        {
            riscv_align_section_symbol(module, &mut riscv_align_symbols, section)?
        } else if matches!(
            module.target().arch,
            Architecture::Riscv32 | Architecture::Riscv64
        ) && raw_kind == ElfRelocationType::RRiscvRelax.raw()
            && symbol_index == 0
        {
            previous_symbol
                .filter(|(previous_section, previous_offset, _)| {
                    *previous_section == section && *previous_offset == offset
                })
                .map(|(_, _, symbol)| symbol)
                .ok_or(Error::Malformed("RISC-V relaxation relocation pair"))?
        } else if module.target().arch == Architecture::PowerPc64
            && raw_kind == ElfRelocationType::RPpc64Toc.raw()
            && symbol_index == 0
        {
            previous_symbol
                .filter(|(previous_section, _, _)| *previous_section == section)
                .map(|(_, _, symbol)| symbol)
                .ok_or(Error::Malformed("PowerPC64 TOC relocation pair"))?
        } else {
            find_projected_symbol(symbol_ids, table.link, symbol_index)
                .ok_or(Error::Malformed("relocation symbol"))?
        };
        let kind =
            project_target_relocation_kind(module.target().arch, module.target().endian, raw_kind);
        let relocation = Relocation {
            section,
            offset,
            symbol,
            kind,
            addend: reloc.addend.unwrap_or(0),
        };
        let relocation_id = if let Some(width) =
            project_relocation_width_at(module, section, offset, raw_kind, kind)?
        {
            module.add_relocation_with_width(relocation, width)?
        } else {
            module.add_relocation(relocation)?
        };
        module.set_relocation_explicit_addend(relocation_id, reloc.addend.is_some())?;
        previous_symbol = Some((section, offset, symbol));
    }
    Ok(())
}

fn riscv_align_section_symbol(
    module: &mut ObjectModule,
    section_symbols: &mut Vec<(SectionId, SymbolId)>,
    section: SectionId,
) -> Result<SymbolId> {
    if let Some((_, symbol)) = section_symbols.iter().find(|(known, _)| *known == section) {
        return Ok(*symbol);
    }
    let source = module.section(section);
    let name = source.name;
    let value = if module.kind() == ObjectKind::Relocatable {
        0
    } else {
        source.address
    };
    let symbol = module.add_symbol(SymbolEntry {
        name,
        value,
        size: 0,
        section: Some(section),
        kind: SymbolKind::Section,
        binding: SymbolBinding::Local,
        flags: SymbolFlags::none(),
    })?;
    section_symbols
        .try_reserve(1)
        .ok()
        .ok_or(Error::ValueOutOfRange("RISC-V ALIGN section symbols"))?;
    section_symbols.push((section, symbol));
    Ok(symbol)
}

fn find_section_header(headers: &[ElfSectionHeader], index: u32) -> Option<&ElfSectionHeader> {
    headers
        .binary_search_by_key(&index, |header| header.index)
        .ok()
        .and_then(|position| headers.get(position))
}

fn find_projected_section(section_ids: &[(u32, SectionId)], index: u32) -> Option<SectionId> {
    section_ids
        .binary_search_by_key(&index, |(raw, _)| *raw)
        .ok()
        .and_then(|position| section_ids.get(position).map(|(_, id)| *id))
}

fn find_projected_symbol(
    symbol_ids: &[(u32, u32, SymbolId)],
    table_index: u32,
    symbol_index: u32,
) -> Option<SymbolId> {
    symbol_ids
        .binary_search_by_key(&(table_index, symbol_index), |(table, index, _)| {
            (*table, *index)
        })
        .ok()
        .and_then(|position| symbol_ids.get(position).map(|(_, _, id)| *id))
}

const fn project_target_relocation_kind(
    arch: Architecture,
    endian: Endianness,
    typ: u32,
) -> RelocKind {
    match (arch, endian, typ) {
        (Architecture::Ia64, Endianness::Little, 0x4d) => RelocKind::Relative32,
        (Architecture::Ia64, Endianness::Little, 0x4f) => RelocKind::Relative64,
        _ => project_relocation_kind(arch, typ),
    }
}

#[expect(
    clippy::match_same_arms,
    reason = "ELF relocation numbers intentionally collapse onto neutral relocation kinds"
)]
const fn project_relocation_kind(arch: Architecture, typ: u32) -> RelocKind {
    match (arch, typ) {
        (Architecture::X86_64, 1) => RelocKind::Absolute64,
        (Architecture::X86_64, 10) => RelocKind::Absolute32,
        (Architecture::X86_64, 2) => RelocKind::Relative32,
        (Architecture::X86_64, 24) => RelocKind::Relative64,
        (Architecture::X86_64, 4) => RelocKind::PltRelative,
        (Architecture::X86_64, 9) => RelocKind::GotRelative,
        (Architecture::X86, 1) => RelocKind::Absolute32,
        (Architecture::X86, 2) => RelocKind::Relative32,
        (Architecture::Aarch64, 257) => RelocKind::Absolute64,
        (Architecture::Aarch64, 258) => RelocKind::Absolute32,
        (Architecture::Aarch64, 261) => RelocKind::Relative32,
        (Architecture::Aarch64, 260) => RelocKind::Relative64,
        (Architecture::Arm, 2) => RelocKind::Absolute32,
        (Architecture::Arm, 3) => RelocKind::Relative32,
        (Architecture::Ia64, 0x27) => RelocKind::Absolute64,
        (Architecture::Ia64, 0x25) => RelocKind::Absolute32,
        (Architecture::Riscv32 | Architecture::Riscv64, 2) => RelocKind::Absolute64,
        (Architecture::Riscv32 | Architecture::Riscv64, 1) => RelocKind::Absolute32,
        (Architecture::PowerPc | Architecture::PowerPc64, 38) => RelocKind::Absolute64,
        (Architecture::PowerPc | Architecture::PowerPc64, 1) => RelocKind::Absolute32,
        (Architecture::PowerPc | Architecture::PowerPc64, 26) => RelocKind::Relative32,
        (Architecture::PowerPc64, 44) => RelocKind::Relative64,
        (Architecture::Mips | Architecture::Mips64, 2) => RelocKind::Absolute32,
        (Architecture::Mips | Architecture::Mips64, 18) => RelocKind::Absolute64,
        (Architecture::Mips | Architecture::Mips64, 248) => RelocKind::Relative32,
        (Architecture::Alpha, 2) => RelocKind::Absolute64,
        (Architecture::Alpha, 10) => RelocKind::Relative32,
        (Architecture::Alpha, 11) => RelocKind::Relative64,
        (Architecture::Alpha | Architecture::PaRisc | Architecture::PaRisc64, 1) => {
            RelocKind::Absolute32
        }
        (Architecture::PaRisc | Architecture::PaRisc64, 9) => RelocKind::Relative32,
        (Architecture::PaRisc | Architecture::PaRisc64, 72) => RelocKind::Relative64,
        (Architecture::PaRisc | Architecture::PaRisc64, 80) => RelocKind::Absolute64,
        (Architecture::S390x, 4) => RelocKind::Absolute32,
        (Architecture::S390x, 22) => RelocKind::Absolute64,
        (Architecture::S390x, 5) => RelocKind::Relative32,
        (Architecture::S390x, 23) => RelocKind::Relative64,
        (Architecture::LoongArch32 | Architecture::LoongArch64, 1) => RelocKind::Absolute32,
        (Architecture::LoongArch32 | Architecture::LoongArch64, 2) => RelocKind::Absolute64,
        (Architecture::Sparc | Architecture::Sparc64, 3) => RelocKind::Absolute32,
        (Architecture::Sparc | Architecture::Sparc64, 32) => RelocKind::Absolute64,
        (Architecture::Sparc | Architecture::Sparc64, 6) => RelocKind::Relative32,
        (Architecture::Sparc | Architecture::Sparc64, 46) => RelocKind::Relative64,
        (
            Architecture::Avr
            | Architecture::Csky
            | Architecture::Frv
            | Architecture::Ft32
            | Architecture::H8300
            | Architecture::Mcore
            | Architecture::Microblaze
            | Architecture::Mn10200
            | Architecture::Mn10300
            | Architecture::Moxie
            | Architecture::Msp430
            | Architecture::SuperH,
            1,
        ) => RelocKind::Absolute32,
        (Architecture::SuperH, 2) => RelocKind::Relative32,
        (
            Architecture::Ip2k
            | Architecture::Iq2000
            | Architecture::Kvx
            | Architecture::Metag
            | Architecture::Mt,
            2,
        ) => RelocKind::Absolute32,
        (
            Architecture::Bpf
            | Architecture::Cr16
            | Architecture::Cris
            | Architecture::Epiphany
            | Architecture::Fr30
            | Architecture::Lm32
            | Architecture::M32c,
            3,
        ) => RelocKind::Absolute32,
        (Architecture::Arc | Architecture::Mep, 4) => RelocKind::Absolute32,
        (Architecture::Arc, 49) => RelocKind::Relative32,
        (Architecture::Csky, 5) => RelocKind::Relative32,
        (Architecture::D10v | Architecture::M68hc11, 6) => RelocKind::Absolute32,
        (Architecture::D30v, 12) => RelocKind::Absolute32,
        (Architecture::Crx, 15) => RelocKind::Absolute32,
        (Architecture::Bfin, 0x12) => RelocKind::Absolute32,
        (Architecture::M32r, 34) => RelocKind::Absolute32,
        (Architecture::M32r, 45) => RelocKind::Relative32,
        (Architecture::M68k, 1) => RelocKind::Absolute32,
        (Architecture::M68k, 4) => RelocKind::Relative32,
        (Architecture::Hexagon, 6) | (Architecture::Xtensa, 1) => RelocKind::Absolute32,
        (Architecture::Hexagon, 31) | (Architecture::Xtensa, 14) => RelocKind::Relative32,
        (Architecture::Bpf, 2) => RelocKind::Absolute64,
        _ => RelocKind::Other(typ),
    }
}

pub(crate) const fn project_relocation_width(
    arch: Architecture,
    mut typ: u32,
    kind: RelocKind,
) -> Option<u8> {
    if let Some(width) = kind.field_width() {
        return Some(width);
    }
    if matches!(arch, Architecture::Mips64) {
        typ &= 0xff;
    }
    if let Some(width) = audited_scalar_raw_relocation_width(arch, typ) {
        return Some(width);
    }
    if is_audited_four_byte_raw_relocation(arch, typ) {
        return Some(4);
    }
    match (arch, typ) {
        // R_X86_64_16 / R_X86_64_PC16 and R_X86_64_8 / R_X86_64_PC8.
        (Architecture::X86_64, 12 | 13)
        | (Architecture::X86, 20 | 21)
        | (Architecture::Aarch64, 259 | 262)
        | (Architecture::PowerPc, 3..=6 | 70 | 72 | 79)
        | (Architecture::PowerPc64, 3 | 72 | 80 | 82 | 96)
        | (Architecture::Riscv32 | Architecture::Riscv64, 34 | 38)
        | (Architecture::Avr, 3 | 4)
        | (Architecture::M68k, 2 | 5) => Some(2),
        (Architecture::X86_64, 14 | 15)
        | (Architecture::X86, 22 | 23)
        | (Architecture::Riscv32 | Architecture::Riscv64, 52 | 53)
        | (Architecture::M68k, 3 | 6) => Some(1),
        // R_386_16 / R_386_PC16 and R_386_8 / R_386_PC8.
        // R_AARCH64_ABS16, R_AARCH64_PREL64, and R_AARCH64_PREL16.
        (Architecture::X86_64, 16..=18 | 24 | 25 | 27..=31 | 33)
        | (Architecture::Aarch64, 260)
        | (Architecture::Riscv32 | Architecture::Riscv64, 2 | 18 | 19)
        | (Architecture::Mips64, 18 | 41)
        | (Architecture::Bpf, 1 | 2)
        | (Architecture::PowerPc64, 51 | 78)
        | (Architecture::PowerPc | Architecture::PowerPc64, 38)
        | (Architecture::S390x, 41 | 51 | 53)
        | (Architecture::Sparc | Architecture::Sparc64, 32)
        | (Architecture::Sparc64, 54)
        | (Architecture::Ia64, 0x56 | 0x57 | 0x5e | 0x5f) => Some(8),
        // R_X86_64_32S and the instruction relocations projected by GAS adapters.
        (Architecture::X86_64, 11 | 19..=23 | 26 | 32 | 34 | 35 | 41 | 42)
        | (Architecture::X86, 4 | 10 | 14 | 16..=18 | 32 | 43)
        | (Architecture::Arm, 0 | 28 | 29 | 42..=44 | 96 | 104 | 106..=108)
        | (Architecture::Aarch64, 273..=299 | 309..=312 | 512..=569)
        | (
            Architecture::Mips | Architecture::Mips64,
            4 | 5 | 6 | 7 | 9 | 11 | 37 | 39 | 42 | 46 | 49 | 50 | 248,
        )
        | (Architecture::Mips64, 19)
        | (
            Architecture::Riscv32 | Architecture::Riscv64,
            16 | 17 | 20..=32 | 35 | 39 | 47..=51 | 56 | 57 | 59 | 62..=65,
        )
        | (Architecture::PowerPc, 10 | 18 | 67 | 78 | 87 | 95)
        | (Architecture::PowerPc64, 10 | 50 | 64 | 67 | 88 | 90 | 107 | 250 | 252)
        | (Architecture::S390x, 19 | 20 | 26 | 38 | 49)
        | (Architecture::Bpf, 4 | 10)
        | (Architecture::Hexagon, 1 | 11 | 16 | 21 | 49 | 65 | 69 | 71 | 75 | 76 | 83 | 85)
        | (
            Architecture::LoongArch32 | Architecture::LoongArch64,
            66 | 71 | 72 | 75 | 76 | 97 | 121..=123,
        )
        | (
            Architecture::Sparc | Architecture::Sparc64,
            6 | 7 | 9 | 12 | 13 | 15 | 16 | 17 | 18 | 23 | 50 | 51 | 52 | 56 | 57 | 58 | 59 | 67
            | 68 | 71 | 72 | 73,
        )
        | (Architecture::Sparc, 69)
        | (Architecture::Sparc64, 70)
        | (Architecture::PaRisc | Architecture::PaRisc64, 49)
        | (Architecture::M68k, 1 | 4) => Some(4),
        _ => None,
    }
}

const fn audited_scalar_raw_relocation_width(arch: Architecture, typ: u32) -> Option<u8> {
    match (arch, typ) {
        (Architecture::Sparc | Architecture::Sparc64, 1 | 4)
        | (Architecture::S390x | Architecture::Arc, 1)
        | (Architecture::Avr, 26)
        | (Architecture::Msp430, 3)
        | (Architecture::SuperH, 34)
        | (Architecture::H8300, 24)
        | (Architecture::Riscv32 | Architecture::Riscv64, 33 | 37)
        | (Architecture::LoongArch32 | Architecture::LoongArch64, 47 | 52) => Some(1),
        (Architecture::Sparc | Architecture::Sparc64, 2 | 5)
        | (Architecture::PowerPc | Architecture::PowerPc64, 3 | 249)
        | (Architecture::S390x, 3)
        | (Architecture::Avr, 4)
        | (Architecture::Msp430 | Architecture::Arc, 2)
        | (Architecture::SuperH, 33)
        | (Architecture::H8300, 17)
        | (Architecture::Alpha, 9)
        | (Architecture::Riscv32 | Architecture::Riscv64, 34 | 38)
        | (Architecture::LoongArch32 | Architecture::LoongArch64, 48 | 53) => Some(2),
        (Architecture::Mips | Architecture::Mips64, 248)
        | (Architecture::Sparc | Architecture::Sparc64, 6)
        | (Architecture::Alpha, 10)
        | (Architecture::Ia64, 0x4d)
        | (Architecture::PaRisc | Architecture::PaRisc64, 9)
        | (Architecture::SuperH, 2)
        | (Architecture::Arc, 49)
        | (Architecture::Hexagon, 31)
        | (Architecture::Csky, 5)
        | (Architecture::M32r, 45)
        | (Architecture::Xtensa, 14)
        | (Architecture::Riscv32 | Architecture::Riscv64, 35 | 39 | 57)
        | (Architecture::LoongArch32 | Architecture::LoongArch64, 50 | 55 | 99) => Some(4),
        (Architecture::Mips | Architecture::Mips64, 18)
        | (Architecture::Alpha, 2 | 11)
        | (Architecture::Bpf, 2)
        | (Architecture::LoongArch32 | Architecture::LoongArch64, 2 | 51 | 56 | 109)
        | (Architecture::PaRisc | Architecture::PaRisc64, 72 | 80)
        | (Architecture::Sparc | Architecture::Sparc64, 46)
        | (Architecture::Ia64, 0x4f)
        | (Architecture::X86_64, 24)
        | (Architecture::PowerPc64, 44)
        | (Architecture::S390x, 23)
        | (Architecture::Aarch64, 260)
        | (Architecture::Riscv32 | Architecture::Riscv64, 36 | 40) => Some(8),
        _ => None,
    }
}

const fn is_audited_four_byte_raw_relocation(arch: Architecture, typ: u32) -> bool {
    matches!(
        (arch, typ),
        (
            Architecture::Alpha
                | Architecture::Avr
                | Architecture::Csky
                | Architecture::Frv
                | Architecture::Ft32
                | Architecture::H8300
                | Architecture::LoongArch32
                | Architecture::LoongArch64
                | Architecture::Mcore
                | Architecture::Microblaze
                | Architecture::Mn10200
                | Architecture::Mn10300
                | Architecture::Moxie
                | Architecture::Msp430
                | Architecture::PaRisc
                | Architecture::PaRisc64
                | Architecture::SuperH,
            1,
        ) | (
            Architecture::Ip2k
                | Architecture::Iq2000
                | Architecture::Kvx
                | Architecture::M32r
                | Architecture::Metag
                | Architecture::Mt,
            2,
        ) | (
            Architecture::Bpf
                | Architecture::Cr16
                | Architecture::Cris
                | Architecture::Epiphany
                | Architecture::Fr30
                | Architecture::Lm32
                | Architecture::M32c
                | Architecture::Sparc
                | Architecture::Sparc64,
            3,
        ) | (
            Architecture::Arc | Architecture::Mep | Architecture::S390x,
            4
        ) | (Architecture::D10v | Architecture::M68hc11, 6)
            | (Architecture::D30v, 12)
            | (Architecture::Crx, 15)
            | (Architecture::Bfin, 0x12)
            | (Architecture::M32r, 34)
    )
}

pub(crate) fn project_relocation_width_at(
    module: &ObjectModule,
    section: SectionId,
    offset: u64,
    raw: u32,
    kind: RelocKind,
) -> Result<Option<u8>> {
    if let Some(width) = project_relocation_width(module.target().arch, raw, kind) {
        return Ok(Some(width));
    }
    if !matches!(
        module.target().arch,
        Architecture::Riscv32 | Architecture::Riscv64
    ) || !matches!(raw, 60 | 61)
    {
        return Ok(None);
    }
    let start = usize::try_from(offset)
        .ok()
        .ok_or(Error::ValueOutOfRange("RISC-V ULEB128 relocation offset"))?;
    let bytes = module
        .section(section)
        .data
        .get(start..)
        .ok_or(Error::Malformed("RISC-V ULEB128 relocation field"))?;
    for (index, byte) in bytes.iter().enumerate() {
        if byte & 0x80 == 0 {
            let width = index
                .checked_add(1)
                .and_then(|width| u8::try_from(width).ok())
                .ok_or(Error::ValueOutOfRange("RISC-V ULEB128 relocation width"))?;
            return Ok(Some(width));
        }
    }
    Err(Error::Malformed(
        "unterminated RISC-V ULEB128 relocation field",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{samples, write};
    use alloc::vec;
    use core::cmp::Ordering;
    use core::hash::{Hash, Hasher};
    use std::collections::hash_map::DefaultHasher;

    fn hello_bytes() -> Vec<u8> {
        write(&samples::hello_world_x86_64_linux().unwrap()).unwrap()
    }

    #[test]
    fn native_symbol_section_index_codec_covers_classes_and_byte_orders() {
        for (width, endian, offset, encoded) in [
            (PtrWidth::W32, Endianness::Little, 14, [0x34, 0x12]),
            (PtrWidth::W32, Endianness::Big, 14, [0x12, 0x34]),
            (PtrWidth::W64, Endianness::Little, 6, [0x34, 0x12]),
            (PtrWidth::W64, Endianness::Big, 6, [0x12, 0x34]),
        ] {
            let mut entry = vec![0; usize_from_u64(native_sym_size(width), "symbol size").unwrap()];
            entry
                .get_mut(offset..offset + 2)
                .unwrap()
                .copy_from_slice(&encoded);
            assert_eq!(native_symbol_section_index_offset(width), offset);
            assert_eq!(entry.get(offset..offset + 2), Some(encoded.as_slice()));
            assert_eq!(
                read_native_symbol_section_index(&entry, width, endian).unwrap(),
                0x1234
            );
        }
        assert!(read_native_symbol_section_index(&[], PtrWidth::W64, Endianness::Big).is_err());
    }

    #[test]
    fn riscv_align_section_symbol_uses_linked_section_address_and_is_cached() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        module.set_kind(ObjectKind::Executable);
        let name = module.intern(".text").unwrap();
        let section = module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0x10_000,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let mut section_symbols = Vec::new();

        let symbol =
            riscv_align_section_symbol(&mut module, &mut section_symbols, section).unwrap();
        assert_eq!(module.symbol(symbol).value, 0x10_000);
        assert_eq!(
            riscv_align_section_symbol(&mut module, &mut section_symbols, section).unwrap(),
            symbol
        );
        assert_eq!(module.symbol_count(), 1);
    }

    #[test]
    fn ordered_projection_indexes_scale_and_reject_unsorted_native_tables() {
        const COUNT: u32 = 4_096;
        let headers = (0..COUNT)
            .map(|index| section_header(index, ElfSectionType::Progbits))
            .collect::<Vec<_>>();
        let section_ids = (0..COUNT)
            .map(|index| (index, SectionId::from_raw(index)))
            .collect::<Vec<_>>();
        let symbol_ids = (0..COUNT)
            .map(|index| (7, index, SymbolId::from_raw(index)))
            .collect::<Vec<_>>();
        for index in 0..COUNT {
            assert_eq!(
                find_section_header(&headers, index).map(|header| header.index),
                Some(index)
            );
            assert_eq!(
                find_projected_section(&section_ids, index),
                Some(SectionId::from_raw(index))
            );
            assert_eq!(
                find_projected_symbol(&symbol_ids, 7, index),
                Some(SymbolId::from_raw(index))
            );
            if index != 0 {
                assert_eq!(
                    canonical_dynsym_section_index(index, &section_ids).unwrap(),
                    u16::try_from(index + 1).unwrap()
                );
            }
        }
        assert!(find_section_header(&headers, COUNT).is_none());
        assert!(find_projected_section(&section_ids, COUNT).is_none());
        assert!(find_projected_symbol(&symbol_ids, 7, COUNT).is_none());

        let mut unsorted_sections = ElfFile::parse_owned(hello_bytes()).unwrap();
        unsorted_sections.section_headers.swap(0, 1);
        assert!(validate_projection_lookup_order(&unsorted_sections).is_err());

        let mut unsorted_symbols = ElfFile::parse_owned(hello_bytes()).unwrap();
        assert!(unsorted_symbols.symbols.len() >= 2);
        unsorted_symbols.symbols.swap(0, 1);
        assert!(validate_projection_lookup_order(&unsorted_symbols).is_err());

        let mut excessive_cross_product = ElfFile::parse_owned(hello_bytes()).unwrap();
        let program = excessive_cross_product
            .program_headers
            .first()
            .unwrap()
            .clone();
        excessive_cross_product.program_headers = vec![program; 2_048];
        excessive_cross_product.section_headers = (0..2_049)
            .map(|index| section_header(index, ElfSectionType::Progbits))
            .collect();
        assert!(validate_program_section_projection_work(&excessive_cross_product).is_err());
    }

    fn tls_file() -> ElfFile<'static> {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_tls_template(TlsTemplate {
            address: 0x40_1000,
            file_size: 0,
            memory_size: 8,
            align: 8,
        });
        ElfFile::parse_owned(write(&module).unwrap()).unwrap()
    }

    fn simple_relocatable_file(target: TargetSpec) -> ElfFile<'static> {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        let name = module.intern(".text").unwrap();
        module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0,
                align: 8,
                flags: SectionFlags::code(),
                data: vec![0; 16],
                size: 16,
            })
            .unwrap();
        ElfFile::parse_owned(write(&module).unwrap()).unwrap()
    }

    fn group_projection_module() -> (ObjectModule, SectionId, SectionId, SymbolId) {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Relocatable);
        let group_name = module.intern(".group").unwrap();
        let member_name = module.intern(".text").unwrap();
        let signature_name = module.intern("signature").unwrap();
        let group = module
            .add_section(Section {
                name: group_name,
                kind: SectionKind::Other,
                address: 0,
                align: 4,
                flags: SectionFlags::none(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        let member = module
            .add_section(Section {
                name: member_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let signature = module
            .add_symbol(SymbolEntry {
                name: signature_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        (module, group, member, signature)
    }

    #[test]
    fn projection_scalar_codecs_reject_every_malformed_boundary() {
        let section = SectionId::from_raw(0);
        assert!(projected_raw_section_index(&[], section).is_err());
        assert!(projected_raw_section_index(&[(7, SectionId::from_raw(1))], section).is_err());
        assert_eq!(
            projected_raw_section_index(&[(7, section)], section).unwrap(),
            7
        );

        assert!(
            normalize_projected_dynsym_entry(&mut [], PtrWidth::W64, Endianness::Little, &[])
                .is_err()
        );
        let mut big_endian_entry = vec![0; 16];
        normalize_projected_dynsym_entry(
            &mut big_endian_entry,
            PtrWidth::W32,
            Endianness::Big,
            &[],
        )
        .unwrap();
        assert_eq!(
            read_native_symbol_section_index(&big_endian_entry, PtrWidth::W32, Endianness::Big,)
                .unwrap(),
            0
        );

        let high = SectionId::from_raw(0xfeff);
        assert!(canonical_dynsym_section_index(1, &[(1, high)]).is_err());
        assert_eq!(canonical_mips_option_section_index(0, &[]).unwrap(), 0);
        assert!(canonical_mips_option_section_index(1, &[(1, high)]).is_err());

        assert!(validate_file_scoped_elf_attributes(&[], Endianness::Little).is_err());
        assert!(
            validate_file_scoped_elf_attributes(&[b'A', 3, 0, 0, 0], Endianness::Little).is_err()
        );
        assert!(
            validate_file_scoped_elf_attributes(
                &[b'A', 10, 0, 0, 0, 0, 1, 4, 0, 0, 0],
                Endianness::Little
            )
            .is_err()
        );
        assert!(
            validate_file_scoped_elf_attributes(
                &[b'A', 10, 0, 0, 0, 0, 1, 6, 0, 0, 0],
                Endianness::Little
            )
            .is_err()
        );

        assert!(next_addrsig_symbol_index(&[], 1).is_err());
        assert!(next_addrsig_symbol_index(&[0x80; 5], 0).is_err());
        assert_eq!(addrsig_encoded_len(0), 1);
        assert_eq!(addrsig_encoded_len(u32::MAX), 5);
        assert!(validate_addrsig_append_size(64 * 1024 * 1024, 1).is_err());
        let mut encoded = Vec::new();
        append_addrsig_symbol_index(&mut encoded, 0x1234).unwrap();
        assert_eq!(
            next_addrsig_symbol_index(&encoded, 0).unwrap(),
            Some((2, 0x1234))
        );

        let mut file = simple_relocatable_file(TargetSpec::x86_64());
        let header = file
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap();
        header.section_type = ElfSectionType::Dynsym;
        header.flags = ElfSectionFlags::SHF_ALLOC;
        let raw = header.index;
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = module.intern(".dynsym").unwrap();
        let projected = module
            .add_section(Section {
                name,
                kind: SectionKind::ReadOnlyData,
                address: 0,
                align: 8,
                flags: SectionFlags::read_only(),
                data: vec![0; 25],
                size: 25,
            })
            .unwrap();
        assert!(
            normalize_projected_dynsym_section_indices(&mut module, &file, &[(raw, projected)])
                .is_err()
        );
    }

    #[test]
    fn sparc_register_projection_requires_exact_processor_symbol_metadata() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::sparc64());
        module.set_kind(ObjectKind::Relocatable);
        let name = module.intern("").unwrap();
        let mut flags = SymbolFlags::undefined();
        flags.elf_type = Some(13);
        module
            .add_symbol(SymbolEntry {
                name,
                value: 2,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags,
            })
            .unwrap();
        let file = ElfFile::parse_owned(write(&module).unwrap()).unwrap();
        assert!(file.to_oir().is_ok());

        let mut hidden = file.clone();
        let register = hidden
            .symbols
            .iter_mut()
            .find(|symbol| symbol.symbol_type.raw() == 13)
            .unwrap();
        register.other = ElfSymbolVisibility::Hidden.raw();
        register.visibility = ElfSymbolVisibility::Hidden;
        assert!(hidden.to_oir().is_err());

        let mut invalid_register = file;
        invalid_register
            .symbols
            .iter_mut()
            .find(|symbol| symbol.symbol_type.raw() == 13)
            .unwrap()
            .value = 1;
        assert!(invalid_register.to_oir().is_err());
    }

    #[test]
    fn parisc_millicode_projects_as_a_raw_function_type() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::parisc());
        module.set_kind(ObjectKind::Relocatable);
        let name = module.intern("millicode").unwrap();
        let mut flags = SymbolFlags::undefined();
        flags.elf_type = Some(13);
        module
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags,
            })
            .unwrap();
        let file = ElfFile::parse_owned(write(&module).unwrap()).unwrap();
        let projected = file.to_oir().unwrap();
        let symbol = projected.symbols().next().unwrap().1;
        assert_eq!(symbol.kind, SymbolKind::Function);
        assert_eq!(symbol.flags.elf_type, Some(13));

        let mut invalid = file;
        invalid
            .symbols
            .iter_mut()
            .find(|symbol| symbol.symbol_type.raw() == 13)
            .unwrap()
            .bind = ElfSymbolBind::GnuUnique;
        invalid.ident.os_abi = ElfOsAbi::Gnu;
        assert!(invalid.to_oir().is_err());

        let mut defined_module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::parisc());
        defined_module.set_kind(ObjectKind::Relocatable);
        let text_name = defined_module.intern(".text").unwrap();
        let text = defined_module
            .add_section(Section {
                name: text_name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        let symbol_name = defined_module.intern("defined_millicode").unwrap();
        let mut flags = SymbolFlags::none();
        flags.elf_type = Some(13);
        defined_module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 4,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Weak,
                flags,
            })
            .unwrap();
        let local_name = defined_module.intern("local_millicode").unwrap();
        defined_module
            .add_symbol(SymbolEntry {
                name: local_name,
                value: 0,
                size: 4,
                section: Some(text),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Local,
                flags,
            })
            .unwrap();
        let defined_file = ElfFile::parse_owned(write(&defined_module).unwrap()).unwrap();
        assert!(defined_file.to_oir().is_ok());

        let raw_text = defined_file
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap()
            .index;
        let mut x86_module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = x86_module.intern(".text").unwrap();
        let projected = x86_module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 4],
                size: 4,
            })
            .unwrap();
        assert!(
            add_projected_symbols(&mut x86_module, &defined_file, &[(raw_text, projected)]).is_ok()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one mutation matrix covers each target-specific projection validator"
    )]
    fn projection_metadata_validation_covers_target_specific_rejections() {
        let mut malformed_addrsig = simple_relocatable_file(TargetSpec::x86_64());
        malformed_addrsig
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap()
            .section_type = ElfSectionType::LlvmAddrsig;
        assert!(validate_oir_projection(&malformed_addrsig).is_err());

        for (target, expected_arch) in [
            (TargetSpec::x86_64(), Architecture::X86_64),
            (TargetSpec::arm(), Architecture::Arm),
            (TargetSpec::ia64(), Architecture::Ia64),
            (TargetSpec::parisc(), Architecture::PaRisc),
        ] {
            let mut file = simple_relocatable_file(target);
            assert_eq!(
                machine_arch(file.header.machine.raw(), file.ident.class),
                expected_arch
            );
            file.section_headers
                .iter_mut()
                .find(|header| header.section_type == ElfSectionType::Progbits)
                .unwrap()
                .section_type = ElfSectionType::from_raw(0x7000_0001);
            assert!(validate_oir_projection(&file).is_err());
        }

        let mut valid_arm_unwind = simple_relocatable_file(TargetSpec::arm());
        let linked = valid_arm_unwind
            .section_headers
            .iter()
            .find(|header| header.index != 0 && header.section_type != ElfSectionType::Progbits)
            .unwrap()
            .index;
        let unwind = valid_arm_unwind
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap();
        unwind.section_type = ElfSectionType::from_raw(0x7000_0001);
        unwind.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_LINK_ORDER;
        unwind.address = 0;
        unwind.link = linked;
        unwind.info = 0;
        unwind.address_align = 4;
        unwind.entry_size = 0;
        unwind.size = 8;
        assert!(validate_oir_projection(&valid_arm_unwind).is_ok());

        let mut missing_link_order = simple_relocatable_file(TargetSpec::x86_64());
        let header = missing_link_order
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap();
        header.flags |= ElfSectionFlags::SHF_LINK_ORDER;
        header.link = u32::MAX;
        assert!(validate_oir_projection(&missing_link_order).is_err());

        let mut wrong_attributes_target = simple_relocatable_file(TargetSpec::x86_64());
        wrong_attributes_target
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap()
            .section_type = ElfSectionType::from_raw(0x7000_0003);
        assert!(validate_oir_projection(&wrong_attributes_target).is_err());

        let mut valid_msp430_attributes = simple_relocatable_file(TargetSpec::msp430());
        let attributes = valid_msp430_attributes
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap();
        let attributes_index = attributes.index;
        attributes.section_type = ElfSectionType::Msp430Attributes;
        attributes.flags = ElfSectionFlags::empty();
        attributes.address = 0;
        attributes.link = 0;
        attributes.info = 0;
        attributes.address_align = 1;
        attributes.entry_size = 0;
        attributes.size = 1;
        valid_msp430_attributes
            .sections
            .iter_mut()
            .find(|section| section.header_index == attributes_index)
            .unwrap()
            .data = vec![b'A'];
        assert!(validate_oir_projection(&valid_msp430_attributes).is_ok());

        let mut malformed_attributes = simple_relocatable_file(TargetSpec::arm());
        let attributes = malformed_attributes
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap();
        let attributes_index = attributes.index;
        attributes.section_type = ElfSectionType::ArmAttributes;
        attributes.flags = ElfSectionFlags::empty();
        attributes.address = 0;
        attributes.link = 0;
        attributes.info = 0;
        attributes.address_align = 2;
        attributes.entry_size = 0;
        attributes.size = 1;
        malformed_attributes
            .sections
            .iter_mut()
            .find(|section| section.header_index == attributes_index)
            .unwrap()
            .data = vec![b'A'];
        assert!(validate_oir_projection(&malformed_attributes).is_err());

        let mut wrong_mips_abi_target = simple_relocatable_file(TargetSpec::x86_64());
        wrong_mips_abi_target
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap()
            .section_type = ElfSectionType::MipsReginfo;
        assert!(validate_oir_projection(&wrong_mips_abi_target).is_err());

        let mut wrong_mips_dwarf_target = simple_relocatable_file(TargetSpec::x86_64());
        wrong_mips_dwarf_target
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap()
            .section_type = ElfSectionType::MipsDwarf;
        assert!(validate_oir_projection(&wrong_mips_dwarf_target).is_err());

        let mut malformed_mips_dwarf = simple_relocatable_file(TargetSpec::mips());
        let header = malformed_mips_dwarf
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap();
        header.section_type = ElfSectionType::MipsDwarf;
        header.flags = ElfSectionFlags::SHF_MERGE;
        header.link = 0;
        header.info = 0;
        header.entry_size = 0;
        assert!(validate_oir_projection(&malformed_mips_dwarf).is_err());

        let mut missing_mips_dwarf_link = simple_relocatable_file(TargetSpec::mips());
        let header = missing_mips_dwarf_link
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap();
        header.section_type = ElfSectionType::MipsDwarf;
        header.flags = ElfSectionFlags::SHF_LINK_ORDER;
        header.link = u32::MAX;
        header.info = 0;
        header.entry_size = 0;
        assert!(validate_oir_projection(&missing_mips_dwarf_link).is_err());

        let mut malformed_group = simple_relocatable_file(TargetSpec::x86_64());
        malformed_group
            .section_headers
            .iter_mut()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap()
            .section_type = ElfSectionType::Group;
        assert!(validate_oir_projection(&malformed_group).is_err());

        let mut data_order = simple_relocatable_file(TargetSpec::x86_64());
        data_order.sections.pop();
        assert!(validate_projection_lookup_order(&data_order).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one direct validator matrix keeps linked-image metadata edge cases together"
    )]
    fn linked_image_section_and_overlay_validators_cover_malformed_metadata() {
        let executable = ElfFile::parse_owned(hello_bytes()).unwrap();

        let mut dynamic_file = executable.clone();
        let mut linked_strtab = section_header(
            u32::try_from(dynamic_file.section_headers.len()).unwrap(),
            ElfSectionType::Strtab,
        );
        linked_strtab.flags = ElfSectionFlags::SHF_ALLOC;
        let strtab_index = linked_strtab.index;
        dynamic_file.section_headers.push(linked_strtab);
        let mut linked_dynsym = section_header(
            u32::try_from(dynamic_file.section_headers.len()).unwrap(),
            ElfSectionType::Dynsym,
        );
        linked_dynsym.flags = ElfSectionFlags::SHF_ALLOC;
        let dynsym_index = linked_dynsym.index;
        dynamic_file.section_headers.push(linked_dynsym);

        let mut section = section_header(99, ElfSectionType::Strtab);
        section.flags = ElfSectionFlags::SHF_ALLOC;
        section.address_align = 1;
        let mut relocatable = dynamic_file.clone();
        relocatable.header.file_type = ElfType::Relocatable;
        assert!(validate_projected_dynamic_section(&relocatable, &section).is_err());

        section.section_type = ElfSectionType::Progbits;
        assert!(validate_projected_dynamic_section(&dynamic_file, &section).is_err());

        section.section_type = ElfSectionType::Strtab;
        section.entry_size = 1;
        assert!(validate_projected_dynamic_section(&dynamic_file, &section).is_err());
        section.entry_size = 0;
        section.link = strtab_index;
        assert!(validate_projected_dynamic_section(&dynamic_file, &section).is_err());

        section.section_type = ElfSectionType::Hash;
        section.entry_size = 4;
        section.link = 0;
        section.size = 8;
        assert!(validate_projected_dynamic_section(&dynamic_file, &section).is_err());
        section.link = dynsym_index;
        section.size = 4;
        assert!(validate_projected_dynamic_section(&dynamic_file, &section).is_err());

        section.section_type = ElfSectionType::Dynamic;
        section.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        section.entry_size = 16;
        section.link = strtab_index;
        section.info = 1;
        section.size = 16;
        assert!(validate_projected_dynamic_section(&dynamic_file, &section).is_err());

        section.section_type = ElfSectionType::Dynsym;
        section.flags = ElfSectionFlags::SHF_ALLOC;
        section.entry_size = 24;
        section.info = 0;
        section.size = 24;
        assert!(validate_projected_dynamic_section(&dynamic_file, &section).is_err());

        let mut dynamic32 = ElfFile::parse_owned(minimal_elf32(ElfMachine::X86)).unwrap();
        dynamic32.header.file_type = ElfType::Executable;
        let mut strtab32 = section_header(1, ElfSectionType::Strtab);
        strtab32.flags = ElfSectionFlags::SHF_ALLOC;
        dynamic32.section_headers.push(strtab32);
        let mut section32 = section_header(2, ElfSectionType::Dynamic);
        section32.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        section32.link = 1;
        section32.entry_size = 8;
        section32.size = 8;
        assert!(validate_projected_dynamic_section(&dynamic32, &section32).is_ok());

        let mut note_file = executable;
        let note_index = note_file
            .section_headers
            .iter()
            .position(|header| header.section_type == ElfSectionType::Progbits && header.size != 0)
            .unwrap();
        let note_header = note_file.section_headers.get_mut(note_index).unwrap();
        note_header.section_type = ElfSectionType::Note;
        note_header.flags = ElfSectionFlags::SHF_ALLOC
            | ElfSectionFlags::SHF_WRITE
            | ElfSectionFlags::SHF_EXECINSTR;
        note_header.address_align = 1;
        let mut note_program = ElfProgramHeader {
            index: 0,
            segment_type: ElfSegmentType::Note,
            flags: ElfSegmentFlags::PF_R | ElfSegmentFlags::PF_W | ElfSegmentFlags::PF_X,
            offset: note_header.offset,
            virtual_address: note_header.address,
            physical_address: note_header.address,
            file_size: note_header.size,
            memory_size: note_header.size,
            align: 1,
        };
        assert!(validate_derivable_note_segment(&note_file, &note_program, false, &[]).is_ok());
        assert!(validate_derivable_note_segment(&note_file, &note_program, true, &[]).is_err());

        let mut relocatable_note = note_file.clone();
        relocatable_note.header.file_type = ElfType::Relocatable;
        assert!(
            validate_derivable_note_segment(&relocatable_note, &note_program, false, &[]).is_err()
        );

        let mut malformed_program = note_program.clone();
        malformed_program.file_size = 0;
        assert!(
            validate_derivable_note_segment(&note_file, &malformed_program, false, &[]).is_err()
        );
        malformed_program = note_program.clone();
        malformed_program.align = 3;
        assert!(
            validate_derivable_note_segment(&note_file, &malformed_program, false, &[]).is_err()
        );
        malformed_program = note_program.clone();
        malformed_program.align = 2;
        malformed_program.offset ^= 1;
        assert!(
            validate_derivable_note_segment(&note_file, &malformed_program, false, &[]).is_err()
        );

        let mut no_members = note_program.clone();
        no_members.offset = 0;
        no_members.virtual_address = u64::MAX - 1;
        no_members.physical_address = no_members.virtual_address;
        no_members.file_size = 1;
        no_members.memory_size = 1;
        no_members.flags = ElfSegmentFlags::PF_R;
        assert!(validate_derivable_note_segment(&note_file, &no_members, false, &[]).is_err());

        let mut overlapping_notes = note_file.clone();
        let mut duplicate = overlapping_notes
            .section_headers
            .get(note_index)
            .unwrap()
            .clone();
        duplicate.index = u32::try_from(overlapping_notes.section_headers.len()).unwrap();
        overlapping_notes.section_headers.push(duplicate);
        assert!(
            validate_derivable_note_segment(&overlapping_notes, &note_program, false, &[]).is_err()
        );

        let mut nonzero_gap = note_file.clone();
        let mut shifted = nonzero_gap.section_headers.get(note_index).unwrap().clone();
        shifted.offset += 1;
        shifted.address += 1;
        nonzero_gap.section_headers = vec![shifted.clone()];
        let gap_offset = usize::try_from(note_program.offset).unwrap();
        *nonzero_gap.bytes.to_mut().get_mut(gap_offset).unwrap() = 1;
        let mut gap_program = note_program.clone();
        gap_program.file_size = shifted.size + 1;
        gap_program.memory_size = shifted.size + 1;
        assert!(validate_derivable_note_segment(&nonzero_gap, &gap_program, false, &[]).is_err());

        let mut nobits_note = note_file.clone();
        nobits_note
            .section_headers
            .get_mut(note_index)
            .unwrap()
            .section_type = ElfSectionType::Nobits;
        assert!(validate_derivable_note_segment(&nobits_note, &note_program, false, &[]).is_err());

        note_program.flags = ElfSegmentFlags::PF_R;
        assert!(validate_derivable_note_segment(&note_file, &note_program, false, &[]).is_err());

        let section = note_file.section_headers.get(note_index).unwrap();
        let relro = ElfProgramHeader {
            index: 0,
            segment_type: ElfSegmentType::GnuRelro,
            flags: ElfSegmentFlags::PF_R,
            offset: section.offset,
            virtual_address: section.address,
            physical_address: section.address,
            file_size: section.size,
            memory_size: section.size,
            align: 1,
        };
        assert!(validate_derivable_relro_segment(&note_file, &relro).is_ok());

        let mut malformed_relro = relro.clone();
        malformed_relro.flags = ElfSegmentFlags::PF_W;
        assert!(validate_derivable_relro_segment(&note_file, &malformed_relro).is_err());
        malformed_relro = relro.clone();
        malformed_relro.offset = 0;
        malformed_relro.virtual_address = u64::MAX - 1;
        malformed_relro.physical_address = malformed_relro.virtual_address;
        malformed_relro.file_size = 1;
        malformed_relro.memory_size = 1;
        assert!(validate_derivable_relro_segment(&note_file, &malformed_relro).is_err());
        malformed_relro = relro.clone();
        malformed_relro.offset = malformed_relro.offset.saturating_sub(1);
        malformed_relro.virtual_address = malformed_relro.virtual_address.saturating_sub(1);
        malformed_relro.file_size += 1;
        malformed_relro.memory_size += 1;
        assert!(validate_derivable_relro_segment(&note_file, &malformed_relro).is_err());

        let mut unprojected_relro = note_file.clone();
        unprojected_relro
            .section_headers
            .get_mut(note_index)
            .unwrap()
            .section_type = ElfSectionType::Symtab;
        assert!(validate_derivable_relro_segment(&unprojected_relro, &relro).is_err());

        malformed_relro = relro;
        malformed_relro.file_size += 1;
        malformed_relro.memory_size += 1;
        assert!(validate_derivable_relro_segment(&note_file, &malformed_relro).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one synthetic graph covers native group and paired-relocation validation"
    )]
    fn projected_groups_relaxations_and_segment_edges_are_covered() {
        let mut group_file = simple_relocatable_file(TargetSpec::x86_64());
        let mut null = section_header(0, ElfSectionType::Null);
        null.name = None;
        let mut group_header = section_header(1, ElfSectionType::Group);
        group_header.link = 3;
        group_header.info = 1;
        let mut member_header = section_header(2, ElfSectionType::Progbits);
        member_header.flags = ElfSectionFlags::SHF_GROUP;
        group_file.section_headers = vec![null, group_header, member_header];
        group_file.sections = vec![
            ElfSection {
                header_index: 0,
                data: Vec::new(),
            },
            ElfSection {
                header_index: 1,
                data: vec![1, 0, 0, 0, 2, 0, 0, 0],
            },
            ElfSection {
                header_index: 2,
                data: vec![0],
            },
        ];

        let (mut group_module, group, member, signature) = group_projection_module();
        let section_ids = [(1, group), (2, member)];
        let symbol_ids = [(3, 1, signature)];
        assert_eq!(
            add_projected_section_groups(&mut group_module, &group_file, &section_ids, &symbol_ids)
                .unwrap()
                .len(),
            1
        );

        for payload in [
            vec![2, 0, 0, 0, 2, 0, 0, 0],
            vec![1, 0, 0, 0, 1, 0, 0, 0],
            vec![1, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0],
            vec![1, 0, 0, 0],
        ] {
            let mut malformed = group_file.clone();
            malformed
                .sections
                .iter_mut()
                .find(|section| section.header_index == 1)
                .unwrap()
                .data = payload;
            let (mut module, variant_group, variant_member, variant_signature) =
                group_projection_module();
            assert!(
                add_projected_section_groups(
                    &mut module,
                    &malformed,
                    &[(1, variant_group), (2, variant_member)],
                    &[(3, 1, variant_signature)]
                )
                .is_err()
            );
        }

        let mut missing_group_flag = group_file.clone();
        missing_group_flag
            .section_headers
            .iter_mut()
            .find(|header| header.index == 2)
            .unwrap()
            .flags = ElfSectionFlags::empty();
        let (mut module, variant_group, variant_member, variant_signature) =
            group_projection_module();
        assert!(
            add_projected_section_groups(
                &mut module,
                &missing_group_flag,
                &[(1, variant_group), (2, variant_member)],
                &[(3, 1, variant_signature)]
            )
            .is_err()
        );

        let mut ungrouped = group_file.clone();
        ungrouped.section_headers.remove(1);
        ungrouped.sections.remove(1);
        ungrouped
            .section_headers
            .iter_mut()
            .find(|header| header.index == 2)
            .unwrap()
            .index = 1;
        ungrouped
            .sections
            .iter_mut()
            .find(|section| section.header_index == 2)
            .unwrap()
            .header_index = 1;
        let (mut module, variant_group, _, _) = group_projection_module();
        assert!(
            add_projected_section_groups(&mut module, &ungrouped, &[(1, variant_group)], &[])
                .is_err()
        );

        let mut riscv_module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        riscv_module.set_kind(ObjectKind::Relocatable);
        let name = riscv_module.intern(".data").unwrap();
        let section = riscv_module
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::data(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let symbol = riscv_module
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: Some(section),
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let mut riscv_file = simple_relocatable_file(TargetSpec::riscv64());
        let raw_section = riscv_file
            .section_headers
            .iter()
            .find(|header| header.section_type == ElfSectionType::Progbits)
            .unwrap()
            .index;
        let table_index = u32::try_from(riscv_file.section_headers.len()).unwrap();
        let mut table = section_header(table_index, ElfSectionType::Rela);
        table.info = raw_section;
        table.link = 99;
        riscv_file.section_headers.push(table);
        let mut primary = relocation(table_index, 1);
        primary.relocation_type = ElfRelocationType::from_raw(1);
        let mut relax = relocation(table_index, 0);
        relax.index = 1;
        relax.relocation_type = ElfRelocationType::RRiscvRelax;
        riscv_file.relocations = vec![primary, relax.clone()];
        assert!(
            add_projected_relocations(
                &mut riscv_module,
                &riscv_file,
                &[(raw_section, section)],
                &[(99, 1, symbol)]
            )
            .is_ok()
        );

        let mut align_file = riscv_file.clone();
        let mut align = relocation(table_index, 0);
        align.relocation_type = ElfRelocationType::RRiscvAlign;
        align.addend = Some(4);
        align_file.relocations = vec![align];
        let relocation_count = riscv_module.relocation_count();
        add_projected_relocations(
            &mut riscv_module,
            &align_file,
            &[(raw_section, section)],
            &[],
        )
        .unwrap();
        let (align_id, align_relocation) =
            riscv_module.relocations().nth(relocation_count).unwrap();
        assert_eq!(riscv_module.relocation_width(align_id), None);
        assert_eq!(
            riscv_module.symbol(align_relocation.symbol).kind,
            SymbolKind::Section
        );
        assert_eq!(
            riscv_module.relocation_explicit_addend(align_id),
            Some(true)
        );

        let cached_section_symbol = align_relocation.symbol;
        riscv_module
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 0,
                section: Some(section),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let relocation_count = riscv_module.relocation_count();
        add_projected_relocations(
            &mut riscv_module,
            &align_file,
            &[(raw_section, section)],
            &[],
        )
        .unwrap();
        assert_eq!(
            riscv_module
                .relocations()
                .nth(relocation_count)
                .unwrap()
                .1
                .symbol,
            cached_section_symbol
        );

        let mut unpaired = riscv_file;
        unpaired.relocations = vec![relax];
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        let name = module.intern(".data").unwrap();
        let projected = module
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0x80],
                size: 1,
            })
            .unwrap();
        assert!(
            add_projected_relocations(&mut module, &unpaired, &[(raw_section, projected)], &[])
                .is_err()
        );
        assert!(
            project_relocation_width_at(&module, projected, 0, 60, RelocKind::Other(60)).is_err()
        );
    }

    #[test]
    fn projected_segment_helpers_reject_unmodeled_bytes_and_empty_overlays() {
        let mut file = ElfFile::parse_owned(hello_bytes()).unwrap();
        let section_ids = file
            .section_headers
            .iter()
            .filter(|header| should_project_section(header))
            .enumerate()
            .map(|(index, header)| {
                (
                    header.index,
                    SectionId::from_raw(u32::try_from(index).unwrap()),
                )
            })
            .collect::<Vec<_>>();
        let mut module = file.to_oir().unwrap();
        let load = file
            .program_headers
            .iter()
            .find(|header| header.segment_type == ElfSegmentType::Load)
            .unwrap()
            .clone();
        let mut alias = section_header(
            u32::try_from(file.section_headers.len()).unwrap(),
            ElfSectionType::Strtab,
        );
        alias.offset = load.offset;
        alias.size = 1;
        file.section_headers.push(alias.clone());
        file.sections.push(ElfSection {
            header_index: alias.index,
            data: vec![0],
        });
        assert!(add_projected_segments(&mut module, &file, &section_ids).is_err());

        let outside = file
            .section_headers
            .iter()
            .find(|header| header.offset >= load.offset.saturating_add(load.file_size))
            .unwrap();
        assert!(validate_projected_load_file_gaps(&file, &load, &[outside.index], 0).is_err());

        let mut one_byte = load;
        one_byte.offset = 0;
        one_byte.file_size = 1;
        assert!(validate_projected_load_file_gaps(&file, &one_byte, &[], 0).is_err());

        let overlay = ElfProgramHeader {
            index: 0,
            segment_type: ElfSegmentType::Note,
            flags: ElfSegmentFlags::PF_R,
            offset: 0,
            virtual_address: 0,
            physical_address: 0,
            file_size: 1,
            memory_size: 1,
            align: 1,
        };
        assert!(projected_overlay_sections(&file, &[], &overlay).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one TLS projection matrix keeps related malformed native states together"
    )]
    fn projected_tls_rejects_malformed_headers_and_skips_stale_section_ids() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());

        let mut relocatable = tls_file();
        relocatable.header.file_type = ElfType::Relocatable;
        assert!(add_projected_tls_template(&mut module, &relocatable, &[]).is_err());

        let mut duplicate = tls_file();
        let header = duplicate
            .program_headers
            .iter()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap()
            .clone();
        duplicate.program_headers.push(header);
        assert!(add_projected_tls_template(&mut module, &duplicate, &[]).is_err());

        let mut oversized = tls_file();
        let header = oversized
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap();
        header.file_size = header.memory_size + 1;
        assert!(add_projected_tls_template(&mut module, &oversized, &[]).is_err());

        let mut bad_align = tls_file();
        bad_align
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap()
            .align = 3;
        assert!(add_projected_tls_template(&mut module, &bad_align, &[]).is_err());

        let mut incongruent = tls_file();
        let header = incongruent
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap();
        header.offset = 0;
        header.virtual_address = 1;
        assert!(add_projected_tls_template(&mut module, &incongruent, &[]).is_err());

        let mut source = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        source.set_tls_template(TlsTemplate {
            address: 0x40_1000,
            file_size: 1,
            memory_size: 1,
            align: 1,
        });
        let name = source.intern(".tdata").unwrap();
        source
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: 1,
                flags: SectionFlags::data().with_tls(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        let valid_tls = ElfFile::parse_owned(write(&source).unwrap()).unwrap();

        let mut file_range = valid_tls.clone();
        let file_len = u64::try_from(file_range.bytes.len()).unwrap();
        let header = file_range
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap();
        header.offset = file_len;
        assert!(file_range.to_oir().is_err());

        let mut section_alignment = valid_tls.clone();
        section_alignment
            .section_headers
            .iter_mut()
            .find(|header| header.flags.contains(ElfSectionFlags::SHF_TLS))
            .unwrap()
            .address_align = 2;
        assert!(section_alignment.to_oir().is_err());

        let mut nobits_overlap = valid_tls.clone();
        nobits_overlap
            .section_headers
            .iter_mut()
            .find(|header| header.flags.contains(ElfSectionFlags::SHF_TLS))
            .unwrap()
            .section_type = ElfSectionType::Nobits;
        assert!(nobits_overlap.to_oir().is_err());

        let mut short_file_range = valid_tls.clone();
        short_file_range
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap()
            .file_size = 0;
        assert!(short_file_range.to_oir().is_err());

        let mut executable_tls = valid_tls.clone();
        executable_tls
            .section_headers
            .iter_mut()
            .find(|header| header.flags.contains(ElfSectionFlags::SHF_TLS))
            .unwrap()
            .flags
            .insert(ElfSectionFlags::SHF_EXECINSTR);
        executable_tls
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap()
            .flags
            .insert(ElfSegmentFlags::PF_X);
        assert!(executable_tls.to_oir().is_err());

        let mut empty_offset = tls_file();
        empty_offset
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap()
            .offset = 8;
        assert!(add_projected_tls_template(&mut module, &empty_offset, &[]).is_err());

        let mut permissions = tls_file();
        permissions
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap()
            .flags
            .insert(ElfSegmentFlags::PF_W);
        assert!(add_projected_tls_template(&mut module, &permissions, &[]).is_err());

        let mut outside = valid_tls.clone();
        let tls_section_index = outside
            .section_headers
            .iter()
            .find(|header| header.flags.contains(ElfSectionFlags::SHF_TLS))
            .unwrap()
            .index;
        let header = outside
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Tls)
            .unwrap();
        header.virtual_address = header.virtual_address.saturating_add(header.align.max(1));
        let section_name = module.intern(".tdata").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(
            add_projected_tls_template(&mut module, &outside, &[(tls_section_index, section)])
                .is_err()
        );

        let mut initialized_without_tls_section =
            ElfFile::parse_owned(write(&source).unwrap()).unwrap();
        let section_index = initialized_without_tls_section
            .section_headers
            .iter_mut()
            .find(|header| header.flags.contains(ElfSectionFlags::SHF_TLS))
            .map(|header| {
                header.flags.remove(ElfSectionFlags::SHF_TLS);
                header.index
            })
            .unwrap();
        let mut no_tls_section = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = no_tls_section.intern(".data").unwrap();
        let section = no_tls_section
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0x40_1000,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![1],
                size: 1,
            })
            .unwrap();
        assert!(
            add_projected_tls_template(
                &mut no_tls_section,
                &initialized_without_tls_section,
                &[(section_index, section)],
            )
            .is_err()
        );

        let mut symbol_source = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        symbol_source.set_kind(ObjectKind::Relocatable);
        let name = symbol_source.intern(".data").unwrap();
        let data = symbol_source
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0],
                size: 1,
            })
            .unwrap();
        let name = symbol_source.intern("not_tls").unwrap();
        symbol_source
            .add_symbol(SymbolEntry {
                name,
                value: 0,
                size: 1,
                section: Some(data),
                kind: SymbolKind::Object,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let mut invalid_tls_symbol = ElfFile::parse_owned(write(&symbol_source).unwrap()).unwrap();
        invalid_tls_symbol
            .symbols
            .iter_mut()
            .find(|symbol| symbol.name.as_deref() == Some(b"not_tls"))
            .unwrap()
            .symbol_type = ElfSymbolType::Tls;
        assert!(invalid_tls_symbol.to_oir().is_err());

        let valid = tls_file();
        let stale = [(u32::MAX, SectionId::from_raw(0))];
        assert!(add_projected_tls_template(&mut module, &valid, &stale).is_ok());
        assert_eq!(module.tls_template().unwrap().memory_size, 8);
    }

    #[test]
    fn parses_and_projects_self_emitted_elf() {
        let bytes = hello_bytes();
        let file = ElfFile::parse(&bytes).unwrap();
        assert_eq!(file.ident.class, PtrWidth::W64);
        assert_eq!(file.ident.endian, Endianness::Little);
        assert_eq!(file.header.machine, ElfMachine::X86_64);
        assert_eq!(file.to_bytes().unwrap(), bytes);
        let module = file.to_oir().unwrap();
        assert_eq!(module.format(), BinaryFormat::Elf);
        assert_eq!(module.entry(), Some(0x40_1000));
    }

    #[test]
    fn parsed_bytes_can_borrow_or_own() {
        let bytes = hello_bytes();
        let file = ElfFile::parse(&bytes).unwrap();
        assert!(core::ptr::eq(file.as_bytes().as_ptr(), bytes.as_ptr()));
        assert_eq!(file.clone().into_bytes().as_ref(), bytes.as_slice());

        let owned = ElfFile::parse_owned(bytes.clone()).unwrap();
        assert_eq!(owned.as_bytes(), bytes.as_slice());
        assert_eq!(owned.clone().into_bytes().as_ref(), bytes.as_slice());
        assert_eq!(owned.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn from_oir_uses_native_parser() {
        let module = samples::hello_world_aarch64_linux().unwrap();
        let file = ElfFile::from_oir(&module).unwrap();
        assert_eq!(file.header.machine, ElfMachine::Aarch64);
        assert_ne!(file.program_headers.len(), 0);
        assert_ne!(file.section_headers.len(), 0);
    }

    #[test]
    fn rejects_bad_ident_and_small_entries() {
        assert!(usize_from_u64_with_max(2, "usize", 1).is_err());

        assert!(ElfFile::parse(&[]).is_err());
        assert!(ElfFile::parse_owned(Vec::new()).is_err());
        let mut bytes = hello_bytes();
        *bytes.get_mut(0).unwrap() = 0;
        assert!(ElfFile::parse(&bytes).is_err());

        let mut bytes = hello_bytes();
        *bytes.get_mut(4).unwrap() = 3;
        assert!(ElfFile::parse(&bytes).is_err());

        let mut bytes = hello_bytes();
        *bytes.get_mut(5).unwrap() = 3;
        assert!(ElfFile::parse(&bytes).is_err());

        let mut bytes = hello_bytes();
        *bytes.get_mut(6).unwrap() = 0;
        assert!(ElfFile::parse(&bytes).is_err());

        let mut bytes = hello_bytes();
        patch(&mut bytes, 52, &1_u16.to_le_bytes());
        assert!(ElfFile::parse(&bytes).is_err());
    }

    #[test]
    fn raw_wrappers_expose_values() {
        macro_rules! assert_enum {
            ($ty:ty, default $default:expr, values [$($value:expr),+ $(,)?]) => {{
                assert_eq!(<$ty>::default().raw(), $default);
                $(
                    let wrapped = <$ty>::from($value);
                    assert_eq!(wrapped.raw(), $value);
                    assert_eq!(<$ty>::from(wrapped.raw()).raw(), $value);
                    assert_eq!(wrapped, <$ty>::from($value));
                    assert_eq!(wrapped.partial_cmp(&<$ty>::from($value)), Some(Ordering::Equal));
                    assert_eq!(wrapped.cmp(&<$ty>::from($value)), Ordering::Equal);
                    assert_eq!(hash_value(wrapped), hash_value(<$ty>::from($value)));
                )+
            }};
        }

        assert_enum!(ElfType, default 0, values [0_u16, 1, 2, 3, 4, 0xfeff]);
        assert_enum!(
            ElfMachine,
            default 0,
            values [0_u16, 3, 8, 20, 21, 40, 62, 183, 220, 243, 258, 390, 999]
        );
        assert_enum!(
            ElfOsAbi,
            default 0,
            values [0_u8, 1, 2, 3, 6, 7, 8, 9, 12, 64, 255]
        );
        assert_enum!(
            ElfSegmentType,
            default 0,
            values [0_u32, 1, 2, 4, 0x7000_0000]
        );
        assert_enum!(ElfSegmentFlags, default 0, values [0_u32, 7]);
        assert_enum!(
            ElfSectionType,
            default 0,
            values [0_u32, 1, 2, 3, 4, 6, 7, 8, 9, 11, 0x7000_0000]
        );
        assert_enum!(ElfSectionFlags, default 0, values [0_u64, 6]);
        assert_enum!(ElfSymbolBind, default 0, values [0_u8, 1, 2, 13]);
        assert_enum!(
            ElfSymbolType,
            default 0,
            values [0_u8, 1, 2, 3, 4, 5, 6, 15]
        );
        assert_enum!(
            ElfSymbolVisibility,
            default 0,
            values [0_u8, 1, 2, 3, 7]
        );
        assert_enum!(ElfRelocationType, default 0, values [0_u32, 42]);
        assert_enum!(
            ElfDynamicTag,
            default 0,
            values [
                0_i64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
                19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, -1
            ]
        );
        assert_enum!(ElfNoteType, default 0, values [0_u32, 1]);
        assert!(ElfType::from(1) < ElfType::from(2));
    }

    fn hash_value<T: Hash>(value: T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn cleanroom_elf_constants_round_trip() {
        assert_eq!(ElfType::default(), ElfType::None);
        assert_eq!(ElfType::from_raw(1), ElfType::Relocatable);
        assert_eq!(ElfType::from_raw(2), ElfType::Executable);
        assert_eq!(ElfType::from_raw(3), ElfType::Dynamic);
        assert_eq!(ElfType::from_raw(4), ElfType::Core);
        assert_eq!(ElfType::from_raw(0xfe00), ElfType::Loos);
        assert_eq!(ElfType::from_raw(0xfffe).raw(), 0xfffe);

        assert_eq!(ElfMachine::default(), ElfMachine::None);
        assert_eq!(ElfMachine::X86.raw(), 3);
        assert_eq!(ElfMachine::X86_64.raw(), 62);
        assert_eq!(ElfMachine::Arm.raw(), 40);
        assert_eq!(ElfMachine::Aarch64.raw(), 183);
        assert_eq!(ElfMachine::Riscv.raw(), 243);
        assert_eq!(ElfMachine::Mips.raw(), 8);
        assert_eq!(ElfMachine::PowerPc.raw(), 20);
        assert_eq!(ElfMachine::PowerPc64.raw(), 21);
        assert_eq!(ElfMachine::S390.raw(), 22);
        assert_eq!(ElfMachine::LoongArch.raw(), 258);
        assert_eq!(ElfMachine::Mcore, ElfMachine::Rce);
        assert_eq!(ElfMachine::from_raw(0x7777).raw(), 0x7777);

        assert_eq!(ElfOsAbi::default(), ElfOsAbi::SystemV);
        assert_eq!(ElfOsAbi::from_raw(3), ElfOsAbi::Gnu);
        assert_eq!(ElfOsAbi::from_raw(255), ElfOsAbi::Standalone);

        assert_eq!(ElfClass::Class32.raw(), 1);
        assert_eq!(ElfClass::Class64.raw(), 2);
        assert_eq!(ElfDataEncoding::Little.raw(), 1);
        assert_eq!(ElfDataEncoding::Big.raw(), 2);
        assert_eq!(ElfVersion::Current.raw(), 1);
        assert_eq!(ElfIdentField::Nident.raw(), 16);

        assert_eq!(ElfSegmentType::Load.raw(), 1);
        assert_eq!(ElfSegmentType::Dynamic.raw(), 2);
        assert_eq!(ElfSegmentType::Note.raw(), 4);
        assert_eq!(ElfSegmentType::Tls.raw(), 7);
        assert_eq!(ElfSegmentType::GnuRelro.raw(), 0x6474_e552);
        assert_eq!(ElfSegmentType::GnuProperty.raw(), 0x6474_e553);

        assert_eq!(ElfSectionType::Progbits.raw(), 1);
        assert_eq!(ElfSectionType::Symtab.raw(), 2);
        assert_eq!(ElfSectionType::Strtab.raw(), 3);
        assert_eq!(ElfSectionType::Rela.raw(), 4);
        assert_eq!(ElfSectionType::Nobits.raw(), 8);
        assert_eq!(ElfSectionType::Rel.raw(), 9);
        assert_eq!(ElfSectionType::Group.raw(), 17);
        assert_eq!(ElfSectionType::LlvmAddrsig.raw(), 0x6fff_4c03);
        assert_eq!(
            ElfSectionType::ArmAttributes,
            ElfSectionType::RiscvAttributes
        );
        assert_eq!(ElfSectionType::ArmExidx, ElfSectionType::X8664Unwind);

        assert_eq!(ElfSectionIndex::Undef.raw(), 0);
        assert_eq!(ElfSectionIndex::Abs.raw(), 0xfff1);
        assert_eq!(ElfSectionIndex::Common.raw(), 0xfff2);
        assert_eq!(ElfSectionIndex::Xindex.raw(), 0xffff);

        assert_eq!(ElfSymbolBind::Local.raw(), 0);
        assert_eq!(ElfSymbolBind::Global.raw(), 1);
        assert_eq!(ElfSymbolBind::Weak.raw(), 2);
        assert_eq!(ElfSymbolBind::GnuUnique.raw(), 10);

        assert_eq!(ElfSymbolType::NoType.raw(), 0);
        assert_eq!(ElfSymbolType::Object.raw(), 1);
        assert_eq!(ElfSymbolType::Function.raw(), 2);
        assert_eq!(ElfSymbolType::Section.raw(), 3);
        assert_eq!(ElfSymbolType::File.raw(), 4);
        assert_eq!(ElfSymbolType::Common.raw(), 5);
        assert_eq!(ElfSymbolType::Tls.raw(), 6);
        assert_eq!(ElfSymbolType::GnuIfunc.raw(), 10);

        assert_eq!(ElfSymbolVisibility::Default.raw(), 0);
        assert_eq!(ElfSymbolVisibility::Internal.raw(), 1);
        assert_eq!(ElfSymbolVisibility::Hidden.raw(), 2);
        assert_eq!(ElfSymbolVisibility::Protected.raw(), 3);

        assert_eq!(ElfRelocationType::None.raw(), 0);
        assert_eq!(ElfRelocationType::RX866464.raw(), 1);
        assert_eq!(ElfRelocationType::RX8664Pc32.raw(), 2);
        assert_eq!(ElfRelocationType::RAarch64Prel32.raw(), 261);
        assert_eq!(ElfRelocationType::RRiscvRelax, ElfRelocationType::RPpc64Toc);
        assert_eq!(ElfRelocationType::from_raw(999).raw(), 999);

        assert_eq!(ElfDynamicTag::Null.raw(), 0);
        assert_eq!(ElfDynamicTag::Needed.raw(), 1);
        assert_eq!(ElfDynamicTag::Flags.raw(), 30);
        assert_eq!(ElfNoteType::GnuPropertyType0.raw(), 5);
        assert_eq!(ElfMipsOptionKind::Pad.raw(), 3);
        assert_eq!(ElfHeaderFlags::EF_ARC_CPU_ARCV2HS.raw(), 6);
    }

    #[test]
    fn lossless_flags_operations_cover_all_flag_types() {
        macro_rules! assert_flag_ops {
            ($ty:ty, $a:expr, $b:expr) => {{
                let empty = <$ty>::empty();
                assert!(empty.is_empty());
                assert_eq!(empty, <$ty>::default());
                assert_eq!(empty.raw(), 0);
                assert!(empty.contains(empty));
                assert!(!empty.intersects(empty));

                let a = <$ty>::from_raw($a);
                let b = <$ty>::from_raw($b);
                assert!(!a.is_empty());
                assert_eq!(a, <$ty>::from($a));

                let mut combined = a | b;
                assert_eq!(combined.raw(), $a | $b);
                assert_eq!(combined.bits(), $a | $b);
                assert!(combined.contains(a));
                assert!(combined.contains(b));
                assert!(combined.intersects(a));
                assert!(!a.intersects(b));

                combined.remove(b);
                assert_eq!(combined, a);
                combined.insert(b);
                assert_eq!(combined.raw(), $a | $b);

                combined &= a;
                assert_eq!(combined, a);
                combined |= b;
                assert_eq!(combined.raw(), $a | $b);
                assert_eq!((combined & b), b);
                assert_eq!((combined ^ a), b);

                combined ^= b;
                assert_eq!(combined, a);
                assert_eq!((!a).raw(), !$a);
            }};
        }

        assert_flag_ops!(ElfSegmentFlags, 0x1_u32, 0x4_u32);
        assert_flag_ops!(ElfSectionFlags, 0x2_u64, 0x4_u64);
        assert_flag_ops!(ElfDynamicFlags, 0x1_u64, 0x8_u64);
        assert_flag_ops!(ElfGroupFlags, 0x1_u32, 0x10_u32);
        assert_flag_ops!(ElfHeaderFlags, 0x1_u64, 0x20_u64);
    }

    #[test]
    fn truncated_inputs_cover_private_read_boundaries() {
        let hello = hello_bytes();
        assert_all_truncated_prefixes_fail(&hello);

        let program_tables = program_dynamic_and_note_elf64();
        assert_all_truncated_prefixes_fail(&program_tables);

        let samples = samples::structural_samples().unwrap();
        for (name, module) in samples {
            if matches!(name.as_str(), "x86_64" | "aarch64_be" | "i386" | "powerpc") {
                let bytes = write(&module).unwrap();
                assert_all_truncated_prefixes_fail(&bytes);
            }
        }
    }

    #[test]
    fn mutated_inputs_cover_private_error_boundaries() {
        let mut fixtures = Vec::new();
        fixtures.push(hello_bytes());
        fixtures.push(program_dynamic_and_note_elf64());
        let samples = samples::structural_samples().unwrap();
        for (name, module) in samples {
            if matches!(name.as_str(), "x86_64" | "aarch64_be" | "i386" | "powerpc") {
                fixtures.push(write(&module).unwrap());
            }
        }

        for bytes in fixtures {
            for offset in 0..bytes.len() {
                for value in [0_u8, 0xff] {
                    let original = *bytes.get(offset).unwrap();
                    if original == value {
                        continue;
                    }
                    let mut mutated = bytes.clone();
                    *mutated.get_mut(offset).unwrap() = value;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "mutation fuzz test only verifies parsing and lowering do not panic"
                    )]
                    let _ = ElfFile::parse(&mutated).and_then(|file| file.to_oir());
                }
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single fixture exercises native ELF32 and edge helper coverage"
    )]
    fn native_edge_paths_are_covered() {
        let elf32 = minimal_elf32(ElfMachine::Other(0xffff));
        let parsed = ElfFile::parse(&elf32).unwrap();
        assert_eq!(parsed.ident.class, PtrWidth::W32);
        assert_eq!(parsed.header.machine, ElfMachine::from_raw(0xffff));
        assert_eq!(
            parsed.to_oir().unwrap().target().arch,
            Architecture::Other(0xffff)
        );
        let z80 = minimal_elf32(ElfMachine::Z80);
        let z80 = ElfFile::parse(&z80).unwrap().to_oir().unwrap();
        assert_eq!(z80.target().arch, Architecture::Z80);
        assert_eq!(z80.target().ptr_width, PtrWidth::W16);
        assert!(
            validate_entry_sizes(
                PtrWidth::W16,
                u16::try_from(elf32::EHDR_SIZE).unwrap(),
                1,
                u16::try_from(elf32::PHDR_SIZE).unwrap(),
                1,
                u16::try_from(elf32::SHDR_SIZE).unwrap()
            )
            .is_ok()
        );

        let mut bad_version = elf32.clone();
        patch(&mut bad_version, 20, &2_u32.to_le_bytes());
        assert!(ElfFile::parse(&bad_version).is_err());

        let mut invalid_program_entry_size = elf32.clone();
        patch(&mut invalid_program_entry_size, 42, &1_u16.to_le_bytes());
        patch(&mut invalid_program_entry_size, 44, &1_u16.to_le_bytes());
        assert!(ElfFile::parse(&invalid_program_entry_size).is_err());

        let mut invalid_section_entry_size = elf32.clone();
        patch(&mut invalid_section_entry_size, 46, &1_u16.to_le_bytes());
        patch(&mut invalid_section_entry_size, 48, &1_u16.to_le_bytes());
        assert!(ElfFile::parse(&invalid_section_entry_size).is_err());

        let mut changed = parsed.clone();
        changed.header.entry = 1;
        assert!(changed.to_bytes().is_err());

        let program_tables = program_dynamic_and_note_elf64();
        let file = ElfFile::parse(&program_tables).unwrap();
        assert_eq!(file.dynamic_entries.len(), 1);
        assert_eq!(file.notes.len(), 1);

        let mut symbol32 = Vec::new();
        push_u32(&mut symbol32, 1);
        push_u32(&mut symbol32, 0x1234);
        push_u32(&mut symbol32, 4);
        symbol32.push((2 << 4) | 3);
        symbol32.push(2);
        push_u16(&mut symbol32, 1);
        let mut materialized_names = 0;
        let symbol = read_native_symbol(
            &symbol32,
            NativeSymbolRead {
                endian: Endianness::Little,
                width: PtrWidth::W32,
                table_section: 7,
                strtab: Some(b"\0sym\0"),
            },
            1,
            &mut materialized_names,
        )
        .unwrap();
        assert_eq!(symbol.bind, ElfSymbolBind::from_raw(2));
        assert_eq!(symbol.symbol_type, ElfSymbolType::from_raw(3));
        let symbol = read_native_symbol(
            &symbol32,
            NativeSymbolRead {
                endian: Endianness::Little,
                width: PtrWidth::W16,
                table_section: 7,
                strtab: Some(b"\0sym\0"),
            },
            1,
            &mut materialized_names,
        )
        .unwrap();
        assert_eq!(symbol.value, 0x1234);

        let mut rel32 = Vec::new();
        push_u32(&mut rel32, 4);
        push_u32(&mut rel32, 1 << 8);
        let rel = read_native_relocation(
            &rel32,
            Endianness::Little,
            PtrWidth::W32,
            Architecture::X86,
            ElfSectionType::Rel,
            2,
            0,
        )
        .unwrap();
        assert_eq!(rel.addend, None);
        let rel = read_native_relocation(
            &rel32,
            Endianness::Little,
            PtrWidth::W16,
            Architecture::X86,
            ElfSectionType::Rel,
            2,
            0,
        )
        .unwrap();
        assert_eq!(rel.symbol, 1);

        let mut relocation_header = section_header(2, ElfSectionType::Rel);
        relocation_header.size = native_relocation_size(ElfSectionType::Rel, PtrWidth::W16);
        let relocs = read_native_relocations(
            &rel32,
            Endianness::Little,
            PtrWidth::W16,
            Architecture::X86,
            &[relocation_header],
        )
        .unwrap();
        assert_eq!(relocs.len(), 1);
        assert_eq!(relocs.first().unwrap().offset, 4);

        let mut rel64 = Vec::new();
        push_u64(&mut rel64, 8);
        push_u64(&mut rel64, 1_u64 << 32);
        let rel = read_native_relocation(
            &rel64,
            Endianness::Little,
            PtrWidth::W64,
            Architecture::X86_64,
            ElfSectionType::Rel,
            3,
            0,
        )
        .unwrap();
        assert_eq!(rel.addend, None);

        let mut dyn32 = Vec::new();
        push_u32(&mut dyn32, u32::MAX);
        push_u32(&mut dyn32, 9);
        let dynamic = read_dynamic_entries(
            &dyn32,
            Endianness::Little,
            PtrWidth::W16,
            ElfDynamicSource::Section(1),
        )
        .unwrap();
        assert_eq!(dynamic.first().unwrap().tag, ElfDynamicTag::from_raw(-1));

        let non_strtab = [ElfSectionHeader {
            index: 0,
            name_offset: 0,
            name: None,
            section_type: ElfSectionType::Null,
            flags: ElfSectionFlags::from_raw(0),
            address: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            address_align: 0,
            entry_size: 0,
        }];
        assert!(linked_string_table(&[], &non_strtab, 0).is_none());
        assert_eq!(native_sym_size(PtrWidth::W16), elf32::SYM_SIZE);
        assert_eq!(native_sym_size(PtrWidth::W8), elf32::SYM_SIZE);
        assert_eq!(
            native_relocation_size(ElfSectionType::Rel, PtrWidth::W16),
            elf32::REL_SIZE
        );
        assert_eq!(
            native_relocation_size(ElfSectionType::Rel, PtrWidth::W8),
            elf32::REL_SIZE
        );
        assert_eq!(
            native_relocation_size(ElfSectionType::Rela, PtrWidth::W16),
            elf32::RELA_SIZE
        );
        assert_eq!(
            native_relocation_size(ElfSectionType::Rel, PtrWidth::W32),
            elf32::REL_SIZE
        );
        assert_eq!(
            native_relocation_size(ElfSectionType::Rel, PtrWidth::W64),
            elf64::REL_SIZE
        );
        assert_eq!(
            native_relocation_size(ElfSectionType::Null, PtrWidth::W64),
            0
        );
        assert!(read_range(&[], u64::MAX, 1).is_err());
        assert!(require_entry_size(1, 2, "entry").is_err());
        assert!(entry_count(3, 2, "count").is_err());
        assert_eq!(split_relocation_info(PtrWidth::W16, 0x1234), (0x12, 0x34));
        assert_eq!(split_relocation_info(PtrWidth::W8, 0x1234), (0x12, 0x34));
        assert_eq!(align_up(7, 1), 7);
        assert_eq!(
            machine_arch(ElfMachine::Arm.raw(), PtrWidth::W32),
            Architecture::Arm
        );
        assert_eq!(
            machine_arch(ElfMachine::Alpha.raw(), PtrWidth::W64),
            Architecture::Alpha
        );
        assert_eq!(
            machine_arch(ElfMachine::Ia64.raw(), PtrWidth::W64),
            Architecture::Ia64
        );
        assert_eq!(
            machine_arch(ElfMachine::Riscv.raw(), PtrWidth::W64),
            Architecture::Riscv64
        );
        assert_eq!(
            machine_arch(ElfMachine::Riscv.raw(), PtrWidth::W32),
            Architecture::Riscv32
        );
        assert_eq!(
            machine_arch(ElfMachine::Riscv.raw(), PtrWidth::W16),
            Architecture::Riscv32
        );
        assert_eq!(
            machine_arch(ElfMachine::PowerPc64.raw(), PtrWidth::W64),
            Architecture::PowerPc64
        );
        assert_eq!(
            machine_arch(ElfMachine::Parisc.raw(), PtrWidth::W32),
            Architecture::PaRisc
        );
        assert_eq!(
            machine_arch(ElfMachine::Parisc.raw(), PtrWidth::W16),
            Architecture::PaRisc
        );
        assert_eq!(
            machine_arch(ElfMachine::Parisc.raw(), PtrWidth::W64),
            Architecture::PaRisc64
        );
        assert_eq!(
            machine_arch(ElfMachine::S390.raw(), PtrWidth::W64),
            Architecture::S390x
        );
        assert_eq!(
            machine_arch(ElfMachine::Mips.raw(), PtrWidth::W32),
            Architecture::Mips
        );
        assert_eq!(
            machine_arch(ElfMachine::Mips.raw(), PtrWidth::W16),
            Architecture::Mips
        );
        assert_eq!(
            machine_arch(ElfMachine::Mips.raw(), PtrWidth::W64),
            Architecture::Mips64
        );
        assert_eq!(
            machine_arch(ElfMachine::LoongArch.raw(), PtrWidth::W64),
            Architecture::LoongArch64
        );
        assert_eq!(
            machine_arch(ElfMachine::LoongArch.raw(), PtrWidth::W32),
            Architecture::LoongArch32
        );
        assert_eq!(
            machine_arch(ElfMachine::LoongArch.raw(), PtrWidth::W16),
            Architecture::LoongArch32
        );
        assert_eq!(
            machine_arch(ElfMachine::Sparc.raw(), PtrWidth::W32),
            Architecture::Sparc
        );
        assert_eq!(
            machine_arch(ElfMachine::SparcV9.raw(), PtrWidth::W64),
            Architecture::Sparc64
        );
        assert_eq!(
            machine_arch(ElfMachine::Avr.raw(), PtrWidth::W16),
            Architecture::Avr
        );
        assert_eq!(
            machine_arch(ElfMachine::Bpf.raw(), PtrWidth::W64),
            Architecture::Bpf
        );
        assert_eq!(
            machine_arch(ElfMachine::Csky.raw(), PtrWidth::W32),
            Architecture::Csky
        );
        assert_eq!(
            machine_arch(ElfMachine::ArcCompact2.raw(), PtrWidth::W32),
            Architecture::Arc
        );
        assert_eq!(
            machine_arch(ElfMachine::Arc.raw(), PtrWidth::W32),
            Architecture::Other(u32::from(ElfMachine::Arc.raw()))
        );
        assert_eq!(
            machine_arch(ElfMachine::Blackfin.raw(), PtrWidth::W32),
            Architecture::Bfin
        );
        assert_eq!(
            machine_arch(ElfMachine::Cr16.raw(), PtrWidth::W32),
            Architecture::Cr16
        );
        assert_eq!(
            machine_arch(ElfMachine::Cris.raw(), PtrWidth::W32),
            Architecture::Cris
        );
        assert_eq!(
            machine_arch(ElfMachine::Crx.raw(), PtrWidth::W32),
            Architecture::Crx
        );
        assert_eq!(
            machine_arch(ElfMachine::D10V.raw(), PtrWidth::W32),
            Architecture::D10v
        );
        assert_eq!(
            machine_arch(ElfMachine::D30V.raw(), PtrWidth::W32),
            Architecture::D30v
        );
        assert_eq!(
            machine_arch(ElfMachine::Dlx.raw(), PtrWidth::W32),
            Architecture::Dlx
        );
        assert_eq!(
            machine_arch(ElfMachine::Epiphany.raw(), PtrWidth::W32),
            Architecture::Epiphany
        );
        assert_eq!(
            machine_arch(ElfMachine::Fr30.raw(), PtrWidth::W32),
            Architecture::Fr30
        );
        assert_eq!(
            machine_arch(ElfMachine::Frv.raw(), PtrWidth::W32),
            Architecture::Frv
        );
        assert_eq!(
            machine_arch(ElfMachine::H8300.raw(), PtrWidth::W16),
            Architecture::H8300
        );
        assert_eq!(
            machine_arch(ElfMachine::H8300H.raw(), PtrWidth::W16),
            Architecture::H8300
        );
        assert_eq!(
            machine_arch(ElfMachine::H8S.raw(), PtrWidth::W16),
            Architecture::H8300
        );
        assert_eq!(
            machine_arch(ElfMachine::Ip2K.raw(), PtrWidth::W16),
            Architecture::Ip2k
        );
        assert_eq!(
            machine_arch(ElfMachine::Iq2000.raw(), PtrWidth::W32),
            Architecture::Iq2000
        );
        assert_eq!(
            machine_arch(ElfMachine::Kvx.raw(), PtrWidth::W64),
            Architecture::Kvx
        );
        assert_eq!(
            machine_arch(ElfMachine::M32C.raw(), PtrWidth::W32),
            Architecture::M32c
        );
        assert_eq!(
            machine_arch(ElfMachine::M32R.raw(), PtrWidth::W32),
            Architecture::M32r
        );
        assert_eq!(
            machine_arch(ElfMachine::X68Hc11.raw(), PtrWidth::W32),
            Architecture::M68hc11
        );
        assert_eq!(
            machine_arch(ElfMachine::X68Hc12.raw(), PtrWidth::W32),
            Architecture::M68hc11
        );
        assert_eq!(
            machine_arch(ElfMachine::Mcore.raw(), PtrWidth::W32),
            Architecture::Mcore
        );
        assert_eq!(
            machine_arch(ElfMachine::Rce.raw(), PtrWidth::W32),
            Architecture::Mcore
        );
        assert_eq!(
            machine_arch(ElfMachine::Mep.raw(), PtrWidth::W32),
            Architecture::Mep
        );
        assert_eq!(
            machine_arch(ElfMachine::Metag.raw(), PtrWidth::W32),
            Architecture::Metag
        );
        assert_eq!(
            machine_arch(ElfMachine::Microblaze.raw(), PtrWidth::W32),
            Architecture::Microblaze
        );
        assert_eq!(
            machine_arch(ElfMachine::Mn10200.raw(), PtrWidth::W32),
            Architecture::Mn10200
        );
        assert_eq!(
            machine_arch(ElfMachine::Mn10300.raw(), PtrWidth::W32),
            Architecture::Mn10300
        );
        assert_eq!(
            machine_arch(ElfMachine::Mt.raw(), PtrWidth::W32),
            Architecture::Mt
        );
        assert_eq!(
            machine_arch(ElfMachine::Xtensa.raw(), PtrWidth::W32),
            Architecture::Xtensa
        );
        assert_eq!(
            machine_arch(ElfMachine::Z80.raw(), PtrWidth::W32),
            Architecture::Z80
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::Z80),
            PtrWidth::W16
        );
        assert_eq!(
            machine_arch(ElfMachine::Hexagon.raw(), PtrWidth::W32),
            Architecture::Hexagon
        );
        assert_eq!(
            machine_arch(ElfMachine::Msp430.raw(), PtrWidth::W16),
            Architecture::Msp430
        );
        assert_eq!(
            machine_arch(ElfMachine::X68K.raw(), PtrWidth::W32),
            Architecture::M68k
        );
        assert_eq!(
            machine_arch(ElfMachine::X8051.raw(), PtrWidth::W16),
            Architecture::Mcs51
        );
        assert_eq!(
            machine_arch(ElfMachine::Mcs48.raw(), PtrWidth::W8),
            Architecture::Mcs48
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::Mcs48),
            PtrWidth::W8
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::Mcs51),
            PtrWidth::W16
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::Ip2k),
            PtrWidth::W16
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::M68hc11),
            PtrWidth::W16
        );
        assert_eq!(
            machine_arch(ElfMachine::Sh.raw(), PtrWidth::W32),
            Architecture::SuperH
        );
        assert_eq!(
            machine_arch(ElfMachine::Ft32.raw(), PtrWidth::W32),
            Architecture::Ft32
        );
        assert_eq!(
            machine_arch(ElfMachine::Latticemico32.raw(), PtrWidth::W32),
            Architecture::Lm32
        );
        assert_eq!(
            machine_arch(ElfMachine::Mmix.raw(), PtrWidth::W64),
            Architecture::Mmix
        );
        assert_eq!(
            machine_arch(ElfMachine::Moxie.raw(), PtrWidth::W32),
            Architecture::Moxie
        );
        assert_eq!(
            machine_arch(ElfMachine::Pj.raw(), PtrWidth::W32),
            Architecture::Pj
        );
        assert_eq!(
            machine_arch(ElfMachine::Nds32.raw(), PtrWidth::W32),
            Architecture::Nds32
        );
        assert_eq!(
            machine_arch(ElfMachine::AlteraNios2.raw(), PtrWidth::W32),
            Architecture::Nios2
        );
        assert_eq!(
            machine_arch(ElfMachine::Ns32K.raw(), PtrWidth::W32),
            Architecture::Ns32k
        );
        assert_eq!(
            machine_arch(ElfMachine::Openrisc.raw(), PtrWidth::W32),
            Architecture::Or1k
        );
        assert_eq!(
            machine_arch(ElfMachine::TiPru.raw(), PtrWidth::W32),
            Architecture::Pru
        );
        assert_eq!(
            machine_arch(ElfMachine::Rl78.raw(), PtrWidth::W32),
            Architecture::Rl78
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::Rl78),
            PtrWidth::W16
        );
        assert_eq!(
            machine_arch(ElfMachine::Rx.raw(), PtrWidth::W32),
            Architecture::Rx
        );
        assert_eq!(
            machine_arch(ElfMachine::S12z.raw(), PtrWidth::W32),
            Architecture::S12z
        );
        assert_eq!(
            machine_arch(ElfMachine::Score7.raw(), PtrWidth::W32),
            Architecture::Score
        );
        assert_eq!(
            machine_arch(ElfMachine::Spu.raw(), PtrWidth::W32),
            Architecture::Spu
        );
        assert_eq!(
            machine_arch(ElfMachine::TiC6000.raw(), PtrWidth::W32),
            Architecture::Tic6x
        );
        assert_eq!(
            machine_arch(ElfMachine::Tilegx.raw(), PtrWidth::W64),
            Architecture::TileGx
        );
        assert_eq!(
            machine_arch(ElfMachine::Tilepro.raw(), PtrWidth::W32),
            Architecture::TilePro
        );
        assert_eq!(
            machine_arch(ElfMachine::V850.raw(), PtrWidth::W32),
            Architecture::V850
        );
        assert_eq!(
            machine_arch(ElfMachine::Vax.raw(), PtrWidth::W32),
            Architecture::Vax
        );
        assert_eq!(
            machine_arch(ElfMachine::Visium.raw(), PtrWidth::W32),
            Architecture::Visium
        );
        assert_eq!(
            machine_arch(ElfMachine::Xgate.raw(), PtrWidth::W32),
            Architecture::Xgate
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::Xgate),
            PtrWidth::W16
        );
        assert_eq!(
            machine_arch(ElfMachine::Xstormy16.raw(), PtrWidth::W32),
            Architecture::Xstormy16
        );
        assert_eq!(
            target_ptr_width(PtrWidth::W32, Architecture::Xstormy16),
            PtrWidth::W16
        );
        let header = non_strtab.first().unwrap();
        assert_eq!(
            classify_projected_section(".debug_info", header),
            SectionKind::Debug
        );
        assert_eq!(project_symbol_kind(3), SymbolKind::Section);
        assert_eq!(project_symbol_kind(4), SymbolKind::File);
        assert_eq!(project_symbol_kind(5), SymbolKind::Common);
        assert_eq!(project_symbol_kind(6), SymbolKind::Tls);
        assert_eq!(project_symbol_kind(10), SymbolKind::IndirectFunction);
        assert_eq!(project_symbol_binding(2), SymbolBinding::Weak);
        assert_eq!(project_symbol_binding(10), SymbolBinding::Unique);

        let relocation_cases = [
            (Architecture::X86_64, 1, RelocKind::Absolute64),
            (Architecture::X86_64, 10, RelocKind::Absolute32),
            (Architecture::X86_64, 2, RelocKind::Relative32),
            (Architecture::X86_64, 4, RelocKind::PltRelative),
            (Architecture::X86_64, 9, RelocKind::GotRelative),
            (Architecture::X86, 1, RelocKind::Absolute32),
            (Architecture::X86, 2, RelocKind::Relative32),
            (Architecture::Aarch64, 257, RelocKind::Absolute64),
            (Architecture::Aarch64, 258, RelocKind::Absolute32),
            (Architecture::Aarch64, 261, RelocKind::Relative32),
            (Architecture::Arm, 2, RelocKind::Absolute32),
            (Architecture::Arm, 3, RelocKind::Relative32),
            (Architecture::Ia64, 0x27, RelocKind::Absolute64),
            (Architecture::Ia64, 0x25, RelocKind::Absolute32),
            (Architecture::Riscv32, 2, RelocKind::Absolute64),
            (Architecture::Riscv64, 2, RelocKind::Absolute64),
            (Architecture::Riscv64, 1, RelocKind::Absolute32),
            (Architecture::PowerPc, 38, RelocKind::Absolute64),
            (Architecture::PowerPc64, 38, RelocKind::Absolute64),
            (Architecture::PowerPc, 1, RelocKind::Absolute32),
            (Architecture::PowerPc64, 26, RelocKind::Relative32),
            (Architecture::Mips, 2, RelocKind::Absolute32),
            (Architecture::Mips64, 2, RelocKind::Absolute32),
            (Architecture::Mips64, 18, RelocKind::Absolute64),
            (Architecture::S390x, 22, RelocKind::Absolute64),
            (Architecture::S390x, 5, RelocKind::Relative32),
            (Architecture::LoongArch64, 2, RelocKind::Absolute64),
            (Architecture::Sparc, 32, RelocKind::Absolute64),
            (Architecture::Sparc64, 32, RelocKind::Absolute64),
            (Architecture::Hexagon, 6, RelocKind::Absolute32),
            (Architecture::Xtensa, 1, RelocKind::Absolute32),
            (Architecture::Other(0), 1, RelocKind::Other(1)),
            (Architecture::Other(0), 2, RelocKind::Other(2)),
            (Architecture::Other(0), 99, RelocKind::Other(99)),
        ];
        for (arch, raw, expected) in relocation_cases {
            assert_eq!(project_relocation_kind(arch, raw), expected);
        }
        for (arch, raw, expected) in [
            (Architecture::X86_64, 11, Some(4)),
            (Architecture::X86_64, 12, Some(2)),
            (Architecture::X86_64, 14, Some(1)),
            (Architecture::X86_64, 17, Some(8)),
            (Architecture::X86_64, 19, Some(4)),
            (Architecture::X86, 20, Some(2)),
            (Architecture::X86, 22, Some(1)),
            (Architecture::Aarch64, 259, Some(2)),
            (Architecture::Aarch64, 260, Some(8)),
            (Architecture::Aarch64, 274, Some(4)),
            (Architecture::Arm, 28, Some(4)),
            (Architecture::Arm, 0, Some(4)),
            (Architecture::Arm, 29, Some(4)),
            (Architecture::Arm, 43, Some(4)),
            (Architecture::Arm, 44, Some(4)),
            (Architecture::Arm, 96, Some(4)),
            (Architecture::Arm, 104, Some(4)),
            (Architecture::Arm, 106, Some(4)),
            (Architecture::Arm, 107, Some(4)),
            (Architecture::Arm, 108, Some(4)),
            (Architecture::Aarch64, 275, Some(4)),
            (Architecture::Aarch64, 277, Some(4)),
            (Architecture::Aarch64, 549, Some(4)),
            (Architecture::Aarch64, 551, Some(4)),
            (Architecture::Aarch64, 282, Some(4)),
            (Architecture::Aarch64, 283, Some(4)),
            (Architecture::Aarch64, 311, Some(4)),
            (Architecture::Aarch64, 312, Some(4)),
            (Architecture::X86_64, 22, Some(4)),
            (Architecture::X86, 4, Some(4)),
            (Architecture::X86, 10, Some(4)),
            (Architecture::X86, 16, Some(4)),
            (Architecture::X86, 17, Some(4)),
            (Architecture::X86, 18, Some(4)),
            (Architecture::X86, 32, Some(4)),
            (Architecture::X86, 43, Some(4)),
            (Architecture::Aarch64, 541, Some(4)),
            (Architecture::Aarch64, 542, Some(4)),
            (Architecture::Mips, 4, Some(4)),
            (Architecture::Riscv64, 16, Some(4)),
            (Architecture::Riscv64, 17, Some(4)),
            (Architecture::Riscv64, 18, Some(8)),
            (Architecture::Riscv64, 19, Some(8)),
            (Architecture::Riscv64, 20, Some(4)),
            (Architecture::Riscv64, 21, Some(4)),
            (Architecture::Riscv64, 24, Some(4)),
            (Architecture::Riscv64, 26, Some(4)),
            (Architecture::Riscv64, 27, Some(4)),
            (Architecture::Riscv64, 29, Some(4)),
            (Architecture::Riscv64, 30, Some(4)),
            (Architecture::Riscv64, 32, Some(4)),
            (Architecture::Riscv64, 34, Some(2)),
            (Architecture::Riscv64, 38, Some(2)),
            (Architecture::Riscv64, 52, Some(1)),
            (Architecture::Riscv64, 53, Some(1)),
            (Architecture::PowerPc, 18, Some(4)),
            (Architecture::PowerPc, 10, Some(4)),
            (Architecture::PowerPc, 4, Some(2)),
            (Architecture::PowerPc, 6, Some(2)),
            (Architecture::PowerPc, 67, Some(4)),
            (Architecture::PowerPc, 78, Some(4)),
            (Architecture::PowerPc, 79, Some(2)),
            (Architecture::PowerPc, 70, Some(2)),
            (Architecture::PowerPc, 72, Some(2)),
            (Architecture::PowerPc, 87, Some(4)),
            (Architecture::PowerPc, 95, Some(4)),
            (Architecture::PowerPc64, 10, Some(4)),
            (Architecture::PowerPc64, 50, Some(4)),
            (Architecture::PowerPc64, 51, Some(8)),
            (Architecture::PowerPc64, 64, Some(4)),
            (Architecture::PowerPc64, 67, Some(4)),
            (Architecture::PowerPc64, 78, Some(8)),
            (Architecture::PowerPc64, 80, Some(2)),
            (Architecture::PowerPc64, 82, Some(2)),
            (Architecture::PowerPc64, 72, Some(2)),
            (Architecture::PowerPc64, 96, Some(2)),
            (Architecture::PowerPc64, 88, Some(4)),
            (Architecture::PowerPc64, 90, Some(4)),
            (Architecture::PowerPc64, 107, Some(4)),
            (Architecture::PowerPc64, 250, Some(4)),
            (Architecture::PowerPc64, 252, Some(4)),
            (Architecture::S390x, 20, Some(4)),
            (Architecture::S390x, 4, Some(4)),
            (Architecture::S390x, 38, Some(4)),
            (Architecture::S390x, 41, Some(8)),
            (Architecture::S390x, 51, Some(8)),
            (Architecture::S390x, 53, Some(8)),
            (Architecture::S390x, 19, Some(4)),
            (Architecture::S390x, 26, Some(4)),
            (Architecture::S390x, 49, Some(4)),
            (Architecture::Sparc64, 13, Some(4)),
            (Architecture::Sparc64, 15, Some(4)),
            (Architecture::Sparc64, 16, Some(4)),
            (Architecture::Sparc64, 17, Some(4)),
            (Architecture::Sparc64, 18, Some(4)),
            (Architecture::Sparc64, 50, Some(4)),
            (Architecture::Sparc64, 51, Some(4)),
            (Architecture::Sparc64, 52, Some(4)),
            (Architecture::Sparc64, 54, Some(8)),
            (Architecture::Sparc64, 56, Some(4)),
            (Architecture::Sparc64, 57, Some(4)),
            (Architecture::Sparc64, 58, Some(4)),
            (Architecture::Sparc64, 59, Some(4)),
            (Architecture::Sparc64, 67, Some(4)),
            (Architecture::Sparc64, 68, Some(4)),
            (Architecture::Sparc64, 70, Some(4)),
            (Architecture::Sparc64, 71, Some(4)),
            (Architecture::Sparc, 69, Some(4)),
            (Architecture::Sparc, 9, Some(4)),
            (Architecture::Sparc, 12, Some(4)),
            (Architecture::Sparc, 7, Some(4)),
            (Architecture::Sparc, 72, Some(4)),
            (Architecture::Sparc, 73, Some(4)),
            (Architecture::Sparc, 23, Some(4)),
            (Architecture::Mips, 5, Some(4)),
            (Architecture::Mips, 6, Some(4)),
            (Architecture::Mips, 9, Some(4)),
            (Architecture::Mips, 11, Some(4)),
            (Architecture::Mips, 37, Some(4)),
            (Architecture::Mips, 39, Some(4)),
            (Architecture::Mips, 42, Some(4)),
            (Architecture::Mips, 49, Some(4)),
            (Architecture::Mips, 50, Some(4)),
            (Architecture::Mips64, 248, Some(4)),
            (Architecture::Avr, 4, Some(2)),
            (Architecture::Avr, 3, Some(2)),
            (Architecture::Avr, 1, Some(4)),
            (Architecture::Bpf, 1, Some(8)),
            (Architecture::Bpf, 2, Some(8)),
            (Architecture::Bpf, 3, Some(4)),
            (Architecture::Bpf, 4, Some(4)),
            (Architecture::Bpf, 10, Some(4)),
            (Architecture::Hexagon, 16, Some(4)),
            (Architecture::Hexagon, 65, Some(4)),
            (Architecture::Hexagon, 69, Some(4)),
            (Architecture::Hexagon, 71, Some(4)),
            (Architecture::Hexagon, 1, Some(4)),
            (Architecture::Hexagon, 11, Some(4)),
            (Architecture::Hexagon, 21, Some(4)),
            (Architecture::Hexagon, 49, Some(4)),
            (Architecture::Hexagon, 75, Some(4)),
            (Architecture::Hexagon, 76, Some(4)),
            (Architecture::Hexagon, 83, Some(4)),
            (Architecture::Hexagon, 85, Some(4)),
            (Architecture::LoongArch64, 1, Some(4)),
            (Architecture::LoongArch64, 75, Some(4)),
            (Architecture::LoongArch64, 76, Some(4)),
            (Architecture::LoongArch64, 66, Some(4)),
            (Architecture::LoongArch64, 71, Some(4)),
            (Architecture::LoongArch64, 72, Some(4)),
            (Architecture::LoongArch64, 97, Some(4)),
            (Architecture::LoongArch64, 121, Some(4)),
            (Architecture::LoongArch64, 122, Some(4)),
            (Architecture::LoongArch64, 123, Some(4)),
            (Architecture::Msp430, 5, None),
            (Architecture::Msp430, 1, Some(4)),
            (Architecture::Mips, 46, Some(4)),
            (Architecture::Mips64, 19, Some(4)),
            (Architecture::Mips64, 41, Some(8)),
            (Architecture::Mips64, 0x05_18_07, Some(4)),
            (Architecture::Mips64, 0x06_18_07, Some(4)),
            (Architecture::Riscv32, 2, Some(8)),
            (Architecture::PowerPc, 38, Some(8)),
            (Architecture::Sparc, 32, Some(8)),
            (Architecture::M68k, 5, Some(2)),
            (Architecture::Other(0), 99, None),
        ] {
            let kind = project_relocation_kind(arch, raw);
            assert_eq!(project_relocation_width(arch, raw, kind), expected);
        }
        assert_eq!(
            project_relocation_width(Architecture::M68k, 1, RelocKind::Other(1)),
            Some(4)
        );

        let mut invalid_segment = ElfFile::parse_owned(hello_bytes()).unwrap();
        let first_segment = invalid_segment.program_headers.first_mut().unwrap();
        first_segment.file_size = 2;
        first_segment.memory_size = 1;
        assert!(invalid_segment.to_oir().is_err());

        let file = ElfFile::parse_owned(hello_bytes()).unwrap();
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = module.intern(".text").unwrap();
        let id = module
            .add_section(Section {
                name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(add_projected_segments(&mut module, &file, &[(u32::MAX, id)]).is_err());
    }

    #[test]
    fn generic_absolute32_relocations_project_with_four_byte_fields() {
        for (arch, raw) in [
            (Architecture::Sparc, 3),
            (Architecture::Sparc64, 3),
            (Architecture::S390x, 4),
            (Architecture::Alpha, 1),
            (Architecture::PaRisc, 1),
            (Architecture::PaRisc64, 1),
            (Architecture::LoongArch32, 1),
            (Architecture::LoongArch64, 1),
            (Architecture::SuperH, 1),
            (Architecture::Avr, 1),
            (Architecture::Msp430, 1),
            (Architecture::Bpf, 3),
            (Architecture::Arc, 4),
            (Architecture::Csky, 1),
            (Architecture::H8300, 1),
            (Architecture::M32r, 34),
            (Architecture::M68hc11, 6),
            (Architecture::Bfin, 0x12),
            (Architecture::Cr16, 3),
            (Architecture::Cris, 3),
            (Architecture::Crx, 15),
            (Architecture::D10v, 6),
            (Architecture::D30v, 12),
            (Architecture::Epiphany, 3),
            (Architecture::Fr30, 3),
            (Architecture::Frv, 1),
            (Architecture::Ft32, 1),
            (Architecture::Ip2k, 2),
            (Architecture::Iq2000, 2),
            (Architecture::Kvx, 2),
            (Architecture::Lm32, 3),
            (Architecture::M32c, 3),
            (Architecture::Mcore, 1),
            (Architecture::Mep, 4),
            (Architecture::Metag, 2),
            (Architecture::Microblaze, 1),
            (Architecture::Mn10200, 1),
            (Architecture::Mn10300, 1),
            (Architecture::Moxie, 1),
            (Architecture::Mt, 2),
        ] {
            assert_eq!(
                project_relocation_kind(arch, raw),
                RelocKind::Absolute32,
                "{arch:?} raw relocation {raw}"
            );
            assert_eq!(
                project_relocation_width(arch, raw, RelocKind::Other(raw)),
                Some(4),
                "{arch:?} raw relocation {raw}"
            );
        }

        assert_eq!(
            project_relocation_kind(Architecture::M32r, 2),
            RelocKind::Other(2)
        );
        assert_eq!(
            project_relocation_width(Architecture::M32r, 2, RelocKind::Other(2)),
            Some(4)
        );
        assert_eq!(
            project_relocation_width(Architecture::PowerPc64, 3, RelocKind::Other(3)),
            Some(2)
        );
    }

    #[test]
    fn audited_narrow_scalar_relocations_preserve_raw_kinds_and_widths() {
        for (arch, raw, width) in [
            (Architecture::Sparc, 1, 1),
            (Architecture::Sparc, 2, 2),
            (Architecture::Sparc, 4, 1),
            (Architecture::Sparc, 5, 2),
            (Architecture::Sparc64, 1, 1),
            (Architecture::Sparc64, 2, 2),
            (Architecture::Sparc64, 4, 1),
            (Architecture::Sparc64, 5, 2),
            (Architecture::S390x, 1, 1),
            (Architecture::S390x, 3, 2),
            (Architecture::Avr, 26, 1),
            (Architecture::Avr, 4, 2),
            (Architecture::Msp430, 3, 1),
            (Architecture::Msp430, 2, 2),
            (Architecture::SuperH, 34, 1),
            (Architecture::SuperH, 33, 2),
            (Architecture::H8300, 24, 1),
            (Architecture::H8300, 17, 2),
            (Architecture::Arc, 1, 1),
            (Architecture::Arc, 2, 2),
            (Architecture::PowerPc, 3, 2),
            (Architecture::PowerPc64, 3, 2),
            (Architecture::PowerPc, 249, 2),
            (Architecture::PowerPc64, 249, 2),
            (Architecture::Alpha, 9, 2),
        ] {
            assert_eq!(
                project_relocation_kind(arch, raw),
                RelocKind::Other(raw),
                "{arch:?} raw relocation {raw}"
            );
            assert_eq!(
                project_relocation_width(arch, raw, RelocKind::Other(raw)),
                Some(width),
                "{arch:?} raw relocation {raw}"
            );
        }
        assert_eq!(
            project_relocation_width(Architecture::Msp430, 5, RelocKind::Other(5)),
            None
        );
    }

    #[test]
    fn audited_absolute64_relocations_project_with_eight_byte_fields() {
        for (arch, raw) in [
            (Architecture::Mips, 18),
            (Architecture::Mips64, 18),
            (Architecture::Alpha, 2),
            (Architecture::Bpf, 2),
            (Architecture::LoongArch32, 2),
            (Architecture::LoongArch64, 2),
            (Architecture::PaRisc, 80),
            (Architecture::PaRisc64, 80),
        ] {
            assert_eq!(
                project_relocation_kind(arch, raw),
                RelocKind::Absolute64,
                "{arch:?} raw relocation {raw}"
            );
            assert_eq!(
                project_relocation_width(arch, raw, RelocKind::Other(raw)),
                Some(8),
                "{arch:?} raw relocation {raw}"
            );
        }
    }

    #[test]
    fn audited_direct_pc_relative_relocations_preserve_semantics_and_widths() {
        for (arch, raw) in [
            (Architecture::Mips, 248),
            (Architecture::Mips64, 248),
            (Architecture::Sparc, 6),
            (Architecture::Sparc64, 6),
            (Architecture::Alpha, 10),
            (Architecture::PaRisc, 9),
            (Architecture::PaRisc64, 9),
            (Architecture::SuperH, 2),
            (Architecture::Arc, 49),
            (Architecture::Hexagon, 31),
            (Architecture::Csky, 5),
            (Architecture::M32r, 45),
            (Architecture::Xtensa, 14),
        ] {
            assert_eq!(
                project_relocation_kind(arch, raw),
                RelocKind::Relative32,
                "{arch:?} raw relocation {raw}"
            );
            assert_eq!(
                project_relocation_width(arch, raw, RelocKind::Other(raw)),
                Some(4),
                "{arch:?} raw relocation {raw}"
            );
        }

        for (arch, raw) in [
            (Architecture::Sparc, 46),
            (Architecture::Sparc64, 46),
            (Architecture::Alpha, 11),
            (Architecture::PaRisc, 72),
            (Architecture::PaRisc64, 72),
            (Architecture::X86_64, 24),
            (Architecture::PowerPc64, 44),
            (Architecture::S390x, 23),
            (Architecture::Aarch64, 260),
        ] {
            assert_eq!(
                project_relocation_kind(arch, raw),
                RelocKind::Relative64,
                "{arch:?} raw relocation {raw}"
            );
            assert_eq!(
                project_relocation_width(arch, raw, RelocKind::Other(raw)),
                Some(8),
                "{arch:?} raw relocation {raw}"
            );
        }

        for (arch, raw, width) in [
            (Architecture::LoongArch32, 99, 4),
            (Architecture::LoongArch64, 99, 4),
            (Architecture::LoongArch32, 109, 8),
            (Architecture::LoongArch64, 109, 8),
            (Architecture::Riscv32, 57, 4),
            (Architecture::Riscv64, 57, 4),
        ] {
            assert_eq!(project_relocation_kind(arch, raw), RelocKind::Other(raw));
            assert_eq!(
                project_relocation_width(arch, raw, RelocKind::Other(raw)),
                Some(width)
            );
        }

        assert_eq!(
            project_target_relocation_kind(Architecture::Ia64, Endianness::Little, 0x4d),
            RelocKind::Relative32
        );
        assert_eq!(
            project_target_relocation_kind(Architecture::Ia64, Endianness::Little, 0x4f),
            RelocKind::Relative64
        );
        for raw in [0x4d, 0x4f] {
            assert_eq!(
                project_target_relocation_kind(Architecture::Ia64, Endianness::Big, raw),
                RelocKind::Other(raw)
            );
            assert_eq!(
                project_relocation_width(Architecture::Ia64, raw, RelocKind::Other(raw)),
                Some(if raw == 0x4d { 4 } else { 8 })
            );
        }
        for raw in [0x4c, 0x4e] {
            assert_eq!(
                project_target_relocation_kind(Architecture::Ia64, Endianness::Little, raw),
                RelocKind::Other(raw)
            );
            assert_eq!(
                project_relocation_width(Architecture::Ia64, raw, RelocKind::Other(raw)),
                None
            );
        }
    }

    #[test]
    fn paired_scalar_relocations_keep_raw_identity_and_explicit_widths() {
        for arch in [Architecture::Riscv32, Architecture::Riscv64] {
            for (raw, width) in [
                (33, 1),
                (37, 1),
                (34, 2),
                (38, 2),
                (35, 4),
                (39, 4),
                (36, 8),
                (40, 8),
            ] {
                assert_eq!(project_relocation_kind(arch, raw), RelocKind::Other(raw));
                assert_eq!(
                    project_relocation_width(arch, raw, RelocKind::Other(raw)),
                    Some(width)
                );
            }
        }
        for arch in [Architecture::LoongArch32, Architecture::LoongArch64] {
            for (raw, width) in [
                (47, 1),
                (52, 1),
                (48, 2),
                (53, 2),
                (50, 4),
                (55, 4),
                (51, 8),
                (56, 8),
            ] {
                assert_eq!(project_relocation_kind(arch, raw), RelocKind::Other(raw));
                assert_eq!(
                    project_relocation_width(arch, raw, RelocKind::Other(raw)),
                    Some(width)
                );
            }
        }
    }

    #[test]
    fn projected_load_segments_reject_lossy_file_and_virtual_mappings() {
        let mut short_file_range = ElfFile::parse_owned(hello_bytes()).unwrap();
        let load = short_file_range
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Load)
            .unwrap();
        load.file_size -= 1;
        assert!(short_file_range.to_oir().is_err());

        let mut bss_module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = bss_module.intern(".bss").unwrap();
        bss_module
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: 0x40_1000,
                align: crate::consts::PAGE_SIZE,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 8,
            })
            .unwrap();
        let bss = ElfFile::parse_owned(write(&bss_module).unwrap()).unwrap();

        let mut bss_file_overlap = bss.clone();
        bss_file_overlap
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Load)
            .unwrap()
            .file_size = 1;
        assert!(bss_file_overlap.to_oir().is_err());

        let mut noncanonical_bss_offset = bss;
        noncanonical_bss_offset
            .program_headers
            .iter_mut()
            .find(|header| header.segment_type == ElfSegmentType::Load)
            .unwrap()
            .offset = crate::consts::PAGE_SIZE;
        assert!(noncanonical_bss_offset.to_oir().is_err());

        let mut aliased_section = ElfFile::parse_owned(hello_bytes()).unwrap();
        let load_offset = aliased_section
            .program_headers
            .iter()
            .find(|header| header.segment_type == ElfSegmentType::Load)
            .unwrap()
            .offset;
        let mut alias = section_header(999, ElfSectionType::Strtab);
        alias.offset = load_offset;
        alias.size = 1;
        aliased_section.section_headers.push(alias);
        assert!(aliased_section.to_oir().is_err());

        let mut overlapping_load = ElfFile::parse_owned(hello_bytes()).unwrap();
        let mut overlap = overlapping_load
            .program_headers
            .iter()
            .find(|header| header.segment_type == ElfSegmentType::Load)
            .unwrap()
            .clone();
        overlap.virtual_address += 1;
        overlap.physical_address = overlap.virtual_address;
        overlap.offset = overlap.virtual_address % crate::consts::PAGE_SIZE;
        overlap.file_size = 0;
        overlap.memory_size = 1;
        overlap.flags = ElfSegmentFlags::PF_R;
        overlapping_load.program_headers.push(overlap);
        assert!(overlapping_load.to_oir().is_err());
    }

    #[test]
    fn public_parser_propagates_relocation_record_validation_errors() {
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        module.set_kind(ObjectKind::Relocatable);
        let section_name = module.intern(".data").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Data,
                address: 0,
                align: 8,
                flags: SectionFlags::data(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let symbol_name = module.intern("ext").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        module
            .add_relocation(Relocation {
                section,
                offset: 0,
                symbol,
                kind: RelocKind::Absolute64,
                addend: 0,
            })
            .unwrap();
        let mut bytes = write(&module).unwrap();
        let (section_header_offset, relocation_index) = {
            let file = ElfFile::parse(&bytes).unwrap();
            let table = file
                .section_headers
                .iter()
                .find(|header| header.section_type == ElfSectionType::Rela)
                .unwrap();
            (file.header.section_header_offset, table.index)
        };
        patch_u64_at_shdr64(&mut bytes, section_header_offset, relocation_index, 56, 1);
        assert!(ElfFile::parse(&bytes).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single fixture targets native private malformed-input error edges"
    )]
    fn native_malformed_private_errors_are_covered() {
        let mut extended_program_without_section_zero = minimal_elf32(ElfMachine::X86);
        patch(
            &mut extended_program_without_section_zero,
            42,
            &u16::try_from(elf32::PHDR_SIZE).unwrap().to_le_bytes(),
        );
        patch(
            &mut extended_program_without_section_zero,
            44,
            &PN_XNUM.to_le_bytes(),
        );
        assert!(ElfFile::parse(&extended_program_without_section_zero).is_err());

        let mut symtab = section_header(1, ElfSectionType::Symtab);
        symtab.entry_size = 1;
        symtab.size = native_sym_size(PtrWidth::W64);
        assert!(
            read_native_symbols(&[], Endianness::Little, PtrWidth::W64, &[symtab.clone()]).is_err()
        );

        symtab.entry_size = native_sym_size(PtrWidth::W64);
        assert!(read_native_symbols(&[], Endianness::Little, PtrWidth::W64, &[symtab]).is_err());

        let mut rela = section_header(2, ElfSectionType::Rela);
        rela.entry_size = 1;
        rela.size = native_relocation_size(ElfSectionType::Rela, PtrWidth::W64);
        assert!(
            read_native_relocations(
                &[],
                Endianness::Little,
                PtrWidth::W64,
                Architecture::X86_64,
                &[rela.clone()],
            )
            .is_err()
        );

        rela.entry_size = native_relocation_size(ElfSectionType::Rela, PtrWidth::W64);
        assert!(
            read_native_relocations(
                &[],
                Endianness::Little,
                PtrWidth::W64,
                Architecture::X86_64,
                &[rela],
            )
            .is_err()
        );

        let mut dynamic = section_header(3, ElfSectionType::Dynamic);
        dynamic.offset = 1;
        dynamic.size = 16;
        assert!(
            read_section_dynamic_entries(&[], Endianness::Little, PtrWidth::W64, &[dynamic])
                .is_err()
        );

        let mut dynamic_phdr = program_header(0, ElfSegmentType::Dynamic);
        dynamic_phdr.file_size = 1;
        assert!(
            read_program_dynamic_entries(&[0], Endianness::Little, PtrWidth::W64, &[dynamic_phdr])
                .is_err()
        );

        let mut note = section_header(4, ElfSectionType::Note);
        note.offset = 1;
        note.size = 12;
        assert!(read_section_notes(&[], Endianness::Little, &[note]).is_err());
        assert!(entry_count(u64::from(u32::MAX) + 1, 1, "count").is_err());

        let mut segment_end = ElfFile::parse_owned(hello_bytes()).unwrap();
        let phdr = segment_end.program_headers.first_mut().unwrap();
        phdr.file_size = 0;
        phdr.memory_size = 1;
        phdr.virtual_address = u64::MAX;
        assert!(segment_end.to_oir().is_err());

        let mut section_end = ElfFile::parse_owned(hello_bytes()).unwrap();
        let phdr = section_end.program_headers.first_mut().unwrap();
        phdr.file_size = 0;
        phdr.memory_size = u64::MAX;
        phdr.virtual_address = 0;
        let header = section_end
            .section_headers
            .iter_mut()
            .find(|header| should_project_section(header))
            .unwrap();
        header.flags = ElfSectionFlags::SHF_ALLOC;
        header.address = u64::MAX;
        header.size = 1;
        assert!(section_end.to_oir().is_err());

        let file = ElfFile::parse_owned(hello_bytes()).unwrap();
        let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(Section {
                name: section_name,
                kind: SectionKind::Text,
                address: 0,
                align: 1,
                flags: SectionFlags::code(),
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        let symbol_name = module.intern("sym").unwrap();
        let symbol = module
            .add_symbol(SymbolEntry {
                name: symbol_name,
                value: 0,
                size: 0,
                section: Some(section),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let section_ids = [(1, section)];
        let symbol_ids = [(7, 0, symbol)];

        let mut missing_table = file.clone();
        missing_table.relocations = vec![relocation(999, 0)];
        assert!(
            add_projected_relocations(&mut module, &missing_table, &section_ids, &symbol_ids)
                .is_err()
        );

        let mut huge_symbol = file;
        let mut table = section_header(999, ElfSectionType::Rela);
        table.info = 1;
        table.link = 7;
        huge_symbol.section_headers.push(table);
        huge_symbol.relocations = vec![relocation(999, u64::from(u32::MAX) + 1)];
        assert!(
            add_projected_relocations(&mut module, &huge_symbol, &section_ids, &symbol_ids)
                .is_err()
        );

        let mut missing_target = huge_symbol.clone();
        let table = missing_target
            .section_headers
            .iter_mut()
            .find(|header| header.index == 999)
            .unwrap();
        table.info = 99;
        missing_target.relocations = vec![relocation(999, 0)];
        assert!(
            add_projected_relocations(&mut module, &missing_target, &section_ids, &symbol_ids)
                .is_err()
        );

        let mut missing_symbol = missing_target.clone();
        let table = missing_symbol
            .section_headers
            .iter_mut()
            .find(|header| header.index == 999)
            .unwrap();
        table.info = 1;
        missing_symbol.relocations = vec![relocation(999, 1)];
        assert!(
            add_projected_relocations(&mut module, &missing_symbol, &section_ids, &symbol_ids)
                .is_err()
        );

        let mut executable = missing_symbol;
        executable.header.file_type = ElfType::Executable;
        executable.relocations = vec![ElfRelocation {
            table_section: 999,
            index: 0,
            offset: 11,
            symbol: 0,
            relocation_type: ElfRelocationType::from_raw(1),
            info: 0,
            mips_secondary_symbol: 0,
            mips_type3: 0,
            mips_type2: 0,
            addend: Some(0),
        }];
        module.section_mut(section).address = 10;
        module.section_mut(section).data = vec![0; 16];
        module.section_mut(section).size = 16;
        add_projected_relocations(&mut module, &executable, &section_ids, &symbol_ids).unwrap();
        assert!(find_section_header(&[], 1).is_none());
    }

    #[test]
    fn parses_extended_counts() {
        let mut bytes = hello_bytes();
        let (shoff, program_header_count, section_header_count, section_name_table_index) = {
            let file = ElfFile::parse(&bytes).unwrap();
            (
                file.header.section_header_offset,
                file.header.program_header_count,
                file.header.section_header_count,
                file.header.section_name_table_index,
            )
        };
        patch(&mut bytes, 56, &PN_XNUM.to_le_bytes());
        patch(&mut bytes, 60, &0_u16.to_le_bytes());
        patch(&mut bytes, 62, &u16::MAX.to_le_bytes());
        patch_u32_at_shdr64(&mut bytes, shoff, 0, 44, program_header_count);
        patch_u64_at_shdr64(&mut bytes, shoff, 0, 32, u64::from(section_header_count));
        patch_u32_at_shdr64(&mut bytes, shoff, 0, 40, section_name_table_index.unwrap());
        let reparsed = ElfFile::parse(&bytes).unwrap();
        assert_eq!(reparsed.header.program_header_count, program_header_count);
        assert_eq!(reparsed.header.section_header_count, section_header_count);
        assert_eq!(
            reparsed.header.section_name_table_index,
            section_name_table_index
        );

        let mut bad_count = bytes.clone();
        patch(&mut bad_count, 60, &0_u16.to_le_bytes());
        patch_u64_at_shdr64(&mut bad_count, shoff, 0, 32, u64::MAX);
        assert!(ElfFile::parse(&bad_count).is_err());
    }

    #[test]
    fn section_materialization_rejects_overlap_and_aggregate_amplification() {
        let mut first = section_header(1, ElfSectionType::Progbits);
        first.offset = 0;
        first.size = 2;
        let mut second = section_header(2, ElfSectionType::Progbits);
        second.offset = 2;
        second.size = 2;
        let sections = read_sections(&[1, 2, 3, 4], &[first.clone(), second.clone()]).unwrap();
        assert_eq!(sections.first().unwrap().data, [1, 2]);
        assert_eq!(sections.get(1).unwrap().data, [3, 4]);

        second.offset = 1;
        assert!(read_sections(&[1, 2, 3, 4], &[first.clone(), second]).is_err());

        first.size = MAX_MATERIALIZED_ELF_SECTION_BYTES + 1;
        assert!(read_sections(&[], &[first]).is_err());

        let mut string_budget = MAX_MATERIALIZED_ELF_SECTION_BYTES;
        assert!(materialize_string_bytes(b"a\0", 0, &mut string_budget).is_err());
        let mut string_budget = 0;
        assert_eq!(
            materialize_string_bytes(b"unterminated", 0, &mut string_budget).unwrap(),
            None
        );
        assert_eq!(
            materialize_string_bytes(b"a\0", 99, &mut string_budget).unwrap(),
            None
        );

        let mut dynamic = program_header(1, ElfSegmentType::Dynamic);
        dynamic.file_size = MAX_MATERIALIZED_ELF_SECTION_BYTES + 1;
        assert!(
            read_program_dynamic_entries(&[], Endianness::Little, PtrWidth::W64, &[dynamic])
                .is_err()
        );
        let mut note = program_header(1, ElfSegmentType::Note);
        note.file_size = MAX_MATERIALIZED_ELF_SECTION_BYTES + 1;
        assert!(read_program_notes(&[], Endianness::Little, &[note]).is_err());

        let dynamic_bytes = [0_u8; 16];
        let mut dynamic = section_header(3, ElfSectionType::Dynamic);
        dynamic.size = u64::try_from(dynamic_bytes.len()).unwrap();
        assert_eq!(
            read_section_dynamic_entries(
                &dynamic_bytes,
                Endianness::Little,
                PtrWidth::W64,
                &[dynamic]
            )
            .unwrap()
            .len(),
            1
        );

        let note_bytes = note_bytes();
        let mut note = section_header(4, ElfSectionType::Note);
        note.size = u64::try_from(note_bytes.len()).unwrap();
        assert_eq!(
            read_section_notes(&note_bytes, Endianness::Little, &[note])
                .unwrap()
                .len(),
            1
        );

        let mut symbol_bytes =
            alloc::vec![0; usize_from_u64(native_sym_size(PtrWidth::W64), "symbol").unwrap()];
        symbol_bytes.push(0);
        let mut symbols = section_header(5, ElfSectionType::Symtab);
        symbols.size = native_sym_size(PtrWidth::W64);
        symbols.link = 6;
        let mut strings = section_header(6, ElfSectionType::Strtab);
        strings.offset = symbols.size;
        strings.size = 1;
        assert_eq!(
            read_native_symbols(
                &symbol_bytes,
                Endianness::Little,
                PtrWidth::W64,
                &[symbols, strings]
            )
            .unwrap()
            .len(),
            1
        );

        assert_eq!(align_up(1, 4), 4);
        assert_eq!(
            project_relocation_kind(Architecture::M68k, 4),
            RelocKind::Relative32
        );
    }

    fn patch(bytes: &mut [u8], offset: usize, replacement: &[u8]) {
        let end = offset.checked_add(replacement.len()).unwrap();
        bytes
            .get_mut(offset..end)
            .unwrap()
            .copy_from_slice(replacement);
    }

    fn assert_all_truncated_prefixes_fail(bytes: &[u8]) {
        for len in 0..bytes.len() {
            let prefix = bytes.get(..len).unwrap();
            assert!(ElfFile::parse(prefix).is_err(), "prefix length {len}");
        }
    }

    fn section_header(index: u32, section_type: ElfSectionType) -> ElfSectionHeader {
        ElfSectionHeader {
            index,
            name_offset: 0,
            name: Some(Vec::new()),
            section_type,
            flags: ElfSectionFlags::from_raw(0),
            address: 0,
            offset: 0,
            size: 0,
            link: 0,
            info: 0,
            address_align: 1,
            entry_size: 0,
        }
    }

    fn program_header(index: u32, segment_type: ElfSegmentType) -> ElfProgramHeader {
        ElfProgramHeader {
            index,
            segment_type,
            flags: ElfSegmentFlags::from_raw(0),
            offset: 0,
            virtual_address: 0,
            physical_address: 0,
            file_size: 0,
            memory_size: 0,
            align: 1,
        }
    }

    fn relocation(table_section: u32, symbol: u64) -> ElfRelocation {
        ElfRelocation {
            table_section,
            index: 0,
            offset: 0,
            symbol,
            relocation_type: ElfRelocationType::from_raw(0),
            info: 0,
            mips_secondary_symbol: 0,
            mips_type3: 0,
            mips_type2: 0,
            addend: None,
        }
    }

    fn minimal_elf32(machine: ElfMachine) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.push(ElfClass::Class32.raw());
        bytes.push(ElfDataEncoding::Little.raw());
        bytes.push(ElfVersion::Current.raw());
        bytes.extend_from_slice(&[0; 9]);
        push_u16(&mut bytes, 1);
        push_u16(&mut bytes, machine.raw());
        push_u32(&mut bytes, u32::from(ElfVersion::Current.raw()));
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u16(&mut bytes, u16::try_from(elf32::EHDR_SIZE).unwrap());
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        bytes
    }

    fn program_dynamic_and_note_elf64() -> Vec<u8> {
        let phoff = elf64::EHDR_SIZE;
        let dyn_offset = elf64::EHDR_SIZE + (elf64::PHDR_SIZE * 2);
        let note_offset = dyn_offset + 16;
        let note = note_bytes();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MAGIC);
        bytes.push(ElfClass::Class64.raw());
        bytes.push(ElfDataEncoding::Little.raw());
        bytes.push(ElfVersion::Current.raw());
        bytes.extend_from_slice(&[0; 9]);
        push_u16(&mut bytes, 2);
        push_u16(&mut bytes, ElfMachine::X86_64.raw());
        push_u32(&mut bytes, u32::from(ElfVersion::Current.raw()));
        push_u64(&mut bytes, 0);
        push_u64(&mut bytes, phoff);
        push_u64(&mut bytes, 0);
        push_u32(&mut bytes, 0);
        push_u16(&mut bytes, u16::try_from(elf64::EHDR_SIZE).unwrap());
        push_u16(&mut bytes, u16::try_from(elf64::PHDR_SIZE).unwrap());
        push_u16(&mut bytes, 2);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_u16(&mut bytes, 0);
        push_phdr64(&mut bytes, ElfSegmentType::Dynamic.raw(), dyn_offset, 16, 8);
        push_phdr64(
            &mut bytes,
            ElfSegmentType::Note.raw(),
            note_offset,
            u64::try_from(note.len()).unwrap(),
            4,
        );
        push_u64(&mut bytes, 0);
        push_u64(&mut bytes, 0);
        bytes.extend_from_slice(&note);
        bytes
    }

    fn push_phdr64(bytes: &mut Vec<u8>, typ: u32, offset: u64, filesz: u64, align: u64) {
        push_u32(bytes, typ);
        push_u32(bytes, 0);
        push_u64(bytes, offset);
        push_u64(bytes, 0);
        push_u64(bytes, 0);
        push_u64(bytes, filesz);
        push_u64(bytes, filesz);
        push_u64(bytes, align);
    }

    fn note_bytes() -> Vec<u8> {
        let mut bytes = Vec::new();
        push_u32(&mut bytes, 4);
        push_u32(&mut bytes, 4);
        push_u32(&mut bytes, 7);
        bytes.extend_from_slice(b"GNU\0");
        bytes.extend_from_slice(&[1, 2, 3, 4]);
        bytes
    }

    fn push_u16(bytes: &mut Vec<u8>, value: u16) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(bytes: &mut Vec<u8>, value: u64) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn patch_u32_at_shdr64(bytes: &mut [u8], shoff: u64, index: u32, field: u64, value: u32) {
        let base = shoff
            .checked_add(u64::from(index) * elf64::SHDR_SIZE)
            .and_then(|offset| offset.checked_add(field))
            .and_then(|offset| usize::try_from(offset).ok())
            .unwrap();
        patch(bytes, base, &value.to_le_bytes());
    }

    fn patch_u64_at_shdr64(bytes: &mut [u8], shoff: u64, index: u32, field: u64, value: u64) {
        let base = shoff
            .checked_add(u64::from(index) * elf64::SHDR_SIZE)
            .and_then(|offset| offset.checked_add(field))
            .and_then(|offset| usize::try_from(offset).ok())
            .unwrap();
        patch(bytes, base, &value.to_le_bytes());
    }

    #[test]
    fn multi_section_relro_and_readonly_tls_roundtrip() {
        // Two contiguous sections covered by PT_GNU_RELRO exercise sort key closures in
        // `validate_derivable_relro_segment` and `projected_overlay_sections`.
        let mut relro_mod = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        relro_mod.set_kind(ObjectKind::Executable);
        let first_name = relro_mod.intern(".data.rel.ro").unwrap();
        let first_id = relro_mod
            .add_section(Section {
                name: first_name,
                kind: SectionKind::Data,
                address: 0x0040_2000,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![1, 2, 3, 4],
                size: 4,
            })
            .unwrap();
        let second_name = relro_mod.intern(".got").unwrap();
        let second_id = relro_mod
            .add_section(Section {
                name: second_name,
                kind: SectionKind::Data,
                address: 0x0040_2004,
                align: 4,
                flags: SectionFlags::data(),
                data: vec![5, 6, 7, 8],
                size: 4,
            })
            .unwrap();
        let load_name = relro_mod.intern("PT_LOAD").unwrap();
        relro_mod.add_segment(Segment {
            name: load_name,
            address: 0x0040_2000,
            vm_size: 8,
            flags: SectionFlags::data(),
            sections: vec![first_id, second_id],
        });
        let relro_name = relro_mod.intern("PT_GNU_RELRO").unwrap();
        relro_mod.add_segment(Segment {
            name: relro_name,
            address: 0x0040_2000,
            vm_size: 8,
            flags: SectionFlags::read_only(),
            sections: vec![first_id, second_id],
        });
        let relro_bytes = write(&relro_mod).unwrap();
        let relro_file = ElfFile::parse_owned(relro_bytes).unwrap();
        let projected = relro_file.to_oir().unwrap();
        assert_eq!(projected.segments().len(), 2);

        // Read-only TLS section (SHF_ALLOC | SHF_TLS without SHF_WRITE) exercises the false
        // branch of `SHF_WRITE` in `add_projected_tls_template`.
        let mut ro_tls = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        ro_tls.set_kind(ObjectKind::Executable);
        let tdata_name = ro_tls.intern(".tdata").unwrap();
        ro_tls
            .add_section(Section {
                name: tdata_name,
                kind: SectionKind::ReadOnlyData,
                address: 0x0040_2000,
                align: 4,
                flags: SectionFlags {
                    read: true,
                    write: false,
                    execute: false,
                    tls: true,
                },
                data: vec![0xaa, 0xbb, 0xcc, 0xdd],
                size: 4,
            })
            .unwrap();
        ro_tls.set_tls_template(TlsTemplate {
            address: 0x0040_2000,
            file_size: 4,
            memory_size: 4,
            align: 4,
        });
        let ro_tls_bytes = write(&ro_tls).unwrap();
        let ro_tls_file = ElfFile::parse_owned(ro_tls_bytes).unwrap();
        let projected_tls = ro_tls_file.to_oir().unwrap();
        assert_eq!(projected_tls.tls_template().unwrap().file_size, 4);
    }

    fn relocatable_file(target: TargetSpec) -> ElfFile<'static> {
        let mut module = ObjectModule::new(BinaryFormat::Elf, target);
        module.set_kind(ObjectKind::Relocatable);
        ElfFile::parse_owned(write(&module).unwrap()).unwrap()
    }

    fn push_test_section(
        file: &mut ElfFile<'_>,
        mut header: ElfSectionHeader,
        data: Vec<u8>,
    ) -> u32 {
        let index = u32::try_from(file.section_headers.len()).unwrap();
        header.index = index;
        file.section_headers.push(header);
        file.sections.push(ElfSection {
            header_index: index,
            data,
        });
        index
    }

    fn test_symbol(table_section: u32, index: u32) -> ElfSymbol {
        ElfSymbol {
            table_section,
            index,
            name_offset: 0,
            name: Some(b"sym".to_vec()),
            bind: ElfSymbolBind::Global,
            symbol_type: ElfSymbolType::NoType,
            other: 0,
            visibility: ElfSymbolVisibility::Default,
            section_index: ElfSectionIndex::Undef.raw(),
            value: 0,
            size: 0,
        }
    }

    #[test]
    fn branch_cov_to_bytes_and_helpers() {
        let mut file = relocatable_file(TargetSpec::x86_64());
        file.ident.abi_version = 1;
        assert!(file.to_bytes().is_err());

        let mut large_file = relocatable_file(TargetSpec::x86_64());
        let mut large_hdr = section_header(0, ElfSectionType::Progbits);
        large_hdr.name = Some(b".ldata".to_vec());
        large_hdr.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_X86_64_LARGE;
        large_hdr.size = 4;
        push_test_section(&mut large_file, large_hdr, vec![0; 4]);
        let projected_large = large_file.to_oir().unwrap();
        assert!(
            projected_large
                .elf()
                .unwrap()
                .section_attributes
                .first()
                .unwrap()
                .large
        );

        assert!(entry_count(0, 0, "count").is_err());
        assert_eq!(
            canonical_dynsym_section_index(ElfSectionIndex::Abs.raw(), &[]).unwrap(),
            0xfff1
        );
        assert_eq!(
            canonical_dynsym_section_index(ElfSectionIndex::Common.raw(), &[]).unwrap(),
            0xfff2
        );

        let mut gnu_abi = relocatable_file(TargetSpec::x86_64());
        gnu_abi.ident.os_abi = ElfOsAbi::Gnu;
        assert!(gnu_abi.to_oir().is_err());

        let mut bad_order = relocatable_file(TargetSpec::x86_64());
        bad_order.sections.first_mut().unwrap().header_index = 99;
        assert!(validate_projection_lookup_order(&bad_order).is_err());

        let mut note_file = relocatable_file(TargetSpec::x86_64());
        note_file.notes.push(ElfNote {
            source: ElfNoteSource::Section(1),
            index: 0,
            note_type: ElfNoteType::GnuPropertyType0,
            name: b"OTHER\0".to_vec(),
            descriptor: Vec::new(),
        });
        assert_eq!(
            gnu_property_note_sections(&note_file).unwrap(),
            [] as [u32; 0]
        );

        assert!(!valid_projected_section_attributes(false, true, 0, false));

        let mut rv = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        rv.set_kind(ObjectKind::Relocatable);
        let name = rv.intern(".data").unwrap();
        let sec = rv
            .add_section(Section {
                name,
                kind: SectionKind::Data,
                address: 0,
                align: 1,
                flags: SectionFlags::data(),
                data: vec![0x05],
                size: 1,
            })
            .unwrap();
        assert_eq!(
            project_relocation_width_at(&rv, sec, 0, 60, RelocKind::Other(60)).unwrap(),
            Some(1)
        );
    }

    #[test]
    fn branch_cov_addrsig_validation() {
        let mut base = relocatable_file(TargetSpec::x86_64());
        let symtab_idx = push_test_section(
            &mut base,
            section_header(0, ElfSectionType::Symtab),
            Vec::new(),
        );
        base.symbols.push(test_symbol(symtab_idx, 0));
        base.symbols.push(test_symbol(symtab_idx, 1));
        let mut addrsig = section_header(0, ElfSectionType::LlvmAddrsig);
        addrsig.name = Some(b".llvm_addrsig".to_vec());
        addrsig.flags = ElfSectionFlags::SHF_EXCLUDE;
        addrsig.link = symtab_idx;
        addrsig.address_align = 1;
        addrsig.size = 1;
        let idx = usize::try_from(push_test_section(&mut base, addrsig, vec![1])).unwrap();
        assert!(base.to_oir().is_ok());

        let mut exec = base.clone();
        exec.header.file_type = ElfType::Executable;
        assert!(validate_oir_projection(&exec).is_err());

        let mut bad_addr = base.clone();
        bad_addr.section_headers.get_mut(idx).unwrap().address = 4;
        assert!(validate_oir_projection(&bad_addr).is_err());

        let mut missing_link = base.clone();
        missing_link.section_headers.get_mut(idx).unwrap().link = 999;
        assert!(validate_oir_projection(&missing_link).is_err());

        let mut non_symtab_link = base.clone();
        non_symtab_link.section_headers.get_mut(idx).unwrap().link = 0;
        assert!(validate_oir_projection(&non_symtab_link).is_err());

        let mut bad_info = base.clone();
        bad_info.section_headers.get_mut(idx).unwrap().info = 1;
        assert!(validate_oir_projection(&bad_info).is_err());

        let mut bad_align = base.clone();
        bad_align
            .section_headers
            .get_mut(idx)
            .unwrap()
            .address_align = 2;
        assert!(validate_oir_projection(&bad_align).is_err());

        let mut bad_entsize = base;
        bad_entsize.section_headers.get_mut(idx).unwrap().entry_size = 1;
        assert!(validate_oir_projection(&bad_entsize).is_err());
    }

    #[test]
    fn branch_cov_x86_64_and_arm_unwind_validation() {
        let mut x86_base = relocatable_file(TargetSpec::x86_64());
        let mut x86_unwind = section_header(0, ElfSectionType::from_raw(0x7000_0001));
        x86_unwind.flags = ElfSectionFlags::SHF_ALLOC;
        x86_unwind.address_align = 8;
        let x86_idx =
            usize::try_from(push_test_section(&mut x86_base, x86_unwind, Vec::new())).unwrap();
        assert!(validate_oir_projection(&x86_base).is_ok());

        let mut f = x86_base.clone();
        f.header.file_type = ElfType::Executable;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = x86_base.clone();
        f.section_headers.get_mut(x86_idx).unwrap().address = 8;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = x86_base.clone();
        f.section_headers.get_mut(x86_idx).unwrap().link = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = x86_base.clone();
        f.section_headers.get_mut(x86_idx).unwrap().info = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = x86_base.clone();
        f.section_headers.get_mut(x86_idx).unwrap().address_align = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = x86_base;
        f.section_headers.get_mut(x86_idx).unwrap().entry_size = 8;
        assert!(validate_oir_projection(&f).is_err());

        let mut arm_base = relocatable_file(TargetSpec::arm());
        let text_idx = push_test_section(
            &mut arm_base,
            section_header(0, ElfSectionType::Progbits),
            Vec::new(),
        );
        let mut arm_exidx = section_header(0, ElfSectionType::from_raw(0x7000_0001));
        arm_exidx.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_LINK_ORDER;
        arm_exidx.link = text_idx;
        arm_exidx.address_align = 4;
        arm_exidx.size = 8;
        let arm_idx =
            usize::try_from(push_test_section(&mut arm_base, arm_exidx, vec![0; 8])).unwrap();
        assert!(validate_oir_projection(&arm_base).is_ok());

        let mut f = arm_base.clone();
        f.header.file_type = ElfType::Executable;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = arm_base.clone();
        f.section_headers.get_mut(arm_idx).unwrap().address = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = arm_base.clone();
        f.section_headers.get_mut(arm_idx).unwrap().link = 0;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = arm_base.clone();
        f.section_headers.get_mut(arm_idx).unwrap().info = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = arm_base.clone();
        f.section_headers.get_mut(arm_idx).unwrap().link = 99;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = arm_base.clone();
        f.section_headers.get_mut(arm_idx).unwrap().address_align = 8;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = arm_base.clone();
        f.section_headers.get_mut(arm_idx).unwrap().entry_size = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = arm_base;
        f.section_headers.get_mut(arm_idx).unwrap().size = 4;
        assert!(validate_oir_projection(&f).is_err());
    }

    #[test]
    fn branch_cov_ia64_and_parisc_unwind_validation() {
        let mut ia64_base = relocatable_file(TargetSpec::ia64());
        let text_idx = push_test_section(
            &mut ia64_base,
            section_header(0, ElfSectionType::Progbits),
            Vec::new(),
        );
        let mut ia64_unwind = section_header(0, ElfSectionType::from_raw(0x7000_0001));
        ia64_unwind.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_LINK_ORDER;
        ia64_unwind.link = text_idx;
        ia64_unwind.info = text_idx;
        ia64_unwind.address_align = 8;
        let ia64_idx =
            usize::try_from(push_test_section(&mut ia64_base, ia64_unwind, Vec::new())).unwrap();
        assert!(validate_oir_projection(&ia64_base).is_ok());

        let mut f = ia64_base.clone();
        f.header.file_type = ElfType::Executable;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = ia64_base.clone();
        f.section_headers.get_mut(ia64_idx).unwrap().address = 8;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = ia64_base.clone();
        f.section_headers.get_mut(ia64_idx).unwrap().link = 0;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = ia64_base.clone();
        f.section_headers.get_mut(ia64_idx).unwrap().info = 99;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = ia64_base.clone();
        let hdr = f.section_headers.get_mut(ia64_idx).unwrap();
        hdr.link = 99;
        hdr.info = 99;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = ia64_base.clone();
        f.section_headers.get_mut(ia64_idx).unwrap().address_align = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = ia64_base;
        f.section_headers.get_mut(ia64_idx).unwrap().entry_size = 8;
        assert!(validate_oir_projection(&f).is_err());

        let mut pa_base = relocatable_file(TargetSpec::parisc());
        let text_idx = push_test_section(
            &mut pa_base,
            section_header(0, ElfSectionType::Progbits),
            Vec::new(),
        );
        let mut pa_unwind = section_header(0, ElfSectionType::from_raw(0x7000_0001));
        pa_unwind.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_INFO_LINK;
        pa_unwind.info = text_idx;
        pa_unwind.address_align = 4;
        pa_unwind.entry_size = 4;
        pa_unwind.size = 16;
        let pa_idx =
            usize::try_from(push_test_section(&mut pa_base, pa_unwind, vec![0; 16])).unwrap();
        assert!(validate_oir_projection(&pa_base).is_ok());

        let mut f = pa_base.clone();
        f.header.file_type = ElfType::Executable;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = pa_base.clone();
        f.section_headers.get_mut(pa_idx).unwrap().address = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = pa_base.clone();
        f.section_headers.get_mut(pa_idx).unwrap().link = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = pa_base.clone();
        f.section_headers.get_mut(pa_idx).unwrap().info = 0;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = pa_base.clone();
        f.section_headers.get_mut(pa_idx).unwrap().info = 99;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = pa_base.clone();
        f.section_headers.get_mut(pa_idx).unwrap().address_align = 8;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = pa_base.clone();
        f.section_headers.get_mut(pa_idx).unwrap().entry_size = 8;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = pa_base;
        f.section_headers.get_mut(pa_idx).unwrap().size = 8;
        assert!(validate_oir_projection(&f).is_err());
    }

    #[test]
    fn branch_cov_section_metadata_validation() {
        let mut lo_file = relocatable_file(TargetSpec::x86_64());
        let target_idx = push_test_section(
            &mut lo_file,
            section_header(0, ElfSectionType::Progbits),
            Vec::new(),
        );
        let mut lo_hdr = section_header(0, ElfSectionType::Progbits);
        lo_hdr.flags = ElfSectionFlags::SHF_LINK_ORDER;
        lo_hdr.link = target_idx;
        push_test_section(&mut lo_file, lo_hdr, Vec::new());
        assert!(validate_oir_projection(&lo_file).is_ok());

        let mut attr_base = relocatable_file(TargetSpec::x86_64());
        let mut attr_hdr = section_header(0, ElfSectionType::GnuAttributes);
        attr_hdr.size = 1;
        let attr_idx =
            usize::try_from(push_test_section(&mut attr_base, attr_hdr, b"A".to_vec())).unwrap();
        assert!(validate_oir_projection(&attr_base).is_ok());
        let mut f = attr_base.clone();
        f.section_headers.get_mut(attr_idx).unwrap().flags = ElfSectionFlags::SHF_ALLOC;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = attr_base.clone();
        f.section_headers.get_mut(attr_idx).unwrap().address = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = attr_base.clone();
        f.section_headers.get_mut(attr_idx).unwrap().link = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = attr_base.clone();
        f.section_headers.get_mut(attr_idx).unwrap().info = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = attr_base;
        f.section_headers.get_mut(attr_idx).unwrap().entry_size = 1;
        assert!(validate_oir_projection(&f).is_err());

        let mut mips_base = relocatable_file(TargetSpec::mips());
        let mut reginfo = section_header(0, ElfSectionType::MipsReginfo);
        reginfo.flags = ElfSectionFlags::SHF_ALLOC;
        reginfo.entry_size = 24;
        let reg_idx =
            usize::try_from(push_test_section(&mut mips_base, reginfo, Vec::new())).unwrap();
        assert!(validate_oir_projection(&mips_base).is_ok());
        let mut f = mips_base.clone();
        f.section_headers.get_mut(reg_idx).unwrap().flags = ElfSectionFlags::empty();
        assert!(validate_oir_projection(&f).is_err());
        let mut f = mips_base.clone();
        f.section_headers.get_mut(reg_idx).unwrap().flags =
            ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = mips_base.clone();
        f.section_headers.get_mut(reg_idx).unwrap().address = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = mips_base.clone();
        f.section_headers.get_mut(reg_idx).unwrap().link = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = mips_base.clone();
        f.section_headers.get_mut(reg_idx).unwrap().info = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = mips_base.clone();
        f.section_headers.get_mut(reg_idx).unwrap().entry_size = 0;
        assert!(validate_oir_projection(&f).is_err());

        let mut dwarf_base = relocatable_file(TargetSpec::mips());
        let linked_idx = push_test_section(
            &mut dwarf_base,
            section_header(0, ElfSectionType::Progbits),
            Vec::new(),
        );
        let dwarf_idx = usize::try_from(push_test_section(
            &mut dwarf_base,
            section_header(0, ElfSectionType::MipsDwarf),
            Vec::new(),
        ))
        .unwrap();
        let mut f = dwarf_base.clone();
        f.section_headers.get_mut(dwarf_idx).unwrap().flags = ElfSectionFlags::SHF_ALLOC;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = dwarf_base.clone();
        f.section_headers.get_mut(dwarf_idx).unwrap().link = linked_idx;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = dwarf_base.clone();
        let hdr = f.section_headers.get_mut(dwarf_idx).unwrap();
        hdr.flags = ElfSectionFlags::SHF_LINK_ORDER;
        hdr.link = linked_idx;
        assert!(validate_oir_projection(&f).is_ok());
        let mut f = dwarf_base;
        f.section_headers.get_mut(dwarf_idx).unwrap().info = 1;
        assert!(validate_oir_projection(&f).is_err());
    }

    #[test]
    fn branch_cov_group_and_symbol_validation() {
        let mut grp_base = relocatable_file(TargetSpec::x86_64());
        let symtab_idx = push_test_section(
            &mut grp_base,
            section_header(0, ElfSectionType::Symtab),
            Vec::new(),
        );
        let mut grp = section_header(0, ElfSectionType::Group);
        grp.link = symtab_idx;
        grp.entry_size = 4;
        grp.address_align = 4;
        grp.size = 8;
        let grp_idx = usize::try_from(push_test_section(&mut grp_base, grp, vec![0; 8])).unwrap();
        assert!(validate_oir_projection(&grp_base).is_ok());

        let mut f = grp_base.clone();
        f.header.file_type = ElfType::Executable;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = grp_base.clone();
        f.section_headers.get_mut(grp_idx).unwrap().address = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = grp_base.clone();
        f.section_headers.get_mut(grp_idx).unwrap().entry_size = 8;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = grp_base.clone();
        f.section_headers.get_mut(grp_idx).unwrap().address_align = 8;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = grp_base.clone();
        f.section_headers.get_mut(grp_idx).unwrap().size = 4;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = grp_base.clone();
        f.section_headers.get_mut(grp_idx).unwrap().size = 9;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = grp_base;
        f.section_headers.get_mut(grp_idx).unwrap().link = 0;
        assert!(validate_oir_projection(&f).is_err());

        let mut file_sym_base = relocatable_file(TargetSpec::x86_64());
        let mut fsym = test_symbol(1, 1);
        fsym.symbol_type = ElfSymbolType::File;
        fsym.bind = ElfSymbolBind::Local;
        fsym.section_index = ElfSectionIndex::Abs.raw();
        file_sym_base.symbols.push(fsym);
        assert!(validate_oir_projection(&file_sym_base).is_ok());
        let mut f = file_sym_base.clone();
        f.symbols.first_mut().unwrap().bind = ElfSymbolBind::Global;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = file_sym_base.clone();
        f.symbols.first_mut().unwrap().value = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = file_sym_base.clone();
        f.symbols.first_mut().unwrap().size = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = file_sym_base;
        f.symbols.first_mut().unwrap().visibility = ElfSymbolVisibility::Hidden;
        assert!(validate_oir_projection(&f).is_err());

        let mut sparc = relocatable_file(TargetSpec::sparc64());
        let mut ssym = test_symbol(1, 1);
        ssym.symbol_type = ElfSymbolType::Other(13);
        ssym.value = 2;
        sparc.symbols.push(ssym);
        assert!(validate_oir_projection(&sparc).is_ok());
        let mut f = sparc.clone();
        f.symbols.first_mut().unwrap().bind = ElfSymbolBind::Local;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = sparc.clone();
        f.symbols.first_mut().unwrap().section_index = 1;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = sparc;
        f.symbols.first_mut().unwrap().size = 1;
        assert!(validate_oir_projection(&f).is_err());

        let mut parisc = relocatable_file(TargetSpec::parisc());
        let nobits_idx = push_test_section(
            &mut parisc,
            section_header(0, ElfSectionType::Nobits),
            Vec::new(),
        );
        let mut psym = test_symbol(1, 1);
        psym.symbol_type = ElfSymbolType::Other(13);
        psym.section_index = nobits_idx;
        parisc.symbols.push(psym);
        assert!(validate_oir_projection(&parisc).is_err());

        let mut ppc = relocatable_file(TargetSpec::powerpc64());
        let mut code_hdr = section_header(0, ElfSectionType::Progbits);
        code_hdr.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_EXECINSTR;
        let code_idx = push_test_section(&mut ppc, code_hdr, Vec::new());
        let ppc_nobits = push_test_section(
            &mut ppc,
            section_header(0, ElfSectionType::Nobits),
            Vec::new(),
        );
        let mut ppc_sym = test_symbol(1, 1);
        ppc_sym.symbol_type = ElfSymbolType::Function;
        ppc_sym.section_index = code_idx;
        ppc_sym.other = 0x20;
        ppc.symbols.push(ppc_sym);
        assert!(validate_oir_projection(&ppc).is_ok());
        let mut f = ppc.clone();
        f.symbols.first_mut().unwrap().other = 0x10;
        assert!(validate_oir_projection(&f).is_err());
        let mut f = ppc;
        f.symbols.first_mut().unwrap().section_index = ppc_nobits;
        assert!(validate_oir_projection(&f).is_err());
    }

    #[test]
    fn branch_cov_note_segment_validation() {
        let mut base =
            ElfFile::parse_owned(write(&samples::hello_world_x86_64_linux().unwrap()).unwrap())
                .unwrap();
        let text_idx = base
            .section_headers
            .iter()
            .position(|header| header.section_type == ElfSectionType::Progbits && header.size != 0)
            .unwrap();
        let (off, addr, sz) = {
            let hdr = base.section_headers.get_mut(text_idx).unwrap();
            hdr.section_type = ElfSectionType::Note;
            hdr.flags = ElfSectionFlags::SHF_ALLOC;
            hdr.address_align = 1;
            (hdr.offset, hdr.address, hdr.size)
        };
        let note_prog = ElfProgramHeader {
            index: 0,
            segment_type: ElfSegmentType::Note,
            flags: ElfSegmentFlags::PF_R,
            offset: off,
            virtual_address: addr,
            physical_address: addr,
            file_size: sz,
            memory_size: sz,
            align: 1,
        };
        assert!(validate_derivable_note_segment(&base, &note_prog, false, &[]).is_ok());

        let mut p = note_prog.clone();
        p.memory_size = sz + 4;
        assert!(validate_derivable_note_segment(&base, &p, false, &[]).is_err());
        let mut p = note_prog.clone();
        p.align = 0;
        assert!(validate_derivable_note_segment(&base, &p, false, &[]).is_err());
        let mut f = base.clone();
        f.section_headers.get_mut(text_idx).unwrap().size = sz - 4;
        assert!(validate_derivable_note_segment(&f, &note_prog, false, &[]).is_err());
        let mut p = note_prog.clone();
        p.align = 8;
        assert!(validate_derivable_note_segment(&base, &p, false, &[]).is_err());

        let mut f = base.clone();
        f.section_headers.get_mut(text_idx).unwrap().flags = ElfSectionFlags::empty();
        assert!(validate_derivable_note_segment(&f, &note_prog, false, &[]).is_err());
        let mut f = base.clone();
        f.section_headers.get_mut(text_idx).unwrap().offset = off - 1;
        assert!(validate_derivable_note_segment(&f, &note_prog, false, &[]).is_err());
        let mut f = base.clone();
        f.section_headers.get_mut(text_idx).unwrap().address = addr - 1;
        assert!(validate_derivable_note_segment(&f, &note_prog, false, &[]).is_err());
        let mut f = base;
        f.section_headers.get_mut(text_idx).unwrap().address = addr + 1;
        assert!(validate_derivable_note_segment(&f, &note_prog, false, &[]).is_err());
    }

    #[test]
    fn branch_cov_dynamic_section_validation() {
        let mut dyn_file = relocatable_file(TargetSpec::x86_64());
        dyn_file.header.file_type = ElfType::Executable;
        let mut strtab = section_header(0, ElfSectionType::Strtab);
        strtab.flags = ElfSectionFlags::SHF_ALLOC;
        let strtab_idx = push_test_section(&mut dyn_file, strtab, vec![0]);
        let mut dynsym = section_header(0, ElfSectionType::Dynsym);
        dynsym.flags = ElfSectionFlags::SHF_ALLOC;
        let dynsym_idx = push_test_section(&mut dyn_file, dynsym, vec![0; 24]);

        let mut sec = section_header(99, ElfSectionType::Strtab);
        sec.flags = ElfSectionFlags::SHF_ALLOC;
        sec.address_align = 0;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.address_align = 3;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.address_align = 4;
        sec.address = 1;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.address = 0;
        sec.info = 1;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());

        sec.section_type = ElfSectionType::Hash;
        sec.entry_size = 4;
        sec.link = strtab_idx;
        sec.info = 0;
        sec.size = 8;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.link = dynsym_idx;
        sec.info = 1;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.info = 0;
        sec.size = 9;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());

        sec.section_type = ElfSectionType::Dynamic;
        sec.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        sec.entry_size = 16;
        sec.link = 0;
        sec.size = 16;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.link = dynsym_idx;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.link = strtab_idx;
        sec.size = 1;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());

        sec.section_type = ElfSectionType::Dynsym;
        sec.flags = ElfSectionFlags::SHF_ALLOC;
        sec.entry_size = 24;
        sec.info = 1;
        sec.size = 24;
        sec.link = 0;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.link = dynsym_idx;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.link = strtab_idx;
        sec.info = 2;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
        sec.info = 1;
        sec.size = 25;
        assert!(validate_projected_dynamic_section(&dyn_file, &sec).is_err());
    }

    #[test]
    fn branch_cov_dynamic_and_relro_segment_validation() {
        let mut dyn_file = relocatable_file(TargetSpec::x86_64());
        dyn_file.header.file_type = ElfType::Executable;
        let nonalloc_dyn = section_header(0, ElfSectionType::Dynamic);
        push_test_section(&mut dyn_file, nonalloc_dyn, Vec::new());
        let mut wrong_addr_dyn = section_header(0, ElfSectionType::Dynamic);
        wrong_addr_dyn.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        wrong_addr_dyn.address = 0x9000;
        push_test_section(&mut dyn_file, wrong_addr_dyn, Vec::new());
        let mut good_dyn = section_header(0, ElfSectionType::Dynamic);
        good_dyn.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        good_dyn.address = 0x2000;
        good_dyn.offset = 0x100;
        good_dyn.size = 16;
        good_dyn.address_align = 8;
        push_test_section(&mut dyn_file, good_dyn.clone(), vec![0; 16]);
        let dyn_phdr = ElfProgramHeader {
            index: 0,
            segment_type: ElfSegmentType::Dynamic,
            flags: ElfSegmentFlags::PF_R | ElfSegmentFlags::PF_W,
            offset: 0x100,
            virtual_address: 0x2000,
            physical_address: 0x2000,
            file_size: 16,
            memory_size: 16,
            align: 8,
        };
        assert!(validate_derivable_dynamic_segment(&dyn_file, &dyn_phdr).is_ok());
        let mut p = dyn_phdr.clone();
        p.memory_size = 32;
        assert!(validate_derivable_dynamic_segment(&dyn_file, &p).is_err());
        let mut p = dyn_phdr.clone();
        p.flags = ElfSegmentFlags::PF_R;
        assert!(validate_derivable_dynamic_segment(&dyn_file, &p).is_err());
        let mut p = dyn_phdr.clone();
        p.align = 16;
        assert!(validate_derivable_dynamic_segment(&dyn_file, &p).is_err());
        push_test_section(&mut dyn_file, good_dyn, vec![0; 16]);
        assert!(validate_derivable_dynamic_segment(&dyn_file, &dyn_phdr).is_err());
    }

    #[test]
    fn branch_cov_relro_segment_validation() {
        let mut relro_file = relocatable_file(TargetSpec::x86_64());
        let mut nobits = section_header(0, ElfSectionType::Nobits);
        nobits.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        nobits.address = 0x3000;
        nobits.offset = 0x200;
        nobits.size = 4;
        push_test_section(&mut relro_file, nobits, Vec::new());
        let mut low_addr = section_header(0, ElfSectionType::Progbits);
        low_addr.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        low_addr.address = 0x1000;
        low_addr.offset = 0x200;
        low_addr.size = 4;
        push_test_section(&mut relro_file, low_addr, vec![0; 4]);
        let mut first = section_header(0, ElfSectionType::Progbits);
        first.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        first.address = 0x3000;
        first.offset = 0x200;
        first.size = 4;
        let first_idx =
            usize::try_from(push_test_section(&mut relro_file, first, vec![0; 4])).unwrap();
        let mut second = section_header(0, ElfSectionType::Progbits);
        second.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_WRITE;
        second.address = 0x3004;
        second.offset = 0x204;
        second.size = 4;
        let second_idx =
            usize::try_from(push_test_section(&mut relro_file, second, vec![0; 4])).unwrap();
        let relro_phdr = ElfProgramHeader {
            index: 0,
            segment_type: ElfSegmentType::GnuRelro,
            flags: ElfSegmentFlags::PF_R,
            offset: 0x200,
            virtual_address: 0x3000,
            physical_address: 0x3000,
            file_size: 8,
            memory_size: 8,
            align: 1,
        };
        assert!(validate_derivable_relro_segment(&relro_file, &relro_phdr).is_ok());

        let mut p = relro_phdr.clone();
        p.file_size = 0;
        assert!(validate_derivable_relro_segment(&relro_file, &p).is_err());
        let mut p = relro_phdr.clone();
        p.memory_size = 12;
        assert!(validate_derivable_relro_segment(&relro_file, &p).is_err());
        let mut p = relro_phdr.clone();
        p.align = 4;
        assert!(validate_derivable_relro_segment(&relro_file, &p).is_err());

        let mut f = relro_file.clone();
        f.section_headers.get_mut(first_idx).unwrap().offset = 0x202;
        assert!(validate_derivable_relro_segment(&f, &relro_phdr).is_err());

        let mut f = relro_file.clone();
        let mut p = relro_phdr.clone();
        p.file_size = 12;
        p.memory_size = 12;
        f.section_headers.get_mut(second_idx).unwrap().address = 0x3008;
        assert!(validate_derivable_relro_segment(&f, &p).is_err());

        let mut f = relro_file;
        let mut p = relro_phdr;
        p.file_size = 12;
        p.memory_size = 12;
        f.section_headers.get_mut(second_idx).unwrap().offset = 0x208;
        assert!(validate_derivable_relro_segment(&f, &p).is_err());
    }

    #[test]
    fn branch_cov_tls_load_overlay_and_relocs() {
        let mut tls_file = relocatable_file(TargetSpec::x86_64());
        tls_file.header.file_type = ElfType::Executable;
        let mut tbss = section_header(0, ElfSectionType::Nobits);
        tbss.flags = ElfSectionFlags::SHF_ALLOC | ElfSectionFlags::SHF_TLS;
        tbss.address = 0x2000;
        tbss.offset = 0;
        tbss.size = 0;
        let tbss_idx = push_test_section(&mut tls_file, tbss, Vec::new());
        let mut tls_phdr = program_header(0, ElfSegmentType::Tls);
        tls_phdr.flags = ElfSegmentFlags::PF_R;
        tls_phdr.virtual_address = 0x2000;
        tls_phdr.physical_address = 0x2000;
        tls_phdr.align = 0;
        tls_file.program_headers.push(tls_phdr);
        let mut tls_mod = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        let name = tls_mod.intern(".tbss").unwrap();
        let tbss_id = tls_mod
            .add_section(Section {
                name,
                kind: SectionKind::Bss,
                address: 0x2000,
                align: 1,
                flags: SectionFlags {
                    read: true,
                    write: false,
                    execute: false,
                    tls: true,
                },
                data: Vec::new(),
                size: 0,
            })
            .unwrap();
        assert!(
            add_projected_tls_template(&mut tls_mod, &tls_file, &[(tbss_idx, tbss_id)]).is_err()
        );
        tls_file.program_headers.first_mut().unwrap().align = 1;
        assert!(
            add_projected_tls_template(&mut tls_mod, &tls_file, &[(tbss_idx, tbss_id)]).is_ok()
        );
        tls_file
            .section_headers
            .get_mut(usize::try_from(tbss_idx).unwrap())
            .unwrap()
            .size = 8;
        assert!(
            add_projected_tls_template(&mut tls_mod, &tls_file, &[(tbss_idx, tbss_id)]).is_err()
        );

        let mut load_file = relocatable_file(TargetSpec::x86_64());
        load_file.header.file_type = ElfType::Executable;
        load_file.header.program_header_offset = elf64::EHDR_SIZE;
        load_file.header.program_header_entry_size = u16::try_from(elf64::PHDR_SIZE).unwrap();
        load_file.header.program_header_count = 1;
        let prefix = elf64::EHDR_SIZE + elf64::PHDR_SIZE;
        load_file.bytes = Cow::Owned(vec![0; usize::try_from(prefix + 16).unwrap()]);
        let mut load_phdr = program_header(0, ElfSegmentType::Load);
        load_phdr.flags = ElfSegmentFlags::PF_R;
        load_phdr.offset = 0;
        load_phdr.virtual_address = 1;
        load_phdr.file_size = prefix;
        load_phdr.memory_size = prefix;
        load_phdr.align = 1;
        load_file.program_headers.push(load_phdr);
        let mut load_mod = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
        assert!(add_projected_segments(&mut load_mod, &load_file, &[]).is_err());
        let p = load_file.program_headers.first_mut().unwrap();
        p.align = crate::consts::PAGE_SIZE;
        p.virtual_address = crate::consts::PAGE_SIZE;
        p.memory_size = prefix + 8;
        assert!(add_projected_segments(&mut load_mod, &load_file, &[]).is_err());
    }

    #[test]
    fn branch_cov_projected_overlay_sections() {
        let mut ov_file = relocatable_file(TargetSpec::x86_64());
        let mut s_nonalloc = section_header(0, ElfSectionType::Progbits);
        s_nonalloc.size = 4;
        let i1 = push_test_section(&mut ov_file, s_nonalloc, vec![0; 4]);
        let mut s_nobits = section_header(0, ElfSectionType::Nobits);
        s_nobits.flags = ElfSectionFlags::SHF_ALLOC;
        s_nobits.address = 0x2000;
        s_nobits.offset = 0x100;
        s_nobits.size = 4;
        let i2 = push_test_section(&mut ov_file, s_nobits, Vec::new());
        let mut s_low_off = section_header(0, ElfSectionType::Progbits);
        s_low_off.flags = ElfSectionFlags::SHF_ALLOC;
        s_low_off.address = 0x2000;
        s_low_off.offset = 0x80;
        s_low_off.size = 4;
        let i3 = push_test_section(&mut ov_file, s_low_off, vec![0; 4]);
        let mut s_high_off = section_header(0, ElfSectionType::Progbits);
        s_high_off.flags = ElfSectionFlags::SHF_ALLOC;
        s_high_off.address = 0x2000;
        s_high_off.offset = 0x104;
        s_high_off.size = 4;
        let i4 = push_test_section(&mut ov_file, s_high_off, vec![0; 4]);
        let mut s_good = section_header(0, ElfSectionType::Progbits);
        s_good.flags = ElfSectionFlags::SHF_ALLOC;
        s_good.address = 0x2000;
        s_good.offset = 0x100;
        s_good.size = 4;
        let i5 = push_test_section(&mut ov_file, s_good, vec![0; 4]);
        let ov_phdr = ElfProgramHeader {
            index: 0,
            segment_type: ElfSegmentType::GnuRelro,
            flags: ElfSegmentFlags::PF_R,
            offset: 0x100,
            virtual_address: 0x2000,
            physical_address: 0x2000,
            file_size: 4,
            memory_size: 4,
            align: 1,
        };
        let sids = [
            (i1, SectionId::from_raw(0)),
            (i2, SectionId::from_raw(1)),
            (i3, SectionId::from_raw(2)),
            (i4, SectionId::from_raw(3)),
            (i5, SectionId::from_raw(4)),
        ];
        assert_eq!(
            projected_overlay_sections(&ov_file, &sids, &ov_phdr).unwrap(),
            vec![SectionId::from_raw(4)]
        );
    }

    #[test]
    fn branch_cov_add_projected_relocations() {
        let mut rv_mod = ObjectModule::new(BinaryFormat::Elf, TargetSpec::riscv64());
        rv_mod.set_kind(ObjectKind::Relocatable);
        let n1 = rv_mod.intern(".text").unwrap();
        let s1 = rv_mod
            .add_section(Section {
                name: n1,
                kind: SectionKind::Text,
                address: 0x1000,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let n2 = rv_mod.intern(".text.other").unwrap();
        let s2 = rv_mod
            .add_section(Section {
                name: n2,
                kind: SectionKind::Text,
                address: 0x2000,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let sym_id = rv_mod
            .add_symbol(SymbolEntry {
                name: n1,
                value: 0,
                size: 0,
                section: Some(s1),
                kind: SymbolKind::Section,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        rv_mod
            .add_symbol(SymbolEntry {
                name: n2,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::Section,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::none(),
            })
            .unwrap();

        let mut rv_file = relocatable_file(TargetSpec::riscv64());
        let mut rela1 = section_header(0, ElfSectionType::Rela);
        rela1.link = 1;
        rela1.info = 1;
        let r1_idx = push_test_section(&mut rv_file, rela1, Vec::new());
        let mut rela2 = section_header(0, ElfSectionType::Rela);
        rela2.link = 1;
        rela2.info = 2;
        let r2_idx = push_test_section(&mut rv_file, rela2, Vec::new());

        let mut r_align = relocation(r1_idx, 1);
        r_align.relocation_type = ElfRelocationType::RRiscvAlign;
        r_align.offset = 0x1000;
        let mut r_relax_sym = relocation(r1_idx, 1);
        r_relax_sym.relocation_type = ElfRelocationType::RRiscvRelax;
        r_relax_sym.offset = 0x1000;
        rv_file.relocations.push(r_align);
        rv_file.relocations.push(r_relax_sym);

        let sec_ids = [(1, s1), (2, s2)];
        let sym_ids = [(1, 1, sym_id)];
        rv_file.header.file_type = ElfType::Dynamic;
        assert!(add_projected_relocations(&mut rv_mod, &rv_file, &sec_ids, &sym_ids).is_ok());
        rv_file.header.file_type = ElfType::Core;
        assert!(add_projected_relocations(&mut rv_mod, &rv_file, &sec_ids, &sym_ids).is_ok());

        rv_file.header.file_type = ElfType::Relocatable;
        rv_file.relocations.clear();
        let mut r_first = relocation(r1_idx, 1);
        r_first.relocation_type = ElfRelocationType::from_raw(1);
        let mut r_cross = relocation(r2_idx, 0);
        r_cross.relocation_type = ElfRelocationType::RRiscvRelax;
        rv_file.relocations.push(r_first);
        rv_file.relocations.push(r_cross);
        assert!(add_projected_relocations(&mut rv_mod, &rv_file, &sec_ids, &sym_ids).is_err());
    }

    #[test]
    fn branch_cov_ppc64_toc_relocations() {
        let mut ppc_mod = ObjectModule::new(BinaryFormat::Elf, TargetSpec::powerpc64());
        ppc_mod.set_kind(ObjectKind::Relocatable);
        let pn = ppc_mod.intern(".text").unwrap();
        let ps = ppc_mod
            .add_section(Section {
                name: pn,
                kind: SectionKind::Text,
                address: 0,
                align: 4,
                flags: SectionFlags::code(),
                data: vec![0; 8],
                size: 8,
            })
            .unwrap();
        let psym = ppc_mod
            .add_symbol(SymbolEntry {
                name: pn,
                value: 0,
                size: 0,
                section: Some(ps),
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        let mut ppc_file = relocatable_file(TargetSpec::powerpc64());
        let mut ppc_rela = section_header(0, ElfSectionType::Rela);
        ppc_rela.link = 1;
        ppc_rela.info = 1;
        let pr_idx = push_test_section(&mut ppc_file, ppc_rela, Vec::new());
        let mut toc_sym = relocation(pr_idx, 1);
        toc_sym.relocation_type = ElfRelocationType::RPpc64Toc;
        let mut toc_zero = relocation(pr_idx, 0);
        toc_zero.relocation_type = ElfRelocationType::RPpc64Toc;
        ppc_file.relocations.push(toc_sym);
        ppc_file.relocations.push(toc_zero);
        assert!(
            add_projected_relocations(&mut ppc_mod, &ppc_file, &[(1, ps)], &[(1, 1, psym)]).is_ok()
        );
    }
}
