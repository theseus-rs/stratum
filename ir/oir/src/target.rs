//! Target description: architecture, endianness, and pointer width.
//!
//! A [`TargetSpec`] is the small bundle of facts a codec needs to lay bytes out correctly.
//! It is deliberately data; the same read/write code handles every triple in the build
//! matrix by branching on these values rather than on per-target code paths.

/// `ARCv2` HS processor selection in ELF `e_flags`.
pub const ELF_EF_ARC_CPU_ARCV2HS: u32 = 6;
/// GNU AVR2 processor profile in ELF `e_flags`.
pub const ELF_EF_AVR_ARCH_AVR2: u32 = 2;
/// GNU AVR3 processor profile in ELF `e_flags`.
pub const ELF_EF_AVR_ARCH_AVR3: u32 = 3;
/// GNU AVR5 processor profile in ELF `e_flags`.
pub const ELF_EF_AVR_ARCH_AVR5: u32 = 5;
/// Kalray KV3 V1 core with 64-bit addressing in ELF `e_flags`.
pub const ELF_EF_KVX_KV3_V1_64: u32 = 0x1308;
/// Kalray KV3 V2 core with 64-bit addressing in ELF `e_flags`.
pub const ELF_EF_KVX_KV3_V2_64: u32 = 0x2308;

/// Byte order of multi-byte integers in the encoded image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endianness {
    /// Least-significant byte first.
    Little,
    /// Most-significant byte first.
    Big,
}

/// Width of a pointer / native machine word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PtrWidth {
    /// 8-bit pointers.
    W8,
    /// 16-bit pointers.
    W16,
    /// 32-bit pointers.
    W32,
    /// 64-bit pointers.
    W64,
}

impl PtrWidth {
    /// The width in bytes.
    #[must_use]
    #[inline(never)]
    pub const fn bytes(self) -> u8 {
        match self {
            Self::W8 => 1,
            Self::W16 => 2,
            Self::W32 => 4,
            Self::W64 => 8,
        }
    }
}

/// Instruction-set architecture of the encoded image.
///
/// The variants cover every ISA family in the CI build matrix; the
/// [`Other`](Architecture::Other) arm preserves the raw format-specific machine id for
/// round-tripping images Stratum does not model in detail. Endianness and pointer width are
/// carried separately on [`TargetSpec`], so big-/little-endian and 32-/64-bit flavours of the
/// same ISA share one variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Architecture {
    /// 32-bit x86 (`i386`/`i586`/`i686`).
    X86,
    /// `x86_64` / AMD64.
    X86_64,
    /// 32-bit Arm (`arm`, `armv5te`, `armv7`, `thumb*`).
    Arm,
    /// 64-bit Arm (`aarch64`, `aarch64_be`).
    Aarch64,
    /// DEC Alpha.
    Alpha,
    /// Intel IA-64 / Itanium.
    Ia64,
    /// 64-bit RISC-V (`riscv64gc`).
    Riscv64,
    /// 32-bit RISC-V (`riscv32`).
    Riscv32,
    /// 32-bit PowerPC (`powerpc`).
    PowerPc,
    /// 64-bit PowerPC (`powerpc64`, `powerpc64le`).
    PowerPc64,
    /// 32-bit PA-RISC (`hppa`, `hppa1.1`, `hppa2.0n`).
    PaRisc,
    /// 64-bit PA-RISC 2.0 wide mode (`hppa64`, `hppa2.0w`).
    PaRisc64,
    /// 32-bit MIPS (`mips`, `mipsel`).
    Mips,
    /// 64-bit MIPS (`mips64`, `mips64el`).
    Mips64,
    /// IBM Z (`s390x`).
    S390x,
    /// 64-bit `LoongArch` (`loongarch64`).
    LoongArch64,
    /// 32-bit `LoongArch` (`loongarch32`).
    LoongArch32,
    /// 32-bit SPARC (`sparc`).
    Sparc,
    /// 64-bit SPARC (`sparc64`, `sparcv9`).
    Sparc64,
    /// 32-bit WebAssembly.
    Wasm32,
    /// 64-bit WebAssembly.
    Wasm64,
    /// AVR.
    Avr,
    /// BPF / eBPF.
    Bpf,
    /// C-SKY.
    Csky,
    /// Synopsys ARC.
    Arc,
    /// Analog Devices Blackfin.
    Bfin,
    /// National Semiconductor `CompactRISC` CR16.
    Cr16,
    /// Axis Communications ETRAX CRIS.
    Cris,
    /// National Semiconductor `CompactRISC` CRX.
    Crx,
    /// Mitsubishi D10V.
    D10v,
    /// Mitsubishi D30V.
    D30v,
    /// DLX educational/load-store RISC ISA.
    Dlx,
    /// Adapteva Epiphany.
    Epiphany,
    /// Fujitsu FR30.
    Fr30,
    /// Fujitsu FR-V.
    Frv,
    /// Renesas H8/300 family.
    H8300,
    /// Ubicom/Scenix IP2K family.
    Ip2k,
    /// Vitesse/Sitera IQ2000 network processor ISA.
    Iq2000,
    /// Kalray KVX VLIW manycore processor ISA.
    Kvx,
    /// Renesas M16C/M32C family.
    M32c,
    /// Renesas/Mitsubishi M32R family.
    M32r,
    /// Motorola/Freescale 68HC11 and 68HC12 microcontroller family.
    M68hc11,
    /// Motorola `MCore` embedded RISC ISA.
    Mcore,
    /// Toshiba `MeP` media processor ISA.
    Mep,
    /// Imagination Technologies Meta / `MetaG`.
    Metag,
    /// Xilinx `MicroBlaze` soft-core processor ISA.
    Microblaze,
    /// Matsushita/Panasonic MN10200 microcontroller ISA.
    Mn10200,
    /// Matsushita/Panasonic MN10300 and AM33 embedded ISA family.
    Mn10300,
    /// Morpho Technologies MT/MRISC embedded processor ISA.
    Mt,
    /// Qualcomm Hexagon / QDSP6.
    Hexagon,
    /// MSP430.
    Msp430,
    /// Motorola 6800.
    M6800,
    /// Motorola 6805.
    M6805,
    /// Motorola 6809.
    M6809,
    /// Motorola 68000 family.
    M68k,
    /// FTDI FT32 embedded RISC ISA.
    Ft32,
    /// `LatticeMico32` embedded RISC ISA.
    Lm32,
    /// Donald Knuth MMIX.
    Mmix,
    /// Moxie embedded RISC ISA.
    Moxie,
    /// Sun picoJava bytecode-oriented processor ISA.
    Pj,
    /// Intel 8085.
    I8085,
    /// Intel MCS-48 / 8039.
    Mcs48,
    /// Intel MCS-51 / 8051.
    Mcs51,
    /// MOS Technology 6502.
    Mos6502,
    /// Western Design Center 65C816.
    Wdc65816,
    /// DEC PDP-11.
    Pdp11,
    /// Zilog Z80.
    Z80,
    /// Xtensa LX.
    Xtensa,
    /// Renesas `SuperH`.
    SuperH,
    /// Andes NDS32.
    Nds32,
    /// Altera/Intel Nios II.
    Nios2,
    /// National Semiconductor NS32000.
    Ns32k,
    /// `OpenRISC` 1000.
    Or1k,
    /// Texas Instruments PRU.
    Pru,
    /// Renesas RL78.
    Rl78,
    /// Renesas RX.
    Rx,
    /// Freescale/NXP S12Z.
    S12z,
    /// Sunplus S+core.
    Score,
    /// Cell SPU.
    Spu,
    /// Texas Instruments TMS320C30.
    Tic30,
    /// Texas Instruments `TMS320C4x`.
    Tic4x,
    /// Texas Instruments `TMS320C54x`.
    Tic54x,
    /// Texas Instruments `TMS320C6x`.
    Tic6x,
    /// Tilera TILE-Gx.
    TileGx,
    /// Tilera `TILEPro`.
    TilePro,
    /// NEC/Renesas V850.
    V850,
    /// DEC VAX.
    Vax,
    /// Visium.
    Visium,
    /// Freescale XGATE.
    Xgate,
    /// Sanyo `Xstormy16`.
    Xstormy16,
    /// Zilog Z8000.
    Z8k,
    /// An architecture Stratum does not model, keyed by its raw machine id.
    Other(u32),
}

impl Architecture {
    /// A short, stable lowercase name used in dumps and diagnostics.
    #[must_use]
    #[inline(never)]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Aarch64 => "aarch64",
            Self::Alpha => "alpha",
            Self::Ia64 => "ia64",
            Self::Riscv64 => "riscv64",
            Self::Riscv32 => "riscv32",
            Self::PowerPc => "powerpc",
            Self::PowerPc64 => "powerpc64",
            Self::PaRisc => "parisc",
            Self::PaRisc64 => "parisc64",
            Self::Mips => "mips",
            Self::Mips64 => "mips64",
            Self::S390x => "s390x",
            Self::LoongArch64 => "loongarch64",
            Self::LoongArch32 => "loongarch32",
            Self::Sparc => "sparc",
            Self::Sparc64 => "sparc64",
            Self::Wasm32 => "wasm32",
            Self::Wasm64 => "wasm64",
            Self::Avr => "avr",
            Self::Bpf => "bpf",
            Self::Csky => "csky",
            Self::Arc => "arc",
            Self::Bfin => "bfin",
            Self::Cr16 => "cr16",
            Self::Cris => "cris",
            Self::Crx => "crx",
            Self::D10v => "d10v",
            Self::D30v => "d30v",
            Self::Dlx => "dlx",
            Self::Epiphany => "epiphany",
            Self::Fr30 => "fr30",
            Self::Frv => "frv",
            Self::H8300 => "h8300",
            Self::Ip2k => "ip2k",
            Self::Iq2000 => "iq2000",
            Self::Kvx => "kvx",
            Self::M32c => "m32c",
            Self::M32r => "m32r",
            Self::M68hc11 => "m68hc11",
            Self::Mcore => "mcore",
            Self::Mep => "mep",
            Self::Metag => "metag",
            Self::Microblaze => "microblaze",
            Self::Mn10200 => "mn10200",
            Self::Mn10300 => "mn10300",
            Self::Mt => "mt",
            Self::Hexagon => "hexagon",
            Self::Msp430 => "msp430",
            Self::M6800 => "m6800",
            Self::M6805 => "m6805",
            Self::M6809 => "m6809",
            Self::M68k => "m68k",
            Self::Ft32 => "ft32",
            Self::Lm32 => "lm32",
            Self::Mmix => "mmix",
            Self::Moxie => "moxie",
            Self::Pj => "pj",
            Self::I8085 => "i8085",
            Self::Mcs48 => "mcs48",
            Self::Mcs51 => "mcs51",
            Self::Mos6502 => "mos6502",
            Self::Wdc65816 => "wdc65816",
            Self::Pdp11 => "pdp11",
            Self::Z80 => "z80",
            Self::Xtensa => "xtensa",
            Self::SuperH => "superh",
            Self::Nds32 => "nds32",
            Self::Nios2 => "nios2",
            Self::Ns32k => "ns32k",
            Self::Or1k => "or1k",
            Self::Pru => "pru",
            Self::Rl78 => "rl78",
            Self::Rx => "rx",
            Self::S12z => "s12z",
            Self::Score => "score",
            Self::Spu => "spu",
            Self::Tic30 => "tic30",
            Self::Tic4x => "tic4x",
            Self::Tic54x => "tic54x",
            Self::Tic6x => "tic6x",
            Self::TileGx => "tilegx",
            Self::TilePro => "tilepro",
            Self::V850 => "v850",
            Self::Vax => "vax",
            Self::Visium => "visium",
            Self::Xgate => "xgate",
            Self::Xstormy16 => "xstormy16",
            Self::Z8k => "z8k",
            Self::Other(_) => "other",
        }
    }

    /// Recovers a modeled architecture from its stable canonical [`name`](Self::name).
    ///
    /// The unparameterized `other` spelling maps to machine id zero. Formats that serialize an
    /// explicit raw id should parse that wrapper before calling this helper.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "x86" => Self::X86,
            "x86_64" => Self::X86_64,
            "arm" => Self::Arm,
            "aarch64" => Self::Aarch64,
            "alpha" => Self::Alpha,
            "ia64" => Self::Ia64,
            "riscv64" => Self::Riscv64,
            "riscv32" => Self::Riscv32,
            "powerpc" => Self::PowerPc,
            "powerpc64" => Self::PowerPc64,
            "parisc" => Self::PaRisc,
            "parisc64" => Self::PaRisc64,
            "mips" => Self::Mips,
            "mips64" => Self::Mips64,
            "s390x" => Self::S390x,
            "loongarch64" => Self::LoongArch64,
            "loongarch32" => Self::LoongArch32,
            "sparc" => Self::Sparc,
            "sparc64" => Self::Sparc64,
            "wasm32" => Self::Wasm32,
            "wasm64" => Self::Wasm64,
            "avr" => Self::Avr,
            "bpf" => Self::Bpf,
            "csky" => Self::Csky,
            "arc" => Self::Arc,
            "bfin" => Self::Bfin,
            "cr16" => Self::Cr16,
            "cris" => Self::Cris,
            "crx" => Self::Crx,
            "d10v" => Self::D10v,
            "d30v" => Self::D30v,
            "dlx" => Self::Dlx,
            "epiphany" => Self::Epiphany,
            "fr30" => Self::Fr30,
            "frv" => Self::Frv,
            "h8300" => Self::H8300,
            "ip2k" => Self::Ip2k,
            "iq2000" => Self::Iq2000,
            "kvx" => Self::Kvx,
            "m32c" => Self::M32c,
            "m32r" => Self::M32r,
            "m68hc11" => Self::M68hc11,
            "mcore" => Self::Mcore,
            "mep" => Self::Mep,
            "metag" => Self::Metag,
            "microblaze" => Self::Microblaze,
            "mn10200" => Self::Mn10200,
            "mn10300" => Self::Mn10300,
            "mt" => Self::Mt,
            "hexagon" => Self::Hexagon,
            "msp430" => Self::Msp430,
            "m6800" => Self::M6800,
            "m6805" => Self::M6805,
            "m6809" => Self::M6809,
            "m68k" => Self::M68k,
            "ft32" => Self::Ft32,
            "lm32" => Self::Lm32,
            "mmix" => Self::Mmix,
            "moxie" => Self::Moxie,
            "pj" => Self::Pj,
            "i8085" => Self::I8085,
            "mcs48" => Self::Mcs48,
            "mcs51" => Self::Mcs51,
            "mos6502" => Self::Mos6502,
            "wdc65816" => Self::Wdc65816,
            "pdp11" => Self::Pdp11,
            "z80" => Self::Z80,
            "xtensa" => Self::Xtensa,
            "superh" => Self::SuperH,
            "nds32" => Self::Nds32,
            "nios2" => Self::Nios2,
            "ns32k" => Self::Ns32k,
            "or1k" => Self::Or1k,
            "pru" => Self::Pru,
            "rl78" => Self::Rl78,
            "rx" => Self::Rx,
            "s12z" => Self::S12z,
            "score" => Self::Score,
            "spu" => Self::Spu,
            "tic30" => Self::Tic30,
            "tic4x" => Self::Tic4x,
            "tic54x" => Self::Tic54x,
            "tic6x" => Self::Tic6x,
            "tilegx" => Self::TileGx,
            "tilepro" => Self::TilePro,
            "v850" => Self::V850,
            "vax" => Self::Vax,
            "visium" => Self::Visium,
            "xgate" => Self::Xgate,
            "xstormy16" => Self::Xstormy16,
            "z8k" => Self::Z8k,
            "other" => Self::Other(0),
            _ => return None,
        })
    }
}

/// The architecture, endianness, and pointer width a codec must honour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TargetSpec {
    /// Instruction-set architecture.
    pub arch: Architecture,
    /// Byte order.
    pub endian: Endianness,
    /// Pointer width.
    pub ptr_width: PtrWidth,
}

impl TargetSpec {
    /// Returns the mandatory ELF ABI/processor flags implied by this concrete target.
    ///
    /// `None` means that the architecture either uses zero or requires additional assembly-mode
    /// state (for example KVX, MIPS64, or RISC-V) before a correct value can be selected.
    #[must_use]
    pub const fn default_elf_header_flags(self) -> Option<u32> {
        match self.arch {
            Architecture::Arm => Some(0x0500_0000),
            Architecture::Ia64 => Some(if matches!(self.endian, Endianness::Big) {
                0x18
            } else {
                0x10
            }),
            Architecture::PaRisc => Some(0x0000_020b),
            Architecture::PaRisc64 => Some(0x0009_0214),
            // The concrete 32-bit MIPS target is the GNU o32 profile. MIPS64 remains
            // mode-dependent because its target description does not distinguish n32 from n64.
            Architecture::Mips => Some(0x1000),
            Architecture::LoongArch32 => Some(0x41),
            Architecture::LoongArch64 => Some(0x43),
            Architecture::Avr => Some(ELF_EF_AVR_ARCH_AVR2),
            Architecture::Bpf => Some(0x4),
            Architecture::Csky => Some(0x2100_001f),
            Architecture::Arc => Some(ELF_EF_ARC_CPU_ARCV2HS),
            Architecture::Cr16 => Some(0xb1),
            Architecture::Cris | Architecture::M68hc11 => Some(0x2),
            Architecture::H8300 => Some(0x0080_0000),
            Architecture::Iq2000 | Architecture::Mt | Architecture::Lm32 => Some(0x1),
            Architecture::M32c => Some(0x78),
            Architecture::Mn10300 => Some(0x0081_0000),
            Architecture::Hexagon => Some(0x68),
            Architecture::Msp430 => Some(45),
            Architecture::M68k => Some(0x0100_0000),
            Architecture::Pj => Some(0x2f),
            Architecture::SuperH => Some(0x9),
            _ => None,
        }
    }

    /// Creates a target spec.
    #[must_use]
    pub const fn new(arch: Architecture, endian: Endianness, ptr_width: PtrWidth) -> Self {
        Self {
            arch,
            endian,
            ptr_width,
        }
    }

    /// `x86_64-unknown-linux` style: little-endian, 64-bit.
    #[must_use]
    pub const fn x86_64() -> Self {
        Self::new(Architecture::X86_64, Endianness::Little, PtrWidth::W64)
    }

    /// `aarch64` style: little-endian, 64-bit.
    #[must_use]
    pub const fn aarch64() -> Self {
        Self::new(Architecture::Aarch64, Endianness::Little, PtrWidth::W64)
    }

    /// `wasm32`: little-endian, 32-bit.
    #[must_use]
    pub const fn wasm32() -> Self {
        Self::new(Architecture::Wasm32, Endianness::Little, PtrWidth::W32)
    }

    /// `wasm64`: little-endian, 64-bit.
    #[must_use]
    pub const fn wasm64() -> Self {
        Self::new(Architecture::Wasm64, Endianness::Little, PtrWidth::W64)
    }

    /// 32-bit x86 (`i686`/`i586`): little-endian, 32-bit.
    #[must_use]
    pub const fn x86() -> Self {
        Self::new(Architecture::X86, Endianness::Little, PtrWidth::W32)
    }

    /// 32-bit little-endian Arm (`armv7`/`armv5te`/`thumb*`).
    #[must_use]
    pub const fn arm() -> Self {
        Self::new(Architecture::Arm, Endianness::Little, PtrWidth::W32)
    }

    /// Big-endian 64-bit Arm (`aarch64_be`).
    #[must_use]
    pub const fn aarch64_be() -> Self {
        Self::new(Architecture::Aarch64, Endianness::Big, PtrWidth::W64)
    }

    /// DEC Alpha: little-endian, 64-bit.
    #[must_use]
    pub const fn alpha() -> Self {
        Self::new(Architecture::Alpha, Endianness::Little, PtrWidth::W64)
    }

    /// DEC Alpha big-endian mode: 64-bit.
    #[must_use]
    pub const fn alpha_be() -> Self {
        Self::new(Architecture::Alpha, Endianness::Big, PtrWidth::W64)
    }

    /// Intel IA-64 / Itanium: little-endian, 64-bit.
    #[must_use]
    pub const fn ia64() -> Self {
        Self::new(Architecture::Ia64, Endianness::Little, PtrWidth::W64)
    }

    /// 64-bit little-endian RISC-V (`riscv64gc`).
    #[must_use]
    pub const fn riscv64() -> Self {
        Self::new(Architecture::Riscv64, Endianness::Little, PtrWidth::W64)
    }

    /// 32-bit little-endian RISC-V (`riscv32`).
    #[must_use]
    pub const fn riscv32() -> Self {
        Self::new(Architecture::Riscv32, Endianness::Little, PtrWidth::W32)
    }

    /// 32-bit big-endian PowerPC (`powerpc`).
    #[must_use]
    pub const fn powerpc() -> Self {
        Self::new(Architecture::PowerPc, Endianness::Big, PtrWidth::W32)
    }

    /// 64-bit big-endian PowerPC (`powerpc64`).
    #[must_use]
    pub const fn powerpc64() -> Self {
        Self::new(Architecture::PowerPc64, Endianness::Big, PtrWidth::W64)
    }

    /// 64-bit little-endian PowerPC (`powerpc64le`).
    #[must_use]
    pub const fn powerpc64le() -> Self {
        Self::new(Architecture::PowerPc64, Endianness::Little, PtrWidth::W64)
    }

    /// 32-bit PA-RISC (`hppa`/`hppa2.0n`): big-endian, 32-bit.
    #[must_use]
    pub const fn parisc() -> Self {
        Self::new(Architecture::PaRisc, Endianness::Big, PtrWidth::W32)
    }

    /// PA-RISC 2.0 wide mode (`hppa64`/`hppa2.0w`): big-endian, 64-bit.
    #[must_use]
    pub const fn parisc64() -> Self {
        Self::new(Architecture::PaRisc64, Endianness::Big, PtrWidth::W64)
    }

    /// IBM Z (`s390x`): big-endian, 64-bit.
    #[must_use]
    pub const fn s390x() -> Self {
        Self::new(Architecture::S390x, Endianness::Big, PtrWidth::W64)
    }

    /// 32-bit big-endian MIPS (`mips`).
    #[must_use]
    pub const fn mips() -> Self {
        Self::new(Architecture::Mips, Endianness::Big, PtrWidth::W32)
    }

    /// 32-bit little-endian MIPS (`mipsel`).
    #[must_use]
    pub const fn mipsel() -> Self {
        Self::new(Architecture::Mips, Endianness::Little, PtrWidth::W32)
    }

    /// 64-bit big-endian MIPS (`mips64`).
    #[must_use]
    pub const fn mips64() -> Self {
        Self::new(Architecture::Mips64, Endianness::Big, PtrWidth::W64)
    }

    /// 64-bit little-endian MIPS (`mips64el`).
    #[must_use]
    pub const fn mips64el() -> Self {
        Self::new(Architecture::Mips64, Endianness::Little, PtrWidth::W64)
    }

    /// 64-bit little-endian `LoongArch` (`loongarch64`).
    #[must_use]
    pub const fn loongarch64() -> Self {
        Self::new(Architecture::LoongArch64, Endianness::Little, PtrWidth::W64)
    }

    /// 32-bit little-endian `LoongArch` (`loongarch32`).
    #[must_use]
    pub const fn loongarch32() -> Self {
        Self::new(Architecture::LoongArch32, Endianness::Little, PtrWidth::W32)
    }

    /// 32-bit big-endian SPARC (`sparc`).
    #[must_use]
    pub const fn sparc() -> Self {
        Self::new(Architecture::Sparc, Endianness::Big, PtrWidth::W32)
    }

    /// 64-bit big-endian SPARC (`sparc64`/`sparcv9`).
    #[must_use]
    pub const fn sparc64() -> Self {
        Self::new(Architecture::Sparc64, Endianness::Big, PtrWidth::W64)
    }

    /// AVR: little-endian, 16-bit.
    #[must_use]
    pub const fn avr() -> Self {
        Self::new(Architecture::Avr, Endianness::Little, PtrWidth::W16)
    }

    /// eBPF little-endian: 64-bit.
    #[must_use]
    pub const fn bpf() -> Self {
        Self::new(Architecture::Bpf, Endianness::Little, PtrWidth::W64)
    }

    /// eBPF big-endian: 64-bit.
    #[must_use]
    pub const fn bpfeb() -> Self {
        Self::new(Architecture::Bpf, Endianness::Big, PtrWidth::W64)
    }

    /// C-SKY little-endian: 32-bit.
    #[must_use]
    pub const fn csky() -> Self {
        Self::new(Architecture::Csky, Endianness::Little, PtrWidth::W32)
    }

    /// C-SKY big-endian: 32-bit.
    #[must_use]
    pub const fn csky_be() -> Self {
        Self::new(Architecture::Csky, Endianness::Big, PtrWidth::W32)
    }

    /// ARC little-endian: 32-bit.
    #[must_use]
    pub const fn arc() -> Self {
        Self::new(Architecture::Arc, Endianness::Little, PtrWidth::W32)
    }

    /// ARC big-endian: 32-bit.
    #[must_use]
    pub const fn arceb() -> Self {
        Self::new(Architecture::Arc, Endianness::Big, PtrWidth::W32)
    }

    /// Blackfin little-endian ELF32.
    #[must_use]
    pub const fn bfin() -> Self {
        Self::new(Architecture::Bfin, Endianness::Little, PtrWidth::W32)
    }

    /// CR16 little-endian ELF32.
    #[must_use]
    pub const fn cr16() -> Self {
        Self::new(Architecture::Cr16, Endianness::Little, PtrWidth::W32)
    }

    /// CRIS v32 little-endian ELF32.
    #[must_use]
    pub const fn cris() -> Self {
        Self::new(Architecture::Cris, Endianness::Little, PtrWidth::W32)
    }

    /// CRX little-endian ELF32.
    #[must_use]
    pub const fn crx() -> Self {
        Self::new(Architecture::Crx, Endianness::Little, PtrWidth::W32)
    }

    /// Mitsubishi D10V big-endian ELF32.
    #[must_use]
    pub const fn d10v() -> Self {
        Self::new(Architecture::D10v, Endianness::Big, PtrWidth::W32)
    }

    /// Mitsubishi D30V big-endian ELF32.
    #[must_use]
    pub const fn d30v() -> Self {
        Self::new(Architecture::D30v, Endianness::Big, PtrWidth::W32)
    }

    /// DLX big-endian ELF32.
    #[must_use]
    pub const fn dlx() -> Self {
        Self::new(Architecture::Dlx, Endianness::Big, PtrWidth::W32)
    }

    /// Adapteva Epiphany little-endian ELF32.
    #[must_use]
    pub const fn epiphany() -> Self {
        Self::new(Architecture::Epiphany, Endianness::Little, PtrWidth::W32)
    }

    /// Fujitsu FR30 big-endian ELF32.
    #[must_use]
    pub const fn fr30() -> Self {
        Self::new(Architecture::Fr30, Endianness::Big, PtrWidth::W32)
    }

    /// Fujitsu FR-V big-endian ELF32.
    #[must_use]
    pub const fn frv() -> Self {
        Self::new(Architecture::Frv, Endianness::Big, PtrWidth::W32)
    }

    /// Renesas H8/300 big-endian ELF32.
    #[must_use]
    pub const fn h8300() -> Self {
        Self::new(Architecture::H8300, Endianness::Big, PtrWidth::W16)
    }

    /// Ubicom/Scenix IP2K big-endian ELF32 container with 16-bit architectural addresses.
    #[must_use]
    pub const fn ip2k() -> Self {
        Self::new(Architecture::Ip2k, Endianness::Big, PtrWidth::W16)
    }

    /// Vitesse/Sitera IQ2000 big-endian ELF32.
    #[must_use]
    pub const fn iq2000() -> Self {
        Self::new(Architecture::Iq2000, Endianness::Big, PtrWidth::W32)
    }

    /// Kalray KVX default GAS target: little-endian ELF64.
    #[must_use]
    pub const fn kvx() -> Self {
        Self::new(Architecture::Kvx, Endianness::Little, PtrWidth::W64)
    }

    /// Renesas M16C/M32C little-endian ELF32.
    #[must_use]
    pub const fn m32c() -> Self {
        Self::new(Architecture::M32c, Endianness::Little, PtrWidth::W32)
    }

    /// Renesas/Mitsubishi M32R big-endian ELF32.
    #[must_use]
    pub const fn m32r() -> Self {
        Self::new(Architecture::M32r, Endianness::Big, PtrWidth::W32)
    }

    /// Renesas/Mitsubishi M32R little-endian ELF32.
    #[must_use]
    pub const fn m32rle() -> Self {
        Self::new(Architecture::M32r, Endianness::Little, PtrWidth::W32)
    }

    /// Motorola/Freescale 68HC11 big-endian ELF32 container with 16-bit addresses.
    #[must_use]
    pub const fn m68hc11() -> Self {
        Self::new(Architecture::M68hc11, Endianness::Big, PtrWidth::W16)
    }

    /// Motorola `MCore` little-endian ELF32 target.
    #[must_use]
    pub const fn mcore() -> Self {
        Self::new(Architecture::Mcore, Endianness::Little, PtrWidth::W32)
    }

    /// Motorola `MCore` big-endian ELF32 target.
    #[must_use]
    pub const fn mcore_be() -> Self {
        Self::new(Architecture::Mcore, Endianness::Big, PtrWidth::W32)
    }

    /// Toshiba `MeP` little-endian ELF32 target.
    #[must_use]
    pub const fn mep() -> Self {
        Self::new(Architecture::Mep, Endianness::Little, PtrWidth::W32)
    }

    /// Toshiba `MeP` big-endian ELF32 target.
    #[must_use]
    pub const fn mep_be() -> Self {
        Self::new(Architecture::Mep, Endianness::Big, PtrWidth::W32)
    }

    /// Imagination Technologies `MetaG` little-endian ELF32 target.
    #[must_use]
    pub const fn metag() -> Self {
        Self::new(Architecture::Metag, Endianness::Little, PtrWidth::W32)
    }

    /// Xilinx `MicroBlaze` big-endian ELF32 target.
    #[must_use]
    pub const fn microblaze() -> Self {
        Self::new(Architecture::Microblaze, Endianness::Big, PtrWidth::W32)
    }

    /// Xilinx `MicroBlaze` little-endian ELF32 target.
    #[must_use]
    pub const fn microblazeel() -> Self {
        Self::new(Architecture::Microblaze, Endianness::Little, PtrWidth::W32)
    }

    /// Matsushita/Panasonic MN10200 little-endian ELF32 target.
    #[must_use]
    pub const fn mn10200() -> Self {
        Self::new(Architecture::Mn10200, Endianness::Little, PtrWidth::W32)
    }

    /// Matsushita/Panasonic MN10300/AM33 little-endian ELF32 target.
    #[must_use]
    pub const fn mn10300() -> Self {
        Self::new(Architecture::Mn10300, Endianness::Little, PtrWidth::W32)
    }

    /// Morpho Technologies MT/MRISC big-endian ELF32 target.
    #[must_use]
    pub const fn mt() -> Self {
        Self::new(Architecture::Mt, Endianness::Big, PtrWidth::W32)
    }

    /// Qualcomm Hexagon/QDSP6 little-endian: 32-bit.
    #[must_use]
    pub const fn hexagon() -> Self {
        Self::new(Architecture::Hexagon, Endianness::Little, PtrWidth::W32)
    }

    /// MSP430: little-endian, 16-bit.
    #[must_use]
    pub const fn msp430() -> Self {
        Self::new(Architecture::Msp430, Endianness::Little, PtrWidth::W16)
    }

    /// Motorola 6800: big-endian 16-bit addresses.
    #[must_use]
    pub const fn m6800() -> Self {
        Self::new(Architecture::M6800, Endianness::Big, PtrWidth::W16)
    }

    /// Motorola 6805: big-endian 16-bit addresses.
    #[must_use]
    pub const fn m6805() -> Self {
        Self::new(Architecture::M6805, Endianness::Big, PtrWidth::W16)
    }

    /// Motorola 6809: big-endian 16-bit addresses.
    #[must_use]
    pub const fn m6809() -> Self {
        Self::new(Architecture::M6809, Endianness::Big, PtrWidth::W16)
    }

    /// Motorola 68000: big-endian, 32-bit.
    #[must_use]
    pub const fn m68k() -> Self {
        Self::new(Architecture::M68k, Endianness::Big, PtrWidth::W32)
    }

    /// FT32: little-endian, 32-bit.
    #[must_use]
    pub const fn ft32() -> Self {
        Self::new(Architecture::Ft32, Endianness::Little, PtrWidth::W32)
    }

    /// `LatticeMico32`: big-endian, 32-bit.
    #[must_use]
    pub const fn lm32() -> Self {
        Self::new(Architecture::Lm32, Endianness::Big, PtrWidth::W32)
    }

    /// MMIX: big-endian, 64-bit.
    #[must_use]
    pub const fn mmix() -> Self {
        Self::new(Architecture::Mmix, Endianness::Big, PtrWidth::W64)
    }

    /// Moxie: big-endian, 32-bit.
    #[must_use]
    pub const fn moxie() -> Self {
        Self::new(Architecture::Moxie, Endianness::Big, PtrWidth::W32)
    }

    /// `PicoJava`: big-endian ELF32 by default.
    #[must_use]
    pub const fn pj() -> Self {
        Self::new(Architecture::Pj, Endianness::Big, PtrWidth::W32)
    }

    /// `PicoJava` little-endian data variant.
    #[must_use]
    pub const fn pjl() -> Self {
        Self::new(Architecture::Pj, Endianness::Little, PtrWidth::W32)
    }

    /// Intel 8085: little-endian, 16-bit.
    #[must_use]
    pub const fn i8085() -> Self {
        Self::new(Architecture::I8085, Endianness::Little, PtrWidth::W16)
    }

    /// Intel MCS-48 / 8039: 8-bit data pointers over a small resident data store.
    #[must_use]
    pub const fn mcs48() -> Self {
        Self::new(Architecture::Mcs48, Endianness::Big, PtrWidth::W8)
    }

    /// Intel MCS-51 / 8051: endian-neutral 16-bit code addresses.
    #[must_use]
    pub const fn mcs51() -> Self {
        Self::new(Architecture::Mcs51, Endianness::Big, PtrWidth::W16)
    }

    /// MOS 6502: little-endian, 16-bit.
    #[must_use]
    pub const fn mos6502() -> Self {
        Self::new(Architecture::Mos6502, Endianness::Little, PtrWidth::W16)
    }

    /// WDC 65C816: little-endian, 24-bit long address space represented in 32-bit slots.
    #[must_use]
    pub const fn wdc65816() -> Self {
        Self::new(Architecture::Wdc65816, Endianness::Little, PtrWidth::W32)
    }

    /// DEC PDP-11: little-endian, 16-bit.
    #[must_use]
    pub const fn pdp11() -> Self {
        Self::new(Architecture::Pdp11, Endianness::Little, PtrWidth::W16)
    }

    /// Zilog Z80: little-endian, 16-bit.
    #[must_use]
    pub const fn z80() -> Self {
        Self::new(Architecture::Z80, Endianness::Little, PtrWidth::W16)
    }

    /// Xtensa LX little-endian: 32-bit.
    #[must_use]
    pub const fn xtensa() -> Self {
        Self::new(Architecture::Xtensa, Endianness::Little, PtrWidth::W32)
    }

    /// Xtensa LX big-endian: 32-bit.
    #[must_use]
    pub const fn xtensaeb() -> Self {
        Self::new(Architecture::Xtensa, Endianness::Big, PtrWidth::W32)
    }

    /// Renesas `SuperH` little-endian: 32-bit.
    #[must_use]
    pub const fn superh() -> Self {
        Self::new(Architecture::SuperH, Endianness::Little, PtrWidth::W32)
    }

    /// Renesas `SuperH` big-endian: 32-bit.
    #[must_use]
    pub const fn superheb() -> Self {
        Self::new(Architecture::SuperH, Endianness::Big, PtrWidth::W32)
    }

    /// Andes NDS32 little-endian: 32-bit.
    #[must_use]
    pub const fn nds32() -> Self {
        Self::new(Architecture::Nds32, Endianness::Little, PtrWidth::W32)
    }

    /// Altera/Intel Nios II little-endian: 32-bit.
    #[must_use]
    pub const fn nios2() -> Self {
        Self::new(Architecture::Nios2, Endianness::Little, PtrWidth::W32)
    }

    /// National Semiconductor NS32000 little-endian: 32-bit.
    #[must_use]
    pub const fn ns32k() -> Self {
        Self::new(Architecture::Ns32k, Endianness::Little, PtrWidth::W32)
    }

    /// `OpenRISC` 1000 big-endian: 32-bit.
    #[must_use]
    pub const fn or1k() -> Self {
        Self::new(Architecture::Or1k, Endianness::Big, PtrWidth::W32)
    }

    /// Texas Instruments PRU little-endian: 32-bit.
    #[must_use]
    pub const fn pru() -> Self {
        Self::new(Architecture::Pru, Endianness::Little, PtrWidth::W32)
    }

    /// Renesas RL78 little-endian: 16-bit.
    #[must_use]
    pub const fn rl78() -> Self {
        Self::new(Architecture::Rl78, Endianness::Little, PtrWidth::W16)
    }

    /// Renesas RX little-endian: 32-bit.
    #[must_use]
    pub const fn rx() -> Self {
        Self::new(Architecture::Rx, Endianness::Little, PtrWidth::W32)
    }

    /// Freescale/NXP S12Z big-endian: 32-bit.
    #[must_use]
    pub const fn s12z() -> Self {
        Self::new(Architecture::S12z, Endianness::Big, PtrWidth::W32)
    }

    /// Sunplus S+core big-endian: 32-bit.
    #[must_use]
    pub const fn score() -> Self {
        Self::new(Architecture::Score, Endianness::Big, PtrWidth::W32)
    }

    /// Cell SPU big-endian: 32-bit.
    #[must_use]
    pub const fn spu() -> Self {
        Self::new(Architecture::Spu, Endianness::Big, PtrWidth::W32)
    }

    /// Texas Instruments TMS320C30 little-endian: 32-bit.
    #[must_use]
    pub const fn tic30() -> Self {
        Self::new(Architecture::Tic30, Endianness::Little, PtrWidth::W32)
    }

    /// Texas Instruments `TMS320C4x` little-endian: 32-bit.
    #[must_use]
    pub const fn tic4x() -> Self {
        Self::new(Architecture::Tic4x, Endianness::Little, PtrWidth::W32)
    }

    /// Texas Instruments `TMS320C54x` little-endian: 16-bit.
    #[must_use]
    pub const fn tic54x() -> Self {
        Self::new(Architecture::Tic54x, Endianness::Little, PtrWidth::W16)
    }

    /// Texas Instruments `TMS320C6x` little-endian: 32-bit.
    #[must_use]
    pub const fn tic6x() -> Self {
        Self::new(Architecture::Tic6x, Endianness::Little, PtrWidth::W32)
    }

    /// Tilera TILE-Gx little-endian: 64-bit.
    #[must_use]
    pub const fn tilegx() -> Self {
        Self::new(Architecture::TileGx, Endianness::Little, PtrWidth::W64)
    }

    /// Tilera `TILEPro` little-endian: 32-bit.
    #[must_use]
    pub const fn tilepro() -> Self {
        Self::new(Architecture::TilePro, Endianness::Little, PtrWidth::W32)
    }

    /// NEC/Renesas V850 little-endian: 32-bit.
    #[must_use]
    pub const fn v850() -> Self {
        Self::new(Architecture::V850, Endianness::Little, PtrWidth::W32)
    }

    /// DEC VAX little-endian: 32-bit.
    #[must_use]
    pub const fn vax() -> Self {
        Self::new(Architecture::Vax, Endianness::Little, PtrWidth::W32)
    }

    /// Visium big-endian: 32-bit.
    #[must_use]
    pub const fn visium() -> Self {
        Self::new(Architecture::Visium, Endianness::Big, PtrWidth::W32)
    }

    /// Freescale XGATE big-endian: 16-bit.
    #[must_use]
    pub const fn xgate() -> Self {
        Self::new(Architecture::Xgate, Endianness::Big, PtrWidth::W16)
    }

    /// Sanyo `Xstormy16` little-endian: 16-bit.
    #[must_use]
    pub const fn xstormy16() -> Self {
        Self::new(Architecture::Xstormy16, Endianness::Little, PtrWidth::W16)
    }

    /// Zilog Z8000 big-endian: 16-bit.
    #[must_use]
    pub const fn z8k() -> Self {
        Self::new(Architecture::Z8k, Endianness::Big, PtrWidth::W16)
    }

    /// Derives a target spec from the architecture token of a target triple
    /// (the substring before the first `-`, e.g. `x86_64` in `x86_64-unknown-linux-gnu`).
    ///
    /// Returns `None` for an architecture token Stratum does not recognize.
    #[must_use]
    pub fn from_triple(triple: &str) -> Option<Self> {
        if let Some(spec) = Self::from_hyphenated_prefix(triple) {
            return Some(spec);
        }
        let arch = triple.split('-').next().unwrap_or(triple);
        let spec = match arch {
            "x86_64" | "x86_64h" => Self::x86_64(),
            "i386" | "i486" | "i586" | "i686" => Self::x86(),
            "aarch64" | "arm64" => Self::aarch64(),
            "aarch64_be" => Self::aarch64_be(),
            "alpha" | "alphaev56" | "alphaev6" => Self::alpha(),
            "alphaeb" => Self::alpha_be(),
            "ia64" | "itanium" | "itanium64" => Self::ia64(),
            "riscv64gc" | "riscv64" => Self::riscv64(),
            "riscv32" | "riscv32gc" => Self::riscv32(),
            "powerpc" | "ppc" => Self::powerpc(),
            "powerpc64" | "ppc64" => Self::powerpc64(),
            "powerpc64le" | "ppc64le" => Self::powerpc64le(),
            "parisc" | "hppa" | "hppa1.0" | "hppa1.1" | "hppa2.0" | "hppa2.0n" => Self::parisc(),
            "parisc64" | "hppa64" | "hppa2.0w" => Self::parisc64(),
            "s390x" => Self::s390x(),
            "mips" => Self::mips(),
            "mipsel" => Self::mipsel(),
            "mips64" => Self::mips64(),
            "mips64el" => Self::mips64el(),
            "loongarch64" => Self::loongarch64(),
            "loongarch32" => Self::loongarch32(),
            "sparc" => Self::sparc(),
            "sparc64" | "sparcv9" => Self::sparc64(),
            "wasm32" => Self::wasm32(),
            "wasm64" => Self::wasm64(),
            "avr" => Self::avr(),
            "bpf" | "bpfel" | "ebpf" => Self::bpf(),
            "bpfeb" => Self::bpfeb(),
            "csky" => Self::csky(),
            "cskybe" => Self::csky_be(),
            other => return Self::from_triple_extended(other),
        };
        Some(spec)
    }

    fn from_hyphenated_prefix(triple: &str) -> Option<Self> {
        const PREFIXES: &[(&str, TargetSpec)] = &[
            ("pa-risc", TargetSpec::parisc()),
            ("compactrisc-crx", TargetSpec::crx()),
            ("kv3-1", TargetSpec::kvx()),
            ("kv3-2", TargetSpec::kvx()),
            ("kv4-1", TargetSpec::kvx()),
            ("am33-2.0", TargetSpec::mn10300()),
            ("am33-2", TargetSpec::mn10300()),
            ("ms1-64-001", TargetSpec::mt()),
            ("ms1-16-002", TargetSpec::mt()),
            ("ms1-16-003", TargetSpec::mt()),
            ("motorola-6800", TargetSpec::m6800()),
            ("motorola-6805", TargetSpec::m6805()),
            ("motorola-6809", TargetSpec::m6809()),
            ("intel-8085", TargetSpec::i8085()),
            ("intel-8039", TargetSpec::mcs48()),
            ("mcs-48", TargetSpec::mcs48()),
            ("mcs-51", TargetSpec::mcs51()),
            ("pdp-11", TargetSpec::pdp11()),
            ("zilog-z80", TargetSpec::z80()),
            ("xtensa-lx", TargetSpec::xtensa()),
        ];
        for &(prefix, spec) in PREFIXES {
            if triple == prefix
                || triple
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('-'))
            {
                return Some(spec);
            }
        }
        None
    }

    fn from_triple_extended(arch: &str) -> Option<Self> {
        let spec = match arch {
            "arc" => Self::arc(),
            "arceb" => Self::arceb(),
            "bfin" | "blackfin" => Self::bfin(),
            "cr16" | "compactrisc" => Self::cr16(),
            "cris" | "crisv32" => Self::cris(),
            "crx" => Self::crx(),
            "d10v" => Self::d10v(),
            "d30v" => Self::d30v(),
            "dlx" => Self::dlx(),
            "epiphany" | "epiphany32" => Self::epiphany(),
            "fr30" => Self::fr30(),
            "frv" => Self::frv(),
            "h8300" | "h8/300" => Self::h8300(),
            "ip2k" | "ip2022" | "ip2022ext" => Self::ip2k(),
            "iq2000" | "iq10" => Self::iq2000(),
            "kvx" | "kv3" | "kv3_1" | "kv3_2" | "kv4_1" => Self::kvx(),
            "m32c" | "m16c" => Self::m32c(),
            "m32r" => Self::m32r(),
            "m68hc11" | "m6811" => Self::m68hc11(),
            "mcore" | "mcorele" => Self::mcore(),
            "mcorebe" | "mcoreeb" => Self::mcore_be(),
            "mep" | "meple" => Self::mep(),
            "mepbe" | "mepeb" => Self::mep_be(),
            "metag" | "meta" => Self::metag(),
            "microblaze" | "microblazebe" | "microblazeeb" => Self::microblaze(),
            "microblazeel" | "microblazele" => Self::microblazeel(),
            "mn10200" | "mn102" => Self::mn10200(),
            "mn10300" | "am30" | "am33" | "am33_2" | "am33_2.0" => Self::mn10300(),
            "mt" | "mrisc" | "ms1" | "ms2" => Self::mt(),
            "hexagon" | "qdsp6" => Self::hexagon(),
            "msp430" => Self::msp430(),
            "m6800" | "mc6800" | "6800" | "motorola6800" => Self::m6800(),
            "m6805" | "mc6805" | "6805" | "motorola6805" => Self::m6805(),
            "m6809" | "mc6809" | "6809" | "motorola6809" => Self::m6809(),
            "m68k" | "m68000" => Self::m68k(),
            "ft32" => Self::ft32(),
            "lm32" | "latticemico32" => Self::lm32(),
            "mmix" => Self::mmix(),
            "moxie" => Self::moxie(),
            "pj" | "picojava" => Self::pj(),
            "pjl" => Self::pjl(),
            "i8085" | "8085" | "intel8085" => Self::i8085(),
            "mcs48" | "8039" | "i8039" | "intel8039" | "8048" | "i8048" | "8049" | "i8049"
            | "8035" | "i8035" | "8748" | "i8748" | "8749" | "i8749" => Self::mcs48(),
            "mcs51" | "8051" | "i8051" => Self::mcs51(),
            "mos6502" | "m6502" | "6502" => Self::mos6502(),
            "wdc65816" | "w65c816" | "w65c816s" | "65c816" | "65816" | "w65c802" | "65c802"
            | "65802" => Self::wdc65816(),
            "pdp11" | "pdp_11" => Self::pdp11(),
            "z80" | "zilog_z80" => Self::z80(),
            "xtensa" | "xtensalx" | "lx106" | "lx6" | "lx7" => Self::xtensa(),
            "xtensaeb" => Self::xtensaeb(),
            "superh" | "sh" | "sh4" => Self::superh(),
            "sheb" | "sh4eb" => Self::superheb(),
            "nds32" | "nds32le" => Self::nds32(),
            "nios2" => Self::nios2(),
            "ns32k" => Self::ns32k(),
            "or1k" | "openrisc" => Self::or1k(),
            "pru" => Self::pru(),
            "rl78" => Self::rl78(),
            "rx" => Self::rx(),
            "s12z" => Self::s12z(),
            "score" => Self::score(),
            "spu" => Self::spu(),
            "tic30" => Self::tic30(),
            "tic4x" => Self::tic4x(),
            "tic54x" => Self::tic54x(),
            "tic6x" => Self::tic6x(),
            "tilegx" => Self::tilegx(),
            "tilepro" => Self::tilepro(),
            "v850" => Self::v850(),
            "vax" => Self::vax(),
            "visium" => Self::visium(),
            "xgate" => Self::xgate(),
            "xstormy16" => Self::xstormy16(),
            "z8k" | "z8000" => Self::z8k(),
            other if is_arm32(other) => Self::arm(),
            _ => return None,
        };
        Some(spec)
    }
}

/// Recognizes the 32-bit Arm family arch tokens (`arm`, `armv5te`, `armv7`, `thumbv7m`, ...).
fn is_arm32(arch: &str) -> bool {
    (arch.starts_with("arm") && !arch.starts_with("arm64") && !arch.starts_with("armeb"))
        || arch.starts_with("thumb")
}

/// The concrete container format an [`ObjectModule`](crate::ObjectModule) was read from or
/// will be written to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinaryFormat {
    /// Executable and Linkable Format (Linux, BSD, etc.).
    Elf,
    /// Mach object (Apple platforms).
    MachO,
    /// Portable Executable / COFF (Windows).
    Pe,
    /// WebAssembly module.
    Wasm,
}

impl BinaryFormat {
    /// A short, stable lowercase name used in dumps and diagnostics.
    #[must_use]
    #[inline(never)]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::MachO => "macho",
            Self::Pe => "pe",
            Self::Wasm => "wasm",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Architecture, BinaryFormat, Endianness, PtrWidth, TargetSpec};

    #[test]
    fn ptr_width_bytes() {
        assert_eq!(PtrWidth::W8.bytes(), 1);
        assert_eq!(PtrWidth::W16.bytes(), 2);
        assert_eq!(PtrWidth::W32.bytes(), 4);
        assert_eq!(PtrWidth::W64.bytes(), 8);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-style preset test keeps target spec coverage visible"
    )]
    fn presets_match_expectations() {
        let bpf = core::hint::black_box(TargetSpec::bpf as fn() -> TargetSpec);
        assert_eq!(bpf().arch, Architecture::Bpf);
        assert_eq!(
            TargetSpec::x86_64(),
            TargetSpec::new(Architecture::X86_64, Endianness::Little, PtrWidth::W64)
        );
        assert_eq!(TargetSpec::aarch64().arch, Architecture::Aarch64);
        assert_eq!(TargetSpec::wasm32().ptr_width, PtrWidth::W32);
        assert_eq!(TargetSpec::hexagon().arch, Architecture::Hexagon);
        assert_eq!(TargetSpec::csky_be().endian, Endianness::Big);
        assert_eq!(TargetSpec::arc().arch, Architecture::Arc);
        assert_eq!(TargetSpec::arceb().endian, Endianness::Big);
        assert_eq!(TargetSpec::bfin().arch, Architecture::Bfin);
        assert_eq!(TargetSpec::cr16().arch, Architecture::Cr16);
        assert_eq!(TargetSpec::cris().arch, Architecture::Cris);
        assert_eq!(TargetSpec::crx().arch, Architecture::Crx);
        assert_eq!(TargetSpec::d10v().arch, Architecture::D10v);
        assert_eq!(TargetSpec::d30v().arch, Architecture::D30v);
        assert_eq!(TargetSpec::dlx().arch, Architecture::Dlx);
        assert_eq!(TargetSpec::epiphany().arch, Architecture::Epiphany);
        assert_eq!(TargetSpec::fr30().endian, Endianness::Big);
        assert_eq!(TargetSpec::frv().endian, Endianness::Big);
        assert_eq!(TargetSpec::m68hc11().ptr_width, PtrWidth::W16);
        assert_eq!(TargetSpec::m68hc11().endian, Endianness::Big);
        assert_eq!(TargetSpec::mcore().endian, Endianness::Little);
        assert_eq!(TargetSpec::mcore_be().endian, Endianness::Big);
        assert_eq!(TargetSpec::mep().endian, Endianness::Little);
        assert_eq!(TargetSpec::mep_be().endian, Endianness::Big);
        assert_eq!(TargetSpec::metag().endian, Endianness::Little);
        assert_eq!(TargetSpec::microblaze().endian, Endianness::Big);
        assert_eq!(TargetSpec::microblazeel().endian, Endianness::Little);
        assert_eq!(TargetSpec::h8300().ptr_width, PtrWidth::W16);
        assert_eq!(TargetSpec::ip2k().ptr_width, PtrWidth::W16);
        assert_eq!(TargetSpec::iq2000().ptr_width, PtrWidth::W32);
        assert_eq!(TargetSpec::kvx().ptr_width, PtrWidth::W64);
        assert_eq!(TargetSpec::m32c().ptr_width, PtrWidth::W32);
        assert_eq!(TargetSpec::m32r().ptr_width, PtrWidth::W32);
        assert_eq!(TargetSpec::m32rle().endian, Endianness::Little);
        assert_eq!(TargetSpec::avr().ptr_width, PtrWidth::W16);
        assert_eq!(TargetSpec::msp430().ptr_width, PtrWidth::W16);
        assert_eq!(TargetSpec::i8085().arch, Architecture::I8085);
        assert_eq!(TargetSpec::i8085().ptr_width, PtrWidth::W16);
        assert_eq!(TargetSpec::m6800().arch, Architecture::M6800);
        assert_eq!(TargetSpec::m6805().arch, Architecture::M6805);
        assert_eq!(TargetSpec::m6809().arch, Architecture::M6809);
        assert_eq!(TargetSpec::parisc().arch, Architecture::PaRisc);
        assert_eq!(TargetSpec::ft32().arch, Architecture::Ft32);
        assert_eq!(TargetSpec::lm32().arch, Architecture::Lm32);
        assert_eq!(TargetSpec::mmix().arch, Architecture::Mmix);
        assert_eq!(TargetSpec::moxie().arch, Architecture::Moxie);
        assert_eq!(TargetSpec::pj().arch, Architecture::Pj);
        assert_eq!(TargetSpec::pjl().endian, Endianness::Little);
        assert_eq!(TargetSpec::parisc64().ptr_width, PtrWidth::W64);
        assert_eq!(TargetSpec::mcs48().arch, Architecture::Mcs48);
        assert_eq!(TargetSpec::mcs48().ptr_width, PtrWidth::W8);
        assert_eq!(TargetSpec::mcs51().arch, Architecture::Mcs51);
        assert_eq!(TargetSpec::wdc65816().ptr_width, PtrWidth::W32);
        assert_eq!(TargetSpec::z80().ptr_width, PtrWidth::W16);
        assert_eq!(TargetSpec::xtensa().endian, Endianness::Little);
        assert_eq!(TargetSpec::xtensaeb().endian, Endianness::Big);
        assert_eq!(
            TargetSpec::nds32(),
            TargetSpec::new(Architecture::Nds32, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::nios2(),
            TargetSpec::new(Architecture::Nios2, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::ns32k(),
            TargetSpec::new(Architecture::Ns32k, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::or1k(),
            TargetSpec::new(Architecture::Or1k, Endianness::Big, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::pru(),
            TargetSpec::new(Architecture::Pru, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::rl78(),
            TargetSpec::new(Architecture::Rl78, Endianness::Little, PtrWidth::W16)
        );
        assert_eq!(
            TargetSpec::rx(),
            TargetSpec::new(Architecture::Rx, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::s12z(),
            TargetSpec::new(Architecture::S12z, Endianness::Big, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::score(),
            TargetSpec::new(Architecture::Score, Endianness::Big, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::spu(),
            TargetSpec::new(Architecture::Spu, Endianness::Big, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::tic30(),
            TargetSpec::new(Architecture::Tic30, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::tic4x(),
            TargetSpec::new(Architecture::Tic4x, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::tic54x(),
            TargetSpec::new(Architecture::Tic54x, Endianness::Little, PtrWidth::W16)
        );
        assert_eq!(
            TargetSpec::tic6x(),
            TargetSpec::new(Architecture::Tic6x, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::tilegx(),
            TargetSpec::new(Architecture::TileGx, Endianness::Little, PtrWidth::W64)
        );
        assert_eq!(
            TargetSpec::tilepro(),
            TargetSpec::new(Architecture::TilePro, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::v850(),
            TargetSpec::new(Architecture::V850, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::vax(),
            TargetSpec::new(Architecture::Vax, Endianness::Little, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::visium(),
            TargetSpec::new(Architecture::Visium, Endianness::Big, PtrWidth::W32)
        );
        assert_eq!(
            TargetSpec::xgate(),
            TargetSpec::new(Architecture::Xgate, Endianness::Big, PtrWidth::W16)
        );
        assert_eq!(
            TargetSpec::xstormy16(),
            TargetSpec::new(Architecture::Xstormy16, Endianness::Little, PtrWidth::W16)
        );
        assert_eq!(
            TargetSpec::z8k(),
            TargetSpec::new(Architecture::Z8k, Endianness::Big, PtrWidth::W16)
        );
    }

    #[test]
    fn fixed_elf_header_defaults_match_registered_backend_profiles() {
        for (target, expected) in [
            (TargetSpec::arm(), 0x0500_0000),
            (TargetSpec::ia64(), 0x10),
            (
                TargetSpec::new(Architecture::Ia64, Endianness::Big, PtrWidth::W64),
                0x18,
            ),
            (TargetSpec::parisc(), 0x0000_020b),
            (TargetSpec::parisc64(), 0x0009_0214),
            (TargetSpec::mips(), 0x1000),
            (TargetSpec::loongarch32(), 0x41),
            (TargetSpec::loongarch64(), 0x43),
            (TargetSpec::avr(), super::ELF_EF_AVR_ARCH_AVR2),
            (TargetSpec::bpf(), 0x4),
            (TargetSpec::csky(), 0x2100_001f),
            (TargetSpec::arc(), super::ELF_EF_ARC_CPU_ARCV2HS),
            (TargetSpec::cr16(), 0xb1),
            (TargetSpec::cris(), 0x2),
            (TargetSpec::h8300(), 0x0080_0000),
            (TargetSpec::iq2000(), 0x1),
            (TargetSpec::mt(), 0x1),
            (TargetSpec::lm32(), 0x1),
            (TargetSpec::m32c(), 0x78),
            (TargetSpec::m68hc11(), 0x2),
            (TargetSpec::mn10300(), 0x0081_0000),
            (TargetSpec::hexagon(), 0x68),
            (TargetSpec::msp430(), 45),
            (TargetSpec::m68k(), 0x0100_0000),
            (TargetSpec::pj(), 0x2f),
            (TargetSpec::superh(), 0x9),
        ] {
            assert_eq!(
                target.default_elf_header_flags(),
                Some(expected),
                "{target:?}"
            );
        }
        assert_eq!(TargetSpec::x86_64().default_elf_header_flags(), None);
        assert_eq!(TargetSpec::kvx().default_elf_header_flags(), None);
        assert_eq!(super::ELF_EF_AVR_ARCH_AVR3, 3);
        assert_eq!(super::ELF_EF_AVR_ARCH_AVR5, 5);
        assert_eq!(super::ELF_EF_KVX_KV3_V1_64, 0x1308);
        assert_eq!(super::ELF_EF_KVX_KV3_V2_64, 0x2308);
    }

    #[test]
    fn format_names_are_stable() {
        assert_eq!(BinaryFormat::Elf.name(), "elf");
        assert_eq!(BinaryFormat::MachO.name(), "macho");
        assert_eq!(BinaryFormat::Pe.name(), "pe");
        assert_eq!(BinaryFormat::Wasm.name(), "wasm");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the canonical architecture table is kept exhaustive and auditable in one test"
    )]
    fn arch_names_are_stable() {
        assert_eq!(Architecture::X86.name(), "x86");
        assert_eq!(Architecture::X86_64.name(), "x86_64");
        assert_eq!(Architecture::Arm.name(), "arm");
        assert_eq!(Architecture::Aarch64.name(), "aarch64");
        assert_eq!(Architecture::Alpha.name(), "alpha");
        assert_eq!(Architecture::Ia64.name(), "ia64");
        assert_eq!(Architecture::Riscv32.name(), "riscv32");
        assert_eq!(Architecture::Riscv64.name(), "riscv64");
        assert_eq!(Architecture::PowerPc.name(), "powerpc");
        assert_eq!(Architecture::PowerPc64.name(), "powerpc64");
        assert_eq!(Architecture::PaRisc.name(), "parisc");
        assert_eq!(Architecture::PaRisc64.name(), "parisc64");
        assert_eq!(Architecture::Mips.name(), "mips");
        assert_eq!(Architecture::Mips64.name(), "mips64");
        assert_eq!(Architecture::S390x.name(), "s390x");
        assert_eq!(Architecture::LoongArch32.name(), "loongarch32");
        assert_eq!(Architecture::LoongArch64.name(), "loongarch64");
        assert_eq!(Architecture::Sparc.name(), "sparc");
        assert_eq!(Architecture::Sparc64.name(), "sparc64");
        assert_eq!(Architecture::Wasm32.name(), "wasm32");
        assert_eq!(Architecture::Wasm64.name(), "wasm64");
        assert_eq!(Architecture::Avr.name(), "avr");
        assert_eq!(Architecture::Bpf.name(), "bpf");
        assert_eq!(Architecture::Csky.name(), "csky");
        assert_eq!(Architecture::Arc.name(), "arc");
        assert_eq!(Architecture::Bfin.name(), "bfin");
        assert_eq!(Architecture::Cr16.name(), "cr16");
        assert_eq!(Architecture::Cris.name(), "cris");
        assert_eq!(Architecture::Crx.name(), "crx");
        assert_eq!(Architecture::D10v.name(), "d10v");
        assert_eq!(Architecture::D30v.name(), "d30v");
        assert_eq!(Architecture::Dlx.name(), "dlx");
        assert_eq!(Architecture::Epiphany.name(), "epiphany");
        assert_eq!(Architecture::Fr30.name(), "fr30");
        assert_eq!(Architecture::Frv.name(), "frv");
        assert_eq!(Architecture::H8300.name(), "h8300");
        assert_eq!(Architecture::Ip2k.name(), "ip2k");
        assert_eq!(Architecture::Iq2000.name(), "iq2000");
        assert_eq!(Architecture::Kvx.name(), "kvx");
        assert_eq!(Architecture::M32c.name(), "m32c");
        assert_eq!(Architecture::M32r.name(), "m32r");
        assert_eq!(Architecture::M68hc11.name(), "m68hc11");
        assert_eq!(Architecture::Mcore.name(), "mcore");
        assert_eq!(Architecture::Mep.name(), "mep");
        assert_eq!(Architecture::Metag.name(), "metag");
        assert_eq!(Architecture::Microblaze.name(), "microblaze");
        assert_eq!(Architecture::Mn10200.name(), "mn10200");
        assert_eq!(Architecture::Mn10300.name(), "mn10300");
        assert_eq!(Architecture::Mt.name(), "mt");
        assert_eq!(Architecture::Hexagon.name(), "hexagon");
        assert_eq!(Architecture::Msp430.name(), "msp430");
        assert_eq!(Architecture::M6800.name(), "m6800");
        assert_eq!(Architecture::M6805.name(), "m6805");
        assert_eq!(Architecture::M6809.name(), "m6809");
        assert_eq!(Architecture::M68k.name(), "m68k");
        assert_eq!(Architecture::Ft32.name(), "ft32");
        assert_eq!(Architecture::Lm32.name(), "lm32");
        assert_eq!(Architecture::Mmix.name(), "mmix");
        assert_eq!(Architecture::Moxie.name(), "moxie");
        assert_eq!(Architecture::Pj.name(), "pj");
        assert_eq!(Architecture::I8085.name(), "i8085");
        assert_eq!(Architecture::Mcs48.name(), "mcs48");
        assert_eq!(Architecture::Mcs51.name(), "mcs51");
        assert_eq!(Architecture::Mos6502.name(), "mos6502");
        assert_eq!(Architecture::Wdc65816.name(), "wdc65816");
        assert_eq!(Architecture::Pdp11.name(), "pdp11");
        assert_eq!(Architecture::Z80.name(), "z80");
        assert_eq!(Architecture::Xtensa.name(), "xtensa");
        assert_eq!(Architecture::SuperH.name(), "superh");
        assert_eq!(Architecture::Nds32.name(), "nds32");
        assert_eq!(Architecture::Nios2.name(), "nios2");
        assert_eq!(Architecture::Ns32k.name(), "ns32k");
        assert_eq!(Architecture::Or1k.name(), "or1k");
        assert_eq!(Architecture::Pru.name(), "pru");
        assert_eq!(Architecture::Rl78.name(), "rl78");
        assert_eq!(Architecture::Rx.name(), "rx");
        assert_eq!(Architecture::S12z.name(), "s12z");
        assert_eq!(Architecture::Score.name(), "score");
        assert_eq!(Architecture::Spu.name(), "spu");
        assert_eq!(Architecture::Tic30.name(), "tic30");
        assert_eq!(Architecture::Tic4x.name(), "tic4x");
        assert_eq!(Architecture::Tic54x.name(), "tic54x");
        assert_eq!(Architecture::Tic6x.name(), "tic6x");
        assert_eq!(Architecture::TileGx.name(), "tilegx");
        assert_eq!(Architecture::TilePro.name(), "tilepro");
        assert_eq!(Architecture::V850.name(), "v850");
        assert_eq!(Architecture::Vax.name(), "vax");
        assert_eq!(Architecture::Visium.name(), "visium");
        assert_eq!(Architecture::Xgate.name(), "xgate");
        assert_eq!(Architecture::Xstormy16.name(), "xstormy16");
        assert_eq!(Architecture::Z8k.name(), "z8k");
        assert_eq!(Architecture::Other(0x42).name(), "other");

        for architecture in [
            Architecture::X86,
            Architecture::X86_64,
            Architecture::Arm,
            Architecture::Aarch64,
            Architecture::Alpha,
            Architecture::Ia64,
            Architecture::Riscv64,
            Architecture::Riscv32,
            Architecture::PowerPc,
            Architecture::PowerPc64,
            Architecture::PaRisc,
            Architecture::PaRisc64,
            Architecture::Mips,
            Architecture::Mips64,
            Architecture::S390x,
            Architecture::LoongArch64,
            Architecture::LoongArch32,
            Architecture::Sparc,
            Architecture::Sparc64,
            Architecture::Wasm32,
            Architecture::Wasm64,
            Architecture::Avr,
            Architecture::Bpf,
            Architecture::Csky,
            Architecture::Arc,
            Architecture::Bfin,
            Architecture::Cr16,
            Architecture::Cris,
            Architecture::Crx,
            Architecture::D10v,
            Architecture::D30v,
            Architecture::Dlx,
            Architecture::Epiphany,
            Architecture::Fr30,
            Architecture::Frv,
            Architecture::H8300,
            Architecture::Ip2k,
            Architecture::Iq2000,
            Architecture::Kvx,
            Architecture::M32c,
            Architecture::M32r,
            Architecture::M68hc11,
            Architecture::Mcore,
            Architecture::Mep,
            Architecture::Metag,
            Architecture::Microblaze,
            Architecture::Mn10200,
            Architecture::Mn10300,
            Architecture::Mt,
            Architecture::Hexagon,
            Architecture::Msp430,
            Architecture::M6800,
            Architecture::M6805,
            Architecture::M6809,
            Architecture::M68k,
            Architecture::Ft32,
            Architecture::Lm32,
            Architecture::Mmix,
            Architecture::Moxie,
            Architecture::Pj,
            Architecture::I8085,
            Architecture::Mcs48,
            Architecture::Mcs51,
            Architecture::Mos6502,
            Architecture::Wdc65816,
            Architecture::Pdp11,
            Architecture::Z80,
            Architecture::Xtensa,
            Architecture::SuperH,
            Architecture::Nds32,
            Architecture::Nios2,
            Architecture::Ns32k,
            Architecture::Or1k,
            Architecture::Pru,
            Architecture::Rl78,
            Architecture::Rx,
            Architecture::S12z,
            Architecture::Score,
            Architecture::Spu,
            Architecture::Tic30,
            Architecture::Tic4x,
            Architecture::Tic54x,
            Architecture::Tic6x,
            Architecture::TileGx,
            Architecture::TilePro,
            Architecture::V850,
            Architecture::Vax,
            Architecture::Visium,
            Architecture::Xgate,
            Architecture::Xstormy16,
            Architecture::Z8k,
        ] {
            assert_eq!(
                Architecture::from_name(architecture.name()),
                Some(architecture)
            );
        }
        assert_eq!(
            Architecture::from_name("other"),
            Some(Architecture::Other(0))
        );
        assert_eq!(Architecture::from_name("unknown"), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-style target triple test keeps architecture coverage visible"
    )]
    fn from_triple_maps_arch_endian_and_width() {
        assert_eq!(
            TargetSpec::from_triple("x86_64-unknown-linux-gnu"),
            Some(TargetSpec::x86_64())
        );
        assert_eq!(
            TargetSpec::from_triple("i686-unknown-linux-gnu"),
            Some(TargetSpec::x86())
        );
        assert_eq!(
            TargetSpec::from_triple("aarch64-apple-darwin"),
            Some(TargetSpec::aarch64())
        );
        assert_eq!(
            TargetSpec::from_triple("arm64-apple-darwin"),
            Some(TargetSpec::aarch64())
        );
        assert_eq!(
            TargetSpec::from_triple("alpha-unknown-linux-gnu"),
            Some(TargetSpec::alpha())
        );
        assert_eq!(
            TargetSpec::from_triple("alphaeb-unknown-linux-gnu"),
            Some(TargetSpec::alpha_be())
        );
        assert_eq!(
            TargetSpec::from_triple("ia64-unknown-linux-gnu"),
            Some(TargetSpec::ia64())
        );

        let be = TargetSpec::from_triple("aarch64_be-unknown-linux-gnu").unwrap();
        assert_eq!(be.arch, Architecture::Aarch64);
        assert_eq!(be.endian, Endianness::Big);

        assert_eq!(
            TargetSpec::from_triple("riscv64gc-unknown-linux-gnu"),
            Some(TargetSpec::riscv64())
        );
        assert_eq!(
            TargetSpec::from_triple("riscv32-unknown-elf"),
            Some(TargetSpec::riscv32())
        );
        assert_eq!(
            TargetSpec::from_triple("powerpc-unknown-linux-gnu"),
            Some(TargetSpec::powerpc())
        );
        assert_eq!(
            TargetSpec::from_triple("ppc64-unknown-linux-gnu"),
            Some(TargetSpec::powerpc64())
        );
        let ppcle = TargetSpec::from_triple("powerpc64le-unknown-linux-gnu").unwrap();
        assert_eq!(ppcle.arch, Architecture::PowerPc64);
        assert_eq!(ppcle.endian, Endianness::Little);
        assert_eq!(
            TargetSpec::from_triple("hppa-unknown-linux-gnu"),
            Some(TargetSpec::parisc())
        );
        assert_eq!(
            TargetSpec::from_triple("hppa2.0w-hp-hpux11.11"),
            Some(TargetSpec::parisc64())
        );

        assert_eq!(
            TargetSpec::from_triple("mipsel-unknown-linux-gnu")
                .unwrap()
                .endian,
            Endianness::Little
        );
        assert_eq!(
            TargetSpec::from_triple("mips-unknown-linux-gnu")
                .unwrap()
                .endian,
            Endianness::Big
        );
        assert_eq!(
            TargetSpec::from_triple("mips64-unknown-linux-gnu"),
            Some(TargetSpec::mips64())
        );
        assert_eq!(
            TargetSpec::from_triple("mips64el-unknown-linux-gnu"),
            Some(TargetSpec::mips64el())
        );
        assert_eq!(
            TargetSpec::from_triple("s390x-unknown-linux-gnu")
                .unwrap()
                .endian,
            Endianness::Big
        );
        assert_eq!(
            TargetSpec::from_triple("loongarch64-unknown-linux-gnu"),
            Some(TargetSpec::loongarch64())
        );
        assert_eq!(
            TargetSpec::from_triple("loongarch32-unknown-linux-gnu"),
            Some(TargetSpec::loongarch32())
        );
        assert_eq!(
            TargetSpec::from_triple("sparc-unknown-linux-gnu"),
            Some(TargetSpec::sparc())
        );
        assert_eq!(
            TargetSpec::from_triple("sparcv9-sun-solaris"),
            Some(TargetSpec::sparc64())
        );

        assert_eq!(
            TargetSpec::from_triple("armv7-unknown-linux-gnueabihf")
                .unwrap()
                .arch,
            Architecture::Arm
        );
        assert_eq!(
            TargetSpec::from_triple("thumbv7em-none-eabi").unwrap().arch,
            Architecture::Arm
        );
        assert_eq!(
            TargetSpec::from_triple("wasm32-wasi"),
            Some(TargetSpec::wasm32())
        );
        assert_eq!(
            TargetSpec::from_triple("wasm64-wasi"),
            Some(TargetSpec::wasm64())
        );
        assert_eq!(
            TargetSpec::from_triple("avr-unknown-gnu"),
            Some(TargetSpec::avr())
        );
        assert_eq!(
            TargetSpec::from_triple("bpfeb-unknown-none")
                .unwrap()
                .endian,
            Endianness::Big
        );
        assert_eq!(
            TargetSpec::from_triple("csky-unknown-linux-gnu"),
            Some(TargetSpec::csky())
        );
        assert_eq!(
            TargetSpec::from_triple("arc-unknown-elf"),
            Some(TargetSpec::arc())
        );
        assert_eq!(
            TargetSpec::from_triple("arceb-unknown-elf"),
            Some(TargetSpec::arceb())
        );
        assert_eq!(
            TargetSpec::from_triple("bfin-unknown-elf"),
            Some(TargetSpec::bfin())
        );
        assert_eq!(
            TargetSpec::from_triple("cr16-unknown-elf"),
            Some(TargetSpec::cr16())
        );
        assert_eq!(
            TargetSpec::from_triple("cris-unknown-elf"),
            Some(TargetSpec::cris())
        );
        assert_eq!(
            TargetSpec::from_triple("crisv32-unknown-elf"),
            Some(TargetSpec::cris())
        );
        assert_eq!(
            TargetSpec::from_triple("crx-unknown-elf"),
            Some(TargetSpec::crx())
        );
        assert_eq!(
            TargetSpec::from_triple("d10v-unknown-elf"),
            Some(TargetSpec::d10v())
        );
        assert_eq!(
            TargetSpec::from_triple("d30v-unknown-elf"),
            Some(TargetSpec::d30v())
        );
        assert_eq!(
            TargetSpec::from_triple("dlx-unknown-elf"),
            Some(TargetSpec::dlx())
        );
        assert_eq!(
            TargetSpec::from_triple("epiphany-unknown-elf"),
            Some(TargetSpec::epiphany())
        );
        assert_eq!(
            TargetSpec::from_triple("fr30-unknown-elf"),
            Some(TargetSpec::fr30())
        );
        assert_eq!(
            TargetSpec::from_triple("frv-unknown-elf"),
            Some(TargetSpec::frv())
        );
        assert_eq!(
            TargetSpec::from_triple("h8300-unknown-elf"),
            Some(TargetSpec::h8300())
        );
        assert_eq!(
            TargetSpec::from_triple("ip2k-unknown-elf"),
            Some(TargetSpec::ip2k())
        );
        assert_eq!(
            TargetSpec::from_triple("iq2000-unknown-elf"),
            Some(TargetSpec::iq2000())
        );
        assert_eq!(
            TargetSpec::from_triple("kvx-unknown-elf"),
            Some(TargetSpec::kvx())
        );
        assert_eq!(
            TargetSpec::from_triple("kv3-1-unknown-elf"),
            Some(TargetSpec::kvx())
        );
        assert_eq!(
            TargetSpec::from_triple("m32c-unknown-elf"),
            Some(TargetSpec::m32c())
        );
        assert_eq!(
            TargetSpec::from_triple("m16c-unknown-elf"),
            Some(TargetSpec::m32c())
        );
        assert_eq!(
            TargetSpec::from_triple("m32r-unknown-elf"),
            Some(TargetSpec::m32r())
        );
        assert_eq!(
            TargetSpec::from_triple("m6811-unknown-elf"),
            Some(TargetSpec::m68hc11())
        );
        assert_eq!(
            TargetSpec::from_triple("m68hc11-unknown-elf"),
            Some(TargetSpec::m68hc11())
        );
        assert_eq!(
            TargetSpec::from_triple("mcore-unknown-elf"),
            Some(TargetSpec::mcore())
        );
        assert_eq!(
            TargetSpec::from_triple("mcorebe-unknown-elf"),
            Some(TargetSpec::mcore_be())
        );
        assert_eq!(
            TargetSpec::from_triple("mep-unknown-elf"),
            Some(TargetSpec::mep())
        );
        assert_eq!(
            TargetSpec::from_triple("mepbe-unknown-elf"),
            Some(TargetSpec::mep_be())
        );
        assert_eq!(
            TargetSpec::from_triple("metag-unknown-elf"),
            Some(TargetSpec::metag())
        );
        assert_eq!(
            TargetSpec::from_triple("microblaze-unknown-elf"),
            Some(TargetSpec::microblaze())
        );
        assert_eq!(
            TargetSpec::from_triple("microblazeel-unknown-elf"),
            Some(TargetSpec::microblazeel())
        );
        assert_eq!(
            TargetSpec::from_triple("mn10200-unknown-elf"),
            Some(TargetSpec::mn10200())
        );
        assert_eq!(
            TargetSpec::from_triple("mn10300-unknown-elf"),
            Some(TargetSpec::mn10300())
        );
        assert_eq!(
            TargetSpec::from_triple("mt-unknown-elf"),
            Some(TargetSpec::mt())
        );
        assert_eq!(
            TargetSpec::from_triple("hexagon-unknown-none-elf"),
            Some(TargetSpec::hexagon())
        );
        assert_eq!(
            TargetSpec::from_triple("msp430-none-elf"),
            Some(TargetSpec::msp430())
        );
        assert_eq!(
            TargetSpec::from_triple("mc6800-none-elf"),
            Some(TargetSpec::m6800())
        );
        assert_eq!(
            TargetSpec::from_triple("mc6805-none-elf"),
            Some(TargetSpec::m6805())
        );
        assert_eq!(
            TargetSpec::from_triple("mc6809-none-elf"),
            Some(TargetSpec::m6809())
        );
        assert_eq!(
            TargetSpec::from_triple("m68k-unknown-linux-gnu"),
            Some(TargetSpec::m68k())
        );
        assert_eq!(
            TargetSpec::from_triple("ft32-unknown-elf"),
            Some(TargetSpec::ft32())
        );
        assert_eq!(
            TargetSpec::from_triple("lm32-unknown-elf"),
            Some(TargetSpec::lm32())
        );
        assert_eq!(
            TargetSpec::from_triple("mmix-unknown-elf"),
            Some(TargetSpec::mmix())
        );
        assert_eq!(
            TargetSpec::from_triple("moxie-unknown-elf"),
            Some(TargetSpec::moxie())
        );
        assert_eq!(
            TargetSpec::from_triple("pj-unknown-elf"),
            Some(TargetSpec::pj())
        );
        assert_eq!(
            TargetSpec::from_triple("pjl-unknown-elf"),
            Some(TargetSpec::pjl())
        );
        assert_eq!(
            TargetSpec::from_triple("i8085-none-elf"),
            Some(TargetSpec::i8085())
        );
        assert_eq!(
            TargetSpec::from_triple("i8039-none-elf"),
            Some(TargetSpec::mcs48())
        );
        assert_eq!(
            TargetSpec::from_triple("i8051-none-elf"),
            Some(TargetSpec::mcs51())
        );
        assert_eq!(
            TargetSpec::from_triple("mos6502-none-elf"),
            Some(TargetSpec::mos6502())
        );
        assert_eq!(
            TargetSpec::from_triple("w65c816-none-elf"),
            Some(TargetSpec::wdc65816())
        );
        assert_eq!(
            TargetSpec::from_triple("pdp11-none-elf"),
            Some(TargetSpec::pdp11())
        );
        assert_eq!(
            TargetSpec::from_triple("z80-none-elf"),
            Some(TargetSpec::z80())
        );
        assert_eq!(
            TargetSpec::from_triple("xtensa-esp32-none-elf"),
            Some(TargetSpec::xtensa())
        );
        assert_eq!(
            TargetSpec::from_triple("xtensaeb-none-elf"),
            Some(TargetSpec::xtensaeb())
        );
        assert_eq!(
            TargetSpec::from_triple("sh4-unknown-linux-gnu"),
            Some(TargetSpec::superh())
        );
        assert_eq!(
            TargetSpec::from_triple("sh4eb-unknown-linux-gnu"),
            Some(TargetSpec::superheb())
        );
        assert_eq!(
            TargetSpec::from_triple("nds32-unknown-elf"),
            Some(TargetSpec::nds32())
        );
        assert_eq!(
            TargetSpec::from_triple("nds32le-elf"),
            Some(TargetSpec::nds32())
        );
        assert_eq!(
            TargetSpec::from_triple("nios2-unknown-elf"),
            Some(TargetSpec::nios2())
        );
        assert_eq!(
            TargetSpec::from_triple("ns32k-unknown-netbsd"),
            Some(TargetSpec::ns32k())
        );
        assert_eq!(
            TargetSpec::from_triple("or1k-unknown-elf"),
            Some(TargetSpec::or1k())
        );
        assert_eq!(
            TargetSpec::from_triple("openrisc-unknown-elf"),
            Some(TargetSpec::or1k())
        );
        assert_eq!(
            TargetSpec::from_triple("pru-unknown-elf"),
            Some(TargetSpec::pru())
        );
        assert_eq!(
            TargetSpec::from_triple("rl78-unknown-elf"),
            Some(TargetSpec::rl78())
        );
        assert_eq!(
            TargetSpec::from_triple("rx-unknown-elf"),
            Some(TargetSpec::rx())
        );
        assert_eq!(
            TargetSpec::from_triple("s12z-unknown-elf"),
            Some(TargetSpec::s12z())
        );
        assert_eq!(
            TargetSpec::from_triple("score-unknown-elf"),
            Some(TargetSpec::score())
        );
        assert_eq!(
            TargetSpec::from_triple("spu-unknown-elf"),
            Some(TargetSpec::spu())
        );
        assert_eq!(
            TargetSpec::from_triple("tic30-unknown-coff"),
            Some(TargetSpec::tic30())
        );
        assert_eq!(
            TargetSpec::from_triple("tic4x-unknown-coff"),
            Some(TargetSpec::tic4x())
        );
        assert_eq!(
            TargetSpec::from_triple("tic54x-unknown-coff"),
            Some(TargetSpec::tic54x())
        );
        assert_eq!(
            TargetSpec::from_triple("tic6x-unknown-elf"),
            Some(TargetSpec::tic6x())
        );
        assert_eq!(
            TargetSpec::from_triple("tilegx-unknown-linux-gnu"),
            Some(TargetSpec::tilegx())
        );
        assert_eq!(
            TargetSpec::from_triple("tilepro-unknown-linux-gnu"),
            Some(TargetSpec::tilepro())
        );
        assert_eq!(
            TargetSpec::from_triple("v850-unknown-elf"),
            Some(TargetSpec::v850())
        );
        assert_eq!(
            TargetSpec::from_triple("vax-unknown-netbsd"),
            Some(TargetSpec::vax())
        );
        assert_eq!(
            TargetSpec::from_triple("visium-unknown-elf"),
            Some(TargetSpec::visium())
        );
        assert_eq!(
            TargetSpec::from_triple("xgate-unknown-elf"),
            Some(TargetSpec::xgate())
        );
        assert_eq!(
            TargetSpec::from_triple("xstormy16-unknown-elf"),
            Some(TargetSpec::xstormy16())
        );
        assert_eq!(
            TargetSpec::from_triple("z8k-unknown-coff"),
            Some(TargetSpec::z8k())
        );
        assert_eq!(
            TargetSpec::from_triple("z8000-unknown-coff"),
            Some(TargetSpec::z8k())
        );
        assert_eq!(
            TargetSpec::from_triple("bpf-unknown-none"),
            Some(TargetSpec::bpf())
        );
        assert_eq!(
            TargetSpec::from_triple("bpfel-unknown-none"),
            Some(TargetSpec::bpf())
        );
        assert_eq!(TargetSpec::from_triple("ebpf"), Some(TargetSpec::bpf()));
        assert_eq!(
            TargetSpec::from_triple("cskybe-unknown-linux-gnu"),
            Some(TargetSpec::csky_be())
        );

        assert_eq!(TargetSpec::from_triple("nonsense-foo-bar"), None);
    }

    #[test]
    fn from_triple_rejects_unsupported_architecture_versions() {
        for triple in [
            "crisv10-unknown-elf",
            "etrax-unknown-elf",
            "m32rx-unknown-elf",
            "m32r2-unknown-elf",
            "m32rle-unknown-elf",
            "m32rxle-unknown-elf",
            "m32r2le-unknown-elf",
            "m6812-unknown-elf",
            "m68hc12-unknown-elf",
            "m68hcs12-unknown-elf",
            "m9s12x-unknown-elf",
            "sh1-unknown-elf",
            "sh2-unknown-elf",
            "sh2a-unknown-elf",
            "sh3-unknown-elf",
            "sh4a-unknown-elf",
            "sh1eb-unknown-elf",
            "sh2eb-unknown-elf",
            "sh2aeb-unknown-elf",
            "sh3eb-unknown-elf",
            "sh4aeb-unknown-elf",
        ] {
            assert_eq!(TargetSpec::from_triple(triple), None, "{triple}");
        }
    }

    #[test]
    fn from_triple_resolves_hyphenated_aliases_and_rejects_non_arm32_variants() {
        assert_eq!(
            TargetSpec::from_triple("compactrisc-crx-unknown-elf"),
            Some(TargetSpec::crx())
        );
        assert_eq!(
            TargetSpec::from_triple("pa-risc-linux-gnu"),
            Some(TargetSpec::parisc())
        );
        assert_eq!(
            TargetSpec::from_triple("pdp-11-aout"),
            Some(TargetSpec::pdp11())
        );
        assert_eq!(
            TargetSpec::from_triple("zilog-z80"),
            Some(TargetSpec::z80())
        );
        assert_eq!(
            TargetSpec::from_triple("motorola-6800-none-elf"),
            Some(TargetSpec::m6800())
        );
        assert_eq!(
            TargetSpec::from_triple("mcs-51-none-elf"),
            Some(TargetSpec::mcs51())
        );
        assert_eq!(TargetSpec::from_triple("arm64e-apple-darwin"), None);
        assert_eq!(TargetSpec::from_triple("armeb-unknown-linux-gnueabi"), None);
    }
}
