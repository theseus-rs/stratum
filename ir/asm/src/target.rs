//! Assembly target identity.

use crate::alloc_prelude::*;
use stratum_arena::Symbol;
use stratum_oir::{Architecture, TargetSpec};

/// Canonical Stratum instruction-set families in the assembly-support registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsaFamily {
    /// x86, including 16-, 32-, and 64-bit modes.
    X86,
    /// 32-bit Arm, with Thumb as a mode.
    Arm,
    /// 64-bit Arm.
    Aarch64,
    /// DEC Alpha.
    Alpha,
    /// Intel IA-64 / Itanium.
    Ia64,
    /// RISC-V, with width and extensions modeled as target facts.
    Riscv,
    /// PowerPC.
    PowerPc,
    /// PA-RISC.
    PaRisc,
    /// MIPS.
    Mips,
    /// SPARC.
    Sparc,
    /// IBM Z / System z.
    SystemZ,
    /// `LoongArch`.
    LoongArch,
    /// WebAssembly.
    Wasm,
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
    /// Motorola/Freescale 68HC11 and 68HC12 family.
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
    /// Motorola 6800 family.
    M6800,
    /// Motorola 6805 family.
    M6805,
    /// Motorola 6809 family.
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
    /// A family Stratum does not model, keyed by a registry-local id.
    Other(u32),
}

impl IsaFamily {
    /// A short, stable lowercase name used in dumps and registry entries.
    #[must_use]
    #[inline(never)]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::Arm => "arm",
            Self::Aarch64 => "aarch64",
            Self::Alpha => "alpha",
            Self::Ia64 => "ia64",
            Self::Riscv => "riscv",
            Self::PowerPc => "powerpc",
            Self::PaRisc => "parisc",
            Self::Mips => "mips",
            Self::Sparc => "sparc",
            Self::SystemZ => "systemz",
            Self::LoongArch => "loongarch",
            Self::Wasm => "wasm",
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
}

/// Target facts for an [`AsmModule`](crate::AsmModule).
///
/// `spec` is optional so the registry can represent ISA families before the OIR target model
/// grows the matching object facts. Current Stratum architectures should use
/// [`AsmTarget::from_spec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsmTarget {
    /// Canonical ISA family.
    pub family: IsaFamily,
    /// Object target facts, when OIR can represent this family.
    pub spec: Option<TargetSpec>,
    /// Optional ISA mode, such as `thumb`, `rv64`, `mips16`, or `x86_64`.
    pub mode: Option<Symbol>,
    /// Enabled target features, in normalized registry spelling.
    pub features: Vec<Symbol>,
}

impl AsmTarget {
    /// Creates target facts for an ISA family that may not have OIR object facts yet.
    #[must_use]
    pub const fn new(family: IsaFamily) -> Self {
        Self {
            family,
            spec: None,
            mode: None,
            features: Vec::new(),
        }
    }

    /// Creates target facts from an existing OIR target spec.
    #[must_use]
    pub const fn from_spec(spec: TargetSpec) -> Self {
        Self {
            family: family_from_architecture(spec.arch),
            spec: Some(spec),
            mode: None,
            features: Vec::new(),
        }
    }

    /// Sets the ISA mode symbol.
    #[must_use]
    pub fn with_mode(mut self, mode: Symbol) -> Self {
        self.mode = Some(mode);
        self
    }

    /// Adds an enabled feature symbol.
    pub fn add_feature(&mut self, feature: Symbol) {
        self.features.push(feature);
    }
}

const fn family_from_architecture(arch: Architecture) -> IsaFamily {
    match arch {
        Architecture::X86 | Architecture::X86_64 => IsaFamily::X86,
        Architecture::Arm => IsaFamily::Arm,
        Architecture::Aarch64 => IsaFamily::Aarch64,
        Architecture::Alpha => IsaFamily::Alpha,
        Architecture::Ia64 => IsaFamily::Ia64,
        Architecture::Riscv32 | Architecture::Riscv64 => IsaFamily::Riscv,
        Architecture::PowerPc | Architecture::PowerPc64 => IsaFamily::PowerPc,
        Architecture::PaRisc | Architecture::PaRisc64 => IsaFamily::PaRisc,
        Architecture::Mips | Architecture::Mips64 => IsaFamily::Mips,
        Architecture::S390x => IsaFamily::SystemZ,
        Architecture::LoongArch32 | Architecture::LoongArch64 => IsaFamily::LoongArch,
        Architecture::Sparc | Architecture::Sparc64 => IsaFamily::Sparc,
        Architecture::Wasm32 | Architecture::Wasm64 => IsaFamily::Wasm,
        Architecture::Avr => IsaFamily::Avr,
        Architecture::Bpf => IsaFamily::Bpf,
        Architecture::Csky => IsaFamily::Csky,
        Architecture::Arc => IsaFamily::Arc,
        Architecture::Bfin => IsaFamily::Bfin,
        Architecture::Cr16 => IsaFamily::Cr16,
        Architecture::Cris => IsaFamily::Cris,
        Architecture::Crx => IsaFamily::Crx,
        Architecture::D10v => IsaFamily::D10v,
        Architecture::D30v => IsaFamily::D30v,
        Architecture::Dlx => IsaFamily::Dlx,
        Architecture::Epiphany => IsaFamily::Epiphany,
        Architecture::Fr30 => IsaFamily::Fr30,
        Architecture::Frv => IsaFamily::Frv,
        Architecture::H8300 => IsaFamily::H8300,
        Architecture::Ip2k => IsaFamily::Ip2k,
        Architecture::Iq2000 => IsaFamily::Iq2000,
        Architecture::Kvx => IsaFamily::Kvx,
        Architecture::M32c => IsaFamily::M32c,
        Architecture::M32r => IsaFamily::M32r,
        Architecture::M68hc11 => IsaFamily::M68hc11,
        Architecture::Mcore => IsaFamily::Mcore,
        Architecture::Mep => IsaFamily::Mep,
        Architecture::Metag => IsaFamily::Metag,
        Architecture::Microblaze => IsaFamily::Microblaze,
        Architecture::Mn10200 => IsaFamily::Mn10200,
        Architecture::Mn10300 => IsaFamily::Mn10300,
        Architecture::Mt => IsaFamily::Mt,
        Architecture::Hexagon => IsaFamily::Hexagon,
        Architecture::Msp430 => IsaFamily::Msp430,
        Architecture::M6800 => IsaFamily::M6800,
        Architecture::M6805 => IsaFamily::M6805,
        Architecture::M6809 => IsaFamily::M6809,
        Architecture::M68k => IsaFamily::M68k,
        Architecture::Ft32 => IsaFamily::Ft32,
        Architecture::Lm32 => IsaFamily::Lm32,
        Architecture::Mmix => IsaFamily::Mmix,
        Architecture::Moxie => IsaFamily::Moxie,
        Architecture::Pj => IsaFamily::Pj,
        Architecture::I8085 => IsaFamily::I8085,
        Architecture::Mcs48 => IsaFamily::Mcs48,
        Architecture::Mcs51 => IsaFamily::Mcs51,
        Architecture::Mos6502 => IsaFamily::Mos6502,
        Architecture::Wdc65816 => IsaFamily::Wdc65816,
        Architecture::Pdp11 => IsaFamily::Pdp11,
        Architecture::Z80 => IsaFamily::Z80,
        Architecture::Xtensa => IsaFamily::Xtensa,
        Architecture::SuperH => IsaFamily::SuperH,
        Architecture::Nds32 => IsaFamily::Nds32,
        Architecture::Nios2 => IsaFamily::Nios2,
        Architecture::Ns32k => IsaFamily::Ns32k,
        Architecture::Or1k => IsaFamily::Or1k,
        Architecture::Pru => IsaFamily::Pru,
        Architecture::Rl78 => IsaFamily::Rl78,
        Architecture::Rx => IsaFamily::Rx,
        Architecture::S12z => IsaFamily::S12z,
        Architecture::Score => IsaFamily::Score,
        Architecture::Spu => IsaFamily::Spu,
        Architecture::Tic30 => IsaFamily::Tic30,
        Architecture::Tic4x => IsaFamily::Tic4x,
        Architecture::Tic54x => IsaFamily::Tic54x,
        Architecture::Tic6x => IsaFamily::Tic6x,
        Architecture::TileGx => IsaFamily::TileGx,
        Architecture::TilePro => IsaFamily::TilePro,
        Architecture::V850 => IsaFamily::V850,
        Architecture::Vax => IsaFamily::Vax,
        Architecture::Visium => IsaFamily::Visium,
        Architecture::Xgate => IsaFamily::Xgate,
        Architecture::Xstormy16 => IsaFamily::Xstormy16,
        Architecture::Z8k => IsaFamily::Z8k,
        Architecture::Other(id) => IsaFamily::Other(id),
    }
}

#[cfg(test)]
mod tests {
    use super::{AsmTarget, IsaFamily};
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    #[test]
    fn family_names_are_stable() {
        assert_eq!(IsaFamily::X86.name(), "x86");
        assert_eq!(IsaFamily::Arm.name(), "arm");
        assert_eq!(IsaFamily::Aarch64.name(), "aarch64");
        assert_eq!(IsaFamily::Alpha.name(), "alpha");
        assert_eq!(IsaFamily::Ia64.name(), "ia64");
        assert_eq!(IsaFamily::Riscv.name(), "riscv");
        assert_eq!(IsaFamily::PowerPc.name(), "powerpc");
        assert_eq!(IsaFamily::PaRisc.name(), "parisc");
        assert_eq!(IsaFamily::Mips.name(), "mips");
        assert_eq!(IsaFamily::Sparc.name(), "sparc");
        assert_eq!(IsaFamily::SystemZ.name(), "systemz");
        assert_eq!(IsaFamily::LoongArch.name(), "loongarch");
        assert_eq!(IsaFamily::Wasm.name(), "wasm");
        assert_eq!(IsaFamily::Avr.name(), "avr");
        assert_eq!(IsaFamily::Bpf.name(), "bpf");
        assert_eq!(IsaFamily::Csky.name(), "csky");
        assert_eq!(IsaFamily::Arc.name(), "arc");
        assert_eq!(IsaFamily::Bfin.name(), "bfin");
        assert_eq!(IsaFamily::Cr16.name(), "cr16");
        assert_eq!(IsaFamily::Cris.name(), "cris");
        assert_eq!(IsaFamily::Crx.name(), "crx");
        assert_eq!(IsaFamily::D10v.name(), "d10v");
        assert_eq!(IsaFamily::D30v.name(), "d30v");
        assert_eq!(IsaFamily::Dlx.name(), "dlx");
        assert_eq!(IsaFamily::Epiphany.name(), "epiphany");
        assert_eq!(IsaFamily::Fr30.name(), "fr30");
        assert_eq!(IsaFamily::Frv.name(), "frv");
        assert_eq!(IsaFamily::H8300.name(), "h8300");
        assert_eq!(IsaFamily::Ip2k.name(), "ip2k");
        assert_eq!(IsaFamily::Iq2000.name(), "iq2000");
        assert_eq!(IsaFamily::Kvx.name(), "kvx");
        assert_eq!(IsaFamily::M32c.name(), "m32c");
        assert_eq!(IsaFamily::M32r.name(), "m32r");
        assert_eq!(IsaFamily::M68hc11.name(), "m68hc11");
        assert_eq!(IsaFamily::Mcore.name(), "mcore");
        assert_eq!(IsaFamily::Mep.name(), "mep");
        assert_eq!(IsaFamily::Metag.name(), "metag");
        assert_eq!(IsaFamily::Microblaze.name(), "microblaze");
        assert_eq!(IsaFamily::Mn10200.name(), "mn10200");
        assert_eq!(IsaFamily::Mn10300.name(), "mn10300");
        assert_eq!(IsaFamily::Mt.name(), "mt");
        assert_eq!(IsaFamily::Hexagon.name(), "hexagon");
        assert_eq!(IsaFamily::Msp430.name(), "msp430");
        assert_eq!(IsaFamily::M6800.name(), "m6800");
        assert_eq!(IsaFamily::M6805.name(), "m6805");
        assert_eq!(IsaFamily::M6809.name(), "m6809");
        assert_eq!(IsaFamily::M68k.name(), "m68k");
        assert_eq!(IsaFamily::Ft32.name(), "ft32");
        assert_eq!(IsaFamily::Lm32.name(), "lm32");
        assert_eq!(IsaFamily::Mmix.name(), "mmix");
        assert_eq!(IsaFamily::Moxie.name(), "moxie");
        assert_eq!(IsaFamily::Pj.name(), "pj");
        assert_eq!(IsaFamily::I8085.name(), "i8085");
        assert_eq!(IsaFamily::Mcs48.name(), "mcs48");
        assert_eq!(IsaFamily::Mcs51.name(), "mcs51");
        assert_eq!(IsaFamily::Mos6502.name(), "mos6502");
        assert_eq!(IsaFamily::Wdc65816.name(), "wdc65816");
        assert_eq!(IsaFamily::Pdp11.name(), "pdp11");
        assert_eq!(IsaFamily::Z80.name(), "z80");
        assert_eq!(IsaFamily::Xtensa.name(), "xtensa");
        assert_eq!(IsaFamily::SuperH.name(), "superh");
        assert_eq!(IsaFamily::Nds32.name(), "nds32");
        assert_eq!(IsaFamily::Nios2.name(), "nios2");
        assert_eq!(IsaFamily::Ns32k.name(), "ns32k");
        assert_eq!(IsaFamily::Or1k.name(), "or1k");
        assert_eq!(IsaFamily::Pru.name(), "pru");
        assert_eq!(IsaFamily::Rl78.name(), "rl78");
        assert_eq!(IsaFamily::Rx.name(), "rx");
        assert_eq!(IsaFamily::S12z.name(), "s12z");
        assert_eq!(IsaFamily::Score.name(), "score");
        assert_eq!(IsaFamily::Spu.name(), "spu");
        assert_eq!(IsaFamily::Tic30.name(), "tic30");
        assert_eq!(IsaFamily::Tic4x.name(), "tic4x");
        assert_eq!(IsaFamily::Tic54x.name(), "tic54x");
        assert_eq!(IsaFamily::Tic6x.name(), "tic6x");
        assert_eq!(IsaFamily::TileGx.name(), "tilegx");
        assert_eq!(IsaFamily::TilePro.name(), "tilepro");
        assert_eq!(IsaFamily::V850.name(), "v850");
        assert_eq!(IsaFamily::Vax.name(), "vax");
        assert_eq!(IsaFamily::Visium.name(), "visium");
        assert_eq!(IsaFamily::Xgate.name(), "xgate");
        assert_eq!(IsaFamily::Xstormy16.name(), "xstormy16");
        assert_eq!(IsaFamily::Z8k.name(), "z8k");
        assert_eq!(IsaFamily::Other(7).name(), "other");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the target spec to ISA family table is kept exhaustive in one test"
    )]
    fn target_specs_map_to_isa_families() {
        for (spec, family) in [
            (TargetSpec::x86_64(), IsaFamily::X86),
            (
                TargetSpec::new(Architecture::Arm, Endianness::Little, PtrWidth::W32),
                IsaFamily::Arm,
            ),
            (TargetSpec::aarch64(), IsaFamily::Aarch64),
            (TargetSpec::alpha(), IsaFamily::Alpha),
            (TargetSpec::ia64(), IsaFamily::Ia64),
            (TargetSpec::riscv64(), IsaFamily::Riscv),
            (TargetSpec::riscv32(), IsaFamily::Riscv),
            (TargetSpec::powerpc64(), IsaFamily::PowerPc),
            (TargetSpec::parisc(), IsaFamily::PaRisc),
            (TargetSpec::parisc64(), IsaFamily::PaRisc),
            (TargetSpec::mips64(), IsaFamily::Mips),
            (TargetSpec::s390x(), IsaFamily::SystemZ),
            (TargetSpec::loongarch64(), IsaFamily::LoongArch),
            (TargetSpec::loongarch32(), IsaFamily::LoongArch),
            (TargetSpec::sparc(), IsaFamily::Sparc),
            (TargetSpec::sparc64(), IsaFamily::Sparc),
            (TargetSpec::wasm32(), IsaFamily::Wasm),
            (TargetSpec::wasm64(), IsaFamily::Wasm),
            (TargetSpec::avr(), IsaFamily::Avr),
            (TargetSpec::bpf(), IsaFamily::Bpf),
            (TargetSpec::csky(), IsaFamily::Csky),
            (TargetSpec::arc(), IsaFamily::Arc),
            (TargetSpec::bfin(), IsaFamily::Bfin),
            (TargetSpec::cr16(), IsaFamily::Cr16),
            (TargetSpec::cris(), IsaFamily::Cris),
            (TargetSpec::crx(), IsaFamily::Crx),
            (TargetSpec::d10v(), IsaFamily::D10v),
            (TargetSpec::d30v(), IsaFamily::D30v),
            (TargetSpec::dlx(), IsaFamily::Dlx),
            (TargetSpec::epiphany(), IsaFamily::Epiphany),
            (TargetSpec::fr30(), IsaFamily::Fr30),
            (TargetSpec::frv(), IsaFamily::Frv),
            (TargetSpec::h8300(), IsaFamily::H8300),
            (TargetSpec::ip2k(), IsaFamily::Ip2k),
            (TargetSpec::iq2000(), IsaFamily::Iq2000),
            (TargetSpec::kvx(), IsaFamily::Kvx),
            (TargetSpec::m32c(), IsaFamily::M32c),
            (TargetSpec::m32r(), IsaFamily::M32r),
            (TargetSpec::m32rle(), IsaFamily::M32r),
            (TargetSpec::m68hc11(), IsaFamily::M68hc11),
            (TargetSpec::mcore(), IsaFamily::Mcore),
            (TargetSpec::mcore_be(), IsaFamily::Mcore),
            (TargetSpec::mep(), IsaFamily::Mep),
            (TargetSpec::mep_be(), IsaFamily::Mep),
            (TargetSpec::metag(), IsaFamily::Metag),
            (TargetSpec::microblaze(), IsaFamily::Microblaze),
            (TargetSpec::microblazeel(), IsaFamily::Microblaze),
            (TargetSpec::mn10200(), IsaFamily::Mn10200),
            (TargetSpec::mn10300(), IsaFamily::Mn10300),
            (TargetSpec::mt(), IsaFamily::Mt),
            (TargetSpec::hexagon(), IsaFamily::Hexagon),
            (TargetSpec::msp430(), IsaFamily::Msp430),
            (TargetSpec::m6800(), IsaFamily::M6800),
            (TargetSpec::m6805(), IsaFamily::M6805),
            (TargetSpec::m6809(), IsaFamily::M6809),
            (TargetSpec::m68k(), IsaFamily::M68k),
            (TargetSpec::ft32(), IsaFamily::Ft32),
            (TargetSpec::lm32(), IsaFamily::Lm32),
            (TargetSpec::mmix(), IsaFamily::Mmix),
            (TargetSpec::moxie(), IsaFamily::Moxie),
            (TargetSpec::pj(), IsaFamily::Pj),
            (TargetSpec::i8085(), IsaFamily::I8085),
            (TargetSpec::mcs48(), IsaFamily::Mcs48),
            (TargetSpec::mcs51(), IsaFamily::Mcs51),
            (TargetSpec::mos6502(), IsaFamily::Mos6502),
            (TargetSpec::wdc65816(), IsaFamily::Wdc65816),
            (TargetSpec::pdp11(), IsaFamily::Pdp11),
            (TargetSpec::z80(), IsaFamily::Z80),
            (TargetSpec::xtensa(), IsaFamily::Xtensa),
            (TargetSpec::superh(), IsaFamily::SuperH),
            (TargetSpec::nds32(), IsaFamily::Nds32),
            (TargetSpec::nios2(), IsaFamily::Nios2),
            (TargetSpec::ns32k(), IsaFamily::Ns32k),
            (TargetSpec::or1k(), IsaFamily::Or1k),
            (TargetSpec::pru(), IsaFamily::Pru),
            (TargetSpec::rl78(), IsaFamily::Rl78),
            (TargetSpec::rx(), IsaFamily::Rx),
            (TargetSpec::s12z(), IsaFamily::S12z),
            (TargetSpec::score(), IsaFamily::Score),
            (TargetSpec::spu(), IsaFamily::Spu),
            (TargetSpec::tic30(), IsaFamily::Tic30),
            (TargetSpec::tic4x(), IsaFamily::Tic4x),
            (TargetSpec::tic54x(), IsaFamily::Tic54x),
            (TargetSpec::tic6x(), IsaFamily::Tic6x),
            (TargetSpec::tilegx(), IsaFamily::TileGx),
            (TargetSpec::tilepro(), IsaFamily::TilePro),
            (TargetSpec::v850(), IsaFamily::V850),
            (TargetSpec::vax(), IsaFamily::Vax),
            (TargetSpec::visium(), IsaFamily::Visium),
            (TargetSpec::xgate(), IsaFamily::Xgate),
            (TargetSpec::xstormy16(), IsaFamily::Xstormy16),
            (TargetSpec::z8k(), IsaFamily::Z8k),
        ] {
            assert_eq!(AsmTarget::from_spec(spec).family, family);
        }
        assert_eq!(
            AsmTarget::from_spec(TargetSpec::new(
                Architecture::Other(0x42),
                Endianness::Little,
                PtrWidth::W32,
            ))
            .family,
            IsaFamily::Other(0x42)
        );
    }

    #[test]
    fn target_builder_sets_mode_and_features() {
        let mut module = crate::AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let mode = module.intern("x86_16").unwrap();
        let feature = module.intern("sse2").unwrap();
        let mut target = AsmTarget::new(IsaFamily::X86).with_mode(mode);
        target.add_feature(feature);
        assert_eq!(target.mode, Some(mode));
        assert_eq!(target.features.as_slice(), &[feature]);
    }
}
