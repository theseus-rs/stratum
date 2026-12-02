#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use stratum_asm::{AsmModule, Instruction, IsaFamily, Result, TargetBackend};

pub use stratum_asm::{
    FamilyMetadata, OperandKind, StaticInstructionDef, StaticTargetBackend as SeedTargetBackend,
    TableProvenance,
};

/// All 83 modeled [`IsaFamily`] values currently tracked by `targets/isa-support.toml`, in
/// aggregate dispatch order.
///
/// The slice aligns element-for-element with [`all_family_metadata`].
pub const ALL_FAMILIES: &[IsaFamily] = &[
    IsaFamily::X86,
    IsaFamily::Arm,
    IsaFamily::Aarch64,
    IsaFamily::Alpha,
    IsaFamily::Ia64,
    IsaFamily::Riscv,
    IsaFamily::PowerPc,
    IsaFamily::PaRisc,
    IsaFamily::Mips,
    IsaFamily::Sparc,
    IsaFamily::SystemZ,
    IsaFamily::LoongArch,
    IsaFamily::Wasm,
    IsaFamily::Avr,
    IsaFamily::Bpf,
    IsaFamily::Csky,
    IsaFamily::Arc,
    IsaFamily::Bfin,
    IsaFamily::Cr16,
    IsaFamily::Cris,
    IsaFamily::Crx,
    IsaFamily::D10v,
    IsaFamily::D30v,
    IsaFamily::Dlx,
    IsaFamily::Epiphany,
    IsaFamily::Fr30,
    IsaFamily::Frv,
    IsaFamily::H8300,
    IsaFamily::Ip2k,
    IsaFamily::Iq2000,
    IsaFamily::Kvx,
    IsaFamily::M32c,
    IsaFamily::M32r,
    IsaFamily::M68hc11,
    IsaFamily::Mcore,
    IsaFamily::Mep,
    IsaFamily::Metag,
    IsaFamily::Microblaze,
    IsaFamily::Mn10200,
    IsaFamily::Mn10300,
    IsaFamily::Mt,
    IsaFamily::Hexagon,
    IsaFamily::Msp430,
    IsaFamily::M6800,
    IsaFamily::M6805,
    IsaFamily::M6809,
    IsaFamily::M68k,
    IsaFamily::Ft32,
    IsaFamily::Lm32,
    IsaFamily::Mmix,
    IsaFamily::Moxie,
    IsaFamily::Pj,
    IsaFamily::I8085,
    IsaFamily::Mcs48,
    IsaFamily::Mcs51,
    IsaFamily::Mos6502,
    IsaFamily::Wdc65816,
    IsaFamily::Pdp11,
    IsaFamily::Z80,
    IsaFamily::Xtensa,
    IsaFamily::SuperH,
    IsaFamily::Nds32,
    IsaFamily::Nios2,
    IsaFamily::Ns32k,
    IsaFamily::Or1k,
    IsaFamily::Pru,
    IsaFamily::Rl78,
    IsaFamily::Rx,
    IsaFamily::S12z,
    IsaFamily::Score,
    IsaFamily::Spu,
    IsaFamily::Tic30,
    IsaFamily::Tic4x,
    IsaFamily::Tic54x,
    IsaFamily::Tic6x,
    IsaFamily::TileGx,
    IsaFamily::TilePro,
    IsaFamily::V850,
    IsaFamily::Vax,
    IsaFamily::Visium,
    IsaFamily::Xgate,
    IsaFamily::Xstormy16,
    IsaFamily::Z8k,
];

const EMPTY_PROVENANCE: &[TableProvenance] = &[];

const OTHER_METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Other(0),
    aliases: &[],
    modes: &[],
    features: &[],
    operand_kinds: &[],
    provenance: EMPTY_PROVENANCE,
    instruction_forms: 0,
};

/// Aggregate [`TargetBackend`] selected dynamically by [`IsaFamily`].
///
/// Construct one via [`backend_for_family`] instead of matching on every per-ISA crate directly.
/// Every modeled family wraps its concrete `stratum_asm_<family>::Backend`; unrecognized
/// [`IsaFamily::Other`] values wrap an empty [`SeedTargetBackend`].
#[derive(Debug, Clone, Copy)]
pub enum AnyTargetBackend {
    /// x86 backend.
    X86(stratum_asm_x86::Backend),
    /// Arm backend.
    Arm(stratum_asm_arm::Backend),
    /// `AArch64` backend.
    Aarch64(stratum_asm_aarch64::Backend),
    /// DEC Alpha backend.
    Alpha(stratum_asm_alpha::Backend),
    /// Intel IA-64 / Itanium backend.
    Ia64(stratum_asm_ia64::Backend),
    /// RISC-V backend.
    Riscv(stratum_asm_riscv::Backend),
    /// PowerPC backend.
    PowerPc(stratum_asm_powerpc::Backend),
    /// PA-RISC backend.
    PaRisc(stratum_asm_parisc::Backend),
    /// MIPS backend.
    Mips(stratum_asm_mips::Backend),
    /// SPARC backend.
    Sparc(stratum_asm_sparc::Backend),
    /// `SystemZ` backend.
    SystemZ(stratum_asm_systemz::Backend),
    /// `LoongArch` backend.
    LoongArch(stratum_asm_loongarch::Backend),
    /// WebAssembly backend.
    Wasm(stratum_asm_wasm::Backend),
    /// AVR backend.
    Avr(stratum_asm_avr::Backend),
    /// BPF backend.
    Bpf(stratum_asm_bpf::Backend),
    /// CSKY backend.
    Csky(stratum_asm_csky::Backend),
    /// ARC backend.
    Arc(stratum_asm_arc::Backend),
    /// Blackfin backend.
    Bfin(stratum_asm_bfin::Backend),
    /// CR16 backend.
    Cr16(stratum_asm_cr16::Backend),
    /// CRIS backend.
    Cris(stratum_asm_cris::Backend),
    /// CRX backend.
    Crx(stratum_asm_crx::Backend),
    /// D10V backend.
    D10v(stratum_asm_d10v::Backend),
    /// D30V backend.
    D30v(stratum_asm_d30v::Backend),
    /// DLX backend.
    Dlx(stratum_asm_dlx::Backend),
    /// Adapteva Epiphany backend.
    Epiphany(stratum_asm_epiphany::Backend),
    /// Fujitsu FR30 backend.
    Fr30(stratum_asm_fr30::Backend),
    /// Fujitsu FR-V backend.
    Frv(stratum_asm_frv::Backend),
    /// Renesas H8/300 backend.
    H8300(stratum_asm_h8300::Backend),
    /// Ubicom/Scenix IP2K backend.
    Ip2k(stratum_asm_ip2k::Backend),
    /// Vitesse/Sitera IQ2000 backend.
    Iq2000(stratum_asm_iq2000::Backend),
    /// Kalray KVX backend.
    Kvx(stratum_asm_kvx::Backend),
    /// Renesas M16C/M32C backend.
    M32c(stratum_asm_m32c::Backend),
    /// Renesas/Mitsubishi M32R backend.
    M32r(stratum_asm_m32r::Backend),
    /// Motorola/Freescale 68HC11/68HC12 backend.
    M68hc11(stratum_asm_m68hc11::Backend),
    /// Motorola `MCore` backend.
    Mcore(stratum_asm_mcore::Backend),
    /// Toshiba `MeP` backend.
    Mep(stratum_asm_mep::Backend),
    /// Imagination Technologies `MetaG` backend.
    Metag(stratum_asm_metag::Backend),
    /// Xilinx `MicroBlaze` backend.
    Microblaze(stratum_asm_microblaze::Backend),
    /// Matsushita/Panasonic MN10200 backend.
    Mn10200(stratum_asm_mn10200::Backend),
    /// Matsushita/Panasonic MN10300/AM33 backend.
    Mn10300(stratum_asm_mn10300::Backend),
    /// Morpho Technologies MT/MRISC backend.
    Mt(stratum_asm_mt::Backend),
    /// Qualcomm Hexagon/QDSP6 backend.
    Hexagon(stratum_asm_hexagon::Backend),
    /// MSP430 backend.
    Msp430(stratum_asm_msp430::Backend),
    /// Motorola 6800 backend.
    M6800(stratum_asm_m6800::Backend),
    /// Motorola 6805 backend.
    M6805(stratum_asm_m6805::Backend),
    /// Motorola 6809 backend.
    M6809(stratum_asm_m6809::Backend),
    /// M68k backend.
    M68k(stratum_asm_m68k::Backend),
    /// FT32 backend.
    Ft32(stratum_asm_ft32::Backend),
    /// `LatticeMico32` backend.
    Lm32(stratum_asm_lm32::Backend),
    /// MMIX backend.
    Mmix(stratum_asm_mmix::Backend),
    /// Moxie backend.
    Moxie(stratum_asm_moxie::Backend),
    /// `PicoJava` backend.
    Pj(stratum_asm_pj::Backend),
    /// Intel 8085 backend.
    I8085(stratum_asm_i8085::Backend),
    /// Intel MCS-48 / 8039 backend.
    Mcs48(stratum_asm_mcs48::Backend),
    /// Intel MCS-51 / 8051 backend.
    Mcs51(stratum_asm_mcs51::Backend),
    /// MOS 6502 backend.
    Mos6502(stratum_asm_mos6502::Backend),
    /// WDC 65C816 backend.
    Wdc65816(stratum_asm_wdc65816::Backend),
    /// DEC PDP-11 backend.
    Pdp11(stratum_asm_pdp11::Backend),
    /// Zilog Z80 backend.
    Z80(stratum_asm_z80::Backend),
    /// Xtensa backend.
    Xtensa(stratum_asm_xtensa::Backend),
    /// Renesas `SuperH` backend.
    SuperH(stratum_asm_superh::Backend),
    /// Andes NDS32 backend.
    Nds32(stratum_asm_nds32::Backend),
    /// Altera/Intel Nios II backend.
    Nios2(stratum_asm_nios2::Backend),
    /// National Semiconductor NS32000 backend.
    Ns32k(stratum_asm_ns32k::Backend),
    /// `OpenRISC` 1000 backend.
    Or1k(stratum_asm_or1k::Backend),
    /// Texas Instruments PRU backend.
    Pru(stratum_asm_pru::Backend),
    /// Renesas RL78 backend.
    Rl78(stratum_asm_rl78::Backend),
    /// Renesas RX backend.
    Rx(stratum_asm_rx::Backend),
    /// NXP/Freescale S12Z backend.
    S12z(stratum_asm_s12z::Backend),
    /// Sunplus S+core SCORE7 backend.
    Score(stratum_asm_score::Backend),
    /// Cell SPU backend.
    Spu(stratum_asm_spu::Backend),
    /// Texas Instruments `TMS320C30` backend.
    Tic30(stratum_asm_tic30::Backend),
    /// Texas Instruments `TMS320C4x` backend.
    Tic4x(stratum_asm_tic4x::Backend),
    /// Texas Instruments `TMS320C54x` backend.
    Tic54x(stratum_asm_tic54x::Backend),
    /// Texas Instruments `TMS320C6x` backend.
    Tic6x(stratum_asm_tic6x::Backend),
    /// Tilera TILE-Gx backend.
    TileGx(stratum_asm_tilegx::Backend),
    /// Tilera `TILEPro` backend.
    TilePro(stratum_asm_tilepro::Backend),
    /// NEC/Renesas V850 backend.
    V850(stratum_asm_v850::Backend),
    /// DEC VAX backend.
    Vax(stratum_asm_vax::Backend),
    /// Visium GR6 backend.
    Visium(stratum_asm_visium::Backend),
    /// Freescale XGATE backend.
    Xgate(stratum_asm_xgate::Backend),
    /// Sanyo `Xstormy16` backend.
    Xstormy16(stratum_asm_xstormy16::Backend),
    /// Zilog Z8000 backend.
    Z8k(stratum_asm_z8k::Backend),
    /// Unknown-family empty backend.
    Other(SeedTargetBackend),
}

/// Compatibility alias for [`AnyTargetBackend`].
pub type StaticTargetBackend = AnyTargetBackend;

impl AnyTargetBackend {
    /// Returns the [`IsaFamily`] this backend serves.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        match self {
            Self::X86(backend) => backend.family(),
            Self::Arm(backend) => backend.family(),
            Self::Aarch64(backend) => backend.family(),
            Self::Alpha(backend) => backend.family(),
            Self::Ia64(backend) => backend.family(),
            Self::Riscv(backend) => backend.family(),
            Self::PowerPc(backend) => backend.family(),
            Self::PaRisc(backend) => backend.family(),
            Self::Mips(backend) => backend.family(),
            Self::Sparc(backend) => backend.family(),
            Self::SystemZ(backend) => backend.family(),
            Self::LoongArch(backend) => backend.family(),
            Self::Wasm(backend) => backend.family(),
            Self::Avr(backend) => backend.family(),
            Self::Bpf(backend) => backend.family(),
            Self::Csky(backend) => backend.family(),
            Self::Arc(backend) => backend.family(),
            Self::Bfin(backend) => backend.family(),
            Self::Cr16(backend) => backend.family(),
            Self::Cris(backend) => backend.family(),
            Self::Crx(backend) => backend.family(),
            Self::D10v(backend) => backend.family(),
            Self::D30v(backend) => backend.family(),
            Self::Dlx(backend) => backend.family(),
            Self::Epiphany(backend) => backend.family(),
            Self::Fr30(backend) => backend.family(),
            Self::Frv(backend) => backend.family(),
            Self::H8300(backend) => backend.family(),
            Self::Ip2k(backend) => backend.family(),
            Self::Iq2000(backend) => backend.family(),
            Self::Kvx(backend) => backend.family(),
            Self::M32c(backend) => backend.family(),
            Self::M32r(backend) => backend.family(),
            Self::M68hc11(backend) => backend.family(),
            Self::Mcore(backend) => backend.family(),
            Self::Mep(backend) => backend.family(),
            Self::Metag(backend) => backend.family(),
            Self::Microblaze(backend) => backend.family(),
            Self::Mn10200(backend) => backend.family(),
            Self::Mn10300(backend) => backend.family(),
            Self::Mt(backend) => backend.family(),
            Self::Hexagon(backend) => backend.family(),
            Self::Msp430(backend) => backend.family(),
            Self::M6800(backend) => backend.family(),
            Self::M6805(backend) => backend.family(),
            Self::M6809(backend) => backend.family(),
            Self::M68k(backend) => backend.family(),
            Self::Ft32(backend) => backend.family(),
            Self::Lm32(backend) => backend.family(),
            Self::Mmix(backend) => backend.family(),
            Self::Moxie(backend) => backend.family(),
            Self::Pj(backend) => backend.family(),
            Self::I8085(backend) => backend.family(),
            Self::Mcs48(backend) => backend.family(),
            Self::Mcs51(backend) => backend.family(),
            Self::Mos6502(backend) => backend.family(),
            Self::Wdc65816(backend) => backend.family(),
            Self::Pdp11(backend) => backend.family(),
            Self::Z80(backend) => backend.family(),
            Self::Xtensa(backend) => backend.family(),
            Self::SuperH(backend) => backend.family(),
            Self::Nds32(backend) => backend.family(),
            Self::Nios2(backend) => backend.family(),
            Self::Ns32k(backend) => backend.family(),
            Self::Or1k(backend) => backend.family(),
            Self::Pru(backend) => backend.family(),
            Self::Rl78(backend) => backend.family(),
            Self::Rx(backend) => backend.family(),
            Self::S12z(backend) => backend.family(),
            Self::Score(backend) => backend.family(),
            Self::Spu(backend) => backend.family(),
            Self::Tic30(backend) => backend.family(),
            Self::Tic4x(backend) => backend.family(),
            Self::Tic54x(backend) => backend.family(),
            Self::Tic6x(backend) => backend.family(),
            Self::TileGx(backend) => backend.family(),
            Self::TilePro(backend) => backend.family(),
            Self::V850(backend) => backend.family(),
            Self::Vax(backend) => backend.family(),
            Self::Visium(backend) => backend.family(),
            Self::Xgate(backend) => backend.family(),
            Self::Xstormy16(backend) => backend.family(),
            Self::Z8k(backend) => backend.family(),
            Self::Other(backend) => backend.family(),
        }
    }

    /// Returns the number of checked-in instruction definitions available for this backend.
    ///
    /// Matches `self.metadata().instruction_forms`.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        match self {
            Self::X86(backend) => backend.instruction_count(),
            Self::Arm(backend) => backend.instruction_count(),
            Self::Aarch64(backend) => backend.instruction_count(),
            Self::Alpha(backend) => backend.instruction_count(),
            Self::Ia64(backend) => backend.instruction_count(),
            Self::Riscv(backend) => backend.instruction_count(),
            Self::PowerPc(backend) => backend.instruction_count(),
            Self::PaRisc(backend) => backend.instruction_count(),
            Self::Mips(backend) => backend.instruction_count(),
            Self::Sparc(backend) => backend.instruction_count(),
            Self::SystemZ(backend) => backend.instruction_count(),
            Self::LoongArch(backend) => backend.instruction_count(),
            Self::Wasm(backend) => backend.instruction_count(),
            Self::Avr(backend) => backend.instruction_count(),
            Self::Bpf(backend) => backend.instruction_count(),
            Self::Csky(backend) => backend.instruction_count(),
            Self::Arc(backend) => backend.instruction_count(),
            Self::Bfin(backend) => backend.instruction_count(),
            Self::Cr16(backend) => backend.instruction_count(),
            Self::Cris(backend) => backend.instruction_count(),
            Self::Crx(backend) => backend.instruction_count(),
            Self::D10v(backend) => backend.instruction_count(),
            Self::D30v(backend) => backend.instruction_count(),
            Self::Dlx(backend) => backend.instruction_count(),
            Self::Epiphany(backend) => backend.instruction_count(),
            Self::Fr30(backend) => backend.instruction_count(),
            Self::Frv(backend) => backend.instruction_count(),
            Self::H8300(backend) => backend.instruction_count(),
            Self::Ip2k(backend) => backend.instruction_count(),
            Self::Iq2000(backend) => backend.instruction_count(),
            Self::Kvx(backend) => backend.instruction_count(),
            Self::M32c(backend) => backend.instruction_count(),
            Self::M32r(backend) => backend.instruction_count(),
            Self::M68hc11(backend) => backend.instruction_count(),
            Self::Mcore(backend) => backend.instruction_count(),
            Self::Mep(backend) => backend.instruction_count(),
            Self::Metag(backend) => backend.instruction_count(),
            Self::Microblaze(backend) => backend.instruction_count(),
            Self::Mn10200(backend) => backend.instruction_count(),
            Self::Mn10300(backend) => backend.instruction_count(),
            Self::Mt(backend) => backend.instruction_count(),
            Self::Hexagon(backend) => backend.instruction_count(),
            Self::Msp430(backend) => backend.instruction_count(),
            Self::M6800(backend) => backend.instruction_count(),
            Self::M6805(backend) => backend.instruction_count(),
            Self::M6809(backend) => backend.instruction_count(),
            Self::M68k(backend) => backend.instruction_count(),
            Self::Ft32(backend) => backend.instruction_count(),
            Self::Lm32(backend) => backend.instruction_count(),
            Self::Mmix(backend) => backend.instruction_count(),
            Self::Moxie(backend) => backend.instruction_count(),
            Self::Pj(backend) => backend.instruction_count(),
            Self::I8085(backend) => backend.instruction_count(),
            Self::Mcs48(backend) => backend.instruction_count(),
            Self::Mcs51(backend) => backend.instruction_count(),
            Self::Mos6502(backend) => backend.instruction_count(),
            Self::Wdc65816(backend) => backend.instruction_count(),
            Self::Pdp11(backend) => backend.instruction_count(),
            Self::Z80(backend) => backend.instruction_count(),
            Self::Xtensa(backend) => backend.instruction_count(),
            Self::SuperH(backend) => backend.instruction_count(),
            Self::Nds32(backend) => backend.instruction_count(),
            Self::Nios2(backend) => backend.instruction_count(),
            Self::Ns32k(backend) => backend.instruction_count(),
            Self::Or1k(backend) => backend.instruction_count(),
            Self::Pru(backend) => backend.instruction_count(),
            Self::Rl78(backend) => backend.instruction_count(),
            Self::Rx(backend) => backend.instruction_count(),
            Self::S12z(backend) => backend.instruction_count(),
            Self::Score(backend) => backend.instruction_count(),
            Self::Spu(backend) => backend.instruction_count(),
            Self::Tic30(backend) => backend.instruction_count(),
            Self::Tic4x(backend) => backend.instruction_count(),
            Self::Tic54x(backend) => backend.instruction_count(),
            Self::Tic6x(backend) => backend.instruction_count(),
            Self::TileGx(backend) => backend.instruction_count(),
            Self::TilePro(backend) => backend.instruction_count(),
            Self::V850(backend) => backend.instruction_count(),
            Self::Vax(backend) => backend.instruction_count(),
            Self::Visium(backend) => backend.instruction_count(),
            Self::Xgate(backend) => backend.instruction_count(),
            Self::Xstormy16(backend) => backend.instruction_count(),
            Self::Z8k(backend) => backend.instruction_count(),
            Self::Other(backend) => backend.instruction_count(),
        }
    }

    /// Returns the static [`FamilyMetadata`] describing aliases, modes, features, operand kinds,
    /// provenance, and checked-in form counts for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        match self {
            Self::X86(backend) => backend.metadata(),
            Self::Arm(backend) => backend.metadata(),
            Self::Aarch64(backend) => backend.metadata(),
            Self::Alpha(backend) => backend.metadata(),
            Self::Ia64(backend) => backend.metadata(),
            Self::Riscv(backend) => backend.metadata(),
            Self::PowerPc(backend) => backend.metadata(),
            Self::PaRisc(backend) => backend.metadata(),
            Self::Mips(backend) => backend.metadata(),
            Self::Sparc(backend) => backend.metadata(),
            Self::SystemZ(backend) => backend.metadata(),
            Self::LoongArch(backend) => backend.metadata(),
            Self::Wasm(backend) => backend.metadata(),
            Self::Avr(backend) => backend.metadata(),
            Self::Bpf(backend) => backend.metadata(),
            Self::Csky(backend) => backend.metadata(),
            Self::Arc(backend) => backend.metadata(),
            Self::Bfin(backend) => backend.metadata(),
            Self::Cr16(backend) => backend.metadata(),
            Self::Cris(backend) => backend.metadata(),
            Self::Crx(backend) => backend.metadata(),
            Self::D10v(backend) => backend.metadata(),
            Self::D30v(backend) => backend.metadata(),
            Self::Dlx(backend) => backend.metadata(),
            Self::Epiphany(backend) => backend.metadata(),
            Self::Fr30(backend) => backend.metadata(),
            Self::Frv(backend) => backend.metadata(),
            Self::H8300(backend) => backend.metadata(),
            Self::Ip2k(backend) => backend.metadata(),
            Self::Iq2000(backend) => backend.metadata(),
            Self::Kvx(backend) => backend.metadata(),
            Self::M32c(backend) => backend.metadata(),
            Self::M32r(backend) => backend.metadata(),
            Self::M68hc11(backend) => backend.metadata(),
            Self::Mcore(backend) => backend.metadata(),
            Self::Mep(backend) => backend.metadata(),
            Self::Metag(backend) => backend.metadata(),
            Self::Microblaze(backend) => backend.metadata(),
            Self::Mn10200(backend) => backend.metadata(),
            Self::Mn10300(backend) => backend.metadata(),
            Self::Mt(backend) => backend.metadata(),
            Self::Hexagon(backend) => backend.metadata(),
            Self::Msp430(backend) => backend.metadata(),
            Self::M6800(backend) => backend.metadata(),
            Self::M6805(backend) => backend.metadata(),
            Self::M6809(backend) => backend.metadata(),
            Self::M68k(backend) => backend.metadata(),
            Self::Ft32(backend) => backend.metadata(),
            Self::Lm32(backend) => backend.metadata(),
            Self::Mmix(backend) => backend.metadata(),
            Self::Moxie(backend) => backend.metadata(),
            Self::Pj(backend) => backend.metadata(),
            Self::I8085(backend) => backend.metadata(),
            Self::Mcs48(backend) => backend.metadata(),
            Self::Mcs51(backend) => backend.metadata(),
            Self::Mos6502(backend) => backend.metadata(),
            Self::Wdc65816(backend) => backend.metadata(),
            Self::Pdp11(backend) => backend.metadata(),
            Self::Z80(backend) => backend.metadata(),
            Self::Xtensa(backend) => backend.metadata(),
            Self::SuperH(backend) => backend.metadata(),
            Self::Nds32(backend) => backend.metadata(),
            Self::Nios2(backend) => backend.metadata(),
            Self::Ns32k(backend) => backend.metadata(),
            Self::Or1k(backend) => backend.metadata(),
            Self::Pru(backend) => backend.metadata(),
            Self::Rl78(backend) => backend.metadata(),
            Self::Rx(backend) => backend.metadata(),
            Self::S12z(backend) => backend.metadata(),
            Self::Score(backend) => backend.metadata(),
            Self::Spu(backend) => backend.metadata(),
            Self::Tic30(backend) => backend.metadata(),
            Self::Tic4x(backend) => backend.metadata(),
            Self::Tic54x(backend) => backend.metadata(),
            Self::Tic6x(backend) => backend.metadata(),
            Self::TileGx(backend) => backend.metadata(),
            Self::TilePro(backend) => backend.metadata(),
            Self::V850(backend) => backend.metadata(),
            Self::Vax(backend) => backend.metadata(),
            Self::Visium(backend) => backend.metadata(),
            Self::Xgate(backend) => backend.metadata(),
            Self::Xstormy16(backend) => backend.metadata(),
            Self::Z8k(backend) => backend.metadata(),
            Self::Other(backend) => backend.metadata(),
        }
    }
}

impl TargetBackend for AnyTargetBackend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        match self {
            Self::X86(backend) => backend.encode_instruction(module, instruction),
            Self::Arm(backend) => backend.encode_instruction(module, instruction),
            Self::Aarch64(backend) => backend.encode_instruction(module, instruction),
            Self::Alpha(backend) => backend.encode_instruction(module, instruction),
            Self::Ia64(backend) => backend.encode_instruction(module, instruction),
            Self::Riscv(backend) => backend.encode_instruction(module, instruction),
            Self::PowerPc(backend) => backend.encode_instruction(module, instruction),
            Self::PaRisc(backend) => backend.encode_instruction(module, instruction),
            Self::Mips(backend) => backend.encode_instruction(module, instruction),
            Self::Sparc(backend) => backend.encode_instruction(module, instruction),
            Self::SystemZ(backend) => backend.encode_instruction(module, instruction),
            Self::LoongArch(backend) => backend.encode_instruction(module, instruction),
            Self::Wasm(backend) => backend.encode_instruction(module, instruction),
            Self::Avr(backend) => backend.encode_instruction(module, instruction),
            Self::Bpf(backend) => backend.encode_instruction(module, instruction),
            Self::Csky(backend) => backend.encode_instruction(module, instruction),
            Self::Arc(backend) => backend.encode_instruction(module, instruction),
            Self::Bfin(backend) => backend.encode_instruction(module, instruction),
            Self::Cr16(backend) => backend.encode_instruction(module, instruction),
            Self::Cris(backend) => backend.encode_instruction(module, instruction),
            Self::Crx(backend) => backend.encode_instruction(module, instruction),
            Self::D10v(backend) => backend.encode_instruction(module, instruction),
            Self::D30v(backend) => backend.encode_instruction(module, instruction),
            Self::Dlx(backend) => backend.encode_instruction(module, instruction),
            Self::Epiphany(backend) => backend.encode_instruction(module, instruction),
            Self::Fr30(backend) => backend.encode_instruction(module, instruction),
            Self::Frv(backend) => backend.encode_instruction(module, instruction),
            Self::H8300(backend) => backend.encode_instruction(module, instruction),
            Self::Ip2k(backend) => backend.encode_instruction(module, instruction),
            Self::Iq2000(backend) => backend.encode_instruction(module, instruction),
            Self::Kvx(backend) => backend.encode_instruction(module, instruction),
            Self::M32c(backend) => backend.encode_instruction(module, instruction),
            Self::M32r(backend) => backend.encode_instruction(module, instruction),
            Self::M68hc11(backend) => backend.encode_instruction(module, instruction),
            Self::Mcore(backend) => backend.encode_instruction(module, instruction),
            Self::Mep(backend) => backend.encode_instruction(module, instruction),
            Self::Metag(backend) => backend.encode_instruction(module, instruction),
            Self::Microblaze(backend) => backend.encode_instruction(module, instruction),
            Self::Mn10200(backend) => backend.encode_instruction(module, instruction),
            Self::Mn10300(backend) => backend.encode_instruction(module, instruction),
            Self::Mt(backend) => backend.encode_instruction(module, instruction),
            Self::Hexagon(backend) => backend.encode_instruction(module, instruction),
            Self::Msp430(backend) => backend.encode_instruction(module, instruction),
            Self::M6800(backend) => backend.encode_instruction(module, instruction),
            Self::M6805(backend) => backend.encode_instruction(module, instruction),
            Self::M6809(backend) => backend.encode_instruction(module, instruction),
            Self::M68k(backend) => backend.encode_instruction(module, instruction),
            Self::Ft32(backend) => backend.encode_instruction(module, instruction),
            Self::Lm32(backend) => backend.encode_instruction(module, instruction),
            Self::Mmix(backend) => backend.encode_instruction(module, instruction),
            Self::Moxie(backend) => backend.encode_instruction(module, instruction),
            Self::Pj(backend) => backend.encode_instruction(module, instruction),
            Self::I8085(backend) => backend.encode_instruction(module, instruction),
            Self::Mcs48(backend) => backend.encode_instruction(module, instruction),
            Self::Mcs51(backend) => backend.encode_instruction(module, instruction),
            Self::Mos6502(backend) => backend.encode_instruction(module, instruction),
            Self::Wdc65816(backend) => backend.encode_instruction(module, instruction),
            Self::Pdp11(backend) => backend.encode_instruction(module, instruction),
            Self::Z80(backend) => backend.encode_instruction(module, instruction),
            Self::Xtensa(backend) => backend.encode_instruction(module, instruction),
            Self::SuperH(backend) => backend.encode_instruction(module, instruction),
            Self::Nds32(backend) => backend.encode_instruction(module, instruction),
            Self::Nios2(backend) => backend.encode_instruction(module, instruction),
            Self::Ns32k(backend) => backend.encode_instruction(module, instruction),
            Self::Or1k(backend) => backend.encode_instruction(module, instruction),
            Self::Pru(backend) => backend.encode_instruction(module, instruction),
            Self::Rl78(backend) => backend.encode_instruction(module, instruction),
            Self::Rx(backend) => backend.encode_instruction(module, instruction),
            Self::S12z(backend) => backend.encode_instruction(module, instruction),
            Self::Score(backend) => backend.encode_instruction(module, instruction),
            Self::Spu(backend) => backend.encode_instruction(module, instruction),
            Self::Tic30(backend) => backend.encode_instruction(module, instruction),
            Self::Tic4x(backend) => backend.encode_instruction(module, instruction),
            Self::Tic54x(backend) => backend.encode_instruction(module, instruction),
            Self::Tic6x(backend) => backend.encode_instruction(module, instruction),
            Self::TileGx(backend) => backend.encode_instruction(module, instruction),
            Self::TilePro(backend) => backend.encode_instruction(module, instruction),
            Self::V850(backend) => backend.encode_instruction(module, instruction),
            Self::Vax(backend) => backend.encode_instruction(module, instruction),
            Self::Visium(backend) => backend.encode_instruction(module, instruction),
            Self::Xgate(backend) => backend.encode_instruction(module, instruction),
            Self::Xstormy16(backend) => backend.encode_instruction(module, instruction),
            Self::Z8k(backend) => backend.encode_instruction(module, instruction),
            Self::Other(backend) => backend.encode_instruction(module, instruction),
        }
    }

    fn encode_instruction_at(
        &self,
        module: &AsmModule,
        instruction: &Instruction,
        address: u64,
    ) -> Result<Vec<u8>> {
        match self {
            Self::X86(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Arm(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Aarch64(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Alpha(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Ia64(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Riscv(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::PowerPc(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::PaRisc(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mips(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Sparc(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::SystemZ(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::LoongArch(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Wasm(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Avr(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Bpf(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Csky(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Arc(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Bfin(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Cr16(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Cris(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Crx(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::D10v(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::D30v(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Dlx(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Epiphany(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Fr30(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Frv(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::H8300(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Ip2k(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Iq2000(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Kvx(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::M32c(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::M32r(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::M68hc11(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mcore(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mep(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Metag(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Microblaze(backend) => {
                backend.encode_instruction_at(module, instruction, address)
            }
            Self::Mn10200(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mn10300(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mt(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Hexagon(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Msp430(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::M6800(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::M6805(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::M6809(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::M68k(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Ft32(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Lm32(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mmix(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Moxie(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Pj(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::I8085(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mcs48(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mcs51(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Mos6502(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Wdc65816(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Pdp11(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Z80(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Xtensa(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::SuperH(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Nds32(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Nios2(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Ns32k(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Or1k(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Pru(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Rl78(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Rx(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::S12z(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Score(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Spu(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Tic30(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Tic4x(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Tic54x(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Tic6x(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::TileGx(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::TilePro(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::V850(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Vax(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Visium(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Xgate(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Xstormy16(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Z8k(backend) => backend.encode_instruction_at(module, instruction, address),
            Self::Other(backend) => backend.encode_instruction_at(module, instruction, address),
        }
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        match self {
            Self::X86(backend) => backend.decode_instruction(module, bytes),
            Self::Arm(backend) => backend.decode_instruction(module, bytes),
            Self::Aarch64(backend) => backend.decode_instruction(module, bytes),
            Self::Alpha(backend) => backend.decode_instruction(module, bytes),
            Self::Ia64(backend) => backend.decode_instruction(module, bytes),
            Self::Riscv(backend) => backend.decode_instruction(module, bytes),
            Self::PowerPc(backend) => backend.decode_instruction(module, bytes),
            Self::PaRisc(backend) => backend.decode_instruction(module, bytes),
            Self::Mips(backend) => backend.decode_instruction(module, bytes),
            Self::Sparc(backend) => backend.decode_instruction(module, bytes),
            Self::SystemZ(backend) => backend.decode_instruction(module, bytes),
            Self::LoongArch(backend) => backend.decode_instruction(module, bytes),
            Self::Wasm(backend) => backend.decode_instruction(module, bytes),
            Self::Avr(backend) => backend.decode_instruction(module, bytes),
            Self::Bpf(backend) => backend.decode_instruction(module, bytes),
            Self::Csky(backend) => backend.decode_instruction(module, bytes),
            Self::Arc(backend) => backend.decode_instruction(module, bytes),
            Self::Bfin(backend) => backend.decode_instruction(module, bytes),
            Self::Cr16(backend) => backend.decode_instruction(module, bytes),
            Self::Cris(backend) => backend.decode_instruction(module, bytes),
            Self::Crx(backend) => backend.decode_instruction(module, bytes),
            Self::D10v(backend) => backend.decode_instruction(module, bytes),
            Self::D30v(backend) => backend.decode_instruction(module, bytes),
            Self::Dlx(backend) => backend.decode_instruction(module, bytes),
            Self::Epiphany(backend) => backend.decode_instruction(module, bytes),
            Self::Fr30(backend) => backend.decode_instruction(module, bytes),
            Self::Frv(backend) => backend.decode_instruction(module, bytes),
            Self::H8300(backend) => backend.decode_instruction(module, bytes),
            Self::Ip2k(backend) => backend.decode_instruction(module, bytes),
            Self::Iq2000(backend) => backend.decode_instruction(module, bytes),
            Self::Kvx(backend) => backend.decode_instruction(module, bytes),
            Self::M32c(backend) => backend.decode_instruction(module, bytes),
            Self::M32r(backend) => backend.decode_instruction(module, bytes),
            Self::M68hc11(backend) => backend.decode_instruction(module, bytes),
            Self::Mcore(backend) => backend.decode_instruction(module, bytes),
            Self::Mep(backend) => backend.decode_instruction(module, bytes),
            Self::Metag(backend) => backend.decode_instruction(module, bytes),
            Self::Microblaze(backend) => backend.decode_instruction(module, bytes),
            Self::Mn10200(backend) => backend.decode_instruction(module, bytes),
            Self::Mn10300(backend) => backend.decode_instruction(module, bytes),
            Self::Mt(backend) => backend.decode_instruction(module, bytes),
            Self::Hexagon(backend) => backend.decode_instruction(module, bytes),
            Self::Msp430(backend) => backend.decode_instruction(module, bytes),
            Self::M6800(backend) => backend.decode_instruction(module, bytes),
            Self::M6805(backend) => backend.decode_instruction(module, bytes),
            Self::M6809(backend) => backend.decode_instruction(module, bytes),
            Self::M68k(backend) => backend.decode_instruction(module, bytes),
            Self::Ft32(backend) => backend.decode_instruction(module, bytes),
            Self::Lm32(backend) => backend.decode_instruction(module, bytes),
            Self::Mmix(backend) => backend.decode_instruction(module, bytes),
            Self::Moxie(backend) => backend.decode_instruction(module, bytes),
            Self::Pj(backend) => backend.decode_instruction(module, bytes),
            Self::I8085(backend) => backend.decode_instruction(module, bytes),
            Self::Mcs48(backend) => backend.decode_instruction(module, bytes),
            Self::Mcs51(backend) => backend.decode_instruction(module, bytes),
            Self::Mos6502(backend) => backend.decode_instruction(module, bytes),
            Self::Wdc65816(backend) => backend.decode_instruction(module, bytes),
            Self::Pdp11(backend) => backend.decode_instruction(module, bytes),
            Self::Z80(backend) => backend.decode_instruction(module, bytes),
            Self::Xtensa(backend) => backend.decode_instruction(module, bytes),
            Self::SuperH(backend) => backend.decode_instruction(module, bytes),
            Self::Nds32(backend) => backend.decode_instruction(module, bytes),
            Self::Nios2(backend) => backend.decode_instruction(module, bytes),
            Self::Ns32k(backend) => backend.decode_instruction(module, bytes),
            Self::Or1k(backend) => backend.decode_instruction(module, bytes),
            Self::Pru(backend) => backend.decode_instruction(module, bytes),
            Self::Rl78(backend) => backend.decode_instruction(module, bytes),
            Self::Rx(backend) => backend.decode_instruction(module, bytes),
            Self::S12z(backend) => backend.decode_instruction(module, bytes),
            Self::Score(backend) => backend.decode_instruction(module, bytes),
            Self::Spu(backend) => backend.decode_instruction(module, bytes),
            Self::Tic30(backend) => backend.decode_instruction(module, bytes),
            Self::Tic4x(backend) => backend.decode_instruction(module, bytes),
            Self::Tic54x(backend) => backend.decode_instruction(module, bytes),
            Self::Tic6x(backend) => backend.decode_instruction(module, bytes),
            Self::TileGx(backend) => backend.decode_instruction(module, bytes),
            Self::TilePro(backend) => backend.decode_instruction(module, bytes),
            Self::V850(backend) => backend.decode_instruction(module, bytes),
            Self::Vax(backend) => backend.decode_instruction(module, bytes),
            Self::Visium(backend) => backend.decode_instruction(module, bytes),
            Self::Xgate(backend) => backend.decode_instruction(module, bytes),
            Self::Xstormy16(backend) => backend.decode_instruction(module, bytes),
            Self::Z8k(backend) => backend.decode_instruction(module, bytes),
            Self::Other(backend) => backend.decode_instruction(module, bytes),
        }
    }

    fn decode_instruction_at(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
        address: u64,
    ) -> Result<Option<(Instruction, usize)>> {
        match self {
            Self::X86(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Arm(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Aarch64(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Alpha(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Ia64(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Riscv(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::PowerPc(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::PaRisc(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mips(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Sparc(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::SystemZ(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::LoongArch(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Wasm(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Avr(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Bpf(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Csky(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Arc(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Bfin(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Cr16(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Cris(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Crx(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::D10v(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::D30v(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Dlx(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Epiphany(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Fr30(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Frv(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::H8300(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Ip2k(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Iq2000(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Kvx(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::M32c(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::M32r(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::M68hc11(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mcore(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mep(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Metag(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Microblaze(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mn10200(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mn10300(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mt(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Hexagon(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Msp430(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::M6800(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::M6805(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::M6809(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::M68k(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Ft32(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Lm32(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mmix(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Moxie(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Pj(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::I8085(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mcs48(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mcs51(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Mos6502(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Wdc65816(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Pdp11(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Z80(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Xtensa(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::SuperH(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Nds32(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Nios2(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Ns32k(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Or1k(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Pru(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Rl78(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Rx(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::S12z(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Score(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Spu(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Tic30(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Tic4x(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Tic54x(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Tic6x(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::TileGx(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::TilePro(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::V850(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Vax(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Visium(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Xgate(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Xstormy16(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Z8k(backend) => backend.decode_instruction_at(module, bytes, address),
            Self::Other(backend) => backend.decode_instruction_at(module, bytes, address),
        }
    }
}

/// Returns the checked-in [`AnyTargetBackend`] for `family`.
///
/// For any [`IsaFamily`] listed in [`ALL_FAMILIES`], this wraps that family's concrete backend
/// crate. For [`IsaFamily::Other`], it returns an empty [`SeedTargetBackend`] preserving the
/// caller-provided family tag.
#[must_use]
pub const fn backend_for_family(family: IsaFamily) -> AnyTargetBackend {
    match family {
        IsaFamily::X86 => AnyTargetBackend::X86(stratum_asm_x86::backend()),
        IsaFamily::Arm => AnyTargetBackend::Arm(stratum_asm_arm::backend()),
        IsaFamily::Aarch64 => AnyTargetBackend::Aarch64(stratum_asm_aarch64::backend()),
        IsaFamily::Alpha => AnyTargetBackend::Alpha(stratum_asm_alpha::backend()),
        IsaFamily::Ia64 => AnyTargetBackend::Ia64(stratum_asm_ia64::backend()),
        IsaFamily::Riscv => AnyTargetBackend::Riscv(stratum_asm_riscv::backend()),
        IsaFamily::PowerPc => AnyTargetBackend::PowerPc(stratum_asm_powerpc::backend()),
        IsaFamily::PaRisc => AnyTargetBackend::PaRisc(stratum_asm_parisc::backend()),
        IsaFamily::Mips => AnyTargetBackend::Mips(stratum_asm_mips::backend()),
        IsaFamily::Sparc => AnyTargetBackend::Sparc(stratum_asm_sparc::backend()),
        IsaFamily::SystemZ => AnyTargetBackend::SystemZ(stratum_asm_systemz::backend()),
        IsaFamily::LoongArch => AnyTargetBackend::LoongArch(stratum_asm_loongarch::backend()),
        IsaFamily::Wasm => AnyTargetBackend::Wasm(stratum_asm_wasm::backend()),
        IsaFamily::Avr => AnyTargetBackend::Avr(stratum_asm_avr::backend()),
        IsaFamily::Bpf => AnyTargetBackend::Bpf(stratum_asm_bpf::backend()),
        IsaFamily::Csky => AnyTargetBackend::Csky(stratum_asm_csky::backend()),
        IsaFamily::Arc => AnyTargetBackend::Arc(stratum_asm_arc::backend()),
        IsaFamily::Bfin => AnyTargetBackend::Bfin(stratum_asm_bfin::backend()),
        IsaFamily::Cr16 => AnyTargetBackend::Cr16(stratum_asm_cr16::backend()),
        IsaFamily::Cris => AnyTargetBackend::Cris(stratum_asm_cris::backend()),
        IsaFamily::Crx => AnyTargetBackend::Crx(stratum_asm_crx::backend()),
        IsaFamily::D10v => AnyTargetBackend::D10v(stratum_asm_d10v::backend()),
        IsaFamily::D30v => AnyTargetBackend::D30v(stratum_asm_d30v::backend()),
        IsaFamily::Dlx => AnyTargetBackend::Dlx(stratum_asm_dlx::backend()),
        IsaFamily::Epiphany => AnyTargetBackend::Epiphany(stratum_asm_epiphany::backend()),
        IsaFamily::Fr30 => AnyTargetBackend::Fr30(stratum_asm_fr30::backend()),
        IsaFamily::Frv => AnyTargetBackend::Frv(stratum_asm_frv::backend()),
        IsaFamily::H8300 => AnyTargetBackend::H8300(stratum_asm_h8300::backend()),
        IsaFamily::Ip2k => AnyTargetBackend::Ip2k(stratum_asm_ip2k::backend()),
        IsaFamily::Iq2000 => AnyTargetBackend::Iq2000(stratum_asm_iq2000::backend()),
        IsaFamily::Kvx => AnyTargetBackend::Kvx(stratum_asm_kvx::backend()),
        IsaFamily::M32c => AnyTargetBackend::M32c(stratum_asm_m32c::backend()),
        IsaFamily::M32r => AnyTargetBackend::M32r(stratum_asm_m32r::backend()),
        IsaFamily::M68hc11 => AnyTargetBackend::M68hc11(stratum_asm_m68hc11::backend()),
        IsaFamily::Mcore => AnyTargetBackend::Mcore(stratum_asm_mcore::backend()),
        IsaFamily::Mep => AnyTargetBackend::Mep(stratum_asm_mep::backend()),
        IsaFamily::Metag => AnyTargetBackend::Metag(stratum_asm_metag::backend()),
        IsaFamily::Microblaze => AnyTargetBackend::Microblaze(stratum_asm_microblaze::backend()),
        IsaFamily::Mn10200 => AnyTargetBackend::Mn10200(stratum_asm_mn10200::backend()),
        IsaFamily::Mn10300 => AnyTargetBackend::Mn10300(stratum_asm_mn10300::backend()),
        IsaFamily::Mt => AnyTargetBackend::Mt(stratum_asm_mt::backend()),
        IsaFamily::Hexagon => AnyTargetBackend::Hexagon(stratum_asm_hexagon::backend()),
        IsaFamily::Msp430 => AnyTargetBackend::Msp430(stratum_asm_msp430::backend()),
        IsaFamily::M6800 => AnyTargetBackend::M6800(stratum_asm_m6800::backend()),
        IsaFamily::M6805 => AnyTargetBackend::M6805(stratum_asm_m6805::backend()),
        IsaFamily::M6809 => AnyTargetBackend::M6809(stratum_asm_m6809::backend()),
        IsaFamily::M68k => AnyTargetBackend::M68k(stratum_asm_m68k::backend()),
        IsaFamily::Ft32 => AnyTargetBackend::Ft32(stratum_asm_ft32::backend()),
        IsaFamily::Lm32 => AnyTargetBackend::Lm32(stratum_asm_lm32::backend()),
        IsaFamily::Mmix => AnyTargetBackend::Mmix(stratum_asm_mmix::backend()),
        IsaFamily::Moxie => AnyTargetBackend::Moxie(stratum_asm_moxie::backend()),
        IsaFamily::Pj => AnyTargetBackend::Pj(stratum_asm_pj::backend()),
        IsaFamily::I8085 => AnyTargetBackend::I8085(stratum_asm_i8085::backend()),
        IsaFamily::Mcs48 => AnyTargetBackend::Mcs48(stratum_asm_mcs48::backend()),
        IsaFamily::Mcs51 => AnyTargetBackend::Mcs51(stratum_asm_mcs51::backend()),
        IsaFamily::Mos6502 => AnyTargetBackend::Mos6502(stratum_asm_mos6502::backend()),
        IsaFamily::Wdc65816 => AnyTargetBackend::Wdc65816(stratum_asm_wdc65816::backend()),
        IsaFamily::Pdp11 => AnyTargetBackend::Pdp11(stratum_asm_pdp11::backend()),
        IsaFamily::Z80 => AnyTargetBackend::Z80(stratum_asm_z80::backend()),
        IsaFamily::Xtensa => AnyTargetBackend::Xtensa(stratum_asm_xtensa::backend()),
        IsaFamily::SuperH => AnyTargetBackend::SuperH(stratum_asm_superh::backend()),
        IsaFamily::Nds32 => AnyTargetBackend::Nds32(stratum_asm_nds32::backend()),
        IsaFamily::Nios2 => AnyTargetBackend::Nios2(stratum_asm_nios2::backend()),
        IsaFamily::Ns32k => AnyTargetBackend::Ns32k(stratum_asm_ns32k::backend()),
        IsaFamily::Or1k => AnyTargetBackend::Or1k(stratum_asm_or1k::backend()),
        IsaFamily::Pru => AnyTargetBackend::Pru(stratum_asm_pru::backend()),
        IsaFamily::Rl78 => AnyTargetBackend::Rl78(stratum_asm_rl78::backend()),
        IsaFamily::Rx => AnyTargetBackend::Rx(stratum_asm_rx::backend()),
        IsaFamily::S12z => AnyTargetBackend::S12z(stratum_asm_s12z::backend()),
        IsaFamily::Score => AnyTargetBackend::Score(stratum_asm_score::backend()),
        IsaFamily::Spu => AnyTargetBackend::Spu(stratum_asm_spu::backend()),
        IsaFamily::Tic30 => AnyTargetBackend::Tic30(stratum_asm_tic30::backend()),
        IsaFamily::Tic4x => AnyTargetBackend::Tic4x(stratum_asm_tic4x::backend()),
        IsaFamily::Tic54x => AnyTargetBackend::Tic54x(stratum_asm_tic54x::backend()),
        IsaFamily::Tic6x => AnyTargetBackend::Tic6x(stratum_asm_tic6x::backend()),
        IsaFamily::TileGx => AnyTargetBackend::TileGx(stratum_asm_tilegx::backend()),
        IsaFamily::TilePro => AnyTargetBackend::TilePro(stratum_asm_tilepro::backend()),
        IsaFamily::V850 => AnyTargetBackend::V850(stratum_asm_v850::backend()),
        IsaFamily::Vax => AnyTargetBackend::Vax(stratum_asm_vax::backend()),
        IsaFamily::Visium => AnyTargetBackend::Visium(stratum_asm_visium::backend()),
        IsaFamily::Xgate => AnyTargetBackend::Xgate(stratum_asm_xgate::backend()),
        IsaFamily::Xstormy16 => AnyTargetBackend::Xstormy16(stratum_asm_xstormy16::backend()),
        IsaFamily::Z8k => AnyTargetBackend::Z8k(stratum_asm_z8k::backend()),
        family @ IsaFamily::Other(_) => {
            AnyTargetBackend::Other(SeedTargetBackend::new(family, OTHER_METADATA, &[]))
        }
    }
}

/// Returns the static [`FamilyMetadata`] for `family`.
///
/// Returns an empty placeholder record for [`IsaFamily::Other`].
#[must_use]
pub const fn metadata_for_family(family: IsaFamily) -> FamilyMetadata {
    match family {
        IsaFamily::X86 => stratum_asm_x86::METADATA,
        IsaFamily::Arm => stratum_asm_arm::METADATA,
        IsaFamily::Aarch64 => stratum_asm_aarch64::METADATA,
        IsaFamily::Alpha => stratum_asm_alpha::METADATA,
        IsaFamily::Ia64 => stratum_asm_ia64::METADATA,
        IsaFamily::Riscv => stratum_asm_riscv::METADATA,
        IsaFamily::PowerPc => stratum_asm_powerpc::METADATA,
        IsaFamily::PaRisc => stratum_asm_parisc::METADATA,
        IsaFamily::Mips => stratum_asm_mips::METADATA,
        IsaFamily::Sparc => stratum_asm_sparc::METADATA,
        IsaFamily::SystemZ => stratum_asm_systemz::METADATA,
        IsaFamily::LoongArch => stratum_asm_loongarch::METADATA,
        IsaFamily::Wasm => stratum_asm_wasm::METADATA,
        IsaFamily::Avr => stratum_asm_avr::METADATA,
        IsaFamily::Bpf => stratum_asm_bpf::METADATA,
        IsaFamily::Csky => stratum_asm_csky::METADATA,
        IsaFamily::Arc => stratum_asm_arc::METADATA,
        IsaFamily::Bfin => stratum_asm_bfin::METADATA,
        IsaFamily::Cr16 => stratum_asm_cr16::METADATA,
        IsaFamily::Cris => stratum_asm_cris::METADATA,
        IsaFamily::Crx => stratum_asm_crx::METADATA,
        IsaFamily::D10v => stratum_asm_d10v::METADATA,
        IsaFamily::D30v => stratum_asm_d30v::METADATA,
        IsaFamily::Dlx => stratum_asm_dlx::METADATA,
        IsaFamily::Epiphany => stratum_asm_epiphany::METADATA,
        IsaFamily::Fr30 => stratum_asm_fr30::METADATA,
        IsaFamily::Frv => stratum_asm_frv::METADATA,
        IsaFamily::H8300 => stratum_asm_h8300::METADATA,
        IsaFamily::Ip2k => stratum_asm_ip2k::METADATA,
        IsaFamily::Iq2000 => stratum_asm_iq2000::METADATA,
        IsaFamily::Kvx => stratum_asm_kvx::METADATA,
        IsaFamily::M32c => stratum_asm_m32c::METADATA,
        IsaFamily::M32r => stratum_asm_m32r::METADATA,
        IsaFamily::M68hc11 => stratum_asm_m68hc11::METADATA,
        IsaFamily::Mcore => stratum_asm_mcore::METADATA,
        IsaFamily::Mep => stratum_asm_mep::METADATA,
        IsaFamily::Metag => stratum_asm_metag::METADATA,
        IsaFamily::Microblaze => stratum_asm_microblaze::METADATA,
        IsaFamily::Mn10200 => stratum_asm_mn10200::METADATA,
        IsaFamily::Mn10300 => stratum_asm_mn10300::METADATA,
        IsaFamily::Mt => stratum_asm_mt::METADATA,
        IsaFamily::Hexagon => stratum_asm_hexagon::METADATA,
        IsaFamily::Msp430 => stratum_asm_msp430::METADATA,
        IsaFamily::M6800 => stratum_asm_m6800::METADATA,
        IsaFamily::M6805 => stratum_asm_m6805::METADATA,
        IsaFamily::M6809 => stratum_asm_m6809::METADATA,
        IsaFamily::M68k => stratum_asm_m68k::METADATA,
        IsaFamily::Ft32 => stratum_asm_ft32::METADATA,
        IsaFamily::Lm32 => stratum_asm_lm32::METADATA,
        IsaFamily::Mmix => stratum_asm_mmix::METADATA,
        IsaFamily::Moxie => stratum_asm_moxie::METADATA,
        IsaFamily::Pj => stratum_asm_pj::METADATA,
        IsaFamily::I8085 => stratum_asm_i8085::METADATA,
        IsaFamily::Mcs48 => stratum_asm_mcs48::METADATA,
        IsaFamily::Mcs51 => stratum_asm_mcs51::METADATA,
        IsaFamily::Mos6502 => stratum_asm_mos6502::METADATA,
        IsaFamily::Wdc65816 => stratum_asm_wdc65816::METADATA,
        IsaFamily::Pdp11 => stratum_asm_pdp11::METADATA,
        IsaFamily::Z80 => stratum_asm_z80::METADATA,
        IsaFamily::Xtensa => stratum_asm_xtensa::METADATA,
        IsaFamily::SuperH => stratum_asm_superh::METADATA,
        IsaFamily::Nds32 => stratum_asm_nds32::METADATA,
        IsaFamily::Nios2 => stratum_asm_nios2::METADATA,
        IsaFamily::Ns32k => stratum_asm_ns32k::METADATA,
        IsaFamily::Or1k => stratum_asm_or1k::METADATA,
        IsaFamily::Pru => stratum_asm_pru::METADATA,
        IsaFamily::Rl78 => stratum_asm_rl78::METADATA,
        IsaFamily::Rx => stratum_asm_rx::METADATA,
        IsaFamily::S12z => stratum_asm_s12z::METADATA,
        IsaFamily::Score => stratum_asm_score::METADATA,
        IsaFamily::Spu => stratum_asm_spu::METADATA,
        IsaFamily::Tic30 => stratum_asm_tic30::METADATA,
        IsaFamily::Tic4x => stratum_asm_tic4x::METADATA,
        IsaFamily::Tic54x => stratum_asm_tic54x::METADATA,
        IsaFamily::Tic6x => stratum_asm_tic6x::METADATA,
        IsaFamily::TileGx => stratum_asm_tilegx::METADATA,
        IsaFamily::TilePro => stratum_asm_tilepro::METADATA,
        IsaFamily::V850 => stratum_asm_v850::METADATA,
        IsaFamily::Vax => stratum_asm_vax::METADATA,
        IsaFamily::Visium => stratum_asm_visium::METADATA,
        IsaFamily::Xgate => stratum_asm_xgate::METADATA,
        IsaFamily::Xstormy16 => stratum_asm_xstormy16::METADATA,
        IsaFamily::Z8k => stratum_asm_z8k::METADATA,
        IsaFamily::Other(_) => OTHER_METADATA,
    }
}

/// Returns the static [`FamilyMetadata`] records for every modeled ISA family, in
/// [`ALL_FAMILIES`] order.
#[must_use]
pub const fn all_family_metadata() -> &'static [FamilyMetadata] {
    ALL_METADATA
}

const ALL_METADATA: &[FamilyMetadata] = &[
    stratum_asm_x86::METADATA,
    stratum_asm_arm::METADATA,
    stratum_asm_aarch64::METADATA,
    stratum_asm_alpha::METADATA,
    stratum_asm_ia64::METADATA,
    stratum_asm_riscv::METADATA,
    stratum_asm_powerpc::METADATA,
    stratum_asm_parisc::METADATA,
    stratum_asm_mips::METADATA,
    stratum_asm_sparc::METADATA,
    stratum_asm_systemz::METADATA,
    stratum_asm_loongarch::METADATA,
    stratum_asm_wasm::METADATA,
    stratum_asm_avr::METADATA,
    stratum_asm_bpf::METADATA,
    stratum_asm_csky::METADATA,
    stratum_asm_arc::METADATA,
    stratum_asm_bfin::METADATA,
    stratum_asm_cr16::METADATA,
    stratum_asm_cris::METADATA,
    stratum_asm_crx::METADATA,
    stratum_asm_d10v::METADATA,
    stratum_asm_d30v::METADATA,
    stratum_asm_dlx::METADATA,
    stratum_asm_epiphany::METADATA,
    stratum_asm_fr30::METADATA,
    stratum_asm_frv::METADATA,
    stratum_asm_h8300::METADATA,
    stratum_asm_ip2k::METADATA,
    stratum_asm_iq2000::METADATA,
    stratum_asm_kvx::METADATA,
    stratum_asm_m32c::METADATA,
    stratum_asm_m32r::METADATA,
    stratum_asm_m68hc11::METADATA,
    stratum_asm_mcore::METADATA,
    stratum_asm_mep::METADATA,
    stratum_asm_metag::METADATA,
    stratum_asm_microblaze::METADATA,
    stratum_asm_mn10200::METADATA,
    stratum_asm_mn10300::METADATA,
    stratum_asm_mt::METADATA,
    stratum_asm_hexagon::METADATA,
    stratum_asm_msp430::METADATA,
    stratum_asm_m6800::METADATA,
    stratum_asm_m6805::METADATA,
    stratum_asm_m6809::METADATA,
    stratum_asm_m68k::METADATA,
    stratum_asm_ft32::METADATA,
    stratum_asm_lm32::METADATA,
    stratum_asm_mmix::METADATA,
    stratum_asm_moxie::METADATA,
    stratum_asm_pj::METADATA,
    stratum_asm_i8085::METADATA,
    stratum_asm_mcs48::METADATA,
    stratum_asm_mcs51::METADATA,
    stratum_asm_mos6502::METADATA,
    stratum_asm_wdc65816::METADATA,
    stratum_asm_pdp11::METADATA,
    stratum_asm_z80::METADATA,
    stratum_asm_xtensa::METADATA,
    stratum_asm_superh::METADATA,
    stratum_asm_nds32::METADATA,
    stratum_asm_nios2::METADATA,
    stratum_asm_ns32k::METADATA,
    stratum_asm_or1k::METADATA,
    stratum_asm_pru::METADATA,
    stratum_asm_rl78::METADATA,
    stratum_asm_rx::METADATA,
    stratum_asm_s12z::METADATA,
    stratum_asm_score::METADATA,
    stratum_asm_spu::METADATA,
    stratum_asm_tic30::METADATA,
    stratum_asm_tic4x::METADATA,
    stratum_asm_tic54x::METADATA,
    stratum_asm_tic6x::METADATA,
    stratum_asm_tilegx::METADATA,
    stratum_asm_tilepro::METADATA,
    stratum_asm_v850::METADATA,
    stratum_asm_vax::METADATA,
    stratum_asm_visium::METADATA,
    stratum_asm_xgate::METADATA,
    stratum_asm_xstormy16::METADATA,
    stratum_asm_z8k::METADATA,
];

#[cfg(test)]
mod tests {
    use super::{
        ALL_FAMILIES, AnyTargetBackend, FamilyMetadata, all_family_metadata, backend_for_family,
        metadata_for_family,
    };
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, Operand, Register, TargetBackend,
    };
    use stratum_oir::TargetSpec;

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(error) => panic!("{error}"),
            }
        };
    }

    macro_rules! some {
        ($option:expr) => {
            match $option {
                Some(value) => value,
                None => std::process::abort(),
            }
        };
    }

    fn module_for_family(family: IsaFamily) -> AsmModule {
        AsmModule::new(AsmTarget {
            family,
            mode: None,
            features: alloc::vec::Vec::new(),
            spec: None,
        })
    }

    #[test]
    fn every_registry_family_has_a_backend_object() {
        for family in ALL_FAMILIES {
            let family = *family;
            assert_eq!(backend_for_family(family).family(), family);
        }
        assert_eq!(
            backend_for_family(IsaFamily::Other(7)).family(),
            IsaFamily::Other(7)
        );
    }

    #[test]
    fn every_registry_family_has_metadata() {
        assert_eq!(all_family_metadata().len(), ALL_FAMILIES.len());
        for (index, family) in ALL_FAMILIES.iter().enumerate() {
            let metadata = backend_for_family(*family).metadata();
            assert_eq!(metadata.family, *family);
            assert_eq!(Some(&metadata), all_family_metadata().get(index));
            assert_ne!(metadata.aliases, [""; 0]);
            assert_ne!(metadata.provenance, super::EMPTY_PROVENANCE);
            assert_eq!(metadata_for_family(*family), metadata);
        }
        assert_eq!(
            metadata_for_family(IsaFamily::Other(7)).family,
            IsaFamily::Other(0)
        );
    }

    #[test]
    fn aggregate_queries_execute_through_runtime_function_pointers() {
        let backend = core::hint::black_box(backend_for_family(IsaFamily::X86));
        let family =
            core::hint::black_box(AnyTargetBackend::family as fn(AnyTargetBackend) -> IsaFamily);
        let instruction_count = core::hint::black_box(
            AnyTargetBackend::instruction_count as fn(AnyTargetBackend) -> usize,
        );
        let metadata = core::hint::black_box(
            AnyTargetBackend::metadata as fn(AnyTargetBackend) -> FamilyMetadata,
        );
        let all_metadata =
            core::hint::black_box(all_family_metadata as fn() -> &'static [FamilyMetadata]);

        assert_eq!(family(backend), IsaFamily::X86);
        assert_eq!(
            instruction_count(backend),
            metadata(backend).instruction_forms
        );
        assert_eq!(all_metadata().len(), ALL_FAMILIES.len());
    }

    #[test]
    fn aggregate_backend_dispatch_reaches_every_variant() {
        for family in ALL_FAMILIES.iter().copied().chain([IsaFamily::Other(7)]) {
            let backend = backend_for_family(family);
            assert_eq!(backend.family(), family);
            assert_eq!(
                backend.metadata().family,
                metadata_for_family(family).family
            );
            assert_eq!(
                backend.instruction_count(),
                backend.metadata().instruction_forms
            );

            let mut module = module_for_family(family);
            let unknown = must!(module.intern("__stratum_unknown_instruction__"));
            let instruction = Instruction::new(0, unknown);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "smoke test verifies unknown instructions and empty slices do not panic"
            )]
            {
                let _ = backend.encode_instruction(&module, &instruction);
                let _ = backend.decode_instruction(&mut module, &[]);
                let _ = backend.encode_instruction_at(&module, &instruction, 7);
                let _ = backend.decode_instruction_at(&mut module, &[], 7);
            }
        }

        let constructor: fn() -> stratum_asm_mips::Backend = stratum_asm_mips::backend;
        let mips = core::hint::black_box(constructor)();
        assert_eq!(mips.family(), IsaFamily::Mips);
    }

    #[test]
    fn x86_nop_encodes_and_decodes() {
        let backend = backend_for_family(IsaFamily::X86);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let nop = must!(module.intern("nop"));
        let bytes = must!(backend.encode_instruction(&module, &Instruction::new(1, nop)));
        assert_eq!(bytes, [0x90]);

        let (decoded, len) = some!(must!(
            backend.decode_instruction(&mut module, &[0x90, 0xcc])
        ));
        assert_eq!(len, 1);
        assert_eq!(must!(module.resolve(decoded.mnemonic)), "nop");
    }

    #[test]
    fn seed_only_isa_crates_encode_and_decode_smoke_forms() {
        for (family, mnemonic, bytes) in [
            (IsaFamily::X86, "ret", &[0xc3][..]),
            (IsaFamily::Aarch64, "nop", &[0x1f, 0x20, 0x03, 0xd5][..]),
            (IsaFamily::Aarch64, "ret", &[0xc0, 0x03, 0x5f, 0xd6][..]),
            (IsaFamily::Alpha, "nop", &[0x1f, 0x04, 0xff, 0x47][..]),
            (IsaFamily::Alpha, "ret", &[0x01, 0x80, 0xfa, 0x6b][..]),
            (IsaFamily::Ia64, "bundle", &[0; 16][..]),
            (IsaFamily::PowerPc, "nop", &[0x00, 0x00, 0x00, 0x60][..]),
            (IsaFamily::PaRisc, "nop", &[0x08, 0x00, 0x02, 0x40][..]),
            (IsaFamily::Mips, "nop", &[0x00, 0x00, 0x00, 0x00][..]),
            (IsaFamily::Mips, "sync", &[0x0f, 0x00, 0x00, 0x00][..]),
            (IsaFamily::Sparc, "nop", &[0x01, 0x00, 0x00, 0x00][..]),
            (IsaFamily::SystemZ, "nop", &[0x47, 0x00, 0x00, 0x00][..]),
            (IsaFamily::LoongArch, "nop", &[0x00, 0x00, 0x40, 0x03][..]),
            (IsaFamily::Wasm, "nop", &[0x01][..]),
            (IsaFamily::Avr, "nop", &[0x00, 0x00][..]),
            (
                IsaFamily::Bpf,
                "exit",
                &[0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00][..],
            ),
            (IsaFamily::Csky, "bkpt", &[0x00, 0x00][..]),
            (IsaFamily::Arc, "nop", &[0x4a, 0x26, 0x00, 0x70][..]),
            (IsaFamily::Bfin, "nop", &[0x00, 0x00][..]),
            (IsaFamily::Cr16, "nop", &[0x00, 0x2c][..]),
            (IsaFamily::Cris, "nop", &[0xb0, 0x05][..]),
            (IsaFamily::Dlx, "rfe", &[0x40, 0x00, 0x00, 0x00][..]),
            (IsaFamily::H8300, "nop", &[0x00, 0x00][..]),
            (IsaFamily::M32c, "nop", &[0xde][..]),
            (IsaFamily::M32r, "nop", &[0x70, 0x00][..]),
            (IsaFamily::M68hc11, "nop", &[0x01][..]),
            (IsaFamily::Hexagon, "nop", &[0x00, 0xc0, 0x00, 0x7f][..]),
            (IsaFamily::M6800, "nop", &[0x01][..]),
            (IsaFamily::M6805, "nop", &[0x9d][..]),
            (IsaFamily::M6809, "nop", &[0x12][..]),
            (IsaFamily::M68k, "nop", &[0x4e, 0x71][..]),
            (IsaFamily::Lm32, "break", &[0xac, 0x00, 0x00, 0x02][..]),
            (IsaFamily::Moxie, "nop", &[0x0f, 0x00][..]),
            (IsaFamily::Pj, "nop", &[0x00][..]),
            (IsaFamily::I8085, "nop", &[0x00][..]),
            (IsaFamily::Mcs48, "nop", &[0x00][..]),
            (IsaFamily::Mcs51, "nop", &[0x00][..]),
            (IsaFamily::Mos6502, "nop", &[0xea][..]),
            (IsaFamily::Wdc65816, "nop", &[0xea][..]),
            (IsaFamily::Pdp11, "nop", &[0xa0, 0x00][..]),
            (IsaFamily::Z80, "nop", &[0x00][..]),
            (IsaFamily::Xtensa, "nop", &[0xf0, 0x20, 0x00][..]),
            (IsaFamily::SuperH, "nop", &[0x09, 0x00][..]),
        ] {
            let backend = backend_for_family(family);
            let mut module = module_for_family(family);
            let mnemonic_symbol = must!(module.intern(mnemonic));
            let encoded =
                must!(backend.encode_instruction(&module, &Instruction::new(0, mnemonic_symbol)));
            assert_eq!(encoded, bytes);

            let decoded = must!(backend.decode_instruction(&mut module, bytes));
            let (decoded, len) = some!(decoded);
            assert_eq!(len, bytes.len());
            assert_eq!(must!(module.resolve(decoded.mnemonic)), mnemonic);
        }
    }

    #[test]
    fn cleanroom_and_extended_families_round_trip_structured_nops() {
        for (family, mnemonic) in [
            (IsaFamily::Crx, "nop"),
            (IsaFamily::D10v, "nop"),
            (IsaFamily::D30v, "nop"),
            (IsaFamily::Epiphany, "nop"),
            (IsaFamily::Fr30, "nop"),
            (IsaFamily::Frv, "fnop"),
            (IsaFamily::Ft32, "nop"),
            (IsaFamily::Ip2k, "nop"),
            (IsaFamily::Iq2000, "nop"),
            (IsaFamily::Mcore, "nop"),
            (IsaFamily::Mep, "nop"),
            (IsaFamily::Metag, "nop"),
            (IsaFamily::Mn10200, "nop"),
            (IsaFamily::Mn10300, "nop"),
            (IsaFamily::Mt, "nop"),
            (IsaFamily::Nds32, "nop"),
            (IsaFamily::Nios2, "nop"),
            (IsaFamily::Ns32k, "nop"),
            (IsaFamily::Or1k, "l.nop"),
            (IsaFamily::Pru, "nop"),
            (IsaFamily::Rl78, "nop"),
            (IsaFamily::Rx, "nop"),
            (IsaFamily::S12z, "nop"),
            (IsaFamily::Score, "nop"),
            (IsaFamily::Spu, "nop"),
            (IsaFamily::Tic30, "nop"),
            (IsaFamily::Tic4x, "nop"),
            (IsaFamily::Tic54x, "nop"),
            (IsaFamily::Tic6x, "nop"),
            (IsaFamily::TileGx, "nop"),
            (IsaFamily::TilePro, "nop"),
            (IsaFamily::V850, "nop"),
            (IsaFamily::Vax, "nop"),
            (IsaFamily::Visium, "nop"),
            (IsaFamily::Xgate, "nop"),
            (IsaFamily::Xstormy16, "nop"),
            (IsaFamily::Z8k, "nop"),
        ] {
            let backend = backend_for_family(family);
            assert!(backend.instruction_count() > 1, "{family:?}");
            assert_eq!(
                backend.instruction_count(),
                backend.metadata().instruction_forms,
                "{family:?}"
            );
            let mut module = module_for_family(family);
            let sym = must!(module.intern(mnemonic));
            let bytes = must!(backend.encode_instruction(&module, &Instruction::new(0, sym)));
            assert_ne!(bytes, [], "{family:?}");
            let (mut decoded, consumed) =
                some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(consumed, bytes.len(), "{family:?}");
            assert_eq!(
                must!(module.resolve(decoded.mnemonic)),
                mnemonic,
                "{family:?}"
            );
            decoded.encoding = None;
            assert_eq!(
                must!(backend.encode_instruction(&module, &decoded)),
                bytes,
                "{family:?}"
            );
            assert!(must!(backend.decode_instruction(&mut module, &[])).is_none());
        }
    }

    #[test]
    fn microblaze_structured_form_dispatches_through_the_aggregate_backend() {
        let backend = backend_for_family(IsaFamily::Microblaze);
        let mut module = AsmModule::from_target_spec(TargetSpec::microblaze());
        let class = must!(module.intern("general"));
        let mut register = |index: u16| {
            let name = must!(module.intern(&std::format!("r{index}")));
            Operand::Register(Register {
                name,
                class: Some(class),
                index: Some(index),
            })
        };
        let operands = std::vec![register(31), register(17), register(3)];
        let mnemonic = must!(module.intern("add"));
        let mut instruction = Instruction::new(1, mnemonic);
        instruction.operands = operands;
        let bytes = must!(backend.encode_instruction(&module, &instruction));
        assert_eq!(bytes, [0x03, 0xf1, 0x18, 0x00]);

        let (decoded, used) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
        assert_eq!(used, 4);
        assert_eq!(decoded.operands, instruction.operands);
    }

    #[test]
    fn picojava_address_aware_switches_dispatch_through_the_aggregate_backend() {
        let backend = backend_for_family(IsaFamily::Pj);
        let mut module = AsmModule::from_target_spec(TargetSpec::pj());
        let mnemonic = must!(module.intern("tableswitch"));
        let mut instruction = Instruction::new(0xaa, mnemonic);
        instruction.operands = std::vec![
            Operand::Immediate(Expr::Integer(0)),
            Operand::Immediate(Expr::Integer(0)),
            Operand::Immediate(Expr::Integer(0)),
            Operand::Immediate(Expr::Integer(0)),
        ];

        for (address, expected_len) in (0_u64..4).zip([20_usize, 19, 18, 17]) {
            let bytes = must!(backend.encode_instruction_at(&module, &instruction, address));
            assert_eq!(bytes.len(), expected_len);
            let (mut decoded, used) = some!(must!(backend.decode_instruction_at(
                &mut module,
                &bytes,
                address,
            )));
            assert_eq!(used, expected_len);
            decoded.encoding = None;
            assert_eq!(decoded, instruction);
        }
    }

    #[test]
    fn empty_isa_crates_decode_none() {
        let family = IsaFamily::Msp430;
        let backend = backend_for_family(family);
        let mut module = module_for_family(family);
        assert!(must!(backend.decode_instruction(&mut module, &[0])).is_none());
    }

    #[test]
    fn operand_forms_are_checked_before_encoding() {
        let backend = backend_for_family(IsaFamily::X86);
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let nop = must!(module.intern("nop"));
        let mut instruction = Instruction::new(1, nop);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn riscv_raw_forms_cover_all_opcode_slots() {
        let backend = backend_for_family(IsaFamily::Riscv);
        let mut module = AsmModule::from_target_spec(TargetSpec::riscv64());
        for major in 0_u8..32 {
            // bits[4:2] == 0b111 select RISC-V length-extension encodings
            // (48-/64-/>=80-bit), not 32-bit opcode slots, so skip them here.
            if major & 0b111 == 0b111 {
                continue;
            }
            let opcode = (major << 2) | 0b11;
            let bytes = [opcode, 0, 0, 0];
            let (_instruction, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 4);
        }
        for halfword in [0x0000_u16, 0x0001, 0x0002, 0xfffc, 0xfffd, 0xfffe] {
            let bytes = halfword.to_le_bytes();
            let (_instruction, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 2);
        }

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands
            .push(Operand::Immediate(Expr::Integer(0x0000_000b)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0x0b, 0x00, 0x00, 0x00]
        );

        let compressed = must!(module.intern("c.insn"));
        let mut raw = Instruction::new(0, compressed);
        raw.operands.push(Operand::Immediate(Expr::Integer(0x0001)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0x01, 0x00]
        );
    }

    #[test]
    fn ia64_raw_bundles_cover_all_128_bit_slots() {
        let backend = backend_for_family(IsaFamily::Ia64);
        let mut module = AsmModule::from_target_spec(TargetSpec::ia64());
        for bytes in [
            [0_u8; 16],
            [0xff; 16],
            [
                0x1f, 0x00, 0x80, 0xff, 0x01, 0x02, 0x03, 0x04, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5,
                0x96, 0x87,
            ],
        ] {
            let (instruction, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 16);
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }

        let bundle = must!(module.intern("bundle"));
        let mut raw = Instruction::new(0, bundle);
        raw.operands = (0_u8..16)
            .map(|byte| Operand::Immediate(Expr::Integer(i128::from(byte))))
            .collect();
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
        );
    }

    #[test]
    fn loongarch64_raw_forms_cover_all_32_bit_words() {
        let backend = backend_for_family(IsaFamily::LoongArch);
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        for word in [0_u32, 0x0340_0000, 0x0010_98a4, 0xffff_ffff] {
            let bytes = word.to_le_bytes();
            let (_instruction, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 4);
        }

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands
            .push(Operand::Immediate(Expr::Integer(0xffff_ffff)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn csky_raw_forms_cover_16_and_32_bit_slots() {
        let backend = backend_for_family(IsaFamily::Csky);
        let mut module = AsmModule::from_target_spec(TargetSpec::csky());
        for halfword in [0x0001_u16, 0x6c03, 0xbfff] {
            let bytes = halfword.to_le_bytes();
            let (_instruction, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 2);
        }
        for bytes in [[0x00, 0xc0, 0x20, 0x04], [0xff, 0xff, 0xff, 0xff]] {
            let (_instruction, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 4);
        }

        let insn16 = must!(module.intern("insn16"));
        let mut raw = Instruction::new(0, insn16);
        raw.operands.push(Operand::Immediate(Expr::Integer(0x0001)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0x01, 0x00]
        );

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands
            .push(Operand::Immediate(Expr::Integer(0xc000_0420)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0x00, 0xc0, 0x20, 0x04]
        );
    }

    #[test]
    fn sparc64_raw_forms_cover_all_32_bit_words() {
        let backend = backend_for_family(IsaFamily::Sparc);
        let mut module = AsmModule::from_target_spec(TargetSpec::sparc64());
        for word in [0_u32, 0x0100_0000, 0x8600_4002, 0xffff_ffff] {
            let bytes = word.to_be_bytes();
            let (_instruction, len) = some!(must!(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 4);
        }

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands
            .push(Operand::Immediate(Expr::Integer(0xffff_ffff)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0xff, 0xff, 0xff, 0xff]
        );
    }

    #[test]
    fn wasm_raw_and_variable_length_forms_round_trip() {
        let backend = backend_for_family(IsaFamily::Wasm);
        let mut module = AsmModule::from_target_spec(TargetSpec::wasm64());
        for bytes in [
            &[0x01][..],
            &[0x41, 0x2a][..],
            &[0x28, 0x02, 0x10][..],
            &[0xfc, 0x0a, 0x00, 0x01][..],
            &[0xff][..],
        ] {
            let (instruction, len) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands.push(Operand::Immediate(Expr::Integer(0xff)));
        assert_eq!(must!(backend.encode_instruction(&module, &raw)), [0xff]);
    }

    #[test]
    fn avr_raw_and_wide_forms_round_trip() {
        let backend = backend_for_family(IsaFamily::Avr);
        let mut module = AsmModule::from_target_spec(TargetSpec::avr());
        for bytes in [
            &[0x00, 0x00][..],
            &[0x0a, 0xe2][..],
            &[0x80, 0x91, 0x34, 0x12][..],
            &[0xff, 0xff][..],
        ] {
            let (instruction, len) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands.push(Operand::Immediate(Expr::Integer(0xffff)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0xff, 0xff]
        );
    }

    #[test]
    fn m68k_raw_and_variable_length_forms_round_trip() {
        let backend = backend_for_family(IsaFamily::M68k);
        let mut module = AsmModule::from_target_spec(TargetSpec::m68k());
        for bytes in [
            &[0x4e, 0x71][..],
            &[0x70, 0x2a][..],
            &[0x20, 0x3c, 0x12, 0x34, 0x56, 0x78][..],
            &[0xff, 0xff][..],
        ] {
            let (instruction, len) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }

        let insn = must!(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands.push(Operand::Immediate(Expr::Integer(0xffff)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0xff, 0xff]
        );
    }

    #[test]
    fn xtensa_raw_and_fixed_forms_round_trip() {
        let backend = backend_for_family(IsaFamily::Xtensa);
        let mut module = AsmModule::from_target_spec(TargetSpec::xtensa());
        for bytes in [
            &[0xf0, 0x20, 0x00][..],
            &[0x80, 0x00, 0x00][..],
            &[0x0d, 0xf0][..],
            &[0x3d, 0xf0][..],
            &[0x56, 0x34, 0x12][..],
            &[0x9d, 0xaa][..],
        ] {
            let (instruction, len) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }

        let insn = must!(module.intern("insn24"));
        let mut raw = Instruction::new(0, insn);
        raw.operands
            .push(Operand::Immediate(Expr::Integer(0x12_3456)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &raw)),
            [0x56, 0x34, 0x12]
        );
    }
}
