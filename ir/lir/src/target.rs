//! Target ABI profiles, physical register files, and calling-convention roles covering all 83
//! ISA families in `targets/isa-support.toml`.

use crate::alloc_prelude::*;
use crate::inst::{IntWidth, LirType, MemSize};
use crate::target_profiles::{TARGET_PROFILES, TargetProfile};
use core::fmt;
use stratum_asm::IsaFamily;
use stratum_mir::{DataLayout, Endian};
use stratum_oir::{BinaryFormat, RelocKind, TargetSpec};

/// Physical register bank classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RegClass {
    /// General-purpose integer / pointer register bank.
    Gpr,
    /// Scalar floating-point register bank.
    Fpr,
}

impl RegClass {
    /// Returns the canonical textual spelling (`"gpr"` or `"fpr"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Gpr => "gpr",
            Self::Fpr => "fpr",
        }
    }

    /// Parses a register class from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "gpr" => Some(Self::Gpr),
            "fpr" => Some(Self::Fpr),
            _ => None,
        }
    }
}

impl fmt::Display for RegClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Target-indexed physical register handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysReg {
    /// Register bank (`Gpr` or `Fpr`).
    pub class: RegClass,
    /// Architectural register index within `class`.
    pub index: u8,
}

impl PhysReg {
    /// Constructs a general-purpose physical register.
    #[must_use]
    pub const fn gpr(index: u8) -> Self {
        Self {
            class: RegClass::Gpr,
            index,
        }
    }

    /// Constructs a floating-point physical register.
    #[must_use]
    pub const fn fpr(index: u8) -> Self {
        Self {
            class: RegClass::Fpr,
            index,
        }
    }
}

/// Semantic / ABI role attached to a virtual register before physical register allocation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RegRole {
    /// Ordinary allocatable register with no fixed ABI constraint.
    #[default]
    General,
    /// Incoming or outgoing calling-convention argument slot index.
    Arg(u8),
    /// Calling-convention return value slot index.
    Ret(u8),
    /// Value constrained to a specific physical register.
    Fixed(PhysReg),
}

/// Calling-convention location for a function parameter or return value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AbiLocation {
    /// Passed or returned in a specific physical register.
    Reg(PhysReg),
    /// Passed on the stack at a non-negative byte offset from the caller's outgoing SP
    /// (or incoming caller frame base for the callee).
    Stack(i32),
}

impl AbiLocation {
    /// Returns the physical register if this location is [`AbiLocation::Reg`].
    pub(crate) const fn reg_opt(self) -> Option<PhysReg> {
        match self {
            Self::Reg(r) => Some(r),
            Self::Stack(_) => None,
        }
    }

    /// Returns the stack byte offset if this location is [`AbiLocation::Stack`].
    pub(crate) const fn stack_opt(self) -> Option<i32> {
        match self {
            Self::Stack(off) => Some(off),
            Self::Reg(_) => None,
        }
    }
}

/// Supported target ABI profiles for LIR lowering, register allocation, and code generation
/// covering all 83 ISA families tracked in `targets/isa-support.toml`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum LirTarget {
    /// 64-bit x86-64 System V ELF ABI (`x86_64-linux-gnu`).
    #[default]
    X86_64SysV = 0,
    /// 64-bit x86-64 Microsoft x64 ABI (`x86_64-windows-msvc`).
    X86_64Win64 = 1,
    /// 64-bit x86-64 Apple Darwin Mach-O ABI (`x86_64-apple-darwin`).
    X86_64Darwin = 2,
    /// 64-bit AArch64 AAPCS64 Linux ELF ABI (`aarch64-linux-gnu`).
    Aarch64Linux = 3,
    /// 64-bit AArch64 Apple Darwin Mach-O ABI (`aarch64-apple-darwin`).
    Aarch64Darwin = 4,
    /// 64-bit AArch64 Windows PE ABI (`aarch64-windows-msvc`).
    Aarch64Windows = 5,
    /// 64-bit big-endian AArch64 Linux ELF ABI (`aarch64_be-linux-gnu`).
    Aarch64BeLinux = 6,
    /// 64-bit RISC-V LP64D Linux ELF ABI (`riscv64-linux-gnu`).
    Riscv64Linux = 7,
    /// 32-bit RISC-V ILP32D Linux ELF ABI (`riscv32-linux-gnu`).
    Riscv32Linux = 8,
    /// 32-bit x86 System V ELF ABI (`i686-linux-gnu`).
    X86Linux = 9,
    /// 32-bit x86 Windows PE ABI (`i686-windows-msvc`).
    X86Windows = 10,
    /// 32-bit x86 Apple Darwin Mach-O ABI (`i686-apple-darwin`).
    X86Darwin = 11,
    /// 32-bit ARM EABI Linux ELF (`arm-linux-gnueabi`).
    ArmLinux = 12,
    /// 32-bit big-endian ARM EABI Linux ELF (`armeb-linux-gnueabi`).
    ArmBeLinux = 13,
    /// 32-bit WebAssembly (`wasm32-unknown-unknown`).
    Wasm32 = 14,
    /// 64-bit WebAssembly (`wasm64-unknown-unknown`).
    Wasm64 = 15,
    /// 32-bit big-endian MIPS Linux ELF (`mips-linux-gnu`).
    MipsLinux = 16,
    /// 32-bit little-endian MIPS Linux ELF (`mipsel-linux-gnu`).
    MipselLinux = 17,
    /// 64-bit big-endian MIPS Linux ELF (`mips64-linux-gnu`).
    Mips64Linux = 18,
    /// 64-bit little-endian MIPS Linux ELF (`mips64el-linux-gnu`).
    Mips64elLinux = 19,
    /// 32-bit big-endian PowerPC Linux ELF (`powerpc-linux-gnu`).
    PowerPcLinux = 20,
    /// 64-bit big-endian PowerPC Linux ELF (`powerpc64-linux-gnu`).
    PowerPc64Linux = 21,
    /// 64-bit little-endian PowerPC Linux ELF (`powerpc64le-linux-gnu`).
    PowerPc64leLinux = 22,
    /// 64-bit LoongArch Linux ELF (`loongarch64-linux-gnu`).
    LoongArch64Linux = 23,
    /// 32-bit LoongArch Linux ELF (`loongarch32-linux-gnu`).
    LoongArch32Linux = 24,
    /// 32-bit SPARC Linux ELF (`sparc-linux-gnu`).
    SparcLinux = 25,
    /// 64-bit SPARC V9 Linux ELF (`sparc64-linux-gnu`).
    Sparc64Linux = 26,
    /// 64-bit IBM Z / SystemZ Linux ELF (`s390x-linux-gnu`).
    S390xLinux = 27,
    /// 64-bit DEC Alpha Linux ELF (`alpha-linux-gnu`).
    AlphaLinux = 28,
    /// 32-bit PA-RISC Linux ELF (`parisc-linux-gnu`).
    PaRiscLinux = 29,
    /// 64-bit PA-RISC 2.0 Linux ELF (`parisc64-linux-gnu`).
    PaRisc64Linux = 30,
    /// 32-bit Motorola 68000 Linux ELF (`m68k-linux-gnu`).
    M68kLinux = 31,
    /// 32-bit SuperH SH-4 Linux ELF (`sh4-linux-gnu`).
    SuperHLinux = 32,
    /// 64-bit little-endian eBPF (`bpfel-unknown-none`).
    BpfEl = 33,
    /// 64-bit big-endian eBPF (`bpfeb-unknown-none`).
    BpfEb = 34,
    /// 32-bit big-endian DLX (`dlx-unknown-elf`).
    DlxElf = 35,
    /// 32-bit big-endian LatticeMico32 (`lm32-unknown-elf`).
    Lm32Elf = 36,
    /// 32-bit big-endian Moxie (`moxie-unknown-elf`).
    MoxieElf = 37,
    /// 16-bit TI MSP430 (`msp430-unknown-elf`).
    Msp430Elf = 38,
    /// 16-bit Atmel AVR (`avr-unknown-elf`).
    AvrElf = 39,
    /// 16-bit DEC PDP-11 (`pdp11-unknown-elf`).
    Pdp11Elf = 40,
    /// 16-bit Zilog Z80 (`z80-unknown-elf`).
    Z80Elf = 41,
    /// 16-bit Intel 8085 (`i8085-unknown-elf`).
    I8085Elf = 42,
    /// 16-bit MOS 6502 (`mos6502-unknown-elf`).
    Mos6502Elf = 43,
    /// 16/24-bit WDC 65C816 (`wdc65816-unknown-elf`).
    Wdc65816Elf = 44,
    /// 16-bit Motorola 6800 (`m6800-unknown-elf`).
    M6800Elf = 45,
    /// 16-bit Motorola 6805 (`m6805-unknown-elf`).
    M6805Elf = 46,
    /// 16-bit Motorola 6809 (`m6809-unknown-elf`).
    M6809Elf = 47,
    /// 16-bit Intel MCS-51 / 8051 (`mcs51-unknown-elf`).
    Mcs51Elf = 48,
    /// 8-bit Intel MCS-48 / 8048 (`mcs48-unknown-elf`).
    Mcs48Elf = 49,
    /// 32-bit Synopsys ARC (`arc-unknown-elf`).
    ArcElf = 50,
    /// 32-bit Analog Devices Blackfin (`bfin-unknown-elf`).
    BfinElf = 51,
    /// 32-bit CompactRISC CR16 (`cr16-unknown-elf`).
    Cr16Elf = 52,
    /// 32-bit Axis CRIS (`cris-unknown-elf`).
    CrisElf = 53,
    /// 32-bit CompactRISC CRX (`crx-unknown-elf`).
    CrxElf = 54,
    /// 32-bit C-SKY (`csky-unknown-elf`).
    CskyElf = 55,
    /// 32-bit Mitsubishi D10V (`d10v-unknown-elf`).
    D10vElf = 56,
    /// 32-bit Mitsubishi D30V (`d30v-unknown-elf`).
    D30vElf = 57,
    /// 32-bit Adapteva Epiphany (`epiphany-unknown-elf`).
    EpiphanyElf = 58,
    /// 32-bit Fujitsu FR30 (`fr30-unknown-elf`).
    Fr30Elf = 59,
    /// 32-bit Fujitsu FR-V (`frv-unknown-elf`).
    FrvElf = 60,
    /// 32-bit FTDI FT32 (`ft32-unknown-elf`).
    Ft32Elf = 61,
    /// 16-bit Renesas H8/300 (`h8300-unknown-elf`).
    H8300Elf = 62,
    /// 32-bit Qualcomm Hexagon (`hexagon-linux-gnu`).
    HexagonLinux = 63,
    /// 64-bit Intel IA-64 / Itanium (`ia64-linux-gnu`).
    Ia64Linux = 64,
    /// 16-bit Ubicom IP2K (`ip2k-unknown-elf`).
    Ip2kElf = 65,
    /// 32-bit Vitesse IQ2000 (`iq2000-unknown-elf`).
    Iq2000Elf = 66,
    /// 64-bit Kalray KVX (`kvx-unknown-elf`).
    Kvx64Elf = 67,
    /// 32-bit Renesas M32C (`m32c-unknown-elf`).
    M32cElf = 68,
    /// 32-bit Renesas M32R (`m32r-unknown-elf`).
    M32rElf = 69,
    /// 16-bit Motorola 68HC11 (`m68hc11-unknown-elf`).
    M68hc11Elf = 70,
    /// 32-bit Motorola M-CORE (`mcore-unknown-elf`).
    McoreElf = 71,
    /// 32-bit Toshiba MeP (`mep-unknown-elf`).
    MepElf = 72,
    /// 32-bit Imagination MetaG (`metag-linux-gnu`).
    MetagLinux = 73,
    /// 32-bit Xilinx MicroBlaze (`microblaze-unknown-elf`).
    MicroblazeElf = 74,
    /// 64-bit Knuth MMIX (`mmix-unknown-elf`).
    MmixElf = 75,
    /// 32-bit Matsushita MN10200 (`mn10200-unknown-elf`).
    Mn10200Elf = 76,
    /// 32-bit Matsushita MN10300 (`mn10300-unknown-elf`).
    Mn10300Elf = 77,
    /// 32-bit Morpho MT (`mt-unknown-elf`).
    MtElf = 78,
    /// 32-bit Andes NDS32 (`nds32-unknown-elf`).
    Nds32Elf = 79,
    /// 32-bit Altera Nios II (`nios2-unknown-elf`).
    Nios2Elf = 80,
    /// 32-bit National Semiconductor NS32K (`ns32k-unknown-elf`).
    Ns32kElf = 81,
    /// 32-bit OpenRISC 1000 (`or1k-unknown-elf`).
    Or1kElf = 82,
    /// 32-bit picoJava (`pj-unknown-elf`).
    PjElf = 83,
    /// 32-bit TI PRU (`pru-unknown-elf`).
    PruElf = 84,
    /// 16-bit Renesas RL78 (`rl78-unknown-elf`).
    Rl78Elf = 85,
    /// 32-bit Renesas RX (`rx-unknown-elf`).
    RxElf = 86,
    /// 32-bit Freescale S12Z (`s12z-unknown-elf`).
    S12zElf = 87,
    /// 32-bit Sunplus S+core (`score-unknown-elf`).
    ScoreElf = 88,
    /// 32-bit Cell SPU (`spu-unknown-elf`).
    SpuElf = 89,
    /// 32-bit TI `TMS320C30` (`tic30-unknown-elf`).
    Tic30Elf = 90,
    /// 32-bit TI `TMS320C4x` (`tic4x-unknown-elf`).
    Tic4xElf = 91,
    /// 16-bit TI `TMS320C54x` (`tic54x-unknown-elf`).
    Tic54xElf = 92,
    /// 32-bit TI `TMS320C6x` (`tic6x-unknown-elf`).
    Tic6xElf = 93,
    /// 64-bit Tilera TILE-Gx (`tilegx-linux-gnu`).
    TileGxLinux = 94,
    /// 32-bit Tilera TILEPro (`tilepro-unknown-elf`).
    TileProElf = 95,
    /// 32-bit NEC/Renesas V850 (`v850-unknown-elf`).
    V850Elf = 96,
    /// 32-bit DEC VAX (`vax-unknown-elf`).
    VaxElf = 97,
    /// 32-bit Visium (`visium-unknown-elf`).
    VisiumElf = 98,
    /// 16-bit Freescale XGATE (`xgate-unknown-elf`).
    XgateElf = 99,
    /// 16-bit Sanyo Xstormy16 (`xstormy16-unknown-elf`).
    Xstormy16Elf = 100,
    /// 32-bit Cadence Xtensa (`xtensa-unknown-elf`).
    XtensaElf = 101,
    /// 16-bit Zilog Z8000 (`z8k-unknown-elf`).
    Z8kElf = 102,
}

impl LirTarget {
    /// All 103 supported target profiles covering all 83 ISA families in deterministic order.
    pub const ALL: &'static [Self] = &[
        Self::X86_64SysV,
        Self::X86_64Win64,
        Self::X86_64Darwin,
        Self::Aarch64Linux,
        Self::Aarch64Darwin,
        Self::Aarch64Windows,
        Self::Aarch64BeLinux,
        Self::Riscv64Linux,
        Self::Riscv32Linux,
        Self::X86Linux,
        Self::X86Windows,
        Self::X86Darwin,
        Self::ArmLinux,
        Self::ArmBeLinux,
        Self::Wasm32,
        Self::Wasm64,
        Self::MipsLinux,
        Self::MipselLinux,
        Self::Mips64Linux,
        Self::Mips64elLinux,
        Self::PowerPcLinux,
        Self::PowerPc64Linux,
        Self::PowerPc64leLinux,
        Self::LoongArch64Linux,
        Self::LoongArch32Linux,
        Self::SparcLinux,
        Self::Sparc64Linux,
        Self::S390xLinux,
        Self::AlphaLinux,
        Self::PaRiscLinux,
        Self::PaRisc64Linux,
        Self::M68kLinux,
        Self::SuperHLinux,
        Self::BpfEl,
        Self::BpfEb,
        Self::DlxElf,
        Self::Lm32Elf,
        Self::MoxieElf,
        Self::Msp430Elf,
        Self::AvrElf,
        Self::Pdp11Elf,
        Self::Z80Elf,
        Self::I8085Elf,
        Self::Mos6502Elf,
        Self::Wdc65816Elf,
        Self::M6800Elf,
        Self::M6805Elf,
        Self::M6809Elf,
        Self::Mcs51Elf,
        Self::Mcs48Elf,
        Self::ArcElf,
        Self::BfinElf,
        Self::Cr16Elf,
        Self::CrisElf,
        Self::CrxElf,
        Self::CskyElf,
        Self::D10vElf,
        Self::D30vElf,
        Self::EpiphanyElf,
        Self::Fr30Elf,
        Self::FrvElf,
        Self::Ft32Elf,
        Self::H8300Elf,
        Self::HexagonLinux,
        Self::Ia64Linux,
        Self::Ip2kElf,
        Self::Iq2000Elf,
        Self::Kvx64Elf,
        Self::M32cElf,
        Self::M32rElf,
        Self::M68hc11Elf,
        Self::McoreElf,
        Self::MepElf,
        Self::MetagLinux,
        Self::MicroblazeElf,
        Self::MmixElf,
        Self::Mn10200Elf,
        Self::Mn10300Elf,
        Self::MtElf,
        Self::Nds32Elf,
        Self::Nios2Elf,
        Self::Ns32kElf,
        Self::Or1kElf,
        Self::PjElf,
        Self::PruElf,
        Self::Rl78Elf,
        Self::RxElf,
        Self::S12zElf,
        Self::ScoreElf,
        Self::SpuElf,
        Self::Tic30Elf,
        Self::Tic4xElf,
        Self::Tic54xElf,
        Self::Tic6xElf,
        Self::TileGxLinux,
        Self::TileProElf,
        Self::V850Elf,
        Self::VaxElf,
        Self::VisiumElf,
        Self::XgateElf,
        Self::Xstormy16Elf,
        Self::XtensaElf,
        Self::Z8kElf,
    ];

    #[expect(
        clippy::indexing_slicing,
        reason = "LirTarget is #[repr(u8)] with contiguous discriminants 0..TARGET_PROFILES.len()"
    )]
    pub(crate) const fn profile(self) -> &'static TargetProfile {
        &TARGET_PROFILES[self as usize]
    }

    /// Canonical target triple name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.profile().name
    }

    /// Parses a target triple or common short alias.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        for p in TARGET_PROFILES {
            if p.name == name || p.aliases.contains(&name) {
                return Some(p.target);
            }
        }
        None
    }

    /// Returns the ISA family corresponding to this target in `stratum_asm`.
    #[must_use]
    pub const fn isa_family(self) -> IsaFamily {
        self.profile().isa_family
    }

    /// Returns the MIR [`DataLayout`] committed by this target.
    #[must_use]
    pub const fn data_layout(self) -> DataLayout {
        self.profile().data_layout
    }

    /// Returns `true` if this target stores multi-byte values in big-endian byte order.
    #[must_use]
    pub const fn is_big_endian(self) -> bool {
        matches!(self.data_layout().endian, Endian::Big)
    }

    /// Pointer storage size in bytes (`1`, `2`, `4`, or `8`).
    #[must_use]
    pub const fn ptr_bytes(self) -> u8 {
        self.data_layout().pointer_bytes
    }

    /// Memory access size corresponding to a native pointer on this target.
    #[must_use]
    pub const fn ptr_mem_size(self) -> MemSize {
        match self.ptr_bytes() {
            1 => MemSize::B1,
            2 => MemSize::B2,
            4 => MemSize::B4,
            _ => MemSize::B8,
        }
    }

    /// Integer register width corresponding to a native pointer on this target.
    #[must_use]
    pub const fn ptr_int_width(self) -> IntWidth {
        match self.ptr_bytes() {
            1 => IntWidth::I8,
            2 => IntWidth::I16,
            4 => IntWidth::I32,
            _ => IntWidth::I64,
        }
    }

    /// Returns the corresponding OIR [`TargetSpec`].
    #[must_use]
    pub const fn oir_target(self) -> TargetSpec {
        self.profile().oir_target
    }

    /// Returns the default object container [`BinaryFormat`] for this target.
    #[must_use]
    pub const fn default_format(self) -> BinaryFormat {
        self.profile().default_format
    }

    /// Returns the absolute pointer relocation kind accepted by ELF for this target.
    pub(crate) const fn abs_reloc_kind(self) -> RelocKind {
        self.profile().abs_reloc_kind
    }

    /// Required stack pointer alignment in bytes at call boundaries.
    #[must_use]
    pub const fn stack_align(self) -> u32 {
        self.profile().stack_align
    }

    /// Caller-allocated shadow home space required before calls (32 bytes on Win64, 0 elsewhere).
    #[must_use]
    pub const fn call_shadow_bytes(self) -> u32 {
        self.profile().call_shadow_bytes
    }

    /// Whether Win64 unified positional argument register numbering applies.
    #[must_use]
    pub const fn positional_arg_regs(self) -> bool {
        self.profile().positional_arg_regs
    }

    /// Leading symbol name prefix used on Mach-O / Win32 targets (`"_"`, empty elsewhere).
    #[must_use]
    pub const fn symbol_prefix(self) -> &'static str {
        self.profile().symbol_prefix
    }

    /// General-purpose integer/pointer argument registers in ABI order.
    #[must_use]
    pub const fn gpr_arg_regs(self) -> &'static [PhysReg] {
        self.profile().gpr_arg_regs
    }

    /// Floating-point argument registers in ABI order.
    #[must_use]
    pub const fn fpr_arg_regs(self) -> &'static [PhysReg] {
        self.profile().fpr_arg_regs
    }

    /// General-purpose return value registers in ABI order.
    #[must_use]
    pub const fn gpr_ret_regs(self) -> &'static [PhysReg] {
        self.profile().gpr_ret_regs
    }

    /// Floating-point return value registers in ABI order.
    #[must_use]
    pub const fn fpr_ret_regs(self) -> &'static [PhysReg] {
        self.profile().fpr_ret_regs
    }

    /// Allocatable general-purpose registers (caller-saved first, then callee-saved).
    #[must_use]
    pub const fn allocatable_gprs(self) -> &'static [PhysReg] {
        self.profile().allocatable_gprs
    }

    /// Allocatable floating-point registers (caller-saved first, then callee-saved).
    #[must_use]
    pub const fn allocatable_fprs(self) -> &'static [PhysReg] {
        self.profile().allocatable_fprs
    }

    /// Callee-saved registers that must be preserved across function calls if written.
    #[must_use]
    pub const fn callee_saved_regs(self) -> &'static [PhysReg] {
        self.profile().callee_saved_regs
    }

    /// Returns `true` if `reg` is callee-saved under this ABI.
    #[must_use]
    pub fn is_callee_saved(self, reg: PhysReg) -> bool {
        self.callee_saved_regs().contains(&reg)
    }

    /// Returns the caller-saved registers clobbered by any standard call instruction.
    #[must_use]
    pub fn caller_saved_clobbers(self) -> Vec<PhysReg> {
        let mut out = Vec::new();
        for &r in self.allocatable_gprs() {
            if !self.is_callee_saved(r) {
                out.push(r);
            }
        }
        for &r in self.allocatable_fprs() {
            if !self.is_callee_saved(r) {
                out.push(r);
            }
        }
        out
    }

    /// Reserved pair of caller-saved scratch registers for the requested bank.
    #[must_use]
    pub const fn scratch_regs(self, class: RegClass) -> [PhysReg; 2] {
        match class {
            RegClass::Gpr => self.profile().scratch_gprs,
            RegClass::Fpr => self.profile().scratch_fprs,
        }
    }

    /// Frame-pointer physical register for this target.
    #[must_use]
    pub const fn frame_ptr_reg(self) -> PhysReg {
        self.profile().frame_ptr_reg
    }

    /// Stack-pointer physical register for this target.
    #[must_use]
    pub const fn stack_ptr_reg(self) -> PhysReg {
        self.profile().stack_ptr_reg
    }

    /// Returns `true` if `reg` is a valid architectural register index for this target.
    #[must_use]
    pub const fn is_valid_phys_reg(self, reg: PhysReg) -> bool {
        let p = self.profile();
        match reg.class {
            RegClass::Gpr => (reg.index as usize) < p.gpr_names.len(),
            RegClass::Fpr => (reg.index as usize) < p.fpr_names.len(),
        }
    }

    /// Returns the canonical target register name (e.g. `"rax"`, `"x0"`, `"a0"`, `"xmm0"`).
    #[must_use]
    pub fn reg_name(self, reg: PhysReg) -> Option<&'static str> {
        let idx = reg.index as usize;
        let p = self.profile();
        match reg.class {
            RegClass::Gpr => p.gpr_names.get(idx).copied(),
            RegClass::Fpr => p.fpr_names.get(idx).copied(),
        }
    }

    /// Parses a physical register by canonical target name.
    #[must_use]
    pub fn parse_reg_name(self, name: &str) -> Option<PhysReg> {
        let p = self.profile();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "target register name tables contain at most 32 entries"
        )]
        if let Some(pos) = p.gpr_names.iter().position(|&n| n == name) {
            return Some(PhysReg::gpr(pos as u8));
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "target register name tables contain at most 32 entries"
        )]
        if let Some(pos) = p.fpr_names.iter().position(|&n| n == name) {
            return Some(PhysReg::fpr(pos as u8));
        }
        None
    }

    /// Returns `(slot_size, slot_align)` in bytes for a stack-passed scalar argument of type `ty`.
    #[must_use]
    pub const fn stack_arg_layout(self, ty: LirType) -> (i32, i32) {
        let word = self.ptr_bytes() as i32;
        let raw_sz = ty.mem_size_for(self).bytes() as i32;
        let sz = if raw_sz > word { raw_sz } else { word };
        // On 32-bit non-x86 ABIs (AAPCS, RV32, MIPS, PowerPC, etc.), 64-bit stack arguments
        // are 8-byte aligned; on i386 (cdecl/SysV/Win32), 64-bit stack arguments are 4-byte aligned.
        let align = if word == 4 && raw_sz == 8 && !matches!(self.isa_family(), IsaFamily::X86) {
            8
        } else {
            word
        };
        (sz, align)
    }

    /// Assigns ABI [`AbiLocation`]s for a sequence of typed scalar arguments, respecting target
    /// stack-argument slot stride and alignment.
    #[must_use]
    pub fn assign_typed_arg_locations(self, arg_types: &[LirType]) -> Vec<AbiLocation> {
        let gpr_regs = self.gpr_arg_regs();
        let fpr_regs = self.fpr_arg_regs();
        let mut out = Vec::with_capacity(arg_types.len());
        let mut gpr_idx = 0_usize;
        let mut fpr_idx = 0_usize;
        let mut stack_off = i32::try_from(self.call_shadow_bytes()).unwrap_or(0);
        for (pos, &ty) in arg_types.iter().enumerate() {
            let class = ty.reg_class();
            let reg_opt = if self.positional_arg_regs() {
                match class {
                    RegClass::Gpr => gpr_regs.get(pos).copied(),
                    RegClass::Fpr => fpr_regs.get(pos).copied(),
                }
            } else {
                match class {
                    RegClass::Gpr => {
                        let r = gpr_regs.get(gpr_idx).copied();
                        if r.is_some() {
                            gpr_idx += 1;
                        }
                        r
                    }
                    RegClass::Fpr => {
                        let r = fpr_regs.get(fpr_idx).copied();
                        if r.is_some() {
                            fpr_idx += 1;
                        }
                        r
                    }
                }
            };
            let loc = if let Some(reg) = reg_opt {
                AbiLocation::Reg(reg)
            } else {
                let (sz, align) = self.stack_arg_layout(ty);
                let mask = align - 1;
                stack_off = stack_off.saturating_add(mask) & !mask;
                let off = stack_off;
                stack_off = stack_off.saturating_add(sz);
                AbiLocation::Stack(off)
            };
            out.push(loc);
        }
        out
    }

    /// Assigns ABI [`AbiLocation`]s for a sequence of scalar argument register classes using
    /// target word-sized GPR slots and 64-bit FPR slots.
    #[must_use]
    pub fn assign_arg_locations(self, arg_classes: &[RegClass]) -> Vec<AbiLocation> {
        let types: Vec<LirType> = arg_classes
            .iter()
            .map(|&class| match class {
                RegClass::Gpr => LirType::Ptr,
                RegClass::Fpr => LirType::F64,
            })
            .collect();
        self.assign_typed_arg_locations(&types)
    }

    /// Assigns ABI [`AbiLocation`] for a single scalar return class.
    #[must_use]
    pub fn assign_ret_location(self, class: RegClass) -> AbiLocation {
        let reg = match class {
            RegClass::Gpr => self.gpr_ret_regs().first().copied(),
            RegClass::Fpr => self.fpr_ret_regs().first().copied(),
        };
        AbiLocation::Reg(reg.unwrap_or(PhysReg::gpr(0)))
    }
}

impl fmt::Display for LirTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}
