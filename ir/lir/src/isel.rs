//! Per-ISA instruction selection and machine-code emission covering all 83 ISA families.
//!
//! Each ISA family lives in its own module under `isel/` matching `be/asm/<isa>`:
//! dedicated selectors (`aarch64`, `arm`, `riscv`, `wasm`, and `x86/{x86_32,x86_64}`),
//! hardware emitters built on [`common::generic`] (9 major RISC/CISC ISAs and all 16 native
//! Rust emulator ISAs), and 53 catalog ISA modules backed by [`common::catalog`].

mod common;
pub(crate) use common::word::checked_abs_branch_addr;

mod aarch64;
mod alpha;
mod arc;
mod arm;
mod avr;
mod bfin;
mod bpf;
mod cr16;
mod cris;
mod crx;
mod csky;
mod d10v;
mod d30v;
mod dlx;
mod epiphany;
mod fr30;
mod frv;
mod ft32;
mod h8300;
mod hexagon;
mod i8085;
mod ia64;
mod ip2k;
mod iq2000;
mod kvx;
mod lm32;
mod loongarch;
mod m32c;
mod m32r;
mod m6800;
mod m6805;
mod m6809;
mod m68hc11;
mod m68k;
mod mcore;
mod mcs48;
mod mcs51;
mod mep;
mod metag;
mod microblaze;
mod mips;
mod mmix;
mod mn10200;
mod mn10300;
mod mos6502;
mod moxie;
mod msp430;
mod mt;
mod nds32;
mod nios2;
mod ns32k;
mod or1k;
mod parisc;
mod pdp11;
mod pj;
mod powerpc;
mod pru;
mod riscv;
mod rl78;
mod rx;
mod s12z;
mod score;
mod sparc;
mod spu;
mod superh;
mod systemz;
mod tic30;
mod tic4x;
mod tic54x;
mod tic6x;
mod tilegx;
mod tilepro;
mod v850;
mod vax;
mod visium;
pub(crate) mod wasm;
mod wdc65816;
mod x86;
mod xgate;
mod xstormy16;
mod xtensa;
mod z80;
mod z8k;

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::model::{LirFuncId, LirModule};
use crate::target::LirTarget;

/// Dispatches framed function `fid` to its ISA-specific instruction selector.
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive dispatch across all 103 targets and 83 per-ISA modules"
)]
pub(crate) fn emit_function(
    module: &LirModule,
    fid: LirFuncId,
    base_addr: u64,
) -> Result<EmittedFunc> {
    let func = module.func(fid);
    match module.target() {
        LirTarget::X86_64SysV
        | LirTarget::X86_64Win64
        | LirTarget::X86_64Darwin
        | LirTarget::X86Linux
        | LirTarget::X86Windows
        | LirTarget::X86Darwin => x86::emit_function(module, func),
        LirTarget::Aarch64Linux
        | LirTarget::Aarch64Darwin
        | LirTarget::Aarch64Windows
        | LirTarget::Aarch64BeLinux => aarch64::emit_function(module, func),
        LirTarget::ArmLinux | LirTarget::ArmBeLinux => arm::emit_function(module, func),
        LirTarget::Riscv64Linux | LirTarget::Riscv32Linux => riscv::emit_function(module, func),
        LirTarget::Wasm32 | LirTarget::Wasm64 => wasm::emit_function(module, func),
        LirTarget::MipsLinux
        | LirTarget::MipselLinux
        | LirTarget::Mips64Linux
        | LirTarget::Mips64elLinux => mips::emit_function(module, func),
        LirTarget::PowerPcLinux | LirTarget::PowerPc64Linux | LirTarget::PowerPc64leLinux => {
            powerpc::emit_function(module, func)
        }
        LirTarget::LoongArch64Linux | LirTarget::LoongArch32Linux => {
            loongarch::emit_function(module, func)
        }
        LirTarget::SparcLinux | LirTarget::Sparc64Linux => sparc::emit_function(module, func),
        LirTarget::S390xLinux => systemz::emit_function(module, func),
        LirTarget::AlphaLinux => alpha::emit_function(module, func),
        LirTarget::PaRiscLinux | LirTarget::PaRisc64Linux => parisc::emit_function(module, func),
        LirTarget::M68kLinux => m68k::emit_function(module, func),
        LirTarget::SuperHLinux => superh::emit_function(module, func),
        LirTarget::BpfEl | LirTarget::BpfEb => bpf::emit_function(module, func),
        LirTarget::DlxElf => dlx::emit_function(module, func),
        LirTarget::Lm32Elf => lm32::emit_function(module, func),
        LirTarget::MoxieElf => moxie::emit_function(module, func, base_addr),
        LirTarget::Msp430Elf => msp430::emit_function(module, func, base_addr),
        LirTarget::AvrElf => avr::emit_function(module, func, base_addr),
        LirTarget::Pdp11Elf => pdp11::emit_function(module, func, base_addr),
        LirTarget::Z80Elf => z80::emit_function(module, func, base_addr),
        LirTarget::I8085Elf => i8085::emit_function(module, func, base_addr),
        LirTarget::Mos6502Elf => mos6502::emit_function(module, func, base_addr),
        LirTarget::Wdc65816Elf => wdc65816::emit_function(module, func, base_addr),
        LirTarget::M6800Elf => m6800::emit_function(module, func, base_addr),
        LirTarget::M6805Elf => m6805::emit_function(module, func, base_addr),
        LirTarget::M6809Elf => m6809::emit_function(module, func, base_addr),
        LirTarget::Mcs51Elf => mcs51::emit_function(module, func, base_addr),
        LirTarget::Mcs48Elf => mcs48::emit_function(module, func, base_addr),
        LirTarget::ArcElf => arc::emit_function(module, func),
        LirTarget::BfinElf => bfin::emit_function(module, func),
        LirTarget::Cr16Elf => cr16::emit_function(module, func),
        LirTarget::CrisElf => cris::emit_function(module, func),
        LirTarget::CrxElf => crx::emit_function(module, func),
        LirTarget::CskyElf => csky::emit_function(module, func),
        LirTarget::D10vElf => d10v::emit_function(module, func),
        LirTarget::D30vElf => d30v::emit_function(module, func),
        LirTarget::EpiphanyElf => epiphany::emit_function(module, func),
        LirTarget::Fr30Elf => fr30::emit_function(module, func),
        LirTarget::FrvElf => frv::emit_function(module, func),
        LirTarget::Ft32Elf => ft32::emit_function(module, func),
        LirTarget::H8300Elf => h8300::emit_function(module, func),
        LirTarget::HexagonLinux => hexagon::emit_function(module, func),
        LirTarget::Ia64Linux => ia64::emit_function(module, func),
        LirTarget::Ip2kElf => ip2k::emit_function(module, func),
        LirTarget::Iq2000Elf => iq2000::emit_function(module, func),
        LirTarget::Kvx64Elf => kvx::emit_function(module, func),
        LirTarget::M32cElf => m32c::emit_function(module, func),
        LirTarget::M32rElf => m32r::emit_function(module, func),
        LirTarget::M68hc11Elf => m68hc11::emit_function(module, func),
        LirTarget::McoreElf => mcore::emit_function(module, func),
        LirTarget::MepElf => mep::emit_function(module, func),
        LirTarget::MetagLinux => metag::emit_function(module, func),
        LirTarget::MicroblazeElf => microblaze::emit_function(module, func),
        LirTarget::MmixElf => mmix::emit_function(module, func),
        LirTarget::Mn10200Elf => mn10200::emit_function(module, func),
        LirTarget::Mn10300Elf => mn10300::emit_function(module, func),
        LirTarget::MtElf => mt::emit_function(module, func),
        LirTarget::Nds32Elf => nds32::emit_function(module, func),
        LirTarget::Nios2Elf => nios2::emit_function(module, func),
        LirTarget::Ns32kElf => ns32k::emit_function(module, func),
        LirTarget::Or1kElf => or1k::emit_function(module, func),
        LirTarget::PjElf => pj::emit_function(module, func),
        LirTarget::PruElf => pru::emit_function(module, func),
        LirTarget::Rl78Elf => rl78::emit_function(module, func),
        LirTarget::RxElf => rx::emit_function(module, func),
        LirTarget::S12zElf => s12z::emit_function(module, func),
        LirTarget::ScoreElf => score::emit_function(module, func),
        LirTarget::SpuElf => spu::emit_function(module, func),
        LirTarget::Tic30Elf => tic30::emit_function(module, func),
        LirTarget::Tic4xElf => tic4x::emit_function(module, func),
        LirTarget::Tic54xElf => tic54x::emit_function(module, func),
        LirTarget::Tic6xElf => tic6x::emit_function(module, func),
        LirTarget::TileGxLinux => tilegx::emit_function(module, func),
        LirTarget::TileProElf => tilepro::emit_function(module, func),
        LirTarget::V850Elf => v850::emit_function(module, func),
        LirTarget::VaxElf => vax::emit_function(module, func),
        LirTarget::VisiumElf => visium::emit_function(module, func),
        LirTarget::XgateElf => xgate::emit_function(module, func),
        LirTarget::Xstormy16Elf => xstormy16::emit_function(module, func),
        LirTarget::XtensaElf => xtensa::emit_function(module, func),
        LirTarget::Z8kElf => z8k::emit_function(module, func),
    }
}
