//! Target ABI mappings from assembler register spellings to DWARF register numbers.

use stratum_asm::{AsmTarget, IsaFamily};
use stratum_oir::Architecture;

#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive architecture dispatch table maps every ELF ISA in one place"
)]
pub(crate) fn resolve_cfi_register(target: &AsmTarget, spelling: &str) -> Option<u32> {
    let name = spelling
        .strip_prefix('%')
        .or_else(|| spelling.strip_prefix('$'))
        .unwrap_or(spelling);
    match target.spec.map(|spec| spec.arch) {
        Some(Architecture::X86) => x86(name),
        Some(Architecture::X86_64) => x86_64(name),
        Some(Architecture::Arm) => arm(name),
        Some(Architecture::Aarch64) => aarch64(name),
        Some(Architecture::Riscv32 | Architecture::Riscv64) => riscv(name),
        Some(Architecture::PowerPc | Architecture::PowerPc64) => powerpc(name),
        Some(Architecture::Mips) => mips(name, false),
        Some(Architecture::Mips64) => mips(name, true),
        Some(Architecture::S390x) => systemz(name),
        Some(Architecture::Sparc | Architecture::Sparc64) => sparc(name),
        Some(Architecture::LoongArch32 | Architecture::LoongArch64) => loongarch(name),
        Some(Architecture::Alpha) => alpha(name),
        Some(Architecture::PaRisc | Architecture::PaRisc64) => parisc(name),
        Some(Architecture::Ia64) => ia64(name),
        Some(Architecture::M68k) => m68k(name),
        Some(Architecture::SuperH) => superh(name),
        Some(Architecture::Xtensa) => xtensa(name),
        Some(Architecture::Microblaze) => microblaze(name),
        Some(Architecture::Csky) => csky(name),
        Some(Architecture::Bpf) => bpf(name),
        Some(Architecture::Arc) => arc(name),
        Some(Architecture::Bfin) => bfin(name),
        Some(Architecture::Cr16) => cr16(name),
        Some(Architecture::Cris) => cris(name),
        Some(Architecture::Kvx) => kvx(name),
        Some(Architecture::Avr) => avr(name),
        Some(Architecture::Msp430) => msp430(name),
        Some(Architecture::Or1k) => or1k(name),
        Some(Architecture::Nios2) => nios2(name),
        Some(Architecture::Nds32) => nds32(name),
        Some(Architecture::V850) => v850(name),
        Some(Architecture::Rx) => rx(name),
        Some(Architecture::Rl78) => rl78(name),
        Some(Architecture::Pru) => pru(name),
        Some(Architecture::Lm32) => lm32(name),
        Some(Architecture::Moxie) => moxie(name),
        Some(Architecture::Ft32) => ft32(name),
        Some(Architecture::TileGx | Architecture::TilePro) => tile(name),
        Some(Architecture::H8300) => h8300(name),
        Some(Architecture::M32r) => m32r(name),
        Some(Architecture::M32c) => m32c(name),
        Some(Architecture::M68hc11) => m68hc11(name),
        Some(Architecture::Fr30) => fr30(name),
        Some(Architecture::Frv) => frv(name),
        Some(Architecture::Mcore) => mcore(name),
        Some(Architecture::Mn10300) => mn10300(name),
        Some(Architecture::Mep) => mep(name),
        Some(Architecture::Metag) => metag(name),
        Some(Architecture::Spu) => spu(name),
        Some(Architecture::Tic6x) => tic6x(name),
        Some(Architecture::Visium) => visium(name),
        Some(Architecture::Xstormy16) => xstormy16(name),
        Some(Architecture::Vax) => vax(name),
        Some(Architecture::Crx) => crx(name),
        Some(Architecture::D10v) => d10v(name),
        Some(Architecture::D30v) => d30v(name),
        Some(Architecture::Dlx) => dlx(name),
        Some(Architecture::Epiphany) => epiphany(name),
        Some(Architecture::Ip2k) => ip2k(name),
        Some(Architecture::Iq2000) => iq2000(name),
        Some(Architecture::Mn10200) => mn10200(name),
        Some(Architecture::Mt) => mt(name),
        Some(Architecture::Pj) => pj(name),
        Some(Architecture::S12z) => s12z(name),
        Some(Architecture::Score) => score(name),
        Some(Architecture::Xgate) => xgate(name),
        Some(Architecture::Hexagon) => hexagon(name),
        Some(Architecture::Z80) => z80(name),
        Some(Architecture::Mmix) => mmix(name),
        Some(Architecture::Ns32k) => ns32k(name),
        Some(_) => None,
        None => match target.family {
            IsaFamily::X86 => x86_64(name),
            IsaFamily::Arm => arm(name),
            IsaFamily::Aarch64 => aarch64(name),
            IsaFamily::Riscv => riscv(name),
            IsaFamily::PowerPc => powerpc(name),
            IsaFamily::Mips => mips(name, true),
            IsaFamily::SystemZ => systemz(name),
            IsaFamily::Sparc => sparc(name),
            IsaFamily::LoongArch => loongarch(name),
            IsaFamily::Alpha => alpha(name),
            IsaFamily::PaRisc => parisc(name),
            IsaFamily::Ia64 => ia64(name),
            IsaFamily::M68k => m68k(name),
            IsaFamily::SuperH => superh(name),
            IsaFamily::Xtensa => xtensa(name),
            IsaFamily::Microblaze => microblaze(name),
            IsaFamily::Csky => csky(name),
            IsaFamily::Bpf => bpf(name),
            IsaFamily::Arc => arc(name),
            IsaFamily::Bfin => bfin(name),
            IsaFamily::Cr16 => cr16(name),
            IsaFamily::Cris => cris(name),
            IsaFamily::Kvx => kvx(name),
            IsaFamily::Avr => avr(name),
            IsaFamily::Msp430 => msp430(name),
            IsaFamily::Or1k => or1k(name),
            IsaFamily::Nios2 => nios2(name),
            IsaFamily::Nds32 => nds32(name),
            IsaFamily::V850 => v850(name),
            IsaFamily::Rx => rx(name),
            IsaFamily::Rl78 => rl78(name),
            IsaFamily::Pru => pru(name),
            IsaFamily::Lm32 => lm32(name),
            IsaFamily::Moxie => moxie(name),
            IsaFamily::Ft32 => ft32(name),
            IsaFamily::TileGx | IsaFamily::TilePro => tile(name),
            IsaFamily::H8300 => h8300(name),
            IsaFamily::M32r => m32r(name),
            IsaFamily::M32c => m32c(name),
            IsaFamily::M68hc11 => m68hc11(name),
            IsaFamily::Fr30 => fr30(name),
            IsaFamily::Frv => frv(name),
            IsaFamily::Mcore => mcore(name),
            IsaFamily::Mn10300 => mn10300(name),
            IsaFamily::Mep => mep(name),
            IsaFamily::Metag => metag(name),
            IsaFamily::Spu => spu(name),
            IsaFamily::Tic6x => tic6x(name),
            IsaFamily::Visium => visium(name),
            IsaFamily::Xstormy16 => xstormy16(name),
            IsaFamily::Vax => vax(name),
            IsaFamily::Crx => crx(name),
            IsaFamily::D10v => d10v(name),
            IsaFamily::D30v => d30v(name),
            IsaFamily::Dlx => dlx(name),
            IsaFamily::Epiphany => epiphany(name),
            IsaFamily::Ip2k => ip2k(name),
            IsaFamily::Iq2000 => iq2000(name),
            IsaFamily::Mn10200 => mn10200(name),
            IsaFamily::Mt => mt(name),
            IsaFamily::Pj => pj(name),
            IsaFamily::S12z => s12z(name),
            IsaFamily::Score => score(name),
            IsaFamily::Xgate => xgate(name),
            IsaFamily::Hexagon => hexagon(name),
            IsaFamily::Z80 => z80(name),
            IsaFamily::Mmix => mmix(name),
            IsaFamily::Ns32k => ns32k(name),
            _ => None,
        },
    }
}

fn numbered(name: &str, prefix: &str, maximum: u32, base: u32) -> Option<u32> {
    let number = name.strip_prefix(prefix)?.parse::<u32>().ok()?;
    (number <= maximum).then(|| base + number)
}

fn x86_64(name: &str) -> Option<u32> {
    match name {
        "rax" | "eax" => Some(0),
        "rdx" | "edx" => Some(1),
        "rcx" | "ecx" => Some(2),
        "rbx" | "ebx" => Some(3),
        "rsi" | "esi" => Some(4),
        "rdi" | "edi" => Some(5),
        "rbp" | "ebp" => Some(6),
        "rsp" | "esp" => Some(7),
        "rip" => Some(16),
        _ => numbered(name.strip_suffix('d').unwrap_or(name), "r", 15, 0)
            .filter(|register| *register >= 8),
    }
}

fn x86(name: &str) -> Option<u32> {
    match name {
        "eax" => Some(0),
        "ecx" => Some(1),
        "edx" => Some(2),
        "ebx" => Some(3),
        "esp" => Some(4),
        "ebp" => Some(5),
        "esi" => Some(6),
        "edi" => Some(7),
        "eip" => Some(8),
        _ => None,
    }
}

fn arm(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(11),
        "ip" => Some(12),
        "sp" => Some(13),
        "lr" => Some(14),
        "pc" => Some(15),
        _ => numbered(name, "r", 15, 0).or_else(|| numbered(name, "d", 31, 256)),
    }
}

fn aarch64(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(29),
        "lr" => Some(30),
        "sp" | "wsp" => Some(31),
        _ => numbered(name, "x", 30, 0)
            .or_else(|| numbered(name, "w", 30, 0))
            .or_else(|| numbered(name, "b", 31, 64))
            .or_else(|| numbered(name, "h", 31, 64))
            .or_else(|| numbered(name, "s", 31, 64))
            .or_else(|| numbered(name, "d", 31, 64))
            .or_else(|| numbered(name, "q", 31, 64)),
    }
}

fn riscv(name: &str) -> Option<u32> {
    match name {
        "zero" => Some(0),
        "ra" => Some(1),
        "sp" => Some(2),
        "gp" => Some(3),
        "tp" => Some(4),
        "t0" | "t1" | "t2" => numbered(name, "t", 2, 5),
        "s0" | "fp" => Some(8),
        "s1" => Some(9),
        "a0" | "a1" | "a2" | "a3" | "a4" | "a5" | "a6" | "a7" => numbered(name, "a", 7, 10),
        "s2" | "s3" | "s4" | "s5" | "s6" | "s7" | "s8" | "s9" | "s10" | "s11" => {
            numbered(name, "s", 11, 16)
        }
        "t3" | "t4" | "t5" | "t6" => numbered(name, "t", 6, 25),
        "ft0" | "ft1" | "ft2" | "ft3" | "ft4" | "ft5" | "ft6" | "ft7" => {
            numbered(name, "ft", 7, 32)
        }
        "fs0" | "fs1" => numbered(name, "fs", 1, 40),
        "fa0" | "fa1" | "fa2" | "fa3" | "fa4" | "fa5" | "fa6" | "fa7" => {
            numbered(name, "fa", 7, 42)
        }
        "fs2" | "fs3" | "fs4" | "fs5" | "fs6" | "fs7" | "fs8" | "fs9" | "fs10" | "fs11" => {
            numbered(name, "fs", 11, 48)
        }
        "ft8" | "ft9" | "ft10" | "ft11" => numbered(name, "ft", 11, 52),
        _ => numbered(name, "x", 31, 0).or_else(|| numbered(name, "f", 31, 32)),
    }
}

fn powerpc(name: &str) -> Option<u32> {
    match name {
        "lr" => Some(65),
        "ctr" => Some(66),
        "xer" => Some(76),
        _ => numbered(name, "r", 31, 0)
            .or_else(|| numbered(name, "f", 31, 32))
            .or_else(|| numbered(name, "cr", 7, 68))
            .or_else(|| numbered(name, "v", 31, 77))
            .or_else(|| {
                let register = name.strip_prefix("vs")?.parse::<u32>().ok()?;
                match register {
                    0..=31 => Some(32 + register),
                    32..=63 => Some(77 + register - 32),
                    _ => None,
                }
            }),
    }
}

fn mips(name: &str, eight_argument_registers: bool) -> Option<u32> {
    match name {
        "zero" => Some(0),
        "at" => Some(1),
        "v0" | "v1" => numbered(name, "v", 1, 2),
        "a0" | "a1" | "a2" | "a3" => numbered(name, "a", 3, 4),
        "a4" | "a5" | "a6" | "a7" if eight_argument_registers => numbered(name, "a", 7, 4),
        "t0" | "t1" | "t2" | "t3" if eight_argument_registers => numbered(name, "t", 3, 12),
        "t4" | "t5" | "t6" | "t7" if eight_argument_registers => numbered(name, "t", 7, 8),
        "t0" | "t1" | "t2" | "t3" | "t4" | "t5" | "t6" | "t7" => numbered(name, "t", 7, 8),
        "s0" | "s1" | "s2" | "s3" | "s4" | "s5" | "s6" | "s7" => numbered(name, "s", 7, 16),
        "t8" | "t9" => numbered(name, "t", 9, 16),
        "k0" | "k1" => numbered(name, "k", 1, 26),
        "gp" => Some(28),
        "sp" => Some(29),
        "fp" | "s8" => Some(30),
        "ra" => Some(31),
        _ => name
            .parse::<u32>()
            .ok()
            .filter(|register| *register <= 31)
            .or_else(|| numbered(name, "r", 31, 0))
            .or_else(|| numbered(name, "f", 31, 32)),
    }
}

fn systemz(name: &str) -> Option<u32> {
    numbered(name, "r", 15, 0)
        .or_else(|| {
            let register = name.strip_prefix('f')?.parse::<u32>().ok()?;
            match register {
                0..=7 if register % 2 == 0 => Some(16 + register / 2),
                1..=7 => Some(20 + register / 2),
                8..=14 if register % 2 == 0 => Some(20 + register / 2),
                9..=15 => Some(24 + register / 2),
                _ => None,
            }
        })
        .or_else(|| numbered(name, "a", 15, 48))
}

fn sparc(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(14),
        "fp" => Some(30),
        _ => numbered(name, "g", 7, 0)
            .or_else(|| numbered(name, "o", 7, 8))
            .or_else(|| numbered(name, "l", 7, 16))
            .or_else(|| numbered(name, "i", 7, 24))
            .or_else(|| numbered(name, "r", 31, 0))
            .or_else(|| numbered(name, "f", 31, 32)),
    }
}

fn loongarch(name: &str) -> Option<u32> {
    match name {
        "zero" => Some(0),
        "ra" => Some(1),
        "tp" => Some(2),
        "sp" => Some(3),
        "a0" | "a1" | "a2" | "a3" | "a4" | "a5" | "a6" | "a7" => numbered(name, "a", 7, 4),
        "t0" | "t1" | "t2" | "t3" | "t4" | "t5" | "t6" | "t7" | "t8" => numbered(name, "t", 8, 12),
        "u0" | "x" => Some(21),
        "fp" | "s9" => Some(22),
        "s0" | "s1" | "s2" | "s3" | "s4" | "s5" | "s6" | "s7" | "s8" => numbered(name, "s", 8, 23),
        "fa0" | "fa1" | "fa2" | "fa3" | "fa4" | "fa5" | "fa6" | "fa7" => {
            numbered(name, "fa", 7, 32)
        }
        "ft0" | "ft1" | "ft2" | "ft3" | "ft4" | "ft5" | "ft6" | "ft7" | "ft8" | "ft9" | "ft10"
        | "ft11" | "ft12" | "ft13" | "ft14" | "ft15" => numbered(name, "ft", 15, 40),
        "fs0" | "fs1" | "fs2" | "fs3" | "fs4" | "fs5" | "fs6" | "fs7" => {
            numbered(name, "fs", 7, 56)
        }
        _ => numbered(name, "r", 31, 0).or_else(|| numbered(name, "f", 31, 32)),
    }
}

fn alpha(name: &str) -> Option<u32> {
    match name {
        "v0" => Some(0),
        "t0" | "t1" | "t2" | "t3" | "t4" | "t5" | "t6" | "t7" => numbered(name, "t", 7, 1),
        "s0" | "s1" | "s2" | "s3" | "s4" | "s5" => numbered(name, "s", 5, 9),
        "fp" | "s6" => Some(15),
        "a0" | "a1" | "a2" | "a3" | "a4" | "a5" => numbered(name, "a", 5, 16),
        "t8" | "t9" | "t10" | "t11" => numbered(name, "t", 11, 14),
        "ra" => Some(26),
        "pv" | "t12" => Some(27),
        "at" => Some(28),
        "gp" => Some(29),
        "sp" => Some(30),
        "zero" => Some(31),
        _ => name
            .parse::<u32>()
            .ok()
            .filter(|register| *register <= 31)
            .or_else(|| numbered(name, "r", 31, 0))
            .or_else(|| numbered(name, "f", 31, 32)),
    }
}

fn parisc(name: &str) -> Option<u32> {
    match name {
        "rp" => Some(2),
        "arg3" => Some(23),
        "arg2" => Some(24),
        "arg1" => Some(25),
        "arg0" => Some(26),
        "dp" => Some(27),
        "ret0" => Some(28),
        "ret1" => Some(29),
        "sp" => Some(30),
        "sar" => Some(32),
        _ => numbered(name, "r", 31, 0).or_else(|| {
            let fp = name
                .strip_prefix("fr")
                .or_else(|| name.strip_prefix('f'))?
                .parse::<u32>()
                .ok()?;
            (fp <= 31).then(|| 64 + fp * 2)
        }),
    }
}

fn ia64(name: &str) -> Option<u32> {
    match name {
        "gp" => Some(1),
        "sp" => Some(12),
        "tp" => Some(13),
        "rp" => Some(320),
        "ar.bsp" => Some(345),
        "ar.pfs" => Some(392),
        "ar.lc" => Some(393),
        _ => numbered(name, "r", 127, 0)
            .or_else(|| numbered(name, "f", 127, 128))
            .or_else(|| numbered(name, "p", 63, 256))
            .or_else(|| numbered(name, "b", 7, 320)),
    }
}

fn m68k(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(14),
        "sp" => Some(15),
        "pc" => Some(24),
        "sr" | "ps" => Some(25),
        _ => numbered(name, "d", 7, 0)
            .or_else(|| numbered(name, "a", 7, 8))
            .or_else(|| numbered(name, "fp", 7, 16)),
    }
}

fn superh(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(15),
        "pc" => Some(16),
        "pr" => Some(17),
        "gbr" => Some(18),
        "vbr" => Some(19),
        "mach" => Some(20),
        "macl" => Some(21),
        "sr" => Some(22),
        "fpul" => Some(23),
        "fpscr" => Some(24),
        _ => numbered(name, "r", 15, 0)
            .or_else(|| numbered(name, "fr", 15, 25))
            .or_else(|| numbered(name, "dr", 14, 25).filter(|r| (r - 25).is_multiple_of(2))),
    }
}

fn xtensa(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(1),
        "sar" => Some(18),
        _ => numbered(name, "a", 15, 0).or_else(|| numbered(name, "f", 15, 19)),
    }
}

fn microblaze(name: &str) -> Option<u32> {
    match name {
        "pc" => Some(32),
        "msr" => Some(33),
        "ear" => Some(34),
        "esr" => Some(35),
        "fsr" => Some(36),
        _ => numbered(name, "r", 31, 0),
    }
}

fn csky(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(14),
        "lr" => Some(15),
        "hi" => Some(36),
        "lo" => Some(37),
        _ => numbered(name, "r", 31, 0).or_else(|| numbered(name, "vr", 15, 56)),
    }
}

fn bpf(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(10),
        _ => numbered(name, "r", 10, 0).or_else(|| numbered(name, "w", 10, 0)),
    }
}

fn arc(name: &str) -> Option<u32> {
    match name {
        "gp" => Some(26),
        "fp" => Some(27),
        "sp" => Some(28),
        "ilink" | "ilink1" => Some(29),
        "ilink2" => Some(30),
        "blink" => Some(31),
        "lp_count" => Some(60),
        _ => numbered(name, "r", 31, 0),
    }
}

fn bfin(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(14),
        "fp" => Some(15),
        "a0" => Some(32),
        "a1" => Some(33),
        "rets" => Some(35),
        "reti" => Some(36),
        "retx" => Some(37),
        "retn" => Some(38),
        "rete" => Some(39),
        _ => numbered(name, "r", 7, 0)
            .or_else(|| numbered(name, "p", 5, 8))
            .or_else(|| numbered(name, "i", 3, 16))
            .or_else(|| numbered(name, "m", 3, 20))
            .or_else(|| numbered(name, "b", 3, 24))
            .or_else(|| numbered(name, "l", 3, 28)),
    }
}

fn cr16(name: &str) -> Option<u32> {
    match name {
        "ra" => Some(14),
        "sp" => Some(15),
        _ => numbered(name, "r", 15, 0),
    }
}

fn cris(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(14),
        "pc" => Some(15),
        "srp" => Some(16),
        _ => numbered(name, "r", 15, 0),
    }
}

fn kvx(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(12),
        "fp" => Some(14),
        "lc" => Some(64),
        "le" => Some(65),
        "ls" => Some(66),
        "ra" => Some(67),
        _ => numbered(name, "r", 63, 0),
    }
}

fn avr(name: &str) -> Option<u32> {
    match name {
        "xl" => Some(26),
        "xh" => Some(27),
        "yl" => Some(28),
        "yh" => Some(29),
        "zl" => Some(30),
        "zh" => Some(31),
        "sp" => Some(32),
        "sreg" => Some(33),
        "pc" => Some(36),
        _ => numbered(name, "r", 31, 0),
    }
}

fn msp430(name: &str) -> Option<u32> {
    match name {
        "pc" => Some(0),
        "sp" => Some(1),
        "sr" => Some(2),
        "cg" => Some(3),
        _ => numbered(name, "r", 15, 0),
    }
}

fn or1k(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(1),
        "fp" => Some(2),
        "lr" => Some(9),
        _ => numbered(name, "r", 31, 0),
    }
}

fn nios2(name: &str) -> Option<u32> {
    match name {
        "zero" => Some(0),
        "at" => Some(1),
        "et" => Some(24),
        "bt" => Some(25),
        "gp" => Some(26),
        "sp" => Some(27),
        "fp" => Some(28),
        "ea" => Some(29),
        "ba" => Some(30),
        "ra" => Some(31),
        _ => numbered(name, "r", 31, 0),
    }
}

fn nds32(name: &str) -> Option<u32> {
    match name {
        "ta" => Some(15),
        "fp" => Some(28),
        "gp" => Some(29),
        "lp" => Some(30),
        "sp" => Some(31),
        _ => numbered(name, "r", 31, 0),
    }
}

fn v850(name: &str) -> Option<u32> {
    match name {
        "zero" => Some(0),
        "hp" => Some(2),
        "sp" => Some(3),
        "gp" => Some(4),
        "tp" => Some(5),
        "ep" => Some(30),
        "lp" => Some(31),
        _ => numbered(name, "r", 31, 0),
    }
}

fn rx(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(0),
        "pc" => Some(16),
        "psw" => Some(17),
        "usp" => Some(18),
        "isp" => Some(19),
        _ => numbered(name, "r", 15, 0),
    }
}

fn rl78(name: &str) -> Option<u32> {
    match name {
        "x" | "ax" => Some(0),
        "a" => Some(1),
        "c" | "bc" => Some(2),
        "b" => Some(3),
        "e" | "de" => Some(4),
        "d" => Some(5),
        "l" | "hl" => Some(6),
        "h" => Some(7),
        "sp" => Some(32),
        "psw" => Some(33),
        "pc" => Some(34),
        _ => numbered(name, "r", 31, 0),
    }
}

fn pru(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(2),
        "ra" => Some(3),
        "fp" => Some(4),
        _ => numbered(name, "r", 31, 0),
    }
}

fn lm32(name: &str) -> Option<u32> {
    match name {
        "gp" => Some(26),
        "fp" => Some(27),
        "sp" => Some(28),
        "ra" => Some(29),
        "ea" => Some(30),
        "ba" => Some(31),
        _ => numbered(name, "r", 31, 0),
    }
}

fn moxie(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(0),
        "sp" => Some(1),
        "pc" => Some(16),
        _ => numbered(name, "r", 13, 2),
    }
}

fn ft32(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(29),
        "cc" => Some(30),
        "sp" => Some(31),
        "pc" => Some(32),
        _ => numbered(name, "r", 28, 0),
    }
}

fn tile(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(52),
        "tp" => Some(53),
        "sp" => Some(54),
        "lr" => Some(55),
        "zero" => Some(63),
        _ => numbered(name, "r", 55, 0),
    }
}

fn h8300(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(7),
        "ccr" => Some(8),
        "pc" => Some(9),
        _ => numbered(name, "er", 7, 0).or_else(|| numbered(name, "r", 7, 0)),
    }
}

fn m32r(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(13),
        "lr" => Some(14),
        "sp" => Some(15),
        _ => numbered(name, "r", 15, 0),
    }
}

fn m32c(name: &str) -> Option<u32> {
    match name {
        "a0" => Some(4),
        "a1" => Some(5),
        "sb" => Some(6),
        "fb" => Some(7),
        "sp" => Some(12),
        "pc" => Some(13),
        _ => numbered(name, "r", 3, 0),
    }
}

fn m68hc11(name: &str) -> Option<u32> {
    match name {
        "x" => Some(0),
        "d" => Some(1),
        "y" => Some(2),
        "sp" => Some(3),
        "pc" => Some(4),
        "a" => Some(5),
        "b" => Some(6),
        "ccr" => Some(7),
        _ => None,
    }
}

fn fr30(name: &str) -> Option<u32> {
    match name {
        "ac" => Some(13),
        "fp" => Some(14),
        "sp" => Some(15),
        "pc" => Some(16),
        "ps" => Some(17),
        "rp" => Some(18),
        _ => numbered(name, "r", 15, 0),
    }
}

fn frv(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(1),
        "fp" => Some(2),
        "lr" => Some(129),
        _ => numbered(name, "gr", 63, 0)
            .or_else(|| numbered(name, "r", 63, 0))
            .or_else(|| numbered(name, "fr", 63, 64)),
    }
}

fn mcore(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(0),
        "lr" => Some(15),
        _ => numbered(name, "r", 15, 0),
    }
}

fn mn10300(name: &str) -> Option<u32> {
    match name {
        "mdr" => Some(8),
        "sp" => Some(9),
        "pc" => Some(10),
        _ => numbered(name, "d", 3, 0)
            .or_else(|| numbered(name, "a", 3, 4))
            .or_else(|| numbered(name, "r", 7, 15))
            .or_else(|| numbered(name, "e", 7, 15)),
    }
}

fn mep(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(8),
        "tp" => Some(13),
        "gp" => Some(14),
        "sp" => Some(15),
        "pc" => Some(16),
        "lp" => Some(17),
        _ => name
            .parse::<u32>()
            .ok()
            .filter(|register| *register <= 15)
            .or_else(|| numbered(name, "r", 15, 0)),
    }
}

fn metag(name: &str) -> Option<u32> {
    match name {
        "a0stp" => Some(0),
        "a0frp" => Some(1),
        "pc" => Some(32),
        _ => numbered(name, "a0.", 7, 0)
            .or_else(|| numbered(name, "a1.", 7, 8))
            .or_else(|| numbered(name, "d0.", 7, 16))
            .or_else(|| numbered(name, "d1.", 7, 24)),
    }
}

fn spu(name: &str) -> Option<u32> {
    match name {
        "lr" => Some(0),
        "sp" => Some(1),
        _ => name
            .parse::<u32>()
            .ok()
            .filter(|register| *register <= 127)
            .or_else(|| numbered(name, "r", 127, 0)),
    }
}

fn tic6x(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(15),
        "dp" => Some(30),
        "sp" => Some(31),
        _ => {
            if let Some(n) = name.strip_prefix('a').and_then(|s| s.parse::<u32>().ok()) {
                return match n {
                    0..=15 => Some(n),
                    16..=31 => Some(37 + (n - 16)),
                    _ => None,
                };
            }
            if let Some(n) = name.strip_prefix('b').and_then(|s| s.parse::<u32>().ok()) {
                return match n {
                    0..=15 => Some(16 + n),
                    16..=31 => Some(53 + (n - 16)),
                    _ => None,
                };
            }
            None
        }
    }
}

fn visium(name: &str) -> Option<u32> {
    match name {
        "link" => Some(21),
        "fp" => Some(22),
        "sp" => Some(23),
        _ => numbered(name, "r", 31, 0),
    }
}

fn xstormy16(name: &str) -> Option<u32> {
    match name {
        "psw" => Some(14),
        "sp" => Some(15),
        "pc" => Some(16),
        _ => numbered(name, "r", 15, 0),
    }
}

fn vax(name: &str) -> Option<u32> {
    match name {
        "ap" => Some(12),
        "fp" => Some(13),
        "sp" => Some(14),
        "pc" => Some(15),
        _ => numbered(name, "r", 15, 0),
    }
}

fn crx(name: &str) -> Option<u32> {
    match name {
        "ra" => Some(14),
        "sp" => Some(15),
        _ => numbered(name, "r", 15, 0),
    }
}

fn d10v(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(15),
        "a0" => Some(16),
        "a1" => Some(17),
        _ => numbered(name, "r", 15, 0),
    }
}

fn d30v(name: &str) -> Option<u32> {
    match name {
        "link" => Some(62),
        "sp" => Some(63),
        _ => numbered(name, "r", 63, 0),
    }
}

fn dlx(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(29),
        "fp" => Some(30),
        "ra" => Some(31),
        _ => numbered(name, "r", 31, 0).or_else(|| numbered(name, "f", 31, 32)),
    }
}

fn epiphany(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(11),
        "ip" => Some(12),
        "sp" => Some(13),
        "lr" => Some(14),
        _ => numbered(name, "r", 63, 0),
    }
}

fn ip2k(name: &str) -> Option<u32> {
    match name {
        "pc" => Some(0),
        "sp" => Some(1),
        "dp" => Some(2),
        _ => numbered(name, "r", 31, 0),
    }
}

fn iq2000(name: &str) -> Option<u32> {
    match name {
        "gp" => Some(28),
        "sp" => Some(29),
        "fp" => Some(30),
        "ra" => Some(31),
        _ => name
            .parse::<u32>()
            .ok()
            .filter(|register| *register <= 31)
            .or_else(|| numbered(name, "r", 31, 0)),
    }
}

fn mn10200(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(7),
        "pc" => Some(8),
        _ => numbered(name, "d", 3, 0).or_else(|| numbered(name, "a", 3, 4)),
    }
}

fn mt(name: &str) -> Option<u32> {
    match name {
        "fp" => Some(12),
        "sp" => Some(13),
        "ra" => Some(14),
        "pc" => Some(16),
        _ => numbered(name, "r", 15, 0),
    }
}

fn pj(name: &str) -> Option<u32> {
    match name {
        "optop" => Some(0),
        "vars" => Some(1),
        "frame" => Some(2),
        "pc" => Some(32),
        _ => numbered(name, "r", 31, 0),
    }
}

fn s12z(name: &str) -> Option<u32> {
    match name {
        "x" => Some(8),
        "y" => Some(9),
        "s" | "sp" => Some(15),
        "pc" => Some(16),
        _ => numbered(name, "d", 7, 0),
    }
}

fn score(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(0),
        "fp" => Some(2),
        "ra" => Some(3),
        "gp" => Some(28),
        _ => numbered(name, "r", 31, 0),
    }
}

fn xgate(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(7),
        "pc" => Some(8),
        _ => numbered(name, "r", 7, 0),
    }
}

fn hexagon(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(29),
        "fp" => Some(30),
        "lr" => Some(31),
        "sa0" => Some(67),
        "lc0" => Some(68),
        "sa1" => Some(69),
        "lc1" => Some(70),
        _ => numbered(name, "r", 31, 0).or_else(|| numbered(name, "p", 3, 63)),
    }
}

fn z80(name: &str) -> Option<u32> {
    match name {
        "af" => Some(0),
        "bc" => Some(1),
        "de" => Some(2),
        "hl" => Some(3),
        "sp" => Some(4),
        "pc" => Some(5),
        "ix" => Some(6),
        "iy" => Some(7),
        _ => None,
    }
}

fn mmix(name: &str) -> Option<u32> {
    match name {
        "sp" => Some(254),
        "rj" => Some(256),
        _ => name
            .parse::<u32>()
            .ok()
            .filter(|register| *register <= 255)
            .or_else(|| numbered(name, "r", 255, 0)),
    }
}

fn ns32k(name: &str) -> Option<u32> {
    match name {
        "pc" => Some(8),
        "sp" => Some(9),
        "fp" => Some(10),
        "sb" => Some(11),
        _ => numbered(name, "r", 7, 0).or_else(|| numbered(name, "f", 7, 16)),
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_cfi_register;
    use stratum_asm::{AsmTarget, IsaFamily};
    use stratum_oir::TargetSpec;

    #[test]
    fn compiler_register_spellings_map_to_abi_dwarf_numbers() {
        for (target, spellings) in [
            (TargetSpec::x86_64(), &[("%rbp", 6), ("%rsp", 7)][..]),
            (TargetSpec::x86(), &[("%ebp", 5), ("%esp", 4)][..]),
            (TargetSpec::arm(), &[("d8", 264), ("d9", 265)][..]),
            (
                TargetSpec::aarch64(),
                &[("wsp", 31), ("b8", 72), ("q31", 95)][..],
            ),
            (
                TargetSpec::riscv64(),
                &[("ra", 1), ("s0", 8), ("f0", 32), ("fs0", 40)][..],
            ),
            (
                TargetSpec::powerpc64(),
                &[
                    ("r31", 31),
                    ("f31", 63),
                    ("lr", 65),
                    ("cr2", 70),
                    ("v20", 97),
                    ("vs20", 52),
                    ("vs52", 97),
                ][..],
            ),
            (
                TargetSpec::mips(),
                &[
                    ("$v1", 3),
                    ("$a3", 7),
                    ("$t0", 8),
                    ("$t7", 15),
                    ("$s0", 16),
                    ("$t9", 25),
                ][..],
            ),
            (
                TargetSpec::mips64(),
                &[
                    ("$a7", 11),
                    ("$t0", 12),
                    ("$t3", 15),
                    ("$t4", 12),
                    ("$t7", 15),
                    ("$s7", 23),
                    ("$k1", 27),
                    ("$f20", 52),
                ][..],
            ),
            (
                TargetSpec::s390x(),
                &[
                    ("%r11", 11),
                    ("%r15", 15),
                    ("%f8", 24),
                    ("%f9", 28),
                    ("%a15", 63),
                ][..],
            ),
            (
                TargetSpec::sparc64(),
                &[
                    ("%fp", 30),
                    ("%sp", 14),
                    ("%o7", 15),
                    ("%i7", 31),
                    ("%f31", 63),
                ][..],
            ),
        ] {
            let target = AsmTarget::from_spec(target);
            for (spelling, expected) in spellings {
                assert_eq!(resolve_cfi_register(&target, spelling), Some(*expected));
            }
        }
    }

    #[test]
    fn invalid_or_wrong_target_names_do_not_cross_resolve() {
        let x86 = AsmTarget::from_spec(TargetSpec::x86_64());
        assert_eq!(resolve_cfi_register(&x86, "%fp"), None);
        assert_eq!(resolve_cfi_register(&x86, "%r16"), None);
        let sparc = AsmTarget::from_spec(TargetSpec::sparc64());
        assert_eq!(resolve_cfi_register(&sparc, "%i8"), None);
        let mips = AsmTarget::from_spec(TargetSpec::mips());
        assert_eq!(resolve_cfi_register(&mips, "$a7"), None);
        let aarch64 = AsmTarget::from_spec(TargetSpec::aarch64());
        assert_eq!(resolve_cfi_register(&aarch64, "xzr"), None);
        assert_eq!(resolve_cfi_register(&aarch64, "v0"), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the exhaustive architecture matrix is intentionally kept in one auditable table"
    )]
    fn every_architecture_alias_class_and_boundary_maps_to_dwarf() {
        for (target, spellings) in [
            (
                TargetSpec::x86_64(),
                &[
                    ("rax", Some(0)),
                    ("edx", Some(1)),
                    ("rcx", Some(2)),
                    ("ebx", Some(3)),
                    ("rsi", Some(4)),
                    ("edi", Some(5)),
                    ("rip", Some(16)),
                    ("r8d", Some(8)),
                    ("r15", Some(15)),
                    ("r7", None),
                ][..],
            ),
            (
                TargetSpec::x86(),
                &[
                    ("eax", Some(0)),
                    ("ecx", Some(1)),
                    ("edx", Some(2)),
                    ("ebx", Some(3)),
                    ("esi", Some(6)),
                    ("edi", Some(7)),
                    ("eip", Some(8)),
                    ("rax", None),
                ][..],
            ),
            (
                TargetSpec::arm(),
                &[
                    ("fp", Some(11)),
                    ("ip", Some(12)),
                    ("sp", Some(13)),
                    ("lr", Some(14)),
                    ("pc", Some(15)),
                    ("r0", Some(0)),
                    ("r15", Some(15)),
                    ("d31", Some(287)),
                    ("d32", None),
                ][..],
            ),
            (
                TargetSpec::aarch64(),
                &[
                    ("fp", Some(29)),
                    ("lr", Some(30)),
                    ("sp", Some(31)),
                    ("x0", Some(0)),
                    ("w30", Some(30)),
                    ("b0", Some(64)),
                    ("h1", Some(65)),
                    ("s2", Some(66)),
                    ("d3", Some(67)),
                    ("q31", Some(95)),
                ][..],
            ),
            (
                TargetSpec::riscv64(),
                &[
                    ("zero", Some(0)),
                    ("gp", Some(3)),
                    ("tp", Some(4)),
                    ("t2", Some(7)),
                    ("s1", Some(9)),
                    ("a7", Some(17)),
                    ("s11", Some(27)),
                    ("t6", Some(31)),
                    ("ft7", Some(39)),
                    ("fs1", Some(41)),
                    ("fa7", Some(49)),
                    ("fs11", Some(59)),
                    ("ft11", Some(63)),
                    ("x31", Some(31)),
                    ("f31", Some(63)),
                ][..],
            ),
            (
                TargetSpec::powerpc64(),
                &[
                    ("ctr", Some(66)),
                    ("xer", Some(76)),
                    ("r0", Some(0)),
                    ("f0", Some(32)),
                    ("cr7", Some(75)),
                    ("v31", Some(108)),
                    ("vs0", Some(32)),
                    ("vs31", Some(63)),
                    ("vs32", Some(77)),
                    ("vs63", Some(108)),
                    ("vs64", None),
                ][..],
            ),
            (
                TargetSpec::mips(),
                &[
                    ("zero", Some(0)),
                    ("at", Some(1)),
                    ("v0", Some(2)),
                    ("a0", Some(4)),
                    ("t4", Some(12)),
                    ("s7", Some(23)),
                    ("k0", Some(26)),
                    ("gp", Some(28)),
                    ("sp", Some(29)),
                    ("fp", Some(30)),
                    ("s8", Some(30)),
                    ("ra", Some(31)),
                    ("31", Some(31)),
                    ("r31", Some(31)),
                    ("f31", Some(63)),
                    ("32", None),
                ][..],
            ),
            (
                TargetSpec::s390x(),
                &[
                    ("r0", Some(0)),
                    ("f0", Some(16)),
                    ("f1", Some(20)),
                    ("f14", Some(27)),
                    ("f15", Some(31)),
                    ("f16", None),
                    ("a0", Some(48)),
                ][..],
            ),
            (
                TargetSpec::sparc64(),
                &[
                    ("g7", Some(7)),
                    ("o0", Some(8)),
                    ("l7", Some(23)),
                    ("i0", Some(24)),
                    ("r31", Some(31)),
                    ("f0", Some(32)),
                ][..],
            ),
        ] {
            let target = AsmTarget::from_spec(target);
            for (spelling, expected) in spellings {
                assert_eq!(
                    resolve_cfi_register(&target, spelling),
                    *expected,
                    "{spelling}"
                );
            }
        }
    }

    #[test]
    fn family_only_targets_use_the_same_abi_register_tables() {
        for (family, spelling, expected) in [
            (IsaFamily::X86, "rax", Some(0)),
            (IsaFamily::Arm, "r15", Some(15)),
            (IsaFamily::Aarch64, "q31", Some(95)),
            (IsaFamily::Riscv, "ft11", Some(63)),
            (IsaFamily::PowerPc, "vs63", Some(108)),
            (IsaFamily::Mips, "a7", Some(11)),
            (IsaFamily::SystemZ, "a15", Some(63)),
            (IsaFamily::Sparc, "l7", Some(23)),
            (IsaFamily::Avr, "r0", Some(0)),
            (IsaFamily::Wasm, "r0", None),
        ] {
            assert_eq!(
                resolve_cfi_register(&AsmTarget::new(family), spelling),
                expected,
                "{family:?} {spelling}"
            );
        }

        assert_eq!(
            resolve_cfi_register(&AsmTarget::from_spec(TargetSpec::wasm32()), "r0"),
            None
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies every ELF architecture and family fallback in one table"
    )]
    fn extended_elf_architectures_resolve_abi_registers() {
        for (spec, family, spellings) in [
            (
                TargetSpec::loongarch64(),
                IsaFamily::LoongArch,
                &[
                    ("$ra", 1),
                    ("$sp", 3),
                    ("$fp", 22),
                    ("$a7", 11),
                    ("$fs7", 63),
                    ("$r5", 5),
                    ("$f0", 32),
                ][..],
            ),
            (
                TargetSpec::loongarch32(),
                IsaFamily::LoongArch,
                &[
                    ("$zero", 0),
                    ("$t8", 20),
                    ("$s8", 31),
                    ("$fa0", 32),
                    ("$ft15", 55),
                ][..],
            ),
            (
                TargetSpec::alpha(),
                IsaFamily::Alpha,
                &[
                    ("$5", 5),
                    ("$ra", 26),
                    ("$sp", 30),
                    ("$gp", 29),
                    ("$zero", 31),
                    ("$f31", 63),
                ][..],
            ),
            (
                TargetSpec::parisc(),
                IsaFamily::PaRisc,
                &[
                    ("%rp", 2),
                    ("%sp", 30),
                    ("%dp", 27),
                    ("%fr4", 72),
                    ("%f4", 72),
                    ("%sar", 32),
                ][..],
            ),
            (
                TargetSpec::parisc64(),
                IsaFamily::PaRisc,
                &[("%r31", 31), ("%arg0", 26), ("%ret0", 28)][..],
            ),
            (
                TargetSpec::ia64(),
                IsaFamily::Ia64,
                &[
                    ("sp", 12),
                    ("gp", 1),
                    ("rp", 320),
                    ("r127", 127),
                    ("f0", 128),
                    ("b0", 320),
                    ("ar.pfs", 392),
                ][..],
            ),
            (
                TargetSpec::m68k(),
                IsaFamily::M68k,
                &[
                    ("%d7", 7),
                    ("%a6", 14),
                    ("%fp", 14),
                    ("%sp", 15),
                    ("%fp7", 23),
                    ("%pc", 24),
                ][..],
            ),
            (
                TargetSpec::superh(),
                IsaFamily::SuperH,
                &[
                    ("r15", 15),
                    ("sp", 15),
                    ("pc", 16),
                    ("pr", 17),
                    ("fr15", 40),
                    ("dr0", 25),
                ][..],
            ),
            (
                TargetSpec::xtensa(),
                IsaFamily::Xtensa,
                &[("a0", 0), ("sp", 1), ("a15", 15), ("sar", 18), ("f15", 34)][..],
            ),
            (
                TargetSpec::microblaze(),
                IsaFamily::Microblaze,
                &[("r1", 1), ("r15", 15), ("r31", 31), ("pc", 32), ("msr", 33)][..],
            ),
            (
                TargetSpec::csky(),
                IsaFamily::Csky,
                &[("sp", 14), ("lr", 15), ("r31", 31), ("vr15", 71)][..],
            ),
            (
                TargetSpec::bpf(),
                IsaFamily::Bpf,
                &[("r0", 0), ("w10", 10), ("fp", 10)][..],
            ),
            (
                TargetSpec::arc(),
                IsaFamily::Arc,
                &[
                    ("gp", 26),
                    ("fp", 27),
                    ("sp", 28),
                    ("blink", 31),
                    ("lp_count", 60),
                    ("r5", 5),
                ][..],
            ),
            (
                TargetSpec::bfin(),
                IsaFamily::Bfin,
                &[
                    ("r7", 7),
                    ("p5", 13),
                    ("sp", 14),
                    ("fp", 15),
                    ("i0", 16),
                    ("m0", 20),
                    ("b0", 24),
                    ("l0", 28),
                    ("rets", 35),
                ][..],
            ),
            (
                TargetSpec::cr16(),
                IsaFamily::Cr16,
                &[("r0", 0), ("ra", 14), ("sp", 15)][..],
            ),
            (
                TargetSpec::cris(),
                IsaFamily::Cris,
                &[("r0", 0), ("sp", 14), ("pc", 15), ("srp", 16)][..],
            ),
            (
                TargetSpec::kvx(),
                IsaFamily::Kvx,
                &[("$sp", 12), ("$fp", 14), ("$r63", 63), ("$ra", 67)][..],
            ),
            (
                TargetSpec::avr(),
                IsaFamily::Avr,
                &[
                    ("r31", 31),
                    ("sp", 32),
                    ("sreg", 33),
                    ("pc", 36),
                    ("zh", 31),
                ][..],
            ),
            (
                TargetSpec::msp430(),
                IsaFamily::Msp430,
                &[("pc", 0), ("sp", 1), ("sr", 2), ("r15", 15)][..],
            ),
            (
                TargetSpec::or1k(),
                IsaFamily::Or1k,
                &[("sp", 1), ("fp", 2), ("lr", 9), ("r31", 31)][..],
            ),
            (
                TargetSpec::nios2(),
                IsaFamily::Nios2,
                &[("zero", 0), ("r5", 5), ("sp", 27), ("fp", 28), ("ra", 31)][..],
            ),
            (
                TargetSpec::nds32(),
                IsaFamily::Nds32,
                &[
                    ("$r5", 5),
                    ("$ta", 15),
                    ("$fp", 28),
                    ("$lp", 30),
                    ("$sp", 31),
                ][..],
            ),
            (
                TargetSpec::v850(),
                IsaFamily::V850,
                &[("sp", 3), ("gp", 4), ("r5", 5), ("ep", 30), ("lp", 31)][..],
            ),
            (
                TargetSpec::rx(),
                IsaFamily::Rx,
                &[("sp", 0), ("r15", 15), ("pc", 16), ("psw", 17)][..],
            ),
            (
                TargetSpec::rl78(),
                IsaFamily::Rl78,
                &[("ax", 0), ("r5", 5), ("hl", 6), ("sp", 32), ("pc", 34)][..],
            ),
            (
                TargetSpec::pru(),
                IsaFamily::Pru,
                &[("sp", 2), ("ra", 3), ("fp", 4), ("r31", 31)][..],
            ),
            (
                TargetSpec::lm32(),
                IsaFamily::Lm32,
                &[
                    ("r5", 5),
                    ("gp", 26),
                    ("fp", 27),
                    ("sp", 28),
                    ("ra", 29),
                    ("ea", 30),
                    ("ba", 31),
                ][..],
            ),
            (
                TargetSpec::moxie(),
                IsaFamily::Moxie,
                &[
                    ("$fp", 0),
                    ("$sp", 1),
                    ("$r0", 2),
                    ("$r13", 15),
                    ("$pc", 16),
                ][..],
            ),
            (
                TargetSpec::ft32(),
                IsaFamily::Ft32,
                &[("$r0", 0), ("$fp", 29), ("$sp", 31), ("$pc", 32)][..],
            ),
            (
                TargetSpec::tilegx(),
                IsaFamily::TileGx,
                &[("fp", 52), ("tp", 53), ("sp", 54), ("lr", 55), ("zero", 63)][..],
            ),
            (
                TargetSpec::tilepro(),
                IsaFamily::TilePro,
                &[("r0", 0), ("sp", 54), ("lr", 55)][..],
            ),
            (
                TargetSpec::h8300(),
                IsaFamily::H8300,
                &[("er0", 0), ("r0", 0), ("er7", 7), ("sp", 7), ("pc", 9)][..],
            ),
            (
                TargetSpec::m32r(),
                IsaFamily::M32r,
                &[("r5", 5), ("fp", 13), ("lr", 14), ("sp", 15)][..],
            ),
            (
                TargetSpec::m32c(),
                IsaFamily::M32c,
                &[("r3", 3), ("a0", 4), ("fb", 7), ("sp", 12), ("pc", 13)][..],
            ),
            (
                TargetSpec::m68hc11(),
                IsaFamily::M68hc11,
                &[
                    ("x", 0),
                    ("d", 1),
                    ("y", 2),
                    ("sp", 3),
                    ("pc", 4),
                    ("a", 5),
                    ("b", 6),
                    ("ccr", 7),
                ][..],
            ),
            (
                TargetSpec::fr30(),
                IsaFamily::Fr30,
                &[("r5", 5), ("fp", 14), ("sp", 15), ("pc", 16), ("rp", 18)][..],
            ),
            (
                TargetSpec::frv(),
                IsaFamily::Frv,
                &[("gr1", 1), ("sp", 1), ("fr63", 127), ("lr", 129)][..],
            ),
            (
                TargetSpec::mcore(),
                IsaFamily::Mcore,
                &[("sp", 0), ("r15", 15), ("lr", 15)][..],
            ),
            (
                TargetSpec::mn10300(),
                IsaFamily::Mn10300,
                &[("d3", 3), ("a3", 7), ("sp", 9), ("pc", 10), ("e7", 22)][..],
            ),
            (
                TargetSpec::mep(),
                IsaFamily::Mep,
                &[("$0", 0), ("$r5", 5), ("$sp", 15), ("$pc", 16), ("$lp", 17)][..],
            ),
            (
                TargetSpec::metag(),
                IsaFamily::Metag,
                &[("a0stp", 0), ("a0.7", 7), ("d1.7", 31), ("pc", 32)][..],
            ),
            (
                TargetSpec::spu(),
                IsaFamily::Spu,
                &[("$lr", 0), ("$sp", 1), ("$r5", 5), ("$127", 127)][..],
            ),
            (
                TargetSpec::tic6x(),
                IsaFamily::Tic6x,
                &[("a0", 0), ("a16", 37), ("b0", 16), ("b16", 53), ("sp", 31)][..],
            ),
            (
                TargetSpec::visium(),
                IsaFamily::Visium,
                &[("r0", 0), ("link", 21), ("fp", 22), ("sp", 23)][..],
            ),
            (
                TargetSpec::xstormy16(),
                IsaFamily::Xstormy16,
                &[("r0", 0), ("psw", 14), ("sp", 15), ("pc", 16)][..],
            ),
            (
                TargetSpec::vax(),
                IsaFamily::Vax,
                &[
                    ("%r5", 5),
                    ("%ap", 12),
                    ("%fp", 13),
                    ("%sp", 14),
                    ("%pc", 15),
                ][..],
            ),
            (
                TargetSpec::crx(),
                IsaFamily::Crx,
                &[("r0", 0), ("ra", 14), ("sp", 15)][..],
            ),
            (
                TargetSpec::d10v(),
                IsaFamily::D10v,
                &[("r0", 0), ("sp", 15), ("a0", 16), ("a1", 17)][..],
            ),
            (
                TargetSpec::d30v(),
                IsaFamily::D30v,
                &[("r0", 0), ("link", 62), ("sp", 63)][..],
            ),
            (
                TargetSpec::dlx(),
                IsaFamily::Dlx,
                &[("sp", 29), ("fp", 30), ("ra", 31), ("f31", 63)][..],
            ),
            (
                TargetSpec::epiphany(),
                IsaFamily::Epiphany,
                &[("fp", 11), ("sp", 13), ("lr", 14), ("r63", 63)][..],
            ),
            (
                TargetSpec::ip2k(),
                IsaFamily::Ip2k,
                &[("pc", 0), ("sp", 1), ("dp", 2), ("r31", 31)][..],
            ),
            (
                TargetSpec::iq2000(),
                IsaFamily::Iq2000,
                &[("%0", 0), ("%r5", 5), ("%gp", 28), ("%sp", 29), ("%ra", 31)][..],
            ),
            (
                TargetSpec::mn10200(),
                IsaFamily::Mn10200,
                &[("d3", 3), ("a3", 7), ("sp", 7), ("pc", 8)][..],
            ),
            (
                TargetSpec::mt(),
                IsaFamily::Mt,
                &[("r5", 5), ("fp", 12), ("sp", 13), ("ra", 14), ("pc", 16)][..],
            ),
            (
                TargetSpec::pj(),
                IsaFamily::Pj,
                &[
                    ("optop", 0),
                    ("vars", 1),
                    ("frame", 2),
                    ("r5", 5),
                    ("pc", 32),
                ][..],
            ),
            (
                TargetSpec::s12z(),
                IsaFamily::S12z,
                &[("d7", 7), ("x", 8), ("y", 9), ("s", 15), ("pc", 16)][..],
            ),
            (
                TargetSpec::score(),
                IsaFamily::Score,
                &[("sp", 0), ("fp", 2), ("ra", 3), ("r5", 5), ("gp", 28)][..],
            ),
            (
                TargetSpec::xgate(),
                IsaFamily::Xgate,
                &[("r0", 0), ("sp", 7), ("pc", 8)][..],
            ),
            (
                TargetSpec::hexagon(),
                IsaFamily::Hexagon,
                &[("sp", 29), ("fp", 30), ("lr", 31), ("p3", 66), ("sa0", 67)][..],
            ),
            (
                TargetSpec::z80(),
                IsaFamily::Z80,
                &[("af", 0), ("hl", 3), ("sp", 4), ("pc", 5), ("iy", 7)][..],
            ),
            (
                TargetSpec::mmix(),
                IsaFamily::Mmix,
                &[
                    ("$0", 0),
                    ("$r5", 5),
                    ("$sp", 254),
                    ("$255", 255),
                    ("rj", 256),
                ][..],
            ),
            (
                TargetSpec::ns32k(),
                IsaFamily::Ns32k,
                &[("r7", 7), ("pc", 8), ("sp", 9), ("fp", 10), ("f7", 23)][..],
            ),
        ] {
            let spec_target = AsmTarget::from_spec(spec);
            let family_target = AsmTarget::new(family);
            for (spelling, expected) in spellings {
                assert_eq!(
                    resolve_cfi_register(&spec_target, spelling),
                    Some(*expected),
                    "{spec:?} {spelling}"
                );
                assert_eq!(
                    resolve_cfi_register(&family_target, spelling),
                    Some(*expected),
                    "{family:?} {spelling}"
                );
            }
        }
        assert_eq!(
            resolve_cfi_register(&AsmTarget::from_spec(TargetSpec::m68hc11()), "bad"),
            None
        );
        assert_eq!(
            resolve_cfi_register(&AsmTarget::from_spec(TargetSpec::z80()), "bad"),
            None
        );
        for invalid in ["a99", "b99", "bad"] {
            assert_eq!(
                resolve_cfi_register(&AsmTarget::from_spec(TargetSpec::tic6x()), invalid),
                None
            );
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies the remaining architecture register aliases in one auditable table"
    )]
    fn remaining_architecture_register_aliases_resolve_to_dwarf() {
        for (spec, spellings) in [
            (TargetSpec::riscv64(), &[("sp", Some(2))][..]),
            (
                TargetSpec::loongarch64(),
                &[("$tp", Some(2)), ("$u0", Some(21))][..],
            ),
            (
                TargetSpec::alpha(),
                &[
                    ("$v0", Some(0)),
                    ("$t0", Some(1)),
                    ("$s0", Some(9)),
                    ("$fp", Some(15)),
                    ("$a0", Some(16)),
                    ("$t8", Some(22)),
                    ("$pv", Some(27)),
                    ("$at", Some(28)),
                ][..],
            ),
            (
                TargetSpec::parisc(),
                &[
                    ("%arg3", Some(23)),
                    ("%arg2", Some(24)),
                    ("%arg1", Some(25)),
                    ("%ret1", Some(29)),
                    ("%fx", None),
                ][..],
            ),
            (
                TargetSpec::ia64(),
                &[
                    ("tp", Some(13)),
                    ("ar.bsp", Some(345)),
                    ("ar.lc", Some(393)),
                ][..],
            ),
            (TargetSpec::m68k(), &[("%sr", Some(25))][..]),
            (
                TargetSpec::superh(),
                &[
                    ("gbr", Some(18)),
                    ("vbr", Some(19)),
                    ("mach", Some(20)),
                    ("macl", Some(21)),
                    ("sr", Some(22)),
                    ("fpul", Some(23)),
                    ("fpscr", Some(24)),
                ][..],
            ),
            (
                TargetSpec::microblaze(),
                &[("ear", Some(34)), ("esr", Some(35)), ("fsr", Some(36))][..],
            ),
            (
                TargetSpec::csky(),
                &[("hi", Some(36)), ("lo", Some(37))][..],
            ),
            (
                TargetSpec::arc(),
                &[("ilink", Some(29)), ("ilink2", Some(30))][..],
            ),
            (
                TargetSpec::bfin(),
                &[
                    ("a0", Some(32)),
                    ("a1", Some(33)),
                    ("reti", Some(36)),
                    ("retx", Some(37)),
                    ("retn", Some(38)),
                    ("rete", Some(39)),
                ][..],
            ),
            (
                TargetSpec::kvx(),
                &[("$lc", Some(64)), ("$le", Some(65)), ("$ls", Some(66))][..],
            ),
            (
                TargetSpec::avr(),
                &[
                    ("xl", Some(26)),
                    ("xh", Some(27)),
                    ("yl", Some(28)),
                    ("yh", Some(29)),
                    ("zl", Some(30)),
                ][..],
            ),
            (TargetSpec::msp430(), &[("cg", Some(3))][..]),
            (
                TargetSpec::nios2(),
                &[
                    ("at", Some(1)),
                    ("et", Some(24)),
                    ("bt", Some(25)),
                    ("gp", Some(26)),
                    ("ea", Some(29)),
                    ("ba", Some(30)),
                ][..],
            ),
            (TargetSpec::nds32(), &[("$gp", Some(29))][..]),
            (
                TargetSpec::v850(),
                &[("zero", Some(0)), ("hp", Some(2)), ("tp", Some(5))][..],
            ),
            (
                TargetSpec::rx(),
                &[("usp", Some(18)), ("isp", Some(19))][..],
            ),
            (
                TargetSpec::rl78(),
                &[
                    ("a", Some(1)),
                    ("bc", Some(2)),
                    ("b", Some(3)),
                    ("de", Some(4)),
                    ("d", Some(5)),
                    ("h", Some(7)),
                    ("psw", Some(33)),
                ][..],
            ),
            (TargetSpec::ft32(), &[("$cc", Some(30))][..]),
            (TargetSpec::h8300(), &[("ccr", Some(8))][..]),
            (TargetSpec::m32c(), &[("a1", Some(5)), ("sb", Some(6))][..]),
            (
                TargetSpec::fr30(),
                &[("ac", Some(13)), ("ps", Some(17))][..],
            ),
            (TargetSpec::frv(), &[("fp", Some(2))][..]),
            (TargetSpec::mn10300(), &[("mdr", Some(8))][..]),
            (
                TargetSpec::mep(),
                &[("$fp", Some(8)), ("$tp", Some(13)), ("$gp", Some(14))][..],
            ),
            (TargetSpec::metag(), &[("a0frp", Some(1))][..]),
            (
                TargetSpec::tic6x(),
                &[("fp", Some(15)), ("dp", Some(30))][..],
            ),
            (TargetSpec::epiphany(), &[("ip", Some(12))][..]),
            (TargetSpec::iq2000(), &[("%fp", Some(30))][..]),
            (
                TargetSpec::hexagon(),
                &[("lc0", Some(68)), ("sa1", Some(69)), ("lc1", Some(70))][..],
            ),
            (
                TargetSpec::z80(),
                &[("bc", Some(1)), ("de", Some(2)), ("ix", Some(6))][..],
            ),
            (TargetSpec::ns32k(), &[("sb", Some(11))][..]),
        ] {
            let target = AsmTarget::from_spec(spec);
            for (spelling, expected) in spellings {
                assert_eq!(
                    resolve_cfi_register(&target, spelling),
                    *expected,
                    "{spec:?} {spelling}"
                );
            }
        }
    }
}
