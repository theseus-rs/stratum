//! Per-architecture ELF profile tables, relocation mappings, and code alignment NOP padding.

use crate::alloc_prelude::*;
use crate::consts::{
    EHDR_SIZE, EHDR32_SIZE, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, REL32_SIZE,
    REL64_SIZE, RELA_SIZE, RELA32_SIZE, SHDR_SIZE, SHDR32_SIZE, SHT_REL, SHT_RELA, SYM_SIZE,
    SYM32_SIZE,
};
use crate::error::{Error, ErrorKind, Result};
use stratum_oir::{Architecture, Endianness, PtrWidth, RelocKind, TargetSpec};

/// Resolved ELF emission parameters for a concrete target specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ElfConfig {
    pub(crate) arch: Architecture,
    pub(crate) is_64: bool,
    pub(crate) big_endian: bool,
    pub(crate) e_machine: u16,
    pub(crate) e_flags: u32,
    pub(crate) uses_rela: bool,
}

impl ElfConfig {
    /// Builds an [`ElfConfig`] from a concrete [`TargetSpec`] and optional explicit `e_flags`.
    pub(crate) fn from_spec(spec: TargetSpec, explicit_flags: Option<u32>) -> Result<Self> {
        let (is_64, e_machine, uses_rela) = elf_arch_profile(spec.arch, spec.ptr_width)?;
        let e_flags =
            explicit_flags.unwrap_or_else(|| spec.default_elf_header_flags().unwrap_or(0));
        Ok(Self {
            arch: spec.arch,
            is_64,
            big_endian: spec.endian == Endianness::Big,
            e_machine,
            e_flags,
            uses_rela,
        })
    }

    pub(crate) const fn ei_class(self) -> u8 {
        if self.is_64 { ELFCLASS64 } else { ELFCLASS32 }
    }

    pub(crate) const fn ei_data(self) -> u8 {
        if self.big_endian {
            ELFDATA2MSB
        } else {
            ELFDATA2LSB
        }
    }

    pub(crate) const fn ehdr_size(self) -> u16 {
        if self.is_64 { EHDR_SIZE } else { EHDR32_SIZE }
    }

    pub(crate) const fn shdr_size(self) -> u16 {
        if self.is_64 { SHDR_SIZE } else { SHDR32_SIZE }
    }

    pub(crate) const fn sym_size(self) -> u64 {
        if self.is_64 { SYM_SIZE } else { SYM32_SIZE }
    }

    pub(crate) const fn reloc_entry_size(self) -> u64 {
        match (self.is_64, self.uses_rela) {
            (true, true) => RELA_SIZE,
            (true, false) => REL64_SIZE,
            (false, true) => RELA32_SIZE,
            (false, false) => REL32_SIZE,
        }
    }

    pub(crate) const fn reloc_section_type(self) -> u32 {
        if self.uses_rela { SHT_RELA } else { SHT_REL }
    }

    pub(crate) const fn reloc_section_prefix(self) -> &'static str {
        if self.uses_rela { ".rela" } else { ".rel" }
    }

    pub(crate) const fn word_align(self) -> u64 {
        if self.is_64 { 8 } else { 4 }
    }

    pub(crate) fn write_u16(self, out: &mut Vec<u8>, value: u16) {
        if self.big_endian {
            out.extend_from_slice(&value.to_be_bytes());
        } else {
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    pub(crate) fn write_u32(self, out: &mut Vec<u8>, value: u32) {
        if self.big_endian {
            out.extend_from_slice(&value.to_be_bytes());
        } else {
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    pub(crate) fn write_u64(self, out: &mut Vec<u8>, value: u64) {
        if self.big_endian {
            out.extend_from_slice(&value.to_be_bytes());
        } else {
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    pub(crate) fn write_i32(self, out: &mut Vec<u8>, value: i32) {
        if self.big_endian {
            out.extend_from_slice(&value.to_be_bytes());
        } else {
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    pub(crate) fn write_i64(self, out: &mut Vec<u8>, value: i64) {
        if self.big_endian {
            out.extend_from_slice(&value.to_be_bytes());
        } else {
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    pub(crate) fn write_word_bounded(self, out: &mut Vec<u8>, value: u64) {
        if self.is_64 {
            self.write_u64(out, value);
        } else {
            self.write_u32(out, u32::try_from(value).unwrap_or(u32::MAX));
        }
    }
}

/// Returns `(is_64, e_machine, uses_rela)` for every ELF architecture.
pub(crate) fn elf_arch_profile(
    arch: Architecture,
    ptr_width: PtrWidth,
) -> Result<(bool, u16, bool)> {
    let profile = match arch {
        // ELF64 targets
        Architecture::X86_64 => (true, 62, true),
        Architecture::Aarch64 => (true, 183, true),
        Architecture::Riscv64 => (true, 243, true),
        Architecture::LoongArch64 => (true, 258, true),
        Architecture::Mips64 => (true, 8, true),
        Architecture::PowerPc64 => (true, 21, true),
        Architecture::S390x => (true, 22, true),
        Architecture::Sparc64 => (true, 43, true),
        Architecture::Alpha => (true, 41, true),
        Architecture::Ia64 => (true, 50, true),
        Architecture::PaRisc64 => (true, 15, true),
        Architecture::Bpf => (true, 247, false),
        Architecture::Kvx => (true, 256, true),
        Architecture::Mmix => (true, 80, true),
        Architecture::TileGx => (true, 191, true),
        Architecture::Wasm64 => (true, 0x4157, true),

        // ELF32 targets using SHT_REL (matching GNU as)
        Architecture::X86 => (false, 3, false),
        Architecture::Arm => (false, 40, false),
        Architecture::Mips => (false, 8, false),
        Architecture::Score => (false, 135, false),

        // ELF32 targets using SHT_RELA
        Architecture::Riscv32 => (false, 243, true),
        Architecture::LoongArch32 => (false, 258, true),
        Architecture::PowerPc => (false, 20, true),
        Architecture::Sparc => (false, 2, true),
        Architecture::PaRisc => (false, 15, true),
        Architecture::M68k => (false, 4, true),
        Architecture::SuperH => (false, 42, true),
        Architecture::Avr => (false, 83, true),
        Architecture::Msp430 => (false, 105, true),
        Architecture::Xtensa => (false, 94, true),
        Architecture::Microblaze => (false, 189, true),
        Architecture::Csky => (false, 252, true),
        Architecture::Arc => (false, 195, true),
        Architecture::Bfin => (false, 106, true),
        Architecture::Cr16 => (false, 177, true),
        Architecture::Cris => (false, 76, true),
        Architecture::Crx => (false, 114, true),
        Architecture::D10v => (false, 85, true),
        Architecture::D30v => (false, 86, true),
        Architecture::Dlx => (false, 0x5aa5, true),
        Architecture::Epiphany => (false, 0x1223, true),
        Architecture::Fr30 => (false, 84, true),
        Architecture::Frv => (false, 0x5441, true),
        Architecture::Ft32 => (false, 222, true),
        Architecture::H8300 => (false, 46, true),
        Architecture::Hexagon => (false, 164, true),
        Architecture::Ip2k => (false, 101, true),
        Architecture::Iq2000 => (false, 0xfeba, true),
        Architecture::Lm32 => (false, 138, true),
        Architecture::M32c => (false, 120, true),
        Architecture::M32r => (false, 88, true),
        Architecture::M68hc11 => (false, 70, true),
        Architecture::Mcore => (false, 39, true),
        Architecture::Mep => (false, 0xf00d, true),
        Architecture::Metag => (false, 174, true),
        Architecture::Mn10200 => (false, 90, true),
        Architecture::Mn10300 => (false, 89, true),
        Architecture::Moxie => (false, 223, true),
        Architecture::Mt => (false, 0x2530, true),
        Architecture::Nds32 => (false, 167, true),
        Architecture::Nios2 => (false, 113, true),
        Architecture::Ns32k => (false, 97, true),
        Architecture::Or1k => (false, 92, true),
        Architecture::Pj => (false, 91, true),
        Architecture::Pru => (false, 144, true),
        Architecture::Rl78 => (false, 197, true),
        Architecture::Rx => (false, 173, true),
        Architecture::S12z => (false, 0x4def, true),
        Architecture::Spu => (false, 23, true),
        Architecture::Tic6x => (false, 140, true),
        Architecture::TilePro => (false, 188, true),
        Architecture::V850 => (false, 87, true),
        Architecture::Vax => (false, 75, true),
        Architecture::Visium => (false, 221, true),
        Architecture::Wasm32 => (false, 0x4157, true),
        Architecture::Xgate => (false, 115, true),
        Architecture::Xstormy16 => (false, 0xad45, true),
        Architecture::Z80 => (false, 220, true),
        Architecture::Mcs51 => (false, 165, true),
        Architecture::Mcs48 => (false, 0x8048, true),
        Architecture::Other(raw) => {
            let machine = u16::try_from(raw).map_err(|_| Error::new(ErrorKind::FieldOverflow))?;
            (ptr_width == PtrWidth::W64, machine, true)
        }
        Architecture::Tic30
        | Architecture::Tic4x
        | Architecture::Tic54x
        | Architecture::Z8k
        | Architecture::Pdp11
        | Architecture::M6800
        | Architecture::M6805
        | Architecture::M6809
        | Architecture::I8085
        | Architecture::Mos6502
        | Architecture::Wdc65816 => return Err(Error::new(ErrorKind::Unsupported)),
    };
    Ok(profile)
}

/// Maps a neutral [`RelocKind`] and field width to the ELF relocation type code for `arch`.
#[expect(
    clippy::match_same_arms,
    reason = "architecture-specific ELF relocation numbers are kept explicit per ISA"
)]
#[expect(
    clippy::too_many_lines,
    reason = "single flat table maps all supported ELF architectures without fragmentation"
)]
pub(crate) fn elf_reloc_type(arch: Architecture, kind: RelocKind, width: u8) -> Result<u32> {
    if let RelocKind::Other(raw) = kind {
        return Ok(raw);
    }
    let code = match (arch, kind, width) {
        // x86-64
        (Architecture::X86_64, RelocKind::Absolute64, 8) => 1,
        (Architecture::X86_64, RelocKind::Relative32, 4) => 2,
        (Architecture::X86_64, RelocKind::PltRelative, 4) => 4,
        (Architecture::X86_64, RelocKind::GotRelative, 4) => 9,
        (Architecture::X86_64, RelocKind::Absolute32, 4) => 10,
        (Architecture::X86_64, RelocKind::Absolute32, 2) => 12,
        (Architecture::X86_64, RelocKind::Relative32, 2) => 13,
        (Architecture::X86_64, RelocKind::Absolute32, 1) => 14,
        (Architecture::X86_64, RelocKind::Relative32, 1) => 15,
        (Architecture::X86_64, RelocKind::Relative64, 8) => 24,

        // x86 (i386)
        (Architecture::X86, RelocKind::Absolute32, 4) => 1,
        (Architecture::X86, RelocKind::Relative32, 4) => 2,
        (Architecture::X86, RelocKind::GotRelative, 4) => 3,
        (Architecture::X86, RelocKind::PltRelative, 4) => 4,
        (Architecture::X86, RelocKind::Absolute32, 2) => 20,
        (Architecture::X86, RelocKind::Relative32, 2) => 21,
        (Architecture::X86, RelocKind::Absolute32, 1) => 22,
        (Architecture::X86, RelocKind::Relative32, 1) => 23,

        // AArch64
        (Architecture::Aarch64, RelocKind::Absolute64, 8) => 257,
        (Architecture::Aarch64, RelocKind::Absolute32, 4) => 258,
        (Architecture::Aarch64, RelocKind::Absolute32, 2) => 259,
        (Architecture::Aarch64, RelocKind::Relative64, 8) => 260,
        (Architecture::Aarch64, RelocKind::Relative32, 4) => 261,
        (Architecture::Aarch64, RelocKind::Relative32, 2) => 262,
        (Architecture::Aarch64, RelocKind::PltRelative, 4) => 283,
        (Architecture::Aarch64, RelocKind::GotRelative, 4) => 311,

        // ARM32
        (Architecture::Arm, RelocKind::Absolute32, 4) => 2,
        (Architecture::Arm, RelocKind::Relative32, 4) => 3,
        (Architecture::Arm, RelocKind::Absolute32, 2) => 5,
        (Architecture::Arm, RelocKind::Absolute32, 1) => 8,
        (Architecture::Arm, RelocKind::GotRelative, 4) => 26,
        (Architecture::Arm, RelocKind::PltRelative, 4) => 27,

        // RISC-V
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::Absolute32, 4) => 1,
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::Absolute64, 8) => 2,
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::PltRelative, 4) => 19,
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::GotRelative, 4) => 20,
        (Architecture::Riscv32 | Architecture::Riscv64, RelocKind::Relative32, 4) => 57,

        // LoongArch
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Absolute32, 4) => 1,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Absolute64, 8) => 2,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::PltRelative, 4) => 66,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::GotRelative, 4) => 75,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Relative32, 4) => 99,
        (Architecture::LoongArch32 | Architecture::LoongArch64, RelocKind::Relative64, 8) => 109,

        // MIPS
        (Architecture::Mips | Architecture::Mips64, RelocKind::Absolute32, 4) => 2,
        (Architecture::Mips | Architecture::Mips64, RelocKind::GotRelative, 4) => 9,
        (Architecture::Mips | Architecture::Mips64, RelocKind::PltRelative, 4) => 11,
        (Architecture::Mips | Architecture::Mips64, RelocKind::Absolute64, 8) => 18,
        (Architecture::Mips | Architecture::Mips64, RelocKind::Relative32, 4) => 248,

        // PowerPC
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::Absolute32, 4) => 1,
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::Absolute32, 2) => 3,
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::GotRelative, 4) => 14,
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::PltRelative, 4) => 18,
        (Architecture::PowerPc | Architecture::PowerPc64, RelocKind::Relative32, 4) => 26,
        (Architecture::PowerPc64, RelocKind::Absolute64, 8) => 38,
        (Architecture::PowerPc64, RelocKind::Relative64, 8) => 44,

        // s390x
        (Architecture::S390x, RelocKind::Absolute32, 1) => 1,
        (Architecture::S390x, RelocKind::Absolute32, 2) => 2,
        (Architecture::S390x, RelocKind::Absolute32, 4) => 4,
        (Architecture::S390x, RelocKind::Relative32, 4) => 5,
        (Architecture::S390x, RelocKind::GotRelative, 4) => 10,
        (Architecture::S390x, RelocKind::PltRelative, 4) => 11,
        (Architecture::S390x, RelocKind::Absolute64, 8) => 22,
        (Architecture::S390x, RelocKind::Relative64, 8) => 23,

        // SPARC
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Absolute32, 1) => 1,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Absolute32, 2) => 2,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Absolute32, 4) => 3,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Relative32, 4) => 6,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::PltRelative, 4) => 7,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::GotRelative, 4) => 15,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Absolute64, 8) => 32,
        (Architecture::Sparc | Architecture::Sparc64, RelocKind::Relative64, 8) => 46,

        // Alpha
        (Architecture::Alpha, RelocKind::Absolute32, 4) => 1,
        (Architecture::Alpha, RelocKind::Absolute64, 8) => 2,
        (Architecture::Alpha, RelocKind::Relative32, 4) => 10,
        (Architecture::Alpha, RelocKind::Relative64, 8) => 11,

        // IA-64
        (Architecture::Ia64, RelocKind::Absolute32, 4) => 0x25,
        (Architecture::Ia64, RelocKind::Absolute64, 8) => 0x27,
        (Architecture::Ia64, RelocKind::Relative32, 4) => 0x4d,
        (Architecture::Ia64, RelocKind::Relative64, 8) => 0x4f,

        // PA-RISC
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Absolute32, 4) => 1,
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Relative32, 4) => 9,
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Relative64, 8) => 72,
        (Architecture::PaRisc | Architecture::PaRisc64, RelocKind::Absolute64, 8) => 80,

        // M68k
        (Architecture::M68k, RelocKind::Absolute32, 4) => 1,
        (Architecture::M68k, RelocKind::Absolute32, 2) => 2,
        (Architecture::M68k, RelocKind::Absolute32, 1) => 3,
        (Architecture::M68k, RelocKind::Relative32, 4) => 4,

        // SuperH
        (Architecture::SuperH, RelocKind::Absolute32, 4) => 1,
        (Architecture::SuperH, RelocKind::Relative32, 4) => 2,

        // AVR
        (Architecture::Avr, RelocKind::Absolute32, 4) => 1,
        (Architecture::Avr, RelocKind::Absolute32, 2) => 4,

        // MSP430
        (Architecture::Msp430, RelocKind::Absolute32, 4) => 1,
        (Architecture::Msp430, RelocKind::Absolute32, 2) => 3,

        // BPF
        (Architecture::Bpf, RelocKind::Absolute64, 8) => 2,
        (Architecture::Bpf, RelocKind::Absolute32, 4) => 3,

        // Additional ELF architectures
        (Architecture::Csky, RelocKind::Absolute32, 4) => 1,
        (Architecture::Csky, RelocKind::Relative32, 4) => 5,
        (Architecture::Arc, RelocKind::Absolute32, 4) => 4,
        (Architecture::Arc, RelocKind::Relative32, 4) => 49,
        (Architecture::Bfin, RelocKind::Absolute32, 4) => 0x12,
        (
            Architecture::Cr16
            | Architecture::Cris
            | Architecture::Epiphany
            | Architecture::Fr30
            | Architecture::M32c
            | Architecture::Lm32,
            RelocKind::Absolute32,
            4,
        ) => 3,
        (Architecture::Crx, RelocKind::Absolute32, 4) => 15,
        (
            Architecture::D10v | Architecture::M68hc11 | Architecture::Hexagon,
            RelocKind::Absolute32,
            4,
        ) => 6,
        (Architecture::Hexagon, RelocKind::Relative32, 4) => 31,
        (Architecture::D30v, RelocKind::Absolute32, 4) => 12,
        (
            Architecture::Frv
            | Architecture::H8300
            | Architecture::Mcore
            | Architecture::Microblaze
            | Architecture::Mn10200
            | Architecture::Mn10300
            | Architecture::Ft32
            | Architecture::Moxie
            | Architecture::Xtensa
            | Architecture::Or1k
            | Architecture::Nds32
            | Architecture::Rx
            | Architecture::Rl78
            | Architecture::Tic6x
            | Architecture::TilePro
            | Architecture::Vax,
            RelocKind::Absolute32,
            4,
        ) => 1,
        (Architecture::Xtensa, RelocKind::Relative32, 4) => 14,
        (
            Architecture::Ip2k
            | Architecture::Iq2000
            | Architecture::Kvx
            | Architecture::Metag
            | Architecture::Mt
            | Architecture::Pru
            | Architecture::Spu
            | Architecture::TileGx,
            RelocKind::Absolute32,
            4,
        ) => 2,
        (Architecture::TileGx, RelocKind::Absolute64, 8) => 1,
        (Architecture::Mmix, RelocKind::Absolute64, 8) => 4,
        (Architecture::M32r, RelocKind::Absolute32, 4) => 34,
        (Architecture::M32r, RelocKind::Relative32, 4) => 45,
        (Architecture::Mep, RelocKind::Absolute32, 4) => 4,
        (Architecture::Nios2, RelocKind::Absolute32, 4) => 12,
        (Architecture::V850, RelocKind::Absolute32, 4) => 5,
        (Architecture::Z80, RelocKind::Absolute32, 4) => 7,
        (Architecture::Wasm32 | Architecture::Wasm64, RelocKind::Absolute32, 4) => 4,
        (Architecture::Wasm32 | Architecture::Wasm64, RelocKind::Absolute64, 8) => 13,
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    Ok(code)
}

/// Returns the fixed-width NOP instruction bytes for code alignment on non-x86 architectures.
///
/// Returns `None` for x86/x86-64 (which use multi-byte GNU NOPs) and for architectures that
/// fall back to single-byte `0x00` padding.
pub(crate) fn fixed_nop_pattern(arch: Architecture, big_endian: bool) -> Option<&'static [u8]> {
    match arch {
        Architecture::Aarch64 => Some(&[0x1f, 0x20, 0x03, 0xd5]),
        Architecture::Arm => Some(if big_endian {
            &[0xe3, 0x20, 0xf0, 0x00]
        } else {
            &[0x00, 0xf0, 0x20, 0xe3]
        }),
        Architecture::Riscv32 | Architecture::Riscv64 => Some(&[0x13, 0x00, 0x00, 0x00]),
        Architecture::Mips | Architecture::Mips64 => Some(&[0x00, 0x00, 0x00, 0x00]),
        Architecture::PowerPc | Architecture::PowerPc64 => Some(if big_endian {
            &[0x60, 0x00, 0x00, 0x00]
        } else {
            &[0x00, 0x00, 0x00, 0x60]
        }),
        Architecture::S390x => Some(&[0x07, 0x00]),
        Architecture::Sparc | Architecture::Sparc64 => Some(&[0x01, 0x00, 0x00, 0x00]),
        Architecture::LoongArch32 | Architecture::LoongArch64 => Some(&[0x00, 0x00, 0x40, 0x03]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{ElfConfig, elf_arch_profile, elf_reloc_type, fixed_nop_pattern};
    use crate::alloc_prelude::*;
    use crate::consts::{
        EHDR_SIZE, EHDR32_SIZE, ELFCLASS32, ELFCLASS64, ELFDATA2LSB, ELFDATA2MSB, REL32_SIZE,
        REL64_SIZE, RELA_SIZE, RELA32_SIZE, SHDR_SIZE, SHDR32_SIZE, SHT_REL, SHT_RELA, SYM_SIZE,
        SYM32_SIZE,
    };
    use crate::error::ErrorKind;
    use stratum_oir::{Architecture, Endianness, PtrWidth, RelocKind, TargetSpec};

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven test exercises every modeled ELF64, ELF32, and rejected architecture"
    )]
    fn elf_profiles_cover_all_64_32_and_rejected_architectures() {
        let elf64_specs = [
            (TargetSpec::x86_64(), 62, true),
            (TargetSpec::aarch64(), 183, true),
            (TargetSpec::aarch64_be(), 183, true),
            (TargetSpec::riscv64(), 243, true),
            (TargetSpec::loongarch64(), 258, true),
            (TargetSpec::mips64(), 8, true),
            (TargetSpec::mips64el(), 8, true),
            (TargetSpec::powerpc64(), 21, true),
            (TargetSpec::powerpc64le(), 21, true),
            (TargetSpec::s390x(), 22, true),
            (TargetSpec::sparc64(), 43, true),
            (TargetSpec::alpha(), 41, true),
            (TargetSpec::alpha_be(), 41, true),
            (TargetSpec::ia64(), 50, true),
            (TargetSpec::parisc64(), 15, true),
            (TargetSpec::bpf(), 247, false),
            (TargetSpec::bpfeb(), 247, false),
            (TargetSpec::kvx(), 256, true),
            (TargetSpec::mmix(), 80, true),
            (TargetSpec::tilegx(), 191, true),
            (TargetSpec::wasm64(), 0x4157, true),
        ];
        for (spec, expected_machine, expected_rela) in elf64_specs {
            let cfg = ElfConfig::from_spec(spec, None).unwrap();
            assert!(cfg.is_64, "{:?}", spec.arch);
            assert_eq!(cfg.e_machine, expected_machine);
            assert_eq!(cfg.uses_rela, expected_rela);
            assert_eq!(cfg.ei_class(), ELFCLASS64);
            assert_eq!(
                cfg.ei_data(),
                if spec.endian == Endianness::Big {
                    ELFDATA2MSB
                } else {
                    ELFDATA2LSB
                }
            );
            assert_eq!(cfg.ehdr_size(), EHDR_SIZE);
            assert_eq!(cfg.shdr_size(), SHDR_SIZE);
            assert_eq!(cfg.sym_size(), SYM_SIZE);
            assert_eq!(cfg.word_align(), 8);
            assert_eq!(
                cfg.reloc_entry_size(),
                if expected_rela { RELA_SIZE } else { REL64_SIZE }
            );
            assert_eq!(
                cfg.reloc_section_type(),
                if expected_rela { SHT_RELA } else { SHT_REL }
            );
            assert_eq!(
                cfg.reloc_section_prefix(),
                if expected_rela { ".rela" } else { ".rel" }
            );
        }

        let elf32_specs = [
            (TargetSpec::x86(), 3, false),
            (TargetSpec::arm(), 40, false),
            (
                TargetSpec::new(Architecture::Arm, Endianness::Big, PtrWidth::W32),
                40,
                false,
            ),
            (TargetSpec::mips(), 8, false),
            (TargetSpec::mipsel(), 8, false),
            (TargetSpec::score(), 135, false),
            (TargetSpec::riscv32(), 243, true),
            (TargetSpec::loongarch32(), 258, true),
            (TargetSpec::powerpc(), 20, true),
            (TargetSpec::sparc(), 2, true),
            (TargetSpec::parisc(), 15, true),
            (TargetSpec::m68k(), 4, true),
            (TargetSpec::superh(), 42, true),
            (TargetSpec::avr(), 83, true),
            (TargetSpec::msp430(), 105, true),
            (TargetSpec::xtensa(), 94, true),
            (TargetSpec::microblaze(), 189, true),
            (TargetSpec::csky(), 252, true),
            (TargetSpec::arc(), 195, true),
            (TargetSpec::bfin(), 106, true),
            (TargetSpec::cr16(), 177, true),
            (TargetSpec::cris(), 76, true),
            (TargetSpec::crx(), 114, true),
            (TargetSpec::d10v(), 85, true),
            (TargetSpec::d30v(), 86, true),
            (TargetSpec::dlx(), 0x5aa5, true),
            (TargetSpec::epiphany(), 0x1223, true),
            (TargetSpec::fr30(), 84, true),
            (TargetSpec::frv(), 0x5441, true),
            (TargetSpec::ft32(), 222, true),
            (TargetSpec::h8300(), 46, true),
            (TargetSpec::hexagon(), 164, true),
            (TargetSpec::ip2k(), 101, true),
            (TargetSpec::iq2000(), 0xfeba, true),
            (TargetSpec::lm32(), 138, true),
            (TargetSpec::m32c(), 120, true),
            (TargetSpec::m32r(), 88, true),
            (TargetSpec::m68hc11(), 70, true),
            (TargetSpec::mcore(), 39, true),
            (TargetSpec::mep(), 0xf00d, true),
            (TargetSpec::metag(), 174, true),
            (TargetSpec::mn10200(), 90, true),
            (TargetSpec::mn10300(), 89, true),
            (TargetSpec::moxie(), 223, true),
            (TargetSpec::mt(), 0x2530, true),
            (TargetSpec::nds32(), 167, true),
            (TargetSpec::nios2(), 113, true),
            (TargetSpec::ns32k(), 97, true),
            (TargetSpec::or1k(), 92, true),
            (TargetSpec::pj(), 91, true),
            (TargetSpec::pru(), 144, true),
            (TargetSpec::rl78(), 197, true),
            (TargetSpec::rx(), 173, true),
            (TargetSpec::s12z(), 0x4def, true),
            (TargetSpec::spu(), 23, true),
            (TargetSpec::tic6x(), 140, true),
            (TargetSpec::tilepro(), 188, true),
            (TargetSpec::v850(), 87, true),
            (TargetSpec::vax(), 75, true),
            (TargetSpec::visium(), 221, true),
            (TargetSpec::wasm32(), 0x4157, true),
            (TargetSpec::xgate(), 115, true),
            (TargetSpec::xstormy16(), 0xad45, true),
            (TargetSpec::z80(), 220, true),
            (TargetSpec::mcs51(), 165, true),
            (TargetSpec::mcs48(), 0x8048, true),
        ];
        for (spec, expected_machine, expected_rela) in elf32_specs {
            let cfg = ElfConfig::from_spec(spec, None).unwrap();
            assert!(!cfg.is_64, "{:?}", spec.arch);
            assert_eq!(cfg.e_machine, expected_machine);
            assert_eq!(cfg.uses_rela, expected_rela);
            assert_eq!(cfg.ei_class(), ELFCLASS32);
            assert_eq!(cfg.ehdr_size(), EHDR32_SIZE);
            assert_eq!(cfg.shdr_size(), SHDR32_SIZE);
            assert_eq!(cfg.sym_size(), SYM32_SIZE);
            assert_eq!(cfg.word_align(), 4);
            assert_eq!(
                cfg.reloc_entry_size(),
                if expected_rela {
                    RELA32_SIZE
                } else {
                    REL32_SIZE
                }
            );
        }

        // Architecture::Other valid & overflow
        assert_eq!(
            elf_arch_profile(Architecture::Other(0x1234), PtrWidth::W64).unwrap(),
            (true, 0x1234, true)
        );
        assert_eq!(
            elf_arch_profile(Architecture::Other(0x1234), PtrWidth::W32).unwrap(),
            (false, 0x1234, true)
        );
        assert_eq!(
            elf_arch_profile(Architecture::Other(0x1_0000), PtrWidth::W32)
                .unwrap_err()
                .kind,
            ErrorKind::FieldOverflow
        );

        // Non-ELF architectures rejected
        for arch in [
            Architecture::Tic30,
            Architecture::Tic4x,
            Architecture::Tic54x,
            Architecture::Z8k,
            Architecture::Pdp11,
            Architecture::M6800,
            Architecture::M6805,
            Architecture::M6809,
            Architecture::I8085,
            Architecture::Mos6502,
            Architecture::Wdc65816,
        ] {
            assert_eq!(
                elf_arch_profile(arch, PtrWidth::W32).unwrap_err().kind,
                ErrorKind::Unsupported
            );
        }

        // Explicit e_flags override and write_word_bounded (32-bit clamping and 64-bit)
        let arm_cfg = ElfConfig::from_spec(TargetSpec::arm(), Some(0x1234)).unwrap();
        assert_eq!(arm_cfg.e_flags, 0x1234);
        let mut buf = Vec::new();
        arm_cfg.write_word_bounded(&mut buf, u64::from(u32::MAX) + 1);
        assert_eq!(buf, u32::MAX.to_le_bytes());
        buf.clear();
        let be64 = ElfConfig::from_spec(TargetSpec::s390x(), None).unwrap();
        be64.write_word_bounded(&mut buf, 0x0102_0304_0506_0708);
        assert_eq!(buf, 0x0102_0304_0506_0708_u64.to_be_bytes());
        buf.clear();
        be64.write_u16(&mut buf, 0x1234);
        be64.write_u32(&mut buf, 0x1234_5678);
        be64.write_u64(&mut buf, 0x0102_0304_0506_0708);
        be64.write_i32(&mut buf, -1);
        be64.write_i64(&mut buf, -2);
        assert_eq!(buf.len(), 2 + 4 + 8 + 4 + 8);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven test verifies ELF relocation type codes across all supported architectures"
    )]
    fn elf_reloc_type_covers_all_architectures_and_error_paths() {
        let cases = [
            (Architecture::X86_64, RelocKind::Absolute64, 8, 1),
            (Architecture::X86_64, RelocKind::Relative32, 4, 2),
            (Architecture::X86_64, RelocKind::PltRelative, 4, 4),
            (Architecture::X86_64, RelocKind::GotRelative, 4, 9),
            (Architecture::X86_64, RelocKind::Absolute32, 4, 10),
            (Architecture::X86_64, RelocKind::Absolute32, 2, 12),
            (Architecture::X86_64, RelocKind::Relative32, 2, 13),
            (Architecture::X86_64, RelocKind::Absolute32, 1, 14),
            (Architecture::X86_64, RelocKind::Relative32, 1, 15),
            (Architecture::X86_64, RelocKind::Relative64, 8, 24),
            (Architecture::X86, RelocKind::Absolute32, 4, 1),
            (Architecture::X86, RelocKind::Relative32, 4, 2),
            (Architecture::X86, RelocKind::GotRelative, 4, 3),
            (Architecture::X86, RelocKind::PltRelative, 4, 4),
            (Architecture::X86, RelocKind::Absolute32, 2, 20),
            (Architecture::X86, RelocKind::Relative32, 2, 21),
            (Architecture::X86, RelocKind::Absolute32, 1, 22),
            (Architecture::X86, RelocKind::Relative32, 1, 23),
            (Architecture::Aarch64, RelocKind::Absolute64, 8, 257),
            (Architecture::Aarch64, RelocKind::Absolute32, 4, 258),
            (Architecture::Aarch64, RelocKind::Absolute32, 2, 259),
            (Architecture::Aarch64, RelocKind::Relative64, 8, 260),
            (Architecture::Aarch64, RelocKind::Relative32, 4, 261),
            (Architecture::Aarch64, RelocKind::Relative32, 2, 262),
            (Architecture::Aarch64, RelocKind::PltRelative, 4, 283),
            (Architecture::Aarch64, RelocKind::GotRelative, 4, 311),
            (Architecture::Arm, RelocKind::Absolute32, 4, 2),
            (Architecture::Arm, RelocKind::Relative32, 4, 3),
            (Architecture::Arm, RelocKind::Absolute32, 2, 5),
            (Architecture::Arm, RelocKind::Absolute32, 1, 8),
            (Architecture::Arm, RelocKind::GotRelative, 4, 26),
            (Architecture::Arm, RelocKind::PltRelative, 4, 27),
            (Architecture::Riscv64, RelocKind::Absolute32, 4, 1),
            (Architecture::Riscv64, RelocKind::Absolute64, 8, 2),
            (Architecture::Riscv32, RelocKind::PltRelative, 4, 19),
            (Architecture::Riscv32, RelocKind::GotRelative, 4, 20),
            (Architecture::Riscv64, RelocKind::Relative32, 4, 57),
            (Architecture::LoongArch64, RelocKind::Absolute32, 4, 1),
            (Architecture::LoongArch64, RelocKind::Absolute64, 8, 2),
            (Architecture::LoongArch32, RelocKind::PltRelative, 4, 66),
            (Architecture::LoongArch32, RelocKind::GotRelative, 4, 75),
            (Architecture::LoongArch64, RelocKind::Relative32, 4, 99),
            (Architecture::LoongArch64, RelocKind::Relative64, 8, 109),
            (Architecture::Mips, RelocKind::Absolute32, 4, 2),
            (Architecture::Mips, RelocKind::GotRelative, 4, 9),
            (Architecture::Mips64, RelocKind::PltRelative, 4, 11),
            (Architecture::Mips64, RelocKind::Absolute64, 8, 18),
            (Architecture::Mips64, RelocKind::Relative32, 4, 248),
            (Architecture::PowerPc, RelocKind::Absolute32, 4, 1),
            (Architecture::PowerPc, RelocKind::Absolute32, 2, 3),
            (Architecture::PowerPc, RelocKind::GotRelative, 4, 14),
            (Architecture::PowerPc64, RelocKind::PltRelative, 4, 18),
            (Architecture::PowerPc64, RelocKind::Relative32, 4, 26),
            (Architecture::PowerPc64, RelocKind::Absolute64, 8, 38),
            (Architecture::PowerPc64, RelocKind::Relative64, 8, 44),
            (Architecture::S390x, RelocKind::Absolute32, 1, 1),
            (Architecture::S390x, RelocKind::Absolute32, 2, 2),
            (Architecture::S390x, RelocKind::Absolute32, 4, 4),
            (Architecture::S390x, RelocKind::Relative32, 4, 5),
            (Architecture::S390x, RelocKind::GotRelative, 4, 10),
            (Architecture::S390x, RelocKind::PltRelative, 4, 11),
            (Architecture::S390x, RelocKind::Absolute64, 8, 22),
            (Architecture::S390x, RelocKind::Relative64, 8, 23),
            (Architecture::Sparc, RelocKind::Absolute32, 1, 1),
            (Architecture::Sparc, RelocKind::Absolute32, 2, 2),
            (Architecture::Sparc, RelocKind::Absolute32, 4, 3),
            (Architecture::Sparc, RelocKind::Relative32, 4, 6),
            (Architecture::Sparc64, RelocKind::PltRelative, 4, 7),
            (Architecture::Sparc64, RelocKind::GotRelative, 4, 15),
            (Architecture::Sparc64, RelocKind::Absolute64, 8, 32),
            (Architecture::Sparc64, RelocKind::Relative64, 8, 46),
            (Architecture::Alpha, RelocKind::Absolute32, 4, 1),
            (Architecture::Alpha, RelocKind::Absolute64, 8, 2),
            (Architecture::Alpha, RelocKind::Relative32, 4, 10),
            (Architecture::Alpha, RelocKind::Relative64, 8, 11),
            (Architecture::Ia64, RelocKind::Absolute32, 4, 0x25),
            (Architecture::Ia64, RelocKind::Absolute64, 8, 0x27),
            (Architecture::Ia64, RelocKind::Relative32, 4, 0x4d),
            (Architecture::Ia64, RelocKind::Relative64, 8, 0x4f),
            (Architecture::PaRisc, RelocKind::Absolute32, 4, 1),
            (Architecture::PaRisc, RelocKind::Relative32, 4, 9),
            (Architecture::PaRisc64, RelocKind::Relative64, 8, 72),
            (Architecture::PaRisc64, RelocKind::Absolute64, 8, 80),
            (Architecture::M68k, RelocKind::Absolute32, 4, 1),
            (Architecture::M68k, RelocKind::Absolute32, 2, 2),
            (Architecture::M68k, RelocKind::Absolute32, 1, 3),
            (Architecture::M68k, RelocKind::Relative32, 4, 4),
            (Architecture::SuperH, RelocKind::Absolute32, 4, 1),
            (Architecture::SuperH, RelocKind::Relative32, 4, 2),
            (Architecture::Avr, RelocKind::Absolute32, 4, 1),
            (Architecture::Avr, RelocKind::Absolute32, 2, 4),
            (Architecture::Msp430, RelocKind::Absolute32, 4, 1),
            (Architecture::Msp430, RelocKind::Absolute32, 2, 3),
            (Architecture::Bpf, RelocKind::Absolute64, 8, 2),
            (Architecture::Bpf, RelocKind::Absolute32, 4, 3),
            (Architecture::Csky, RelocKind::Absolute32, 4, 1),
            (Architecture::Csky, RelocKind::Relative32, 4, 5),
            (Architecture::Arc, RelocKind::Absolute32, 4, 4),
            (Architecture::Arc, RelocKind::Relative32, 4, 49),
            (Architecture::Bfin, RelocKind::Absolute32, 4, 0x12),
            (Architecture::Cr16, RelocKind::Absolute32, 4, 3),
            (Architecture::Crx, RelocKind::Absolute32, 4, 15),
            (Architecture::D10v, RelocKind::Absolute32, 4, 6),
            (Architecture::Hexagon, RelocKind::Relative32, 4, 31),
            (Architecture::D30v, RelocKind::Absolute32, 4, 12),
            (Architecture::Frv, RelocKind::Absolute32, 4, 1),
            (Architecture::Xtensa, RelocKind::Relative32, 4, 14),
            (Architecture::Ip2k, RelocKind::Absolute32, 4, 2),
            (Architecture::TileGx, RelocKind::Absolute64, 8, 1),
            (Architecture::Mmix, RelocKind::Absolute64, 8, 4),
            (Architecture::M32r, RelocKind::Absolute32, 4, 34),
            (Architecture::M32r, RelocKind::Relative32, 4, 45),
            (Architecture::Mep, RelocKind::Absolute32, 4, 4),
            (Architecture::Nios2, RelocKind::Absolute32, 4, 12),
            (Architecture::V850, RelocKind::Absolute32, 4, 5),
            (Architecture::Z80, RelocKind::Absolute32, 4, 7),
            (Architecture::Wasm32, RelocKind::Absolute32, 4, 4),
            (Architecture::Wasm64, RelocKind::Absolute64, 8, 13),
            (Architecture::Other(0), RelocKind::Other(77), 4, 77),
        ];
        for (arch, kind, width, expected) in cases {
            assert_eq!(elf_reloc_type(arch, kind, width).unwrap(), expected);
        }
        assert_eq!(
            elf_reloc_type(Architecture::Avr, RelocKind::Relative64, 8)
                .unwrap_err()
                .kind,
            ErrorKind::Unsupported
        );
    }

    #[test]
    fn fixed_nop_patterns_match_architectures() {
        assert_eq!(
            fixed_nop_pattern(Architecture::Aarch64, false),
            Some(&[0x1f, 0x20, 0x03, 0xd5][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::Arm, false),
            Some(&[0x00, 0xf0, 0x20, 0xe3][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::Arm, true),
            Some(&[0xe3, 0x20, 0xf0, 0x00][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::Riscv64, false),
            Some(&[0x13, 0x00, 0x00, 0x00][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::Mips, true),
            Some(&[0x00, 0x00, 0x00, 0x00][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::PowerPc, true),
            Some(&[0x60, 0x00, 0x00, 0x00][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::PowerPc64, false),
            Some(&[0x00, 0x00, 0x00, 0x60][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::S390x, true),
            Some(&[0x07, 0x00][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::Sparc64, true),
            Some(&[0x01, 0x00, 0x00, 0x00][..])
        );
        assert_eq!(
            fixed_nop_pattern(Architecture::LoongArch64, false),
            Some(&[0x00, 0x00, 0x40, 0x03][..])
        );
        assert_eq!(fixed_nop_pattern(Architecture::Avr, false), None);
    }
}
