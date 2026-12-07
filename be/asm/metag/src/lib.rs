#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;
mod dsp;
mod fpu;
mod regs;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, StaticInstructionDef,
    TableProvenance, TargetBackend,
};

const ALIASES: &[&str] = &["metag", "meta", "metag-elf", "metag-unknown-elf"];

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Imagination MetaG neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 32-bit little-endian MetaG ISA specification covering data/address ALU, control flow, memory, cache, multi-register, XFR, FPU, and DSP forms",
    },
    TableProvenance {
        source: "Stratum first-party MetaG backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 32-bit little-endian MetaG encoder/decoder covering core, FPU, and DSP extensions plus raw insn32/insn8 preservation fallback",
    },
];

/// Total number of structured `MetaG` instruction forms (97 core ALU + 55 control/memory/system +
/// 50 FPU + 68 DSP) plus `insn32` and `insn8` raw fallbacks.
pub const INSTRUCTION_FORMS: usize = 272;

/// Representative smoke-test instruction definitions for the `MetaG` backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0xA0FF_FFFE,
        mnemonic: "nop",
        operands: &[],
        little: &[0xFE, 0xFF, 0xFF, 0xA0],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xA3FF_FFFF,
        mnemonic: "rti",
        operands: &[],
        little: &[0xFF, 0xFF, 0xFF, 0xA3],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xA37F_FFFF,
        mnemonic: "rth",
        operands: &[],
        little: &[0xFF, 0xFF, 0x7F, 0xA3],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xA800_0000,
        mnemonic: "lock0",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0xA8],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xA800_0001,
        mnemonic: "lock1",
        operands: &[],
        little: &[0x01, 0x00, 0x00, 0xA8],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xA800_0003,
        mnemonic: "lock2",
        operands: &[],
        little: &[0x03, 0x00, 0x00, 0xA8],
        big: None,
    },
];

/// Metadata for the structured `MetaG` backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Metag,
    aliases: ALIASES,
    modes: &["meta", "metac21"],
    features: &[
        "little-endian",
        "fixed-32",
        "dual-unit",
        "fpu-metac21",
        "dsp-metac21",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "control-register",
        "port-register",
        "fpu-register",
        "dsp-accumulator",
        "dsp-template",
        "dsp-ram-pointer",
        "memory",
        "immediate",
        "raw-word",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// `MetaG` structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the `MetaG` backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Metag
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the `MetaG` backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        codec::encode(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        codec::decode(module, bytes)
    }
}

/// Returns the `MetaG` backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::codec::{MEM_NO_UPDATE, MEM_POST_DEC, MEM_POST_UPDATE, MEM_PRE_DEC, MEM_PRE_UPDATE};
    use super::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};

    include!("../tests/support/codec_suite.rs");
}
