#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, StaticInstructionDef,
    TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 3;

/// Total number of declared Epiphany instruction forms (structured forms plus raw preservation).
pub const INSTRUCTION_FORMS: usize = codec::STRUCTURED_FORMS + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Adapteva Epiphany (eCore) neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Variable 16-bit and 32-bit little-endian Epiphany ISA: branches, jumps/rts, displacement and indexed loads/stores, testset, immediate/conditional/special-register moves, ALU/shifts/bitfield, FPU/IALU2, system instructions, and raw preservation fallback",
    },
    TableProvenance {
        source: "Stratum first-party Epiphany backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Independent clean-room Rust encoder and decoder with cache-free round-trip verification",
    },
];

const OPERAND_KINDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base", "short-16", "long-32", "fpu", "ialu2", "testset", "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x01A2,
        mnemonic: "nop",
        operands: &[],
        little: &[0xA2, 0x01],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x0402_194F,
        mnemonic: "rts",
        operands: &[],
        little: &[0x4F, 0x19, 0x02, 0x04],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x000F_000F,
        mnemonic: "unimpl",
        operands: &[],
        little: &[0x0F, 0x00, 0x0F, 0x00],
        big: None,
    },
];

/// Metadata for the structured Epiphany backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Epiphany,
    aliases: &["epiphany", "epiphany32", "epiphany-unknown-elf"],
    modes: &["epiphany32"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Epiphany structured encoder and decoder backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Epiphany
    }

    /// Returns the total declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the Epiphany backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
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

/// Returns the Epiphany backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[cfg(test)]
mod tests {
    use crate as stratum_asm_epiphany;

    include!("../tests/common/mod.rs");
}
