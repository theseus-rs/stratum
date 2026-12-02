#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, FamilyMetadata, Instruction, IsaFamily, Result, TableProvenance, TargetBackend,
};

mod codec;
mod codec_data;

#[derive(Debug, Clone, Copy)]
pub(crate) struct OperandData {
    pub(crate) name: &'static str,
    pub(crate) kind: &'static str,
    pub(crate) bits: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FormData {
    pub(crate) opcode: u32,
    pub(crate) mnemonic: &'static str,
    pub(crate) syntax: &'static str,
    pub(crate) minimum_size: u8,
    pub(crate) mask: u128,
    pub(crate) value: u128,
    pub(crate) encoding_bits: &'static str,
    pub(crate) source: &'static str,
    pub(crate) operands: &'static [OperandData],
}

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "M32C/80 Series Software Manual",
        license: "Official Renesas vendor manual; derived neutral facts only",
        baseline: "Rev. 1.00, May 31, 2006, REJ09B0319-0100; PDF SHA-256 f8c939dfba6ca6d6653e3bf713d6975fd570232840186b9f088fbe1b6f796427",
    },
    TableProvenance {
        source: "Stratum first-party M32C/80 codec and generated neutral inventory",
        license: "Apache-2.0 OR MIT",
        baseline: "Reviewed Chapters 2, 3, and 4.2 machine facts; generated form data is reproducible from docs/provenance/cleanroom/m32c.toml",
    },
];

/// Metadata for the complete reviewed M32C/80 instruction-code inventory.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::M32c,
    aliases: &["m32c", "m16c"],
    modes: &["m32c80"],
    features: &["base"],
    operand_kinds: &[
        "register",
        "immediate",
        "expression",
        "memory",
        "condition_code",
        "mask",
        "target_specific",
        "raw",
    ],
    provenance: PROVENANCE,
    instruction_forms: 203,
};

/// Complete M32C/80 backend for the 203 reviewed Chapter 4.2 forms.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the reviewed instruction-form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        codec_data::FORMS.len()
    }

    /// Returns backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::M32c
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        codec::encode_instruction(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        codec::decode_instruction(module, bytes)
    }
}

/// Creates the complete reviewed backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

#[cfg(test)]
mod tests {
    use super::{Backend, METADATA, backend};
    use stratum_asm::{AsmModule, AsmTarget, Instruction, IsaFamily, TargetBackend};

    #[test]
    fn public_backend_entry_points_round_trip_hello_world_nop() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::M32c);
        assert_eq!(backend.instruction_count(), 203);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(Backend::new().instruction_count(), 203);

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::M32c));
        let instruction = Instruction::new(138, module.intern("nop").unwrap());
        let bytes = backend.encode_instruction(&module, &instruction).unwrap();
        assert_eq!(bytes, [0xde]);
        let (decoded, used) = backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(used, 1);
        assert_eq!(decoded.opcode, 138);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), "nop");
    }
}
