#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const BUNDLE_SIZE: usize = 16;
const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["bundle", "insn", ".bundle", ".inst"];
const EMPTY_BUNDLE: [u8; BUNDLE_SIZE] = [0; BUNDLE_SIZE];
const ZERO_OPERAND: Operand = Operand::Immediate(Expr::Integer(0));
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of instruction forms exposed by the Intel IA-64 backend.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Intel Itanium Architecture Software Developer's Manual, Volume 3: Instruction Set Reference",
        license: "Public specification terms; neutral facts only; source copyright and terms remain with the publisher",
        baseline: "Revision 2.3, May 2010, document 323207; Volume 3 Chapter 4 Figure 4-1, printed page 3:293; reviewed PDF SHA-256 67cdd91b3d3781fc432fc1c2c1b31053d1f611ddc5064209431fc32029ffe6f2",
    },
    TableProvenance {
        source: "Stratum first-party IA-64 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Complete first-party bijection over the declared 128-bit raw-bundle domain; validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["immediate", "raw_byte"];

const FEATURES: &[&str] = &["raw-bundle-128", "raw"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 0,
    mnemonic: "bundle",
    operands: &[],
    little: &EMPTY_BUNDLE,
    big: Some(&EMPTY_BUNDLE),
}];

/// Family metadata (aliases, modes, features, and provenance) for Intel IA-64.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Ia64,
    aliases: &["ia64", "itanium", "itanium64"],
    modes: &["ia64-raw-bundle"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Intel IA-64 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Ia64
    }

    /// Returns the number of modeled instruction forms in this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the static `FamilyMetadata` for this backend.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        if let Some(encoding) = &instruction.encoding {
            if encoding.bytes.len() == BUNDLE_SIZE {
                return Ok(encoding.bytes.clone());
            }
            return Err(Error::Malformed("ia64 bundle width"));
        }

        let mnemonic = module.resolve(instruction.mnemonic)?;
        if !RAW_MNEMONICS.contains(&mnemonic) {
            return Err(Error::Unsupported("ia64 instruction encoding"));
        }
        encode_bundle(&instruction.operands)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        let Some(raw) = bytes.get(..BUNDLE_SIZE) else {
            return Ok(None);
        };
        let mut bundle = [0; BUNDLE_SIZE];
        bundle.copy_from_slice(raw);

        let mut instruction = Instruction::new(0, module.intern("bundle")?);
        instruction.features.push(module.intern("raw")?);
        let mut operands = Vec::with_capacity(BUNDLE_SIZE);
        for byte in bundle {
            operands.push(Operand::Immediate(Expr::Integer(i128::from(byte))));
        }
        instruction.operands = operands;
        instruction.encoding = Some(InstructionEncoding {
            bytes: bundle.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, BUNDLE_SIZE)))
    }
}

/// Constructs a new Intel IA-64 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

fn encode_bundle(operands: &[Operand]) -> Result<Vec<u8>> {
    match operands.len() {
        0 => Ok(EMPTY_BUNDLE.to_vec()),
        1 => encode_u128_operand(operands.first().unwrap_or(&ZERO_OPERAND)),
        2 => encode_halves(
            operands.first().unwrap_or(&ZERO_OPERAND),
            operands.get(1).unwrap_or(&ZERO_OPERAND),
        ),
        BUNDLE_SIZE => encode_byte_operands(operands),
        _ => Err(Error::Unsupported("ia64 raw bundle operands")),
    }
}

fn encode_u128_operand(operand: &Operand) -> Result<Vec<u8>> {
    let value = u128_operand(operand, "ia64 raw bundle")?;
    Ok(value.to_le_bytes().to_vec())
}

fn encode_halves(low: &Operand, high: &Operand) -> Result<Vec<u8>> {
    let low = u64_operand(low, "ia64 raw bundle low half")?;
    let high = u64_operand(high, "ia64 raw bundle high half")?;
    let value = u128::from(low) | (u128::from(high) << 64);
    Ok(value.to_le_bytes().to_vec())
}

fn encode_byte_operands(operands: &[Operand]) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(BUNDLE_SIZE);
    for operand in operands {
        let byte = u8_operand(operand, "ia64 raw bundle byte")?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn u128_operand(operand: &Operand, what: &'static str) -> Result<u128> {
    let value = operand_value(operand, what)?;
    u128::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn u64_operand(operand: &Operand, what: &'static str) -> Result<u64> {
    let value = operand_value(operand, what)?;
    u64::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn u8_operand(operand: &Operand, what: &'static str) -> Result<u8> {
    let value = operand_value(operand, what)?;
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Unsupported("ia64 raw bundle operand")),
    }
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

#[cfg(test)]
mod tests {
    use super::{BUNDLE_SIZE, INSTRUCTION_FORMS, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, Operand,
        TargetBackend,
    };

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(_) => std::process::abort(),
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

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Ia64))
    }

    #[test]
    fn backend_reports_its_public_family_metadata() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Ia64);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), super::METADATA);
    }

    fn instruction(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Instruction {
        let mnemonic = must!(module.intern(mnemonic));
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        instruction
    }

    #[test]
    fn every_byte_value_at_every_bundle_position_round_trips_cache_free() {
        assert_eq!(INSTRUCTION_FORMS, 1);
        let mut module = module();
        for position in 0..BUNDLE_SIZE {
            for value in 0..=u8::MAX {
                let operands = (0..BUNDLE_SIZE)
                    .map(|index| imm(i128::from(if index == position { value } else { 0 })))
                    .collect();
                let instruction = instruction(&mut module, "bundle", operands);
                let bytes = must!(backend().encode_instruction(&module, &instruction));
                let (mut decoded, consumed) =
                    some!(must!(backend().decode_instruction(&mut module, &bytes)));
                assert_eq!(consumed, BUNDLE_SIZE);
                assert!(!some!(decoded.encoding.as_ref()).canonical);
                decoded.encoding = None;
                assert_eq!(
                    must!(backend().encode_instruction(&module, &decoded)),
                    bytes
                );
            }
        }
    }

    #[test]
    fn all_raw_operand_conventions_and_boundaries_are_exact() {
        let mut module = module();
        let empty = instruction(&mut module, "bundle", Vec::new());
        assert_eq!(
            must!(backend().encode_instruction(&module, &empty)),
            [0; 16]
        );

        let scalar = instruction(&mut module, "insn", vec![imm(i128::MAX)]);
        assert_eq!(
            must!(backend().encode_instruction(&module, &scalar)),
            i128::MAX.cast_unsigned().to_le_bytes()
        );

        let halves = instruction(
            &mut module,
            ".bundle",
            vec![imm(i128::from(u64::MAX)), imm(i128::from(u64::MAX))],
        );
        assert_eq!(
            must!(backend().encode_instruction(&module, &halves)),
            [0xff; 16]
        );

        let bytes = instruction(&mut module, ".inst", vec![imm(0xa5); 16]);
        assert_eq!(
            must!(backend().encode_instruction(&module, &bytes)),
            [0xa5; 16]
        );

        for count in 3..BUNDLE_SIZE {
            let invalid = instruction(&mut module, "bundle", vec![imm(0); count]);
            assert!(backend().encode_instruction(&module, &invalid).is_err());
        }
        let negative = instruction(&mut module, "bundle", vec![imm(-1)]);
        assert!(backend().encode_instruction(&module, &negative).is_err());
        let byte_too_large = instruction(&mut module, "bundle", vec![imm(256); 16]);
        assert!(
            backend()
                .encode_instruction(&module, &byte_too_large)
                .is_err()
        );
        let unknown = instruction(&mut module, "nop", Vec::new());
        assert!(backend().encode_instruction(&module, &unknown).is_err());

        let bundle = must!(module.intern("bundle"));
        let mut preserved = Instruction::new(0, bundle);
        preserved.encoding = Some(InstructionEncoding {
            bytes: vec![0; 15],
            canonical: false,
        });
        assert!(backend().encode_instruction(&module, &preserved).is_err());
    }

    #[test]
    fn decoder_requires_and_consumes_exactly_one_bundle() {
        let mut module = module();
        for length in 0..BUNDLE_SIZE {
            assert!(must!(backend().decode_instruction(&mut module, &vec![0; length])).is_none());
        }
        let bytes: Vec<_> = (0_u8..17).collect();
        let (decoded, consumed) = some!(must!(backend().decode_instruction(&mut module, &bytes)));
        assert_eq!(consumed, BUNDLE_SIZE);
        assert_eq!(
            some!(decoded.encoding).bytes,
            some!(bytes.get(..BUNDLE_SIZE))
        );
    }
}
