#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    OperandKind as StaticOperandKind, Result, StaticInstructionDef, TableCodecBackend,
    TableProvenance, TargetBackend,
};

mod generated;

const RAW_FORMS: usize = 2;
const RAW16_MNEMONICS: &[&str] = &["insn16", ".short"];
const RAW32_MNEMONICS: &[&str] = &["insn32", ".word", ".long"];
const RAW_INFER_MNEMONICS: &[&str] = &["insn", ".insn", ".inst"];

/// Thirty-one documented structured assignments and two exact-width raw forms.
pub const INSTRUCTION_FORMS: usize = generated::STRUCTURED_FORMS + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Analog Devices Blackfin Processor Programming Reference, Revision 2.2, Appendix C",
        license: "Public vendor specification terms; independently expressed neutral facts only; source copyright and terms remain with Analog Devices",
        baseline: "February 2013; Table C-22 sheets 1-3, printed pages C-142-C-144; reviewed PDF SHA-256 f07b8930875d892be5885b750580cd799ec9a64ea84764824942aafab752777f; manifest SHA-256 b8f6b5bad38794d627ac1013a952e462d09b55ad3830d9501366e2c77b9bc17f",
    },
    TableProvenance {
        source: "Stratum first-party Blackfin generated codec and adapter",
        license: "Apache-2.0 OR MIT",
        baseline: "Generated exclusively from be/asm/bfin/spec/blackfin-rev2.2-core16.tsv; validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "raw"];
const FEATURES: &[&str] = &[
    "blackfin-core16-system-control-cache",
    "interrupt-control",
    "indirect-control-flow",
    "condition-code-move",
    "cache-control",
    "raw",
];

/// Representative fixed forms for callers that inspect the compatibility seed table.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "rts",
        operands: &[],
        little: &[0x10, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 14,
        mnemonic: "jump",
        operands: &[StaticOperandKind::Register],
        little: &[0x50, 0x00],
        big: None,
    },
];

/// Metadata for the complete declared Blackfin core-16 system/control/cache scope.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Bfin,
    aliases: &["bfin", "blackfin", "bfin-unknown-elf"],
    modes: &["blackfin-core16-system-control-cache"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

const TABLE_BACKEND: TableCodecBackend = TableCodecBackend::new(IsaFamily::Bfin, generated::FORMS);

/// Complete backend for the declared Blackfin Revision 2.2 core-16 scope.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Bfin
    }

    /// Returns the public structured-plus-raw form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns family metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        if let Some(encoding) = &instruction.encoding {
            if !matches!(encoding.bytes.len(), 2 | 4) {
                return Err(Error::Malformed("Blackfin preserved instruction width"));
            }
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?.to_ascii_lowercase();
        if RAW16_MNEMONICS.contains(&mnemonic.as_str()) {
            return encode_raw(&instruction.operands, Some(2));
        }
        if RAW32_MNEMONICS.contains(&mnemonic.as_str()) {
            return encode_raw(&instruction.operands, Some(4));
        }
        if RAW_INFER_MNEMONICS.contains(&mnemonic.as_str()) {
            return encode_raw(&instruction.operands, None);
        }
        TABLE_BACKEND.encode_instruction(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(raw) = bytes.get(..2) else {
            return Ok(None);
        };
        if let Some(decoded) = TABLE_BACKEND.decode_instruction(module, raw)? {
            return Ok(Some(decoded));
        }
        decoded_raw16(module, raw).map(Some)
    }
}

/// Creates the Blackfin backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

fn encode_raw(operands: &[Operand], requested: Option<usize>) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Unsupported("Blackfin raw instruction operand form"));
    };
    let value = match operand {
        Operand::Immediate(expression) | Operand::Expression(expression) => {
            raw_integer(expression)?
        }
        _ => return Err(Error::Unsupported("Blackfin raw instruction operand")),
    };
    let value =
        u32::try_from(value).map_err(|_| Error::ValueOutOfRange("Blackfin raw instruction"))?;
    let width = requested.unwrap_or_else(|| if u16::try_from(value).is_ok() { 2 } else { 4 });
    if width == 2 {
        return u16::try_from(value)
            .map(u16::to_le_bytes)
            .map(|bytes| bytes.to_vec())
            .map_err(|_| Error::ValueOutOfRange("Blackfin raw halfword"));
    }
    if width == 4 {
        return Ok(value.to_le_bytes().to_vec());
    }
    Err(Error::Malformed("Blackfin raw instruction width"))
}

const fn raw_integer(expression: &Expr) -> Result<i128> {
    match expression {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("Blackfin relocatable raw instruction")),
    }
}

fn decoded_raw16(module: &mut AsmModule, raw: &[u8]) -> Result<(Instruction, usize)> {
    let raw: [u8; 2] = raw
        .try_into()
        .map_err(|_| Error::Malformed("Blackfin raw halfword"))?;
    let mnemonic = module.intern("insn16")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(
            u16::from_le_bytes(raw),
        ))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    Ok((instruction, 2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use stratum_asm::{
        CodecEndianness, CodecInstructionDef, OperandCodec, OperandKind, Register, ValueCodec,
    };
    use stratum_oir::TargetSpec;

    macro_rules! must {
        ($result:expr) => {
            match $result {
                Ok(value) => value,
                Err(error) => panic!("unexpected error: {error:?}"),
            }
        };
    }

    macro_rules! some {
        ($option:expr) => {
            match $option {
                Some(value) => value,
                None => panic!("expected Some"),
            }
        };
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::bfin())
    }

    fn register(module: &mut AsmModule, prefix: &str, class: &str, index: u16) -> Operand {
        let name = must!(module.intern(&alloc::format!("{prefix}{index}")));
        let class = must!(module.intern(class));
        Operand::Register(Register {
            name,
            class: Some(class),
            index: Some(index),
        })
    }

    fn instruction(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Instruction {
        let mnemonic = must!(module.intern(mnemonic));
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        instruction
    }

    fn register_instruction(
        module: &mut AsmModule,
        mnemonic: &str,
        prefix: &str,
        class: &str,
        index: u16,
    ) -> Instruction {
        let operand = register(module, prefix, class, index);
        instruction(module, mnemonic, vec![operand])
    }

    fn representative_operands(module: &mut AsmModule, form: &CodecInstructionDef) -> Vec<Operand> {
        let mut result = Vec::new();
        for operand in form.operands {
            match operand.kind {
                OperandKind::Register => {
                    let value = some!(operand.value.as_ref());
                    let index = value.allowed.last().copied().unwrap_or(7);
                    let index = u16::try_from(index).unwrap();
                    let class = some!(value.register_class);
                    result.push(register(module, value.register_prefix, class, index));
                }
                OperandKind::Immediate => result.push(Operand::Immediate(Expr::Integer(15))),
                _ => result.push(Operand::Opaque(module.intern("sample").unwrap())),
            }
        }
        result
    }

    #[test]
    fn generator_reproduces_checked_artifact() {
        let output = must!(
            std::process::Command::new("python3")
                .env_remove("RUSTUP_TOOLCHAIN")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/generate_codec_data.py"
                ))
                .output()
        );
        assert!(output.status.success());
        assert_eq!(output.stdout, include_bytes!("generated.rs"));
    }

    #[test]
    fn manifest_exactly_matches_generated_assignments() {
        let manifest = include_str!("../spec/blackfin-rev2.2-core16.tsv");
        let rows: Vec<_> = manifest
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(rows.len(), generated::STRUCTURED_FORMS);
        for (row, form) in rows.iter().zip(generated::FORMS) {
            let columns: Vec<_> = row.split('\t').collect();
            assert_eq!(columns.len(), 7);
            let opcode = some!(columns.first());
            let mnemonic = some!(columns.get(1));
            let mask = some!(some!(columns.get(2)).strip_prefix("0x"));
            let value = some!(some!(columns.get(3)).strip_prefix("0x"));
            assert_eq!(must!(opcode.parse::<u32>()), form.opcode);
            assert_eq!(*mnemonic, form.mnemonic);
            assert_eq!(must!(u128::from_str_radix(mask, 16)), form.mask);
            assert_eq!(must!(u128::from_str_radix(value, 16)), form.value);
        }
    }

    #[test]
    fn every_structured_form_round_trips_without_cached_bytes() {
        assert_eq!(INSTRUCTION_FORMS, 33);
        for form in generated::FORMS {
            let mut module = module();
            let operands = representative_operands(&mut module, form);
            let instruction = instruction(&mut module, form.mnemonic, operands);
            let bytes = must!(backend().encode_instruction(&module, &instruction));
            assert_eq!(bytes.len(), 2, "{}", form.mnemonic);
            let (mut decoded, consumed) =
                some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(consumed, 2, "{}", form.mnemonic);
            assert_eq!(must!(module.resolve(decoded.mnemonic)), form.mnemonic);
            decoded.encoding = None;
            assert_eq!(
                must!(backend().encode_instruction(&module, &decoded)),
                bytes
            );
        }
    }

    #[test]
    fn exhaustive_halfword_classification_is_lossless() {
        let mut module = module();
        for word in 0_u16..=u16::MAX {
            let bytes = word.to_le_bytes();
            let (mut decoded, consumed) =
                some!(must!(backend().decode_instruction(&mut module, &bytes)));
            assert_eq!(consumed, 2);
            let structured = generated::FORMS.iter().any(|form| {
                let matched = u128::from(word) & form.mask == form.value;
                matched && (form.mnemonic != "testset" || word & 7 <= 5)
            });
            assert_eq!(
                some!(decoded.encoding.as_ref()).canonical,
                structured,
                "{word:#06x}"
            );
            decoded.encoding = None;
            assert_eq!(
                must!(backend().encode_instruction(&module, &decoded)),
                bytes,
                "{word:#06x}"
            );
        }
    }

    #[test]
    fn selector_boundaries_and_register_classes_are_enforced() {
        let mut module = module();
        for index in 0..=7 {
            let jump = register_instruction(&mut module, "jump", "p", "preg", index);
            assert_eq!(
                must!(backend().encode_instruction(&module, &jump)),
                [0x50 | u8::try_from(index).unwrap_or(0), 0x00]
            );
        }
        for value in 0..=15 {
            let raise = instruction(
                &mut module,
                "raise",
                vec![Operand::Immediate(Expr::Integer(value))],
            );
            assert_eq!(
                must!(backend().encode_instruction(&module, &raise)),
                [0x90 | u8::try_from(value).unwrap_or(0), 0x00]
            );
        }
        let too_large = instruction(
            &mut module,
            "raise",
            vec![Operand::Immediate(Expr::Integer(16))],
        );
        assert!(backend().encode_instruction(&module, &too_large).is_err());

        for index in 0..=5 {
            let testset = register_instruction(&mut module, "testset", "p", "preg", index);
            assert!(backend().encode_instruction(&module, &testset).is_ok());
        }
        let reserved = register_instruction(&mut module, "testset", "p", "preg", 6);
        assert!(backend().encode_instruction(&module, &reserved).is_err());

        let wrong_class = register_instruction(&mut module, "jump", "r", "dreg", 3);
        assert!(backend().encode_instruction(&module, &wrong_class).is_err());
    }

    #[test]
    fn raw_widths_are_explicit_and_truncation_is_reported() {
        let mut module = module();
        let raw16 = instruction(
            &mut module,
            "insn16",
            vec![Operand::Immediate(Expr::Integer(0xbeef))],
        );
        assert_eq!(
            must!(backend().encode_instruction(&module, &raw16)),
            [0xef, 0xbe]
        );
        let raw32 = instruction(
            &mut module,
            "insn32",
            vec![Operand::Immediate(Expr::Integer(0xdead_beef))],
        );
        assert_eq!(
            must!(backend().encode_instruction(&module, &raw32)),
            [0xef, 0xbe, 0xad, 0xde]
        );
        let too_wide = instruction(
            &mut module,
            "insn32",
            vec![Operand::Immediate(Expr::Integer(0x1_0000_0000))],
        );
        assert!(backend().encode_instruction(&module, &too_wide).is_err());
        assert!(must!(backend().decode_instruction(&mut module, &[0x00])).is_none());
    }

    #[test]
    fn generated_builders_and_raw_defensive_paths_are_exercised() {
        const OPAQUE_CODEC: OperandCodec =
            OperandCodec::scalar(OperandKind::Opaque, ValueCodec::unsigned(&[]));
        const OPAQUE_OPERANDS: &[OperandCodec] = &[OPAQUE_CODEC];

        let runtime_backend = core::hint::black_box(Backend);
        assert_eq!(runtime_backend.family(), IsaFamily::Bfin);
        assert_eq!(runtime_backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(
            runtime_backend.metadata().instruction_forms,
            INSTRUCTION_FORMS
        );
        let (value, definition) = generated::exercise_builders();
        assert_eq!(value.register_prefix, "q");
        assert_eq!(value.register_class, Some("runtime-register"));
        assert_eq!(definition.opcode, 99);
        assert_eq!(definition.size, 2);

        let mut module = module();
        let mut cached = instruction(&mut module, "nop", Vec::new());
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0],
            canonical: false,
        });
        assert!(backend().encode_instruction(&module, &cached).is_err());
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must!(backend().encode_instruction(&module, &cached)),
            [0xaa, 0xbb]
        );

        let inferred16 = instruction(
            &mut module,
            "insn",
            vec![Operand::Immediate(Expr::Integer(0xffff))],
        );
        assert_eq!(
            must!(backend().encode_instruction(&module, &inferred16)).len(),
            2
        );
        let inferred32 = instruction(
            &mut module,
            "insn",
            vec![Operand::Immediate(Expr::Integer(0x1_0000))],
        );
        assert_eq!(
            must!(backend().encode_instruction(&module, &inferred32)).len(),
            4
        );

        assert!(encode_raw(&[], None).is_err());
        assert!(encode_raw(&[Operand::VectorLane(0)], None).is_err());
        assert!(encode_raw(&[Operand::Immediate(Expr::Integer(0))], Some(3)).is_err());
        assert!(encode_raw(&[Operand::Immediate(Expr::Integer(0x1_0000))], Some(2)).is_err());
        assert!(
            encode_raw(
                &[Operand::Expression(Expr::Symbol(
                    stratum_asm::Symbol::default(),
                ))],
                None,
            )
            .is_err()
        );
        assert!(decoded_raw16(&mut module, &[0]).is_err());

        let fake = CodecInstructionDef {
            opcode: 0,
            mnemonic: "fake",
            size: 2,
            endian: CodecEndianness::Little,
            mask: 0,
            value: 0,
            operands: OPAQUE_OPERANDS,
            mode: None,
            features: &[],
        };
        assert!(matches!(
            representative_operands(&mut module, &fake).as_slice(),
            [Operand::Opaque(_)]
        ));
    }
}
