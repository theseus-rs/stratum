#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Result, StaticInstructionDef, TableCodecBackend, TableProvenance, TargetBackend,
};

mod generated;

const RAW_FORMS: usize = 3;
const RAW16_MNEMONICS: &[&str] = &["insn16", ".short"];
const RAW32_MNEMONICS: &[&str] = &["insn32", ".word", ".long"];
const RAW48_MNEMONICS: &[&str] = &["insn48"];
const RAW_INFER_MNEMONICS: &[&str] = &["insn", ".insn", ".inst"];

/// Number of documented structured and lossless raw forms.
pub const INSTRUCTION_FORMS: usize = generated::STRUCTURED_FORMS + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (CompactRISC CR16C neutral architecture facts; see docs/provenance/cleanroom/cr16.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room 16/32/48-bit little-endian-halfword CR16C ISA specification covering 270 assignment rows expanding to 321 structured forms (including nop alias) plus 3 raw preservation forms",
    },
    TableProvenance {
        source: "Stratum first-party CR16C generated codec and adapter",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; generated exclusively from be/asm/cr16/tests/cr16c-v3.1-assignments.tsv; validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "register_pair",
    "processor_register",
    "immediate",
    "expression",
    "memory",
    "condition_code",
    "raw",
];

const FEATURES: &[&str] = &[
    "base",
    "cr16c",
    "byte-word-double",
    "cache",
    "mac",
    "system",
    "raw",
];

/// Small compatibility table for callers that inspect representative fixed forms.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x2c],
        big: None,
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "retx",
        operands: &[],
        little: &[0x03, 0x00],
        big: None,
    },
];

/// CR16C family metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Cr16,
    aliases: &["cr16", "cr16c", "cr16-unknown-elf", "compactrisc"],
    modes: &["cr16c"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

const TABLE_BACKEND: TableCodecBackend = TableCodecBackend::new(IsaFamily::Cr16, generated::FORMS);
const DECODE_TABLE_BACKEND: TableCodecBackend =
    TableCodecBackend::new(IsaFamily::Cr16, generated::DECODE_FORMS);

/// Complete CR16C individual-instruction backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Cr16
    }

    /// Returns the complete public form count.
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
            if !matches!(encoding.bytes.len(), 2 | 4 | 6) {
                return Err(Error::Malformed("CR16C preserved instruction width"));
            }
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?;
        if is_raw_mnemonic(RAW16_MNEMONICS, mnemonic) {
            return encode_raw(module, &instruction.operands, Some(2));
        }
        if is_raw_mnemonic(RAW32_MNEMONICS, mnemonic) {
            return encode_raw(module, &instruction.operands, Some(4));
        }
        if is_raw_mnemonic(RAW48_MNEMONICS, mnemonic) {
            return encode_raw(module, &instruction.operands, Some(6));
        }
        if is_raw_mnemonic(RAW_INFER_MNEMONICS, mnemonic) {
            return encode_raw(module, &instruction.operands, None);
        }
        encode_structured(module, instruction)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(first) = bytes.get(..2) else {
            return Ok(None);
        };
        let word = u16::from_le_bytes(
            first
                .try_into()
                .ok()
                .ok_or(Error::Malformed("CR16C first word"))?,
        );
        let required = candidate_length(word);
        if bytes.len() < required {
            return Ok(None);
        }
        if let Some(decoded) = DECODE_TABLE_BACKEND.decode_instruction(module, bytes)? {
            return Ok(Some(decoded));
        }
        decoded_raw(module, bytes, required).map(Some)
    }
}

/// Creates the CR16C backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

fn is_raw_mnemonic(candidates: &[&str], mnemonic: &str) -> bool {
    candidates
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(mnemonic))
}

fn encode_structured(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    if instruction.opcode != 0 {
        return TABLE_BACKEND.encode_instruction(module, instruction);
    }
    let mnemonic = module.resolve(instruction.mnemonic)?;
    let mut shortest: Option<Vec<u8>> = None;
    for form in generated::FORMS {
        if form.mnemonic != mnemonic {
            continue;
        }
        let mut candidate = instruction.clone();
        candidate.opcode = form.opcode;
        if let Ok(bytes) = TABLE_BACKEND.encode_instruction(module, &candidate)
            && shortest
                .as_ref()
                .is_none_or(|current| bytes.len() < current.len())
        {
            shortest = Some(bytes);
        }
    }
    shortest.map_or_else(|| TABLE_BACKEND.encode_instruction(module, instruction), Ok)
}

fn encode_raw(
    _module: &AsmModule,
    operands: &[Operand],
    requested: Option<usize>,
) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Unsupported("CR16C raw instruction operand form"));
    };
    let value = match operand {
        Operand::Immediate(expression) | Operand::Expression(expression) => {
            raw_integer(expression)?
        }
        _ => return Err(Error::Unsupported("CR16C raw instruction operand")),
    };
    let value =
        u64::try_from(value).map_err(|_| Error::ValueOutOfRange("CR16C raw instruction"))?;
    let width = requested.unwrap_or_else(|| {
        if u16::try_from(value).is_ok() {
            2
        } else if u32::try_from(value).is_ok() {
            4
        } else {
            6
        }
    });
    let maximum = match width {
        2 => u64::from(u16::MAX),
        4 => u64::from(u32::MAX),
        6 => (1_u64 << 48) - 1,
        _ => return Err(Error::Malformed("CR16C raw instruction width")),
    };
    if value > maximum {
        return Err(Error::ValueOutOfRange("CR16C raw instruction"));
    }
    let bytes = value.to_le_bytes();
    bytes
        .get(..width)
        .map(<[u8]>::to_vec)
        .ok_or(Error::Malformed("CR16C raw instruction width"))
}

const fn raw_integer(expression: &Expr) -> Result<i128> {
    match expression {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("CR16C relocatable raw instruction")),
    }
}

fn candidate_length(first_word: u16) -> usize {
    let first_word = u128::from(first_word);
    generated::FORMS
        .iter()
        .filter(|form| {
            let first_mask = form.mask & u128::from(u16::MAX);
            first_word & first_mask == form.value & first_mask
        })
        .map(|form| usize::from(form.size))
        .max()
        .unwrap_or(2)
}

fn decoded_raw(module: &mut AsmModule, bytes: &[u8], width: usize) -> Result<(Instruction, usize)> {
    let raw = bytes
        .get(..width)
        .ok_or(Error::Malformed("truncated CR16C raw instruction"))?;
    let mut value = 0_u64;
    for (index, byte) in raw.iter().copied().enumerate() {
        value |= u64::from(byte) << (index * 8);
    }
    let mnemonic_text = match width {
        2 => "insn16",
        4 => "insn32",
        6 => "insn48",
        _ => return Err(Error::Malformed("CR16C raw instruction width")),
    };
    let mnemonic = module.intern(mnemonic_text)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(value))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    Ok((instruction, width))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "exhaustive internal proof helpers use direct generated-table assertions"
)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    use stratum_asm::{
        AsmTarget, CodecInstructionDef, MemoryOperand, OperandCodec, OperandKind, Register,
        ValueCodec,
    };

    use super::*;

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Cr16))
    }

    fn sample_value(codec: &ValueCodec) -> i128 {
        if let Some(value) = codec.allowed.first() {
            return *value;
        }
        let mut value = codec.bias;
        if let Some(minimum) = codec.minimum {
            value = value.max(minimum);
        }
        if let Some(maximum) = codec.maximum {
            value = value.min(maximum);
        }
        value
    }

    fn sample_register(module: &mut AsmModule, codec: &ValueCodec) -> Register {
        let value = sample_value(codec);
        let index = u16::try_from(value).expect("sample register index");
        let name = if codec.names.is_empty() {
            format!("{}{index}", codec.register_prefix)
        } else {
            codec.names[usize::from(index)].to_string()
        };
        Register {
            name: module.intern(&name).expect("sample register name"),
            class: codec
                .register_class
                .map(|class| module.intern(class).expect("sample register class")),
            index: Some(index),
        }
    }

    fn scalar(codec: &OperandCodec) -> &ValueCodec {
        codec.value.as_ref().expect("sample scalar codec")
    }

    fn sample_operand(module: &mut AsmModule, codec: &OperandCodec) -> Operand {
        match codec.kind {
            OperandKind::Register => Operand::Register(sample_register(module, scalar(codec))),
            OperandKind::Immediate => {
                Operand::Immediate(Expr::Integer(sample_value(scalar(codec))))
            }
            OperandKind::Expression => {
                Operand::Expression(Expr::Integer(sample_value(scalar(codec))))
            }
            OperandKind::ConditionCode => {
                let value = usize::try_from(sample_value(scalar(codec))).expect("condition index");
                Operand::ConditionCode(
                    module
                        .intern(codec.value.unwrap().names[value])
                        .expect("condition"),
                )
            }
            OperandKind::Memory => Operand::Memory(MemoryOperand {
                base: codec
                    .memory_base
                    .as_ref()
                    .map(|rule| sample_register(module, rule)),
                index: None,
                scale: codec.memory_scale,
                displacement: None,
            }),
            _ => Operand::Opaque(module.intern("unsupported-sample").expect("opaque sample")),
        }
    }

    fn sample_instruction(module: &mut AsmModule, form: &CodecInstructionDef) -> Instruction {
        let mnemonic = module.intern(form.mnemonic).expect("sample mnemonic");
        let mut instruction = Instruction::new(form.opcode, mnemonic);
        for operand in form.operands {
            instruction.operands.push(sample_operand(module, operand));
        }
        instruction
    }

    #[test]
    fn metadata_and_manual_inventory_are_exact() {
        assert_eq!(generated::MANUAL_ROWS, 270);
        assert_eq!(generated::MANUAL_ROW_KEYS.len(), 270);
        assert_eq!(generated::STRUCTURED_FORMS, 321);
        assert_eq!(generated::FORMS.len(), 321);
        assert_eq!(INSTRUCTION_FORMS, 324);
        assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);

        let expected: Vec<_> = include_str!("../tests/cr16c-v3.1-assignments.tsv")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(expected, generated::MANUAL_ROW_KEYS);
    }

    #[test]
    fn every_structured_form_encodes_and_decodes_without_cached_bytes() {
        let mut module = module();
        for form in generated::FORMS {
            let instruction = sample_instruction(&mut module, form);
            let bytes = backend()
                .encode_instruction(&module, &instruction)
                .expect("generated form encode");
            assert_eq!(bytes.len(), usize::from(form.size), "{}", form.mnemonic);
            let (mut decoded, used) = backend()
                .decode_instruction(&mut module, &bytes)
                .expect("decode result")
                .expect("generated form decode");
            assert_eq!(used, bytes.len(), "{}", form.mnemonic);
            decoded.encoding = None;
            let encoded = backend()
                .encode_instruction(&module, &decoded)
                .expect("decoded generated form encode");
            assert_eq!(encoded, bytes, "{} opcode {}", form.mnemonic, form.opcode);
        }
    }

    #[test]
    fn every_first_word_is_structured_raw_or_a_truncated_long_form() {
        let mut module = module();
        for word in u16::MIN..=u16::MAX {
            let bytes = word.to_le_bytes();
            let required = candidate_length(word);
            let decoded = backend()
                .decode_instruction(&mut module, &bytes)
                .expect("first-word decode");
            if required == 2 {
                let (mut instruction, used) = decoded.expect("two-byte word classification");
                assert_eq!(used, 2);
                instruction.encoding = None;
                assert_eq!(
                    backend()
                        .encode_instruction(&module, &instruction)
                        .expect("first-word encode"),
                    bytes
                );
            } else {
                assert!(
                    decoded.is_none(),
                    "word {word:04x} requires {required} bytes"
                );
            }
        }
    }

    #[test]
    fn raw_widths_and_truncation_are_lossless() {
        let mut module = module();
        for (mnemonic, value, expected) in [
            ("insn16", 0x1234_i128, vec![0x34, 0x12]),
            ("insn32", 0x1234_5678, vec![0x78, 0x56, 0x34, 0x12]),
            (
                "insn48",
                0x1234_5678_9abc,
                vec![0xbc, 0x9a, 0x78, 0x56, 0x34, 0x12],
            ),
        ] {
            let name = module.intern(mnemonic).expect("raw mnemonic");
            let mut instruction = Instruction::new(0, name);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(value)));
            assert_eq!(
                backend()
                    .encode_instruction(&module, &instruction)
                    .expect("raw encode"),
                expected
            );
        }

        // Format 1 escape word requires a second word.
        assert!(
            backend()
                .decode_instruction(&mut module, &[0x14, 0x00])
                .expect("truncated decode")
                .is_none()
        );
        assert!(
            backend()
                .decode_instruction(&mut module, &[0])
                .expect("one byte")
                .is_none()
        );
    }

    #[test]
    fn opcode_zero_selects_the_shortest_structured_encoding() {
        let mut module = module();
        let pair = Operand::Register(Register {
            name: module.intern("rp1").expect("pair name"),
            class: Some(module.intern("gpr-pair").expect("pair class")),
            index: Some(1),
        });
        let mut instruction = Instruction::new(0, module.intern("addd").expect("mnemonic"));
        instruction.operands = vec![pair, Operand::Immediate(Expr::Integer(15))];
        assert_eq!(
            backend()
                .encode_instruction(&module, &instruction)
                .expect("canonical addd"),
            [0xf1, 0x60]
        );
    }

    #[test]
    fn metadata_raw_boundaries_and_defensive_paths_are_exercised() {
        let backend = Backend;
        assert_eq!(backend.family(), IsaFamily::Cr16);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().instruction_forms, INSTRUCTION_FORMS);

        let mut module = module();
        let mnemonic = module.intern("nop").expect("nop");
        let mut cached = Instruction::new(0, mnemonic);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0],
            canonical: false,
        });
        assert!(backend.encode_instruction(&module, &cached).is_err());
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            backend.encode_instruction(&module, &cached).unwrap(),
            [0xaa, 0xbb]
        );

        for (value, expected_width) in [(0xffff_i128, 2_usize), (0x1_0000, 4), (0x1_0000_0000, 6)] {
            let mnemonic = module.intern("insn").expect("raw mnemonic");
            let mut raw = Instruction::new(0, mnemonic);
            raw.operands.push(Operand::Immediate(Expr::Integer(value)));
            assert_eq!(
                backend
                    .encode_instruction(&module, &raw)
                    .expect("inferred raw width")
                    .len(),
                expected_width
            );
        }

        assert!(encode_raw(&module, &[], None).is_err());
        let r0 = module.intern("r0").expect("register");
        assert!(
            encode_raw(
                &module,
                &[Operand::Register(Register {
                    name: r0,
                    class: None,
                    index: Some(0),
                })],
                None,
            )
            .is_err()
        );
        assert!(encode_raw(&module, &[Operand::Immediate(Expr::Integer(-1))], None).is_err());
        assert!(encode_raw(&module, &[Operand::Immediate(Expr::Integer(0))], Some(3)).is_err());
        assert!(
            encode_raw(
                &module,
                &[Operand::Immediate(Expr::Integer(1_i128 << 48))],
                None,
            )
            .is_err()
        );
        assert!(
            encode_raw(
                &module,
                &[Operand::Expression(Expr::Symbol(
                    stratum_asm::Symbol::default(),
                ))],
                None,
            )
            .is_err()
        );
        assert!(decoded_raw(&mut module, &[0; 6], 3).is_err());
        assert_eq!(decoded_raw(&mut module, &[0; 4], 4).unwrap().1, 4);
        assert_eq!(decoded_raw(&mut module, &[0; 6], 6).unwrap().1, 6);

        let unknown = Instruction::new(0, module.intern("unknown").expect("unknown mnemonic"));
        assert!(encode_structured(&module, &unknown).is_err());

        let mut codec = generated::FORMS[1].operands[0];
        codec.kind = OperandKind::Opaque;
        assert!(matches!(
            sample_operand(&mut module, &codec),
            Operand::Opaque(_)
        ));
    }
}
