#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    OperandKind as StaticOperandKind, Register, Result, StaticInstructionDef, TableProvenance,
    TargetBackend,
};
use stratum_oir::Endianness;

mod generated;

const RAW_FORMS: usize = 2;
const RAW16_MNEMONICS: &[&str] = &["insn16", ".short"];
const RAW32_MNEMONICS: &[&str] = &["insn32", ".word", ".long"];
const RAW_INFER_MNEMONICS: &[&str] = &["insn", ".insn", ".inst"];
const COMPACT_GPRS: [u8; 8] = [0, 1, 2, 3, 12, 13, 14, 15];

/// Fifteen source-backed structured assignments plus architecture-sized raw forms.
pub const INSTRUCTION_FORMS: usize = generated::STRUCTURED_FORMS + RAW_FORMS;

/// Digest of the neutral manifest used to generate the declared structured table.
pub const MANIFEST_SHA256: &str = generated::MANIFEST_SHA256;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (ARCv2 control-core neutral architecture facts; see docs/provenance/cleanroom/arc.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room 16/32-bit ARCv2 Baseline/Compact control-core ISA specification covering 15 structured forms plus 2 raw primary-opcode preservation forms; manifest SHA-256 6e6821def8037083385cff812909c73d3d3ebae19cd9e1489498dbfb1ff8aa9f",
    },
    TableProvenance {
        source: "Stratum first-party ARCv2 generated codec and adapter",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; generated exclusively from be/asm/arc/spec/arc-blackbox-control.tsv (verified against docs/provenance/cleanroom/arc.toml); validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "raw"];
const FEATURES: &[&str] = &[
    "arcv2-control-core",
    "system-control",
    "indirect-control-flow",
    "code-density",
    "raw",
];

/// Representative fixed forms for callers that inspect the compatibility seed table.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x4a, 0x26, 0x00, 0x70],
        big: Some(&[0x26, 0x4a, 0x70, 0x00]),
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "brk_s",
        operands: &[],
        little: &[0xff, 0x7f],
        big: Some(&[0x7f, 0xff]),
    },
    StaticInstructionDef {
        opcode: 9,
        mnemonic: "j",
        operands: &[StaticOperandKind::Register],
        little: &[0x20, 0x20, 0x00, 0x00],
        big: Some(&[0x20, 0x20, 0x00, 0x00]),
    },
];

/// Metadata for the complete declared `ARCv2` control-core scope.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Arc,
    aliases: &["arc", "arceb", "arc-unknown-elf", "arcv2", "hs38"],
    modes: &["arcv2-control-core"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Complete backend for the declared `ARCv2` control-core scope.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Arc
    }

    /// Returns the declared structured-plus-raw form count.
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
                return Err(Error::Malformed("ARCv2 preserved instruction width"));
            }
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?.to_ascii_lowercase();
        if RAW16_MNEMONICS.contains(&mnemonic.as_str()) {
            return encode_raw(module, &instruction.operands, Some(16));
        }
        if RAW32_MNEMONICS.contains(&mnemonic.as_str()) {
            return encode_raw(module, &instruction.operands, Some(32));
        }
        if RAW_INFER_MNEMONICS.contains(&mnemonic.as_str()) {
            return encode_raw(module, &instruction.operands, None);
        }
        encode_structured(module, &mnemonic, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode_instruction(module, bytes)
    }
}

/// Creates the ARC backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OperandSpec {
    None,
    U6,
    Gpr6,
    CompactGpr3,
    Blink,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Form {
    pub(crate) id: u16,
    pub(crate) mnemonic: &'static str,
    pub(crate) width: u8,
    pub(crate) mask: u32,
    pub(crate) value: u32,
    pub(crate) operand: OperandSpec,
}

fn encode_structured(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if mnemonic == "sleep" && operands.is_empty() {
        let form = generated::FORMS
            .iter()
            .find(|form| form.id == 8)
            .ok_or(Error::Malformed("ARCv2 generated SLEEP form"))?;
        return word_bytes(module, form.value, form.width);
    }

    let mut recognized = false;
    let mut operand_error = None;
    for form in generated::FORMS {
        if form.mnemonic != mnemonic {
            continue;
        }
        debug_assert!(form.id != 0);
        recognized = true;
        match encode_form(module, form, operands) {
            Ok(word) => return word_bytes(module, word, form.width),
            Err(error @ (Error::Unsupported(_) | Error::ValueOutOfRange(_))) => {
                if operand_error.is_none() {
                    operand_error = Some(error);
                }
            }
            Err(error) => return Err(error),
        }
    }
    if recognized {
        Err(operand_error.unwrap_or(Error::Unsupported("ARCv2 instruction operand form")))
    } else {
        Err(Error::Unsupported("ARCv2 instruction"))
    }
}

fn encode_form(module: &AsmModule, form: &Form, operands: &[Operand]) -> Result<u32> {
    match form.operand {
        OperandSpec::None => {
            if operands.is_empty() {
                Ok(form.value)
            } else {
                Err(Error::Unsupported("ARCv2 zero-operand form"))
            }
        }
        OperandSpec::U6 => {
            let [operand] = exact_operands::<1>(operands)?;
            let value = immediate_value(operand)?;
            let value = u32::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("ARCv2 unsigned six-bit operand"))?;
            if value > 63 {
                return Err(Error::ValueOutOfRange("ARCv2 unsigned six-bit operand"));
            }
            Ok(form.value | (value << 6))
        }
        OperandSpec::Gpr6 => {
            let [operand] = exact_operands::<1>(operands)?;
            let index = u32::from(gpr_index(module, operand)?);
            Ok(form.value | (index << 6))
        }
        OperandSpec::CompactGpr3 => {
            let [operand] = exact_operands::<1>(operands)?;
            let index = gpr_index(module, operand)?;
            let encoded = COMPACT_GPRS
                .iter()
                .position(|candidate| *candidate == index)
                .ok_or(Error::ValueOutOfRange("ARCv2 compact register"))?;
            let encoded = u32::try_from(encoded)
                .ok()
                .ok_or(Error::ValueOutOfRange("ARCv2 compact register"))?;
            Ok(form.value | (encoded << 8))
        }
        OperandSpec::Blink => {
            let [operand] = exact_operands::<1>(operands)?;
            if gpr_index(module, operand)? == 31 {
                Ok(form.value)
            } else {
                Err(Error::ValueOutOfRange("ARCv2 BLINK register"))
            }
        }
    }
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(first) = bytes.get(..2) else {
        return Ok(None);
    };
    let first = halfword_from_bytes(module, first)?;
    let width = if first >> 11 <= 7 { 32 } else { 16 };
    let size = if width == 32 { 4 } else { 2 };
    let Some(raw) = bytes.get(..size) else {
        return Ok(None);
    };
    let word = word_from_bytes(module, raw, width)?;

    for form in generated::FORMS {
        debug_assert!(form.id != 0);
        if form.width != width || word & form.mask != form.value {
            continue;
        }
        let Some(operands) = decode_operands(module, form, word)? else {
            continue;
        };
        let mut instruction = Instruction::new(u32::from(form.id), module.intern(form.mnemonic)?);
        instruction.operands = operands;
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw.to_vec(),
            canonical: true,
        });
        return Ok(Some((instruction, size)));
    }

    decoded_raw(module, raw, word, width).map(Some)
}

fn decode_operands(module: &mut AsmModule, form: &Form, word: u32) -> Result<Option<Vec<Operand>>> {
    let operands = match form.operand {
        OperandSpec::None => Vec::new(),
        OperandSpec::U6 => vec![Operand::Immediate(Expr::Integer(i128::from(
            (word >> 6) & 0x3f,
        )))],
        OperandSpec::Gpr6 => {
            let index = u8::try_from((word >> 6) & 0x3f)
                .ok()
                .ok_or(Error::Malformed("ARCv2 register field"))?;
            if index > 31 {
                return Ok(None);
            }
            vec![gpr_operand(module, index)?]
        }
        OperandSpec::CompactGpr3 => {
            let encoded = usize::try_from((word >> 8) & 0x7)
                .ok()
                .ok_or(Error::Malformed("ARCv2 compact register field"))?;
            let index = *COMPACT_GPRS
                .get(encoded)
                .ok_or(Error::Malformed("ARCv2 compact register field"))?;
            vec![gpr_operand(module, index)?]
        }
        OperandSpec::Blink => vec![gpr_operand(module, 31)?],
    };
    Ok(Some(operands))
}

fn decoded_raw(
    module: &mut AsmModule,
    raw: &[u8],
    word: u32,
    width: u8,
) -> Result<(Instruction, usize)> {
    let mnemonic = if width == 16 { "insn16" } else { "insn32" };
    let mut instruction = Instruction::new(0, module.intern(mnemonic)?);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    Ok((instruction, raw.len()))
}

fn encode_raw(module: &AsmModule, operands: &[Operand], requested: Option<u8>) -> Result<Vec<u8>> {
    let [operand] = exact_operands::<1>(operands)?;
    let value = immediate_value(operand)?;
    let value =
        u32::try_from(value).map_err(|_| Error::ValueOutOfRange("ARCv2 raw instruction"))?;
    let width = match requested {
        Some(width) => width,
        None if u16::try_from(value).is_ok() && (value >> 11) > 7 => 16,
        None => 32,
    };
    if width == 16 {
        let value =
            u16::try_from(value).map_err(|_| Error::ValueOutOfRange("ARCv2 raw halfword"))?;
        if value >> 11 <= 7 {
            return Err(Error::ValueOutOfRange(
                "ARCv2 raw halfword denotes a 32-bit instruction prefix",
            ));
        }
        return word_bytes(module, u32::from(value), 16);
    }
    if width == 32 {
        if value >> 27 > 7 {
            return Err(Error::ValueOutOfRange(
                "ARCv2 raw word denotes a 16-bit instruction prefix",
            ));
        }
        return word_bytes(module, value, 32);
    }
    Err(Error::Malformed("ARCv2 raw instruction width"))
}

fn word_bytes(module: &AsmModule, word: u32, width: u8) -> Result<Vec<u8>> {
    match (width, endian(module)) {
        (16, Endianness::Little) => Ok(u16::try_from(word)
            .map_err(|_| Error::ValueOutOfRange("ARCv2 halfword"))?
            .to_le_bytes()
            .to_vec()),
        (16, Endianness::Big) => Ok(u16::try_from(word)
            .map_err(|_| Error::ValueOutOfRange("ARCv2 halfword"))?
            .to_be_bytes()
            .to_vec()),
        (32, Endianness::Little) => {
            let high = u16::try_from(word >> 16)
                .ok()
                .ok_or(Error::Malformed("ARCv2 high halfword"))?
                .to_le_bytes();
            let low = u16::try_from(word & 0xffff)
                .ok()
                .ok_or(Error::Malformed("ARCv2 low halfword"))?
                .to_le_bytes();
            Ok(vec![high[0], high[1], low[0], low[1]])
        }
        (32, Endianness::Big) => Ok(word.to_be_bytes().to_vec()),
        _ => Err(Error::Malformed("ARCv2 instruction width")),
    }
}

fn word_from_bytes(module: &AsmModule, raw: &[u8], width: u8) -> Result<u32> {
    match (width, endian(module)) {
        (16, _) => Ok(u32::from(halfword_from_bytes(module, raw)?)),
        (32, Endianness::Little) => {
            let raw: [u8; 4] = raw
                .try_into()
                .map_err(|_| Error::Malformed("ARCv2 instruction word"))?;
            let high = u32::from(u16::from_le_bytes([raw[0], raw[1]]));
            let low = u32::from(u16::from_le_bytes([raw[2], raw[3]]));
            Ok((high << 16) | low)
        }
        (32, Endianness::Big) => {
            let raw: [u8; 4] = raw
                .try_into()
                .map_err(|_| Error::Malformed("ARCv2 instruction word"))?;
            Ok(u32::from_be_bytes(raw))
        }
        _ => Err(Error::Malformed("ARCv2 instruction width")),
    }
}

fn halfword_from_bytes(module: &AsmModule, raw: &[u8]) -> Result<u16> {
    let raw: [u8; 2] = raw
        .get(..2)
        .ok_or(Error::Malformed("ARCv2 instruction halfword"))?
        .try_into()
        .ok()
        .ok_or(Error::Malformed("ARCv2 instruction halfword"))?;
    Ok(match endian(module) {
        Endianness::Little => u16::from_le_bytes(raw),
        Endianness::Big => u16::from_be_bytes(raw),
    })
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn gpr_operand(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(&format!("r{index}"))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    }))
}

fn gpr_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("ARCv2 register operand"));
    };
    if let Some(class) = register.class
        && !module.resolve(class)?.eq_ignore_ascii_case("gpr")
    {
        return Err(Error::Unsupported("ARCv2 register class"));
    }
    let name = module.resolve(register.name)?.to_ascii_lowercase();
    let named = match name.as_str() {
        "gp" => Some(26),
        "fp" => Some(27),
        "sp" => Some(28),
        "ilink" => Some(29),
        "blink" => Some(31),
        _ => name
            .strip_prefix('r')
            .and_then(|digits| digits.parse::<u16>().ok()),
    };
    let index = register
        .index
        .or(named)
        .ok_or(Error::Unsupported("ARCv2 register name"))?;
    if named.is_some_and(|named| named != index) || index > 31 {
        return Err(Error::ValueOutOfRange("ARCv2 core register"));
    }
    u8::try_from(index)
        .ok()
        .ok_or(Error::ValueOutOfRange("ARCv2 core register"))
}

fn immediate_value(operand: &Operand) -> Result<i128> {
    let (Operand::Immediate(expression) | Operand::Expression(expression)) = operand else {
        return Err(Error::Unsupported("ARCv2 immediate operand"));
    };
    match expression {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported("ARCv2 relocatable immediate")),
    }
}

fn exact_operands<const N: usize>(operands: &[Operand]) -> Result<&[Operand; N]> {
    operands
        .try_into()
        .map_err(|_| Error::Unsupported("ARCv2 operand count"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn module(big: bool) -> AsmModule {
        AsmModule::from_target_spec(if big {
            TargetSpec::arceb()
        } else {
            TargetSpec::arc()
        })
    }

    fn instruction(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Instruction {
        let mnemonic = module.intern(mnemonic).unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        instruction
    }

    fn immediate(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn register(module: &mut AsmModule, index: u16) -> Operand {
        Operand::Register(Register {
            name: module.intern(&format!("r{index}")).unwrap(),
            class: Some(module.intern("gpr").unwrap()),
            index: Some(index),
        })
    }

    fn cache_free_round_trip(module: &mut AsmModule, bytes: &[u8]) {
        let (mut decoded, consumed) = backend()
            .decode_instruction(module, bytes)
            .unwrap()
            .unwrap();
        assert_eq!(consumed, bytes.len());
        decoded.encoding = None;
        assert_eq!(
            backend().encode_instruction(module, &decoded).unwrap(),
            bytes
        );
    }

    #[test]
    fn source_examples_match_in_both_byte_orders() {
        let cases: &[(&str, &[u8], &[u8])] = &[
            ("nop", &[0x4a, 0x26, 0x00, 0x70], &[0x26, 0x4a, 0x70, 0x00]),
            ("brk", &[0x6f, 0x25, 0x3f, 0x00], &[0x25, 0x6f, 0x00, 0x3f]),
            ("rtie", &[0x6f, 0x24, 0x3f, 0x00], &[0x24, 0x6f, 0x00, 0x3f]),
            ("sync", &[0x6f, 0x23, 0x3f, 0x00], &[0x23, 0x6f, 0x00, 0x3f]),
            ("nop_s", &[0xe0, 0x78], &[0x78, 0xe0]),
            ("brk_s", &[0xff, 0x7f], &[0x7f, 0xff]),
        ];
        for (mnemonic, little, big) in cases {
            for (big_endian, expected) in [(false, *little), (true, *big)] {
                let mut module = module(big_endian);
                let instruction = instruction(&mut module, mnemonic, Vec::new());
                assert_eq!(
                    backend().encode_instruction(&module, &instruction).unwrap(),
                    expected
                );
                cache_free_round_trip(&mut module, expected);
            }
        }
    }

    #[test]
    fn parameterized_forms_cover_every_declared_selector() {
        for big in [false, true] {
            let mut module = module(big);
            for mnemonic in ["sleep", "j", "jl"] {
                for index in 0..=31 {
                    let operand = register(&mut module, index);
                    let instruction = instruction(&mut module, mnemonic, vec![operand]);
                    let bytes = backend().encode_instruction(&module, &instruction).unwrap();
                    cache_free_round_trip(&mut module, &bytes);
                }
            }
            for mnemonic in ["sleep", "j", "jl"] {
                for value in 0..=63 {
                    let instruction = instruction(&mut module, mnemonic, vec![immediate(value)]);
                    let bytes = backend().encode_instruction(&module, &instruction).unwrap();
                    cache_free_round_trip(&mut module, &bytes);
                }
            }
            for mnemonic in ["j_s", "jl_s"] {
                for index in COMPACT_GPRS {
                    let operand = register(&mut module, u16::from(index));
                    let instruction = instruction(&mut module, mnemonic, vec![operand]);
                    let bytes = backend().encode_instruction(&module, &instruction).unwrap();
                    cache_free_round_trip(&mut module, &bytes);
                }
            }
            let operand = register(&mut module, 31);
            let j_s_instruction = instruction(&mut module, "j_s", vec![operand]);
            let bytes = backend()
                .encode_instruction(&module, &j_s_instruction)
                .unwrap();
            cache_free_round_trip(&mut module, &bytes);

            let bare_sleep = instruction(&mut module, "sleep", Vec::new());
            let bytes = backend().encode_instruction(&module, &bare_sleep).unwrap();
            cache_free_round_trip(&mut module, &bytes);
        }
    }

    #[test]
    fn every_primary_halfword_has_an_exact_length_and_cache_free_round_trip() {
        for big in [false, true] {
            let mut module = module(big);
            for first in 0_u16..=u16::MAX {
                let mut bytes = if big {
                    first.to_be_bytes().to_vec()
                } else {
                    first.to_le_bytes().to_vec()
                };
                if first >> 11 <= 7 {
                    let second = first ^ 0x5a5a;
                    let second = if big {
                        second.to_be_bytes()
                    } else {
                        second.to_le_bytes()
                    };
                    bytes.extend_from_slice(&second);
                }
                cache_free_round_trip(&mut module, &bytes);
            }
        }
    }

    #[test]
    fn rejects_invalid_operands_reserved_registers_and_truncation() {
        let mut module = module(false);
        let bad_immediate = instruction(&mut module, "j", vec![immediate(64)]);
        assert!(
            backend()
                .encode_instruction(&module, &bad_immediate)
                .is_err()
        );

        let bad_compact_operand = register(&mut module, 4);
        let bad_compact = instruction(&mut module, "j_s", vec![bad_compact_operand]);
        assert!(backend().encode_instruction(&module, &bad_compact).is_err());

        let wrong_class = Operand::Register(Register {
            name: module.intern("r1").unwrap(),
            class: Some(module.intern("fpr").unwrap()),
            index: Some(1),
        });
        let wrong_class = instruction(&mut module, "j", vec![wrong_class]);
        assert!(backend().encode_instruction(&module, &wrong_class).is_err());

        assert!(
            backend()
                .decode_instruction(&mut module, &[0x4a])
                .unwrap()
                .is_none()
        );
        assert!(
            backend()
                .decode_instruction(&mut module, &[0x4a, 0x26])
                .unwrap()
                .is_none()
        );

        let reserved_register_word = [0x20, 0x20, 0xc0, 0x0f];
        let (raw, consumed) = backend()
            .decode_instruction(&mut module, &reserved_register_word)
            .unwrap()
            .unwrap();
        assert_eq!(consumed, 4);
        assert_eq!(module.resolve(raw.mnemonic).unwrap(), "insn32");
        assert!(!raw.encoding.unwrap().canonical);
    }

    #[test]
    fn raw_forms_enforce_architectural_length_prefixes() {
        let mut module = module(false);
        let raw16 = instruction(&mut module, "insn16", vec![immediate(0xffff)]);
        assert_eq!(
            backend().encode_instruction(&module, &raw16).unwrap(),
            [0xff, 0xff]
        );
        let invalid16 = instruction(&mut module, "insn16", vec![immediate(0x1234)]);
        assert!(backend().encode_instruction(&module, &invalid16).is_err());

        let raw32 = instruction(&mut module, "insn32", vec![immediate(0x1234_5678)]);
        let bytes = backend().encode_instruction(&module, &raw32).unwrap();
        assert_eq!(bytes, [0x34, 0x12, 0x78, 0x56]);
        cache_free_round_trip(&mut module, &bytes);
        let invalid32 = instruction(&mut module, "insn32", vec![immediate(0x8000_0000)]);
        assert!(backend().encode_instruction(&module, &invalid32).is_err());
    }

    #[test]
    fn generated_table_has_the_declared_shape() {
        assert_eq!(INSTRUCTION_FORMS, 17);
        assert_eq!(generated::STRUCTURED_FORMS, 15);
        assert_eq!(generated::FORMS.len(), 15);
        assert_eq!(generated::FORMS.first().unwrap().id, 1);
        assert_eq!(generated::FORMS.last().unwrap().id, 15);
        assert_eq!(
            generated::MANIFEST_SHA256,
            "6e6821def8037083385cff812909c73d3d3ebae19cd9e1489498dbfb1ff8aa9f"
        );
    }

    #[test]
    fn metadata_raw_inference_and_defensive_errors_are_exercised() {
        let backend = Backend;
        assert_eq!(backend.family(), IsaFamily::Arc);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().instruction_forms, INSTRUCTION_FORMS);

        let mut module = module(false);
        let mut cached = instruction(&mut module, "nop", Vec::new());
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

        let unknown = instruction(&mut module, "unknown", Vec::new());
        assert!(backend.encode_instruction(&module, &unknown).is_err());

        let raw16 = instruction(&mut module, "insn", vec![immediate(0xffff)]);
        assert_eq!(
            backend.encode_instruction(&module, &raw16).unwrap(),
            [0xff, 0xff]
        );
        let raw32 = instruction(&mut module, "insn", vec![immediate(0x1234_5678)]);
        assert_eq!(
            backend.encode_instruction(&module, &raw32).unwrap(),
            [0x34, 0x12, 0x78, 0x56]
        );
        let raw32_small = instruction(&mut module, "insn", vec![immediate(0x1234)]);
        assert_eq!(
            backend.encode_instruction(&module, &raw32_small).unwrap(),
            [0x00, 0x00, 0x34, 0x12]
        );

        let extra = instruction(&mut module, "nop", vec![immediate(0)]);
        assert!(backend.encode_instruction(&module, &extra).is_err());
        assert!(encode_raw(&module, &[immediate(0)], Some(24)).is_err());
        assert!(encode_raw(&module, &[], None).is_err());
        assert!(encode_raw(&module, &[immediate(-1)], None).is_err());
        assert!(encode_raw(&module, &[immediate(0x1_0000)], Some(16)).is_err());
        assert!(encode_structured(&module, "sleep", &[immediate(-1)]).is_err());
        assert!(encode_structured(&module, "j", &[]).is_err());
        assert!(word_bytes(&module, 0, 24).is_err());
        assert!(word_bytes(&module, 0x1_0000, 16).is_err());
        assert!(word_from_bytes(&module, &[0; 4], 24).is_err());
        assert!(word_from_bytes(&module, &[0; 2], 32).is_err());

        let big_endian = self::module(true);
        assert!(word_bytes(&big_endian, 0x1_0000, 16).is_err());
        assert!(word_from_bytes(&big_endian, &[0; 2], 32).is_err());

        for (alias, expected) in [
            ("gp", 26),
            ("fp", 27),
            ("sp", 28),
            ("ilink", 29),
            ("blink", 31),
        ] {
            let named = Operand::Register(Register {
                name: module.intern(alias).unwrap(),
                class: None,
                index: None,
            });
            assert_eq!(gpr_index(&module, &named).unwrap(), expected);
        }

        let mismatched = Operand::Register(Register {
            name: module.intern("r1").unwrap(),
            class: Some(module.intern("gpr").unwrap()),
            index: Some(2),
        });
        assert!(gpr_index(&module, &mismatched).is_err());
        let out_of_range = register(&mut module, 32);
        assert!(gpr_index(&module, &out_of_range).is_err());
        assert!(
            immediate_value(&Operand::Expression(Expr::Symbol(
                stratum_asm::Symbol::default(),
            )))
            .is_err()
        );

        let empty = AsmModule::new(AsmTarget::new(IsaFamily::Arc));
        let unresolved = Operand::Register(Register {
            name: stratum_asm::Symbol::default(),
            class: None,
            index: None,
        });
        assert!(encode_structured(&empty, "j", &[unresolved]).is_err());
    }
}
