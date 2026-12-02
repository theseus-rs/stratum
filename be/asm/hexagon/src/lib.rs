#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod v68;

use alloc::string::String;
use alloc::vec::Vec;
use core::convert::TryInto;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const RAW_FORMS: usize = 1;
const STRUCTURED_FORMS: usize = ASSIGNMENTS.len() + v68::EXTENDED_FORMS;
const NOP_WORD: u32 = 0x7f00_c000;
const TRAP0_MASK: u32 = 0xffff_e0e3;
const TRAP0_VALUE: u32 = 0x5400_c000;
const JUMPR_MASK: u32 = 0xffe0_ffff;
const JUMPR_VALUE: u32 = 0x5280_c000;
const DEALLOC_RETURN_WORD: u32 = 0x961e_c01e;

/// Total number of instruction forms exposed by the Qualcomm Hexagon backend.
pub const INSTRUCTION_FORMS: usize = RAW_FORMS + STRUCTURED_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Qualcomm Hexagon V68 Programmer's Reference Manual, document 80-N2040-46 Rev. B",
        license: "Public ABI/specification terms; neutral facts only; source copyright and terms remain with the publisher",
        baseline: "June 2020; standalone NOP, TRAP0, JUMPR, dealloc_return, and core V68 ALU/shift/compare/load/store/branch/frame assignments; reviewed PDF SHA-256 fdff411d007d8403ccfff3237f5d7267d81d50066107d8e1abe25c041289d8cc; manifest SHA-256 68fe71275e11f73cdeba18ff4e6f3eaa147a6ac14fc6ce6ca1a2b24b22550870",
    },
    TableProvenance {
        source: "Stratum first-party Hexagon backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Implemented exclusively from Qualcomm Hexagon V68 Programmer's Reference Manual (80-N2040-46) and be/asm/hexagon/spec/hexagon-v68-standalone.tsv; validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "predicate", "immediate", "memory", "raw"];

const FEATURES: &[&str] = &[
    "v68-standalone-core-control",
    "v68-core-alu",
    "v68-core-mem",
    "v68-core-branch",
    "nop",
    "trap0",
    "jumpr",
    "dealloc-return-alias",
    "raw",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 1,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0xc0, 0x00, 0x7f],
        big: Some(&[0x7f, 0x00, 0xc0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 2,
        mnemonic: "trap0",
        operands: &[stratum_asm::OperandKind::Immediate],
        little: &[0x00, 0xc0, 0x00, 0x54],
        big: Some(&[0x54, 0x00, 0xc0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 3,
        mnemonic: "jumpr",
        operands: &[stratum_asm::OperandKind::Register],
        little: &[0x00, 0xc0, 0x9f, 0x52],
        big: Some(&[0x52, 0x9f, 0xc0, 0x00]),
    },
    StaticInstructionDef {
        opcode: 4,
        mnemonic: "dealloc_return",
        operands: &[],
        little: &[0x1e, 0xc0, 0x1e, 0x96],
        big: Some(&[0x96, 0x1e, 0xc0, 0x1e]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Qualcomm Hexagon.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Hexagon,
    aliases: &["hexagon", "qdsp6"],
    modes: &["v68-standalone-core-control"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Qualcomm Hexagon assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Hexagon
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
            return encode_preserved(&encoding.bytes);
        }

        let mnemonic = normalize_mnemonic(module.resolve(instruction.mnemonic)?);
        let word = match mnemonic.as_str() {
            "insn" | ".inst" | ".word" => return encode_raw(module, &instruction.operands),
            "nop" => encode_fixed(&instruction.operands, NOP_WORD, "hexagon nop")?,
            "trap0" => encode_trap0(module, &instruction.operands)?,
            "jumpr" => encode_jumpr(module, &instruction.operands)?,
            "dealloc_return" => encode_fixed(
                &instruction.operands,
                DEALLOC_RETURN_WORD,
                "hexagon dealloc_return",
            )?,
            other => {
                let Some(word) = v68::encode_v68(module, other, &instruction.operands)? else {
                    return Err(Error::Unsupported("hexagon instruction encoding"));
                };
                word
            }
        };
        Ok(word_bytes(module, word))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(raw) = bytes.get(..4) else {
            return Ok(None);
        };
        let raw: [u8; 4] = raw
            .try_into()
            .ok()
            .ok_or(Error::Malformed("hexagon instruction width"))?;
        let word = match endian(module) {
            Endianness::Little => u32::from_le_bytes(raw),
            Endianness::Big => u32::from_be_bytes(raw),
        };
        Ok(Some((decode_word(module, word, raw)?, 4)))
    }
}

/// Constructs a new Qualcomm Hexagon [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssignmentKind {
    Fixed,
    Trap0,
    Jumpr,
}

#[derive(Debug, Clone, Copy)]
struct Assignment {
    opcode: u32,
    mnemonic: &'static str,
    mask: u32,
    value: u32,
    kind: AssignmentKind,
}

const ASSIGNMENTS: &[Assignment] = &[
    Assignment {
        opcode: 1,
        mnemonic: "nop",
        mask: u32::MAX,
        value: NOP_WORD,
        kind: AssignmentKind::Fixed,
    },
    Assignment {
        opcode: 2,
        mnemonic: "trap0",
        mask: TRAP0_MASK,
        value: TRAP0_VALUE,
        kind: AssignmentKind::Trap0,
    },
    Assignment {
        opcode: 3,
        mnemonic: "jumpr",
        mask: JUMPR_MASK,
        value: JUMPR_VALUE,
        kind: AssignmentKind::Jumpr,
    },
    Assignment {
        opcode: 4,
        mnemonic: "dealloc_return",
        mask: u32::MAX,
        value: DEALLOC_RETURN_WORD,
        kind: AssignmentKind::Fixed,
    },
];

fn encode_preserved(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() == 4 {
        Ok(bytes.to_vec())
    } else {
        Err(Error::Malformed("hexagon instruction width"))
    }
}

fn encode_fixed(operands: &[Operand], word: u32, what: &'static str) -> Result<u32> {
    if operands.is_empty() {
        Ok(word)
    } else {
        Err(Error::Malformed(what))
    }
}

fn encode_trap0(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    let [operand] = operands else {
        return Err(Error::Malformed("hexagon trap0"));
    };
    let value = immediate(module, operand, "hexagon trap0 immediate")?;
    let value =
        u8::try_from(value).map_err(|_| Error::ValueOutOfRange("hexagon trap0 immediate"))?;
    Ok(TRAP0_VALUE | encode_trap0_immediate(value))
}

fn encode_jumpr(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    let Some(Operand::Register(register)) = operands.first() else {
        return Err(Error::Malformed("hexagon jumpr"));
    };
    if operands.len() != 1 {
        return Err(Error::Malformed("hexagon jumpr"));
    }
    let index = register_index(module, register)?;
    Ok(JUMPR_VALUE | (u32::from(index) << 16))
}

fn encode_trap0_immediate(value: u8) -> u32 {
    (u32::from(value & 0xf8) << 5) | (u32::from(value & 0x07) << 2)
}

const fn decode_trap0_immediate(word: u32) -> u32 {
    ((word >> 5) & 0xf8) | ((word >> 2) & 0x07)
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let Some(operand) = operands.first() else {
        return Err(Error::Malformed("hexagon raw instruction"));
    };
    if operands.len() != 1 {
        return Err(Error::Malformed("hexagon raw instruction"));
    }
    let value = immediate(module, operand, "hexagon raw instruction")?;
    let word =
        u32::try_from(value).map_err(|_| Error::ValueOutOfRange("hexagon raw instruction"))?;
    Ok(word_bytes(module, word))
}

fn decode_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    for assignment in ASSIGNMENTS {
        if word & assignment.mask == assignment.value {
            let mut instruction = decoded(module, assignment.opcode, assignment.mnemonic, raw)?;
            if assignment.kind == AssignmentKind::Trap0 {
                instruction
                    .operands
                    .push(Operand::Immediate(Expr::Integer(i128::from(
                        decode_trap0_immediate(word),
                    ))));
            } else if assignment.kind == AssignmentKind::Jumpr {
                let index = u16::try_from((word >> 16) & 0x1f)
                    .ok()
                    .ok_or(Error::Malformed("hexagon jumpr register"))?;
                instruction
                    .operands
                    .push(Operand::Register(decoded_register(module, index)?));
            }
            return Ok(instruction);
        }
    }
    if let Some(instruction) = v68::decode_v68(module, word, raw)? {
        return Ok(instruction);
    }
    decoded_raw(module, word, raw)
}

fn decoded(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &'static str,
    raw: [u8; 4],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(opcode, module.intern(mnemonic)?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}

fn decoded_raw(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> Result<Instruction> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    Ok(instruction)
}

fn decoded_register(module: &mut AsmModule, index: u16) -> Result<Register> {
    let name = module.intern(&alloc::format!("r{index}"))?;
    let class = Some(module.intern("gpr")?);
    Ok(Register {
        name,
        class,
        index: Some(index),
    })
}

fn immediate(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_value(module: &AsmModule, expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Symbol(symbol) => module
            .resolve(*symbol)?
            .parse::<i128>()
            .map_err(|_| Error::Unsupported(what)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u16> {
    if let Some(class) = register.class
        && module.resolve(class)? != "gpr"
    {
        return Err(Error::Unsupported("hexagon register class"));
    }
    let name = module.resolve(register.name)?;
    let name_index = u16::from(v68::parse_gpr_name(name)?);
    if register.index.is_some_and(|index| index != name_index) {
        return Err(Error::Unsupported("hexagon register name/index mismatch"));
    }
    Ok(name_index)
}

fn word_bytes(module: &AsmModule, word: u32) -> Vec<u8> {
    match endian(module) {
        Endianness::Little => word.to_le_bytes().to_vec(),
        Endianness::Big => word.to_be_bytes().to_vec(),
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn normalize_mnemonic(mnemonic: &str) -> String {
    mnemonic.trim_start_matches('_').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::{ASSIGNMENTS, METADATA, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, Operand, Register,
        TargetBackend, UnaryOp,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    #[expect(clippy::expect_used, reason = "test helper should fail loudly")]
    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("hexagon test operation should succeed")
    }

    #[expect(clippy::expect_used, reason = "test helper should fail loudly")]
    fn some<T>(option: Option<T>) -> T {
        option.expect("hexagon decode should produce an instruction")
    }

    fn gpr(module: &mut AsmModule, name: &str, index: Option<u16>) -> Register {
        Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern("gpr"))),
            index,
        }
    }

    #[test]
    fn metadata_reports_hexagon_support() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Hexagon);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(METADATA.family, IsaFamily::Hexagon);
        assert!(METADATA.aliases.contains(&"qdsp6"));
    }

    #[test]
    fn fixed_forms_match_expected_encodings() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::hexagon());
        for (mnemonic, bytes) in [
            ("nop", [0x00, 0xc0, 0x00, 0x7f]),
            ("dealloc_return", [0x1e, 0xc0, 0x1e, 0x96]),
        ] {
            let symbol = must(module.intern(mnemonic));
            let encoded = must(backend.encode_instruction(&module, &Instruction::new(0, symbol)));
            assert_eq!(encoded, bytes);

            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, 4);
            assert_eq!(must(module.resolve(decoded.mnemonic)), mnemonic);
        }
    }

    #[test]
    fn preserved_encoding_and_big_endian_words_are_honoured() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::from_spec(TargetSpec::new(
            Architecture::Hexagon,
            Endianness::Big,
            PtrWidth::W32,
        )));
        let nop = must(module.intern("nop"));
        let mut instruction = Instruction::new(0, nop);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3, 4],
            canonical: false,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &instruction)),
            [1, 2, 3, 4]
        );
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3],
            canonical: false,
        });
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let insn = must(module.intern(".word"));
        let mut raw = Instruction::new(0, insn);
        raw.operands
            .push(Operand::Immediate(Expr::Integer(0x1234_5678)));
        assert_eq!(
            must(backend.encode_instruction(&module, &raw)),
            [0x12, 0x34, 0x56, 0x78]
        );
        let (decoded, _) = some(must(
            backend.decode_instruction(&mut module, &[0x12, 0x34, 0x56, 0x78]),
        ));
        assert_eq!(
            decoded.operands,
            [Operand::Immediate(Expr::Integer(0x1234_5678))]
        );
    }

    #[test]
    fn every_trap0_selector_round_trips_without_cached_bytes() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::hexagon());
        let trap = must(module.intern("trap0"));
        for value in 0..=u8::MAX {
            let mut instruction = Instruction::new(0, trap);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(value))));
            let encoded = must(backend.encode_instruction(&module, &instruction));
            let (mut decoded, consumed) =
                some(must(backend.decode_instruction(&mut module, &encoded)));
            assert_eq!(consumed, 4);
            assert_eq!(
                decoded.operands,
                [Operand::Immediate(Expr::Integer(i128::from(value)))]
            );
            decoded.encoding = None;
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), encoded);
        }
    }

    #[test]
    fn every_jumpr_register_round_trips_without_cached_bytes() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::hexagon());
        let jumpr = must(module.intern("jumpr"));
        for index in 0..=31 {
            let register = gpr(&mut module, &alloc::format!("r{index}"), Some(index));
            let mut instruction = Instruction::new(0, jumpr);
            instruction.operands.push(Operand::Register(register));
            let encoded = must(backend.encode_instruction(&module, &instruction));
            let (mut decoded, consumed) =
                some(must(backend.decode_instruction(&mut module, &encoded)));
            assert_eq!(consumed, 4);
            assert_eq!(must(module.resolve(decoded.mnemonic)), "jumpr");
            assert_eq!(decoded.operands, [Operand::Register(register)]);
            decoded.encoding = None;
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), encoded);
        }
    }

    #[test]
    fn checked_manifest_matches_disjoint_production_assignments() {
        let rows: Vec<_> = include_str!("../spec/hexagon-v68-standalone.tsv")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(rows.len(), ASSIGNMENTS.len());
        for (row, assignment) in rows.iter().zip(ASSIGNMENTS) {
            let mut columns = row.split('\t');
            let opcode = some(columns.next());
            let mnemonic = some(columns.next());
            let mask = some(some(columns.next()).strip_prefix("0x"));
            let value = some(some(columns.next()).strip_prefix("0x"));
            assert_eq!(must(opcode.parse::<u32>()), assignment.opcode);
            assert_eq!(mnemonic, assignment.mnemonic);
            assert_eq!(must(u32::from_str_radix(mask, 16)), assignment.mask);
            assert_eq!(must(u32::from_str_radix(value, 16)), assignment.value);
            assert_eq!(columns.count(), 3);
        }

        let mut covered = 0_u64;
        for (index, left) in ASSIGNMENTS.iter().enumerate() {
            covered += 1_u64 << (u32::BITS - left.mask.count_ones());
            for right in ASSIGNMENTS.iter().skip(index + 1) {
                let common = left.mask & right.mask;
                assert_ne!(left.value & common, right.value & common);
            }
        }
        assert_eq!(covered, 290);
        assert_eq!(u64::from(u32::MAX) + 1 - covered, 4_294_967_006);
    }

    #[test]
    fn raw_instruction_round_trips_arbitrary_word() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::hexagon());
        let insn = must(module.intern("insn"));
        let mut instruction = Instruction::new(0, insn);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1234_5678)));
        let encoded = must(backend.encode_instruction(&module, &instruction));
        assert_eq!(encoded, [0x78, 0x56, 0x34, 0x12]);

        let (decoded, len) = some(must(backend.decode_instruction(&mut module, &encoded)));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
        assert_eq!(
            decoded.operands,
            [Operand::Immediate(Expr::Integer(0x1234_5678))]
        );
    }

    #[test]
    fn invalid_forms_are_rejected() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::hexagon());

        let bad = must(module.intern("unknown"));
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(0, bad))
                .is_err()
        );

        let nop = must(module.intern("_nop"));
        let mut with_operand = Instruction::new(0, nop);
        with_operand
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &with_operand).is_err());

        let dealloc = must(module.intern("dealloc_return"));
        let mut bad_dealloc = Instruction::new(0, dealloc);
        bad_dealloc
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &bad_dealloc).is_err());

        let trap = must(module.intern("trap0"));
        let mut trap_bad = Instruction::new(0, trap);
        trap_bad
            .operands
            .push(Operand::Immediate(Expr::Integer(256)));
        assert!(backend.encode_instruction(&module, &trap_bad).is_err());
        trap_bad.operands.push(Operand::Immediate(Expr::Integer(0)));
        assert!(backend.encode_instruction(&module, &trap_bad).is_err());

        let jumpr = must(module.intern("jumpr"));
        let mut bad_jump = Instruction::new(0, jumpr);
        assert!(backend.encode_instruction(&module, &bad_jump).is_err());
        bad_jump
            .operands
            .push(Operand::Register(gpr(&mut module, "r32", Some(32))));
        assert!(backend.encode_instruction(&module, &bad_jump).is_err());
        bad_jump
            .operands
            .push(Operand::Register(gpr(&mut module, "r31", Some(31))));
        assert!(backend.encode_instruction(&module, &bad_jump).is_err());

        let mut invalid_name = Instruction::new(0, jumpr);
        invalid_name
            .operands
            .push(Operand::Register(gpr(&mut module, "badreg", None)));
        assert!(backend.encode_instruction(&module, &invalid_name).is_err());

        let wrong_class = Operand::Register(Register {
            name: must(module.intern("r1")),
            class: Some(must(module.intern("control"))),
            index: Some(1),
        });
        let mut invalid_class = Instruction::new(0, jumpr);
        invalid_class.operands.push(wrong_class);
        assert!(backend.encode_instruction(&module, &invalid_class).is_err());

        let mut inconsistent = Instruction::new(0, jumpr);
        inconsistent
            .operands
            .push(Operand::Register(gpr(&mut module, "r1", Some(2))));
        assert!(backend.encode_instruction(&module, &inconsistent).is_err());
    }

    #[test]
    fn invalid_raw_and_expression_forms_are_rejected() {
        let backend = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::hexagon());
        let insn = must(module.intern("insn"));

        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(0, insn))
                .is_err()
        );

        let mut too_many = Instruction::new(0, insn);
        too_many.operands.push(Operand::Immediate(Expr::Integer(0)));
        too_many.operands.push(Operand::Immediate(Expr::Integer(0)));
        assert!(backend.encode_instruction(&module, &too_many).is_err());

        let mut out_of_range = Instruction::new(0, insn);
        out_of_range
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1_0000_0000)));
        assert!(backend.encode_instruction(&module, &out_of_range).is_err());

        let value = must(module.intern("17"));
        let mut symbol_value = Instruction::new(0, insn);
        symbol_value
            .operands
            .push(Operand::Expression(Expr::Symbol(value)));
        assert_eq!(
            must(backend.encode_instruction(&module, &symbol_value)),
            [17, 0, 0, 0]
        );

        let bad_symbol = must(module.intern("bad"));
        let mut bad_expr = Instruction::new(0, insn);
        bad_expr
            .operands
            .push(Operand::Expression(Expr::Symbol(bad_symbol)));
        assert!(backend.encode_instruction(&module, &bad_expr).is_err());

        let mut unsupported_expr = Instruction::new(0, insn);
        unsupported_expr
            .operands
            .push(Operand::Expression(Expr::unary(
                UnaryOp::Neg,
                Expr::Integer(1),
            )));
        assert!(
            backend
                .encode_instruction(&module, &unsupported_expr)
                .is_err()
        );

        let mut wrong_operand = Instruction::new(0, insn);
        wrong_operand
            .operands
            .push(Operand::Register(gpr(&mut module, "r0", Some(0))));
        assert!(backend.encode_instruction(&module, &wrong_operand).is_err());
    }

    #[test]
    fn decode_waits_for_complete_word() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Hexagon));
        assert!(must(backend.decode_instruction(&mut module, &[0x00, 0xc0, 0x00])).is_none());
    }

    fn pred_reg(module: &mut AsmModule, name: &str, index: Option<u16>) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern("predicate"))),
            index,
        })
    }

    fn mem_op(module: &mut AsmModule, base: &str, disp: Option<i128>) -> Operand {
        let mut mem = stratum_asm::MemoryOperand::new();
        mem.base = Some(gpr(module, base, None));
        mem.displacement = disp.map(Expr::Integer);
        Operand::Memory(mem)
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn round_trip_v68(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let backend = backend();
        let mut insn = Instruction::new(0, must(module.intern(mnemonic)));
        insn.operands = operands;
        let encoded = must(backend.encode_instruction(module, &insn));
        let (mut decoded, consumed) = some(must(backend.decode_instruction(module, &encoded)));
        assert_eq!(consumed, 4, "{mnemonic}");
        decoded.encoding = None;
        assert_eq!(
            must(backend.encode_instruction(module, &decoded)),
            encoded,
            "{mnemonic}"
        );
        encoded
    }

    #[test]
    fn v68_core_instructions_encode_and_round_trip() {
        let mut m = AsmModule::from_target_spec(TargetSpec::hexagon());
        let r0 = Operand::Register(gpr(&mut m, "r0", Some(0)));
        let r1 = Operand::Register(gpr(&mut m, "r1", Some(1)));
        let r2 = Operand::Register(gpr(&mut m, "r2", Some(2)));
        let sp = Operand::Register(gpr(&mut m, "sp", Some(29)));
        let fp = Operand::Register(gpr(&mut m, "fp", Some(30)));
        let lr = Operand::Register(gpr(&mut m, "lr", Some(31)));
        let p0 = pred_reg(&mut m, "p0", Some(0));
        let p1_unclassified = Operand::Register(Register {
            name: must(m.intern("p1")),
            class: None,
            index: Some(1),
        });
        let p2_pred_alias = Operand::Register(Register {
            name: must(m.intern("p2")),
            class: Some(must(m.intern("pred"))),
            index: Some(2),
        });
        round_trip_v68(&mut m, "jumpt", vec![p1_unclassified, imm(8)]);
        round_trip_v68(&mut m, "jumpf", vec![p2_pred_alias, imm(-8)]);
        let p3 = pred_reg(&mut m, "p3", Some(3));

        assert_eq!(
            round_trip_v68(&mut m, "jumpr", vec![lr]),
            [0x00, 0xc0, 0x9f, 0x52]
        );
        let unclassified_r0 = Operand::Register(Register {
            name: must(m.intern("r0")),
            class: None,
            index: Some(0),
        });
        assert_eq!(
            round_trip_v68(&mut m, "jumpr", vec![unclassified_r0.clone()]),
            [0x00, 0xc0, 0x80, 0x52]
        );
        round_trip_v68(&mut m, "tfr", vec![unclassified_r0, r1.clone()]);
        for mnem in [
            "add", "sub", "and", "or", "xor", "mpyi", "asr", "lsr", "asl",
        ] {
            round_trip_v68(&mut m, mnem, vec![r0.clone(), r1.clone(), r2.clone()]);
        }
        round_trip_v68(&mut m, "add", vec![r0.clone(), sp, imm(-16)]);
        round_trip_v68(&mut m, "addi", vec![r0.clone(), fp, imm(1024)]);
        round_trip_v68(&mut m, "sub", vec![r0.clone(), imm(10), r1.clone()]);
        round_trip_v68(&mut m, "subi", vec![r0.clone(), imm(-20), r1.clone()]);
        round_trip_v68(&mut m, "and", vec![r0.clone(), r1.clone(), imm(0x55)]);
        round_trip_v68(&mut m, "or", vec![r0.clone(), r1.clone(), imm(-5)]);
        round_trip_v68(&mut m, "andi", vec![r0.clone(), r1.clone(), imm(12)]);
        round_trip_v68(&mut m, "ori", vec![r0.clone(), r1.clone(), imm(34)]);
        round_trip_v68(&mut m, "neg", vec![r0.clone(), r1.clone()]);
        round_trip_v68(&mut m, "not", vec![r0.clone(), r1.clone()]);
        round_trip_v68(&mut m, "tfr", vec![r0.clone(), r1.clone()]);
        round_trip_v68(&mut m, "tfri", vec![r0.clone(), imm(-16)]);
        round_trip_v68(&mut m, "mov", vec![r0.clone(), r1.clone()]);
        round_trip_v68(&mut m, "mov", vec![r0.clone(), imm(55)]);

        for mnem in ["asr", "lsr", "asl", "asri", "lsri", "asli"] {
            round_trip_v68(&mut m, mnem, vec![r0.clone(), r1.clone(), imm(7)]);
        }
        for mnem in ["cmp.eq", "cmp.gt", "cmp.gtu"] {
            round_trip_v68(&mut m, mnem, vec![p0.clone(), r1.clone(), r2.clone()]);
            round_trip_v68(&mut m, mnem, vec![p3.clone(), r1.clone(), imm(10)]);
        }
        round_trip_v68(&mut m, "cmp.eqi", vec![p0.clone(), r1.clone(), imm(-10)]);
        round_trip_v68(&mut m, "cmp.gti", vec![p0.clone(), r1.clone(), imm(100)]);
        round_trip_v68(&mut m, "cmp.gtui", vec![p0.clone(), r1, imm(500)]);

        for (mnem, disp) in [
            ("memb", Some(-3)),
            ("memub", None),
            ("memh", Some(6)),
            ("memuh", Some(-4)),
            ("memw", Some(16)),
            ("memd", Some(24)),
        ] {
            let mem = mem_op(&mut m, "sp", disp);
            round_trip_v68(&mut m, mnem, vec![r2.clone(), mem]);
        }
        for (mnem, disp) in [
            ("memb", 1),
            ("memh", 4),
            ("memw", 8),
            ("memd", 16),
            ("st.memb", -1),
            ("st.memh", -2),
            ("st.memw", -4),
            ("st.memd", -8),
        ] {
            let mem = mem_op(&mut m, "sp", Some(disp));
            round_trip_v68(&mut m, mnem, vec![mem, r2.clone()]);
        }

        round_trip_v68(&mut m, "jump", vec![imm(-16)]);
        round_trip_v68(&mut m, "call", vec![imm(32)]);
        round_trip_v68(&mut m, "jumpt", vec![p0.clone(), imm(12)]);
        round_trip_v68(&mut m, "jumpf", vec![p3, imm(-12)]);
        round_trip_v68(&mut m, "if_jump", vec![p0.clone(), imm(8)]);
        round_trip_v68(&mut m, "if_not_jump", vec![p0, imm(-8)]);
        round_trip_v68(&mut m, "allocframe", vec![imm(32)]);
        round_trip_v68(&mut m, "deallocframe", Vec::new());
    }

    #[test]
    fn assembles_standalone_fib10_linux_program() {
        let mut m = AsmModule::from_target_spec(TargetSpec::hexagon());
        let r0 = Operand::Register(gpr(&mut m, "r0", Some(0)));
        let r1 = Operand::Register(gpr(&mut m, "r1", Some(1)));
        let r2 = Operand::Register(gpr(&mut m, "r2", Some(2)));
        let r3 = Operand::Register(gpr(&mut m, "r3", Some(3)));
        let r6 = Operand::Register(gpr(&mut m, "r6", Some(6)));
        let p0 = pred_reg(&mut m, "p0", Some(0));
        let mut bytes = Vec::new();
        for (mnem, ops) in [
            ("mov", vec![r0.clone(), imm(0)]),
            ("mov", vec![r1.clone(), imm(1)]),
            ("mov", vec![r2.clone(), imm(10)]),
            ("add", vec![r3.clone(), r0.clone(), r1.clone()]),
            ("tfr", vec![r0, r1.clone()]),
            ("tfr", vec![r1, r3]),
            ("addi", vec![r2.clone(), r2.clone(), imm(-1)]),
            ("cmp.gt", vec![p0.clone(), r2, imm(0)]),
            ("jumpt", vec![p0, imm(-20)]),
            ("mov", vec![r6, imm(93)]),
            ("trap0", vec![imm(1)]),
        ] {
            bytes.extend(round_trip_v68(&mut m, mnem, ops));
        }
        assert_eq!(bytes.len(), 44);
        assert_eq!(
            bytes,
            [
                0x00, 0xc0, 0x00, 0x78, 0x21, 0xc0, 0x00, 0x78, 0x42, 0xc1, 0x00, 0x78, 0x03, 0xc1,
                0x00, 0xf3, 0x00, 0xc0, 0x61, 0x70, 0x01, 0xc0, 0x63, 0x70, 0xe2, 0xff, 0xe2, 0xbf,
                0x00, 0xc0, 0x42, 0x75, 0xf6, 0xe0, 0xdf, 0x5c, 0xa6, 0xcb, 0x00, 0x78, 0x04, 0xc0,
                0x00, 0x54,
            ]
        );
    }

    fn check_err(m: &mut AsmModule, mnem: &str, ops: Vec<Operand>) {
        let mut insn = Instruction::new(0, must(m.intern(mnem)));
        insn.operands = ops;
        assert!(backend().encode_instruction(m, &insn).is_err(), "{mnem}");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive Hexagon V68 error-path and fallback fixture"
    )]
    fn v68_error_and_fallback_paths_are_covered() {
        let backend = backend();
        let mut m = AsmModule::from_target_spec(TargetSpec::hexagon());
        let r0 = Operand::Register(gpr(&mut m, "r0", Some(0)));
        let r1 = Operand::Register(gpr(&mut m, "r1", Some(1)));
        let p0 = pred_reg(&mut m, "p0", Some(0));
        let bad_gpr_class = Operand::Register(Register {
            name: must(m.intern("r0")),
            class: Some(must(m.intern("control"))),
            index: Some(0),
        });
        let mismatch_gpr = Operand::Register(gpr(&mut m, "r0", Some(1)));
        let bad_pred_class = Operand::Register(Register {
            name: must(m.intern("p0")),
            class: Some(must(m.intern("gpr"))),
            index: Some(0),
        });
        let bad_pred_name = pred_reg(&mut m, "q0", None);
        let bad_pred_num = pred_reg(&mut m, "px", None);
        let oob_pred = pred_reg(&mut m, "p4", None);
        let mismatch_pred = pred_reg(&mut m, "p0", Some(1));
        let bad_gpr_num = Operand::Register(gpr(&mut m, "rx", None));

        check_err(&mut m, "add", vec![r0.clone()]);
        check_err(&mut m, "add", vec![bad_gpr_class, r0.clone(), r1.clone()]);
        check_err(&mut m, "add", vec![mismatch_gpr, r0.clone(), r1.clone()]);
        check_err(&mut m, "add", vec![bad_gpr_num, r0.clone(), r1.clone()]);
        check_err(&mut m, "add", vec![imm(0), r0.clone(), r1.clone()]);
        check_err(&mut m, "xor", vec![r0.clone(), r1.clone(), imm(1)]);
        check_err(&mut m, "addi", vec![r0.clone(), r1.clone(), imm(70_000)]);
        check_err(&mut m, "asri", vec![r0.clone(), r1.clone(), imm(32)]);
        check_err(&mut m, "cmp.eq", vec![imm(0), r0.clone(), r1.clone()]);
        check_err(
            &mut m,
            "cmp.eq",
            vec![bad_pred_class, r0.clone(), r1.clone()],
        );
        check_err(
            &mut m,
            "cmp.eq",
            vec![bad_pred_name, r0.clone(), r1.clone()],
        );
        check_err(&mut m, "cmp.eq", vec![bad_pred_num, r0.clone(), r1.clone()]);
        check_err(&mut m, "cmp.eq", vec![oob_pred, r0.clone(), r1.clone()]);
        check_err(
            &mut m,
            "cmp.eq",
            vec![mismatch_pred, r0.clone(), r1.clone()],
        );
        let sp_zero = mem_op(&mut m, "sp", Some(0));
        let sp_three = mem_op(&mut m, "sp", Some(3));
        let sp_oob = mem_op(&mut m, "sp", Some(8192));
        check_err(&mut m, "memub", vec![sp_zero.clone(), r0.clone()]);
        check_err(&mut m, "st.memw", vec![r0.clone(), r1.clone()]);
        check_err(&mut m, "memw", vec![r0.clone(), r1.clone()]);
        check_err(&mut m, "memd", vec![r1.clone(), sp_zero.clone()]);
        check_err(&mut m, "st.memd", vec![sp_zero, r1]);
        check_err(&mut m, "memw", vec![r0.clone(), sp_three]);
        check_err(&mut m, "memw", vec![r0.clone(), sp_oob]);

        let mut indexed_mem = stratum_asm::MemoryOperand::new();
        indexed_mem.base = Some(gpr(&mut m, "r0", Some(0)));
        indexed_mem.index = Some(gpr(&mut m, "r1", Some(1)));
        check_err(
            &mut m,
            "memw",
            vec![r0.clone(), Operand::Memory(indexed_mem)],
        );
        let mut scaled_mem = stratum_asm::MemoryOperand::new();
        scaled_mem.base = Some(gpr(&mut m, "r0", Some(0)));
        scaled_mem.scale = 2;
        check_err(
            &mut m,
            "memw",
            vec![r0.clone(), Operand::Memory(scaled_mem)],
        );
        check_err(
            &mut m,
            "memw",
            vec![
                r0.clone(),
                Operand::Memory(stratum_asm::MemoryOperand::new()),
            ],
        );

        check_err(&mut m, "jump", vec![imm(2)]);
        check_err(&mut m, "jump", vec![imm(1 << 24)]);
        check_err(&mut m, "jumpt", vec![p0, r0]);
        check_err(&mut m, "allocframe", vec![imm(4)]);
        check_err(&mut m, "allocframe", vec![imm(-8)]);
        check_err(&mut m, "allocframe", vec![imm(16_384)]);
        check_err(&mut m, "deallocframe", vec![imm(0)]);

        let sym_ok = Operand::Expression(Expr::Symbol(must(m.intern("8"))));
        let sym_bad = Operand::Expression(Expr::Symbol(must(m.intern("nope"))));
        let expr_bad = Operand::Expression(Expr::unary(UnaryOp::Neg, Expr::Integer(1)));
        let mut insn = Instruction::new(0, must(m.intern("allocframe")));
        insn.operands = vec![sym_ok];
        assert!(backend.encode_instruction(&m, &insn).is_ok());
        check_err(&mut m, "allocframe", vec![sym_bad]);
        check_err(&mut m, "allocframe", vec![expr_bad]);

        // Unmatched words with PP=11 or PP!=11 fall back cleanly to raw `insn`.
        for word in [
            0x0000_0000_u32,
            0x5000_c000,
            0x7000_c000,
            0x8000_c000,
            0x91a0_c000,
            0x91c0_c001,
            0x9000_c000,
            0xa1a0_c000,
            0xa1c0_c100,
            0xa000_c000,
            0xc000_c000,
            0xe000_c000,
            0xf000_c000,
            0x0000_c000,
        ] {
            let raw = word.to_le_bytes();
            let (decoded, len) = some(must(backend.decode_instruction(&mut m, &raw)));
            assert_eq!(len, 4);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn", "{word:#010x}");
        }
    }
}
