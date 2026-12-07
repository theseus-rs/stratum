#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    OperandKind, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RSEL_FULL: u32 = 7;
const FMT2_OP: u32 = 1 << 29;
const IO_BIT: u32 = 1 << 24;
const SUBOP_OR: u32 = 9;
const SUBOP_NOT: u32 = 11;
const SUBOP_JMP: u32 = 0;
const SUBOP_JAL: u32 = 1;
const SUBOP_LDI: u32 = 2;
const SUBOP_HALT: u32 = 5;
const SUBOP_SLP: u32 = 15;
const NOP_WORD: u32 = (SUBOP_OR << 25) | (RSEL_FULL << 21) | (RSEL_FULL << 13) | (RSEL_FULL << 5);
const HALT_WORD: u32 = FMT2_OP | (SUBOP_HALT << 25);

const ALIAS_COUNT: usize = 1;
const RAW_FORMS: usize = 3;
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of declared TI PRU instruction forms (canonical plus aliases plus raw).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + ALIAS_COUNT + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Texas Instruments PRU neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Little-endian 32-bit PRU Format 1 ALU/shift/bit, Format 2 jump/load-immediate/halt/sleep, and Format 6 memory and constant-table block transfer encodings",
    },
    TableProvenance {
        source: "Stratum first-party Texas Instruments PRU backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression"];
const FEATURES: &[&str] = &["base", "alu", "control", "memory", "alias", "raw"];

/// Compatibility smoke table of canonical Texas Instruments PRU instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: NOP_WORD,
        mnemonic: "nop",
        operands: &[],
        little: &[0xe0, 0xe0, 0xe0, 0x12],
        big: None,
    },
    StaticInstructionDef {
        opcode: HALT_WORD,
        mnemonic: "halt",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x2a],
        big: None,
    },
    StaticInstructionDef {
        opcode: FMT2_OP | (SUBOP_SLP << 25),
        mnemonic: "slp",
        operands: &[OperandKind::Immediate],
        little: &[0x00, 0x00, 0x00, 0x3e],
        big: None,
    },
];

/// Backend family metadata for Texas Instruments PRU.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Pru,
    aliases: &["pru", "pru-elf", "pru-unknown-elf"],
    modes: &["pru"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Texas Instruments PRU target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Pru
    }

    /// Returns the instruction form count.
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

/// Returns the Texas Instruments PRU target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_family(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        if let Some(raw) = try_encode_raw(mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        if mnemonic.eq_ignore_ascii_case("mov") {
            let [rd, rs1] = instruction.operands.as_slice() else {
                return Err(Error::Malformed("pru operand count"));
            };
            let word = (SUBOP_OR << 25)
                | IO_BIT
                | rs1_field(reg_num(module, rs1)?)
                | rd_field(reg_num(module, rd)?);
            return Ok(word.to_le_bytes().to_vec());
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("pru instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(word.to_le_bytes().to_vec())
    }

    fn encode_instruction_at(
        &self,
        module: &AsmModule,
        instruction: &Instruction,
        _address: u64,
    ) -> Result<Vec<u8>> {
        self.encode_instruction(module, instruction)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        ensure_family(module)?;
        let Some(&raw) = bytes.first_chunk::<4>() else {
            let Some(&byte) = bytes.first() else {
                return Ok(None);
            };
            return raw_byte(module, byte);
        };
        let word = u32::from_le_bytes(raw);
        if let Some((def, operands)) = decode_word(module, word)? {
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(word, mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 4)));
        }
        raw_word(module, word, raw)
    }

    fn decode_instruction_at(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
        _address: u64,
    ) -> DecodeResult {
        self.decode_instruction(module, bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed(u32),
    Alu(u32),
    Not,
    Jmp,
    Jal,
    Ldi,
    Slp,
    BlockTransfer { opcode: u32, constant_base: bool },
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    form: Form,
}

macro_rules! def {
    ($mnemonic:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    // Fixed forms (nop checked before or)
    def!("nop", Form::Fixed(NOP_WORD)),
    def!("halt", Form::Fixed(HALT_WORD)),
    // Format 1 ALU
    def!("add", Form::Alu(0)),
    def!("adc", Form::Alu(1)),
    def!("sub", Form::Alu(2)),
    def!("suc", Form::Alu(3)),
    def!("lsl", Form::Alu(4)),
    def!("lsr", Form::Alu(5)),
    def!("rsb", Form::Alu(6)),
    def!("rsc", Form::Alu(7)),
    def!("and", Form::Alu(8)),
    def!("or", Form::Alu(SUBOP_OR)),
    def!("xor", Form::Alu(10)),
    def!("not", Form::Not),
    def!("min", Form::Alu(12)),
    def!("max", Form::Alu(13)),
    def!("clr", Form::Alu(14)),
    def!("set", Form::Alu(15)),
    // Format 2 control & immediate
    def!("jmp", Form::Jmp),
    def!("jal", Form::Jal),
    def!("ldi", Form::Ldi),
    def!("slp", Form::Slp),
    // Format 6 block transfers
    def!(
        "lbbo",
        Form::BlockTransfer {
            opcode: 0xf000_0000,
            constant_base: false,
        }
    ),
    def!(
        "sbbo",
        Form::BlockTransfer {
            opcode: 0xe000_0000,
            constant_base: false,
        }
    ),
    def!(
        "lbco",
        Form::BlockTransfer {
            opcode: 0x9000_0000,
            constant_base: true,
        }
    ),
    def!(
        "sbco",
        Form::BlockTransfer {
            opcode: 0x8000_0000,
            constant_base: true,
        }
    ),
];

fn ensure_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Pru {
        Ok(())
    } else {
        Err(Error::Unsupported("pru target family"))
    }
}

const fn rd_field(reg: u32) -> u32 {
    (RSEL_FULL << 5) | reg
}

const fn rs1_field(reg: u32) -> u32 {
    (RSEL_FULL << 13) | (reg << 8)
}

const fn rs2_field(reg: u32) -> u32 {
    (RSEL_FULL << 21) | (reg << 16)
}

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn try_encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if matches!(mnemonic, "insn" | "insn32" | ".insn" | ".word" | ".inst") {
        let [op] = operands else {
            return Err(Error::Malformed("pru raw word operand count"));
        };
        return Ok(Some(
            operand_u32(op, "pru raw word")?.to_le_bytes().to_vec(),
        ));
    }
    if matches!(mnemonic, "insn16" | ".short") {
        let [op] = operands else {
            return Err(Error::Malformed("pru raw halfword operand count"));
        };
        return Ok(Some(
            operand_u16(op, "pru raw halfword")?.to_le_bytes().to_vec(),
        ));
    }
    if matches!(mnemonic, "insn8" | ".byte") {
        let [op] = operands else {
            return Err(Error::Malformed("pru raw byte operand count"));
        };
        return Ok(Some(vec![operand_u8(op, "pru raw byte")?]));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed(word) => {
            if !operands.is_empty() {
                return Err(Error::Malformed("pru operand count"));
            }
            Ok(word)
        }
        Form::Alu(subop) => {
            let [rd, rs1, rhs] = operands else {
                return Err(Error::Malformed("pru operand count"));
            };
            let base =
                (subop << 25) | rs1_field(reg_num(module, rs1)?) | rd_field(reg_num(module, rd)?);
            Ok(base | encode_reg_or_imm8(module, rhs)?)
        }
        Form::Not => {
            let [rd, rs1] = operands else {
                return Err(Error::Malformed("pru operand count"));
            };
            Ok((SUBOP_NOT << 25)
                | IO_BIT
                | rs1_field(reg_num(module, rs1)?)
                | rd_field(reg_num(module, rd)?))
        }
        Form::Jmp => {
            let [target] = operands else {
                return Err(Error::Malformed("pru operand count"));
            };
            Ok(FMT2_OP | (SUBOP_JMP << 25) | encode_reg_or_imm16(module, target)?)
        }
        Form::Jal => {
            let [rd, target] = operands else {
                return Err(Error::Malformed("pru operand count"));
            };
            Ok(FMT2_OP
                | (SUBOP_JAL << 25)
                | encode_reg_or_imm16(module, target)?
                | rd_field(reg_num(module, rd)?))
        }
        Form::Ldi => {
            let [rd, imm] = operands else {
                return Err(Error::Malformed("pru operand count"));
            };
            let val = u32::from(operand_u16(imm, "pru ldi imm16")?);
            Ok(FMT2_OP | (SUBOP_LDI << 25) | (val << 8) | rd_field(reg_num(module, rd)?))
        }
        Form::Slp => {
            let [wake] = operands else {
                return Err(Error::Malformed("pru operand count"));
            };
            let val = operand_value(wake, "pru slp wake")?;
            if !(0..=1).contains(&val) {
                return Err(Error::ValueOutOfRange("pru slp wake"));
            }
            Ok(FMT2_OP | (SUBOP_SLP << 25) | (u32::try_from(val).unwrap_or(0) << 23))
        }
        Form::BlockTransfer {
            opcode,
            constant_base,
        } => {
            let [reg, base_op, offset_op, len_op] = operands else {
                return Err(Error::Malformed("pru operand count"));
            };
            let reg_idx = reg_num(module, reg)?;
            let base = if constant_base {
                let v = operand_value(base_op, "pru constant base")?;
                if !(0..=31).contains(&v) {
                    return Err(Error::ValueOutOfRange("pru constant base"));
                }
                u32::try_from(v).unwrap_or(0)
            } else {
                reg_num(module, base_op)?
            };
            let offset = encode_reg_or_imm8(module, offset_op)?;
            let length = encode_block_len(len_op)?;
            Ok(opcode | length | offset | (base << 8) | reg_idx)
        }
    }
}

fn encode_reg_or_imm8(module: &AsmModule, operand: &Operand) -> Result<u32> {
    if matches!(operand, Operand::Register(_)) {
        Ok(rs2_field(reg_num(module, operand)?))
    } else {
        let imm = u32::from(operand_u8(operand, "pru imm8")?);
        Ok(IO_BIT | (imm << 16))
    }
}

fn encode_reg_or_imm16(module: &AsmModule, operand: &Operand) -> Result<u32> {
    if matches!(operand, Operand::Register(_)) {
        Ok(rs2_field(reg_num(module, operand)?))
    } else {
        let imm = u32::from(operand_u16(operand, "pru imm16")?);
        Ok(IO_BIT | (imm << 8))
    }
}

fn encode_block_len(operand: &Operand) -> Result<u32> {
    let val = operand_value(operand, "pru block length")?;
    if !(1..=124).contains(&val) {
        return Err(Error::ValueOutOfRange("pru block length"));
    }
    let encoded = u32::try_from(val - 1).unwrap_or(0);
    Ok(((encoded & 1) << 7) | (((encoded >> 1) & 7) << 13) | ((encoded >> 4) << 25))
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<(&'static Def, Vec<Operand>)>> {
    let Some(def) = DEFS.iter().find(|def| matches_def(def, word)) else {
        return Ok(None);
    };
    let rd = word & 0x1f;
    let rs1 = (word >> 8) & 0x1f;
    let rs2 = (word >> 16) & 0x1f;
    let imm8 = (word >> 16) & 0xff;
    let imm16 = (word >> 8) & 0xffff;
    let is_imm = (word & IO_BIT) != 0;
    let operands = match def.form {
        Form::Fixed(_) => Vec::new(),
        Form::Alu(_) => vec![
            reg_operand(module, rd)?,
            reg_operand(module, rs1)?,
            if is_imm {
                imm_operand(i128::from(imm8))
            } else {
                reg_operand(module, rs2)?
            },
        ],
        Form::Not => vec![reg_operand(module, rd)?, reg_operand(module, rs1)?],
        Form::Jmp => vec![if is_imm {
            imm_operand(i128::from(imm16))
        } else {
            reg_operand(module, rs2)?
        }],
        Form::Jal => vec![
            reg_operand(module, rd)?,
            if is_imm {
                imm_operand(i128::from(imm16))
            } else {
                reg_operand(module, rs2)?
            },
        ],
        Form::Ldi => vec![reg_operand(module, rd)?, imm_operand(i128::from(imm16))],
        Form::Slp => vec![imm_operand(i128::from((word >> 23) & 1))],
        Form::BlockTransfer { constant_base, .. } => {
            let base = if constant_base {
                imm_operand(i128::from(rs1))
            } else {
                reg_operand(module, rs1)?
            };
            let offset = if is_imm {
                imm_operand(i128::from(imm8))
            } else {
                reg_operand(module, rs2)?
            };
            let encoded = ((word >> 7) & 1) | (((word >> 13) & 7) << 1) | (((word >> 25) & 7) << 4);
            vec![
                reg_operand(module, rd)?,
                base,
                offset,
                imm_operand(i128::from(encoded + 1)),
            ]
        }
    };
    Ok(Some((def, operands)))
}

fn matches_def(def: &Def, word: u32) -> bool {
    let fmt = word >> 29;
    let subop = (word >> 25) & 0x0f;
    let rd_full = ((word >> 5) & 7) == RSEL_FULL;
    let rs1_full = ((word >> 13) & 7) == RSEL_FULL;
    let rs2_full = ((word >> 21) & 7) == RSEL_FULL;
    let is_imm = (word & IO_BIT) != 0;
    match def.form {
        Form::Fixed(exact) => word == exact,
        Form::Alu(op) => fmt == 0 && subop == op && rd_full && rs1_full && (is_imm || rs2_full),
        Form::Not => {
            fmt == 0
                && subop == SUBOP_NOT
                && is_imm
                && rd_full
                && rs1_full
                && (word & 0x00ff_0000) == 0
        }
        Form::Jmp => {
            fmt == 1
                && subop == SUBOP_JMP
                && if is_imm {
                    word.trailing_zeros() >= 8
                } else {
                    rs2_full && word.trailing_zeros() >= 16
                }
        }
        Form::Jal => {
            fmt == 1
                && subop == SUBOP_JAL
                && rd_full
                && (is_imm || (rs2_full && (word & 0xff00) == 0))
        }
        Form::Ldi => fmt == 1 && subop == SUBOP_LDI && !is_imm && rd_full,
        Form::Slp => fmt == 1 && subop == SUBOP_SLP && (word & 0x017f_ffff) == 0,
        Form::BlockTransfer { opcode, .. } => {
            let encoded = ((word >> 7) & 1) | (((word >> 13) & 7) << 1) | (((word >> 25) & 7) << 4);
            (word & 0xf000_0000) == opcode
                && (word & 0x60) == 0
                && encoded < 124
                && (is_imm || rs2_full)
        }
    }
}

fn raw_word(module: &mut AsmModule, word: u32, raw: [u8; 4]) -> DecodeResult {
    let mnemonic = module.intern("insn32")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.features.push(module.intern("raw")?);
    instruction.operands.push(imm_operand(i128::from(word)));
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: false,
    });
    Ok(Some((instruction, 4)))
}

fn raw_byte(module: &mut AsmModule, byte: u8) -> DecodeResult {
    let mnemonic = module.intern("insn8")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.features.push(module.intern("raw")?);
    instruction.operands.push(imm_operand(i128::from(byte)));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![byte],
        canonical: false,
    });
    Ok(Some((instruction, 1)))
}

const REG_NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31",
];

fn reg_num(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("pru register operand"));
    };
    register_index(module, register)
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u32> {
    let name = module.resolve(register.name)?;
    let parsed = register_name(name);
    if let Some(index) = register.index {
        let idx = u32::from(index);
        if idx >= 32 {
            return Err(Error::ValueOutOfRange("pru register"));
        }
        if let Some(named) = parsed
            && named != idx
        {
            return Err(Error::Malformed("pru register mismatch"));
        }
        return Ok(idx);
    }
    parsed.ok_or(Error::Malformed("pru register"))
}

fn register_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    let num = digits.parse::<u32>().ok()?;
    (num < 32).then_some(num)
}

fn reg_operand(module: &mut AsmModule, index: u32) -> Result<Operand> {
    let name = REG_NAMES
        .get(index as usize)
        .copied()
        .ok_or(Error::ValueOutOfRange("pru register"))?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::try_from(index).unwrap_or(0)),
    }))
}

const fn imm_operand(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

fn operand_u32(operand: &Operand, what: &'static str) -> Result<u32> {
    u32::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u16(operand: &Operand, what: &'static str) -> Result<u16> {
    u16::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u8(operand: &Operand, what: &'static str) -> Result<u8> {
    u8::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap results after constructing valid inputs"
)]
mod tests {
    use super::{DEFS, Form, INSTRUCTION_FORMS, backend};
    use alloc::{format, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, Operand, Register, TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("valid test case should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::pru())
    }

    fn reg(module: &mut AsmModule, idx: u32) -> Operand {
        must(super::reg_operand(module, idx))
    }

    fn imm(val: i128) -> Operand {
        Operand::Immediate(Expr::Integer(val))
    }

    fn try_encode(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let sym = module.intern(mnemonic)?;
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        backend().encode_instruction(module, &insn)
    }

    #[test]
    fn metadata_and_accessors() {
        let be = backend();
        assert_eq!(be.family(), IsaFamily::Pru);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Pru);
        assert_ne!(format!("{be:?}"), "");
    }

    #[test]
    fn all_forms_cache_free_round_trip() {
        let be = backend();
        let mut m = module();

        for def in DEFS {
            let cases: Vec<Vec<Operand>> = match def.form {
                Form::Fixed(_) => vec![vec![]],
                Form::Alu(_) => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2), reg(&mut m, 3)],
                    vec![reg(&mut m, 31), reg(&mut m, 30), imm(255)],
                    vec![reg(&mut m, 1), reg(&mut m, 2), imm(0)],
                ],
                Form::Not => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2)],
                    vec![reg(&mut m, 31), reg(&mut m, 0)],
                ],
                Form::Jmp => vec![vec![reg(&mut m, 5)], vec![imm(0x1234)]],
                Form::Jal => vec![
                    vec![reg(&mut m, 3), reg(&mut m, 5)],
                    vec![reg(&mut m, 3), imm(0xabcd)],
                ],
                Form::Ldi => vec![
                    vec![reg(&mut m, 1), imm(0)],
                    vec![reg(&mut m, 31), imm(65_535)],
                ],
                Form::Slp => vec![vec![imm(0)], vec![imm(1)]],
                Form::BlockTransfer { constant_base, .. } => {
                    let base_lo = if constant_base {
                        imm(0)
                    } else {
                        reg(&mut m, 2)
                    };
                    let base_hi = if constant_base {
                        imm(31)
                    } else {
                        reg(&mut m, 31)
                    };
                    vec![
                        vec![reg(&mut m, 1), base_lo, reg(&mut m, 3), imm(1)],
                        vec![reg(&mut m, 30), base_hi, imm(255), imm(124)],
                    ]
                }
            };
            for ops in cases {
                let bytes = must(try_encode(&mut m, def.mnemonic, ops));
                assert_eq!(bytes.len(), 4, "{}", def.mnemonic);

                let (mut decoded, consumed) =
                    must(must(be.decode_instruction_at(&mut m, &bytes, 0x500)).ok_or(()));
                assert_eq!(consumed, 4, "{}", def.mnemonic);
                assert_eq!(must(m.resolve(decoded.mnemonic)), def.mnemonic);

                assert_eq!(must(be.encode_instruction_at(&m, &decoded, 0x500)), bytes);
                decoded.encoding = None;
                assert_eq!(must(be.encode_instruction(&m, &decoded)), bytes);
            }
        }
    }

    #[test]
    fn mov_alias_and_known_encodings() {
        let be = backend();
        let mut m = module();
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);
        let r2 = reg(&mut m, 2);
        let r31 = reg(&mut m, 31);
        assert_eq!(
            must(try_encode(&mut m, "add", vec![r1.clone(), r2, imm(5)])),
            [0xe1, 0xe2, 0x05, 0x01]
        );
        assert_eq!(
            must(try_encode(&mut m, "ldi", vec![r1, imm(65_535)])),
            [0xe1, 0xff, 0xff, 0x24]
        );
        let mov_bytes = must(try_encode(&mut m, "mov", vec![r31, r0]));
        assert_eq!(mov_bytes, [0xff, 0xe0, 0x00, 0x13]);
        let (mut dec, len) = must(must(be.decode_instruction(&mut m, &mov_bytes)).ok_or(()));
        assert_eq!(len, 4);
        dec.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec)), mov_bytes);
    }

    #[test]
    fn raw_preservation_and_fallback() {
        let be = backend();
        let mut m = module();
        assert_eq!(
            must(try_encode(&mut m, "insn32", vec![imm(0x1234_5678)])),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert_eq!(
            must(try_encode(&mut m, "insn16", vec![imm(0x1234)])),
            [0x34, 0x12]
        );
        assert_eq!(must(try_encode(&mut m, "insn8", vec![imm(0xfe)])), [0xfe]);

        // Unrecognized word (e.g. byte-slice RSEL != 7) falls back to insn32
        let unknown = 0x0000_0001_u32.to_le_bytes();
        let (mut dec, len) = must(must(be.decode_instruction(&mut m, &unknown)).ok_or(()));
        assert_eq!(len, 4);
        assert_eq!(must(m.resolve(dec.mnemonic)), "insn32");
        dec.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec)), unknown);

        // Truncated <4 bytes falls back to insn8; empty returns None
        let (mut dec_b, len_b) = must(must(be.decode_instruction(&mut m, &[0x77, 0x88])).ok_or(()));
        assert_eq!(len_b, 1);
        assert_eq!(must(m.resolve(dec_b.mnemonic)), "insn8");
        dec_b.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec_b)), [0x77]);
        assert!(must(be.decode_instruction(&mut m, &[])).is_none());
    }

    #[test]
    fn wrong_family_and_error_paths() {
        let be = backend();
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let nop = must(wrong.intern("nop"));
        assert!(
            be.encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(be.decode_instruction(&mut wrong, &[0, 0, 0, 0]).is_err());

        let mut m = module();
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);

        assert!(try_encode(&mut m, "unknown", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![imm(-1)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(0x1_0000)]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());

        assert!(try_encode(&mut m, "mov", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "nop", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "not", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "jmp", vec![]).is_err());
        assert!(try_encode(&mut m, "jal", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "ldi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "slp", vec![]).is_err());
        assert!(try_encode(&mut m, "slp", vec![imm(2)]).is_err());
        assert!(try_encode(&mut m, "lbbo", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "lbbo", vec![r0.clone(), r1.clone(), imm(0), imm(0)]).is_err());
        assert!(try_encode(&mut m, "lbbo", vec![r0.clone(), r1, imm(0), imm(125)]).is_err());
        assert!(try_encode(&mut m, "lbco", vec![r0.clone(), imm(32), imm(0), imm(4)]).is_err());

        let named = Register {
            name: must(m.intern("R9")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::register_index(&m, &named)), 9);
        assert!(super::reg_operand(&mut m, 32).is_err());
        let bad_idx = Register {
            name: must(m.intern("r0")),
            class: None,
            index: Some(32),
        };
        assert!(super::register_index(&m, &bad_idx).is_err());
        let mismatch = Register {
            name: must(m.intern("r1")),
            class: None,
            index: Some(2),
        };
        assert!(super::register_index(&m, &mismatch).is_err());
        let bad_name = Register {
            name: must(m.intern("bogus")),
            class: None,
            index: None,
        };
        assert!(super::register_index(&m, &bad_name).is_err());
        assert!(super::reg_num(&m, &imm(0)).is_err());

        let sym = must(m.intern("sym"));
        assert!(super::operand_value(&r0, "test").is_err());
        assert!(super::expr_value(&Expr::Symbol(sym), "test").is_err());

        // Index-backed register whose symbolic name does not parse as r0..r31.
        let alias = Register {
            name: must(m.intern("sp")),
            class: None,
            index: Some(2),
        };
        assert_eq!(must(super::register_index(&m, &alias)), 2);
    }

    #[test]
    fn decode_malformed_words_fall_back_to_insn32() {
        let be = backend();
        let mut m = module();
        let invalid_words: &[u32] = &[
            // ALU (add): fmt=0, subop=0, rd_full=true, rs1_full=false
            0x0100_00e0,
            // NOT: fmt=0, subop=11 with missing IO_BIT, missing rd_full, missing rs1_full, nonzero imm
            0x1600_0000,
            0x1700_0000,
            0x1700_00e0,
            0x1701_e0e0,
            // JMP: fmt=1, subop=0, register form with rs2_full=false
            0x2000_0000,
            // JAL: fmt=1, subop=1 with rd_full=false and register form with rs2_full=false
            0x2200_0000,
            0x2200_00e0,
            // LDI: fmt=1, subop=2 with IO_BIT set and with rd_full=false
            0x2500_00e0,
            0x2400_0000,
            // Format 2 unrecognized subop (reaches Slp with fmt=1, subop!=15) and non-zero reserved bits
            0x2600_0000,
            0x3e00_0001,
            // Block transfer (lbbo): non-zero reserved bits (0x60) and encoded >= 124
            0xf000_0020,
            0xfe00_e080,
        ];
        for &word in invalid_words {
            let raw = word.to_le_bytes();
            let (dec, consumed) = must(must(be.decode_instruction(&mut m, &raw)).ok_or(()));
            assert_eq!(consumed, 4, "{word:#010x}");
            assert_eq!(must(m.resolve(dec.mnemonic)), "insn32", "{word:#010x}");
        }
    }
}
