#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["insn", "insn16", ".insn", ".short", ".word", ".inst"];
type DecodeResult = Result<Option<(Instruction, usize)>>;

const EP_REG: u16 = 30;

/// Number of structured `V850` instruction forms plus raw halfword preservation.
pub const INSTRUCTION_FORMS: usize = 68 + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (NEC/Renesas V850 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "16/32-bit little-endian Format I-X encodings for core ALU, shift, ep-relative, register-indirect, branch, jump, setf, and system forms",
    },
    TableProvenance {
        source: "Stratum first-party NEC/Renesas V850 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const FEATURES: &[&str] = &["base", "raw", "ep-short", "branch", "system"];
const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "condition_code",
];

/// Representative smoke instruction definitions for the `V850` backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0120,
        mnemonic: "halt",
        operands: &[],
        little: &[0xe0, 0x07, 0x20, 0x01],
        big: Some(&[0x07, 0xe0, 0x01, 0x20]),
    },
    StaticInstructionDef {
        opcode: 0x0140,
        mnemonic: "reti",
        operands: &[],
        little: &[0xe0, 0x07, 0x40, 0x01],
        big: Some(&[0x07, 0xe0, 0x01, 0x40]),
    },
    StaticInstructionDef {
        opcode: 0x0160,
        mnemonic: "di",
        operands: &[],
        little: &[0xe0, 0x07, 0x60, 0x01],
        big: Some(&[0x07, 0xe0, 0x01, 0x60]),
    },
    StaticInstructionDef {
        opcode: 0x8160,
        mnemonic: "ei",
        operands: &[],
        little: &[0xe0, 0x87, 0x60, 0x01],
        big: Some(&[0x87, 0xe0, 0x01, 0x60]),
    },
];

/// Backend family metadata for `V850`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::V850,
    aliases: &["v850", "v850e", "v850e2", "rh850"],
    modes: &["v850"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// NEC/Renesas `V850` target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::V850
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

/// Returns the `V850` target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_target(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?;
        if RAW_MNEMONICS.contains(&mnemonic) {
            return encode_raw(module, &instruction.operands);
        }
        encode_named(module, mnemonic, &instruction.operands)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        ensure_target(module)?;
        let [b0, b1, ..] = *bytes else {
            return Ok(None);
        };
        let h0 = read_u16(module, [b0, b1]);
        if let Some((opcode, name, operands, len)) = decode_halfword(module, h0, bytes)? {
            let mnemonic = module.intern(name)?;
            let mut instruction = Instruction::new(opcode, mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..len).unwrap_or(&[b0, b1]).to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, len)));
        }

        let mnemonic = module.intern("insn")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(h0))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![b0, b1],
            canonical: false,
        });
        Ok(Some((instruction, 2)))
    }
}

const REG_REG_OPS: &[(&str, u16)] = &[
    ("not", 0x01),
    ("divh", 0x02),
    ("satsubr", 0x04),
    ("satsub", 0x05),
    ("or", 0x08),
    ("xor", 0x09),
    ("and", 0x0a),
    ("tst", 0x0b),
    ("subr", 0x0c),
    ("sub", 0x0d),
];

const REG_OR_SIMM5_OPS: &[(&str, u16, u16)] = &[
    ("mov", 0x00, 0x10),
    ("satadd", 0x06, 0x11),
    ("mulh", 0x07, 0x17),
    ("add", 0x0e, 0x12),
    ("cmp", 0x0f, 0x13),
];

const SHIFT_UIMM5_OPS: &[(&str, u16)] = &[("shr", 0x14), ("sar", 0x15), ("shl", 0x16)];

const FORMAT_VI_OPS: &[(&str, u16, bool)] = &[
    ("addi", 0x30, true),
    ("movea", 0x31, true),
    ("movhi", 0x32, false),
    ("satsubi", 0x33, true),
    ("ori", 0x34, false),
    ("xori", 0x35, false),
    ("andi", 0x36, false),
    ("mulhi", 0x37, true),
];

const BRANCH_NAMES: [&str; 16] = [
    "bv", "bl", "be", "bnh", "bn", "br", "blt", "ble", "bnv", "bnl", "bne", "bh", "bp", "bsa",
    "bge", "bgt",
];

const COND_NAMES: [&str; 16] = [
    "v", "l", "e", "nh", "n", "t", "lt", "le", "nv", "nl", "ne", "h", "p", "sa", "ge", "gt",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemSize {
    Byte,
    Half,
    Word,
}

fn ensure_target(module: &AsmModule) -> Result<()> {
    if module.target().family != IsaFamily::V850 {
        return Err(Error::Unsupported(
            "V850 backend used with another ISA family",
        ));
    }
    Ok(())
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Malformed("v850 raw operand count"));
    };
    let word = operand_u16(operand, "v850 raw halfword")?;
    Ok(encode_u16(module, word).to_vec())
}

fn encode_named(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    let lower = mnemonic.to_ascii_lowercase();
    if let Some((_, op)) = REG_REG_OPS.iter().find(|(name, _)| *name == lower) {
        return encode_reg_reg(module, operands, *op);
    }
    if let Some((_, op_reg, op_imm)) = REG_OR_SIMM5_OPS.iter().find(|(name, _, _)| *name == lower) {
        return encode_reg_or_simm5(module, operands, *op_reg, *op_imm);
    }
    if let Some((_, op)) = SHIFT_UIMM5_OPS.iter().find(|(name, _)| *name == lower) {
        let [imm_op, reg2_op] = operands else {
            return Err(Error::Malformed("v850 operand count"));
        };
        let field = uimm5_field(operand_value(imm_op, "v850 shift")?)?;
        let reg2 = parse_reg(module, reg2_op)?;
        return Ok(encode_u16(module, (reg2 << 11) | (*op << 5) | field).to_vec());
    }
    if let Some((_, op, _)) = FORMAT_VI_OPS.iter().find(|(name, _, _)| *name == lower) {
        let [imm_op, reg1_op, reg2_op] = operands else {
            return Err(Error::Malformed("v850 operand count"));
        };
        let imm = imm16_field(operand_value(imm_op, "v850 imm16")?)?;
        let reg1 = parse_reg(module, reg1_op)?;
        let reg2 = parse_reg(module, reg2_op)?;
        return Ok(encode_two_halfwords(
            module,
            (reg2 << 11) | (*op << 5) | reg1,
            imm,
        ));
    }
    if let Some(cond) = branch_condition(&lower) {
        return encode_branch(module, operands, cond);
    }

    match lower.as_str() {
        "nop" => {
            expect_count(operands, 0)?;
            Ok(encode_u16(module, 0x0000).to_vec())
        }
        "halt" => {
            expect_count(operands, 0)?;
            Ok(encode_two_halfwords(module, 0x07e0, 0x0120))
        }
        "reti" => {
            expect_count(operands, 0)?;
            Ok(encode_two_halfwords(module, 0x07e0, 0x0140))
        }
        "di" => {
            expect_count(operands, 0)?;
            Ok(encode_two_halfwords(module, 0x07e0, 0x0160))
        }
        "ei" => {
            expect_count(operands, 0)?;
            Ok(encode_two_halfwords(module, 0x87e0, 0x0160))
        }
        "jmp" => {
            let [target] = operands else {
                return Err(Error::Malformed("v850 operand count"));
            };
            let reg1 = parse_indirect_reg(module, target)?;
            Ok(encode_u16(module, (0x03_u16 << 5) | reg1).to_vec())
        }
        "jr" => encode_jump_disp(module, operands, false),
        "jarl" => encode_jump_disp(module, operands, true),
        "ld.b" => encode_indirect_load(module, operands, 0x38, MemSize::Byte),
        "ld.h" => encode_indirect_load(module, operands, 0x39, MemSize::Half),
        "ld.w" => encode_indirect_load(module, operands, 0x39, MemSize::Word),
        "st.b" => encode_indirect_store(module, operands, 0x3a, MemSize::Byte),
        "st.h" => encode_indirect_store(module, operands, 0x3b, MemSize::Half),
        "st.w" => encode_indirect_store(module, operands, 0x3b, MemSize::Word),
        "sld.b" => encode_ep_load(module, operands, 0x0300, MemSize::Byte),
        "sst.b" => encode_ep_store(module, operands, 0x0380, MemSize::Byte),
        "sld.h" => encode_ep_load(module, operands, 0x0400, MemSize::Half),
        "sst.h" => encode_ep_store(module, operands, 0x0480, MemSize::Half),
        "sld.w" => encode_ep_load(module, operands, 0x0500, MemSize::Word),
        "sst.w" => encode_ep_store(module, operands, 0x0501, MemSize::Word),
        "setf" => encode_setf(module, operands),
        _ => Err(Error::Unsupported("v850 instruction")),
    }
}

fn encode_reg_reg(module: &AsmModule, operands: &[Operand], op: u16) -> Result<Vec<u8>> {
    let [reg1_op, reg2_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let reg1 = parse_reg(module, reg1_op)?;
    let reg2 = parse_reg(module, reg2_op)?;
    Ok(encode_u16(module, (reg2 << 11) | (op << 5) | reg1).to_vec())
}

fn encode_reg_or_simm5(
    module: &AsmModule,
    operands: &[Operand],
    op_reg: u16,
    op_imm: u16,
) -> Result<Vec<u8>> {
    let [first, reg2_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let reg2 = parse_reg(module, reg2_op)?;
    if matches!(first, Operand::Register(_)) {
        let reg1 = parse_reg(module, first)?;
        Ok(encode_u16(module, (reg2 << 11) | (op_reg << 5) | reg1).to_vec())
    } else {
        let field = simm5_field(operand_value(first, "v850 simm5")?)?;
        Ok(encode_u16(module, (reg2 << 11) | (op_imm << 5) | field).to_vec())
    }
}

fn encode_branch(module: &AsmModule, operands: &[Operand], cond: u16) -> Result<Vec<u8>> {
    let [disp_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let disp = operand_value(disp_op, "v850 branch displacement")?;
    if !(-256..=254).contains(&disp) || (disp & 1) != 0 {
        return Err(Error::ValueOutOfRange("v850 branch displacement"));
    }
    let field = u16::try_from((disp >> 1) & 0xff).unwrap_or(0);
    let h0 = ((field & 0xf8) << 8) | 0x0580 | ((field & 0x07) << 4) | cond;
    Ok(encode_u16(module, h0).to_vec())
}

fn encode_jump_disp(module: &AsmModule, operands: &[Operand], link: bool) -> Result<Vec<u8>> {
    let (disp_op, reg2) = if link {
        let [disp_op, reg2_op] = operands else {
            return Err(Error::Malformed("v850 operand count"));
        };
        (disp_op, parse_reg(module, reg2_op)?)
    } else {
        let [disp_op] = operands else {
            return Err(Error::Malformed("v850 operand count"));
        };
        (disp_op, 0)
    };
    let disp = operand_value(disp_op, "v850 disp22")?;
    if !(-2_097_152..=2_097_151).contains(&disp) {
        return Err(Error::ValueOutOfRange("v850 disp22"));
    }
    let field = u32::try_from(disp & 0x003f_ffff).unwrap_or(0);
    let low = u16::try_from(field & 0xffff).unwrap_or(0);
    let high = u16::try_from((field >> 16) & 0x3f).unwrap_or(0);
    Ok(encode_two_halfwords(
        module,
        (reg2 << 11) | 0x0780 | high,
        low,
    ))
}

fn encode_indirect_load(
    module: &AsmModule,
    operands: &[Operand],
    op: u16,
    size: MemSize,
) -> Result<Vec<u8>> {
    let [mem_op, reg2_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let (reg1, disp) = parse_mem_disp16(module, mem_op, size)?;
    let reg2 = parse_reg(module, reg2_op)?;
    Ok(encode_two_halfwords(
        module,
        (reg2 << 11) | (op << 5) | reg1,
        disp,
    ))
}

fn encode_indirect_store(
    module: &AsmModule,
    operands: &[Operand],
    op: u16,
    size: MemSize,
) -> Result<Vec<u8>> {
    let [reg2_op, mem_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let reg2 = parse_reg(module, reg2_op)?;
    let (reg1, disp) = parse_mem_disp16(module, mem_op, size)?;
    Ok(encode_two_halfwords(
        module,
        (reg2 << 11) | (op << 5) | reg1,
        disp,
    ))
}

fn encode_ep_load(
    module: &AsmModule,
    operands: &[Operand],
    base: u16,
    size: MemSize,
) -> Result<Vec<u8>> {
    let [mem_op, reg2_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let disp = parse_ep_disp(module, mem_op, size)?;
    let reg2 = parse_reg(module, reg2_op)?;
    Ok(encode_u16(module, (reg2 << 11) | base | disp).to_vec())
}

fn encode_ep_store(
    module: &AsmModule,
    operands: &[Operand],
    base: u16,
    size: MemSize,
) -> Result<Vec<u8>> {
    let [reg2_op, mem_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let reg2 = parse_reg(module, reg2_op)?;
    let disp = parse_ep_disp(module, mem_op, size)?;
    Ok(encode_u16(module, (reg2 << 11) | base | disp).to_vec())
}

fn encode_setf(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [cond_op, reg2_op] = operands else {
        return Err(Error::Malformed("v850 operand count"));
    };
    let Operand::ConditionCode(cond_sym) = cond_op else {
        return Err(Error::Malformed("v850 condition code operand"));
    };
    let cond = parse_condition(module.resolve(*cond_sym)?)?;
    let reg2 = parse_reg(module, reg2_op)?;
    Ok(encode_two_halfwords(
        module,
        (reg2 << 11) | 0x07e0 | cond,
        0x0000,
    ))
}

type DecodedV850 = (u32, &'static str, Vec<Operand>, usize);

#[expect(
    clippy::too_many_lines,
    reason = "single V850 halfword decoder covers Formats I through X without ambiguity"
)]
fn decode_halfword(module: &mut AsmModule, h0: u16, bytes: &[u8]) -> Result<Option<DecodedV850>> {
    if h0 == 0x0000 {
        return Ok(Some((0x0000, "nop", Vec::new(), 2)));
    }

    let reg2 = (h0 >> 11) & 0x1f;
    let op = (h0 >> 5) & 0x3f;
    let reg1 = h0 & 0x1f;

    if let Some((name, _)) = REG_REG_OPS.iter().find(|(_, code)| *code == op) {
        return Ok(Some((
            u32::from(op),
            *name,
            vec![reg_operand(module, reg1)?, reg_operand(module, reg2)?],
            2,
        )));
    }
    if let Some((name, _, _)) = REG_OR_SIMM5_OPS.iter().find(|(_, op_reg, _)| *op_reg == op) {
        return Ok(Some((
            u32::from(op),
            *name,
            vec![reg_operand(module, reg1)?, reg_operand(module, reg2)?],
            2,
        )));
    }
    if op == 0x03 && reg2 == 0 {
        return Ok(Some((
            0x03,
            "jmp",
            vec![memory_operand(module, reg1, None)?],
            2,
        )));
    }
    if let Some((name, _, _)) = REG_OR_SIMM5_OPS.iter().find(|(_, _, op_imm)| *op_imm == op) {
        let imm = sign_extend_5(reg1);
        return Ok(Some((
            u32::from(op),
            *name,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(imm))),
                reg_operand(module, reg2)?,
            ],
            2,
        )));
    }
    if let Some((name, _)) = SHIFT_UIMM5_OPS.iter().find(|(_, code)| *code == op) {
        return Ok(Some((
            u32::from(op),
            *name,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(reg1))),
                reg_operand(module, reg2)?,
            ],
            2,
        )));
    }

    // Format IV ep-relative loads/stores (bits 10..7 in 6..=10)
    match h0 & 0x0780 {
        0x0300 => {
            let disp = i128::from(h0 & 0x007f);
            return Ok(Some((
                0x0300,
                "sld.b",
                vec![
                    memory_operand(module, EP_REG, Some(disp))?,
                    reg_operand(module, reg2)?,
                ],
                2,
            )));
        }
        0x0380 => {
            let disp = i128::from(h0 & 0x007f);
            return Ok(Some((
                0x0380,
                "sst.b",
                vec![
                    reg_operand(module, reg2)?,
                    memory_operand(module, EP_REG, Some(disp))?,
                ],
                2,
            )));
        }
        0x0400 => {
            let disp = i128::from((h0 & 0x007f) << 1);
            return Ok(Some((
                0x0400,
                "sld.h",
                vec![
                    memory_operand(module, EP_REG, Some(disp))?,
                    reg_operand(module, reg2)?,
                ],
                2,
            )));
        }
        0x0480 => {
            let disp = i128::from((h0 & 0x007f) << 1);
            return Ok(Some((
                0x0480,
                "sst.h",
                vec![
                    reg_operand(module, reg2)?,
                    memory_operand(module, EP_REG, Some(disp))?,
                ],
                2,
            )));
        }
        0x0500 => {
            let disp = i128::from((h0 & 0x007e) << 1);
            if (h0 & 1) == 0 {
                return Ok(Some((
                    0x0500,
                    "sld.w",
                    vec![
                        memory_operand(module, EP_REG, Some(disp))?,
                        reg_operand(module, reg2)?,
                    ],
                    2,
                )));
            }
            return Ok(Some((
                0x0501,
                "sst.w",
                vec![
                    reg_operand(module, reg2)?,
                    memory_operand(module, EP_REG, Some(disp))?,
                ],
                2,
            )));
        }
        0x0580 => {
            let cond = usize::from(h0 & 0x000f);
            let field = (((h0 >> 11) & 0x1f) << 3) | ((h0 >> 4) & 0x07);
            let signed = i16::from(i8::from_le_bytes([(field & 0xff) as u8])) * 2;
            let name = BRANCH_NAMES.get(cond).copied().unwrap_or("br");
            return Ok(Some((
                0x0580 | u32::from(h0 & 0x000f),
                name,
                vec![Operand::Immediate(Expr::Integer(i128::from(signed)))],
                2,
            )));
        }
        _ => {}
    }

    // 32-bit formats require a second halfword.
    let [_, _, b2, b3, ..] = *bytes else {
        return Ok(None);
    };
    let h1 = read_u16(module, [b2, b3]);

    if let Some((name, _, signed)) = FORMAT_VI_OPS.iter().find(|(_, code, _)| *code == op) {
        let value = if *signed {
            i128::from(i16::from_le_bytes(h1.to_le_bytes()))
        } else {
            i128::from(h1)
        };
        return Ok(Some((
            u32::from(op),
            *name,
            vec![
                Operand::Immediate(Expr::Integer(value)),
                reg_operand(module, reg1)?,
                reg_operand(module, reg2)?,
            ],
            4,
        )));
    }

    match op {
        0x38 => {
            let disp = i128::from(i16::from_le_bytes(h1.to_le_bytes()));
            return Ok(Some((
                0x38,
                "ld.b",
                vec![
                    memory_operand(module, reg1, Some(disp))?,
                    reg_operand(module, reg2)?,
                ],
                4,
            )));
        }
        0x39 => {
            let (name, opcode) = if (h1 & 1) == 0 {
                ("ld.h", 0x39_u32)
            } else {
                ("ld.w", 0x139_u32)
            };
            let disp = i128::from(i16::from_le_bytes((h1 & !1).to_le_bytes()));
            return Ok(Some((
                opcode,
                name,
                vec![
                    memory_operand(module, reg1, Some(disp))?,
                    reg_operand(module, reg2)?,
                ],
                4,
            )));
        }
        0x3a => {
            let disp = i128::from(i16::from_le_bytes(h1.to_le_bytes()));
            return Ok(Some((
                0x3a,
                "st.b",
                vec![
                    reg_operand(module, reg2)?,
                    memory_operand(module, reg1, Some(disp))?,
                ],
                4,
            )));
        }
        0x3b => {
            let (name, opcode) = if (h1 & 1) == 0 {
                ("st.h", 0x3b_u32)
            } else {
                ("st.w", 0x13b_u32)
            };
            let disp = i128::from(i16::from_le_bytes((h1 & !1).to_le_bytes()));
            return Ok(Some((
                opcode,
                name,
                vec![
                    reg_operand(module, reg2)?,
                    memory_operand(module, reg1, Some(disp))?,
                ],
                4,
            )));
        }
        0x3c | 0x3d => {
            let raw = (u32::from(h0 & 0x3f) << 16) | u32::from(h1);
            let signed = sign_extend_22(raw);
            if reg2 == 0 {
                return Ok(Some((
                    0x3c,
                    "jr",
                    vec![Operand::Immediate(Expr::Integer(i128::from(signed)))],
                    4,
                )));
            }
            return Ok(Some((
                0x3d,
                "jarl",
                vec![
                    Operand::Immediate(Expr::Integer(i128::from(signed))),
                    reg_operand(module, reg2)?,
                ],
                4,
            )));
        }
        0x3f => {
            if h0 == 0x07e0 && h1 == 0x0120 {
                return Ok(Some((0x0120, "halt", Vec::new(), 4)));
            }
            if h0 == 0x07e0 && h1 == 0x0140 {
                return Ok(Some((0x0140, "reti", Vec::new(), 4)));
            }
            if h0 == 0x07e0 && h1 == 0x0160 {
                return Ok(Some((0x0160, "di", Vec::new(), 4)));
            }
            if h0 == 0x87e0 && h1 == 0x0160 {
                return Ok(Some((0x8160, "ei", Vec::new(), 4)));
            }
            if (h0 & 0x07f0) == 0x07e0 && h1 == 0x0000 {
                let cond = usize::from(h0 & 0x000f);
                let cond_name = COND_NAMES.get(cond).copied().unwrap_or("t");
                return Ok(Some((
                    0x07e0,
                    "setf",
                    vec![
                        Operand::ConditionCode(module.intern(cond_name)?),
                        reg_operand(module, reg2)?,
                    ],
                    4,
                )));
            }
        }
        _ => {}
    }

    Ok(None)
}

fn expect_count(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed("v850 operand count"))
    }
}

fn branch_condition(name: &str) -> Option<u16> {
    match name {
        "bv" => Some(0x0),
        "bl" | "bc" => Some(0x1),
        "be" | "bz" => Some(0x2),
        "bnh" => Some(0x3),
        "bn" => Some(0x4),
        "br" => Some(0x5),
        "blt" => Some(0x6),
        "ble" => Some(0x7),
        "bnv" => Some(0x8),
        "bnl" | "bnc" => Some(0x9),
        "bne" | "bnz" => Some(0xa),
        "bh" => Some(0xb),
        "bp" => Some(0xc),
        "bsa" => Some(0xd),
        "bge" => Some(0xe),
        "bgt" => Some(0xf),
        _ => None,
    }
}

fn parse_condition(text: &str) -> Result<u16> {
    match text.to_ascii_lowercase().as_str() {
        "v" => Ok(0x0),
        "c" | "l" => Ok(0x1),
        "e" | "z" => Ok(0x2),
        "nh" => Ok(0x3),
        "n" => Ok(0x4),
        "t" => Ok(0x5),
        "lt" => Ok(0x6),
        "le" => Ok(0x7),
        "nv" => Ok(0x8),
        "nc" | "nl" => Ok(0x9),
        "ne" | "nz" => Ok(0xa),
        "h" => Ok(0xb),
        "p" => Ok(0xc),
        "sa" => Ok(0xd),
        "ge" => Ok(0xe),
        "gt" => Ok(0xf),
        _ => Err(Error::Malformed("v850 condition code")),
    }
}

fn parse_reg(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("v850 register operand"));
    };
    reg_number(module, reg)
}

fn reg_number(module: &AsmModule, reg: &Register) -> Result<u16> {
    if let Some(index) = reg.index {
        if index < 32 {
            return Ok(index);
        }
        return Err(Error::ValueOutOfRange("v850 register"));
    }
    let name = module.resolve(reg.name)?;
    match name.to_ascii_lowercase().as_str() {
        "zero" => return Ok(0),
        "hp" => return Ok(2),
        "sp" => return Ok(3),
        "gp" => return Ok(4),
        "tp" => return Ok(5),
        "ep" => return Ok(EP_REG),
        "lp" => return Ok(31),
        _ => {}
    }
    let body = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Malformed("v850 register"))?;
    let number: u16 = body
        .parse()
        .map_err(|_| Error::Malformed("v850 register"))?;
    if number < 32 {
        Ok(number)
    } else {
        Err(Error::ValueOutOfRange("v850 register"))
    }
}

fn parse_indirect_reg(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("v850 indirect operand"));
    };
    if mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Malformed("v850 indirect operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("v850 indirect base"));
    };
    reg_number(module, &base)
}

fn parse_mem_disp16(module: &AsmModule, operand: &Operand, size: MemSize) -> Result<(u16, u16)> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("v850 memory operand"));
    };
    if mem.index.is_some() {
        return Err(Error::Malformed("v850 indexed memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("v850 memory base"));
    };
    let reg1 = reg_number(module, &base)?;
    let disp = match &mem.displacement {
        Some(Expr::Integer(value)) => *value,
        None => 0,
        _ => return Err(Error::Unsupported("v850 displacement expression")),
    };
    if !(-32_768..=32_767).contains(&disp) {
        return Err(Error::ValueOutOfRange("v850 disp16"));
    }
    let raw = u16::try_from(disp & 0xffff).unwrap_or(0);
    let encoded = match size {
        MemSize::Byte => raw,
        MemSize::Half => {
            if (raw & 1) != 0 {
                return Err(Error::ValueOutOfRange("v850 halfword alignment"));
            }
            raw
        }
        MemSize::Word => {
            if (raw & 1) != 0 {
                return Err(Error::ValueOutOfRange("v850 word alignment"));
            }
            raw | 1
        }
    };
    Ok((reg1, encoded))
}

fn parse_ep_disp(module: &AsmModule, operand: &Operand, size: MemSize) -> Result<u16> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("v850 ep memory operand"));
    };
    if mem.index.is_some() {
        return Err(Error::Malformed("v850 ep memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("v850 ep memory base"));
    };
    if reg_number(module, &base)? != EP_REG {
        return Err(Error::Malformed("v850 ep base register"));
    }
    let disp = match &mem.displacement {
        Some(Expr::Integer(value)) => *value,
        None => 0,
        _ => return Err(Error::Unsupported("v850 ep displacement")),
    };
    match size {
        MemSize::Byte => {
            if (0..=127).contains(&disp) {
                Ok(u16::try_from(disp).unwrap_or(0))
            } else {
                Err(Error::ValueOutOfRange("v850 ep byte disp"))
            }
        }
        MemSize::Half => {
            if (0..=254).contains(&disp) && (disp & 1) == 0 {
                Ok(u16::try_from(disp >> 1).unwrap_or(0))
            } else {
                Err(Error::ValueOutOfRange("v850 ep halfword disp"))
            }
        }
        MemSize::Word => {
            if (0..=252).contains(&disp) && disp.trailing_zeros() >= 2 {
                Ok(u16::try_from(disp >> 1).unwrap_or(0))
            } else {
                Err(Error::ValueOutOfRange("v850 ep word disp"))
            }
        }
    }
}

fn reg_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    Ok(Operand::Register(register(module, index)?))
}

fn register(module: &mut AsmModule, index: u16) -> Result<Register> {
    let name = format!("r{index}");
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern("gpr")?),
        index: Some(index),
    })
}

fn memory_operand(
    module: &mut AsmModule,
    base: u16,
    displacement: Option<i128>,
) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(register(module, base)?);
    mem.displacement = displacement.map(Expr::Integer);
    Ok(Operand::Memory(mem))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        _ => Err(Error::Unsupported(what)),
    }
}

fn operand_u16(operand: &Operand, what: &'static str) -> Result<u16> {
    u16::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn simm5_field(value: i128) -> Result<u16> {
    if (-16..=15).contains(&value) {
        Ok(u16::try_from(value & 0x1f).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("v850 simm5"))
    }
}

fn uimm5_field(value: i128) -> Result<u16> {
    if (0..=31).contains(&value) {
        Ok(u16::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("v850 uimm5"))
    }
}

fn imm16_field(value: i128) -> Result<u16> {
    if (-32_768..=65_535).contains(&value) {
        Ok(u16::try_from(value & 0xffff).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("v850 imm16"))
    }
}

fn sign_extend_5(raw: u16) -> i8 {
    let raw = (raw & 0x1f) as u8;
    if (raw & 0x10) != 0 {
        i8::from_le_bytes([raw | 0xe0])
    } else {
        i8::from_le_bytes([raw])
    }
}

fn sign_extend_22(raw: u32) -> i32 {
    let raw = raw & 0x003f_ffff;
    if (raw & 0x0020_0000) != 0 {
        i32::from_le_bytes((raw | 0xffc0_0000).to_le_bytes())
    } else {
        i32::from_le_bytes(raw.to_le_bytes())
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn read_u16(module: &AsmModule, bytes: [u8; 2]) -> u16 {
    match endian(module) {
        Endianness::Little => u16::from_le_bytes(bytes),
        Endianness::Big => u16::from_be_bytes(bytes),
    }
}

fn encode_u16(module: &AsmModule, value: u16) -> [u8; 2] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn encode_two_halfwords(module: &AsmModule, first: u16, second: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4);
    bytes.extend_from_slice(&encode_u16(module, first));
    bytes.extend_from_slice(&encode_u16(module, second));
    bytes
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap validated test inputs"
)]
mod tests {
    use super::{
        BRANCH_NAMES, COND_NAMES, FORMAT_VI_OPS, INSTRUCTION_FORMS, INSTRUCTIONS, REG_OR_SIMM5_OPS,
        REG_REG_OPS, SHIFT_UIMM5_OPS, backend,
    };
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test input should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::v850())
    }

    fn reg(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        })
    }

    fn mem(module: &mut AsmModule, base: &str, disp: Option<i128>) -> Operand {
        let mut op = MemoryOperand::new();
        op.base = Some(Register {
            name: must(module.intern(base)),
            class: None,
            index: None,
        });
        op.displacement = disp.map(Expr::Integer);
        Operand::Memory(op)
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let sym = must(module.intern(mnemonic));
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        must(backend().encode_instruction(module, &insn))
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

    fn round_trip(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
        expected_mnemonic: &str,
    ) -> Vec<u8> {
        let bytes = encode(module, mnemonic, operands);
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(module, &bytes)).ok_or(()));
        assert_eq!(consumed, bytes.len());
        assert_eq!(must(module.resolve(decoded.mnemonic)), expected_mnemonic);
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(module, &decoded)), bytes);
        bytes
    }

    #[test]
    fn metadata_and_smoke_table() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::V850);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::V850);
        assert_eq!(INSTRUCTIONS.len(), 5);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single test exercises every V850 format round-trip"
    )]
    #[test]
    fn all_structured_forms_round_trip_cache_free() {
        let mut m = module();

        assert_eq!(round_trip(&mut m, "nop", vec![], "nop"), [0x00, 0x00]);
        assert_eq!(
            round_trip(&mut m, "halt", vec![], "halt"),
            [0xe0, 0x07, 0x20, 0x01]
        );
        assert_eq!(
            round_trip(&mut m, "reti", vec![], "reti"),
            [0xe0, 0x07, 0x40, 0x01]
        );
        assert_eq!(
            round_trip(&mut m, "di", vec![], "di"),
            [0xe0, 0x07, 0x60, 0x01]
        );
        assert_eq!(
            round_trip(&mut m, "ei", vec![], "ei"),
            [0xe0, 0x87, 0x60, 0x01]
        );

        let r1 = reg(&mut m, "R1");
        let r2 = reg(&mut m, "r2");
        let r31 = reg(&mut m, "r31");
        for &(name, _) in REG_REG_OPS {
            round_trip(&mut m, name, vec![r1.clone(), r2.clone()], name);
        }
        for &(name, _, _) in REG_OR_SIMM5_OPS {
            round_trip(&mut m, name, vec![r1.clone(), r2.clone()], name);
            round_trip(&mut m, name, vec![imm(-1), r2.clone()], name);
            round_trip(&mut m, name, vec![imm(15), r2.clone()], name);
        }
        for &(name, _) in SHIFT_UIMM5_OPS {
            round_trip(&mut m, name, vec![imm(31), r2.clone()], name);
        }

        let jmp_target = mem(&mut m, "r1", None);
        round_trip(&mut m, "jmp", vec![jmp_target], "jmp");

        assert_eq!(
            round_trip(&mut m, "jr", vec![imm(-2)], "jr"),
            [0xbf, 0x07, 0xfe, 0xff]
        );
        round_trip(&mut m, "jr", vec![imm(16)], "jr");
        assert_eq!(
            round_trip(&mut m, "jarl", vec![imm(-2), r31], "jarl"),
            [0xbf, 0xff, 0xfe, 0xff]
        );

        for &(name, _, _) in FORMAT_VI_OPS {
            round_trip(
                &mut m,
                name,
                vec![imm(-32_768), r1.clone(), r2.clone()],
                name,
            );
            round_trip(
                &mut m,
                name,
                vec![imm(0x1234), r1.clone(), r2.clone()],
                name,
            );
        }

        let m_byte = mem(&mut m, "r1", Some(-5));
        let m_even = mem(&mut m, "r1", Some(2));
        let m_zero = mem(&mut m, "r1", None);
        round_trip(&mut m, "ld.b", vec![m_byte.clone(), r2.clone()], "ld.b");
        round_trip(&mut m, "ld.h", vec![m_zero, r2.clone()], "ld.h");
        assert_eq!(
            round_trip(&mut m, "ld.w", vec![m_even.clone(), r2.clone()], "ld.w"),
            [0x21, 0x17, 0x03, 0x00]
        );
        round_trip(&mut m, "st.b", vec![r2.clone(), m_byte], "st.b");
        round_trip(&mut m, "st.h", vec![r2.clone(), m_even.clone()], "st.h");
        round_trip(&mut m, "st.w", vec![r2.clone(), m_even], "st.w");

        let ep_zero = mem(&mut m, "ep", None);
        let ep_byte = mem(&mut m, "ep", Some(127));
        let ep_half = mem(&mut m, "ep", Some(254));
        let ep_word = mem(&mut m, "ep", Some(252));
        round_trip(&mut m, "sld.b", vec![ep_zero, r1.clone()], "sld.b");
        round_trip(&mut m, "sst.b", vec![r1.clone(), ep_byte], "sst.b");
        round_trip(&mut m, "sld.h", vec![ep_half.clone(), r1.clone()], "sld.h");
        round_trip(&mut m, "sst.h", vec![r1.clone(), ep_half], "sst.h");
        round_trip(&mut m, "sld.w", vec![ep_word.clone(), r1.clone()], "sld.w");
        round_trip(&mut m, "sst.w", vec![r1.clone(), ep_word], "sst.w");

        for &name in &BRANCH_NAMES {
            round_trip(&mut m, name, vec![imm(-2)], name);
            round_trip(&mut m, name, vec![imm(254)], name);
        }
        // Branch aliases
        for (alias, canonical) in [("bc", "bl"), ("bz", "be"), ("bnc", "bnl"), ("bnz", "bne")] {
            round_trip(&mut m, alias, vec![imm(0)], canonical);
        }

        for &cond in &COND_NAMES {
            let sym = must(m.intern(cond));
            round_trip(
                &mut m,
                "setf",
                vec![Operand::ConditionCode(sym), r1.clone()],
                "setf",
            );
        }
        for alias in ["c", "z", "nc", "nz"] {
            let sym = must(m.intern(alias));
            assert_eq!(
                encode(
                    &mut m,
                    "setf",
                    vec![Operand::ConditionCode(sym), r1.clone()]
                )
                .len(),
                4
            );
        }

        // Architectural register aliases
        for alias in ["zero", "hp", "sp", "gp", "tp", "ep", "lp"] {
            let a = reg(&mut m, alias);
            assert_eq!(encode(&mut m, "add", vec![a, r2.clone()]).len(), 2);
        }
    }

    #[test]
    fn raw_fallback_endianness_and_cached_encoding() {
        let mut m = module();
        let sym = must(m.intern("nop"));
        let mut cached = Instruction::new(0, sym);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&m, &cached)),
            [0xaa, 0xbb]
        );

        assert_eq!(encode(&mut m, "insn", vec![imm(0x1234)]), [0x34, 0x12]);
        assert!(must(backend().decode_instruction(&mut m, &[0x01])).is_none());

        // Truncated 32-bit, invalid jmp reg2 != 0, and unrecognized 32-bit Format X fall back to raw.
        for raw_bytes in [
            vec![0x60, 0x08],
            vec![0x01, 0x16],
            vec![0xe0, 0x07, 0xff, 0xff],
            vec![0xe0, 0x87, 0xff, 0xff],
            vec![0xf0, 0x07, 0x00, 0x00],
            vec![0xc0, 0x07, 0x00, 0x00],
        ] {
            let (mut decoded, consumed) =
                must(must(backend().decode_instruction(&mut m, &raw_bytes)).ok_or(()));
            assert_eq!(consumed, 2);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn");
            decoded.encoding = None;
            assert_eq!(
                must(backend().encode_instruction(&m, &decoded)),
                raw_bytes.get(..2).unwrap_or(&[])
            );
        }

        let mut be = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::V850,
            Endianness::Big,
            PtrWidth::W32,
        ));
        let bytes = encode(&mut be, "halt", vec![]);
        assert_eq!(bytes, [0x07, 0xe0, 0x01, 0x20]);
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(&mut be, &bytes)).ok_or(()));
        assert_eq!(consumed, 4);
        assert_eq!(must(be.resolve(decoded.mnemonic)), "halt");
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(&be, &decoded)), bytes);

        let mut no_spec = AsmModule::new(AsmTarget::new(IsaFamily::V850));
        assert_eq!(encode(&mut no_spec, "nop", vec![]), [0x00, 0x00]);
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::from_target_spec(TargetSpec::tic54x());
        let nop = must(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong, &[0x00, 0x00])
                .is_err()
        );

        let mut m = module();
        let r0 = reg(&mut m, "r0");
        let r1 = reg(&mut m, "r1");
        let r32 = reg(&mut m, "r32");
        let rx = reg(&mut m, "rx");
        let bad = reg(&mut m, "x0");
        let bad_idx = Operand::Register(Register {
            name: must(m.intern("r32")),
            class: None,
            index: Some(32),
        });
        let empty_mem = Operand::Memory(MemoryOperand::new());
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(Register {
            name: must(m.intern("r1")),
            class: None,
            index: None,
        });
        idx_mem.index = idx_mem.base;
        let mut sym_mem = MemoryOperand::new();
        sym_mem.base = idx_mem.base;
        sym_mem.displacement = Some(Expr::Symbol(must(m.intern("sym"))));
        let mut ep_sym_mem = MemoryOperand::new();
        ep_sym_mem.base = Some(Register {
            name: must(m.intern("ep")),
            class: None,
            index: None,
        });
        ep_sym_mem.displacement = Some(Expr::Symbol(must(m.intern("sym"))));
        let sym_expr = Operand::Expression(Expr::Symbol(must(m.intern("sym"))));
        let bad_cond = Operand::ConditionCode(must(m.intern("never")));

        for (name, ops) in [
            ("unknown", vec![]),
            ("nop", vec![r0.clone()]),
            ("insn", vec![]),
            ("insn", vec![imm(70_000)]),
            ("not", vec![r0.clone()]),
            ("add", vec![r0.clone()]),
            ("add", vec![imm(16), r0.clone()]),
            ("shl", vec![imm(1)]),
            ("shl", vec![imm(32), r0.clone()]),
            ("addi", vec![imm(1), r0.clone()]),
            ("addi", vec![imm(70_000), r0.clone(), r1.clone()]),
            ("jmp", vec![]),
            ("jmp", vec![r0.clone()]),
            ("jmp", vec![empty_mem.clone()]),
            ("jmp", vec![Operand::Memory(idx_mem.clone())]),
            ("jmp", vec![mem(&mut m, "r1", Some(4))]),
            ("jr", vec![]),
            ("jr", vec![imm(3_000_000)]),
            ("jarl", vec![imm(0)]),
            ("bgt", vec![]),
            ("bgt", vec![imm(256)]),
            ("bgt", vec![imm(1)]),
            ("ld.b", vec![r0.clone()]),
            ("st.b", vec![r0.clone()]),
            ("ld.b", vec![r0.clone(), r1.clone()]),
            ("ld.b", vec![empty_mem.clone(), r1.clone()]),
            ("ld.b", vec![Operand::Memory(idx_mem.clone()), r1.clone()]),
            ("ld.b", vec![Operand::Memory(sym_mem), r1.clone()]),
            ("ld.b", vec![mem(&mut m, "r1", Some(40_000)), r1.clone()]),
            ("ld.h", vec![mem(&mut m, "r1", Some(1)), r1.clone()]),
            ("ld.w", vec![mem(&mut m, "r1", Some(1)), r1.clone()]),
            ("sld.b", vec![r0.clone()]),
            ("sst.b", vec![r0.clone()]),
            ("sld.b", vec![r0.clone(), r1.clone()]),
            ("sld.b", vec![empty_mem, r1.clone()]),
            ("sld.b", vec![Operand::Memory(idx_mem), r1.clone()]),
            ("sld.b", vec![mem(&mut m, "r1", Some(0)), r1.clone()]),
            ("sld.b", vec![Operand::Memory(ep_sym_mem), r1.clone()]),
            ("sld.b", vec![mem(&mut m, "ep", Some(128)), r1.clone()]),
            ("sld.h", vec![mem(&mut m, "ep", Some(1)), r1.clone()]),
            ("sld.h", vec![mem(&mut m, "ep", Some(256)), r1.clone()]),
            ("sld.w", vec![mem(&mut m, "ep", Some(2)), r1.clone()]),
            ("sld.w", vec![mem(&mut m, "ep", Some(256)), r1.clone()]),
            ("setf", vec![r0.clone()]),
            ("setf", vec![r0, r1.clone()]),
            ("setf", vec![bad_cond, r1.clone()]),
            ("not", vec![imm(0), r1.clone()]),
            ("not", vec![bad, r1.clone()]),
            ("not", vec![rx, r1.clone()]),
            ("not", vec![r32, r1.clone()]),
            ("not", vec![bad_idx, r1]),
            ("bgt", vec![sym_expr]),
        ] {
            assert!(try_encode(&mut m, name, ops).is_err(), "{name}");
        }
    }
}
