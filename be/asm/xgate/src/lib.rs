#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const RAW_FORMS: usize = 2;

/// Number of public instruction forms, including raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Freescale XGATE neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "S12X XGATE big-endian 16-bit instruction set covering inherent, register ALU, bitfield, shifts, imm8, indexed load/store, transfers, semaphores, and branches",
    },
    TableProvenance {
        source: "Stratum first-party Freescale XGATE backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];

const FEATURES: &[&str] = &["base", "raw", "branch", "memory", "bitfield"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000,
        mnemonic: "brk",
        operands: &[],
        little: &[],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0100,
        mnemonic: "nop",
        operands: &[],
        little: &[],
        big: Some(&[0x01, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0200,
        mnemonic: "rts",
        operands: &[],
        little: &[],
        big: Some(&[0x02, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0300,
        mnemonic: "sif",
        operands: &[],
        little: &[],
        big: Some(&[0x03, 0x00]),
    },
];

/// Backend family metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Xgate,
    aliases: &["xgate", "xgate-elf"],
    modes: &["xgate"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Freescale XGATE target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Xgate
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

/// Returns the target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        check_target(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?;
        if let Some(raw) = encode_raw(mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("xgate instruction"))?;
        encode_def(module, def, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        check_target(module)?;
        let Some(&first) = bytes.first() else {
            return Ok(None);
        };
        let [b0, b1, ..] = bytes else {
            let mnemonic = module.intern("insn8")?;
            let mut instruction = Instruction::new(u32::from(first), mnemonic);
            instruction.features.push(module.intern("raw")?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(first))));
            instruction.encoding = Some(InstructionEncoding {
                bytes: vec![first],
                canonical: false,
            });
            return Ok(Some((instruction, 1)));
        };

        let word = u16::from_be_bytes([*b0, *b1]);
        if let Some((mnemonic_str, operands)) = decode_word(module, word)? {
            let mnemonic = module.intern(mnemonic_str)?;
            let mut instruction = Instruction::new(u32::from(word), mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: vec![*b0, *b1],
                canonical: true,
            });
            return Ok(Some((instruction, 2)));
        }

        let mnemonic = module.intern("insn16")?;
        let mut instruction = Instruction::new(u32::from(word), mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![*b0, *b1],
            canonical: false,
        });
        Ok(Some((instruction, 2)))
    }
}

fn check_target(module: &AsmModule) -> Result<()> {
    let target = module.target();
    if target.family != IsaFamily::Xgate {
        return Err(Error::Unsupported("non-xgate target"));
    }
    if target
        .spec
        .is_some_and(|spec| spec.endian != Endianness::Big)
    {
        return Err(Error::Unsupported("little-endian xgate target"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed(u16),
    TriReg(u16),
    DyaLow(u16),
    DyaOuter(u16),
    DyaMid(u16),
    MonMid(u16),
    Shift { reg_base: u16, imm_base: u16 },
    Imm8(u16),
    Imm3(u16),
    Indexed(u16),
    Transfer,
    Branch9(u16),
    Branch10(u16),
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    form: Form,
}

macro_rules! xdef {
    ($mnemonic:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    xdef!("brk", Form::Fixed(0x0000)),
    xdef!("nop", Form::Fixed(0x0100)),
    xdef!("rts", Form::Fixed(0x0200)),
    xdef!("sif", Form::Fixed(0x0300)),
    xdef!("sub", Form::TriReg(0x1800)),
    xdef!("sbc", Form::TriReg(0x1801)),
    xdef!("add", Form::TriReg(0x1802)),
    xdef!("adc", Form::TriReg(0x1803)),
    xdef!("and", Form::TriReg(0x1000)),
    xdef!("or", Form::TriReg(0x1002)),
    xdef!("xnor", Form::TriReg(0x1003)),
    xdef!("bfext", Form::TriReg(0x6003)),
    xdef!("bfins", Form::TriReg(0x6803)),
    xdef!("bfinsi", Form::TriReg(0x7003)),
    xdef!("bfinsx", Form::TriReg(0x7803)),
    xdef!("cmp", Form::DyaLow(0x1800)),
    xdef!("cpc", Form::DyaLow(0x1801)),
    xdef!("mov", Form::DyaOuter(0x1002)),
    xdef!("neg", Form::DyaOuter(0x1800)),
    xdef!("com", Form::DyaOuter(0x1003)),
    xdef!("tst", Form::MonMid(0x1800)),
    xdef!("bffo", Form::DyaMid(0x0810)),
    xdef!(
        "asr",
        Form::Shift {
            reg_base: 0x0811,
            imm_base: 0x0809,
        }
    ),
    xdef!(
        "csl",
        Form::Shift {
            reg_base: 0x0812,
            imm_base: 0x080a,
        }
    ),
    xdef!(
        "csr",
        Form::Shift {
            reg_base: 0x0813,
            imm_base: 0x080b,
        }
    ),
    xdef!(
        "lsl",
        Form::Shift {
            reg_base: 0x0814,
            imm_base: 0x080c,
        }
    ),
    xdef!(
        "lsr",
        Form::Shift {
            reg_base: 0x0815,
            imm_base: 0x080d,
        }
    ),
    xdef!(
        "rol",
        Form::Shift {
            reg_base: 0x0816,
            imm_base: 0x080e,
        }
    ),
    xdef!(
        "ror",
        Form::Shift {
            reg_base: 0x0817,
            imm_base: 0x080f,
        }
    ),
    xdef!("andl", Form::Imm8(0x8000)),
    xdef!("andh", Form::Imm8(0x8800)),
    xdef!("bitl", Form::Imm8(0x9000)),
    xdef!("bith", Form::Imm8(0x9800)),
    xdef!("orl", Form::Imm8(0xa000)),
    xdef!("orh", Form::Imm8(0xa800)),
    xdef!("xnorl", Form::Imm8(0xb000)),
    xdef!("xnorh", Form::Imm8(0xb800)),
    xdef!("subl", Form::Imm8(0xc000)),
    xdef!("subh", Form::Imm8(0xc800)),
    xdef!("cmpl", Form::Imm8(0xd000)),
    xdef!("cpch", Form::Imm8(0xd800)),
    xdef!("addl", Form::Imm8(0xe000)),
    xdef!("addh", Form::Imm8(0xe800)),
    xdef!("ldl", Form::Imm8(0xf000)),
    xdef!("ldh", Form::Imm8(0xf800)),
    xdef!("csem", Form::Imm3(0x00f0)),
    xdef!("ssem", Form::Imm3(0x00f2)),
    xdef!("ldb", Form::Indexed(0x6000)),
    xdef!("ldw", Form::Indexed(0x6800)),
    xdef!("stb", Form::Indexed(0x7000)),
    xdef!("stw", Form::Indexed(0x7800)),
    xdef!("tfr", Form::Transfer),
    xdef!("bcc", Form::Branch9(0x2000)),
    xdef!("bcs", Form::Branch9(0x2200)),
    xdef!("bne", Form::Branch9(0x2400)),
    xdef!("beq", Form::Branch9(0x2600)),
    xdef!("bpl", Form::Branch9(0x2800)),
    xdef!("bmi", Form::Branch9(0x2a00)),
    xdef!("bvc", Form::Branch9(0x2c00)),
    xdef!("bvs", Form::Branch9(0x2e00)),
    xdef!("bhi", Form::Branch9(0x3000)),
    xdef!("bls", Form::Branch9(0x3200)),
    xdef!("bge", Form::Branch9(0x3400)),
    xdef!("blt", Form::Branch9(0x3600)),
    xdef!("bgt", Form::Branch9(0x3800)),
    xdef!("ble", Form::Branch9(0x3a00)),
    xdef!("bra", Form::Branch10(0x3c00)),
];

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn16")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".insn")
        || mnemonic.eq_ignore_ascii_case(".word")
        || mnemonic.eq_ignore_ascii_case(".short")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("xgate raw word operand count"));
        };
        let value = operand_value(operand, "xgate raw word")?;
        let word = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("xgate raw word"))?;
        return Ok(Some(word.to_be_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("xgate raw byte operand count"));
        };
        let value = operand_value(operand, "xgate raw byte")?;
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("xgate raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "single XGATE form dispatch keeps all 16-bit bit layouts adjacent"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let word = match def.form {
        Form::Fixed(code) => {
            if !operands.is_empty() {
                return Err(Error::Malformed("xgate fixed operand count"));
            }
            code
        }
        Form::TriReg(base) => {
            let [a, b, c] = operands else {
                return Err(Error::Malformed("xgate tri-register operand count"));
            };
            base | (gpr(module, a)? << 8) | (gpr(module, b)? << 5) | (gpr(module, c)? << 2)
        }
        Form::DyaLow(base) => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xgate two-register operand count"));
            };
            base | (gpr(module, a)? << 5) | (gpr(module, b)? << 2)
        }
        Form::DyaOuter(base) => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xgate two-register operand count"));
            };
            base | (gpr(module, a)? << 8) | (gpr(module, b)? << 2)
        }
        Form::DyaMid(base) => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xgate two-register operand count"));
            };
            base | (gpr(module, a)? << 8) | (gpr(module, b)? << 5)
        }
        Form::MonMid(base) => {
            let [a] = operands else {
                return Err(Error::Malformed("xgate unary operand count"));
            };
            base | (gpr(module, a)? << 5)
        }
        Form::Shift { reg_base, imm_base } => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xgate shift operand count"));
            };
            let rd = gpr(module, a)?;
            match b {
                Operand::Register(reg) => reg_base | (rd << 8) | (gpr_reg(module, reg)? << 5),
                Operand::Immediate(expr) | Operand::Expression(expr) => {
                    let imm = expr_range(expr, 0, 15, "xgate shift imm4")?;
                    imm_base | (rd << 8) | (imm << 4)
                }
                _ => return Err(Error::Malformed("xgate shift operand")),
            }
        }
        Form::Imm8(base) => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xgate imm8 operand count"));
            };
            let rd = gpr(module, a)?;
            let val = operand_value(b, "xgate imm8")?;
            let imm = u8::try_from(val).map_err(|_| Error::ValueOutOfRange("xgate imm8"))?;
            base | (rd << 8) | u16::from(imm)
        }
        Form::Imm3(base) => {
            let [a] = operands else {
                return Err(Error::Malformed("xgate semaphore operand count"));
            };
            let val = operand_value(a, "xgate semaphore imm3")?;
            if !(0..=7).contains(&val) {
                return Err(Error::ValueOutOfRange("xgate semaphore imm3"));
            }
            let [b0, ..] = val.to_le_bytes();
            base | (u16::from(b0) << 8)
        }
        Form::Indexed(base) => match operands {
            [a, Operand::Memory(memory)] => {
                if memory.displacement.is_some() {
                    return Err(Error::Unsupported("xgate memory displacement"));
                }
                let Some(base_reg) = memory.base else {
                    return Err(Error::Malformed("xgate memory base"));
                };
                let Some(index_reg) = memory.index else {
                    return Err(Error::Malformed("xgate memory index"));
                };
                base | (gpr(module, a)? << 8)
                    | (gpr_reg(module, &base_reg)? << 5)
                    | (gpr_reg(module, &index_reg)? << 2)
            }
            [a, b, c] => {
                base | (gpr(module, a)? << 8) | (gpr(module, b)? << 5) | (gpr(module, c)? << 2)
            }
            _ => return Err(Error::Malformed("xgate indexed operand count")),
        },
        Form::Transfer => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xgate transfer operand count"));
            };
            encode_transfer(module, a, b)?
        }
        Form::Branch9(base) => {
            let [target] = operands else {
                return Err(Error::Malformed("xgate branch operand count"));
            };
            let val = operand_value(target, "xgate rel9 branch")?;
            if !(-256..=255).contains(&val) {
                return Err(Error::ValueOutOfRange("xgate rel9 branch"));
            }
            let [b0, b1, ..] = val.to_le_bytes();
            base | (u16::from_le_bytes([b0, b1]) & 0x01ff)
        }
        Form::Branch10(base) => {
            let [target] = operands else {
                return Err(Error::Malformed("xgate branch operand count"));
            };
            let val = operand_value(target, "xgate rel10 branch")?;
            if !(-512..=511).contains(&val) {
                return Err(Error::ValueOutOfRange("xgate rel10 branch"));
            }
            let [b0, b1, ..] = val.to_le_bytes();
            base | (u16::from_le_bytes([b0, b1]) & 0x03ff)
        }
    };
    Ok(word.to_be_bytes().to_vec())
}

fn encode_transfer(module: &AsmModule, first: &Operand, second: &Operand) -> Result<u16> {
    let Operand::Register(r0) = first else {
        return Err(Error::Malformed("xgate transfer register"));
    };
    let Operand::Register(r1) = second else {
        return Err(Error::Malformed("xgate transfer register"));
    };
    let n0 = module.resolve(r0.name)?;
    let n1 = module.resolve(r1.name)?;
    if n1.eq_ignore_ascii_case("ccr") {
        Ok((gpr_reg(module, r0)? << 8) | 0x00f8)
    } else if n0.eq_ignore_ascii_case("ccr") {
        Ok((gpr_reg(module, r1)? << 8) | 0x00f9)
    } else if n1.eq_ignore_ascii_case("pc") {
        Ok((gpr_reg(module, r0)? << 8) | 0x00fa)
    } else {
        Err(Error::Unsupported("xgate transfer form"))
    }
}

fn decode_word(module: &mut AsmModule, word: u16) -> Result<Option<(&'static str, Vec<Operand>)>> {
    if word >= 0x8000 {
        let mnemonic = match word & 0xf800 {
            0x8000 => "andl",
            0x8800 => "andh",
            0x9000 => "bitl",
            0x9800 => "bith",
            0xa000 => "orl",
            0xa800 => "orh",
            0xb000 => "xnorl",
            0xb800 => "xnorh",
            0xc000 => "subl",
            0xc800 => "subh",
            0xd000 => "cmpl",
            0xd800 => "cpch",
            0xe000 => "addl",
            0xe800 => "addh",
            0xf000 => "ldl",
            _ => "ldh",
        };
        let rd = (word >> 8) & 0x07;
        let imm = word & 0x00ff;
        return Ok(Some((
            mnemonic,
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm))),
            ],
        )));
    }

    if (0x2000..0x4000).contains(&word) {
        return Ok(Some(decode_branch(word)));
    }

    if (0x6000..0x8000).contains(&word) {
        return decode_mem_or_bitfield(module, word);
    }

    if (0x1000..0x2000).contains(&word) {
        return decode_alu(module, word);
    }

    if (0x0800..0x1000).contains(&word) {
        return decode_shift_or_bffo(module, word);
    }

    if word < 0x0800 {
        return decode_low_group(module, word);
    }

    Ok(None)
}

fn decode_branch(word: u16) -> (&'static str, Vec<Operand>) {
    if word >= 0x3c00 {
        let raw = word & 0x03ff;
        let signed = if (raw & 0x0200) != 0 {
            i128::from(raw) - 0x0400
        } else {
            i128::from(raw)
        };
        return ("bra", vec![Operand::Immediate(Expr::Integer(signed))]);
    }
    let mnemonic = match word & 0xfe00 {
        0x2000 => "bcc",
        0x2200 => "bcs",
        0x2400 => "bne",
        0x2600 => "beq",
        0x2800 => "bpl",
        0x2a00 => "bmi",
        0x2c00 => "bvc",
        0x2e00 => "bvs",
        0x3000 => "bhi",
        0x3200 => "bls",
        0x3400 => "bge",
        0x3600 => "blt",
        0x3800 => "bgt",
        _ => "ble",
    };
    let raw = word & 0x01ff;
    let signed = if (raw & 0x0100) != 0 {
        i128::from(raw) - 0x0200
    } else {
        i128::from(raw)
    };
    (mnemonic, vec![Operand::Immediate(Expr::Integer(signed))])
}

fn decode_mem_or_bitfield(
    module: &mut AsmModule,
    word: u16,
) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let rd = (word >> 8) & 0x07;
    let rb = (word >> 5) & 0x07;
    let ri = (word >> 2) & 0x07;
    let group = word & 0xf800;
    match word & 0x0003 {
        0 => {
            let mnemonic = match group {
                0x6000 => "ldb",
                0x6800 => "ldw",
                0x7000 => "stb",
                _ => "stw",
            };
            let mut memory = MemoryOperand::new();
            memory.base = Some(make_gpr(module, rb)?);
            memory.index = Some(make_gpr(module, ri)?);
            Ok(Some((
                mnemonic,
                vec![reg_operand(module, rd)?, Operand::Memory(memory)],
            )))
        }
        3 => {
            let mnemonic = match group {
                0x6000 => "bfext",
                0x6800 => "bfins",
                0x7000 => "bfinsi",
                _ => "bfinsx",
            };
            Ok(Some((
                mnemonic,
                vec![
                    reg_operand(module, rd)?,
                    reg_operand(module, rb)?,
                    reg_operand(module, ri)?,
                ],
            )))
        }
        _ => Ok(None),
    }
}

fn reg3(module: &mut AsmModule, a: u16, b: u16, c: u16) -> Result<Vec<Operand>> {
    Ok(vec![
        reg_operand(module, a)?,
        reg_operand(module, b)?,
        reg_operand(module, c)?,
    ])
}

fn reg2(module: &mut AsmModule, a: u16, b: u16) -> Result<Vec<Operand>> {
    Ok(vec![reg_operand(module, a)?, reg_operand(module, b)?])
}

fn decode_alu(module: &mut AsmModule, word: u16) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let rd = (word >> 8) & 0x07;
    let rs1 = (word >> 5) & 0x07;
    let rs2 = (word >> 2) & 0x07;
    match (word & 0xf800, word & 0x0003) {
        (0x1000, 0) => Ok(Some(("and", reg3(module, rd, rs1, rs2)?))),
        (0x1000, 2) if rs1 == 0 => Ok(Some(("mov", reg2(module, rd, rs2)?))),
        (0x1000, 2) => Ok(Some(("or", reg3(module, rd, rs1, rs2)?))),
        (0x1000, 3) if rs1 == 0 => Ok(Some(("com", reg2(module, rd, rs2)?))),
        (0x1000, 3) => Ok(Some(("xnor", reg3(module, rd, rs1, rs2)?))),
        (0x1800, 0) if rd == 0 && rs2 == 0 => Ok(Some(("tst", vec![reg_operand(module, rs1)?]))),
        (0x1800, 0) if rd == 0 => Ok(Some(("cmp", reg2(module, rs1, rs2)?))),
        (0x1800, 0) if rs1 == 0 => Ok(Some(("neg", reg2(module, rd, rs2)?))),
        (0x1800, 0) => Ok(Some(("sub", reg3(module, rd, rs1, rs2)?))),
        (0x1800, 1) if rd == 0 => Ok(Some(("cpc", reg2(module, rs1, rs2)?))),
        (0x1800, 1) => Ok(Some(("sbc", reg3(module, rd, rs1, rs2)?))),
        (0x1800, 2) => Ok(Some(("add", reg3(module, rd, rs1, rs2)?))),
        (0x1800, 3) => Ok(Some(("adc", reg3(module, rd, rs1, rs2)?))),
        _ => Ok(None),
    }
}

fn decode_shift_or_bffo(
    module: &mut AsmModule,
    word: u16,
) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let rd = (word >> 8) & 0x07;
    let low4 = word & 0x000f;
    if (0x09..=0x0f).contains(&low4) {
        let mnemonic = match low4 {
            0x09 => "asr",
            0x0a => "csl",
            0x0b => "csr",
            0x0c => "lsl",
            0x0d => "lsr",
            0x0e => "rol",
            _ => "ror",
        };
        let imm4 = (word >> 4) & 0x0f;
        return Ok(Some((
            mnemonic,
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm4))),
            ],
        )));
    }
    let low5 = word & 0x001f;
    if (0x10..=0x17).contains(&low5) {
        let mnemonic = match low5 {
            0x10 => "bffo",
            0x11 => "asr",
            0x12 => "csl",
            0x13 => "csr",
            0x14 => "lsl",
            0x15 => "lsr",
            0x16 => "rol",
            _ => "ror",
        };
        let rs = (word >> 5) & 0x07;
        return Ok(Some((
            mnemonic,
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
        )));
    }
    Ok(None)
}

fn decode_low_group(
    module: &mut AsmModule,
    word: u16,
) -> Result<Option<(&'static str, Vec<Operand>)>> {
    match word {
        0x0000 => return Ok(Some(("brk", Vec::new()))),
        0x0100 => return Ok(Some(("nop", Vec::new()))),
        0x0200 => return Ok(Some(("rts", Vec::new()))),
        0x0300 => return Ok(Some(("sif", Vec::new()))),
        _ => {}
    }
    let field = (word >> 8) & 0x07;
    match word & 0x00ff {
        0xf0 => Ok(Some((
            "csem",
            vec![Operand::Immediate(Expr::Integer(i128::from(field)))],
        ))),
        0xf2 => Ok(Some((
            "ssem",
            vec![Operand::Immediate(Expr::Integer(i128::from(field)))],
        ))),
        0xf8 => Ok(Some((
            "tfr",
            vec![reg_operand(module, field)?, sys_reg_operand(module, "ccr")?],
        ))),
        0xf9 => Ok(Some((
            "tfr",
            vec![sys_reg_operand(module, "ccr")?, reg_operand(module, field)?],
        ))),
        0xfa => Ok(Some((
            "tfr",
            vec![reg_operand(module, field)?, sys_reg_operand(module, "pc")?],
        ))),
        _ => Ok(None),
    }
}

fn gpr(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("xgate register operand"));
    };
    gpr_reg(module, reg)
}

fn gpr_reg(module: &AsmModule, register: &Register) -> Result<u16> {
    if let Some(index) = register.index {
        return (index <= 7)
            .then_some(index)
            .ok_or(Error::ValueOutOfRange("xgate register"));
    }
    let name = module.resolve(register.name)?;
    let body = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Malformed("xgate register"))?;
    let number = body
        .parse::<u16>()
        .map_err(|_| Error::Malformed("xgate register"))?;
    (number <= 7)
        .then_some(number)
        .ok_or(Error::ValueOutOfRange("xgate register"))
}

fn reg_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, index)?))
}

fn make_gpr(module: &mut AsmModule, index: u16) -> Result<Register> {
    let name = GPR_NAMES
        .get(usize::from(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("xgate register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(index),
    })
}

fn sys_reg_operand(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("sys")?),
        index: None,
    }))
}

const GPR_NAMES: &[&str] = &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];

fn expr_range(expr: &Expr, min: i128, max: i128, what: &'static str) -> Result<u16> {
    let val = expr_value(expr, what)?;
    if !(min..=max).contains(&val) {
        return Err(Error::ValueOutOfRange(what));
    }
    let [b0, b1, ..] = val.to_le_bytes();
    Ok(u16::from_le_bytes([b0, b1]))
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

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap results only for constructed valid test inputs"
)]
mod tests {
    use super::{DEFS, Form, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
    use alloc::{format, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test operation should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::xgate())
    }

    fn reg(module: &mut AsmModule, index: u16) -> Operand {
        must(super::reg_operand(module, index))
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

    fn rt_cache_free(module: &mut AsmModule, bytes: &[u8]) -> Instruction {
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(module, bytes)).ok_or(()));
        assert_eq!(consumed, bytes.len());
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(module, &decoded)), bytes);
        decoded
    }

    #[test]
    fn metadata_and_backend_accessors() {
        let b = backend();
        assert_ne!(format!("{b:?}"), "");
        assert_eq!(b.family(), IsaFamily::Xgate);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Xgate);
        assert_eq!(METADATA.instruction_forms, DEFS.len() + 2);
        assert_ne!(INSTRUCTIONS.len(), 0);
        for seed in INSTRUCTIONS {
            let mut m = module();
            let big = must(seed.big.ok_or(()));
            let decoded = rt_cache_free(&mut m, big);
            assert_eq!(must(m.resolve(decoded.mnemonic)), seed.mnemonic);
        }
    }

    #[test]
    fn every_form_round_trips_cache_free() {
        let mut m = module();
        for def in DEFS {
            let operand_sets: Vec<Vec<Operand>> = match def.form {
                Form::Fixed(_) => vec![vec![]],
                Form::TriReg(_) => vec![vec![reg(&mut m, 1), reg(&mut m, 2), reg(&mut m, 3)]],
                Form::DyaLow(_) | Form::DyaOuter(_) | Form::DyaMid(_) => {
                    vec![vec![reg(&mut m, 1), reg(&mut m, 2)]]
                }
                Form::MonMid(_) => vec![vec![reg(&mut m, 3)]],
                Form::Shift { .. } => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2)],
                    vec![reg(&mut m, 3), imm(15)],
                ],
                Form::Imm8(_) => vec![vec![reg(&mut m, 7), imm(0xff)]],
                Form::Imm3(_) => vec![vec![imm(0)], vec![imm(7)]],
                Form::Indexed(_) => {
                    let mut memory = MemoryOperand::new();
                    memory.base = Some(must(super::make_gpr(&mut m, 2)));
                    memory.index = Some(must(super::make_gpr(&mut m, 3)));
                    vec![
                        vec![reg(&mut m, 1), Operand::Memory(memory)],
                        vec![reg(&mut m, 1), reg(&mut m, 2), reg(&mut m, 3)],
                    ]
                }
                Form::Transfer => vec![
                    vec![reg(&mut m, 1), must(super::sys_reg_operand(&mut m, "ccr"))],
                    vec![must(super::sys_reg_operand(&mut m, "ccr")), reg(&mut m, 2)],
                    vec![reg(&mut m, 3), must(super::sys_reg_operand(&mut m, "pc"))],
                ],
                Form::Branch9(_) => vec![vec![imm(-256)], vec![imm(0)], vec![imm(255)]],
                Form::Branch10(_) => vec![vec![imm(-512)], vec![imm(0)], vec![imm(511)]],
            };
            for ops in operand_sets {
                let bytes = encode(&mut m, def.mnemonic, ops);
                let decoded = rt_cache_free(&mut m, &bytes);
                assert_eq!(must(m.resolve(decoded.mnemonic)), def.mnemonic);
            }
        }
    }

    #[test]
    fn exhaustive_16bit_space_round_trips_cache_free() {
        let mut m = module();
        for word in 0_u16..=u16::MAX {
            let bytes = word.to_be_bytes();
            let _ = rt_cache_free(&mut m, &bytes);
        }
    }

    #[test]
    fn exact_encodings_and_named_registers() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Xgate));
        let r7_named = Operand::Register(Register {
            name: must(m.intern("R7")),
            class: None,
            index: None,
        });
        assert_eq!(
            encode(&mut m, "ADDL", vec![r7_named, imm(255)]),
            [0xe7, 0xff]
        );
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);
        let r2 = reg(&mut m, 2);
        let r3 = reg(&mut m, 3);
        let r7 = reg(&mut m, 7);
        assert_eq!(
            encode(&mut m, "lsl", vec![r0.clone(), imm(15)]),
            [0x08, 0xfc]
        );
        assert_eq!(encode(&mut m, "lsr", vec![r7, r0.clone()]), [0x0f, 0x15]);
        assert_eq!(encode(&mut m, "tst", vec![r0]), [0x18, 0x00]);
        assert_eq!(
            encode(&mut m, "CPCH", vec![r1.clone(), imm(0x23)]),
            [0xd9, 0x23]
        );
        assert_eq!(encode(&mut m, "rol", vec![r3, imm(4)]), [0x0b, 0x4e]);
        let ccr = must(super::sys_reg_operand(&mut m, "ccr"));
        assert_eq!(encode(&mut m, "TFR", vec![ccr, r2]), [0x02, 0xf9]);
        assert_eq!(encode(&mut m, "bra", vec![imm(1)]), [0x3c, 0x01]);
        assert_eq!(encode(&mut m, "beq", vec![imm(-1)]), [0x27, 0xff]);
        assert_eq!(
            encode(
                &mut m,
                "addl",
                vec![r1, Operand::Expression(Expr::Integer(1))]
            ),
            [0xe1, 0x01]
        );

        // Cached encoding fast path
        let nop_sym = must(m.intern("nop"));
        let mut cached = Instruction::new(0, nop_sym);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&m, &cached)),
            [0xaa, 0xbb]
        );
    }

    #[test]
    fn raw_preservation_and_error_paths() {
        let mut wrong_family = AsmModule::new(AsmTarget::new(IsaFamily::Vax));
        let sym = must(wrong_family.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong_family, &Instruction::new(0, sym))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong_family, &[0x01, 0x00])
                .is_err()
        );

        let mut little_endian = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Xgate,
            Endianness::Little,
            PtrWidth::W16,
        ));
        let sym_le = must(little_endian.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&little_endian, &Instruction::new(0, sym_le))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut little_endian, &[0x01, 0x00])
                .is_err()
        );

        let mut m = module();
        assert!(must(backend().decode_instruction(&mut m, &[])).is_none());
        let short = rt_cache_free(&mut m, &[0x42]);
        assert_eq!(must(m.resolve(short.mnemonic)), "insn8");

        for alias in ["insn16", "insn", ".insn", ".word", ".short", ".inst"] {
            assert_eq!(encode(&mut m, alias, vec![imm(0x1234)]), [0x12, 0x34]);
        }
        for alias in ["insn8", ".byte"] {
            assert_eq!(encode(&mut m, alias, vec![imm(0xfe)]), [0xfe]);
        }
    }

    #[test]
    fn invalid_operands_and_counts_are_rejected() {
        let mut m = module();
        let r1 = reg(&mut m, 1);
        let sym_op = Operand::Immediate(Expr::Symbol(must(m.intern("sym"))));
        let cc_op = Operand::ConditionCode(must(m.intern("eq")));

        assert!(try_encode(&mut m, "bogus", vec![]).is_err());
        assert!(try_encode(&mut m, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "cmp", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "bffo", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "tst", vec![]).is_err());
        assert!(try_encode(&mut m, "lsl", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "lsl", vec![r1.clone(), cc_op]).is_err());
        assert!(try_encode(&mut m, "lsl", vec![r1.clone(), imm(16)]).is_err());
        assert!(try_encode(&mut m, "addl", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "addl", vec![r1.clone(), imm(256)]).is_err());
        assert!(try_encode(&mut m, "csem", vec![]).is_err());
        assert!(try_encode(&mut m, "csem", vec![imm(8)]).is_err());
        assert!(try_encode(&mut m, "ldw", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "tfr", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "tfr", vec![imm(0), r1.clone()]).is_err());
        assert!(try_encode(&mut m, "tfr", vec![r1.clone(), imm(0)]).is_err());
        assert!(try_encode(&mut m, "tfr", vec![r1.clone(), r1.clone()]).is_err());
        assert!(try_encode(&mut m, "bcc", vec![]).is_err());
        assert!(try_encode(&mut m, "bcc", vec![imm(256)]).is_err());
        assert!(try_encode(&mut m, "bra", vec![]).is_err());
        assert!(try_encode(&mut m, "bra", vec![imm(512)]).is_err());

        // Raw errors
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![sym_op]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());

        // Register & memory errors
        assert!(try_encode(&mut m, "tst", vec![imm(0)]).is_err());
        let bad_idx = Operand::Register(Register {
            name: must(m.intern("r8")),
            class: None,
            index: Some(8),
        });
        assert!(try_encode(&mut m, "tst", vec![bad_idx]).is_err());
        for bad in ["x1", "rz", "r8"] {
            let reg_bad = Operand::Register(Register {
                name: must(m.intern(bad)),
                class: None,
                index: None,
            });
            assert!(try_encode(&mut m, "tst", vec![reg_bad]).is_err());
        }
        assert!(super::make_gpr(&mut m, 8).is_err());

        let mut bad_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut m,
                "ldw",
                vec![r1.clone(), Operand::Memory(bad_mem.clone())]
            )
            .is_err()
        );
        let r0_reg = must(super::make_gpr(&mut m, 0));
        bad_mem.base = Some(r0_reg);
        assert!(
            try_encode(
                &mut m,
                "ldw",
                vec![r1.clone(), Operand::Memory(bad_mem.clone())]
            )
            .is_err()
        );
        bad_mem.displacement = Some(Expr::Integer(1));
        assert!(try_encode(&mut m, "ldw", vec![r1, Operand::Memory(bad_mem)]).is_err());
    }
}
