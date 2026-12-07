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
        source: "Stratum two-team clean-room specification (Sanyo Xstormy16 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Little-endian 16/32-bit instruction set covering ALU, moves, shifts, bit operations, memory indirect moves, stack, and relative branches",
    },
    TableProvenance {
        source: "Stratum first-party Sanyo Xstormy16 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];

const FEATURES: &[&str] = &["base", "raw", "branch", "memory", "bitop"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x0003,
        mnemonic: "ret",
        operands: &[],
        little: &[0x03, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x00c0,
        mnemonic: "div",
        operands: &[],
        little: &[0xc0, 0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x00d0,
        mnemonic: "mul",
        operands: &[],
        little: &[0xd0, 0x00],
        big: None,
    },
];

/// Backend family metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Xstormy16,
    aliases: &["xstormy16", "xstormy16-elf"],
    modes: &["xstormy16"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Sanyo Xstormy16 target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Xstormy16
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
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("xstormy16 instruction"))?;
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

        let word = u16::from_le_bytes([*b0, *b1]);
        if let Some((mnemonic_str, operands, len)) = decode_words(module, word, bytes)? {
            let mnemonic = module.intern(mnemonic_str)?;
            let mut instruction = Instruction::new(u32::from(word), mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..len).map_or_default(<[u8]>::to_vec),
                canonical: true,
            });
            return Ok(Some((instruction, len)));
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
    if target.family != IsaFamily::Xstormy16 {
        return Err(Error::Unsupported("non-xstormy16 target"));
    }
    if target
        .spec
        .is_some_and(|spec| spec.endian != Endianness::Little)
    {
        return Err(Error::Unsupported("big-endian xstormy16 target"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed(u16),
    UnaryReg(u16),
    IncDec(u16),
    Mov,
    RegOrImm16 { reg: u16, imm16: u16 },
    AddSub { reg: u16, imm4: u16, imm16: u16 },
    RegOrImm4 { reg: u16, imm4: u16 },
    MemMove { load: u16, store: u16 },
    Branch12(u16),
    Branch8(u16),
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    form: Form,
}

macro_rules! sdef {
    ($mnemonic:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    sdef!("nop", Form::Fixed(0x0000)),
    sdef!("iret", Form::Fixed(0x0002)),
    sdef!("ret", Form::Fixed(0x0003)),
    sdef!("brk", Form::Fixed(0x0005)),
    sdef!("halt", Form::Fixed(0x0008)),
    sdef!("div", Form::Fixed(0x00c0)),
    sdef!("mul", Form::Fixed(0x00d0)),
    sdef!("push", Form::UnaryReg(0x0080)),
    sdef!("pop", Form::UnaryReg(0x0090)),
    sdef!("not", Form::UnaryReg(0x30b0)),
    sdef!("inc", Form::IncDec(0x3000)),
    sdef!("dec", Form::IncDec(0x3040)),
    sdef!("mov", Form::Mov),
    sdef!(
        "and",
        Form::RegOrImm16 {
            reg: 0x4000,
            imm16: 0x3100,
        }
    ),
    sdef!(
        "or",
        Form::RegOrImm16 {
            reg: 0x4200,
            imm16: 0x3110,
        }
    ),
    sdef!(
        "xor",
        Form::RegOrImm16 {
            reg: 0x4400,
            imm16: 0x3120,
        }
    ),
    sdef!(
        "add",
        Form::AddSub {
            reg: 0x4900,
            imm4: 0x5100,
            imm16: 0x3140,
        }
    ),
    sdef!(
        "adc",
        Form::AddSub {
            reg: 0x4b00,
            imm4: 0x5300,
            imm16: 0x3150,
        }
    ),
    sdef!(
        "sub",
        Form::AddSub {
            reg: 0x4d00,
            imm4: 0x5500,
            imm16: 0x3160,
        }
    ),
    sdef!(
        "sbc",
        Form::AddSub {
            reg: 0x4f00,
            imm4: 0x5700,
            imm16: 0x3170,
        }
    ),
    sdef!(
        "asr",
        Form::RegOrImm4 {
            reg: 0x3600,
            imm4: 0x3700,
        }
    ),
    sdef!(
        "shr",
        Form::RegOrImm4 {
            reg: 0x3c00,
            imm4: 0x3d00,
        }
    ),
    sdef!(
        "shl",
        Form::RegOrImm4 {
            reg: 0x3e00,
            imm4: 0x3f00,
        }
    ),
    sdef!(
        "clr1",
        Form::RegOrImm4 {
            reg: 0x0a00,
            imm4: 0x0800,
        }
    ),
    sdef!(
        "set1",
        Form::RegOrImm4 {
            reg: 0x0b00,
            imm4: 0x0900,
        }
    ),
    sdef!(
        "mov.b",
        Form::MemMove {
            load: 0x7000,
            store: 0x7200,
        }
    ),
    sdef!(
        "mov.w",
        Form::MemMove {
            load: 0x7100,
            store: 0x7300,
        }
    ),
    sdef!(
        "movf",
        Form::MemMove {
            load: 0x7500,
            store: 0x7700,
        }
    ),
    sdef!("br", Form::Branch12(0x1000)),
    sdef!("bge", Form::Branch8(0xd000)),
    sdef!("blt", Form::Branch8(0xd200)),
    sdef!("bgt", Form::Branch8(0xd400)),
    sdef!("ble", Form::Branch8(0xd600)),
    sdef!("bnz", Form::Branch8(0xdd00)),
    sdef!("bz", Form::Branch8(0xdf00)),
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
            return Err(Error::Malformed("xstormy16 raw word operand count"));
        };
        let value = operand_value(operand, "xstormy16 raw word")?;
        let word =
            u16::try_from(value).map_err(|_| Error::ValueOutOfRange("xstormy16 raw word"))?;
        return Ok(Some(word.to_le_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("xstormy16 raw byte operand count"));
        };
        let value = operand_value(operand, "xstormy16 raw byte")?;
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("xstormy16 raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

fn emit32(first: u16, second: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4);
    bytes.extend_from_slice(&first.to_le_bytes());
    bytes.extend_from_slice(&second.to_le_bytes());
    bytes
}

#[expect(
    clippy::too_many_lines,
    reason = "single Xstormy16 form dispatch keeps all 16/32-bit layouts visible"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let word = match def.form {
        Form::Fixed(code) => {
            if !operands.is_empty() {
                return Err(Error::Malformed("xstormy16 fixed operand count"));
            }
            code
        }
        Form::UnaryReg(base) => {
            let [rd] = operands else {
                return Err(Error::Malformed("xstormy16 unary operand count"));
            };
            base | gpr(module, rd)?
        }
        Form::IncDec(base) => match operands {
            [rd] => base | gpr(module, rd)?,
            [rd, imm] => {
                let rd = gpr(module, rd)?;
                let val = operand_value(imm, "xstormy16 inc/dec imm2")?;
                if !(0..=3).contains(&val) {
                    return Err(Error::ValueOutOfRange("xstormy16 inc/dec imm2"));
                }
                let [b0, ..] = val.to_le_bytes();
                base | (u16::from(b0) << 4) | rd
            }
            _ => return Err(Error::Malformed("xstormy16 inc/dec operand count")),
        },
        Form::Mov => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xstormy16 mov operand count"));
            };
            let rd = gpr(module, a)?;
            match b {
                Operand::Register(rs) => 0x4600 | (gpr_reg(module, rs)? << 4) | rd,
                Operand::Immediate(expr) | Operand::Expression(expr) => {
                    let val = expr_value(expr, "xstormy16 mov immediate")?;
                    if rd <= 7 && (0..=255).contains(&val) {
                        let [b0, ..] = val.to_le_bytes();
                        0x2100 | (rd << 9) | u16::from(b0)
                    } else {
                        return Ok(emit32(0x3130 | rd, imm16_field(val)?));
                    }
                }
                _ => return Err(Error::Malformed("xstormy16 mov operand")),
            }
        }
        Form::RegOrImm16 { reg, imm16 } => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xstormy16 alu operand count"));
            };
            let rd = gpr(module, a)?;
            match b {
                Operand::Register(rs) => reg | (gpr_reg(module, rs)? << 4) | rd,
                Operand::Immediate(expr) | Operand::Expression(expr) => {
                    let val = expr_value(expr, "xstormy16 imm16")?;
                    return Ok(emit32(imm16 | rd, imm16_field(val)?));
                }
                _ => return Err(Error::Malformed("xstormy16 alu operand")),
            }
        }
        Form::AddSub { reg, imm4, imm16 } => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xstormy16 alu operand count"));
            };
            let rd = gpr(module, a)?;
            match b {
                Operand::Register(rs) => reg | (gpr_reg(module, rs)? << 4) | rd,
                Operand::Immediate(expr) | Operand::Expression(expr) => {
                    let val = expr_value(expr, "xstormy16 add/sub immediate")?;
                    if (0..=15).contains(&val) {
                        let [b0, ..] = val.to_le_bytes();
                        imm4 | (u16::from(b0) << 4) | rd
                    } else {
                        return Ok(emit32(imm16 | rd, imm16_field(val)?));
                    }
                }
                _ => return Err(Error::Malformed("xstormy16 alu operand")),
            }
        }
        Form::RegOrImm4 { reg, imm4 } => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xstormy16 shift/bit operand count"));
            };
            let rd = gpr(module, a)?;
            match b {
                Operand::Register(rs) => reg | (gpr_reg(module, rs)? << 4) | rd,
                Operand::Immediate(expr) | Operand::Expression(expr) => {
                    let val = expr_value(expr, "xstormy16 imm4")?;
                    if !(0..=15).contains(&val) {
                        return Err(Error::ValueOutOfRange("xstormy16 imm4"));
                    }
                    let [b0, ..] = val.to_le_bytes();
                    imm4 | (u16::from(b0) << 4) | rd
                }
                _ => return Err(Error::Malformed("xstormy16 shift/bit operand")),
            }
        }
        Form::MemMove { load, store } => {
            let [a, b] = operands else {
                return Err(Error::Malformed("xstormy16 memory move operand count"));
            };
            match (a, b) {
                (Operand::Register(rd), Operand::Memory(mem)) => {
                    load | (memory_base(module, mem)? << 4) | gpr_reg(module, rd)?
                }
                (Operand::Memory(mem), Operand::Register(rd)) => {
                    store | (memory_base(module, mem)? << 4) | gpr_reg(module, rd)?
                }
                _ => return Err(Error::Malformed("xstormy16 memory move operands")),
            }
        }
        Form::Branch12(base) => {
            let [target] = operands else {
                return Err(Error::Malformed("xstormy16 branch operand count"));
            };
            let val = operand_value(target, "xstormy16 rel12 branch")?;
            if !(-2048..=2046).contains(&val) || (val & 1) != 0 {
                return Err(Error::ValueOutOfRange("xstormy16 rel12 branch"));
            }
            let [b0, b1, ..] = val.to_le_bytes();
            base | (u16::from_le_bytes([b0, b1]) & 0x0fff)
        }
        Form::Branch8(base) => {
            let [target] = operands else {
                return Err(Error::Malformed("xstormy16 branch operand count"));
            };
            let val = operand_value(target, "xstormy16 rel8 branch")?;
            let disp =
                i8::try_from(val).map_err(|_| Error::ValueOutOfRange("xstormy16 rel8 branch"))?;
            let [b0] = disp.to_le_bytes();
            base | u16::from(b0)
        }
    };
    Ok(word.to_le_bytes().to_vec())
}

#[expect(
    clippy::too_many_lines,
    reason = "single Xstormy16 decoder keeps disjoint 16/32-bit opcode spaces together"
)]
fn decode_words(
    module: &mut AsmModule,
    word: u16,
    bytes: &[u8],
) -> Result<Option<(&'static str, Vec<Operand>, usize)>> {
    match word {
        0x0000 => return Ok(Some(("nop", Vec::new(), 2))),
        0x0002 => return Ok(Some(("iret", Vec::new(), 2))),
        0x0003 => return Ok(Some(("ret", Vec::new(), 2))),
        0x0005 => return Ok(Some(("brk", Vec::new(), 2))),
        0x0008 => return Ok(Some(("halt", Vec::new(), 2))),
        0x00c0 => return Ok(Some(("div", Vec::new(), 2))),
        0x00d0 => return Ok(Some(("mul", Vec::new(), 2))),
        _ => {}
    }

    let rd = word & 0x000f;
    let rs = (word >> 4) & 0x000f;

    if (word & 0xfff0) == 0x0080 {
        return Ok(Some(("push", vec![reg_operand(module, rd)?], 2)));
    }
    if (word & 0xfff0) == 0x0090 {
        return Ok(Some(("pop", vec![reg_operand(module, rd)?], 2)));
    }
    if (word & 0xfff0) == 0x30b0 {
        return Ok(Some(("not", vec![reg_operand(module, rd)?], 2)));
    }
    if (word & 0xffc0) == 0x3000 {
        let imm2 = (word >> 4) & 0x03;
        return Ok(Some((
            "inc",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm2))),
            ],
            2,
        )));
    }
    if (word & 0xffc0) == 0x3040 {
        let imm2 = (word >> 4) & 0x03;
        return Ok(Some((
            "dec",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm2))),
            ],
            2,
        )));
    }
    if (word & 0xf001) == 0x1000 {
        let raw = word & 0x0fff;
        let signed = if (raw & 0x0800) != 0 {
            i128::from(raw) - 0x1000
        } else {
            i128::from(raw)
        };
        return Ok(Some((
            "br",
            vec![Operand::Immediate(Expr::Integer(signed))],
            2,
        )));
    }
    if (word & 0xf100) == 0x2100 {
        let low_rd = (word >> 9) & 0x07;
        let imm8 = word & 0x00ff;
        return Ok(Some((
            "mov",
            vec![
                reg_operand(module, low_rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm8))),
            ],
            2,
        )));
    }
    if (word & 0xff80) == 0x3100 {
        let [_, _, b2, b3, ..] = bytes else {
            return Ok(None);
        };
        let imm16 = u16::from_le_bytes([*b2, *b3]);
        let mnemonic = match word & 0xfff0 {
            0x3100 => "and",
            0x3110 => "or",
            0x3120 => "xor",
            0x3130 => {
                if rd <= 7 && imm16 <= 255 {
                    return Ok(None);
                }
                "mov"
            }
            0x3140 => {
                if imm16 <= 15 {
                    return Ok(None);
                }
                "add"
            }
            0x3150 => {
                if imm16 <= 15 {
                    return Ok(None);
                }
                "adc"
            }
            0x3160 => {
                if imm16 <= 15 {
                    return Ok(None);
                }
                "sub"
            }
            _ => {
                if imm16 <= 15 {
                    return Ok(None);
                }
                "sbc"
            }
        };
        return Ok(Some((
            mnemonic,
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm16))),
            ],
            4,
        )));
    }

    match word & 0xff00 {
        0x0800 => Ok(Some((
            "clr1",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x0900 => Ok(Some((
            "set1",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x0a00 => Ok(Some((
            "clr1",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x0b00 => Ok(Some((
            "set1",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x3600 => Ok(Some((
            "asr",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x3700 => Ok(Some((
            "asr",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x3c00 => Ok(Some((
            "shr",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x3d00 => Ok(Some((
            "shr",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x3e00 => Ok(Some((
            "shl",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x3f00 => Ok(Some((
            "shl",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x4000 => Ok(Some((
            "and",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x4200 => Ok(Some((
            "or",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x4400 => Ok(Some((
            "xor",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x4600 => Ok(Some((
            "mov",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x4900 => Ok(Some((
            "add",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x4b00 => Ok(Some((
            "adc",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x4d00 => Ok(Some((
            "sub",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x4f00 => Ok(Some((
            "sbc",
            vec![reg_operand(module, rd)?, reg_operand(module, rs)?],
            2,
        ))),
        0x5100 => Ok(Some((
            "add",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x5300 => Ok(Some((
            "adc",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x5500 => Ok(Some((
            "sub",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x5700 => Ok(Some((
            "sbc",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(rs))),
            ],
            2,
        ))),
        0x7000 => Ok(Some((
            "mov.b",
            vec![reg_operand(module, rd)?, mem_operand(module, rs)?],
            2,
        ))),
        0x7100 => Ok(Some((
            "mov.w",
            vec![reg_operand(module, rd)?, mem_operand(module, rs)?],
            2,
        ))),
        0x7200 => Ok(Some((
            "mov.b",
            vec![mem_operand(module, rs)?, reg_operand(module, rd)?],
            2,
        ))),
        0x7300 => Ok(Some((
            "mov.w",
            vec![mem_operand(module, rs)?, reg_operand(module, rd)?],
            2,
        ))),
        0x7500 => Ok(Some((
            "movf",
            vec![reg_operand(module, rd)?, mem_operand(module, rs)?],
            2,
        ))),
        0x7700 => Ok(Some((
            "movf",
            vec![mem_operand(module, rs)?, reg_operand(module, rd)?],
            2,
        ))),
        0xd000 => Ok(Some(("bge", vec![branch8_operand(word)], 2))),
        0xd200 => Ok(Some(("blt", vec![branch8_operand(word)], 2))),
        0xd400 => Ok(Some(("bgt", vec![branch8_operand(word)], 2))),
        0xd600 => Ok(Some(("ble", vec![branch8_operand(word)], 2))),
        0xdd00 => Ok(Some(("bnz", vec![branch8_operand(word)], 2))),
        0xdf00 => Ok(Some(("bz", vec![branch8_operand(word)], 2))),
        _ => Ok(None),
    }
}

fn branch8_operand(word: u16) -> Operand {
    let [lo, _] = word.to_le_bytes();
    Operand::Immediate(Expr::Integer(i128::from(i8::from_le_bytes([lo]))))
}

fn imm16_field(val: i128) -> Result<u16> {
    if !(-32_768..=65_535).contains(&val) {
        return Err(Error::ValueOutOfRange("xstormy16 imm16"));
    }
    let [b0, b1, ..] = val.to_le_bytes();
    Ok(u16::from_le_bytes([b0, b1]))
}

fn gpr(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("xstormy16 register operand"));
    };
    gpr_reg(module, reg)
}

fn gpr_reg(module: &AsmModule, register: &Register) -> Result<u16> {
    if let Some(index) = register.index {
        return (index <= 15)
            .then_some(index)
            .ok_or(Error::ValueOutOfRange("xstormy16 register"));
    }
    let name = module.resolve(register.name)?;
    let body = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Malformed("xstormy16 register"))?;
    let number = body
        .parse::<u16>()
        .map_err(|_| Error::Malformed("xstormy16 register"))?;
    (number <= 15)
        .then_some(number)
        .ok_or(Error::ValueOutOfRange("xstormy16 register"))
}

fn memory_base(module: &AsmModule, memory: &MemoryOperand) -> Result<u16> {
    if memory.index.is_some() || memory.displacement.is_some() {
        return Err(Error::Unsupported("xstormy16 complex memory operand"));
    }
    let Some(base) = memory.base else {
        return Err(Error::Malformed("xstormy16 memory base"));
    };
    gpr_reg(module, &base)
}

fn reg_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, index)?))
}

fn mem_operand(module: &mut AsmModule, base: u16) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(make_gpr(module, base)?);
    Ok(Operand::Memory(memory))
}

fn make_gpr(module: &mut AsmModule, index: u16) -> Result<Register> {
    let name = GPR_NAMES
        .get(usize::from(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("xstormy16 register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(index),
    })
}

const GPR_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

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
        AsmModule::from_target_spec(TargetSpec::xstormy16())
    }

    fn reg(module: &mut AsmModule, index: u16) -> Operand {
        must(super::reg_operand(module, index))
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn mem(module: &mut AsmModule, base: u16) -> Operand {
        must(super::mem_operand(module, base))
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
        assert_eq!(b.family(), IsaFamily::Xstormy16);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Xstormy16);
        assert_eq!(METADATA.instruction_forms, DEFS.len() + 2);
        assert_ne!(INSTRUCTIONS.len(), 0);
        for seed in INSTRUCTIONS {
            let mut m = module();
            let decoded = rt_cache_free(&mut m, seed.little);
            assert_eq!(must(m.resolve(decoded.mnemonic)), seed.mnemonic);
        }
    }

    #[test]
    fn every_form_round_trips_cache_free() {
        let mut m = module();
        for def in DEFS {
            let operand_sets: Vec<Vec<Operand>> = match def.form {
                Form::Fixed(_) => vec![vec![]],
                Form::UnaryReg(_) => vec![vec![reg(&mut m, 0)], vec![reg(&mut m, 15)]],
                Form::IncDec(_) => vec![vec![reg(&mut m, 1)], vec![reg(&mut m, 1), imm(3)]],
                Form::Mov => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2)],
                    vec![reg(&mut m, 0), imm(255)],
                    vec![reg(&mut m, 0), imm(256)],
                    vec![reg(&mut m, 8), imm(5)],
                    vec![reg(&mut m, 8), imm(-1)],
                ],
                Form::RegOrImm16 { .. } => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2)],
                    vec![reg(&mut m, 1), imm(0x1234)],
                ],
                Form::AddSub { .. } => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2)],
                    vec![reg(&mut m, 1), imm(0)],
                    vec![reg(&mut m, 1), imm(15)],
                    vec![reg(&mut m, 1), imm(16)],
                    vec![reg(&mut m, 1), imm(-1)],
                ],
                Form::RegOrImm4 { .. } => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2)],
                    vec![reg(&mut m, 15), imm(15)],
                ],
                Form::MemMove { .. } => vec![
                    vec![reg(&mut m, 0), mem(&mut m, 15)],
                    vec![mem(&mut m, 1), reg(&mut m, 2)],
                ],
                Form::Branch12(_) => vec![vec![imm(-2048)], vec![imm(0)], vec![imm(2046)]],
                Form::Branch8(_) => vec![vec![imm(-128)], vec![imm(0)], vec![imm(127)]],
            };
            for ops in operand_sets {
                let bytes = encode(&mut m, def.mnemonic, ops);
                let decoded = rt_cache_free(&mut m, &bytes);
                assert_eq!(must(m.resolve(decoded.mnemonic)), def.mnemonic);
            }
        }
    }

    #[test]
    fn exhaustive_first_word_round_trips_cache_free() {
        let mut m = module();
        for word in 0_u16..=u16::MAX {
            let [b0, b1] = word.to_le_bytes();
            let bytes = [b0, b1, 0x34, 0x12];
            let (mut decoded, consumed) =
                must(must(backend().decode_instruction(&mut m, &bytes)).ok_or(()));
            assert!([2, 4].contains(&consumed));
            decoded.encoding = None;
            assert_eq!(
                must(backend().encode_instruction(&m, &decoded)),
                bytes.get(..consumed).unwrap_or_default()
            );
        }
    }

    #[test]
    fn exact_encodings_and_named_registers() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Xstormy16));
        let r0_named = Operand::Register(Register {
            name: must(m.intern("R0")),
            class: None,
            index: None,
        });
        assert_eq!(
            encode(&mut m, "MOV", vec![r0_named, imm(255)]),
            [0xff, 0x21]
        );
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);
        let r8 = reg(&mut m, 8);
        let r15 = reg(&mut m, 15);
        let m15 = mem(&mut m, 15);
        assert_eq!(
            encode(&mut m, "mov", vec![r0.clone(), imm(256)]),
            [0x30, 0x31, 0x00, 0x01]
        );
        assert_eq!(
            encode(&mut m, "mov", vec![r8, imm(-1)]),
            [0x38, 0x31, 0xff, 0xff]
        );
        assert_eq!(
            encode(&mut m, "add", vec![r1.clone(), imm(0)]),
            [0x01, 0x51]
        );
        assert_eq!(
            encode(&mut m, "add", vec![r1.clone(), imm(-1)]),
            [0x41, 0x31, 0xff, 0xff]
        );
        assert_eq!(
            encode(&mut m, "sub", vec![r1.clone(), imm(65_535)]),
            [0x61, 0x31, 0xff, 0xff]
        );
        assert_eq!(
            encode(&mut m, "and", vec![r1.clone(), imm(0x10)]),
            [0x01, 0x31, 0x10, 0x00]
        );
        assert_eq!(encode(&mut m, "shl", vec![r15, imm(15)]), [0xff, 0x3f]);
        assert_eq!(
            encode(&mut m, "inc", vec![r1.clone(), imm(0)]),
            [0x01, 0x30]
        );
        assert_eq!(encode(&mut m, "br", vec![imm(-1024)]), [0x00, 0x1c]);
        assert_eq!(encode(&mut m, "bz", vec![imm(-128)]), [0x80, 0xdf]);
        assert_eq!(encode(&mut m, "mov.b", vec![r0, m15]), [0xf0, 0x70]);
        assert_eq!(
            encode(
                &mut m,
                "and",
                vec![r1, Operand::Expression(Expr::Integer(0x10))]
            ),
            [0x01, 0x31, 0x10, 0x00]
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
    fn raw_preservation_non_canonical_and_error_paths() {
        let mut wrong_family = AsmModule::new(AsmTarget::new(IsaFamily::Z8k));
        let sym = must(wrong_family.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong_family, &Instruction::new(0, sym))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong_family, &[0x00, 0x00])
                .is_err()
        );

        let mut big_endian = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Xstormy16,
            Endianness::Big,
            PtrWidth::W16,
        ));
        let sym_be = must(big_endian.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&big_endian, &Instruction::new(0, sym_be))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut big_endian, &[0x00, 0x00])
                .is_err()
        );

        let mut m = module();
        assert!(must(backend().decode_instruction(&mut m, &[])).is_none());
        let short = rt_cache_free(&mut m, &[0x5a]);
        assert_eq!(must(m.resolve(short.mnemonic)), "insn8");

        assert_eq!(encode(&mut m, "insn16", vec![imm(0x1234)]), [0x34, 0x12]);
        assert_eq!(encode(&mut m, "insn8", vec![imm(0xfe)]), [0xfe]);

        // Truncated 32-bit and non-canonical 32-bit imm forms fall back to insn16
        let fallback_cases: &[&[u8]] = &[
            &[0x00, 0x31],             // truncated 32-bit and
            &[0x30, 0x31, 0x05, 0x00], // non-canonical mov r0, #5
            &[0x41, 0x31, 0x05, 0x00], // non-canonical add r1, #5
            &[0x51, 0x31, 0x05, 0x00], // non-canonical adc r1, #5
            &[0x61, 0x31, 0x05, 0x00], // non-canonical sub r1, #5
            &[0x71, 0x31, 0x05, 0x00], // non-canonical sbc r1, #5
        ];
        for bytes in fallback_cases {
            let (mut decoded, consumed) =
                must(must(backend().decode_instruction(&mut m, bytes)).ok_or(()));
            assert_eq!(consumed, 2);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn16");
            decoded.encoding = None;
            assert_eq!(
                must(backend().encode_instruction(&m, &decoded)),
                bytes.get(..2).unwrap_or_default()
            );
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
        assert!(try_encode(&mut m, "push", vec![]).is_err());
        assert!(try_encode(&mut m, "inc", vec![]).is_err());
        assert!(try_encode(&mut m, "inc", vec![r1.clone(), imm(4)]).is_err());
        assert!(try_encode(&mut m, "mov", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![r1.clone(), cc_op.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![r1.clone(), imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "and", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "and", vec![r1.clone(), cc_op.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r1.clone(), cc_op.clone()]).is_err());
        assert!(try_encode(&mut m, "shl", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "shl", vec![r1.clone(), cc_op]).is_err());
        assert!(try_encode(&mut m, "shl", vec![r1.clone(), imm(16)]).is_err());
        assert!(try_encode(&mut m, "mov.b", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "mov.b", vec![r1.clone(), r1.clone()]).is_err());
        assert!(try_encode(&mut m, "br", vec![]).is_err());
        assert!(try_encode(&mut m, "br", vec![imm(1)]).is_err());
        assert!(try_encode(&mut m, "br", vec![imm(2048)]).is_err());
        assert!(try_encode(&mut m, "bz", vec![]).is_err());
        assert!(try_encode(&mut m, "bz", vec![imm(128)]).is_err());

        // Raw errors
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![sym_op]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());

        // Register & memory errors
        assert!(try_encode(&mut m, "push", vec![imm(0)]).is_err());
        let bad_idx = Operand::Register(Register {
            name: must(m.intern("r16")),
            class: None,
            index: Some(16),
        });
        assert!(try_encode(&mut m, "push", vec![bad_idx]).is_err());
        for bad in ["x1", "rz", "r16"] {
            let reg_bad = Operand::Register(Register {
                name: must(m.intern(bad)),
                class: None,
                index: None,
            });
            assert!(try_encode(&mut m, "push", vec![reg_bad]).is_err());
        }
        assert!(super::make_gpr(&mut m, 16).is_err());

        let mut bad_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut m,
                "mov.b",
                vec![r1.clone(), Operand::Memory(bad_mem.clone())]
            )
            .is_err()
        );
        let r0_reg = must(super::make_gpr(&mut m, 0));
        bad_mem.base = Some(r0_reg);
        bad_mem.displacement = Some(Expr::Integer(4));
        assert!(try_encode(&mut m, "mov.b", vec![r1, Operand::Memory(bad_mem)]).is_err());
    }

    #[test]
    fn raw_mnemonic_aliases_and_indexed_memory_errors() {
        let mut m = module();
        for alias in ["insn", ".insn", ".word", ".short", ".inst"] {
            assert_eq!(encode(&mut m, alias, vec![imm(0x1234)]), [0x34, 0x12]);
        }
        assert_eq!(encode(&mut m, ".byte", vec![imm(0xfe)]), [0xfe]);

        let r1 = reg(&mut m, 1);
        let r0_reg = must(super::make_gpr(&mut m, 0));
        let mut indexed_mem = MemoryOperand::new();
        indexed_mem.base = Some(r0_reg);
        indexed_mem.index = Some(r0_reg);
        assert!(try_encode(&mut m, "mov.b", vec![r1, Operand::Memory(indexed_mem)]).is_err());
    }
}
