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

const CLASS1: u32 = 1 << 25;
const CLASS2: u32 = 2 << 25;
const CLASS3: u32 = 3 << 25;
const RAW_FORMS: usize = 2;

/// Number of public instruction forms, including raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Visium GR6 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "GR6 big-endian 32-bit even-parity instruction encoding covering ALU, shifts, immediates, multiply/divide, memory, and branches",
    },
    TableProvenance {
        source: "Stratum first-party Visium GR6 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "condition_code",
];

const FEATURES: &[&str] = &["base", "raw", "branch", "memory"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[],
        big: Some(&[0x00, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x02a0_0004,
        mnemonic: "eni",
        operands: &[],
        little: &[],
        big: Some(&[0x02, 0xa0, 0x00, 0x04]),
    },
    StaticInstructionDef {
        opcode: 0x0280_0004,
        mnemonic: "dsi",
        operands: &[],
        little: &[],
        big: Some(&[0x82, 0x80, 0x00, 0x04]),
    },
    StaticInstructionDef {
        opcode: 0x02fe_01d4,
        mnemonic: "rfi",
        operands: &[],
        little: &[],
        big: Some(&[0x82, 0xfe, 0x01, 0xd4]),
    },
];

/// Backend family metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Visium,
    aliases: &["visium", "visium-elf", "gr6"],
    modes: &["visium"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Visium GR6 target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Visium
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
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("visium instruction"))?;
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
        let [b0, b1, b2, b3, ..] = bytes else {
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

        let raw_bytes = [*b0, *b1, *b2, *b3];
        let word = u32::from_be_bytes(raw_bytes);
        if (word.count_ones() & 1) == 0
            && let Some((mnemonic_str, operands)) = decode_word(module, word & 0x7fff_ffff)?
        {
            let mnemonic = module.intern(mnemonic_str)?;
            let mut instruction = Instruction::new(word, mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw_bytes.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 4)));
        }

        let mnemonic = module.intern("insn32")?;
        let mut instruction = Instruction::new(word, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw_bytes.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 4)))
    }
}

fn check_target(module: &AsmModule) -> Result<()> {
    let target = module.target();
    if target.family != IsaFamily::Visium {
        return Err(Error::Unsupported("non-visium target"));
    }
    if target
        .spec
        .is_some_and(|spec| spec.endian != Endianness::Big)
    {
        return Err(Error::Unsupported("little-endian visium target"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed(u32),
    RegRegReg { op: u32, size: u32 },
    Cmp { size: u32 },
    MoveReg { size: u32 },
    UnaryReg { op: u32, size: u32 },
    Shift { op: u32, size: u32 },
    RegImm16Unsigned(u32),
    RegImm16Low(u32),
    TwoSources(u32),
    OneSource(u32),
    Read { size: u32 },
    Write { size: u32 },
    Bra,
    Brr,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    form: Form,
}

macro_rules! vdef {
    ($mnemonic:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    vdef!("nop", Form::Fixed(0x0000_0000)),
    vdef!("eni", Form::Fixed(0x02a0_0004)),
    vdef!("dsi", Form::Fixed(0x0280_0004)),
    vdef!("rfi", Form::Fixed(0x02fe_01d4)),
    vdef!("add.b", Form::RegRegReg { op: 0, size: 1 }),
    vdef!("add.w", Form::RegRegReg { op: 0, size: 2 }),
    vdef!("add.l", Form::RegRegReg { op: 0, size: 4 }),
    vdef!("sub.b", Form::RegRegReg { op: 2, size: 1 }),
    vdef!("sub.w", Form::RegRegReg { op: 2, size: 2 }),
    vdef!("sub.l", Form::RegRegReg { op: 2, size: 4 }),
    vdef!("xor.b", Form::RegRegReg { op: 8, size: 1 }),
    vdef!("xor.w", Form::RegRegReg { op: 8, size: 2 }),
    vdef!("xor.l", Form::RegRegReg { op: 8, size: 4 }),
    vdef!("or.b", Form::RegRegReg { op: 9, size: 1 }),
    vdef!("or.w", Form::RegRegReg { op: 9, size: 2 }),
    vdef!("or.l", Form::RegRegReg { op: 9, size: 4 }),
    vdef!("and.b", Form::RegRegReg { op: 10, size: 1 }),
    vdef!("and.w", Form::RegRegReg { op: 10, size: 2 }),
    vdef!("and.l", Form::RegRegReg { op: 10, size: 4 }),
    vdef!("cmp.b", Form::Cmp { size: 1 }),
    vdef!("cmp.w", Form::Cmp { size: 2 }),
    vdef!("cmp.l", Form::Cmp { size: 4 }),
    vdef!("move.b", Form::MoveReg { size: 1 }),
    vdef!("move.w", Form::MoveReg { size: 2 }),
    vdef!("move.l", Form::MoveReg { size: 4 }),
    vdef!("not.b", Form::UnaryReg { op: 11, size: 1 }),
    vdef!("not.w", Form::UnaryReg { op: 11, size: 2 }),
    vdef!("not.l", Form::UnaryReg { op: 11, size: 4 }),
    vdef!("extb.b", Form::UnaryReg { op: 14, size: 1 }),
    vdef!("extb.w", Form::UnaryReg { op: 14, size: 2 }),
    vdef!("extb.l", Form::UnaryReg { op: 14, size: 4 }),
    vdef!("extw.w", Form::UnaryReg { op: 4, size: 2 }),
    vdef!("extw.l", Form::UnaryReg { op: 4, size: 4 }),
    vdef!("asr.b", Form::Shift { op: 5, size: 1 }),
    vdef!("asr.w", Form::Shift { op: 5, size: 2 }),
    vdef!("asr.l", Form::Shift { op: 5, size: 4 }),
    vdef!("lsr.b", Form::Shift { op: 6, size: 1 }),
    vdef!("lsr.w", Form::Shift { op: 6, size: 2 }),
    vdef!("lsr.l", Form::Shift { op: 6, size: 4 }),
    vdef!("asl.b", Form::Shift { op: 7, size: 1 }),
    vdef!("asl.w", Form::Shift { op: 7, size: 2 }),
    vdef!("asl.l", Form::Shift { op: 7, size: 4 }),
    vdef!("addi", Form::RegImm16Unsigned(CLASS2)),
    vdef!("subi", Form::RegImm16Unsigned(CLASS2 | (2 << 21))),
    vdef!("movil", Form::RegImm16Low(CLASS2 | (4 << 21))),
    vdef!("moviu", Form::RegImm16Unsigned(CLASS2 | (5 << 21))),
    vdef!("moviq", Form::RegImm16Unsigned(CLASS2 | (6 << 21))),
    vdef!("mults", Form::TwoSources(0)),
    vdef!("multu", Form::TwoSources(1)),
    vdef!("divs", Form::OneSource(2)),
    vdef!("divu", Form::OneSource(3)),
    vdef!("asrd", Form::OneSource(9)),
    vdef!("lsrd", Form::OneSource(10)),
    vdef!("asld", Form::OneSource(11)),
    vdef!("read.b", Form::Read { size: 1 }),
    vdef!("read.w", Form::Read { size: 2 }),
    vdef!("read.l", Form::Read { size: 4 }),
    vdef!("write.b", Form::Write { size: 1 }),
    vdef!("write.w", Form::Write { size: 2 }),
    vdef!("write.l", Form::Write { size: 4 }),
    vdef!("bra", Form::Bra),
    vdef!("brr", Form::Brr),
];

const CONDITIONS: &[(&str, u32)] = &[
    ("eq", 1),
    ("cs", 2),
    ("ne", 5),
    ("cc", 6),
    ("nc", 8),
    ("ge", 9),
    ("gt", 10),
    ("hi", 11),
    ("le", 12),
    ("ls", 13),
    ("lt", 14),
    ("tr", 15),
];

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn32")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".insn")
        || mnemonic.eq_ignore_ascii_case(".word")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("visium raw word operand count"));
        };
        let value = operand_value(operand, "visium raw word")?;
        let word = u32::try_from(value).map_err(|_| Error::ValueOutOfRange("visium raw word"))?;
        return Ok(Some(word.to_be_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("visium raw byte operand count"));
        };
        let value = operand_value(operand, "visium raw byte")?;
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("visium raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

fn emit_parity(opcode: u32) -> Vec<u8> {
    let body = opcode & 0x7fff_ffff;
    let parity = body.count_ones() & 1;
    (body | (parity << 31)).to_be_bytes().to_vec()
}

fn class3(op: u32, size: u32) -> u32 {
    CLASS3 | (op << 21) | size
}

#[expect(
    clippy::too_many_lines,
    reason = "single Visium form dispatch keeps all architectural encodings adjacent"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let word = match def.form {
        Form::Fixed(code) => {
            if !operands.is_empty() {
                return Err(Error::Malformed("visium fixed operand count"));
            }
            code
        }
        Form::RegRegReg { op, size } => {
            let [dst, src_a, src_b] = operands else {
                return Err(Error::Malformed("visium three-register operand count"));
            };
            let dst = reg_number(module, dst)?;
            let src_a = reg_number(module, src_a)?;
            let src_b = reg_number(module, src_b)?;
            class3(op, size) | (dst << 10) | (src_a << 16) | (src_b << 4)
        }
        Form::Cmp { size } => {
            let [src_a, src_b] = operands else {
                return Err(Error::Malformed("visium compare operand count"));
            };
            let src_a = reg_number(module, src_a)?;
            let src_b = reg_number(module, src_b)?;
            class3(2, size) | (src_a << 16) | (src_b << 4)
        }
        Form::MoveReg { size } => {
            let [dst, src_a] = operands else {
                return Err(Error::Malformed("visium move operand count"));
            };
            let dst = reg_number(module, dst)?;
            let src_a = reg_number(module, src_a)?;
            class3(9, size) | (dst << 10) | (src_a << 16)
        }
        Form::UnaryReg { op, size } => {
            let [dst, src_a] = operands else {
                return Err(Error::Malformed("visium unary operand count"));
            };
            let dst = reg_number(module, dst)?;
            let src_a = reg_number(module, src_a)?;
            class3(op, size) | (dst << 10) | (src_a << 16)
        }
        Form::Shift { op, size } => {
            let [dst, src_a, amount] = operands else {
                return Err(Error::Malformed("visium shift operand count"));
            };
            let dst = reg_number(module, dst)?;
            let src_a = reg_number(module, src_a)?;
            let src_b = match amount {
                Operand::Register(reg) => register_index(module, reg)? << 4,
                Operand::Immediate(expr) | Operand::Expression(expr) => {
                    let imm = expr_u5(expr, "visium shift immediate")?;
                    (1 << 9) | (imm << 4)
                }
                _ => return Err(Error::Malformed("visium shift amount")),
            };
            class3(op, size) | (dst << 10) | (src_a << 16) | src_b
        }
        Form::RegImm16Unsigned(base) => {
            let [dst, imm] = operands else {
                return Err(Error::Malformed("visium imm16 operand count"));
            };
            let dst = reg_number(module, dst)?;
            let val = operand_value(imm, "visium imm16")?;
            let imm16 = u16::try_from(val).map_err(|_| Error::ValueOutOfRange("visium imm16"))?;
            base | (dst << 16) | u32::from(imm16)
        }
        Form::RegImm16Low(base) => {
            let [dst, imm] = operands else {
                return Err(Error::Malformed("visium movil operand count"));
            };
            let dst = reg_number(module, dst)?;
            let val = operand_value(imm, "visium movil imm")?;
            if !(-2_147_483_648_i128..=2_147_483_647_i128).contains(&val) {
                return Err(Error::ValueOutOfRange("visium movil imm"));
            }
            let [b0, b1, ..] = val.to_le_bytes();
            let low = u32::from(u16::from_le_bytes([b0, b1]));
            base | (dst << 16) | low
        }
        Form::TwoSources(subop) => {
            let [src_a, src_b] = operands else {
                return Err(Error::Malformed("visium multiply operand count"));
            };
            let src_a = reg_number(module, src_a)?;
            let src_b = reg_number(module, src_b)?;
            CLASS1 | (15 << 21) | (1 << 15) | (subop << 10) | 4 | (src_a << 16) | (src_b << 4)
        }
        Form::OneSource(subop) => {
            let [src_a] = operands else {
                return Err(Error::Malformed("visium single-source operand count"));
            };
            let src_a = reg_number(module, src_a)?;
            CLASS1 | (15 << 21) | (1 << 15) | (subop << 10) | 4 | (src_a << 16)
        }
        Form::Read { size } => {
            let [dst, mem] = operands else {
                return Err(Error::Malformed("visium read operand count"));
            };
            let dst = reg_number(module, dst)?;
            let (base, offset) = memory_base_offset(module, mem)?;
            CLASS3 | (15 << 21) | (base << 16) | (dst << 10) | (1 << 9) | (offset << 4) | size
        }
        Form::Write { size } => {
            let [mem, src] = operands else {
                return Err(Error::Malformed("visium write operand count"));
            };
            let (base, offset) = memory_base_offset(module, mem)?;
            let src = reg_number(module, src)?;
            CLASS1 | (15 << 21) | (base << 16) | (offset << 10) | (src << 4) | size
        }
        Form::Bra => {
            let [cc, src_a, src_b] = operands else {
                return Err(Error::Malformed("visium bra operand count"));
            };
            let cc_bits = condition_bits(module, cc)?;
            let src_a = reg_number(module, src_a)?;
            let src_b = reg_number(module, src_b)?;
            cc_bits | 0x0780_0004 | (src_a << 16) | (src_b << 4)
        }
        Form::Brr => {
            let [cc, imm] = operands else {
                return Err(Error::Malformed("visium brr operand count"));
            };
            let cc_bits = condition_bits(module, cc)?;
            let val = operand_value(imm, "visium brr displacement")?;
            let disp = i16::try_from(val)
                .map_err(|_| Error::ValueOutOfRange("visium brr displacement"))?;
            let bits = u32::from(u16::from_be_bytes(disp.to_be_bytes()));
            cc_bits | bits
        }
    };
    Ok(emit_parity(word))
}

fn decode_word(module: &mut AsmModule, w: u32) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let cc = (w >> 27) & 0x0f;
    if cc != 0 {
        return decode_branch(module, w, cc);
    }

    let class = (w >> 25) & 0x03;
    match class {
        0 => {
            if w == 0 {
                Ok(Some(("nop", Vec::new())))
            } else {
                Ok(None)
            }
        }
        1 => decode_class1(module, w),
        2 => decode_class2(module, w),
        _ => decode_class3(module, w),
    }
}

fn decode_branch(
    module: &mut AsmModule,
    w: u32,
    cc: u32,
) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let Some(cc_name) = condition_name(cc) else {
        return Ok(None);
    };
    if (w & 0x07ff_0000) == 0 {
        let low = u16::try_from(w & 0xffff).unwrap_or(0);
        let disp = i16::from_be_bytes(low.to_be_bytes());
        return Ok(Some((
            "brr",
            vec![
                Operand::ConditionCode(module.intern(cc_name)?),
                Operand::Immediate(Expr::Integer(i128::from(disp))),
            ],
        )));
    }
    if (w & 0x07e0_fe0f) == 0x0780_0004 {
        let src_a = (w >> 16) & 0x1f;
        let src_b = (w >> 4) & 0x1f;
        return Ok(Some((
            "bra",
            vec![
                Operand::ConditionCode(module.intern(cc_name)?),
                reg_operand(module, src_a)?,
                reg_operand(module, src_b)?,
            ],
        )));
    }
    Ok(None)
}

fn decode_class1(module: &mut AsmModule, w: u32) -> Result<Option<(&'static str, Vec<Operand>)>> {
    match w {
        0x02a0_0004 => return Ok(Some(("eni", Vec::new()))),
        0x0280_0004 => return Ok(Some(("dsi", Vec::new()))),
        0x02fe_01d4 => return Ok(Some(("rfi", Vec::new()))),
        _ => {}
    }
    if ((w >> 21) & 0x0f) != 15 {
        return Ok(None);
    }
    let src_a = (w >> 16) & 0x1f;
    let bit15 = (w >> 15) & 1;
    let mid = (w >> 10) & 0x1f;
    let bit9 = (w >> 9) & 1;
    let src_b = (w >> 4) & 0x1f;
    let size = w & 0x0f;

    if bit15 == 1 {
        if bit9 != 0 || size != 4 {
            return Ok(None);
        }
        return match mid {
            0 => Ok(Some((
                "mults",
                vec![reg_operand(module, src_a)?, reg_operand(module, src_b)?],
            ))),
            1 => Ok(Some((
                "multu",
                vec![reg_operand(module, src_a)?, reg_operand(module, src_b)?],
            ))),
            2 if src_b == 0 => Ok(Some(("divs", vec![reg_operand(module, src_a)?]))),
            3 if src_b == 0 => Ok(Some(("divu", vec![reg_operand(module, src_a)?]))),
            9 if src_b == 0 => Ok(Some(("asrd", vec![reg_operand(module, src_a)?]))),
            10 if src_b == 0 => Ok(Some(("lsrd", vec![reg_operand(module, src_a)?]))),
            11 if src_b == 0 => Ok(Some(("asld", vec![reg_operand(module, src_a)?]))),
            _ => Ok(None),
        };
    }

    if bit9 != 0 {
        return Ok(None);
    }
    let mnemonic = match size {
        1 => "write.b",
        2 => "write.w",
        4 => "write.l",
        _ => return Ok(None),
    };
    Ok(Some((
        mnemonic,
        vec![
            memory_operand(module, src_a, mid)?,
            reg_operand(module, src_b)?,
        ],
    )))
}

fn decode_class2(module: &mut AsmModule, w: u32) -> Result<Option<(&'static str, Vec<Operand>)>> {
    let op = (w >> 21) & 0x0f;
    let dst = (w >> 16) & 0x1f;
    let imm = w & 0xffff;
    let mnemonic = match op {
        0 => "addi",
        2 => "subi",
        4 => "movil",
        5 => "moviu",
        6 => "moviq",
        _ => return Ok(None),
    };
    Ok(Some((
        mnemonic,
        vec![
            reg_operand(module, dst)?,
            Operand::Immediate(Expr::Integer(i128::from(imm))),
        ],
    )))
}

fn sized_name(size: u32, b: &'static str, w: &'static str, l: &'static str) -> &'static str {
    match size {
        1 => b,
        2 => w,
        _ => l,
    }
}

fn reg3(module: &mut AsmModule, a: u32, b: u32, c: u32) -> Result<Vec<Operand>> {
    Ok(vec![
        reg_operand(module, a)?,
        reg_operand(module, b)?,
        reg_operand(module, c)?,
    ])
}

fn reg2(module: &mut AsmModule, a: u32, b: u32) -> Result<Vec<Operand>> {
    Ok(vec![reg_operand(module, a)?, reg_operand(module, b)?])
}

fn decode_class3(module: &mut AsmModule, w: u32) -> Result<Option<(&'static str, Vec<Operand>)>> {
    if ((w >> 15) & 1) != 0 {
        return Ok(None);
    }
    let op = (w >> 21) & 0x0f;
    let src_a = (w >> 16) & 0x1f;
    let dst = (w >> 10) & 0x1f;
    let bit9 = (w >> 9) & 1;
    let src_b = (w >> 4) & 0x1f;
    let size = w & 0x0f;

    if !matches!(size, 1 | 2 | 4) {
        return Ok(None);
    }

    if op == 15 {
        if bit9 != 1 {
            return Ok(None);
        }
        return Ok(Some((
            sized_name(size, "read.b", "read.w", "read.l"),
            vec![
                reg_operand(module, dst)?,
                memory_operand(module, src_a, src_b)?,
            ],
        )));
    }

    if matches!(op, 5..=7) {
        let mnemonic = match op {
            5 => sized_name(size, "asr.b", "asr.w", "asr.l"),
            6 => sized_name(size, "lsr.b", "lsr.w", "lsr.l"),
            _ => sized_name(size, "asl.b", "asl.w", "asl.l"),
        };
        let third = if bit9 == 1 {
            Operand::Immediate(Expr::Integer(i128::from(src_b)))
        } else {
            reg_operand(module, src_b)?
        };
        return Ok(Some((
            mnemonic,
            vec![
                reg_operand(module, dst)?,
                reg_operand(module, src_a)?,
                third,
            ],
        )));
    }

    if bit9 != 0 {
        return Ok(None);
    }

    match op {
        0 => Ok(Some((
            sized_name(size, "add.b", "add.w", "add.l"),
            reg3(module, dst, src_a, src_b)?,
        ))),
        2 if dst == 0 => Ok(Some((
            sized_name(size, "cmp.b", "cmp.w", "cmp.l"),
            reg2(module, src_a, src_b)?,
        ))),
        2 => Ok(Some((
            sized_name(size, "sub.b", "sub.w", "sub.l"),
            reg3(module, dst, src_a, src_b)?,
        ))),
        4 if src_b == 0 && size != 1 => Ok(Some((
            if size == 2 { "extw.w" } else { "extw.l" },
            reg2(module, dst, src_a)?,
        ))),
        8 => Ok(Some((
            sized_name(size, "xor.b", "xor.w", "xor.l"),
            reg3(module, dst, src_a, src_b)?,
        ))),
        9 if src_b == 0 => Ok(Some((
            sized_name(size, "move.b", "move.w", "move.l"),
            reg2(module, dst, src_a)?,
        ))),
        9 => Ok(Some((
            sized_name(size, "or.b", "or.w", "or.l"),
            reg3(module, dst, src_a, src_b)?,
        ))),
        10 => Ok(Some((
            sized_name(size, "and.b", "and.w", "and.l"),
            reg3(module, dst, src_a, src_b)?,
        ))),
        11 if src_b == 0 => Ok(Some((
            sized_name(size, "not.b", "not.w", "not.l"),
            reg2(module, dst, src_a)?,
        ))),
        14 if src_b == 0 => Ok(Some((
            sized_name(size, "extb.b", "extb.w", "extb.l"),
            reg2(module, dst, src_a)?,
        ))),
        _ => Ok(None),
    }
}

fn condition_bits(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::ConditionCode(sym) = operand else {
        return Err(Error::Malformed("visium condition code operand"));
    };
    let text = module.resolve(*sym)?;
    CONDITIONS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(text))
        .map(|(_, code)| *code << 27)
        .ok_or(Error::Malformed("visium condition code"))
}

fn condition_name(code: u32) -> Option<&'static str> {
    CONDITIONS
        .iter()
        .find(|(_, value)| *value == code)
        .map(|(name, _)| *name)
}

fn reg_number(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("visium register operand"));
    };
    register_index(module, reg)
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u32> {
    if let Some(index) = register.index {
        return (index <= 31)
            .then_some(u32::from(index))
            .ok_or(Error::ValueOutOfRange("visium register"));
    }
    let name = module.resolve(register.name)?;
    register_name(name).ok_or(Error::Malformed("visium register"))
}

fn register_name(name: &str) -> Option<u32> {
    if name.eq_ignore_ascii_case("fp") {
        return Some(22);
    }
    if name.eq_ignore_ascii_case("sp") {
        return Some(23);
    }
    let body = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    if body.len() > 1 && body.starts_with('0') {
        return None;
    }
    let number = body.parse::<u32>().ok()?;
    (number <= 31).then_some(number)
}

fn reg_operand(module: &mut AsmModule, index: u32) -> Result<Operand> {
    Ok(Operand::Register(make_register(module, index)?))
}

fn make_register(module: &mut AsmModule, index: u32) -> Result<Register> {
    let idx = usize::try_from(index)
        .ok()
        .ok_or(Error::ValueOutOfRange("visium register"))?;
    let name = REGISTER_NAMES
        .get(idx)
        .copied()
        .ok_or(Error::ValueOutOfRange("visium register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::try_from(index).unwrap_or(0)),
    })
}

const REGISTER_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31",
];

fn memory_base_offset(module: &AsmModule, operand: &Operand) -> Result<(u32, u32)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Malformed("visium memory operand"));
    };
    if memory.index.is_some() {
        return Err(Error::Unsupported("visium indexed memory operand"));
    }
    let Some(base) = memory.base else {
        return Err(Error::Malformed("visium memory base"));
    };
    let base_idx = register_index(module, &base)?;
    let offset = match &memory.displacement {
        None => 0,
        Some(expr) => expr_u5(expr, "visium memory offset")?,
    };
    Ok((base_idx, offset))
}

fn memory_operand(module: &mut AsmModule, base: u32, offset: u32) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(make_register(module, base)?);
    memory.displacement = (offset != 0).then_some(Expr::Integer(i128::from(offset)));
    Ok(Operand::Memory(memory))
}

fn expr_u5(expr: &Expr, what: &'static str) -> Result<u32> {
    let val = expr_value(expr, what)?;
    let n = u32::try_from(val).map_err(|_| Error::ValueOutOfRange(what))?;
    if n <= 31 {
        Ok(n)
    } else {
        Err(Error::ValueOutOfRange(what))
    }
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
    use super::{CONDITIONS, DEFS, Form, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};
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
        AsmModule::from_target_spec(TargetSpec::visium())
    }

    fn reg(module: &mut AsmModule, index: u32) -> Operand {
        must(super::reg_operand(module, index))
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn cc(module: &mut AsmModule, name: &str) -> Operand {
        Operand::ConditionCode(must(module.intern(name)))
    }

    fn mem(module: &mut AsmModule, base: u32, offset: u32) -> Operand {
        must(super::memory_operand(module, base, offset))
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
        assert_eq!(b.family(), IsaFamily::Visium);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Visium);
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
                Form::RegRegReg { .. } => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2), reg(&mut m, 3)],
                    vec![reg(&mut m, 31), reg(&mut m, 0), reg(&mut m, 1)],
                ],
                Form::Cmp { .. } | Form::TwoSources(_) => {
                    vec![vec![reg(&mut m, 2), reg(&mut m, 3)]]
                }
                Form::MoveReg { .. } | Form::UnaryReg { .. } => {
                    vec![vec![reg(&mut m, 4), reg(&mut m, 5)]]
                }
                Form::Shift { .. } => vec![
                    vec![reg(&mut m, 1), reg(&mut m, 2), reg(&mut m, 3)],
                    vec![reg(&mut m, 4), reg(&mut m, 5), imm(31)],
                ],
                Form::RegImm16Unsigned(_) => vec![
                    vec![reg(&mut m, 1), imm(0)],
                    vec![reg(&mut m, 31), imm(65_535)],
                ],
                Form::RegImm16Low(_) => vec![
                    vec![reg(&mut m, 1), imm(0)],
                    vec![reg(&mut m, 1), imm(0xffff)],
                ],
                Form::OneSource(_) => vec![vec![reg(&mut m, 7)]],
                Form::Read { .. } => vec![
                    vec![reg(&mut m, 1), mem(&mut m, 2, 0)],
                    vec![reg(&mut m, 1), mem(&mut m, 2, 31)],
                ],
                Form::Write { .. } => vec![
                    vec![mem(&mut m, 2, 0), reg(&mut m, 3)],
                    vec![mem(&mut m, 9, 31), reg(&mut m, 8)],
                ],
                Form::Bra => CONDITIONS
                    .iter()
                    .map(|(name, _)| vec![cc(&mut m, name), reg(&mut m, 6), reg(&mut m, 0)])
                    .collect(),
                Form::Brr => CONDITIONS
                    .iter()
                    .map(|(name, _)| vec![cc(&mut m, name), imm(-32)])
                    .collect(),
            };
            for ops in operand_sets {
                let bytes = encode(&mut m, def.mnemonic, ops);
                let decoded = rt_cache_free(&mut m, &bytes);
                assert_eq!(must(m.resolve(decoded.mnemonic)), def.mnemonic);
            }
        }
    }

    #[test]
    fn exact_encodings_and_named_registers() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Visium));
        let ops = vec![reg(&mut m, 1), reg(&mut m, 2), reg(&mut m, 3)];
        assert_eq!(encode(&mut m, "ADD.L", ops), [0x86, 0x02, 0x04, 0x34]);
        let fp = Operand::Register(Register {
            name: must(m.intern("fp")),
            class: None,
            index: None,
        });
        let sp = Operand::Register(Register {
            name: must(m.intern("sp")),
            class: None,
            index: None,
        });
        assert_eq!(
            encode(&mut m, "move.l", vec![fp, sp]),
            [0x07, 0x37, 0x58, 0x04]
        );
        let r5_named = Operand::Register(Register {
            name: must(m.intern("R5")),
            class: None,
            index: None,
        });
        assert_eq!(
            encode(&mut m, "moviq", vec![r5_named, imm(9)]),
            [0x84, 0xc5, 0x00, 0x09]
        );
        let r1 = reg(&mut m, 1);
        assert_eq!(
            encode(&mut m, "addi", vec![r1.clone(), imm(5)]),
            [0x04, 0x01, 0x00, 0x05]
        );
        assert_eq!(
            encode(&mut m, "movil", vec![r1.clone(), imm(-1)]),
            [0x84, 0x81, 0xff, 0xff]
        );
        assert_eq!(
            encode(&mut m, "movil", vec![r1.clone(), imm(65_536)]),
            [0x84, 0x81, 0x00, 0x00]
        );
        let ops = vec![reg(&mut m, 4), reg(&mut m, 5), imm(31)];
        assert_eq!(encode(&mut m, "asr.l", ops), [0x06, 0xa5, 0x13, 0xf4]);
        let ops = vec![r1.clone(), mem(&mut m, 2, 0)];
        assert_eq!(encode(&mut m, "read.b", ops), [0x07, 0xe2, 0x06, 0x01]);
        let ops = vec![mem(&mut m, 9, 31), reg(&mut m, 8)];
        assert_eq!(encode(&mut m, "write.l", ops), [0x03, 0xe9, 0x7c, 0x84]);
        let ops = vec![cc(&mut m, "cs"), reg(&mut m, 6), reg(&mut m, 0)];
        assert_eq!(encode(&mut m, "bra", ops), [0x17, 0x86, 0x00, 0x04]);
        let ops = vec![cc(&mut m, "cc"), imm(32)];
        assert_eq!(encode(&mut m, "brr", ops), [0xb0, 0x00, 0x00, 0x20]);
        assert_eq!(
            encode(
                &mut m,
                "addi",
                vec![r1, Operand::Expression(Expr::Integer(5))]
            ),
            [0x04, 0x01, 0x00, 0x05]
        );

        // Cached encoding fast path
        let nop_sym = must(m.intern("nop"));
        let mut cached = Instruction::new(0, nop_sym);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0x12, 0x34, 0x56, 0x78],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&m, &cached)),
            [0x12, 0x34, 0x56, 0x78]
        );
    }

    #[test]
    fn raw_preservation_and_fallback_decode() {
        let mut m = module();
        assert_eq!(
            encode(&mut m, "insn32", vec![imm(0x1234_5678)]),
            [0x12, 0x34, 0x56, 0x78]
        );
        for alias in ["insn", ".insn", ".word", ".inst"] {
            assert_eq!(
                encode(&mut m, alias, vec![imm(0x0102_0304)]),
                [0x01, 0x02, 0x03, 0x04]
            );
        }
        assert_eq!(encode(&mut m, "insn8", vec![imm(0xab)]), [0xab]);
        assert_eq!(encode(&mut m, ".byte", vec![imm(0xcd)]), [0xcd]);

        assert!(must(backend().decode_instruction(&mut m, &[])).is_none());

        // Short trailing byte -> insn8
        let short = rt_cache_free(&mut m, &[0x5a]);
        assert_eq!(must(m.resolve(short.mnemonic)), "insn8");

        // Bad parity word -> insn32
        let bad_parity = rt_cache_free(&mut m, &[0x80, 0x00, 0x00, 0x00]);
        assert_eq!(must(m.resolve(bad_parity.mnemonic)), "insn32");

        // Valid-parity words that do not match any defined form -> insn32
        let invalid_words: &[u32] = &[
            0x0000_0001, // class 0 non-zero
            0x1800_0000, // unknown cc = 3
            0x0801_0000, // cc = 1, neither brr nor bra
            0x0200_0000, // class 1 op != 15
            0x03e0_8204, // class 1 bit15=1, bit9=1
            0x03e0_8002, // class 1 bit15=1, bit9=0, size != 4
            0x03e0_8814, // class 1 bit15=1, divs with src_b != 0
            0x03e0_8c14, // class 1 bit15=1, divu with src_b != 0
            0x03e0_a414, // class 1 bit15=1, asrd with src_b != 0
            0x03e0_a814, // class 1 bit15=1, lsrd with src_b != 0
            0x03e0_ac14, // class 1 bit15=1, asld with src_b != 0
            0x03e0_f004, // class 1 bit15=1, unknown subop
            0x03e0_0204, // class 1 bit15=0, bit9=1
            0x03e0_0003, // class 1 bit15=0, invalid size=3
            0x0420_0000, // class 2 unknown op=1
            0x0600_8004, // class 3 bit15=1
            0x0600_0003, // class 3 invalid size=3
            0x07e0_0004, // class 3 op=15 bit9=0
            0x0600_0204, // class 3 op=0 bit9=1
            0x0620_0004, // class 3 unknown op=1
            0x0680_0001, // class 3 extw invalid size=1
            0x0680_0014, // class 3 extw with src_b != 0
            0x0760_0014, // class 3 not with src_b != 0
            0x07c0_0014, // class 3 extb with src_b != 0
        ];
        for &raw in invalid_words {
            let bytes = super::emit_parity(raw);
            let decoded = rt_cache_free(&mut m, &bytes);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn32");
        }
    }

    #[test]
    fn wrong_target_endianness_and_error_paths() {
        let mut wrong_family = AsmModule::new(AsmTarget::new(IsaFamily::Vax));
        let sym = must(wrong_family.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong_family, &Instruction::new(0, sym))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong_family, &[0, 0, 0, 0])
                .is_err()
        );

        let mut little_endian = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Visium,
            Endianness::Little,
            PtrWidth::W32,
        ));
        let sym_le = must(little_endian.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&little_endian, &Instruction::new(0, sym_le))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut little_endian, &[0, 0, 0, 0])
                .is_err()
        );

        let mut m = module();
        let r1 = reg(&mut m, 1);
        let eq = cc(&mut m, "eq");
        let sym_op = Operand::Immediate(Expr::Symbol(must(m.intern("sym"))));

        assert!(try_encode(&mut m, "bogus", vec![]).is_err());
        assert!(try_encode(&mut m, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "add.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "cmp.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "move.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "not.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "asl.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "asl.l", vec![r1.clone(), r1.clone(), eq.clone()]).is_err());
        assert!(try_encode(&mut m, "asl.l", vec![r1.clone(), r1.clone(), imm(32)]).is_err());
        assert!(try_encode(&mut m, "asl.l", vec![r1.clone(), r1.clone(), imm(-1)]).is_err());
        assert!(try_encode(&mut m, "addi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "addi", vec![r1.clone(), imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "movil", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "movil", vec![r1.clone(), imm(2_147_483_648)]).is_err());
        assert!(try_encode(&mut m, "mults", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "divs", vec![]).is_err());
        assert!(try_encode(&mut m, "read.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "read.l", vec![r1.clone(), r1.clone()]).is_err());
        assert!(try_encode(&mut m, "write.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "bra", vec![eq.clone()]).is_err());
        assert!(try_encode(&mut m, "bra", vec![r1.clone(), r1.clone(), r1.clone()]).is_err());
        let bad_cc = cc(&mut m, "pl");
        assert!(try_encode(&mut m, "bra", vec![bad_cc, r1.clone(), r1.clone()]).is_err());
        assert!(try_encode(&mut m, "brr", vec![eq.clone()]).is_err());
        assert!(try_encode(&mut m, "brr", vec![eq, imm(32_768)]).is_err());

        // Raw errors
        assert!(try_encode(&mut m, "insn32", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![imm(-1)]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![sym_op]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());

        // Register & memory errors
        assert!(try_encode(&mut m, "divs", vec![imm(0)]).is_err());
        let bad_idx = Operand::Register(Register {
            name: must(m.intern("r32")),
            class: None,
            index: Some(32),
        });
        assert!(try_encode(&mut m, "divs", vec![bad_idx]).is_err());
        for bad in ["r01", "r32", "x1"] {
            let reg_bad = Operand::Register(Register {
                name: must(m.intern(bad)),
                class: None,
                index: None,
            });
            assert!(try_encode(&mut m, "divs", vec![reg_bad]).is_err());
        }
        assert!(super::make_register(&mut m, 32).is_err());

        let mut bad_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut m,
                "read.l",
                vec![r1.clone(), Operand::Memory(bad_mem.clone())]
            )
            .is_err()
        );
        let r0_reg = must(super::make_register(&mut m, 0));
        bad_mem.base = Some(r0_reg);
        bad_mem.index = Some(r0_reg);
        assert!(try_encode(&mut m, "read.l", vec![r1, Operand::Memory(bad_mem)]).is_err());
    }
}
