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
        source: "Stratum two-team clean-room specification (Zilog Z8000 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Z8001/Z8002 big-endian 16/32-bit instruction set covering word/byte ALU, loads/stores, addressing modes, unary ops, shifts/rotates, and stack operations",
    },
    TableProvenance {
        source: "Stratum first-party Zilog Z8000 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];

const FEATURES: &[&str] = &["base", "raw", "memory", "stack"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 0x8d07,
    mnemonic: "nop",
    operands: &[],
    little: &[],
    big: Some(&[0x8d, 0x07]),
}];

/// Backend family metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Z8k,
    aliases: &["z8k", "z8000", "z8001", "z8002"],
    modes: &["z8k"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zilog Z8000 target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Z8k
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
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("z8k instruction"))?;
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
    if target.family != IsaFamily::Z8k {
        return Err(Error::Unsupported("non-z8k target"));
    }
    if target
        .spec
        .is_some_and(|spec| spec.endian != Endianness::Big)
    {
        return Err(Error::Unsupported("little-endian z8k target"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed(u16),
    WordAlu { reg: u16, imm: u16, mem: u16 },
    WordRegReg(u16),
    ByteRegReg(u16),
    Ld,
    Ldk,
    UnaryReg(u16),
    Extsb,
    IncDec(u16),
    Shift { subcode: u16, left: bool },
    Rotate(u16),
    Push,
    Pop,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    form: Form,
}

macro_rules! zdef {
    ($mnemonic:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    zdef!("nop", Form::Fixed(0x8d07)),
    zdef!(
        "add",
        Form::WordAlu {
            reg: 0x81,
            imm: 0x01,
            mem: 0x41,
        }
    ),
    zdef!(
        "sub",
        Form::WordAlu {
            reg: 0x83,
            imm: 0x03,
            mem: 0x43,
        }
    ),
    zdef!(
        "or",
        Form::WordAlu {
            reg: 0x85,
            imm: 0x05,
            mem: 0x45,
        }
    ),
    zdef!(
        "and",
        Form::WordAlu {
            reg: 0x87,
            imm: 0x07,
            mem: 0x47,
        }
    ),
    zdef!(
        "xor",
        Form::WordAlu {
            reg: 0x89,
            imm: 0x09,
            mem: 0x49,
        }
    ),
    zdef!(
        "cp",
        Form::WordAlu {
            reg: 0x8b,
            imm: 0x0b,
            mem: 0x4b,
        }
    ),
    zdef!("adc", Form::WordRegReg(0xb5)),
    zdef!("sbc", Form::WordRegReg(0xb7)),
    zdef!("addb", Form::ByteRegReg(0x80)),
    zdef!("subb", Form::ByteRegReg(0x82)),
    zdef!("orb", Form::ByteRegReg(0x84)),
    zdef!("andb", Form::ByteRegReg(0x86)),
    zdef!("xorb", Form::ByteRegReg(0x88)),
    zdef!("cpb", Form::ByteRegReg(0x8a)),
    zdef!("ldb", Form::ByteRegReg(0xa0)),
    zdef!("ld", Form::Ld),
    zdef!("ldk", Form::Ldk),
    zdef!("com", Form::UnaryReg(0x0)),
    zdef!("neg", Form::UnaryReg(0x2)),
    zdef!("test", Form::UnaryReg(0x4)),
    zdef!("clr", Form::UnaryReg(0x8)),
    zdef!("extsb", Form::Extsb),
    zdef!("inc", Form::IncDec(0xa9)),
    zdef!("dec", Form::IncDec(0xab)),
    zdef!(
        "sla",
        Form::Shift {
            subcode: 0x9,
            left: true,
        }
    ),
    zdef!(
        "sra",
        Form::Shift {
            subcode: 0x9,
            left: false,
        }
    ),
    zdef!(
        "sll",
        Form::Shift {
            subcode: 0x1,
            left: true,
        }
    ),
    zdef!(
        "srl",
        Form::Shift {
            subcode: 0x1,
            left: false,
        }
    ),
    zdef!("rl", Form::Rotate(0x0)),
    zdef!("rr", Form::Rotate(0x4)),
    zdef!("rlc", Form::Rotate(0x8)),
    zdef!("rrc", Form::Rotate(0xc)),
    zdef!("push", Form::Push),
    zdef!("pop", Form::Pop),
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
            return Err(Error::Malformed("z8k raw word operand count"));
        };
        let value = operand_value(operand, "z8k raw word")?;
        let word = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("z8k raw word"))?;
        return Ok(Some(word.to_be_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("z8k raw byte operand count"));
        };
        let value = operand_value(operand, "z8k raw byte")?;
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("z8k raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

fn emit32(first: u16, second: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4);
    bytes.extend_from_slice(&first.to_be_bytes());
    bytes.extend_from_slice(&second.to_be_bytes());
    bytes
}

#[expect(
    clippy::too_many_lines,
    reason = "single Z8000 form dispatch keeps big-endian 16/32-bit layouts adjacent"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let word = match def.form {
        Form::Fixed(code) => {
            if !operands.is_empty() {
                return Err(Error::Malformed("z8k fixed operand count"));
            }
            code
        }
        Form::WordAlu { reg, imm, mem } => {
            let [dst, src] = operands else {
                return Err(Error::Malformed("z8k alu operand count"));
            };
            let dst = word_reg(module, dst)?;
            return encode_word_src(module, dst, src, reg, imm, mem);
        }
        Form::WordRegReg(op) => {
            let [dst, src] = operands else {
                return Err(Error::Malformed("z8k binary operand count"));
            };
            let dst = word_reg(module, dst)?;
            let src = word_reg(module, src)?;
            (op << 8) | (src << 4) | dst
        }
        Form::ByteRegReg(op) => {
            let [dst, src] = operands else {
                return Err(Error::Malformed("z8k byte binary operand count"));
            };
            let dst = byte_reg(module, dst)?;
            let src = byte_reg(module, src)?;
            (op << 8) | (src << 4) | dst
        }
        Form::Ld => {
            let [dst, src] = operands else {
                return Err(Error::Malformed("z8k ld operand count"));
            };
            if let Operand::Memory(memory) = dst {
                let src = word_reg(module, src)?;
                return encode_store(module, memory, src);
            }
            let dst = word_reg(module, dst)?;
            return encode_word_src(module, dst, src, 0xa1, 0x21, 0x61);
        }
        Form::Ldk => {
            let [dst, imm] = operands else {
                return Err(Error::Malformed("z8k ldk operand count"));
            };
            let dst = word_reg(module, dst)?;
            let val = operand_value(imm, "z8k ldk immediate")?;
            if !(-8..=15).contains(&val) {
                return Err(Error::ValueOutOfRange("z8k ldk immediate"));
            }
            let [b0, ..] = val.to_le_bytes();
            0xbd00 | (dst << 4) | u16::from(b0 & 0x0f)
        }
        Form::UnaryReg(subcode) => {
            let [reg] = operands else {
                return Err(Error::Malformed("z8k unary operand count"));
            };
            0x8d00 | (word_reg(module, reg)? << 4) | subcode
        }
        Form::Extsb => {
            let [reg] = operands else {
                return Err(Error::Malformed("z8k extsb operand count"));
            };
            0xb100 | (word_reg(module, reg)? << 4)
        }
        Form::IncDec(op) => {
            let [reg, count] = operands else {
                return Err(Error::Malformed("z8k inc/dec operand count"));
            };
            let reg = word_reg(module, reg)?;
            let val = operand_value(count, "z8k inc/dec count")?;
            if !(1..=16).contains(&val) {
                return Err(Error::ValueOutOfRange("z8k inc/dec count"));
            }
            let [b0, ..] = (val - 1).to_le_bytes();
            (op << 8) | (reg << 4) | u16::from(b0)
        }
        Form::Shift { subcode, left } => {
            let [reg, count] = operands else {
                return Err(Error::Malformed("z8k shift operand count"));
            };
            let reg = word_reg(module, reg)?;
            let val = operand_value(count, "z8k shift count")?;
            if !(1..=16).contains(&val) {
                return Err(Error::ValueOutOfRange("z8k shift count"));
            }
            let signed = if left { val } else { -val };
            return Ok(emit32(0xb300 | (reg << 4) | subcode, imm16_field(signed)?));
        }
        Form::Rotate(base_subcode) => {
            let [reg, count] = operands else {
                return Err(Error::Malformed("z8k rotate operand count"));
            };
            let reg = word_reg(module, reg)?;
            let val = operand_value(count, "z8k rotate count")?;
            if !(1..=2).contains(&val) {
                return Err(Error::ValueOutOfRange("z8k rotate count"));
            }
            let [b0, ..] = (val - 1).to_le_bytes();
            0xb300 | (reg << 4) | base_subcode | (u16::from(b0) << 1)
        }
        Form::Push => {
            let [mem, src] = operands else {
                return Err(Error::Malformed("z8k push operand count"));
            };
            let base = indirect_base(module, mem)?;
            let src = word_reg(module, src)?;
            0x9300 | (base << 4) | src
        }
        Form::Pop => {
            let [dst, mem] = operands else {
                return Err(Error::Malformed("z8k pop operand count"));
            };
            let dst = word_reg(module, dst)?;
            let base = indirect_base(module, mem)?;
            0x9700 | (base << 4) | dst
        }
    };
    Ok(word.to_be_bytes().to_vec())
}

fn encode_word_src(
    module: &AsmModule,
    dst: u16,
    src: &Operand,
    reg_op: u16,
    imm_op: u16,
    mem_op: u16,
) -> Result<Vec<u8>> {
    match src {
        Operand::Register(reg) => {
            let s = word_reg_inner(module, reg)?;
            Ok(((reg_op << 8) | (s << 4) | dst).to_be_bytes().to_vec())
        }
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            let imm = imm16_field(expr_value(expr, "z8k immediate")?)?;
            Ok(emit32((imm_op << 8) | dst, imm))
        }
        Operand::Memory(memory) => encode_memory_mode(module, memory, dst, imm_op, mem_op),
        _ => Err(Error::Malformed("z8k source operand")),
    }
}

fn encode_store(module: &AsmModule, memory: &MemoryOperand, src: u16) -> Result<Vec<u8>> {
    encode_memory_mode(module, memory, src, 0x2f, 0x6f)
}

fn encode_memory_mode(
    module: &AsmModule,
    memory: &MemoryOperand,
    reg: u16,
    ir_op: u16,
    da_x_op: u16,
) -> Result<Vec<u8>> {
    if memory.index.is_some() {
        return Err(Error::Unsupported("z8k secondary memory index"));
    }
    match (memory.base, &memory.displacement) {
        (Some(base), None) => {
            let b = nonzero_word_reg(module, &base)?;
            Ok(((ir_op << 8) | (b << 4) | reg).to_be_bytes().to_vec())
        }
        (None, Some(disp)) => {
            let addr = imm16_field(expr_value(disp, "z8k direct address")?)?;
            Ok(emit32((da_x_op << 8) | reg, addr))
        }
        (Some(base), Some(disp)) => {
            let b = nonzero_word_reg(module, &base)?;
            let offset = imm16_field(expr_value(disp, "z8k indexed displacement")?)?;
            Ok(emit32((da_x_op << 8) | (b << 4) | reg, offset))
        }
        (None, None) => Err(Error::Malformed("z8k empty memory operand")),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single Z8000 decoder covers every big-endian 16/32-bit opcode cleanly"
)]
fn decode_words(
    module: &mut AsmModule,
    word: u16,
    bytes: &[u8],
) -> Result<Option<(&'static str, Vec<Operand>, usize)>> {
    if word == 0x8d07 {
        return Ok(Some(("nop", Vec::new(), 2)));
    }
    let hi = word >> 8;
    let src = (word >> 4) & 0x0f;
    let dst = word & 0x0f;

    match hi {
        0x01 | 0x03 | 0x05 | 0x07 | 0x09 | 0x0b | 0x21 => {
            let mnemonic = match hi {
                0x01 => "add",
                0x03 => "sub",
                0x05 => "or",
                0x07 => "and",
                0x09 => "xor",
                0x0b => "cp",
                _ => "ld",
            };
            if src == 0 {
                let [_, _, b2, b3, ..] = bytes else {
                    return Ok(None);
                };
                let imm = u16::from_be_bytes([*b2, *b3]);
                return Ok(Some((
                    mnemonic,
                    vec![
                        word_operand(module, dst)?,
                        Operand::Immediate(Expr::Integer(i128::from(imm))),
                    ],
                    4,
                )));
            }
            return Ok(Some((
                mnemonic,
                vec![
                    word_operand(module, dst)?,
                    memory_operand(module, Some(src), None)?,
                ],
                2,
            )));
        }
        0x2f if src != 0 => {
            return Ok(Some((
                "ld",
                vec![
                    memory_operand(module, Some(src), None)?,
                    word_operand(module, dst)?,
                ],
                2,
            )));
        }
        0x41 | 0x43 | 0x45 | 0x47 | 0x49 | 0x4b | 0x61 => {
            let [_, _, b2, b3, ..] = bytes else {
                return Ok(None);
            };
            let addr = u16::from_be_bytes([*b2, *b3]);
            let mnemonic = match hi {
                0x41 => "add",
                0x43 => "sub",
                0x45 => "or",
                0x47 => "and",
                0x49 => "xor",
                0x4b => "cp",
                _ => "ld",
            };
            let base = (src != 0).then_some(src);
            return Ok(Some((
                mnemonic,
                vec![
                    word_operand(module, dst)?,
                    memory_operand(module, base, Some(i128::from(addr)))?,
                ],
                4,
            )));
        }
        0x6f => {
            let [_, _, b2, b3, ..] = bytes else {
                return Ok(None);
            };
            let addr = u16::from_be_bytes([*b2, *b3]);
            let base = (src != 0).then_some(src);
            return Ok(Some((
                "ld",
                vec![
                    memory_operand(module, base, Some(i128::from(addr)))?,
                    word_operand(module, dst)?,
                ],
                4,
            )));
        }
        0x80 | 0x82 | 0x84 | 0x86 | 0x88 | 0x8a | 0xa0 => {
            let mnemonic = match hi {
                0x80 => "addb",
                0x82 => "subb",
                0x84 => "orb",
                0x86 => "andb",
                0x88 => "xorb",
                0x8a => "cpb",
                _ => "ldb",
            };
            return Ok(Some((
                mnemonic,
                vec![byte_operand(module, dst)?, byte_operand(module, src)?],
                2,
            )));
        }
        0x81 | 0x83 | 0x85 | 0x87 | 0x89 | 0x8b | 0xa1 | 0xb5 | 0xb7 => {
            let mnemonic = match hi {
                0x81 => "add",
                0x83 => "sub",
                0x85 => "or",
                0x87 => "and",
                0x89 => "xor",
                0x8b => "cp",
                0xa1 => "ld",
                0xb5 => "adc",
                _ => "sbc",
            };
            return Ok(Some((
                mnemonic,
                vec![word_operand(module, dst)?, word_operand(module, src)?],
                2,
            )));
        }
        0x8d => {
            let mnemonic = match dst {
                0x0 => "com",
                0x2 => "neg",
                0x4 => "test",
                0x8 => "clr",
                _ => return Ok(None),
            };
            return Ok(Some((mnemonic, vec![word_operand(module, src)?], 2)));
        }
        0x93 if src != 0 => {
            return Ok(Some((
                "push",
                vec![
                    memory_operand(module, Some(src), None)?,
                    word_operand(module, dst)?,
                ],
                2,
            )));
        }
        0x97 if src != 0 => {
            return Ok(Some((
                "pop",
                vec![
                    word_operand(module, dst)?,
                    memory_operand(module, Some(src), None)?,
                ],
                2,
            )));
        }
        0xa9 | 0xab => {
            let mnemonic = if hi == 0xa9 { "inc" } else { "dec" };
            return Ok(Some((
                mnemonic,
                vec![
                    word_operand(module, src)?,
                    Operand::Immediate(Expr::Integer(i128::from(dst + 1))),
                ],
                2,
            )));
        }
        0xb1 if dst == 0 => {
            return Ok(Some(("extsb", vec![word_operand(module, src)?], 2)));
        }
        0xb3 => return decode_shift_rotate(module, src, dst, bytes),
        0xbd => {
            return Ok(Some((
                "ldk",
                vec![
                    word_operand(module, src)?,
                    Operand::Immediate(Expr::Integer(i128::from(dst))),
                ],
                2,
            )));
        }
        _ => {}
    }
    Ok(None)
}

fn decode_shift_rotate(
    module: &mut AsmModule,
    reg: u16,
    sub: u16,
    bytes: &[u8],
) -> Result<Option<(&'static str, Vec<Operand>, usize)>> {
    match sub {
        0x0 | 0x2 | 0x4 | 0x6 | 0x8 | 0xa | 0xc | 0xe => {
            let mnemonic = match sub & 0xc {
                0x0 => "rl",
                0x4 => "rr",
                0x8 => "rlc",
                _ => "rrc",
            };
            let count = if (sub & 0x2) != 0 { 2 } else { 1 };
            Ok(Some((
                mnemonic,
                vec![
                    word_operand(module, reg)?,
                    Operand::Immediate(Expr::Integer(count)),
                ],
                2,
            )))
        }
        0x1 | 0x9 => {
            let [_, _, b2, b3, ..] = bytes else {
                return Ok(None);
            };
            let signed = i16::from_be_bytes([*b2, *b3]);
            let (mnemonic, count) = if (1..=16).contains(&signed) {
                (if sub == 0x9 { "sla" } else { "sll" }, i128::from(signed))
            } else if (-16..=-1).contains(&signed) {
                (if sub == 0x9 { "sra" } else { "srl" }, i128::from(-signed))
            } else {
                return Ok(None);
            };
            Ok(Some((
                mnemonic,
                vec![
                    word_operand(module, reg)?,
                    Operand::Immediate(Expr::Integer(count)),
                ],
                4,
            )))
        }
        _ => Ok(None),
    }
}

fn indirect_base(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Malformed("z8k indirect memory operand"));
    };
    if memory.index.is_some() || memory.displacement.is_some() {
        return Err(Error::Unsupported("z8k indirect memory modifier"));
    }
    let Some(base) = memory.base else {
        return Err(Error::Malformed("z8k indirect memory base"));
    };
    nonzero_word_reg(module, &base)
}

fn nonzero_word_reg(module: &AsmModule, register: &Register) -> Result<u16> {
    let index = word_reg_inner(module, register)?;
    if index == 0 {
        return Err(Error::ValueOutOfRange("z8k base register cannot be r0"));
    }
    Ok(index)
}

fn word_reg(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("z8k word register operand"));
    };
    word_reg_inner(module, reg)
}

fn word_reg_inner(module: &AsmModule, register: &Register) -> Result<u16> {
    if let Some(class) = register.class
        && module.resolve(class)?.eq_ignore_ascii_case("byte")
    {
        return Err(Error::Unsupported("z8k byte register in word slot"));
    }
    if let Some(index) = register.index {
        return (index <= 15)
            .then_some(index)
            .ok_or(Error::ValueOutOfRange("z8k word register"));
    }
    let name = module.resolve(register.name)?;
    if name.len() >= 2
        && (name.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("rr"))
            || name.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("rh"))
            || name.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("rl")))
    {
        return Err(Error::Unsupported("z8k non-word register"));
    }
    let body = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Malformed("z8k word register"))?;
    let number = body
        .parse::<u16>()
        .map_err(|_| Error::Malformed("z8k word register"))?;
    (number <= 15)
        .then_some(number)
        .ok_or(Error::ValueOutOfRange("z8k word register"))
}

fn byte_reg(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("z8k byte register operand"));
    };
    if let Some(class) = reg.class
        && module.resolve(class)?.eq_ignore_ascii_case("word")
    {
        return Err(Error::Unsupported("z8k word register in byte slot"));
    }
    if let Some(index) = reg.index {
        return (index <= 15)
            .then_some(index)
            .ok_or(Error::ValueOutOfRange("z8k byte register"));
    }
    let name = module.resolve(reg.name)?;
    let (body, offset) = if let Some(prefix) = name.get(..2)
        && prefix.eq_ignore_ascii_case("rh")
    {
        (name.get(2..).unwrap_or_default(), 0_u16)
    } else if let Some(prefix) = name.get(..2)
        && prefix.eq_ignore_ascii_case("rl")
    {
        (name.get(2..).unwrap_or_default(), 8_u16)
    } else if name.starts_with('r') || name.starts_with('R') {
        return Err(Error::Unsupported("z8k non-byte register"));
    } else {
        return Err(Error::Malformed("z8k byte register"));
    };
    let number = body
        .parse::<u16>()
        .map_err(|_| Error::Malformed("z8k byte register"))?;
    (number <= 7)
        .then_some(number + offset)
        .ok_or(Error::ValueOutOfRange("z8k byte register"))
}

fn word_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    Ok(Operand::Register(make_word_reg(module, index)?))
}

fn byte_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    Ok(Operand::Register(make_byte_reg(module, index)?))
}

fn make_word_reg(module: &mut AsmModule, index: u16) -> Result<Register> {
    let name = WORD_REG_NAMES
        .get(usize::from(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("z8k word register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("word")?),
        index: Some(index),
    })
}

fn make_byte_reg(module: &mut AsmModule, index: u16) -> Result<Register> {
    let name = BYTE_REG_NAMES
        .get(usize::from(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("z8k byte register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("byte")?),
        index: Some(index),
    })
}

const WORD_REG_NAMES: &[&str] = &[
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

const BYTE_REG_NAMES: &[&str] = &[
    "rh0", "rh1", "rh2", "rh3", "rh4", "rh5", "rh6", "rh7", "rl0", "rl1", "rl2", "rl3", "rl4",
    "rl5", "rl6", "rl7",
];

fn memory_operand(
    module: &mut AsmModule,
    base: Option<u16>,
    displacement: Option<i128>,
) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = match base {
        Some(idx) => Some(make_word_reg(module, idx)?),
        None => None,
    };
    memory.displacement = displacement.map(Expr::Integer);
    Ok(Operand::Memory(memory))
}

fn imm16_field(val: i128) -> Result<u16> {
    if !(-32_768..=65_535).contains(&val) {
        return Err(Error::ValueOutOfRange("z8k imm16"));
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
        AsmModule::from_target_spec(TargetSpec::z8k())
    }

    fn wreg(module: &mut AsmModule, index: u16) -> Operand {
        must(super::word_operand(module, index))
    }

    fn breg(module: &mut AsmModule, index: u16) -> Operand {
        must(super::byte_operand(module, index))
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn mem(module: &mut AsmModule, base: Option<u16>, disp: Option<i128>) -> Operand {
        must(super::memory_operand(module, base, disp))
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
        assert_eq!(b.family(), IsaFamily::Z8k);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Z8k);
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
                Form::WordAlu { .. } => vec![
                    vec![wreg(&mut m, 0), wreg(&mut m, 15)],
                    vec![wreg(&mut m, 1), imm(0x1234)],
                    vec![wreg(&mut m, 1), mem(&mut m, Some(2), None)],
                    vec![wreg(&mut m, 1), mem(&mut m, None, Some(0x2000))],
                    vec![wreg(&mut m, 1), mem(&mut m, Some(2), Some(0x12))],
                ],
                Form::WordRegReg(_) => vec![vec![wreg(&mut m, 1), wreg(&mut m, 2)]],
                Form::ByteRegReg(_) => vec![vec![breg(&mut m, 9), breg(&mut m, 2)]],
                Form::Ld => vec![
                    vec![wreg(&mut m, 1), wreg(&mut m, 2)],
                    vec![wreg(&mut m, 1), imm(0x0010)],
                    vec![wreg(&mut m, 1), mem(&mut m, Some(2), None)],
                    vec![wreg(&mut m, 1), mem(&mut m, None, Some(0x1234))],
                    vec![wreg(&mut m, 1), mem(&mut m, Some(2), Some(0x0012))],
                    vec![mem(&mut m, Some(2), None), wreg(&mut m, 1)],
                    vec![mem(&mut m, None, Some(0x1234)), wreg(&mut m, 1)],
                    vec![mem(&mut m, Some(2), Some(0x0012)), wreg(&mut m, 1)],
                ],
                Form::Ldk => vec![
                    vec![wreg(&mut m, 1), imm(0)],
                    vec![wreg(&mut m, 1), imm(15)],
                ],
                Form::UnaryReg(_) | Form::Extsb => vec![vec![wreg(&mut m, 15)]],
                Form::IncDec(_) => vec![
                    vec![wreg(&mut m, 1), imm(1)],
                    vec![wreg(&mut m, 15), imm(16)],
                ],
                Form::Shift { .. } => vec![
                    vec![wreg(&mut m, 4), imm(1)],
                    vec![wreg(&mut m, 4), imm(16)],
                ],
                Form::Rotate(_) => {
                    vec![vec![wreg(&mut m, 1), imm(1)], vec![wreg(&mut m, 1), imm(2)]]
                }
                Form::Push => vec![vec![mem(&mut m, Some(15), None), wreg(&mut m, 1)]],
                Form::Pop => vec![vec![wreg(&mut m, 1), mem(&mut m, Some(15), None)]],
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
            let [b0, b1] = word.to_be_bytes();
            let bytes = [b0, b1, 0x00, 0x04];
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
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Z8k));
        let r0_named = Operand::Register(Register {
            name: must(m.intern("R0")),
            class: None,
            index: None,
        });
        let r15_named = Operand::Register(Register {
            name: must(m.intern("R15")),
            class: None,
            index: None,
        });
        assert_eq!(
            encode(&mut m, "ADD", vec![r0_named, r15_named]),
            [0x81, 0xf0]
        );
        let r1 = wreg(&mut m, 1);
        let r4 = wreg(&mut m, 4);
        let r14 = wreg(&mut m, 14);
        let r15 = wreg(&mut m, 15);
        assert_eq!(encode(&mut m, "sub", vec![r15.clone(), r14]), [0x83, 0xef]);
        assert_eq!(encode(&mut m, "clr", vec![r15.clone()]), [0x8d, 0xf8]);
        assert_eq!(
            encode(&mut m, "inc", vec![r1.clone(), imm(2)]),
            [0xa9, 0x11]
        );
        assert_eq!(encode(&mut m, "dec", vec![r15, imm(16)]), [0xab, 0xff]);
        assert_eq!(
            encode(&mut m, "ld", vec![r1.clone(), imm(0x10)]),
            [0x21, 0x01, 0x00, 0x10]
        );
        assert_eq!(
            encode(&mut m, "ld", vec![r1.clone(), imm(-1)]),
            [0x21, 0x01, 0xff, 0xff]
        );
        assert_eq!(
            encode(&mut m, "cp", vec![r1.clone(), imm(-32_768)]),
            [0x0b, 0x01, 0x80, 0x00]
        );
        let byte_lo = Operand::Register(Register {
            name: must(m.intern("RL1")),
            class: None,
            index: None,
        });
        let byte_hi = Operand::Register(Register {
            name: must(m.intern("RH2")),
            class: None,
            index: None,
        });
        assert_eq!(encode(&mut m, "ldb", vec![byte_lo, byte_hi]), [0xa0, 0x29]);
        let direct_mem = mem(&mut m, None, Some(0x1234));
        assert_eq!(
            encode(&mut m, "ld", vec![r1.clone(), direct_mem]),
            [0x61, 0x01, 0x12, 0x34]
        );
        let indexed_mem = mem(&mut m, Some(2), Some(0x12));
        assert_eq!(
            encode(&mut m, "add", vec![r1.clone(), indexed_mem]),
            [0x41, 0x21, 0x00, 0x12]
        );
        assert_eq!(
            encode(&mut m, "srl", vec![r4, imm(4)]),
            [0xb3, 0x41, 0xff, 0xfc]
        );
        assert_eq!(
            encode(&mut m, "rrc", vec![r1.clone(), imm(2)]),
            [0xb3, 0x1e]
        );
        assert_eq!(
            encode(&mut m, "ldk", vec![r1.clone(), imm(-1)]),
            [0xbd, 0x1f]
        );
        assert_eq!(
            encode(
                &mut m,
                "ld",
                vec![r1, Operand::Expression(Expr::Integer(0x10))]
            ),
            [0x21, 0x01, 0x00, 0x10]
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
    fn raw_preservation_truncated_and_error_paths() {
        let mut wrong_family = AsmModule::new(AsmTarget::new(IsaFamily::Vax));
        let sym = must(wrong_family.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong_family, &Instruction::new(0, sym))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong_family, &[0x8d, 0x07])
                .is_err()
        );

        let mut little_endian = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Z8k,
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
                .decode_instruction(&mut little_endian, &[0x8d, 0x07])
                .is_err()
        );

        let mut m = module();
        assert!(must(backend().decode_instruction(&mut m, &[])).is_none());
        let short = rt_cache_free(&mut m, &[0x5a]);
        assert_eq!(must(m.resolve(short.mnemonic)), "insn8");

        for alias in ["insn16", "insn", ".insn", ".word", ".short", ".inst"] {
            assert_eq!(encode(&mut m, alias, vec![imm(0x1234)]), [0x12, 0x34]);
        }
        for alias in ["insn8", ".byte"] {
            assert_eq!(encode(&mut m, alias, vec![imm(0xfe)]), [0xfe]);
        }

        // Truncated 32-bit and out-of-range shift counts fall back to insn16
        let fallback_cases: &[&[u8]] = &[
            &[0x01, 0x01],             // truncated add imm
            &[0x41, 0x01],             // truncated add direct
            &[0x6f, 0x01],             // truncated ld store direct
            &[0xb3, 0x11],             // truncated shift
            &[0xb3, 0x11, 0x00, 0x00], // shift count 0
            &[0xb3, 0x19, 0x00, 0x20], // shift count 32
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
        let r1 = wreg(&mut m, 1);
        let rh0 = breg(&mut m, 0);
        let sym_op = Operand::Immediate(Expr::Symbol(must(m.intern("sym"))));
        let cc_op = Operand::ConditionCode(must(m.intern("eq")));

        assert!(try_encode(&mut m, "bogus", vec![]).is_err());
        assert!(try_encode(&mut m, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r1.clone(), cc_op]).is_err());
        assert!(try_encode(&mut m, "adc", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "addb", vec![rh0.clone()]).is_err());
        assert!(try_encode(&mut m, "ld", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "ld", vec![r1.clone(), imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "ldk", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "ldk", vec![r1.clone(), imm(16)]).is_err());
        assert!(try_encode(&mut m, "clr", vec![]).is_err());
        assert!(try_encode(&mut m, "extsb", vec![]).is_err());
        assert!(try_encode(&mut m, "inc", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "inc", vec![r1.clone(), imm(0)]).is_err());
        assert!(try_encode(&mut m, "sla", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "sla", vec![r1.clone(), imm(17)]).is_err());
        assert!(try_encode(&mut m, "rl", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "rl", vec![r1.clone(), imm(3)]).is_err());
        assert!(try_encode(&mut m, "push", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "push", vec![r1.clone(), r1.clone()]).is_err());
        assert!(try_encode(&mut m, "pop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "pop", vec![r1.clone(), r1.clone()]).is_err());

        // Raw errors
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![sym_op]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());

        // Register validation errors
        assert!(try_encode(&mut m, "clr", vec![imm(0)]).is_err());
        assert!(try_encode(&mut m, "clr", vec![rh0.clone()]).is_err());
        assert!(try_encode(&mut m, "ldb", vec![imm(0), rh0.clone()]).is_err());
        assert!(try_encode(&mut m, "ldb", vec![r1.clone(), rh0.clone()]).is_err());

        let invalid_word_reg = Operand::Register(Register {
            name: must(m.intern("r16")),
            class: None,
            index: Some(16),
        });
        assert!(try_encode(&mut m, "clr", vec![invalid_word_reg]).is_err());
        for bad in ["r", "rr2", "rh0", "rl0", "x1", "rz", "r16"] {
            let reg_bad = Operand::Register(Register {
                name: must(m.intern(bad)),
                class: None,
                index: None,
            });
            assert!(try_encode(&mut m, "clr", vec![reg_bad]).is_err());
        }

        let invalid_byte_reg = Operand::Register(Register {
            name: must(m.intern("rl8")),
            class: None,
            index: Some(16),
        });
        assert!(try_encode(&mut m, "ldb", vec![invalid_byte_reg, rh0.clone()]).is_err());
        for bad in ["x", "r1", "R1", "nope", "rhz", "rh8", "rl8"] {
            let reg_bad = Operand::Register(Register {
                name: must(m.intern(bad)),
                class: None,
                index: None,
            });
            assert!(try_encode(&mut m, "ldb", vec![reg_bad, rh0.clone()]).is_err());
        }

        assert!(super::make_word_reg(&mut m, 16).is_err());
        assert!(super::make_byte_reg(&mut m, 16).is_err());

        // Memory validation errors
        let empty_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut m,
                "ld",
                vec![r1.clone(), Operand::Memory(empty_mem.clone())]
            )
            .is_err()
        );
        assert!(try_encode(&mut m, "push", vec![Operand::Memory(empty_mem), r1.clone()]).is_err());
        let zero_base = mem(&mut m, Some(0), None);
        assert!(try_encode(&mut m, "ld", vec![r1.clone(), zero_base]).is_err());
        let displaced_base = mem(&mut m, Some(1), Some(4));
        assert!(try_encode(&mut m, "push", vec![displaced_base, r1.clone()]).is_err());
        let mut indexed_mem = MemoryOperand::new();
        let r1_reg = must(super::make_word_reg(&mut m, 1));
        indexed_mem.base = Some(r1_reg);
        indexed_mem.index = Some(r1_reg);
        assert!(
            try_encode(
                &mut m,
                "push",
                vec![Operand::Memory(indexed_mem.clone()), r1.clone()]
            )
            .is_err()
        );
        assert!(try_encode(&mut m, "ld", vec![r1, Operand::Memory(indexed_mem)]).is_err());
    }
}
