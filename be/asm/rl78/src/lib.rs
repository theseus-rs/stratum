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

const FIXED_FORMS: usize = FIXED_DEFS.len();
const MOV_FORMS: usize = 7;
const MOVW_FORMS: usize = 5;
const ALU_FORMS: usize = ALU_DEFS.len() * 3;
const INC_DEC_FORMS: usize = 4;
const ONE_CLR_FORMS: usize = 4;
const SHIFT_ROTATE_FORMS: usize = 5;
const STACK_FORMS: usize = 2;
const RAW_FORMS: usize = 3;
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of declared Renesas RL78 instruction forms (structured plus raw preservation).
pub const INSTRUCTION_FORMS: usize = FIXED_FORMS
    + MOV_FORMS
    + MOVW_FORMS
    + ALU_FORMS
    + INC_DEC_FORMS
    + ONE_CLR_FORMS
    + SHIFT_ROTATE_FORMS
    + STACK_FORMS
    + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Renesas RL78 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Little-endian variable-length 1- to 3-byte RL78 core instructions: fixed control, mov/movw, accumulator ALU, inc/dec, oneb/clrb, shifts/rotates, and push/pop",
    },
    TableProvenance {
        source: "Stratum first-party Renesas RL78 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression", "memory"];
const FEATURES: &[&str] = &["base", "alu", "memory", "shift", "stack", "control", "raw"];

/// Compatibility smoke table of canonical Renesas RL78 instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x00,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xd7,
        mnemonic: "ret",
        operands: &[],
        little: &[0xd7],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x61ed,
        mnemonic: "halt",
        operands: &[],
        little: &[0x61, 0xed],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x61fc,
        mnemonic: "reti",
        operands: &[],
        little: &[0x61, 0xfc],
        big: None,
    },
];

/// Backend family metadata for Renesas RL78.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Rl78,
    aliases: &["rl78", "rl78-elf", "rl78-unknown-elf"],
    modes: &["rl78"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Renesas RL78 target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Rl78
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

/// Returns the Renesas RL78 target backend instance.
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
        encode_structured(module, mnemonic, &instruction.operands)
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
        let Some(&first) = bytes.first() else {
            return Ok(None);
        };
        if let Some((mnemonic_name, operands, len)) = decode_structured(module, first, bytes)? {
            let mnemonic = module.intern(mnemonic_name)?;
            let mut instruction = Instruction::new(u32::from(first), mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..len).unwrap_or(&[first]).to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, len)));
        }
        raw_byte(module, first)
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
enum Reg8 {
    X,
    A,
    C,
    B,
    E,
    D,
    L,
    H,
}

impl Reg8 {
    const fn code(self) -> u8 {
        match self {
            Self::X => 0,
            Self::A => 1,
            Self::C => 2,
            Self::B => 3,
            Self::E => 4,
            Self::D => 5,
            Self::L => 6,
            Self::H => 7,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::X),
            1 => Some(Self::A),
            2 => Some(Self::C),
            3 => Some(Self::B),
            4 => Some(Self::E),
            5 => Some(Self::D),
            6 => Some(Self::L),
            7 => Some(Self::H),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::X => "x",
            Self::A => "a",
            Self::C => "c",
            Self::B => "b",
            Self::E => "e",
            Self::D => "d",
            Self::L => "l",
            Self::H => "h",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reg16 {
    Ax,
    Bc,
    De,
    Hl,
}

impl Reg16 {
    const fn index(self) -> u16 {
        match self {
            Self::Ax => 0,
            Self::Bc => 1,
            Self::De => 2,
            Self::Hl => 3,
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::Ax => 1,
            Self::Bc => 3,
            Self::De => 5,
            Self::Hl => 7,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Ax),
            3 => Some(Self::Bc),
            5 => Some(Self::De),
            7 => Some(Self::Hl),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Ax => "ax",
            Self::Bc => "bc",
            Self::De => "de",
            Self::Hl => "hl",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FixedDef {
    mnemonic: &'static str,
    bytes: &'static [u8],
}

const FIXED_DEFS: &[FixedDef] = &[
    FixedDef {
        mnemonic: "nop",
        bytes: &[0x00],
    },
    FixedDef {
        mnemonic: "ret",
        bytes: &[0xd7],
    },
    FixedDef {
        mnemonic: "brk",
        bytes: &[0x61, 0xcc],
    },
    FixedDef {
        mnemonic: "halt",
        bytes: &[0x61, 0xed],
    },
    FixedDef {
        mnemonic: "reti",
        bytes: &[0x61, 0xfc],
    },
    FixedDef {
        mnemonic: "stop",
        bytes: &[0x61, 0xfd],
    },
    FixedDef {
        mnemonic: "ei",
        bytes: &[0x71, 0x7a, 0xfa],
    },
    FixedDef {
        mnemonic: "di",
        bytes: &[0x71, 0x7b, 0xfa],
    },
];

#[derive(Debug, Clone, Copy)]
struct AluDef {
    mnemonic: &'static str,
    imm_op: u8,
    reg_base: u8,
    direct_op: u8,
}

const ALU_DEFS: &[AluDef] = &[
    AluDef {
        mnemonic: "add",
        imm_op: 0x0c,
        reg_base: 0x08,
        direct_op: 0x0f,
    },
    AluDef {
        mnemonic: "addc",
        imm_op: 0x1c,
        reg_base: 0x18,
        direct_op: 0x1f,
    },
    AluDef {
        mnemonic: "sub",
        imm_op: 0x2c,
        reg_base: 0x28,
        direct_op: 0x2f,
    },
    AluDef {
        mnemonic: "subc",
        imm_op: 0x3c,
        reg_base: 0x38,
        direct_op: 0x3f,
    },
    AluDef {
        mnemonic: "cmp",
        imm_op: 0x4c,
        reg_base: 0x48,
        direct_op: 0x4f,
    },
    AluDef {
        mnemonic: "and",
        imm_op: 0x5c,
        reg_base: 0x58,
        direct_op: 0x5f,
    },
    AluDef {
        mnemonic: "or",
        imm_op: 0x6c,
        reg_base: 0x68,
        direct_op: 0x6f,
    },
    AluDef {
        mnemonic: "xor",
        imm_op: 0x7c,
        reg_base: 0x78,
        direct_op: 0x7f,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemKind {
    Direct(u16),
    IndirectDe,
    IndirectHl,
}

fn ensure_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Rl78 {
        Ok(())
    } else {
        Err(Error::Unsupported("rl78 target family"))
    }
}

fn try_encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if matches!(mnemonic, "insn" | "insn8" | ".insn" | ".byte") {
        let [op] = operands else {
            return Err(Error::Malformed("rl78 raw byte operand count"));
        };
        return Ok(Some(vec![operand_u8(op, "rl78 raw byte")?]));
    }
    if matches!(mnemonic, "insn16" | ".short" | ".word") {
        let [op] = operands else {
            return Err(Error::Malformed("rl78 raw word operand count"));
        };
        return Ok(Some(
            operand_u16(op, "rl78 raw word")?.to_le_bytes().to_vec(),
        ));
    }
    if matches!(mnemonic, "insn32" | ".inst") {
        let [op] = operands else {
            return Err(Error::Malformed("rl78 raw doubleword operand count"));
        };
        return Ok(Some(
            operand_u32(op, "rl78 raw doubleword")?
                .to_le_bytes()
                .to_vec(),
        ));
    }
    Ok(None)
}

fn encode_structured(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if let Some(fixed) = FIXED_DEFS
        .iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
    {
        if !operands.is_empty() {
            return Err(Error::Malformed("rl78 operand count"));
        }
        return Ok(fixed.bytes.to_vec());
    }
    if let Some(alu) = ALU_DEFS
        .iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
    {
        return encode_alu(module, alu, operands);
    }
    let lower = mnemonic.to_ascii_lowercase();
    match lower.as_str() {
        "mov" => encode_mov(module, operands),
        "movw" => encode_movw(module, operands),
        "inc" => encode_inc_dec(module, operands, 0x80, 0xa0),
        "dec" => encode_inc_dec(module, operands, 0x90, 0xb0),
        "oneb" => encode_one_clr(module, operands, 0xe0, 0xe5),
        "clrb" => encode_one_clr(module, operands, 0xf0, 0xf5),
        "shl" => encode_shift(module, operands, 0x09),
        "shr" => encode_shift(module, operands, 0x0a),
        "sar" => encode_shift(module, operands, 0x0b),
        "rol" => encode_rotate(module, operands, 0xeb),
        "ror" => encode_rotate(module, operands, 0xdb),
        "push" => encode_push_pop(module, operands, 0xc0),
        "pop" => encode_push_pop(module, operands, 0xbf),
        _ => Err(Error::Unsupported("rl78 instruction")),
    }
}

fn encode_mov(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [dst, src] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    if let Operand::Register(dst_reg) = dst {
        let dst8 = parse_reg8(module, dst_reg)?;
        match src {
            Operand::Immediate(_) | Operand::Expression(_) => {
                return Ok(vec![0x50 + dst8.code(), operand_u8(src, "rl78 imm8")?]);
            }
            Operand::Memory(mem) if dst8 == Reg8::A => {
                return Ok(match parse_mem(module, mem)? {
                    MemKind::Direct(addr) => direct_bytes(0x8f, addr),
                    MemKind::IndirectDe => vec![0x89],
                    MemKind::IndirectHl => vec![0x8b],
                });
            }
            Operand::Register(src_reg) => {
                let src8 = parse_reg8(module, src_reg)?;
                if dst8 == Reg8::A && src8 != Reg8::A {
                    return Ok(vec![0x60 + src8.code()]);
                }
                if src8 == Reg8::A && dst8 != Reg8::A {
                    return Ok(vec![0x70 + dst8.code()]);
                }
            }
            _ => {}
        }
        return Err(Error::Unsupported("rl78 mov form"));
    }
    if let Operand::Memory(mem) = dst
        && let Operand::Register(src_reg) = src
        && parse_reg8(module, src_reg)? == Reg8::A
    {
        return Ok(match parse_mem(module, mem)? {
            MemKind::Direct(addr) => direct_bytes(0x9f, addr),
            MemKind::IndirectDe => vec![0x99],
            MemKind::IndirectHl => vec![0x9b],
        });
    }
    Err(Error::Unsupported("rl78 mov form"))
}

fn encode_movw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [dst, src] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    if let Operand::Register(dst_reg) = dst {
        let dst16 = parse_reg16(module, dst_reg)?;
        match src {
            Operand::Immediate(_) | Operand::Expression(_) => {
                return Ok(direct_bytes(
                    0x2f + dst16.code(),
                    operand_u16(src, "rl78 imm16")?,
                ));
            }
            Operand::Memory(mem) if dst16 == Reg16::Ax => {
                let MemKind::Direct(addr) = parse_mem(module, mem)? else {
                    return Err(Error::Unsupported("rl78 movw memory form"));
                };
                return Ok(direct_bytes(0xaf, addr));
            }
            Operand::Register(src_reg) => {
                let src16 = parse_reg16(module, src_reg)?;
                if dst16 == Reg16::Ax && src16 != Reg16::Ax {
                    return Ok(vec![0x10 + src16.code()]);
                }
                if src16 == Reg16::Ax && dst16 != Reg16::Ax {
                    return Ok(vec![0x0f + dst16.code()]);
                }
            }
            _ => {}
        }
        return Err(Error::Unsupported("rl78 movw form"));
    }
    if let Operand::Memory(mem) = dst
        && let Operand::Register(src_reg) = src
        && parse_reg16(module, src_reg)? == Reg16::Ax
    {
        let MemKind::Direct(addr) = parse_mem(module, mem)? else {
            return Err(Error::Unsupported("rl78 movw memory form"));
        };
        return Ok(direct_bytes(0xbf, addr));
    }
    Err(Error::Unsupported("rl78 movw form"))
}

fn encode_alu(module: &AsmModule, alu: &AluDef, operands: &[Operand]) -> Result<Vec<u8>> {
    let [dst, src] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    require_reg_a(module, dst)?;
    match src {
        Operand::Immediate(_) | Operand::Expression(_) => {
            Ok(vec![alu.imm_op, operand_u8(src, "rl78 alu imm8")?])
        }
        Operand::Register(reg) => Ok(vec![0x61, alu.reg_base + parse_reg8(module, reg)?.code()]),
        Operand::Memory(mem) => {
            let MemKind::Direct(addr) = parse_mem(module, mem)? else {
                return Err(Error::Unsupported("rl78 alu memory form"));
            };
            Ok(direct_bytes(alu.direct_op, addr))
        }
        _ => Err(Error::Unsupported("rl78 alu operand")),
    }
}

fn encode_inc_dec(
    module: &AsmModule,
    operands: &[Operand],
    reg_base: u8,
    direct_op: u8,
) -> Result<Vec<u8>> {
    let [op] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    match op {
        Operand::Register(reg) => Ok(vec![reg_base + parse_reg8(module, reg)?.code()]),
        Operand::Memory(mem) => {
            let MemKind::Direct(addr) = parse_mem(module, mem)? else {
                return Err(Error::Unsupported("rl78 inc/dec memory form"));
            };
            Ok(direct_bytes(direct_op, addr))
        }
        _ => Err(Error::Unsupported("rl78 inc/dec operand")),
    }
}

fn encode_one_clr(
    module: &AsmModule,
    operands: &[Operand],
    reg_base: u8,
    direct_op: u8,
) -> Result<Vec<u8>> {
    let [op] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    match op {
        Operand::Register(reg) => {
            let r8 = parse_reg8(module, reg)?;
            if matches!(r8, Reg8::X | Reg8::A) {
                Ok(vec![reg_base + r8.code()])
            } else {
                Err(Error::Unsupported("rl78 oneb/clrb register"))
            }
        }
        Operand::Memory(mem) => {
            let MemKind::Direct(addr) = parse_mem(module, mem)? else {
                return Err(Error::Unsupported("rl78 oneb/clrb memory form"));
            };
            Ok(direct_bytes(direct_op, addr))
        }
        _ => Err(Error::Unsupported("rl78 oneb/clrb operand")),
    }
}

fn encode_shift(module: &AsmModule, operands: &[Operand], kind: u8) -> Result<Vec<u8>> {
    let [dst, count_op] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    require_reg_a(module, dst)?;
    let count = operand_u8(count_op, "rl78 shift count")?;
    if (1..=15).contains(&count) {
        Ok(vec![0x31, (count << 4) | kind])
    } else {
        Err(Error::ValueOutOfRange("rl78 shift count"))
    }
}

fn encode_rotate(module: &AsmModule, operands: &[Operand], subop: u8) -> Result<Vec<u8>> {
    let [dst, count_op] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    require_reg_a(module, dst)?;
    if operand_u8(count_op, "rl78 rotate count")? == 1 {
        Ok(vec![0x61, subop])
    } else {
        Err(Error::ValueOutOfRange("rl78 rotate count"))
    }
}

fn encode_push_pop(module: &AsmModule, operands: &[Operand], base: u8) -> Result<Vec<u8>> {
    let [op] = operands else {
        return Err(Error::Malformed("rl78 operand count"));
    };
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("rl78 register-pair operand"));
    };
    Ok(vec![base + parse_reg16(module, reg)?.code()])
}

#[expect(
    clippy::too_many_lines,
    reason = "single RL78 first-byte opcode table dispatch keeps decode rules exhaustive"
)]
fn decode_structured(
    module: &mut AsmModule,
    first: u8,
    bytes: &[u8],
) -> Result<Option<(&'static str, Vec<Operand>, usize)>> {
    if first == 0x61 {
        return decode_prefix_61(module, bytes);
    }
    if first == 0x71 {
        if bytes.starts_with(&[0x71, 0x7a, 0xfa]) {
            return Ok(Some(("ei", Vec::new(), 3)));
        }
        if bytes.starts_with(&[0x71, 0x7b, 0xfa]) {
            return Ok(Some(("di", Vec::new(), 3)));
        }
        return Ok(None);
    }
    if first == 0x31 {
        let Some(&second) = bytes.get(1) else {
            return Ok(None);
        };
        let count = second >> 4;
        if count == 0 {
            return Ok(None);
        }
        let mnemonic = match second & 0x0f {
            0x09 => "shl",
            0x0a => "shr",
            0x0b => "sar",
            _ => return Ok(None),
        };
        return Ok(Some((
            mnemonic,
            vec![
                reg8_operand(module, Reg8::A)?,
                imm_operand(i128::from(count)),
            ],
            2,
        )));
    }
    if let Some(alu) = ALU_DEFS.iter().find(|def| def.imm_op == first) {
        let Some(&imm) = bytes.get(1) else {
            return Ok(None);
        };
        return Ok(Some((
            alu.mnemonic,
            vec![reg8_operand(module, Reg8::A)?, imm_operand(i128::from(imm))],
            2,
        )));
    }
    if let Some(alu) = ALU_DEFS.iter().find(|def| def.direct_op == first) {
        let Some(addr) = read_tail_u16(bytes) else {
            return Ok(None);
        };
        return Ok(Some((
            alu.mnemonic,
            vec![reg8_operand(module, Reg8::A)?, direct_mem_operand(addr)],
            3,
        )));
    }
    match first {
        0x00 => Ok(Some(("nop", Vec::new(), 1))),
        0xd7 => Ok(Some(("ret", Vec::new(), 1))),
        0x12 | 0x14 | 0x16 => {
            let rp = Reg16::from_code(first - 0x0f).ok_or(Error::Malformed("rl78 rp"))?;
            Ok(Some((
                "movw",
                vec![
                    reg16_operand(module, rp)?,
                    reg16_operand(module, Reg16::Ax)?,
                ],
                1,
            )))
        }
        0x13 | 0x15 | 0x17 => {
            let rp = Reg16::from_code(first - 0x10).ok_or(Error::Malformed("rl78 rp"))?;
            Ok(Some((
                "movw",
                vec![
                    reg16_operand(module, Reg16::Ax)?,
                    reg16_operand(module, rp)?,
                ],
                1,
            )))
        }
        0x30 | 0x32 | 0x34 | 0x36 => {
            let Some(imm) = read_tail_u16(bytes) else {
                return Ok(None);
            };
            let rp = Reg16::from_code(first - 0x2f).ok_or(Error::Malformed("rl78 rp"))?;
            Ok(Some((
                "movw",
                vec![reg16_operand(module, rp)?, imm_operand(i128::from(imm))],
                3,
            )))
        }
        0x50..=0x57 => {
            let Some(&imm) = bytes.get(1) else {
                return Ok(None);
            };
            let r8 = Reg8::from_code(first - 0x50).ok_or(Error::Malformed("rl78 reg8"))?;
            Ok(Some((
                "mov",
                vec![reg8_operand(module, r8)?, imm_operand(i128::from(imm))],
                2,
            )))
        }
        0x60 | 0x62..=0x67 => {
            let r8 = Reg8::from_code(first - 0x60).ok_or(Error::Malformed("rl78 reg8"))?;
            Ok(Some((
                "mov",
                vec![reg8_operand(module, Reg8::A)?, reg8_operand(module, r8)?],
                1,
            )))
        }
        0x70 | 0x72..=0x77 => {
            let r8 = Reg8::from_code(first - 0x70).ok_or(Error::Malformed("rl78 reg8"))?;
            Ok(Some((
                "mov",
                vec![reg8_operand(module, r8)?, reg8_operand(module, Reg8::A)?],
                1,
            )))
        }
        0x80..=0x87 => {
            let r8 = Reg8::from_code(first - 0x80).ok_or(Error::Malformed("rl78 reg8"))?;
            Ok(Some(("inc", vec![reg8_operand(module, r8)?], 1)))
        }
        0x89 => Ok(Some((
            "mov",
            vec![
                reg8_operand(module, Reg8::A)?,
                indirect_mem_operand(module, Reg16::De)?,
            ],
            1,
        ))),
        0x8b => Ok(Some((
            "mov",
            vec![
                reg8_operand(module, Reg8::A)?,
                indirect_mem_operand(module, Reg16::Hl)?,
            ],
            1,
        ))),
        0x8f => {
            let Some(addr) = read_tail_u16(bytes) else {
                return Ok(None);
            };
            Ok(Some((
                "mov",
                vec![reg8_operand(module, Reg8::A)?, direct_mem_operand(addr)],
                3,
            )))
        }
        0x90..=0x97 => {
            let r8 = Reg8::from_code(first - 0x90).ok_or(Error::Malformed("rl78 reg8"))?;
            Ok(Some(("dec", vec![reg8_operand(module, r8)?], 1)))
        }
        0x99 => Ok(Some((
            "mov",
            vec![
                indirect_mem_operand(module, Reg16::De)?,
                reg8_operand(module, Reg8::A)?,
            ],
            1,
        ))),
        0x9b => Ok(Some((
            "mov",
            vec![
                indirect_mem_operand(module, Reg16::Hl)?,
                reg8_operand(module, Reg8::A)?,
            ],
            1,
        ))),
        0x9f => {
            let Some(addr) = read_tail_u16(bytes) else {
                return Ok(None);
            };
            Ok(Some((
                "mov",
                vec![direct_mem_operand(addr), reg8_operand(module, Reg8::A)?],
                3,
            )))
        }
        0xa0 => Ok(read_tail_u16(bytes).map(|addr| ("inc", vec![direct_mem_operand(addr)], 3))),
        0xaf => {
            let Some(addr) = read_tail_u16(bytes) else {
                return Ok(None);
            };
            Ok(Some((
                "movw",
                vec![reg16_operand(module, Reg16::Ax)?, direct_mem_operand(addr)],
                3,
            )))
        }
        0xb0 => Ok(read_tail_u16(bytes).map(|addr| ("dec", vec![direct_mem_operand(addr)], 3))),
        0xbf => {
            let Some(addr) = read_tail_u16(bytes) else {
                return Ok(None);
            };
            Ok(Some((
                "movw",
                vec![direct_mem_operand(addr), reg16_operand(module, Reg16::Ax)?],
                3,
            )))
        }
        0xc0 | 0xc2 | 0xc4 | 0xc6 => {
            let rp = Reg16::from_code(first - 0xbf).ok_or(Error::Malformed("rl78 rp"))?;
            Ok(Some(("pop", vec![reg16_operand(module, rp)?], 1)))
        }
        0xc1 | 0xc3 | 0xc5 | 0xc7 => {
            let rp = Reg16::from_code(first - 0xc0).ok_or(Error::Malformed("rl78 rp"))?;
            Ok(Some(("push", vec![reg16_operand(module, rp)?], 1)))
        }
        0xe0 => Ok(Some(("oneb", vec![reg8_operand(module, Reg8::X)?], 1))),
        0xe1 => Ok(Some(("oneb", vec![reg8_operand(module, Reg8::A)?], 1))),
        0xe5 => Ok(read_tail_u16(bytes).map(|addr| ("oneb", vec![direct_mem_operand(addr)], 3))),
        0xf0 => Ok(Some(("clrb", vec![reg8_operand(module, Reg8::X)?], 1))),
        0xf1 => Ok(Some(("clrb", vec![reg8_operand(module, Reg8::A)?], 1))),
        0xf5 => Ok(read_tail_u16(bytes).map(|addr| ("clrb", vec![direct_mem_operand(addr)], 3))),
        _ => Ok(None),
    }
}

fn decode_prefix_61(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(&'static str, Vec<Operand>, usize)>> {
    let Some(&second) = bytes.get(1) else {
        return Ok(None);
    };
    match second {
        0xcc => return Ok(Some(("brk", Vec::new(), 2))),
        0xed => return Ok(Some(("halt", Vec::new(), 2))),
        0xfc => return Ok(Some(("reti", Vec::new(), 2))),
        0xfd => return Ok(Some(("stop", Vec::new(), 2))),
        0xdb => {
            return Ok(Some((
                "ror",
                vec![reg8_operand(module, Reg8::A)?, imm_operand(1)],
                2,
            )));
        }
        0xeb => {
            return Ok(Some((
                "rol",
                vec![reg8_operand(module, Reg8::A)?, imm_operand(1)],
                2,
            )));
        }
        _ => {}
    }
    if let Some(alu) = ALU_DEFS
        .iter()
        .find(|def| second >= def.reg_base && second < def.reg_base + 8)
    {
        let r8 = Reg8::from_code(second - alu.reg_base).ok_or(Error::Malformed("rl78 reg8"))?;
        return Ok(Some((
            alu.mnemonic,
            vec![reg8_operand(module, Reg8::A)?, reg8_operand(module, r8)?],
            2,
        )));
    }
    Ok(None)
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

fn direct_bytes(opcode: u8, addr: u16) -> Vec<u8> {
    let [lo, hi] = addr.to_le_bytes();
    vec![opcode, lo, hi]
}

fn read_tail_u16(bytes: &[u8]) -> Option<u16> {
    let &[lo, hi] = bytes.get(1..3)?.first_chunk::<2>()?;
    Some(u16::from_le_bytes([lo, hi]))
}

fn require_reg_a(module: &AsmModule, operand: &Operand) -> Result<()> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Unsupported("rl78 accumulator operand"));
    };
    if parse_reg8(module, reg)? == Reg8::A {
        Ok(())
    } else {
        Err(Error::Unsupported("rl78 accumulator operand"))
    }
}

fn parse_reg8(module: &AsmModule, register: &Register) -> Result<Reg8> {
    let name = module.resolve(register.name)?;
    let parsed = match name.to_ascii_lowercase().as_str() {
        "x" => Reg8::X,
        "a" => Reg8::A,
        "c" => Reg8::C,
        "b" => Reg8::B,
        "e" => Reg8::E,
        "d" => Reg8::D,
        "l" => Reg8::L,
        "h" => Reg8::H,
        _ => return Err(Error::Malformed("rl78 8-bit register")),
    };
    if let Some(index) = register.index
        && index != u16::from(parsed.code())
    {
        return Err(Error::Malformed("rl78 8-bit register mismatch"));
    }
    Ok(parsed)
}

fn parse_reg16(module: &AsmModule, register: &Register) -> Result<Reg16> {
    let name = module.resolve(register.name)?;
    let parsed = match name.to_ascii_lowercase().as_str() {
        "ax" => Reg16::Ax,
        "bc" => Reg16::Bc,
        "de" => Reg16::De,
        "hl" => Reg16::Hl,
        _ => return Err(Error::Malformed("rl78 16-bit register")),
    };
    if let Some(index) = register.index
        && index != parsed.index()
    {
        return Err(Error::Malformed("rl78 16-bit register mismatch"));
    }
    Ok(parsed)
}

fn parse_mem(module: &AsmModule, mem: &MemoryOperand) -> Result<MemKind> {
    if mem.index.is_some() {
        return Err(Error::Malformed("rl78 indexed memory operand"));
    }
    match (mem.base, &mem.displacement) {
        (None, Some(expr)) => {
            let value = expr_value(expr, "rl78 direct address")?;
            let addr =
                u16::try_from(value).map_err(|_| Error::ValueOutOfRange("rl78 direct address"))?;
            Ok(MemKind::Direct(addr))
        }
        (Some(base), None) => match parse_reg16(module, &base)? {
            Reg16::De => Ok(MemKind::IndirectDe),
            Reg16::Hl => Ok(MemKind::IndirectHl),
            Reg16::Ax | Reg16::Bc => Err(Error::Unsupported("rl78 indirect base register")),
        },
        _ => Err(Error::Malformed("rl78 memory operand")),
    }
}

fn reg8_operand(module: &mut AsmModule, reg: Reg8) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(reg.name())?,
        class: Some(module.intern("gpr8")?),
        index: Some(u16::from(reg.code())),
    }))
}

fn reg16_operand(module: &mut AsmModule, reg: Reg16) -> Result<Operand> {
    Ok(Operand::Register(make_reg16(module, reg)?))
}

fn make_reg16(module: &mut AsmModule, reg: Reg16) -> Result<Register> {
    Ok(Register {
        name: module.intern(reg.name())?,
        class: Some(module.intern("gpr16")?),
        index: Some(reg.index()),
    })
}

fn direct_mem_operand(addr: u16) -> Operand {
    let mut mem = MemoryOperand::new();
    mem.displacement = Some(Expr::Integer(i128::from(addr)));
    Operand::Memory(mem)
}

fn indirect_mem_operand(module: &mut AsmModule, reg: Reg16) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(make_reg16(module, reg)?);
    Ok(Operand::Memory(mem))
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
    use super::{ALU_DEFS, FIXED_DEFS, INSTRUCTION_FORMS, Reg8, Reg16, backend};
    use alloc::{format, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("valid test case should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::rl78())
    }

    fn r8(module: &mut AsmModule, reg: Reg8) -> Operand {
        must(super::reg8_operand(module, reg))
    }

    fn r16(module: &mut AsmModule, reg: Reg16) -> Operand {
        must(super::reg16_operand(module, reg))
    }

    fn imm(val: i128) -> Operand {
        Operand::Immediate(Expr::Integer(val))
    }

    fn direct(addr: u16) -> Operand {
        super::direct_mem_operand(addr)
    }

    fn indirect(module: &mut AsmModule, reg: Reg16) -> Operand {
        must(super::indirect_mem_operand(module, reg))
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

    fn assert_round_trip(
        module: &mut AsmModule,
        mnemonic: &str,
        ops: Vec<Operand>,
        expected: &[u8],
    ) {
        let be = backend();
        let bytes = must(try_encode(module, mnemonic, ops));
        assert_eq!(bytes, expected, "{mnemonic}");

        let (mut decoded, consumed) =
            must(must(be.decode_instruction_at(module, &bytes, 0x600)).ok_or(()));
        assert_eq!(consumed, bytes.len(), "{mnemonic}");
        assert_eq!(must(module.resolve(decoded.mnemonic)), mnemonic);

        assert_eq!(
            must(be.encode_instruction_at(module, &decoded, 0x600)),
            bytes
        );
        decoded.encoding = None;
        assert_eq!(must(be.encode_instruction(module, &decoded)), bytes);
    }

    #[test]
    fn metadata_and_accessors() {
        let be = backend();
        assert_eq!(be.family(), IsaFamily::Rl78);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Rl78);
        assert_ne!(format!("{be:?}"), "");
    }

    #[test]
    fn mov_and_stack_forms_round_trip() {
        let mut m = module();
        let reg_a = r8(&mut m, Reg8::A);
        let pair_ax = r16(&mut m, Reg16::Ax);
        let ind_de = indirect(&mut m, Reg16::De);
        let ind_hl = indirect(&mut m, Reg16::Hl);

        // Fixed forms
        for def in FIXED_DEFS {
            assert_round_trip(&mut m, def.mnemonic, vec![], def.bytes);
        }

        // mov forms across all 8-bit registers and memory modes
        for reg in [
            Reg8::X,
            Reg8::A,
            Reg8::C,
            Reg8::B,
            Reg8::E,
            Reg8::D,
            Reg8::L,
            Reg8::H,
        ] {
            let op_r = r8(&mut m, reg);
            assert_round_trip(
                &mut m,
                "mov",
                vec![op_r.clone(), imm(0x2a)],
                &[0x50 + reg.code(), 0x2a],
            );
            if reg != Reg8::A {
                assert_round_trip(
                    &mut m,
                    "mov",
                    vec![reg_a.clone(), op_r.clone()],
                    &[0x60 + reg.code()],
                );
                assert_round_trip(
                    &mut m,
                    "mov",
                    vec![op_r.clone(), reg_a.clone()],
                    &[0x70 + reg.code()],
                );
            }
            assert_round_trip(&mut m, "inc", vec![op_r.clone()], &[0x80 + reg.code()]);
            assert_round_trip(&mut m, "dec", vec![op_r], &[0x90 + reg.code()]);
        }
        assert_round_trip(&mut m, "mov", vec![reg_a.clone(), ind_de.clone()], &[0x89]);
        assert_round_trip(&mut m, "mov", vec![reg_a.clone(), ind_hl.clone()], &[0x8b]);
        assert_round_trip(
            &mut m,
            "mov",
            vec![reg_a.clone(), direct(0x1234)],
            &[0x8f, 0x34, 0x12],
        );
        assert_round_trip(&mut m, "mov", vec![ind_de, reg_a.clone()], &[0x99]);
        assert_round_trip(&mut m, "mov", vec![ind_hl, reg_a.clone()], &[0x9b]);
        assert_round_trip(
            &mut m,
            "mov",
            vec![direct(0x1234), reg_a],
            &[0x9f, 0x34, 0x12],
        );

        // movw, push, pop across all 16-bit register pairs
        for rp in [Reg16::Ax, Reg16::Bc, Reg16::De, Reg16::Hl] {
            let op_rp = r16(&mut m, rp);
            assert_round_trip(
                &mut m,
                "movw",
                vec![op_rp.clone(), imm(0x5678)],
                &[0x2f + rp.code(), 0x78, 0x56],
            );
            if rp != Reg16::Ax {
                assert_round_trip(
                    &mut m,
                    "movw",
                    vec![pair_ax.clone(), op_rp.clone()],
                    &[0x10 + rp.code()],
                );
                assert_round_trip(
                    &mut m,
                    "movw",
                    vec![op_rp.clone(), pair_ax.clone()],
                    &[0x0f + rp.code()],
                );
            }
            assert_round_trip(&mut m, "push", vec![op_rp.clone()], &[0xc0 + rp.code()]);
            assert_round_trip(&mut m, "pop", vec![op_rp], &[0xbf + rp.code()]);
        }
        assert_round_trip(
            &mut m,
            "movw",
            vec![pair_ax.clone(), direct(0x2345)],
            &[0xaf, 0x45, 0x23],
        );
        assert_round_trip(
            &mut m,
            "movw",
            vec![direct(0x2345), pair_ax],
            &[0xbf, 0x45, 0x23],
        );
    }

    #[test]
    fn alu_bit_and_shift_forms_round_trip() {
        let mut m = module();
        let reg_a = r8(&mut m, Reg8::A);
        let reg_x = r8(&mut m, Reg8::X);
        let reg_c = r8(&mut m, Reg8::C);

        // ALU operations across imm8, reg8, and direct memory
        for alu in ALU_DEFS {
            assert_round_trip(
                &mut m,
                alu.mnemonic,
                vec![reg_a.clone(), imm(0x55)],
                &[alu.imm_op, 0x55],
            );
            assert_round_trip(
                &mut m,
                alu.mnemonic,
                vec![reg_a.clone(), reg_c.clone()],
                &[0x61, alu.reg_base + Reg8::C.code()],
            );
            assert_round_trip(
                &mut m,
                alu.mnemonic,
                vec![reg_a.clone(), direct(0x0102)],
                &[alu.direct_op, 0x02, 0x01],
            );
        }

        // inc/dec direct, oneb/clrb, shifts, rotates
        assert_round_trip(&mut m, "inc", vec![direct(0x3456)], &[0xa0, 0x56, 0x34]);
        assert_round_trip(&mut m, "dec", vec![direct(0x3456)], &[0xb0, 0x56, 0x34]);
        assert_round_trip(&mut m, "oneb", vec![reg_x.clone()], &[0xe0]);
        assert_round_trip(&mut m, "oneb", vec![reg_a.clone()], &[0xe1]);
        assert_round_trip(&mut m, "oneb", vec![direct(0x0010)], &[0xe5, 0x10, 0x00]);
        assert_round_trip(&mut m, "clrb", vec![reg_x], &[0xf0]);
        assert_round_trip(&mut m, "clrb", vec![reg_a.clone()], &[0xf1]);
        assert_round_trip(&mut m, "clrb", vec![direct(0x0010)], &[0xf5, 0x10, 0x00]);

        assert_round_trip(&mut m, "shl", vec![reg_a.clone(), imm(1)], &[0x31, 0x19]);
        assert_round_trip(&mut m, "shr", vec![reg_a.clone(), imm(7)], &[0x31, 0x7a]);
        assert_round_trip(&mut m, "sar", vec![reg_a.clone(), imm(15)], &[0x31, 0xfb]);
        assert_round_trip(&mut m, "rol", vec![reg_a.clone(), imm(1)], &[0x61, 0xeb]);
        assert_round_trip(&mut m, "ror", vec![reg_a, imm(1)], &[0x61, 0xdb]);
    }

    #[test]
    fn raw_preservation_and_fallback() {
        let be = backend();
        let mut m = module();
        assert_eq!(must(try_encode(&mut m, "insn8", vec![imm(0xfe)])), [0xfe]);
        assert_eq!(
            must(try_encode(&mut m, "insn16", vec![imm(0x1234)])),
            [0x34, 0x12]
        );
        assert_eq!(
            must(try_encode(&mut m, "insn32", vec![imm(0x1234_5678)])),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert!(must(be.decode_instruction(&mut m, &[])).is_none());

        for sample in [
            &[0x61][..],       // truncated 0x61 prefix
            &[0x61, 0x00][..], // unknown 0x61 subop
            &[0x71, 0x00][..], // unknown 0x71 prefix
            &[0x31][..],       // truncated 0x31 prefix
            &[0x31, 0x09][..], // shift count 0
            &[0x31, 0x10][..], // unknown 0x31 kind
            &[0x0c][..],       // truncated alu imm8
            &[0x0f, 0x01][..], // truncated alu direct
            &[0x30, 0x01][..], // truncated movw imm16
            &[0x50][..],       // truncated mov r8, imm8
            &[0x8f, 0x01][..], // truncated mov a, !addr16
            &[0x9f, 0x01][..], // truncated mov !addr16, a
            &[0xa0, 0x01][..], // truncated inc !addr16
            &[0xaf, 0x01][..], // truncated movw ax, !addr16
            &[0xb0, 0x01][..], // truncated dec !addr16
            &[0xbf, 0x01][..], // truncated movw !addr16, ax
            &[0xe5, 0x01][..], // truncated oneb !addr16
            &[0xf5, 0x01][..], // truncated clrb !addr16
            &[0xfe][..],       // unmapped opcode
        ] {
            let (mut dec, len) = must(must(be.decode_instruction(&mut m, sample)).ok_or(()));
            assert_eq!(len, 1);
            assert_eq!(must(m.resolve(dec.mnemonic)), "insn8");
            dec.encoding = None;
            let first = *must(sample.first().ok_or(()));
            assert_eq!(must(be.encode_instruction(&m, &dec)), [first]);
        }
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
        assert!(be.decode_instruction(&mut wrong, &[0x00]).is_err());

        let mut m = module();
        let a = r8(&mut m, Reg8::A);
        let b = r8(&mut m, Reg8::B);
        let c = r8(&mut m, Reg8::C);
        let ax = r16(&mut m, Reg16::Ax);
        let bc = r16(&mut m, Reg16::Bc);
        let de = r16(&mut m, Reg16::De);
        let ind_hl = indirect(&mut m, Reg16::Hl);
        let ind_de = indirect(&mut m, Reg16::De);
        let cc = Operand::ConditionCode(must(m.intern("z")));

        assert!(try_encode(&mut m, "unknown", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(0x1_0000)]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![imm(-1)]).is_err());

        // Operand counts and unsupported forms
        assert!(try_encode(&mut m, "nop", vec![a.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![a.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![b.clone(), c]).is_err());
        assert!(try_encode(&mut m, "mov", vec![a.clone(), a.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![a.clone(), cc.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![imm(0), a.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![ax.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![bc, de]).is_err());
        assert!(try_encode(&mut m, "movw", vec![ax.clone(), ax.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![ax.clone(), ind_hl.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![ind_de.clone(), ax.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![ax.clone(), cc.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![imm(0), ax]).is_err());
        assert!(try_encode(&mut m, "add", vec![a.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![b.clone(), a.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![imm(0), a.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![a.clone(), ind_hl.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![a.clone(), cc]).is_err());
        assert!(try_encode(&mut m, "inc", vec![]).is_err());
        assert!(try_encode(&mut m, "inc", vec![ind_de]).is_err());
        assert!(try_encode(&mut m, "inc", vec![imm(0)]).is_err());
        assert!(try_encode(&mut m, "oneb", vec![]).is_err());
        assert!(try_encode(&mut m, "oneb", vec![b]).is_err());
        assert!(try_encode(&mut m, "oneb", vec![ind_hl]).is_err());
        assert!(try_encode(&mut m, "oneb", vec![imm(0)]).is_err());
        assert!(try_encode(&mut m, "shl", vec![a.clone()]).is_err());
        assert!(try_encode(&mut m, "shl", vec![a.clone(), imm(0)]).is_err());
        assert!(try_encode(&mut m, "rol", vec![a.clone()]).is_err());
        assert!(try_encode(&mut m, "rol", vec![a.clone(), imm(2)]).is_err());
        assert!(try_encode(&mut m, "push", vec![]).is_err());
        assert!(try_encode(&mut m, "push", vec![imm(0)]).is_err());

        // Register, memory, and expression validation errors
        assert!(Reg8::from_code(8).is_none());
        assert!(Reg16::from_code(2).is_none());
        let bad_r8 = Register {
            name: must(m.intern("q")),
            class: None,
            index: None,
        };
        assert!(super::parse_reg8(&m, &bad_r8).is_err());
        let mismatch_r8 = Register {
            name: must(m.intern("a")),
            class: None,
            index: Some(0),
        };
        assert!(super::parse_reg8(&m, &mismatch_r8).is_err());
        let bad_r16 = Register {
            name: must(m.intern("sp")),
            class: None,
            index: None,
        };
        assert!(super::parse_reg16(&m, &bad_r16).is_err());
        let mismatch_r16 = Register {
            name: must(m.intern("ax")),
            class: None,
            index: Some(1),
        };
        assert!(super::parse_reg16(&m, &mismatch_r16).is_err());

        let mut indexed = MemoryOperand::new();
        indexed.index = Some(must(super::make_reg16(&mut m, Reg16::Hl)));
        assert!(super::parse_mem(&m, &indexed).is_err());
        let mut bad_base = MemoryOperand::new();
        bad_base.base = Some(must(super::make_reg16(&mut m, Reg16::Ax)));
        assert!(super::parse_mem(&m, &bad_base).is_err());
        let mut bad_direct = MemoryOperand::new();
        bad_direct.displacement = Some(Expr::Integer(65_536));
        assert!(super::parse_mem(&m, &bad_direct).is_err());
        assert!(super::parse_mem(&m, &MemoryOperand::new()).is_err());

        let sym = must(m.intern("sym"));
        assert!(super::operand_value(&a, "test").is_err());
        assert!(super::expr_value(&Expr::Symbol(sym), "test").is_err());
    }

    #[test]
    fn mov_guard_and_unindexed_register_branches() {
        let mut m = module();
        let b = r8(&mut m, Reg8::B);
        let bc = r16(&mut m, Reg16::Bc);
        let ind_hl = indirect(&mut m, Reg16::Hl);
        let dir = direct(0x1234);

        // mov / movw non-accumulator memory operand rejections
        assert!(try_encode(&mut m, "mov", vec![b.clone(), ind_hl.clone()]).is_err());
        assert!(try_encode(&mut m, "mov", vec![ind_hl.clone(), imm(0)]).is_err());
        assert!(try_encode(&mut m, "mov", vec![ind_hl, b]).is_err());
        assert!(try_encode(&mut m, "movw", vec![bc.clone(), dir.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![dir.clone(), imm(0)]).is_err());
        assert!(try_encode(&mut m, "movw", vec![dir, bc]).is_err());

        // Valid 8-bit and 16-bit registers without explicit index
        let unindexed_a = Register {
            name: must(m.intern("a")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::parse_reg8(&m, &unindexed_a)), Reg8::A);
        let unindexed_ax = Register {
            name: must(m.intern("ax")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::parse_reg16(&m, &unindexed_ax)), Reg16::Ax);
    }
}
