#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryFrom;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 1;
const DOCUMENTED_FORMS: usize = 698;

/// Total number of instruction forms exposed by the Zilog Z80 backend.
pub const INSTRUCTION_FORMS: usize = DOCUMENTED_FORMS + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Zilog Z80 CPU User Manual UM0080, revision 11-0816",
        license: "Copyright 2016 Zilog, Inc.; public specification; neutral ISA facts only",
        baseline: "September 2016; Table 4, Tables 6-20, and instruction descriptions on manual pages 69-315",
    },
    TableProvenance {
        source: "Stratum first-party Z80 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Package-local completeness and provenance evidence is recorded in AUDIT.md",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "condition_code",
    "target_specific",
];

const FEATURES: &[&str] = &["base", "cb", "ed", "ix", "iy", "raw"];

/// Representative fixed forms for callers that inspect checked-in smoke entries directly.
///
/// Completeness is supplied by the source-audited algorithmic codec, not this smoke table.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x00,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xc9,
        mnemonic: "ret",
        operands: &[],
        little: &[0xc9],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x76,
        mnemonic: "halt",
        operands: &[],
        little: &[0x76],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Zilog Z80.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Z80,
    aliases: &["z80", "zilog-z80", "zilog_z80"],
    modes: &["z80"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Zilog Z80 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Z80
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
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        encode_instruction(module, mnemonic, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode_instruction(module, bytes)
    }
}

/// Constructs a new Zilog Z80 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexReg {
    Ix,
    Iy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum R8 {
    B,
    C,
    D,
    E,
    H,
    L,
    Mem,
    A,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum R16 {
    Bc,
    De,
    Hl,
    Sp,
    Af,
    Ix,
    Iy,
    AfAlt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterKey {
    R8(R8),
    R16(R16),
    I,
    R,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Condition {
    Nz,
    Z,
    Nc,
    C,
    Po,
    Pe,
    P,
    M,
}

#[derive(Debug, Clone, Copy)]
struct Candidate {
    bytes: [u8; 4],
    len: usize,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    offset: usize,
    width: SlotWidth,
}

#[derive(Debug, Clone, Copy)]
enum SlotWidth {
    Byte,
    SignedByte,
    Word,
}

macro_rules! instruction {
    ($module:expr, $mnemonic:expr, $operands:expr, $bytes:expr, $len:expr $(,)?) => {{
        let operands = $operands;
        finish_instruction($module, $mnemonic, operands, $bytes, $len)
    }};
}

macro_rules! try_instruction {
    ($module:expr, $mnemonic:expr, $operands:expr, $bytes:expr, $len:expr $(,)?) => {
        instruction!($module, $mnemonic, $operands, $bytes, $len)?
    };
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(operands);
    }

    for candidate in documented_candidates()? {
        let candidate_bytes = candidate.bytes()?;
        let mut pattern_module = AsmModule::new(module.target().clone());
        let (pattern, _len) = decode_instruction(&mut pattern_module, candidate_bytes)?
            .ok_or(Error::Malformed("z80 documented candidate"))?;
        if !pattern_module
            .resolve(pattern.mnemonic)?
            .eq_ignore_ascii_case(mnemonic)
        {
            continue;
        }
        let slots = literal_slots(candidate_bytes)?;
        let Some(values) = match_operands(
            module,
            &pattern_module,
            operands,
            &pattern.operands,
            candidate_bytes,
            &slots,
        )?
        else {
            continue;
        };
        return patch_candidate(candidate_bytes, &slots, &values);
    }

    Err(Error::Unsupported("z80 instruction encoding"))
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(opcode) = bytes.first().copied() else {
        return Ok(None);
    };
    match opcode {
        0xcb => decode_cb(module, bytes),
        0xed => decode_ed(module, bytes),
        0xdd => decode_indexed(module, bytes, IndexReg::Ix),
        0xfd => decode_indexed(module, bytes, IndexReg::Iy),
        _ => decode_base(module, bytes),
    }
}

#[expect(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "Z80 root opcode map is most readable as the documented x/y/z decode table"
)]
fn decode_base(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let opcode = byte_at(bytes, 0)?;
    if !has_len(bytes, base_instruction_len(opcode)) {
        return Ok(None);
    }
    let x = opcode >> 6;
    let y = (opcode >> 3) & 0b111;
    let z = opcode & 0b111;
    let p = y >> 1;
    let q = y & 1;

    let decoded = match x {
        0 => match z {
            0 => match y {
                0 => fixed(module, "nop", bytes, 1)?,
                1 => try_instruction!(
                    module,
                    "ex",
                    vec![reg16(module, R16::Af)?, reg16(module, R16::AfAlt)?],
                    bytes,
                    1
                ),
                2 => try_instruction!(module, "djnz", vec![rel8_operand(bytes, 1)?], bytes, 2),
                3 => try_instruction!(module, "jr", vec![rel8_operand(bytes, 1)?], bytes, 2),
                _ => try_instruction!(
                    module,
                    "jr",
                    vec![
                        condition(module, condition_from_code(y - 4)?)?,
                        rel8_operand(bytes, 1)?,
                    ],
                    bytes,
                    2
                ),
            },
            1 => {
                if q == 0 {
                    try_instruction!(
                        module,
                        "ld",
                        vec![reg16(module, rp_from_code(p)?)?, imm16_operand(bytes, 1)?],
                        bytes,
                        3
                    )
                } else {
                    try_instruction!(
                        module,
                        "add",
                        vec![reg16(module, R16::Hl)?, reg16(module, rp_from_code(p)?)?],
                        bytes,
                        1
                    )
                }
            }
            2 => decode_base_load_accumulator(module, y, bytes)?,
            3 => {
                let mnemonic = if q == 0 { "inc" } else { "dec" };
                try_instruction!(
                    module,
                    mnemonic,
                    vec![reg16(module, rp_from_code(p)?)?],
                    bytes,
                    1
                )
            }
            4 => try_instruction!(
                module,
                "inc",
                vec![r8_operand(module, r8_from_code(y)?, None, None)?],
                bytes,
                1
            ),
            5 => try_instruction!(
                module,
                "dec",
                vec![r8_operand(module, r8_from_code(y)?, None, None)?],
                bytes,
                1
            ),
            6 => try_instruction!(
                module,
                "ld",
                vec![
                    r8_operand(module, r8_from_code(y)?, None, None)?,
                    imm8_operand(bytes, 1)?,
                ],
                bytes,
                2
            ),
            _ => fixed(module, root_misc_mnemonic(y)?, bytes, 1)?,
        },
        1 => {
            if opcode == 0x76 {
                fixed(module, "halt", bytes, 1)?
            } else {
                try_instruction!(
                    module,
                    "ld",
                    vec![
                        r8_operand(module, r8_from_code(y)?, None, None)?,
                        r8_operand(module, r8_from_code(z)?, None, None)?,
                    ],
                    bytes,
                    1
                )
            }
        }
        2 => {
            let mnemonic = alu_mnemonic(y)?;
            let mut operands = Vec::new();
            if matches!(mnemonic, "add" | "adc" | "sbc") {
                operands.push(reg8(module, R8::A)?);
            }
            operands.push(r8_operand(module, r8_from_code(z)?, None, None)?);
            try_instruction!(module, mnemonic, operands, bytes, 1)
        }
        _ => decode_base_control(module, y, z, p, q, bytes)?,
    };

    Ok(Some(decoded))
}

fn decode_base_load_accumulator(
    module: &mut AsmModule,
    y: u8,
    bytes: &[u8],
) -> Result<(Instruction, usize)> {
    match y {
        0 => instruction!(
            module,
            "ld",
            vec![mem_base(module, R16::Bc)?, reg8(module, R8::A)?],
            bytes,
            1
        ),
        1 => instruction!(
            module,
            "ld",
            vec![reg8(module, R8::A)?, mem_base(module, R16::Bc)?],
            bytes,
            1
        ),
        2 => instruction!(
            module,
            "ld",
            vec![mem_base(module, R16::De)?, reg8(module, R8::A)?],
            bytes,
            1
        ),
        3 => instruction!(
            module,
            "ld",
            vec![reg8(module, R8::A)?, mem_base(module, R16::De)?],
            bytes,
            1
        ),
        4 => instruction!(
            module,
            "ld",
            vec![mem_abs(bytes, 1)?, reg16(module, R16::Hl)?],
            bytes,
            3
        ),
        5 => instruction!(
            module,
            "ld",
            vec![reg16(module, R16::Hl)?, mem_abs(bytes, 1)?],
            bytes,
            3
        ),
        6 => instruction!(
            module,
            "ld",
            vec![mem_abs(bytes, 1)?, reg8(module, R8::A)?],
            bytes,
            3
        ),
        _ => instruction!(
            module,
            "ld",
            vec![reg8(module, R8::A)?, mem_abs(bytes, 1)?],
            bytes,
            3
        ),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "Z80 root control opcodes are the documented x=3 decode table"
)]
fn decode_base_control(
    module: &mut AsmModule,
    y: u8,
    z: u8,
    p: u8,
    q: u8,
    bytes: &[u8],
) -> Result<(Instruction, usize)> {
    match z {
        0 => instruction!(
            module,
            "ret",
            vec![condition(module, condition_from_code(y)?)?],
            bytes,
            1
        ),
        1 => {
            if q == 0 {
                instruction!(
                    module,
                    "pop",
                    vec![reg16(module, rp2_from_code(p)?)?],
                    bytes,
                    1
                )
            } else {
                match p {
                    0 => fixed(module, "ret", bytes, 1),
                    1 => fixed(module, "exx", bytes, 1),
                    2 => instruction!(module, "jp", vec![mem_base(module, R16::Hl)?], bytes, 1),
                    _ => instruction!(
                        module,
                        "ld",
                        vec![reg16(module, R16::Sp)?, reg16(module, R16::Hl)?],
                        bytes,
                        1
                    ),
                }
            }
        }
        2 => instruction!(
            module,
            "jp",
            vec![
                condition(module, condition_from_code(y)?)?,
                expr16_operand(bytes, 1)?,
            ],
            bytes,
            3
        ),
        3 => match y {
            0 => instruction!(module, "jp", vec![expr16_operand(bytes, 1)?], bytes, 3),
            2 => instruction!(
                module,
                "out",
                vec![port_immediate(module, bytes, 1)?, reg8(module, R8::A)?],
                bytes,
                2
            ),
            3 => instruction!(
                module,
                "in",
                vec![reg8(module, R8::A)?, port_immediate(module, bytes, 1)?],
                bytes,
                2
            ),
            4 => instruction!(
                module,
                "ex",
                vec![mem_base(module, R16::Sp)?, reg16(module, R16::Hl)?],
                bytes,
                1
            ),
            5 => instruction!(
                module,
                "ex",
                vec![reg16(module, R16::De)?, reg16(module, R16::Hl)?],
                bytes,
                1
            ),
            6 => fixed(module, "di", bytes, 1),
            7 => fixed(module, "ei", bytes, 1),
            _ => raw_instruction(module, bytes, 1),
        },
        4 => instruction!(
            module,
            "call",
            vec![
                condition(module, condition_from_code(y)?)?,
                expr16_operand(bytes, 1)?,
            ],
            bytes,
            3
        ),
        5 => {
            if q == 0 {
                instruction!(
                    module,
                    "push",
                    vec![reg16(module, rp2_from_code(p)?)?],
                    bytes,
                    1
                )
            } else if p == 0 {
                instruction!(module, "call", vec![expr16_operand(bytes, 1)?], bytes, 3)
            } else {
                raw_instruction(module, bytes, 1)
            }
        }
        6 => {
            let mnemonic = alu_mnemonic(y)?;
            let mut operands = Vec::new();
            if matches!(mnemonic, "add" | "adc" | "sbc") {
                operands.push(reg8(module, R8::A)?);
            }
            operands.push(imm8_operand(bytes, 1)?);
            instruction!(module, mnemonic, operands, bytes, 2)
        }
        _ => instruction!(
            module,
            "rst",
            vec![Operand::Immediate(Expr::Integer(i128::from(y) * 8))],
            bytes,
            1
        ),
    }
}

fn decode_cb(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    if !has_len(bytes, 2) {
        return Ok(None);
    }
    let opcode = byte_at(bytes, 1)?;
    let Some(decoded) = cb_instruction(module, opcode, None, bytes, 2)? else {
        return raw_instruction(module, bytes, 2).map(Some);
    };
    Ok(Some(decoded))
}

fn cb_instruction(
    module: &mut AsmModule,
    opcode: u8,
    index: Option<IndexReg>,
    bytes: &[u8],
    len: usize,
) -> Result<Option<(Instruction, usize)>> {
    let x = opcode >> 6;
    let y = (opcode >> 3) & 0b111;
    let z = opcode & 0b111;
    if x == 0 && y == 6 {
        return Ok(None);
    }

    let operand = match index {
        Some(index) => {
            if z != 6 {
                return Ok(None);
            }
            indexed_mem(module, index, byte_at(bytes, 2)?)?
        }
        None => r8_operand(module, r8_from_code(z)?, None, None)?,
    };

    let decoded = match x {
        0 => try_instruction!(module, cb_shift_mnemonic(y)?, vec![operand], bytes, len),
        1 => try_instruction!(
            module,
            "bit",
            vec![Operand::Immediate(Expr::Integer(i128::from(y))), operand],
            bytes,
            len
        ),
        2 => try_instruction!(
            module,
            "res",
            vec![Operand::Immediate(Expr::Integer(i128::from(y))), operand],
            bytes,
            len
        ),
        _ => try_instruction!(
            module,
            "set",
            vec![Operand::Immediate(Expr::Integer(i128::from(y))), operand],
            bytes,
            len
        ),
    };
    Ok(Some(decoded))
}

#[expect(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "ED prefix has sparse documented forms that are clearer as explicit decode arms"
)]
fn decode_ed(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    if !has_len(bytes, 2) {
        return Ok(None);
    }
    let opcode = byte_at(bytes, 1)?;
    let x = opcode >> 6;
    let y = (opcode >> 3) & 0b111;
    let z = opcode & 0b111;
    let p = y >> 1;
    let q = y & 1;

    if x == 1 {
        let decoded = match z {
            0 if y != 6 => try_instruction!(
                module,
                "in",
                vec![reg8(module, r8_from_code(y)?)?, port_c(module)?],
                bytes,
                2
            ),
            1 if y != 6 => try_instruction!(
                module,
                "out",
                vec![port_c(module)?, reg8(module, r8_from_code(y)?)?],
                bytes,
                2
            ),
            2 => {
                let mnemonic = if q == 0 { "sbc" } else { "adc" };
                try_instruction!(
                    module,
                    mnemonic,
                    vec![reg16(module, R16::Hl)?, reg16(module, rp_from_code(p)?)?],
                    bytes,
                    2
                )
            }
            3 => {
                if !has_len(bytes, 4) {
                    return Ok(None);
                }
                if q == 0 {
                    try_instruction!(
                        module,
                        "ld",
                        vec![mem_abs(bytes, 2)?, reg16(module, rp_from_code(p)?)?],
                        bytes,
                        4
                    )
                } else {
                    try_instruction!(
                        module,
                        "ld",
                        vec![reg16(module, rp_from_code(p)?)?, mem_abs(bytes, 2)?],
                        bytes,
                        4
                    )
                }
            }
            4 if y == 0 => fixed(module, "neg", bytes, 2)?,
            5 if y == 0 => fixed(module, "retn", bytes, 2)?,
            5 if y == 1 => fixed(module, "reti", bytes, 2)?,
            6 => match y {
                0 => try_instruction!(
                    module,
                    "im",
                    vec![Operand::Immediate(Expr::Integer(0))],
                    bytes,
                    2
                ),
                2 => try_instruction!(
                    module,
                    "im",
                    vec![Operand::Immediate(Expr::Integer(1))],
                    bytes,
                    2
                ),
                3 => try_instruction!(
                    module,
                    "im",
                    vec![Operand::Immediate(Expr::Integer(2))],
                    bytes,
                    2
                ),
                _ => return raw_instruction(module, bytes, 2).map(Some),
            },
            7 => match y {
                0 => try_instruction!(
                    module,
                    "ld",
                    vec![special_reg(module, RegisterKey::I)?, reg8(module, R8::A)?],
                    bytes,
                    2
                ),
                1 => try_instruction!(
                    module,
                    "ld",
                    vec![special_reg(module, RegisterKey::R)?, reg8(module, R8::A)?],
                    bytes,
                    2
                ),
                2 => try_instruction!(
                    module,
                    "ld",
                    vec![reg8(module, R8::A)?, special_reg(module, RegisterKey::I)?],
                    bytes,
                    2
                ),
                3 => try_instruction!(
                    module,
                    "ld",
                    vec![reg8(module, R8::A)?, special_reg(module, RegisterKey::R)?],
                    bytes,
                    2
                ),
                4 => fixed(module, "rrd", bytes, 2)?,
                5 => fixed(module, "rld", bytes, 2)?,
                _ => return raw_instruction(module, bytes, 2).map(Some),
            },
            _ => return raw_instruction(module, bytes, 2).map(Some),
        };
        return Ok(Some(decoded));
    }

    if x == 2 && (4..=7).contains(&y) && z <= 3 {
        let mnemonic = block_mnemonic(y, z)?;
        return fixed(module, mnemonic, bytes, 2).map(Some);
    }

    raw_instruction(module, bytes, 2).map(Some)
}

#[expect(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "IX/IY documented overrides are sparse but regular enough to keep local"
)]
fn decode_indexed(
    module: &mut AsmModule,
    bytes: &[u8],
    index: IndexReg,
) -> Result<Option<(Instruction, usize)>> {
    if !has_len(bytes, 2) {
        return Ok(None);
    }
    let opcode = byte_at(bytes, 1)?;
    if opcode == 0xcb {
        if !has_len(bytes, 4) {
            return Ok(None);
        }
        let sub_opcode = byte_at(bytes, 3)?;
        return match cb_instruction(module, sub_opcode, Some(index), bytes, 4)? {
            Some(decoded) => Ok(Some(decoded)),
            None => raw_instruction(module, bytes, 4).map(Some),
        };
    }

    let x = opcode >> 6;
    let y = (opcode >> 3) & 0b111;
    let z = opcode & 0b111;
    let p = y >> 1;
    let q = y & 1;
    let index_pair = index_pair(index);

    let decoded = match x {
        0 => match z {
            1 if p == 2 && q == 0 => {
                if !has_len(bytes, 4) {
                    return Ok(None);
                }
                try_instruction!(
                    module,
                    "ld",
                    vec![reg16(module, index_pair)?, imm16_operand(bytes, 2)?],
                    bytes,
                    4
                )
            }
            1 if q == 1 => {
                let rhs = if p == 2 { index_pair } else { rp_from_code(p)? };
                try_instruction!(
                    module,
                    "add",
                    vec![reg16(module, index_pair)?, reg16(module, rhs)?],
                    bytes,
                    2
                )
            }
            2 if y == 4 => {
                if !has_len(bytes, 4) {
                    return Ok(None);
                }
                try_instruction!(
                    module,
                    "ld",
                    vec![mem_abs(bytes, 2)?, reg16(module, index_pair)?],
                    bytes,
                    4
                )
            }
            2 if y == 5 => {
                if !has_len(bytes, 4) {
                    return Ok(None);
                }
                try_instruction!(
                    module,
                    "ld",
                    vec![reg16(module, index_pair)?, mem_abs(bytes, 2)?],
                    bytes,
                    4
                )
            }
            3 if p == 2 => {
                let mnemonic = if q == 0 { "inc" } else { "dec" };
                try_instruction!(module, mnemonic, vec![reg16(module, index_pair)?], bytes, 2)
            }
            4 if y == 6 => {
                if !has_len(bytes, 3) {
                    return Ok(None);
                }
                try_instruction!(
                    module,
                    "inc",
                    vec![indexed_mem(module, index, byte_at(bytes, 2)?)?],
                    bytes,
                    3
                )
            }
            5 if y == 6 => {
                if !has_len(bytes, 3) {
                    return Ok(None);
                }
                try_instruction!(
                    module,
                    "dec",
                    vec![indexed_mem(module, index, byte_at(bytes, 2)?)?],
                    bytes,
                    3
                )
            }
            6 if y == 6 => {
                if !has_len(bytes, 4) {
                    return Ok(None);
                }
                try_instruction!(
                    module,
                    "ld",
                    vec![
                        indexed_mem(module, index, byte_at(bytes, 2)?)?,
                        imm8_operand(bytes, 3)?,
                    ],
                    bytes,
                    4
                )
            }
            _ => return raw_instruction(module, bytes, 2).map(Some),
        },
        1 if opcode != 0x76 && (y == 6 || z == 6) => {
            if !has_len(bytes, 3) {
                return Ok(None);
            }
            let lhs = if y == 6 {
                indexed_mem(module, index, byte_at(bytes, 2)?)?
            } else {
                reg8(module, r8_from_code(y)?)?
            };
            let rhs = if z == 6 {
                indexed_mem(module, index, byte_at(bytes, 2)?)?
            } else {
                reg8(module, r8_from_code(z)?)?
            };
            try_instruction!(module, "ld", vec![lhs, rhs], bytes, 3)
        }
        2 if z == 6 => {
            if !has_len(bytes, 3) {
                return Ok(None);
            }
            let mnemonic = alu_mnemonic(y)?;
            let mut operands = Vec::new();
            if matches!(mnemonic, "add" | "adc" | "sbc") {
                operands.push(reg8(module, R8::A)?);
            }
            operands.push(indexed_mem(module, index, byte_at(bytes, 2)?)?);
            try_instruction!(module, mnemonic, operands, bytes, 3)
        }
        3 => match (z, p, q) {
            (1, 2, 0) => {
                try_instruction!(module, "pop", vec![reg16(module, index_pair)?], bytes, 2)
            }
            (3, 2, 0) => try_instruction!(
                module,
                "ex",
                vec![mem_base(module, R16::Sp)?, reg16(module, index_pair)?],
                bytes,
                2
            ),
            (1, 2, 1) => {
                try_instruction!(module, "jp", vec![mem_base(module, index_pair)?], bytes, 2)
            }
            (5, 2, 0) => {
                try_instruction!(module, "push", vec![reg16(module, index_pair)?], bytes, 2)
            }
            (1, 3, 1) => try_instruction!(
                module,
                "ld",
                vec![reg16(module, R16::Sp)?, reg16(module, index_pair)?],
                bytes,
                2
            ),
            _ => return raw_instruction(module, bytes, 2).map(Some),
        },
        _ => return raw_instruction(module, bytes, 2).map(Some),
    };

    Ok(Some(decoded))
}

fn fixed(
    module: &mut AsmModule,
    mnemonic: &str,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    instruction!(module, mnemonic, Vec::new(), bytes, len)
}

fn finish_instruction(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(opcode_id(bytes, len)?, module.intern(mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("z80 instruction length"))?
            .to_vec(),
        canonical: documented_encoding_is_canonical(bytes),
    });
    Ok((instruction, len))
}

fn raw_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let raw = bytes
        .get(..len)
        .ok_or(Error::ValueOutOfRange("z80 raw instruction length"))?;
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    for byte in raw {
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(*byte))));
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok((instruction, len))
}

fn opcode_id(bytes: &[u8], len: usize) -> Result<u32> {
    let mut id = 0_u32;
    let raw = bytes
        .get(..len)
        .ok_or(Error::ValueOutOfRange("z80 opcode id length"))?;
    for byte in raw {
        id = (id << 8) | u32::from(*byte);
    }
    Ok(id)
}

fn reg8(module: &mut AsmModule, reg: R8) -> Result<Operand> {
    Ok(Operand::Register(register(module, RegisterKey::R8(reg))?))
}

fn reg16(module: &mut AsmModule, reg: R16) -> Result<Operand> {
    Ok(Operand::Register(register(module, RegisterKey::R16(reg))?))
}

fn special_reg(module: &mut AsmModule, reg: RegisterKey) -> Result<Operand> {
    Ok(Operand::Register(register(module, reg)?))
}

fn register(module: &mut AsmModule, key: RegisterKey) -> Result<Register> {
    Ok(Register {
        name: module.intern(key.name())?,
        class: Some(module.intern(key.class_name())?),
        index: Some(key.index()),
    })
}

fn r8_operand(
    module: &mut AsmModule,
    reg: R8,
    index: Option<IndexReg>,
    displacement: Option<u8>,
) -> Result<Operand> {
    if reg == R8::Mem {
        match index {
            Some(index) => indexed_mem(
                module,
                index,
                displacement.ok_or(Error::Malformed("z80 indexed displacement"))?,
            ),
            None => mem_base(module, R16::Hl),
        }
    } else {
        reg8(module, reg)
    }
}

fn mem_base(module: &mut AsmModule, base: R16) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register(module, RegisterKey::R16(base))?);
    Ok(Operand::Memory(memory))
}

fn mem_abs(bytes: &[u8], index: usize) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(i128::from(word_at(bytes, index)?)));
    Ok(Operand::Memory(memory))
}

fn indexed_mem(module: &mut AsmModule, index: IndexReg, displacement: u8) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register(module, RegisterKey::R16(index_pair(index)))?);
    let signed = i8::from_ne_bytes([displacement]);
    memory.displacement = Some(Expr::Integer(i128::from(signed)));
    Ok(Operand::Memory(memory))
}

fn condition(module: &mut AsmModule, condition: Condition) -> Result<Operand> {
    Ok(Operand::ConditionCode(module.intern(condition.name())?))
}

fn port_immediate(module: &mut AsmModule, bytes: &[u8], index: usize) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern("port")?,
        fields: vec![imm8_operand(bytes, index)?],
    })
}

fn port_c(module: &mut AsmModule) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern("port_c")?,
        fields: Vec::new(),
    })
}

fn imm8_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let value = byte_at(bytes, index)?;
    Ok(Operand::Immediate(Expr::Integer(i128::from(value))))
}

fn imm16_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let value = word_at(bytes, index)?;
    Ok(Operand::Immediate(Expr::Integer(i128::from(value))))
}

fn expr16_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let value = word_at(bytes, index)?;
    Ok(Operand::Expression(Expr::Integer(i128::from(value))))
}

fn rel8_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let value = i8::from_ne_bytes([byte_at(bytes, index)?]);
    Ok(Operand::Immediate(Expr::Integer(i128::from(value))))
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("z80 raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value(operand, "z80 raw instruction")?;
        bytes.push(raw_byte_value(value, "z80 raw instruction")?);
    }
    Ok(bytes)
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".byte", ".db", ".inst", "db"])
}

fn byte_at(bytes: &[u8], index: usize) -> Result<u8> {
    bytes
        .get(index)
        .copied()
        .ok_or(Error::ValueOutOfRange("z80 instruction length"))
}

fn word_at(bytes: &[u8], index: usize) -> Result<u16> {
    let lo = byte_at(bytes, index)?;
    let hi_index = index
        .checked_add(1)
        .ok_or(Error::ValueOutOfRange("z80 instruction length"))?;
    let hi = byte_at(bytes, hi_index)?;
    Ok(u16::from_le_bytes([lo, hi]))
}

fn has_len(bytes: &[u8], len: usize) -> bool {
    bytes.len() >= len
}

const fn base_instruction_len(opcode: u8) -> usize {
    match opcode {
        0x01 | 0x11 | 0x21 | 0x31 | 0x22 | 0x2a | 0x32 | 0x3a | 0xc2 | 0xc3 | 0xc4 | 0xca
        | 0xcc | 0xcd | 0xd2 | 0xd4 | 0xda | 0xdc | 0xe2 | 0xe4 | 0xea | 0xec | 0xf2 | 0xf4
        | 0xfa | 0xfc => 3,
        0x06 | 0x0e | 0x10 | 0x16 | 0x18 | 0x1e | 0x20 | 0x26 | 0x28 | 0x2e | 0x30 | 0x36
        | 0x38 | 0x3e | 0xc6 | 0xce | 0xd3 | 0xd6 | 0xdb | 0xde | 0xe6 | 0xee | 0xf6 | 0xfe => 2,
        _ => 1,
    }
}

fn documented_encoding_is_canonical(bytes: &[u8]) -> bool {
    !matches!(bytes.get(..2), Some([0xed, 0x63 | 0x6b]))
}

fn r8_from_code(code: u8) -> Result<R8> {
    match code {
        0 => Ok(R8::B),
        1 => Ok(R8::C),
        2 => Ok(R8::D),
        3 => Ok(R8::E),
        4 => Ok(R8::H),
        5 => Ok(R8::L),
        6 => Ok(R8::Mem),
        7 => Ok(R8::A),
        _ => Err(Error::Malformed("z80 register code")),
    }
}

fn rp_from_code(code: u8) -> Result<R16> {
    match code {
        0 => Ok(R16::Bc),
        1 => Ok(R16::De),
        2 => Ok(R16::Hl),
        3 => Ok(R16::Sp),
        _ => Err(Error::Malformed("z80 register-pair code")),
    }
}

fn rp2_from_code(code: u8) -> Result<R16> {
    match code {
        0 => Ok(R16::Bc),
        1 => Ok(R16::De),
        2 => Ok(R16::Hl),
        3 => Ok(R16::Af),
        _ => Err(Error::Malformed("z80 register-pair code")),
    }
}

fn condition_from_code(code: u8) -> Result<Condition> {
    match code {
        0 => Ok(Condition::Nz),
        1 => Ok(Condition::Z),
        2 => Ok(Condition::Nc),
        3 => Ok(Condition::C),
        4 => Ok(Condition::Po),
        5 => Ok(Condition::Pe),
        6 => Ok(Condition::P),
        7 => Ok(Condition::M),
        _ => Err(Error::Malformed("z80 condition code")),
    }
}

fn root_misc_mnemonic(code: u8) -> Result<&'static str> {
    match code {
        0 => Ok("rlca"),
        1 => Ok("rrca"),
        2 => Ok("rla"),
        3 => Ok("rra"),
        4 => Ok("daa"),
        5 => Ok("cpl"),
        6 => Ok("scf"),
        7 => Ok("ccf"),
        _ => Err(Error::Malformed("z80 root misc opcode")),
    }
}

fn alu_mnemonic(code: u8) -> Result<&'static str> {
    match code {
        0 => Ok("add"),
        1 => Ok("adc"),
        2 => Ok("sub"),
        3 => Ok("sbc"),
        4 => Ok("and"),
        5 => Ok("xor"),
        6 => Ok("or"),
        7 => Ok("cp"),
        _ => Err(Error::Malformed("z80 alu opcode")),
    }
}

fn cb_shift_mnemonic(code: u8) -> Result<&'static str> {
    match code {
        0 => Ok("rlc"),
        1 => Ok("rrc"),
        2 => Ok("rl"),
        3 => Ok("rr"),
        4 => Ok("sla"),
        5 => Ok("sra"),
        7 => Ok("srl"),
        _ => Err(Error::Unsupported("z80 undocumented shift opcode")),
    }
}

fn block_mnemonic(y: u8, z: u8) -> Result<&'static str> {
    match (y, z) {
        (4, 0) => Ok("ldi"),
        (4, 1) => Ok("cpi"),
        (4, 2) => Ok("ini"),
        (4, 3) => Ok("outi"),
        (5, 0) => Ok("ldd"),
        (5, 1) => Ok("cpd"),
        (5, 2) => Ok("ind"),
        (5, 3) => Ok("outd"),
        (6, 0) => Ok("ldir"),
        (6, 1) => Ok("cpir"),
        (6, 2) => Ok("inir"),
        (6, 3) => Ok("otir"),
        (7, 0) => Ok("lddr"),
        (7, 1) => Ok("cpdr"),
        (7, 2) => Ok("indr"),
        (7, 3) => Ok("otdr"),
        _ => Err(Error::Malformed("z80 block opcode")),
    }
}

fn index_pair(index: IndexReg) -> R16 {
    match index {
        IndexReg::Ix => R16::Ix,
        IndexReg::Iy => R16::Iy,
    }
}

impl RegisterKey {
    const fn name(self) -> &'static str {
        match self {
            Self::R8(R8::B) => "b",
            Self::R8(R8::C) => "c",
            Self::R8(R8::D) => "d",
            Self::R8(R8::E) => "e",
            Self::R8(R8::H) => "h",
            Self::R8(R8::L) => "l",
            Self::R8(R8::Mem) => "m",
            Self::R8(R8::A) => "a",
            Self::R16(R16::Bc) => "bc",
            Self::R16(R16::De) => "de",
            Self::R16(R16::Hl) => "hl",
            Self::R16(R16::Sp) => "sp",
            Self::R16(R16::Af) => "af",
            Self::R16(R16::Ix) => "ix",
            Self::R16(R16::Iy) => "iy",
            Self::R16(R16::AfAlt) => "af_alt",
            Self::I => "i",
            Self::R => "r",
        }
    }

    const fn class_name(self) -> &'static str {
        match self {
            Self::R8(_) => "r8",
            Self::R16(_) => "r16",
            Self::I | Self::R => "special",
        }
    }

    const fn index(self) -> u16 {
        match self {
            Self::R8(R8::B) | Self::R16(R16::Bc) | Self::I => 0,
            Self::R8(R8::C) | Self::R16(R16::De) | Self::R => 1,
            Self::R8(R8::D) | Self::R16(R16::Hl) => 2,
            Self::R8(R8::E) | Self::R16(R16::Sp) => 3,
            Self::R8(R8::H) | Self::R16(R16::Af) => 4,
            Self::R8(R8::L) | Self::R16(R16::Ix) => 5,
            Self::R8(R8::Mem) | Self::R16(R16::Iy) => 6,
            Self::R8(R8::A) | Self::R16(R16::AfAlt) => 7,
        }
    }
}

impl Condition {
    const fn name(self) -> &'static str {
        match self {
            Self::Nz => "nz",
            Self::Z => "z",
            Self::Nc => "nc",
            Self::C => "c",
            Self::Po => "po",
            Self::Pe => "pe",
            Self::P => "p",
            Self::M => "m",
        }
    }
}

impl Candidate {
    fn bytes(&self) -> Result<&[u8]> {
        self.bytes
            .get(..self.len)
            .ok_or(Error::ValueOutOfRange("z80 candidate length"))
    }
}

fn documented_candidates() -> Result<Vec<Candidate>> {
    let mut candidates = Vec::new();
    for opcode in 0_u8..=u8::MAX {
        if !matches!(opcode, 0xcb | 0xdd | 0xed | 0xfd) {
            candidates.push(Candidate {
                bytes: [opcode, 0x12, 0x34, 0x12],
                len: candidate_len([opcode, 0x12, 0x34, 0x12])?,
            });
        }
    }
    for opcode in 0_u8..=u8::MAX {
        candidates.push(Candidate {
            bytes: [0xcb, opcode, 0, 0],
            len: 2,
        });
    }
    for opcode in 0_u8..=u8::MAX {
        candidates.push(Candidate {
            bytes: [0xed, opcode, 0x34, 0x12],
            len: candidate_len([0xed, opcode, 0x34, 0x12])?,
        });
    }
    for prefix in [0xdd, 0xfd] {
        for opcode in 0_u8..=u8::MAX {
            if opcode == 0xcb {
                for sub_opcode in 0_u8..=u8::MAX {
                    candidates.push(Candidate {
                        bytes: [prefix, 0xcb, 0xfe, sub_opcode],
                        len: 4,
                    });
                }
            } else {
                candidates.push(Candidate {
                    bytes: [prefix, opcode, 0xfe, 0x12],
                    len: candidate_len([prefix, opcode, 0xfe, 0x12])?,
                });
            }
        }
    }
    Ok(candidates)
}

fn candidate_len(bytes: [u8; 4]) -> Result<usize> {
    let mut module = AsmModule::new(stratum_asm::AsmTarget::new(IsaFamily::Z80));
    Ok(decode_instruction(&mut module, &bytes)?.map_or(bytes.len(), |(_instruction, len)| len))
}

fn literal_slots(bytes: &[u8]) -> Result<Vec<Slot>> {
    let mut slots = Vec::new();
    let first = byte_at(bytes, 0)?;
    match first {
        0xcb => {}
        0xed => ed_literal_slots(bytes, &mut slots)?,
        0xdd | 0xfd => indexed_literal_slots(bytes, &mut slots)?,
        _ => base_literal_slots(bytes, &mut slots)?,
    }
    Ok(slots)
}

fn base_literal_slots(bytes: &[u8], slots: &mut Vec<Slot>) -> Result<()> {
    let opcode = byte_at(bytes, 0)?;
    match opcode {
        0x01 | 0x11 | 0x21 | 0x31 | 0x22 | 0x2a | 0x32 | 0x3a | 0xc2 | 0xc3 | 0xc4 | 0xca
        | 0xcc | 0xcd | 0xd2 | 0xd4 | 0xda | 0xdc | 0xe2 | 0xe4 | 0xea | 0xec | 0xf2 | 0xf4
        | 0xfa | 0xfc => slots.push(Slot {
            offset: 1,
            width: SlotWidth::Word,
        }),
        0x06 | 0x0e | 0x16 | 0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0xc6 | 0xce | 0xd3 | 0xd6
        | 0xdb | 0xde | 0xe6 | 0xee | 0xf6 | 0xfe => slots.push(Slot {
            offset: 1,
            width: SlotWidth::Byte,
        }),
        0x10 | 0x18 | 0x20 | 0x28 | 0x30 | 0x38 => slots.push(Slot {
            offset: 1,
            width: SlotWidth::SignedByte,
        }),
        _ => {}
    }
    Ok(())
}

fn ed_literal_slots(bytes: &[u8], slots: &mut Vec<Slot>) -> Result<()> {
    let opcode = byte_at(bytes, 1)?;
    if matches!(
        opcode,
        0x43 | 0x4b | 0x53 | 0x5b | 0x63 | 0x6b | 0x73 | 0x7b
    ) {
        slots.push(Slot {
            offset: 2,
            width: SlotWidth::Word,
        });
    }
    Ok(())
}

fn indexed_literal_slots(bytes: &[u8], slots: &mut Vec<Slot>) -> Result<()> {
    let opcode = byte_at(bytes, 1)?;
    if opcode == 0xcb {
        slots.push(Slot {
            offset: 2,
            width: SlotWidth::SignedByte,
        });
        return Ok(());
    }
    match opcode {
        0x21 | 0x22 | 0x2a => slots.push(Slot {
            offset: 2,
            width: SlotWidth::Word,
        }),
        0x34 | 0x35 | 0x46 | 0x4e | 0x56 | 0x5e | 0x66 | 0x6e | 0x70 | 0x71 | 0x72 | 0x73
        | 0x74 | 0x75 | 0x77 | 0x7e | 0x86 | 0x8e | 0x96 | 0x9e | 0xa6 | 0xae | 0xb6 | 0xbe => {
            slots.push(Slot {
                offset: 2,
                width: SlotWidth::SignedByte,
            });
        }
        0x36 => {
            slots.push(Slot {
                offset: 2,
                width: SlotWidth::SignedByte,
            });
            slots.push(Slot {
                offset: 3,
                width: SlotWidth::Byte,
            });
        }
        _ => {}
    }
    Ok(())
}

fn match_operands(
    module: &AsmModule,
    pattern_module: &AsmModule,
    operands: &[Operand],
    patterns: &[Operand],
    bytes: &[u8],
    slots: &[Slot],
) -> Result<Option<Vec<i128>>> {
    if operands.len() != patterns.len() {
        return Ok(None);
    }
    let mut wildcards = Vec::new();
    for slot in slots {
        wildcards.push(slot_value(bytes, *slot)?);
    }
    let mut captures = Vec::new();
    let mut wildcard_index = 0_usize;
    for (operand, pattern) in operands.iter().zip(patterns) {
        if !match_operand(
            module,
            pattern_module,
            operand,
            pattern,
            &wildcards,
            &mut wildcard_index,
            &mut captures,
        )? {
            return Ok(None);
        }
    }
    if wildcard_index == wildcards.len() {
        Ok(Some(captures))
    } else {
        Ok(None)
    }
}

fn match_operand(
    module: &AsmModule,
    pattern_module: &AsmModule,
    operand: &Operand,
    pattern: &Operand,
    wildcards: &[i128],
    wildcard_index: &mut usize,
    captures: &mut Vec<i128>,
) -> Result<bool> {
    match (operand, pattern) {
        (Operand::Register(actual), Operand::Register(expected)) => {
            same_register(module, pattern_module, actual, expected)
        }
        (Operand::ConditionCode(actual), Operand::ConditionCode(expected)) => Ok(module
            .resolve(*actual)?
            .eq_ignore_ascii_case(pattern_module.resolve(*expected)?)),
        (
            Operand::Immediate(actual) | Operand::Expression(actual),
            Operand::Immediate(expected) | Operand::Expression(expected),
        ) => match_expr(actual, expected, wildcards, wildcard_index, captures),
        (Operand::Memory(actual), Operand::Memory(expected)) => match_memory(
            module,
            pattern_module,
            actual,
            expected,
            wildcards,
            wildcard_index,
            captures,
        ),
        (
            Operand::TargetSpecific {
                kind: actual_kind,
                fields: actual_fields,
            },
            Operand::TargetSpecific {
                kind: expected_kind,
                fields: expected_fields,
            },
        ) => {
            if !module
                .resolve(*actual_kind)?
                .eq_ignore_ascii_case(pattern_module.resolve(*expected_kind)?)
            {
                return Ok(false);
            }
            if actual_fields.len() != expected_fields.len() {
                return Ok(false);
            }
            let pm = pattern_module;
            for (actual, expected) in actual_fields.iter().zip(expected_fields) {
                let wi = &mut *wildcard_index;
                let out = &mut *captures;
                let fields_match = match_operand(module, pm, actual, expected, wildcards, wi, out)?;
                if !fields_match {
                    return Ok(false);
                }
            }
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn match_memory(
    module: &AsmModule,
    pattern_module: &AsmModule,
    actual: &MemoryOperand,
    expected: &MemoryOperand,
    wildcards: &[i128],
    wildcard_index: &mut usize,
    captures: &mut Vec<i128>,
) -> Result<bool> {
    if actual.scale != expected.scale {
        return Ok(false);
    }
    let actual_base = actual.base.as_ref();
    let expected_base = expected.base.as_ref();
    if !same_optional_register(module, pattern_module, actual_base, expected_base)? {
        return Ok(false);
    }
    let actual_index = actual.index.as_ref();
    let expected_index = expected.index.as_ref();
    if !same_optional_register(module, pattern_module, actual_index, expected_index)? {
        return Ok(false);
    }
    match (&actual.displacement, &expected.displacement) {
        (Some(actual), Some(expected)) => {
            match_expr(actual, expected, wildcards, wildcard_index, captures)
        }
        (None, None) => Ok(true),
        _ => Ok(false),
    }
}

fn match_expr(
    actual: &Expr,
    expected: &Expr,
    wildcards: &[i128],
    wildcard_index: &mut usize,
    captures: &mut Vec<i128>,
) -> Result<bool> {
    let expected_value = expr_value(expected, "z80 expected expression")?;
    if let Some(wildcard) = wildcards.get(*wildcard_index)
        && *wildcard == expected_value
    {
        captures.push(expr_value(actual, "z80 instruction operand")?);
        *wildcard_index = wildcard_index.saturating_add(1);
        return Ok(true);
    }
    Ok(expr_value(actual, "z80 instruction operand")? == expected_value)
}

fn same_optional_register(
    module: &AsmModule,
    pattern_module: &AsmModule,
    actual: Option<&Register>,
    expected: Option<&Register>,
) -> Result<bool> {
    match (actual, expected) {
        (Some(actual), Some(expected)) => same_register(module, pattern_module, actual, expected),
        (None, None) => Ok(true),
        _ => Ok(false),
    }
}

fn same_register(
    module: &AsmModule,
    pattern_module: &AsmModule,
    actual: &Register,
    expected: &Register,
) -> Result<bool> {
    let actual = register_key(module, actual)?;
    let expected = register_key(pattern_module, expected)?;
    Ok(actual == expected)
}

fn register_key(module: &AsmModule, register: &Register) -> Result<RegisterKey> {
    let name = module.resolve(register.name)?;
    if let Some(key) = register_name(name) {
        return Ok(key);
    }
    if let (Some(class), Some(index)) = (register.class, register.index) {
        let class = module.resolve(class)?;
        return if class.eq_ignore_ascii_case("r8") {
            r8_from_index(index).map(RegisterKey::R8)
        } else if class.eq_ignore_ascii_case("r16") {
            r16_from_index(index).map(RegisterKey::R16)
        } else if class.eq_ignore_ascii_case("special") {
            special_register_from_index(index)
        } else {
            Err(Error::Malformed("z80 register"))
        };
    }
    Err(Error::Malformed("z80 register"))
}

fn special_register_from_index(index: u16) -> Result<RegisterKey> {
    match index {
        0 => Ok(RegisterKey::I),
        1 => Ok(RegisterKey::R),
        _ => Err(Error::ValueOutOfRange("z80 special register")),
    }
}

fn register_name(name: &str) -> Option<RegisterKey> {
    let name = name.trim_start_matches(['%', '$']);
    if matches_kind(name, &["b"]) {
        Some(RegisterKey::R8(R8::B))
    } else if matches_kind(name, &["c"]) {
        Some(RegisterKey::R8(R8::C))
    } else if matches_kind(name, &["d"]) {
        Some(RegisterKey::R8(R8::D))
    } else if matches_kind(name, &["e"]) {
        Some(RegisterKey::R8(R8::E))
    } else if matches_kind(name, &["h"]) {
        Some(RegisterKey::R8(R8::H))
    } else if matches_kind(name, &["l"]) {
        Some(RegisterKey::R8(R8::L))
    } else if matches_kind(name, &["a", "acc", "accumulator"]) {
        Some(RegisterKey::R8(R8::A))
    } else if matches_kind(name, &["bc"]) {
        Some(RegisterKey::R16(R16::Bc))
    } else if matches_kind(name, &["de"]) {
        Some(RegisterKey::R16(R16::De))
    } else if matches_kind(name, &["hl"]) {
        Some(RegisterKey::R16(R16::Hl))
    } else if matches_kind(name, &["sp"]) {
        Some(RegisterKey::R16(R16::Sp))
    } else if matches_kind(name, &["af"]) {
        Some(RegisterKey::R16(R16::Af))
    } else if matches_kind(name, &["ix"]) {
        Some(RegisterKey::R16(R16::Ix))
    } else if matches_kind(name, &["iy"]) {
        Some(RegisterKey::R16(R16::Iy))
    } else if matches_kind(name, &["af'", "af′", "af_alt", "afprime", "af_prime"]) {
        Some(RegisterKey::R16(R16::AfAlt))
    } else if matches_kind(name, &["i"]) {
        Some(RegisterKey::I)
    } else if matches_kind(name, &["r"]) {
        Some(RegisterKey::R)
    } else {
        None
    }
}

fn r8_from_index(index: u16) -> Result<R8> {
    match index {
        0 => Ok(R8::B),
        1 => Ok(R8::C),
        2 => Ok(R8::D),
        3 => Ok(R8::E),
        4 => Ok(R8::H),
        5 => Ok(R8::L),
        7 => Ok(R8::A),
        _ => Err(Error::ValueOutOfRange("z80 r8 register")),
    }
}

fn r16_from_index(index: u16) -> Result<R16> {
    match index {
        0 => Ok(R16::Bc),
        1 => Ok(R16::De),
        2 => Ok(R16::Hl),
        3 => Ok(R16::Sp),
        4 => Ok(R16::Af),
        5 => Ok(R16::Ix),
        6 => Ok(R16::Iy),
        7 => Ok(R16::AfAlt),
        _ => Err(Error::ValueOutOfRange("z80 r16 register")),
    }
}

fn slot_value(bytes: &[u8], slot: Slot) -> Result<i128> {
    match slot.width {
        SlotWidth::Byte => Ok(i128::from(byte_at(bytes, slot.offset)?)),
        SlotWidth::SignedByte => {
            let value = byte_at(bytes, slot.offset)?;
            Ok(i128::from(i8::from_ne_bytes([value])))
        }
        SlotWidth::Word => Ok(i128::from(word_at(bytes, slot.offset)?)),
    }
}

fn patch_candidate(bytes: &[u8], slots: &[Slot], values: &[i128]) -> Result<Vec<u8>> {
    if slots.len() != values.len() {
        return Err(Error::Malformed("z80 instruction operand count"));
    }
    let mut encoded = bytes.to_vec();
    for (slot, value) in slots.iter().zip(values) {
        match slot.width {
            SlotWidth::Byte => {
                let byte = byte_value(*value, "z80 byte operand")?;
                *encoded
                    .get_mut(slot.offset)
                    .ok_or(Error::ValueOutOfRange("z80 byte slot"))? = byte;
            }
            SlotWidth::SignedByte => {
                let byte = signed_byte_value(*value, "z80 signed byte operand")?;
                *encoded
                    .get_mut(slot.offset)
                    .ok_or(Error::ValueOutOfRange("z80 displacement slot"))? = byte;
            }
            SlotWidth::Word => {
                let [lo, hi] = word_value(*value, "z80 word operand")?.to_le_bytes();
                *encoded
                    .get_mut(slot.offset)
                    .ok_or(Error::ValueOutOfRange("z80 word slot"))? = lo;
                let next = slot
                    .offset
                    .checked_add(1)
                    .ok_or(Error::ValueOutOfRange("z80 word slot"))?;
                *encoded
                    .get_mut(next)
                    .ok_or(Error::ValueOutOfRange("z80 word slot"))? = hi;
            }
        }
    }
    Ok(encoded)
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn byte_value(value: i128, what: &'static str) -> Result<u8> {
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn raw_byte_value(value: i128, what: &'static str) -> Result<u8> {
    if !(-128..=255).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let [low, ..] = value.to_le_bytes();
    Ok(low)
}

fn signed_byte_value(value: i128, what: &'static str) -> Result<u8> {
    let value = i8::try_from(value).map_err(|_| Error::ValueOutOfRange(what))?;
    Ok(value.to_ne_bytes()[0])
}

fn word_value(value: i128, what: &'static str) -> Result<u16> {
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn matches_kind(name: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| name.eq_ignore_ascii_case(choice))
}

#[cfg(test)]
mod tests {
    use super::{DOCUMENTED_FORMS, backend, documented_candidates, literal_slots};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSectionId, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily,
        MemoryOperand, Operand, Register, TargetBackend,
    };

    macro_rules! must {
        ($result:expr $(,)?) => {
            $result.expect("test helper expected Ok")
        };
    }

    macro_rules! some {
        ($option:expr $(,)?) => {
            $option.expect("test helper expected Some")
        };
    }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Z80))
    }

    fn reg(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Operand {
        Operand::Register(register(module, name, class, index))
    }

    fn register(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: Some(must!(module.intern(class))),
            index: Some(index),
        }
    }

    fn bare_register(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: must!(module.intern(name)),
            class: None,
            index: None,
        }
    }

    const SOURCE_ROOT_MNEMONIC_ROWS: [&str; 16] = [
        "nop ld ld inc inc dec ld rlca ex add ld dec inc dec ld rrca",
        "djnz ld ld inc inc dec ld rla jr add ld dec inc dec ld rra",
        "jr ld ld inc inc dec ld daa jr add ld dec inc dec ld cpl",
        "jr ld ld inc inc dec ld scf jr add ld dec inc dec ld ccf",
        "ld ld ld ld ld ld ld ld ld ld ld ld ld ld ld ld",
        "ld ld ld ld ld ld ld ld ld ld ld ld ld ld ld ld",
        "ld ld ld ld ld ld ld ld ld ld ld ld ld ld ld ld",
        "ld ld ld ld ld ld halt ld ld ld ld ld ld ld ld ld",
        "add add add add add add add add adc adc adc adc adc adc adc adc",
        "sub sub sub sub sub sub sub sub sbc sbc sbc sbc sbc sbc sbc sbc",
        "and and and and and and and and xor xor xor xor xor xor xor xor",
        "or or or or or or or or cp cp cp cp cp cp cp cp",
        "ret pop jp jp call push add rst ret ret jp - call call adc rst",
        "ret pop jp out call push sub rst ret exx jp in call - sbc rst",
        "ret pop jp ex call push and rst ret jp jp ex call - xor rst",
        "ret pop jp di call push or rst ret ld jp ei call - cp rst",
    ];

    fn source_root_form(opcode: u8) -> Option<(&'static str, usize)> {
        let row = SOURCE_ROOT_MNEMONIC_ROWS.get(usize::from(opcode >> 4))?;
        let mnemonic = row.split_whitespace().nth(usize::from(opcode & 0x0f))?;
        if mnemonic == "-" {
            None
        } else {
            Some((mnemonic, source_root_len(opcode)))
        }
    }

    const fn source_root_len(opcode: u8) -> usize {
        match opcode {
            0x01 | 0x11 | 0x21 | 0x31 | 0x22 | 0x2a | 0x32 | 0x3a | 0xc2 | 0xc3 | 0xc4 | 0xca
            | 0xcc | 0xcd | 0xd2 | 0xd4 | 0xda | 0xdc | 0xe2 | 0xe4 | 0xea | 0xec | 0xf2 | 0xf4
            | 0xfa | 0xfc => 3,
            0x06 | 0x0e | 0x10 | 0x16 | 0x18 | 0x1e | 0x20 | 0x26 | 0x28 | 0x2e | 0x30 | 0x36
            | 0x38 | 0x3e | 0xc6 | 0xce | 0xd3 | 0xd6 | 0xdb | 0xde | 0xe6 | 0xee | 0xf6 | 0xfe => {
                2
            }
            _ => 1,
        }
    }

    fn source_cb_mnemonic(opcode: u8) -> Option<&'static str> {
        let x = opcode >> 6;
        let y = (opcode >> 3) & 7;
        match x {
            0 => ["rlc", "rrc", "rl", "rr", "sla", "sra", "", "srl"]
                .get(usize::from(y))
                .copied()
                .filter(|mnemonic| !mnemonic.is_empty()),
            1 => Some("bit"),
            2 => Some("res"),
            _ => Some("set"),
        }
    }

    fn source_ed_form(opcode: u8) -> Option<(&'static str, usize)> {
        let x = opcode >> 6;
        let y = (opcode >> 3) & 7;
        let z = opcode & 7;
        let q = y & 1;
        let mnemonic = if x == 1 {
            match z {
                0 if y != 6 => Some("in"),
                1 if y != 6 => Some("out"),
                2 if q == 0 => Some("sbc"),
                2 => Some("adc"),
                3 => Some("ld"),
                4 if y == 0 => Some("neg"),
                5 if y == 0 => Some("retn"),
                5 if y == 1 => Some("reti"),
                6 if matches!(y, 0 | 2 | 3) => Some("im"),
                7 if y <= 3 => Some("ld"),
                7 if y == 4 => Some("rrd"),
                7 if y == 5 => Some("rld"),
                _ => None,
            }
        } else if x == 2 && (4..=7).contains(&y) && z <= 3 {
            [
                "ldi", "cpi", "ini", "outi", "ldd", "cpd", "ind", "outd", "ldir", "cpir", "inir",
                "otir", "lddr", "cpdr", "indr", "otdr",
            ]
            .get(usize::from((y - 4) * 4 + z))
            .copied()
        } else {
            None
        }?;
        Some((mnemonic, if x == 1 && z == 3 { 4 } else { 2 }))
    }

    #[expect(
        clippy::many_single_char_names,
        reason = "x/y/z/p/q are the field names used by the independent Z80 source mask"
    )]
    fn source_indexed_form(opcode: u8) -> Option<(&'static str, usize)> {
        let x = opcode >> 6;
        let y = (opcode >> 3) & 7;
        let z = opcode & 7;
        let p = y >> 1;
        let q = y & 1;
        match x {
            0 => match z {
                1 if p == 2 && q == 0 => Some(("ld", 4)),
                1 if q == 1 => Some(("add", 2)),
                2 if matches!(y, 4 | 5) => Some(("ld", 4)),
                3 if p == 2 && q == 0 => Some(("inc", 2)),
                3 if p == 2 => Some(("dec", 2)),
                4 if y == 6 => Some(("inc", 3)),
                5 if y == 6 => Some(("dec", 3)),
                6 if y == 6 => Some(("ld", 4)),
                _ => None,
            },
            1 if opcode != 0x76 && (y == 6 || z == 6) => Some(("ld", 3)),
            2 if z == 6 => ["add", "adc", "sub", "sbc", "and", "xor", "or", "cp"]
                .get(usize::from(y))
                .copied()
                .map(|mnemonic| (mnemonic, 3)),
            3 => match z {
                1 if p == 2 && q == 0 => Some(("pop", 2)),
                1 if p == 2 => Some(("jp", 2)),
                1 if p == 3 && q == 1 => Some(("ld", 2)),
                3 if y == 4 => Some(("ex", 2)),
                5 if p == 2 && q == 0 => Some(("push", 2)),
                _ => None,
            },
            _ => None,
        }
    }

    fn source_indexed_cb_mnemonic(opcode: u8) -> Option<&'static str> {
        if opcode & 7 == 6 {
            source_cb_mnemonic(opcode)
        } else {
            None
        }
    }

    fn canonical_reencoding(bytes: &[u8]) -> Vec<u8> {
        match bytes {
            [0xed, 0x63, lo, hi] => vec![0x22, *lo, *hi],
            [0xed, 0x6b, lo, hi] => vec![0x2a, *lo, *hi],
            _ => bytes.to_vec(),
        }
    }

    fn assert_source_entry(
        backend: super::Backend,
        module: &mut AsmModule,
        bytes: &[u8],
        expected: Option<&str>,
        expected_len: usize,
    ) {
        for prefix_len in 0..expected_len {
            let prefix = some!(bytes.get(..prefix_len));
            assert!(
                must!(backend.decode_instruction(module, prefix)).is_none(),
                "prefix {prefix_len} unexpectedly decoded for {bytes:02x?}"
            );
        }
        let mut input = bytes.to_vec();
        input.push(0xa5);
        let (instruction, len) = some!(must!(backend.decode_instruction(module, &input)));
        assert_eq!(len, expected_len, "wrong length for {bytes:02x?}");
        let mnemonic = must!(module.resolve(instruction.mnemonic));
        assert_eq!(
            mnemonic,
            expected.unwrap_or("insn"),
            "wrong form for {bytes:02x?}"
        );
        assert_eq!(
            some!(instruction.encoding.as_ref()).bytes,
            some!(input.get(..expected_len)),
            "wrong cached bytes for {bytes:02x?}"
        );
        if expected.is_some() {
            assert_eq!(instruction.features, [] as [stratum_asm::Symbol; 0]);
        } else {
            assert_eq!(instruction.features.len(), 1);
            assert_eq!(
                must!(module.resolve(*some!(instruction.features.first()))),
                "raw"
            );
        }
    }

    fn encode_named(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let mnemonic = module.intern(mnemonic)?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        backend().encode_instruction(module, &instruction)
    }

    #[inline(never)]
    fn indexed_memory(module: &mut AsmModule, index: &str, displacement: i128) -> Operand {
        let mut memory = MemoryOperand::new();
        let register_index = if index.eq_ignore_ascii_case("ix") {
            5
        } else {
            6
        };
        memory.base = Some(register(module, index, "r16", register_index));
        memory.displacement = Some(Expr::Integer(displacement));
        Operand::Memory(memory)
    }

    #[test]
    fn metadata_reports_raw_lossless_z80_support() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Z80);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        let metadata = backend.metadata();
        assert_eq!(metadata.instruction_forms, 699);
        assert_eq!(metadata.features, ["base", "cb", "ed", "ix", "iy", "raw"]);
        assert_eq!(
            metadata.operand_kinds,
            [
                "register",
                "immediate",
                "expression",
                "memory",
                "condition_code",
                "target_specific"
            ]
        );
        assert_eq!(metadata.provenance.len(), 2);
        assert_eq!(
            some!(metadata.provenance.get(1)).license,
            "Apache-2.0 OR MIT"
        );
        let mut module = module();
        let iy = core::hint::black_box(indexed_memory)(&mut module, "iy", 0);
        assert!(matches!(iy, Operand::Memory(_)));
    }

    #[test]
    fn every_source_opcode_space_matches_the_primary_manual() {
        let backend = backend();
        let mut module = module();

        let mut root_count = 0_usize;
        for opcode in u8::MIN..=u8::MAX {
            if let Some((mnemonic, len)) = source_root_form(opcode) {
                assert_source_entry(
                    backend,
                    &mut module,
                    &[opcode, 0x34, 0x12],
                    Some(mnemonic),
                    len,
                );
                root_count += 1;
            } else {
                assert!(matches!(opcode, 0xcb | 0xdd | 0xed | 0xfd));
            }
        }
        assert_eq!(root_count, 252);

        let mut cb_count = 0_usize;
        for opcode in u8::MIN..=u8::MAX {
            let expected = source_cb_mnemonic(opcode);
            assert_source_entry(backend, &mut module, &[0xcb, opcode], expected, 2);
            cb_count += usize::from(expected.is_some());
        }
        assert_eq!(cb_count, 248);

        let mut ed_count = 0_usize;
        for opcode in u8::MIN..=u8::MAX {
            let expected = source_ed_form(opcode);
            let (mnemonic, len) =
                expected.map_or((None, 2), |(mnemonic, len)| (Some(mnemonic), len));
            assert_source_entry(
                backend,
                &mut module,
                &[0xed, opcode, 0x34, 0x12],
                mnemonic,
                len,
            );
            ed_count += usize::from(expected.is_some());
        }
        assert_eq!(ed_count, 58);

        let mut indexed_count = 0_usize;
        let mut indexed_bit_count = 0_usize;
        for prefix in [0xdd, 0xfd] {
            for opcode in u8::MIN..=u8::MAX {
                if opcode == 0xcb {
                    continue;
                }
                let expected = source_indexed_form(opcode);
                let (mnemonic, len) =
                    expected.map_or((None, 2), |(mnemonic, len)| (Some(mnemonic), len));
                assert_source_entry(
                    backend,
                    &mut module,
                    &[prefix, opcode, 0x80, 0xff],
                    mnemonic,
                    len,
                );
                indexed_count += usize::from(expected.is_some());
            }
            for opcode in u8::MIN..=u8::MAX {
                let expected = source_indexed_cb_mnemonic(opcode);
                assert_source_entry(
                    backend,
                    &mut module,
                    &[prefix, 0xcb, 0x80, opcode],
                    expected,
                    4,
                );
                indexed_bit_count += usize::from(expected.is_some());
            }
        }
        assert_eq!(indexed_count, 78);
        assert_eq!(indexed_bit_count, 62);
        assert_eq!(
            root_count + cb_count + ed_count + indexed_count + indexed_bit_count,
            DOCUMENTED_FORMS
        );
    }

    #[test]
    fn documented_candidate_count_matches_metadata() {
        let backend = backend();
        let mut module = module();
        let mut count = 0_usize;
        for candidate in must!(documented_candidates()) {
            let (instruction, len) = some!(must!(
                backend.decode_instruction(&mut module, must!(candidate.bytes())),
            ));
            if must!(module.resolve(instruction.mnemonic)) != "insn" {
                assert_eq!(len, candidate.len);
                count = count.saturating_add(1);
            }
        }
        assert_eq!(count, DOCUMENTED_FORMS);
    }

    #[test]
    fn every_documented_candidate_reencodes_from_operands() {
        let backend = backend();
        let mut module = module();
        for candidate in must!(documented_candidates()) {
            let (mut instruction, len) = some!(must!(
                backend.decode_instruction(&mut module, must!(candidate.bytes())),
            ));
            if must!(module.resolve(instruction.mnemonic)) == "insn" {
                continue;
            }
            assert_eq!(len, candidate.len);
            let cached = some!(instruction.encoding.as_ref());
            assert_eq!(
                cached.canonical,
                super::documented_encoding_is_canonical(must!(candidate.bytes()))
            );
            instruction.encoding = None;
            let encoded = must!(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, canonical_reencoding(must!(candidate.bytes())));
            assert!(literal_slots(&encoded).is_ok());
        }
    }

    #[test]
    fn decodes_and_encodes_representative_core_forms() {
        let backend = backend();
        let mut module = module();
        for (bytes, mnemonic) in [
            (&[0x00][..], "nop"),
            (&[0x21, 0x34, 0x12][..], "ld"),
            (&[0x22, 0x34, 0x12][..], "ld"),
            (&[0x18, 0xfe][..], "jr"),
            (&[0xcd, 0x34, 0x12][..], "call"),
            (&[0xcb, 0x7e][..], "bit"),
            (&[0xed, 0xb0][..], "ldir"),
            (&[0xdd, 0x86, 0xfe][..], "add"),
            (&[0xfd, 0xcb, 0xfe, 0xc6][..], "set"),
        ] {
            let (mut instruction, len) =
                some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(must!(module.resolve(instruction.mnemonic)), mnemonic);
            instruction.encoding = None;
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }
    }

    #[test]
    fn hand_authored_operands_encode() {
        let backend = backend();
        let mut module = module();

        let ld = must!(module.intern("ld"));
        let mut instruction = Instruction::new(0, ld);
        instruction.operands.push(reg(&mut module, "hl", "r16", 2));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1234)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0x21, 0x34, 0x12]
        );

        let mut memory = MemoryOperand::new();
        memory.base = Some(register(&mut module, "ix", "r16", 5));
        memory.displacement = Some(Expr::Integer(-2));
        let add = must!(module.intern("add"));
        let mut instruction = Instruction::new(0, add);
        instruction.operands.push(reg(&mut module, "a", "r8", 7));
        instruction.operands.push(Operand::Memory(memory));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xdd, 0x86, 0xfe]
        );

        let out = must!(module.intern("out"));
        let port = Operand::TargetSpecific {
            kind: must!(module.intern("port")),
            fields: vec![Operand::Immediate(Expr::Integer(0x80))],
        };
        let mut instruction = Instruction::new(0, out);
        instruction.operands.push(port);
        instruction.operands.push(reg(&mut module, "a", "r8", 7));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xd3, 0x80]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "Table 4 endpoint and adjacent rejection cases are kept together"
    )]
    fn aliases_and_numeric_domains_follow_table_four() {
        let mut module = module();

        let a = reg(&mut module, "A", "r8", 7);
        assert_eq!(
            must!(encode_named(
                &mut module,
                "LD",
                vec![a, Operand::Immediate(Expr::Integer(0))]
            )),
            [0x3e, 0x00]
        );
        let a = reg(&mut module, "a", "r8", 7);
        assert_eq!(
            must!(encode_named(
                &mut module,
                "ld",
                vec![a, Operand::Immediate(Expr::Integer(255))]
            )),
            [0x3e, 0xff]
        );
        for value in [-1, 256] {
            let a = reg(&mut module, "a", "r8", 7);
            assert!(
                encode_named(
                    &mut module,
                    "ld",
                    vec![a, Operand::Immediate(Expr::Integer(value))]
                )
                .is_err()
            );
        }

        for (value, expected) in [(0, [0x21, 0x00, 0x00]), (65535, [0x21, 0xff, 0xff])] {
            let hl = reg(&mut module, "hl", "r16", 2);
            assert_eq!(
                must!(encode_named(
                    &mut module,
                    "ld",
                    vec![hl, Operand::Immediate(Expr::Integer(value))]
                )),
                expected
            );
        }
        for value in [-1, 65536] {
            let hl = reg(&mut module, "hl", "r16", 2);
            assert!(
                encode_named(
                    &mut module,
                    "ld",
                    vec![hl, Operand::Immediate(Expr::Integer(value))]
                )
                .is_err()
            );
        }

        for (value, encoded) in [(-128, 0x80), (127, 0x7f)] {
            let a = reg(&mut module, "a", "r8", 7);
            let memory = indexed_memory(&mut module, "ix", value);
            assert_eq!(
                must!(encode_named(&mut module, "ld", vec![a, memory])),
                [0xdd, 0x7e, encoded]
            );
            assert_eq!(
                must!(encode_named(
                    &mut module,
                    "jr",
                    vec![Operand::Immediate(Expr::Integer(value))]
                )),
                [0x18, encoded]
            );
        }
        for value in [-129, 128] {
            let a = reg(&mut module, "a", "r8", 7);
            let memory = indexed_memory(&mut module, "ix", value);
            assert!(encode_named(&mut module, "ld", vec![a, memory]).is_err());
            assert!(
                encode_named(
                    &mut module,
                    "jr",
                    vec![Operand::Immediate(Expr::Integer(value))]
                )
                .is_err()
            );
        }

        for (bit, encoded) in [(0, 0x40), (7, 0x78)] {
            let b = reg(&mut module, "b", "r8", 0);
            assert_eq!(
                must!(encode_named(
                    &mut module,
                    "bit",
                    vec![Operand::Immediate(Expr::Integer(bit)), b]
                )),
                [0xcb, encoded]
            );
        }
        for bit in [-1, 8] {
            let b = reg(&mut module, "b", "r8", 0);
            assert!(
                encode_named(
                    &mut module,
                    "bit",
                    vec![Operand::Immediate(Expr::Integer(bit)), b]
                )
                .is_err()
            );
        }

        for (vector, opcode) in [(0, 0xc7), (56, 0xff)] {
            assert_eq!(
                must!(encode_named(
                    &mut module,
                    "rst",
                    vec![Operand::Immediate(Expr::Integer(vector))]
                )),
                [opcode]
            );
        }
        for vector in [1, 64] {
            assert!(
                encode_named(
                    &mut module,
                    "rst",
                    vec![Operand::Immediate(Expr::Integer(vector))]
                )
                .is_err()
            );
        }

        for alternate in ["AF'", "AF′"] {
            let af = Operand::Register(bare_register(&mut module, "af"));
            let af_alt = Operand::Register(bare_register(&mut module, alternate));
            assert_eq!(
                must!(encode_named(&mut module, "EX", vec![af, af_alt])),
                [0x08]
            );
        }
        assert!(encode_named(&mut module, "mov", vec![]).is_err());

        for (value, encoded) in [(-128, 0x80), (255, 0xff)] {
            assert_eq!(
                must!(encode_named(
                    &mut module,
                    "DB",
                    vec![Operand::Immediate(Expr::Integer(value))]
                )),
                [encoded]
            );
        }
        for value in [-129, 256] {
            assert!(
                encode_named(
                    &mut module,
                    "db",
                    vec![Operand::Immediate(Expr::Integer(value))]
                )
                .is_err()
            );
        }
    }

    #[test]
    fn undocumented_or_reserved_prefixes_round_trip_as_raw() {
        let backend = backend();
        let mut module = module();
        for bytes in [
            &[0xcb, 0x30][..],
            &[0xed, 0x00][..],
            &[0xdd, 0x24][..],
            &[0xfd, 0xcb, 0x12, 0x00][..],
        ] {
            let (instruction, len) = some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(must!(module.resolve(instruction.mnemonic)), "insn");
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }
    }

    #[test]
    fn raw_instruction_aliases_encode_immediate_bytes() {
        let backend = backend();
        let mut module = module();
        for mnemonic in ["insn", ".byte", ".db", ".inst"] {
            let mut instruction = Instruction::new(0, must!(module.intern(mnemonic)));
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(-1)));
            instruction
                .operands
                .push(Operand::Expression(Expr::Integer(0x34)));
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                [0xff, 0x34]
            );
        }

        let mut instruction = Instruction::new(0, must!(module.intern("insn")));
        assert!(backend.encode_instruction(&module, &instruction).is_err());
        instruction
            .operands
            .push(Operand::Opaque(must!(module.intern("x"))));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let mut instruction = Instruction::new(0, must!(module.intern("insn")));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1_0000)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let mut instruction = Instruction::new(0, must!(module.intern("insn")));
        instruction
            .operands
            .push(Operand::Expression(Expr::Symbol(must!(
                module.intern("label"),
            ))));
        assert!(backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn existing_encoding_bytes_are_preserved() {
        let backend = backend();
        let mut module = module();
        let mut instruction = Instruction::new(0, must!(module.intern("nop")));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0xed, 0xff],
            canonical: false,
        });
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xed, 0xff]
        );
    }

    #[test]
    fn incomplete_sequences_return_none() {
        let backend = backend();
        let mut module = module();
        for bytes in [
            &[][..],
            &[0x10][..],
            &[0x18][..],
            &[0x20][..],
            &[0x01, 0x34][..],
            &[0x06][..],
            &[0xcb][..],
            &[0xed][..],
            &[0xed, 0x43, 0x34][..],
            &[0xdd][..],
            &[0xdd, 0xcb, 0x01][..],
            &[0xdd, 0x21, 0x34][..],
            &[0xdd, 0x22, 0x34][..],
            &[0xdd, 0x2a, 0x34][..],
            &[0xdd, 0x34][..],
            &[0xdd, 0x35][..],
            &[0xdd, 0x36, 0x01][..],
            &[0xdd, 0x46][..],
            &[0xdd, 0x86][..],
            &[0xfd][..],
            &[0xfd, 0xcb, 0x01][..],
        ] {
            assert!(must!(backend.decode_instruction(&mut module, bytes)).is_none());
        }
    }

    #[test]
    fn every_truncated_root_form_returns_none() {
        let mut module = module();
        for bytes in [
            &[0x22, 0x34][..],
            &[0x2a, 0x34][..],
            &[0x32, 0x34][..],
            &[0x3a, 0x34][..],
            &[0xc2, 0x34][..],
            &[0xc3, 0x34][..],
            &[0xc4, 0x34][..],
            &[0xcd, 0x34][..],
            &[0xc6][..],
            &[0xd3][..],
            &[0xdb][..],
        ] {
            assert!(must!(super::decode_instruction(&mut module, bytes)).is_none());
        }
    }

    #[test]
    fn sparse_private_decode_paths_round_trip_as_raw() {
        let mut module = module();
        for (result, expected_len) in [
            (
                super::decode_base_control(&mut module, 1, 3, 0, 1, &[0xcb]),
                1,
            ),
            (
                super::decode_base_control(&mut module, 3, 5, 1, 1, &[0xdd]),
                1,
            ),
        ] {
            let (instruction, len) = must!(result);
            assert_eq!(len, expected_len);
            assert_eq!(must!(module.resolve(instruction.mnemonic)), "insn");
        }
        for (result, expected_len) in [
            (super::decode_ed(&mut module, &[0xed, 0x4e]), 2),
            (super::decode_ed(&mut module, &[0xed, 0x77]), 2),
            (super::decode_ed(&mut module, &[0xed, 0x4c]), 2),
            (
                super::decode_indexed(&mut module, &[0xdd, 0xc0], super::IndexReg::Ix),
                2,
            ),
            (
                super::decode_indexed(&mut module, &[0xdd, 0x80], super::IndexReg::Ix),
                2,
            ),
        ] {
            let (instruction, len) = some!(must!(result));
            assert_eq!(len, expected_len);
            assert_eq!(must!(module.resolve(instruction.mnemonic)), "insn");
        }
    }

    #[test]
    fn documented_ed_load_aliases_decode_and_normalize_canonically() {
        let backend = backend();
        let mut module = module();
        for (bytes, canonical) in [
            (&[0xed, 0x63, 0x34, 0x12][..], &[0x22, 0x34, 0x12][..]),
            (&[0xed, 0x6b, 0x34, 0x12][..], &[0x2a, 0x34, 0x12][..]),
        ] {
            let (mut instruction, len) =
                some!(must!(backend.decode_instruction(&mut module, bytes)));
            assert_eq!(len, 4);
            assert_eq!(must!(module.resolve(instruction.mnemonic)), "ld");
            assert!(!some!(instruction.encoding.as_ref()).canonical);
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                bytes
            );
            instruction.encoding = None;
            assert_eq!(
                must!(backend.encode_instruction(&module, &instruction)),
                canonical
            );
        }
    }

    #[test]
    fn class_indexed_register_operands_encode() {
        let backend = backend();
        let mut module = module();

        let ld = must!(module.intern("ld"));
        let mut instruction = Instruction::new(0, ld);
        instruction
            .operands
            .push(Operand::Register(register(&mut module, "tmp16", "r16", 2)));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1234)));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0x21, 0x34, 0x12]
        );

        let mut instruction = Instruction::new(0, ld);
        instruction.operands.push(Operand::Register(register(
            &mut module,
            "tmpi",
            "special",
            0,
        )));
        instruction.operands.push(reg(&mut module, "a", "r8", 7));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xed, 0x47]
        );

        let mut memory = MemoryOperand::new();
        memory.base = Some(register(&mut module, "tmpix", "r16", 5));
        memory.displacement = Some(Expr::Integer(-2));
        let add = must!(module.intern("add"));
        let mut instruction = Instruction::new(0, add);
        instruction
            .operands
            .push(Operand::Register(register(&mut module, "tmpa", "r8", 7)));
        instruction.operands.push(Operand::Memory(memory));
        assert_eq!(
            must!(backend.encode_instruction(&module, &instruction)),
            [0xdd, 0x86, 0xfe]
        );
    }

    #[test]
    fn bad_operands_fail_to_encode() {
        let backend = backend();
        let mut module = module();

        let ld = must!(module.intern("ld"));
        let mut instruction = Instruction::new(0, ld);
        instruction
            .operands
            .push(Operand::Register(bare_register(&mut module, "bad")));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let mut instruction = Instruction::new(0, ld);
        instruction
            .operands
            .push(Operand::Register(register(&mut module, "bad8", "r8", 6)));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let mut instruction = Instruction::new(0, ld);
        instruction
            .operands
            .push(Operand::Register(register(&mut module, "bad16", "r16", 99)));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(1)));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let mut instruction = Instruction::new(0, ld);
        instruction.operands.push(Operand::Register(register(
            &mut module,
            "bads",
            "special",
            2,
        )));
        instruction.operands.push(reg(&mut module, "a", "r8", 7));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let out = must!(module.intern("out"));
        let mut instruction = Instruction::new(0, out);
        instruction.operands.push(Operand::TargetSpecific {
            kind: must!(module.intern("wrong_port")),
            fields: vec![Operand::Immediate(Expr::Integer(0x80))],
        });
        instruction.operands.push(reg(&mut module, "a", "r8", 7));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let mut instruction = Instruction::new(0, out);
        instruction.operands.push(Operand::TargetSpecific {
            kind: must!(module.intern("port")),
            fields: vec![],
        });
        instruction.operands.push(reg(&mut module, "a", "r8", 7));
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let add = must!(module.intern("add"));
        let mut memory = MemoryOperand::new();
        memory.base = Some(register(&mut module, "ix", "r16", 5));
        memory.scale = 2;
        memory.displacement = Some(Expr::Integer(-2));
        let mut instruction = Instruction::new(0, add);
        instruction.operands.push(reg(&mut module, "a", "r8", 7));
        instruction.operands.push(Operand::Memory(memory));
        assert!(backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn private_helpers_reject_out_of_range_values() {
        let mut module = module();
        assert!(super::r8_from_code(8).is_err());
        assert!(super::rp_from_code(4).is_err());
        assert!(super::rp2_from_code(4).is_err());
        assert!(super::condition_from_code(8).is_err());
        assert!(super::root_misc_mnemonic(8).is_err());
        assert!(super::alu_mnemonic(8).is_err());
        assert!(super::cb_shift_mnemonic(6).is_err());
        assert!(super::block_mnemonic(3, 0).is_err());
        assert!(super::register_name("not_a_z80_register").is_none());
        assert!(super::r8_from_index(6).is_err());
        assert!(super::r16_from_index(8).is_err());
        assert!(super::word_at(&[0x12], 0).is_err());
        assert!(super::byte_at(&[], 0).is_err());
        assert!(super::imm8_operand(&[], 0).is_err());
        assert!(super::imm16_operand(&[0x12], 0).is_err());
        assert!(super::expr16_operand(&[0x12], 0).is_err());
        assert!(
            super::r8_operand(&mut module, super::R8::Mem, Some(super::IndexReg::Ix), None)
                .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "Z80 helper edge coverage is intentionally broad"
    )]
    fn private_helpers_cover_matching_edges() {
        let mut module = module();
        let mut pattern_module = self::module();

        assert_eq!(super::RegisterKey::R8(super::R8::Mem).name(), "m");
        let tmp_r = register(&mut module, "tmp_r", "special", 1);
        assert_eq!(
            super::register_key(&module, &tmp_r).unwrap(),
            super::RegisterKey::R
        );
        let tmp_unknown = register(&mut module, "tmp_unknown", "unknown", 0);
        assert!(super::register_key(&module, &tmp_unknown).is_err());
        for (index, expected) in [
            (0, super::R8::B),
            (1, super::R8::C),
            (2, super::R8::D),
            (3, super::R8::E),
            (4, super::R8::H),
            (5, super::R8::L),
            (7, super::R8::A),
        ] {
            assert_eq!(super::r8_from_index(index).unwrap(), expected);
        }
        for (index, expected) in [
            (0, super::R16::Bc),
            (1, super::R16::De),
            (2, super::R16::Hl),
            (3, super::R16::Sp),
            (4, super::R16::Af),
            (5, super::R16::Ix),
            (6, super::R16::Iy),
            (7, super::R16::AfAlt),
        ] {
            assert_eq!(super::r16_from_index(index).unwrap(), expected);
        }

        let signed = super::Slot {
            offset: 0,
            width: super::SlotWidth::SignedByte,
        };
        assert_eq!(super::slot_value(&[0xfe], signed).unwrap(), -2);
        assert_eq!(
            super::expr_value(
                &Expr::SectionOffset {
                    section: AsmSectionId::from_raw(0),
                    offset: 0x1234,
                },
                "section offset",
            )
            .unwrap(),
            0x1234
        );

        let extra_slot = [super::Slot {
            offset: 0,
            width: super::SlotWidth::Byte,
        }];
        assert!(
            super::match_operands(&module, &pattern_module, &[], &[], &[0], &extra_slot)
                .unwrap()
                .is_none()
        );

        let kind = must!(module.intern("port"));
        let expected_kind = must!(pattern_module.intern("port"));
        let actual = Operand::TargetSpecific {
            kind,
            fields: vec![Operand::Immediate(Expr::Integer(1))],
        };
        let expected = Operand::TargetSpecific {
            kind: expected_kind,
            fields: vec![Operand::Immediate(Expr::Integer(2))],
        };
        assert!(
            !super::match_operand(
                &module,
                &pattern_module,
                &actual,
                &expected,
                &[],
                &mut 0,
                &mut Vec::new(),
            )
            .unwrap()
        );

        let mut actual_mem = MemoryOperand::new();
        actual_mem.base = Some(register(&mut module, "ix", "r16", 5));
        let mut expected_mem = MemoryOperand::new();
        expected_mem.base = Some(register(&mut pattern_module, "iy", "r16", 6));
        assert!(
            !super::match_memory(
                &module,
                &pattern_module,
                &actual_mem,
                &expected_mem,
                &[],
                &mut 0,
                &mut Vec::new(),
            )
            .unwrap()
        );

        actual_mem.base = None;
        expected_mem.base = None;
        actual_mem.index = Some(register(&mut module, "ix", "r16", 5));
        expected_mem.index = Some(register(&mut pattern_module, "iy", "r16", 6));
        assert!(
            !super::match_memory(
                &module,
                &pattern_module,
                &actual_mem,
                &expected_mem,
                &[],
                &mut 0,
                &mut Vec::new(),
            )
            .unwrap()
        );

        actual_mem.index = None;
        expected_mem.index = None;
        actual_mem.displacement = Some(Expr::Integer(0));
        assert!(
            !super::match_memory(
                &module,
                &pattern_module,
                &actual_mem,
                &expected_mem,
                &[],
                &mut 0,
                &mut Vec::new(),
            )
            .unwrap()
        );
    }

    #[test]
    fn patch_candidate_checks_slot_shapes_and_ranges() {
        let slots = [super::Slot {
            offset: 0,
            width: super::SlotWidth::Byte,
        }];
        assert!(super::patch_candidate(&[0], &slots, &[]).is_err());
        assert!(super::patch_candidate(&[0], &slots, &[256]).is_err());
        assert!(super::patch_candidate(&[], &slots, &[0]).is_err());

        let slots = [super::Slot {
            offset: 0,
            width: super::SlotWidth::SignedByte,
        }];
        assert!(super::patch_candidate(&[0], &slots, &[128]).is_err());
        assert!(super::patch_candidate(&[], &slots, &[0]).is_err());

        let slots = [super::Slot {
            offset: 0,
            width: super::SlotWidth::Word,
        }];
        assert!(super::patch_candidate(&[0, 0], &slots, &[0x1_0000]).is_err());
        assert!(super::patch_candidate(&[], &slots, &[0]).is_err());
        assert!(super::patch_candidate(&[0], &slots, &[0]).is_err());
    }
}
