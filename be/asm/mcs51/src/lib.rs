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

const RAW_FORMS: usize = 1;
const DOCUMENTED_FORMS: usize = 255;

/// Total number of instruction forms exposed by the Intel MCS-51 backend.
pub const INSTRUCTION_FORMS: usize = DOCUMENTED_FORMS + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (MCS-51 / 8051 neutral architecture facts; see docs/provenance/cleanroom/mcs51.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room MCS-51/8051 ISA specification covering 255 structured opcode forms across accumulator, carry, register, indirect-register, direct, bit, relative, 11/16-bit absolute, MOVX, and MOVC modes plus 1 raw preservation byte slot (0xA5)",
    },
    TableProvenance {
        source: "Stratum first-party MCS-51 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained in docs/provenance/cleanroom/mcs51.toml and docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &["base", "bit", "movx", "movc", "raw"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x00,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x22,
        mnemonic: "ret",
        operands: &[],
        little: &[0x22],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x80,
        mnemonic: "sjmp",
        operands: &[stratum_asm::OperandKind::Immediate],
        little: &[0x80, 0x00],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Intel MCS-51.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mcs51,
    aliases: &["mcs51", "mcs-51", "8051", "i8051"],
    modes: &["8051", "mcs51"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Intel MCS-51 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mcs51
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

/// Constructs a new Intel MCS-51 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reg {
    A,
    B,
    C,
    Dptr,
    Pc,
    Ab,
    R(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pattern {
    None,
    Acc,
    Carry,
    Ab,
    Dptr,
    Direct,
    Bit,
    Rel,
    Addr11,
    Addr16,
    Indirect(u8),
    Reg(u8),
    AccImm,
    AccDirect,
    AccIndirect(u8),
    AccReg(u8),
    DirectAcc,
    DirectImm,
    DirectDirect,
    DirectIndirect(u8),
    DirectReg(u8),
    IndirectImm(u8),
    IndirectDirect(u8),
    IndirectAcc(u8),
    RegImm(u8),
    RegDirect(u8),
    RegAcc(u8),
    DptrImm16,
    BitRel,
    BitCarry,
    CarryBit,
    CarryNotBit,
    AccMemAPlusPc,
    AccMemAPlusDptr,
    MemAPlusDptr,
    MovxAccDptr,
    MovxAccIndirect(u8),
    MovxDptrAcc,
    MovxIndirectAcc(u8),
    CjneAccImmRel,
    CjneAccDirectRel,
    CjneIndirectImmRel(u8),
    CjneRegImmRel(u8),
    DjnzDirectRel,
    DjnzRegRel(u8),
}

impl Pattern {
    const fn len(self) -> usize {
        match self {
            Self::None
            | Self::Acc
            | Self::Carry
            | Self::Ab
            | Self::Dptr
            | Self::AccMemAPlusPc
            | Self::AccMemAPlusDptr
            | Self::MemAPlusDptr
            | Self::MovxAccDptr
            | Self::MovxAccIndirect(_)
            | Self::MovxDptrAcc
            | Self::MovxIndirectAcc(_)
            | Self::AccIndirect(_)
            | Self::AccReg(_)
            | Self::IndirectAcc(_)
            | Self::RegAcc(_)
            | Self::Indirect(_)
            | Self::Reg(_) => 1,
            Self::Direct
            | Self::Bit
            | Self::Rel
            | Self::Addr11
            | Self::AccImm
            | Self::AccDirect
            | Self::DirectAcc
            | Self::DirectIndirect(_)
            | Self::DirectReg(_)
            | Self::IndirectImm(_)
            | Self::IndirectDirect(_)
            | Self::RegImm(_)
            | Self::RegDirect(_)
            | Self::BitCarry
            | Self::CarryBit
            | Self::CarryNotBit
            | Self::DjnzRegRel(_) => 2,
            Self::Addr16
            | Self::DirectImm
            | Self::DirectDirect
            | Self::DptrImm16
            | Self::BitRel
            | Self::CjneAccImmRel
            | Self::CjneAccDirectRel
            | Self::CjneIndirectImmRel(_)
            | Self::CjneRegImmRel(_)
            | Self::DjnzDirectRel => 3,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OpDef {
    opcode: u8,
    mnemonic: &'static str,
    pattern: Pattern,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Match {
    Yes,
    No,
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(operands);
    }
    for opcode in u8::MIN..=u8::MAX {
        let Some(def) = def_for_opcode(opcode) else {
            continue;
        };
        if !def.mnemonic.eq_ignore_ascii_case(mnemonic) {
            continue;
        }
        if let Some(bytes) = encode_with_def(module, def, operands)? {
            return Ok(bytes);
        }
    }
    Err(Error::Unsupported("mcs51 instruction encoding"))
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(opcode) = bytes.first().copied() else {
        return Ok(None);
    };
    let Some(def) = def_for_opcode(opcode) else {
        return raw_instruction(module, opcode).map(Some);
    };
    let len = def.pattern.len();
    if bytes.len() < len {
        return Ok(None);
    }
    let operands = decode_operands(module, def, bytes)?;
    decoded_instruction(module, def, operands, bytes, len).map(Some)
}

#[expect(
    clippy::too_many_lines,
    reason = "the 8051 opcode map is compact but spans all 256 byte slots"
)]
const fn def_for_opcode(opcode: u8) -> Option<OpDef> {
    let reg = opcode & 0x07;
    let def = match opcode {
        0x00 => op(opcode, "nop", Pattern::None),
        value if value & 0x1f == 0x01 => op(opcode, "ajmp", Pattern::Addr11),
        0x02 => op(opcode, "ljmp", Pattern::Addr16),
        0x03 => op(opcode, "rr", Pattern::Acc),
        0x04 => op(opcode, "inc", Pattern::Acc),
        0x05 => op(opcode, "inc", Pattern::Direct),
        0x06 | 0x07 => op(opcode, "inc", Pattern::Indirect(reg)),
        0x08..=0x0f => op(opcode, "inc", Pattern::Reg(reg)),
        0x10 => op(opcode, "jbc", Pattern::BitRel),
        value if value & 0x1f == 0x11 => op(opcode, "acall", Pattern::Addr11),
        0x12 => op(opcode, "lcall", Pattern::Addr16),
        0x13 => op(opcode, "rrc", Pattern::Acc),
        0x14 => op(opcode, "dec", Pattern::Acc),
        0x15 => op(opcode, "dec", Pattern::Direct),
        0x16 | 0x17 => op(opcode, "dec", Pattern::Indirect(reg)),
        0x18..=0x1f => op(opcode, "dec", Pattern::Reg(reg)),
        0x20 => op(opcode, "jb", Pattern::BitRel),
        0x22 => op(opcode, "ret", Pattern::None),
        0x23 => op(opcode, "rl", Pattern::Acc),
        0x24 => op(opcode, "add", Pattern::AccImm),
        0x25 => op(opcode, "add", Pattern::AccDirect),
        0x26 | 0x27 => op(opcode, "add", Pattern::AccIndirect(reg)),
        0x28..=0x2f => op(opcode, "add", Pattern::AccReg(reg)),
        0x30 => op(opcode, "jnb", Pattern::BitRel),
        0x32 => op(opcode, "reti", Pattern::None),
        0x33 => op(opcode, "rlc", Pattern::Acc),
        0x34 => op(opcode, "addc", Pattern::AccImm),
        0x35 => op(opcode, "addc", Pattern::AccDirect),
        0x36 | 0x37 => op(opcode, "addc", Pattern::AccIndirect(reg)),
        0x38..=0x3f => op(opcode, "addc", Pattern::AccReg(reg)),
        0x40 => op(opcode, "jc", Pattern::Rel),
        0x42 => op(opcode, "orl", Pattern::DirectAcc),
        0x43 => op(opcode, "orl", Pattern::DirectImm),
        0x44 => op(opcode, "orl", Pattern::AccImm),
        0x45 => op(opcode, "orl", Pattern::AccDirect),
        0x46 | 0x47 => op(opcode, "orl", Pattern::AccIndirect(reg)),
        0x48..=0x4f => op(opcode, "orl", Pattern::AccReg(reg)),
        0x50 => op(opcode, "jnc", Pattern::Rel),
        0x52 => op(opcode, "anl", Pattern::DirectAcc),
        0x53 => op(opcode, "anl", Pattern::DirectImm),
        0x54 => op(opcode, "anl", Pattern::AccImm),
        0x55 => op(opcode, "anl", Pattern::AccDirect),
        0x56 | 0x57 => op(opcode, "anl", Pattern::AccIndirect(reg)),
        0x58..=0x5f => op(opcode, "anl", Pattern::AccReg(reg)),
        0x60 => op(opcode, "jz", Pattern::Rel),
        0x62 => op(opcode, "xrl", Pattern::DirectAcc),
        0x63 => op(opcode, "xrl", Pattern::DirectImm),
        0x64 => op(opcode, "xrl", Pattern::AccImm),
        0x65 => op(opcode, "xrl", Pattern::AccDirect),
        0x66 | 0x67 => op(opcode, "xrl", Pattern::AccIndirect(reg)),
        0x68..=0x6f => op(opcode, "xrl", Pattern::AccReg(reg)),
        0x70 => op(opcode, "jnz", Pattern::Rel),
        0x72 => op(opcode, "orl", Pattern::CarryBit),
        0x73 => op(opcode, "jmp", Pattern::MemAPlusDptr),
        0x74 => op(opcode, "mov", Pattern::AccImm),
        0x75 => op(opcode, "mov", Pattern::DirectImm),
        0x76 | 0x77 => op(opcode, "mov", Pattern::IndirectImm(reg)),
        0x78..=0x7f => op(opcode, "mov", Pattern::RegImm(reg)),
        0x80 => op(opcode, "sjmp", Pattern::Rel),
        0x82 => op(opcode, "anl", Pattern::CarryBit),
        0x83 => op(opcode, "movc", Pattern::AccMemAPlusPc),
        0x84 => op(opcode, "div", Pattern::Ab),
        0x85 => op(opcode, "mov", Pattern::DirectDirect),
        0x86 | 0x87 => op(opcode, "mov", Pattern::DirectIndirect(reg)),
        0x88..=0x8f => op(opcode, "mov", Pattern::DirectReg(reg)),
        0x90 => op(opcode, "mov", Pattern::DptrImm16),
        0x92 => op(opcode, "mov", Pattern::BitCarry),
        0x93 => op(opcode, "movc", Pattern::AccMemAPlusDptr),
        0x94 => op(opcode, "subb", Pattern::AccImm),
        0x95 => op(opcode, "subb", Pattern::AccDirect),
        0x96 | 0x97 => op(opcode, "subb", Pattern::AccIndirect(reg)),
        0x98..=0x9f => op(opcode, "subb", Pattern::AccReg(reg)),
        0xa0 => op(opcode, "orl", Pattern::CarryNotBit),
        0xa2 => op(opcode, "mov", Pattern::CarryBit),
        0xa3 => op(opcode, "inc", Pattern::Dptr),
        0xa4 => op(opcode, "mul", Pattern::Ab),
        0xa6 | 0xa7 => op(opcode, "mov", Pattern::IndirectDirect(reg)),
        0xa8..=0xaf => op(opcode, "mov", Pattern::RegDirect(reg)),
        0xb0 => op(opcode, "anl", Pattern::CarryNotBit),
        0xb2 => op(opcode, "cpl", Pattern::Bit),
        0xb3 => op(opcode, "cpl", Pattern::Carry),
        0xb4 => op(opcode, "cjne", Pattern::CjneAccImmRel),
        0xb5 => op(opcode, "cjne", Pattern::CjneAccDirectRel),
        0xb6 | 0xb7 => op(opcode, "cjne", Pattern::CjneIndirectImmRel(reg)),
        0xb8..=0xbf => op(opcode, "cjne", Pattern::CjneRegImmRel(reg)),
        0xc0 => op(opcode, "push", Pattern::Direct),
        0xc2 => op(opcode, "clr", Pattern::Bit),
        0xc3 => op(opcode, "clr", Pattern::Carry),
        0xc4 => op(opcode, "swap", Pattern::Acc),
        0xc5 => op(opcode, "xch", Pattern::AccDirect),
        0xc6 | 0xc7 => op(opcode, "xch", Pattern::AccIndirect(reg)),
        0xc8..=0xcf => op(opcode, "xch", Pattern::AccReg(reg)),
        0xd0 => op(opcode, "pop", Pattern::Direct),
        0xd2 => op(opcode, "setb", Pattern::Bit),
        0xd3 => op(opcode, "setb", Pattern::Carry),
        0xd4 => op(opcode, "da", Pattern::Acc),
        0xd5 => op(opcode, "djnz", Pattern::DjnzDirectRel),
        0xd6 | 0xd7 => op(opcode, "xchd", Pattern::AccIndirect(reg)),
        0xd8..=0xdf => op(opcode, "djnz", Pattern::DjnzRegRel(reg)),
        0xe0 => op(opcode, "movx", Pattern::MovxAccDptr),
        0xe2 | 0xe3 => op(opcode, "movx", Pattern::MovxAccIndirect(reg)),
        0xe4 => op(opcode, "clr", Pattern::Acc),
        0xe5 => op(opcode, "mov", Pattern::AccDirect),
        0xe6 | 0xe7 => op(opcode, "mov", Pattern::AccIndirect(reg)),
        0xe8..=0xef => op(opcode, "mov", Pattern::AccReg(reg)),
        0xf0 => op(opcode, "movx", Pattern::MovxDptrAcc),
        0xf2 | 0xf3 => op(opcode, "movx", Pattern::MovxIndirectAcc(reg)),
        0xf4 => op(opcode, "cpl", Pattern::Acc),
        0xf5 => op(opcode, "mov", Pattern::DirectAcc),
        0xf6 | 0xf7 => op(opcode, "mov", Pattern::IndirectAcc(reg)),
        0xf8..=0xff => op(opcode, "mov", Pattern::RegAcc(reg)),
        _ => return None,
    };
    Some(def)
}

const fn op(opcode: u8, mnemonic: &'static str, pattern: Pattern) -> OpDef {
    OpDef {
        opcode,
        mnemonic,
        pattern,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "encoding mirrors the compact but varied 8051 operand grammar"
)]
fn encode_with_def(
    module: &AsmModule,
    def: OpDef,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let matched = match def.pattern {
        Pattern::None => empty_operands(operands),
        Pattern::Acc => fixed_register(module, operands, Reg::A)?,
        Pattern::Carry => fixed_register(module, operands, Reg::C)?,
        Pattern::Ab => fixed_register(module, operands, Reg::Ab)?,
        Pattern::Dptr => fixed_register(module, operands, Reg::Dptr)?,
        Pattern::Direct => {
            let Some(value) = unary_value(module, operands, "mcs51 direct address")? else {
                return Ok(None);
            };
            return Ok(Some(vec![def.opcode, direct_byte(value)?]));
        }
        Pattern::Bit => {
            let Some(value) = unary_value(module, operands, "mcs51 bit address")? else {
                return Ok(None);
            };
            return Ok(Some(vec![def.opcode, bit_byte(value)?]));
        }
        Pattern::Rel => {
            let Some(value) = unary_value(module, operands, "mcs51 relative offset")? else {
                return Ok(None);
            };
            return Ok(Some(vec![
                def.opcode,
                byte_value(value, "mcs51 relative offset")?,
            ]));
        }
        Pattern::Addr11 => {
            let Some(value) = unary_value(module, operands, "mcs51 11-bit address")? else {
                return Ok(None);
            };
            return encode_addr11(def.opcode, value);
        }
        Pattern::Addr16 => {
            let Some(value) = unary_value(module, operands, "mcs51 16-bit address")? else {
                return Ok(None);
            };
            let address = word_value(value, "mcs51 16-bit address")?;
            return Ok(Some(vec![
                def.opcode,
                high_byte(address),
                low_byte(address),
            ]));
        }
        Pattern::Indirect(reg) => return encode_unary_memory(module, def.opcode, operands, reg),
        Pattern::Reg(reg) => return encode_unary_register(module, def.opcode, operands, reg),
        Pattern::AccImm => return encode_acc_value(module, def.opcode, operands, ValueKind::Imm8),
        Pattern::AccDirect => {
            return encode_acc_value(module, def.opcode, operands, ValueKind::Direct);
        }
        Pattern::AccIndirect(reg) => return encode_acc_memory(module, def.opcode, operands, reg),
        Pattern::AccReg(reg) => return encode_acc_register(module, def.opcode, operands, reg),
        Pattern::DirectAcc => return encode_value_acc(module, def.opcode, operands),
        Pattern::DirectImm => {
            return encode_value_value(
                module,
                def.opcode,
                operands,
                ValueKind::Direct,
                ValueKind::Imm8,
            );
        }
        Pattern::DirectDirect => return encode_direct_direct(module, def.opcode, operands),
        Pattern::DirectIndirect(reg) => {
            return encode_value_memory(module, def.opcode, operands, reg);
        }
        Pattern::DirectReg(reg) => return encode_value_register(module, def.opcode, operands, reg),
        Pattern::IndirectImm(reg) => {
            return encode_memory_value(module, def.opcode, operands, reg, ValueKind::Imm8);
        }
        Pattern::IndirectDirect(reg) => {
            return encode_memory_value(module, def.opcode, operands, reg, ValueKind::Direct);
        }
        Pattern::IndirectAcc(reg) => return encode_memory_acc(module, def.opcode, operands, reg),
        Pattern::RegImm(reg) => {
            return encode_register_value(module, def.opcode, operands, reg, ValueKind::Imm8);
        }
        Pattern::RegDirect(reg) => {
            return encode_register_value(module, def.opcode, operands, reg, ValueKind::Direct);
        }
        Pattern::RegAcc(reg) => return encode_register_acc(module, def.opcode, operands, reg),
        Pattern::DptrImm16 => return encode_dptr_imm16(module, def.opcode, operands),
        Pattern::BitRel => return encode_bit_rel(module, def.opcode, operands),
        Pattern::BitCarry => return encode_bit_carry(module, def.opcode, operands),
        Pattern::CarryBit => return encode_carry_bit(module, def.opcode, operands, false),
        Pattern::CarryNotBit => return encode_carry_bit(module, def.opcode, operands, true),
        Pattern::AccMemAPlusPc => {
            return encode_acc_mem_a_plus(module, def.opcode, operands, Reg::Pc);
        }
        Pattern::AccMemAPlusDptr => {
            return encode_acc_mem_a_plus(module, def.opcode, operands, Reg::Dptr);
        }
        Pattern::MemAPlusDptr => return encode_mem_a_plus_dptr(module, def.opcode, operands),
        Pattern::MovxAccDptr => {
            return encode_acc_memory_base(module, def.opcode, operands, Reg::Dptr);
        }
        Pattern::MovxAccIndirect(reg) => {
            return encode_acc_memory(module, def.opcode, operands, reg);
        }
        Pattern::MovxDptrAcc => {
            return encode_memory_base_acc(module, def.opcode, operands, Reg::Dptr);
        }
        Pattern::MovxIndirectAcc(reg) => {
            return encode_memory_acc(module, def.opcode, operands, reg);
        }
        Pattern::CjneAccImmRel => {
            return encode_cjne_acc(module, def.opcode, operands, ValueKind::Imm8);
        }
        Pattern::CjneAccDirectRel => {
            return encode_cjne_acc(module, def.opcode, operands, ValueKind::Direct);
        }
        Pattern::CjneIndirectImmRel(reg) => {
            return encode_cjne_memory(module, def.opcode, operands, reg);
        }
        Pattern::CjneRegImmRel(reg) => {
            return encode_cjne_register(module, def.opcode, operands, reg);
        }
        Pattern::DjnzDirectRel => return encode_djnz_direct(module, def.opcode, operands),
        Pattern::DjnzRegRel(reg) => return encode_djnz_register(module, def.opcode, operands, reg),
    };
    if matched == Match::Yes {
        Ok(Some(vec![def.opcode]))
    } else {
        Ok(None)
    }
}

fn decode_operands(module: &mut AsmModule, def: OpDef, bytes: &[u8]) -> Result<Vec<Operand>> {
    let operands = match def.pattern {
        Pattern::None => Vec::new(),
        Pattern::Acc => vec![reg_operand(module, Reg::A)?],
        Pattern::Carry => vec![reg_operand(module, Reg::C)?],
        Pattern::Ab => vec![reg_operand(module, Reg::Ab)?],
        Pattern::Dptr => vec![reg_operand(module, Reg::Dptr)?],
        Pattern::Direct => vec![direct_operand(bytes, 1)?],
        Pattern::Bit => vec![bit_operand(module, byte_at(bytes, 1)?)?],
        Pattern::Rel => vec![rel_operand(byte_at(bytes, 1)?)],
        Pattern::Addr11 => vec![addr11_operand(def.opcode, byte_at(bytes, 1)?)],
        Pattern::Addr16 => vec![addr16_operand(bytes, 1)?],
        Pattern::Indirect(reg) => vec![mem_reg(module, reg)?],
        Pattern::Reg(reg) => vec![reg_operand(module, Reg::R(reg))?],
        Pattern::AccImm => vec![reg_operand(module, Reg::A)?, imm_operand(bytes, 1)?],
        Pattern::AccDirect => vec![reg_operand(module, Reg::A)?, direct_operand(bytes, 1)?],
        Pattern::AccIndirect(reg) | Pattern::MovxAccIndirect(reg) => {
            vec![reg_operand(module, Reg::A)?, mem_reg(module, reg)?]
        }
        Pattern::AccReg(reg) => vec![
            reg_operand(module, Reg::A)?,
            reg_operand(module, Reg::R(reg))?,
        ],
        Pattern::DirectAcc => vec![direct_operand(bytes, 1)?, reg_operand(module, Reg::A)?],
        Pattern::DirectImm => vec![direct_operand(bytes, 1)?, imm_operand(bytes, 2)?],
        Pattern::DirectDirect => vec![direct_operand(bytes, 2)?, direct_operand(bytes, 1)?],
        Pattern::DirectIndirect(reg) => vec![direct_operand(bytes, 1)?, mem_reg(module, reg)?],
        Pattern::DirectReg(reg) => {
            vec![direct_operand(bytes, 1)?, reg_operand(module, Reg::R(reg))?]
        }
        Pattern::IndirectImm(reg) => vec![mem_reg(module, reg)?, imm_operand(bytes, 1)?],
        Pattern::IndirectDirect(reg) => vec![mem_reg(module, reg)?, direct_operand(bytes, 1)?],
        Pattern::IndirectAcc(reg) | Pattern::MovxIndirectAcc(reg) => {
            vec![mem_reg(module, reg)?, reg_operand(module, Reg::A)?]
        }
        Pattern::RegImm(reg) => vec![reg_operand(module, Reg::R(reg))?, imm_operand(bytes, 1)?],
        Pattern::RegDirect(reg) => {
            vec![reg_operand(module, Reg::R(reg))?, direct_operand(bytes, 1)?]
        }
        Pattern::RegAcc(reg) => vec![
            reg_operand(module, Reg::R(reg))?,
            reg_operand(module, Reg::A)?,
        ],
        Pattern::DptrImm16 => vec![reg_operand(module, Reg::Dptr)?, addr16_operand(bytes, 1)?],
        Pattern::BitRel => vec![
            bit_operand(module, byte_at(bytes, 1)?)?,
            rel_operand(byte_at(bytes, 2)?),
        ],
        Pattern::BitCarry => vec![
            bit_operand(module, byte_at(bytes, 1)?)?,
            reg_operand(module, Reg::C)?,
        ],
        Pattern::CarryBit => vec![
            reg_operand(module, Reg::C)?,
            bit_operand(module, byte_at(bytes, 1)?)?,
        ],
        Pattern::CarryNotBit => vec![
            reg_operand(module, Reg::C)?,
            not_bit_operand(module, byte_at(bytes, 1)?)?,
        ],
        Pattern::AccMemAPlusPc => vec![reg_operand(module, Reg::A)?, mem_a_plus(module, Reg::Pc)?],
        Pattern::AccMemAPlusDptr => {
            vec![reg_operand(module, Reg::A)?, mem_a_plus(module, Reg::Dptr)?]
        }
        Pattern::MemAPlusDptr => vec![mem_a_plus(module, Reg::Dptr)?],
        Pattern::MovxAccDptr => vec![reg_operand(module, Reg::A)?, mem_base(module, Reg::Dptr)?],
        Pattern::MovxDptrAcc => vec![mem_base(module, Reg::Dptr)?, reg_operand(module, Reg::A)?],
        Pattern::CjneAccImmRel => vec![
            reg_operand(module, Reg::A)?,
            imm_operand(bytes, 1)?,
            rel_operand(byte_at(bytes, 2)?),
        ],
        Pattern::CjneAccDirectRel => vec![
            reg_operand(module, Reg::A)?,
            direct_operand(bytes, 1)?,
            rel_operand(byte_at(bytes, 2)?),
        ],
        Pattern::CjneIndirectImmRel(reg) => vec![
            mem_reg(module, reg)?,
            imm_operand(bytes, 1)?,
            rel_operand(byte_at(bytes, 2)?),
        ],
        Pattern::CjneRegImmRel(reg) => vec![
            reg_operand(module, Reg::R(reg))?,
            imm_operand(bytes, 1)?,
            rel_operand(byte_at(bytes, 2)?),
        ],
        Pattern::DjnzDirectRel => vec![direct_operand(bytes, 1)?, rel_operand(byte_at(bytes, 2)?)],
        Pattern::DjnzRegRel(reg) => vec![
            reg_operand(module, Reg::R(reg))?,
            rel_operand(byte_at(bytes, 1)?),
        ],
    };
    Ok(operands)
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("mcs51 raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value(operand, "mcs51 raw instruction")?;
        bytes.push(byte_value(value, "mcs51 raw instruction")?);
    }
    Ok(bytes)
}

fn raw_instruction(module: &mut AsmModule, opcode: u8) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(opcode))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![opcode],
        canonical: true,
    });
    Ok((instruction, 1))
}

fn decoded_instruction(
    module: &mut AsmModule,
    def: OpDef,
    operands: Vec<Operand>,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(u32::from(def.opcode), module.intern(def.mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("mcs51 instruction length"))?
            .to_vec(),
        canonical: true,
    });
    Ok((instruction, len))
}

#[derive(Debug, Clone, Copy)]
enum ValueKind {
    Imm8,
    Direct,
}

fn encode_acc_value(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    kind: ValueKind,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::A)? == Match::No {
        return Ok(None);
    }
    let Some(value) = operand_value_for(module, rhs, kind)? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, value]))
}

fn encode_unary_memory(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    if memory_base_matches(module, operand, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_unary_register(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [operand] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, operand, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_acc_memory(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::A)? == Match::No
        || memory_base_matches(module, rhs, Reg::R(reg))? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_acc_memory_base(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    base: Reg,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::A)? == Match::No
        || memory_base_matches(module, rhs, base)? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_acc_register(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::A)? == Match::No
        || register_operand_matches(module, rhs, Reg::R(reg))? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_value_acc(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    let Some(value) = operand_value_for(module, lhs, ValueKind::Direct)? else {
        return Ok(None);
    };
    if register_operand_matches(module, rhs, Reg::A)? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode, value]))
}

fn encode_value_value(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    lhs_kind: ValueKind,
    rhs_kind: ValueKind,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    let Some(lhs) = operand_value_for(module, lhs, lhs_kind)? else {
        return Ok(None);
    };
    let Some(rhs) = operand_value_for(module, rhs, rhs_kind)? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, lhs, rhs]))
}

fn encode_direct_direct(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let [dst, src] = operands else {
        return Ok(None);
    };
    let Some(dst) = operand_value_for(module, dst, ValueKind::Direct)? else {
        return Ok(None);
    };
    let Some(src) = operand_value_for(module, src, ValueKind::Direct)? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, src, dst]))
}

fn encode_value_memory(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    let Some(value) = operand_value_for(module, lhs, ValueKind::Direct)? else {
        return Ok(None);
    };
    if memory_base_matches(module, rhs, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode, value]))
}

fn encode_value_register(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    let Some(value) = operand_value_for(module, lhs, ValueKind::Direct)? else {
        return Ok(None);
    };
    if register_operand_matches(module, rhs, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode, value]))
}

fn encode_memory_value(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
    kind: ValueKind,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if memory_base_matches(module, lhs, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    let Some(value) = operand_value_for(module, rhs, kind)? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, value]))
}

fn encode_memory_acc(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if memory_base_matches(module, lhs, Reg::R(reg))? == Match::No
        || register_operand_matches(module, rhs, Reg::A)? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_memory_base_acc(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    base: Reg,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if memory_base_matches(module, lhs, base)? == Match::No
        || register_operand_matches(module, rhs, Reg::A)? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_register_value(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
    kind: ValueKind,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    let Some(value) = operand_value_for(module, rhs, kind)? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, value]))
}

fn encode_register_acc(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::R(reg))? == Match::No
        || register_operand_matches(module, rhs, Reg::A)? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_dptr_imm16(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::Dptr)? == Match::No {
        return Ok(None);
    }
    let Some(value) = operand_integer(module, rhs, "mcs51 dptr immediate")? else {
        return Ok(None);
    };
    let value = word_value(value, "mcs51 dptr immediate")?;
    Ok(Some(vec![opcode, high_byte(value), low_byte(value)]))
}

fn encode_bit_rel(module: &AsmModule, opcode: u8, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    let [bit, rel] = operands else {
        return Ok(None);
    };
    let Some(bit) = bit_operand_value(module, bit, false)? else {
        return Ok(None);
    };
    let Some(rel) = operand_integer(module, rel, "mcs51 relative offset")? else {
        return Ok(None);
    };
    Ok(Some(vec![
        opcode,
        bit,
        byte_value(rel, "mcs51 relative offset")?,
    ]))
}

fn encode_bit_carry(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let [bit, carry] = operands else {
        return Ok(None);
    };
    let Some(bit) = bit_operand_value(module, bit, false)? else {
        return Ok(None);
    };
    if register_operand_matches(module, carry, Reg::C)? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode, bit]))
}

fn encode_carry_bit(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    inverted: bool,
) -> Result<Option<Vec<u8>>> {
    let [carry, bit] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, carry, Reg::C)? == Match::No {
        return Ok(None);
    }
    let Some(bit) = bit_operand_value(module, bit, inverted)? else {
        return Ok(None);
    };
    Ok(Some(vec![opcode, bit]))
}

fn encode_acc_mem_a_plus(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    base: Reg,
) -> Result<Option<Vec<u8>>> {
    let [acc, memory] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, acc, Reg::A)? == Match::No
        || memory_a_plus_matches(module, memory, base)? == Match::No
    {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_mem_a_plus_dptr(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let [memory] = operands else {
        return Ok(None);
    };
    if memory_a_plus_matches(module, memory, Reg::Dptr)? == Match::No {
        return Ok(None);
    }
    Ok(Some(vec![opcode]))
}

fn encode_cjne_acc(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    kind: ValueKind,
) -> Result<Option<Vec<u8>>> {
    let [acc, rhs, rel] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, acc, Reg::A)? == Match::No {
        return Ok(None);
    }
    let Some(rhs) = operand_value_for(module, rhs, kind)? else {
        return Ok(None);
    };
    let Some(rel) = operand_integer(module, rel, "mcs51 relative offset")? else {
        return Ok(None);
    };
    Ok(Some(vec![
        opcode,
        rhs,
        byte_value(rel, "mcs51 relative offset")?,
    ]))
}

fn encode_cjne_memory(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs, rel] = operands else {
        return Ok(None);
    };
    if memory_base_matches(module, lhs, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    let Some(rhs) = operand_value_for(module, rhs, ValueKind::Imm8)? else {
        return Ok(None);
    };
    let Some(rel) = operand_integer(module, rel, "mcs51 relative offset")? else {
        return Ok(None);
    };
    Ok(Some(vec![
        opcode,
        rhs,
        byte_value(rel, "mcs51 relative offset")?,
    ]))
}

fn encode_cjne_register(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rhs, rel] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    let Some(rhs) = operand_value_for(module, rhs, ValueKind::Imm8)? else {
        return Ok(None);
    };
    let Some(rel) = operand_integer(module, rel, "mcs51 relative offset")? else {
        return Ok(None);
    };
    Ok(Some(vec![
        opcode,
        rhs,
        byte_value(rel, "mcs51 relative offset")?,
    ]))
}

fn encode_djnz_direct(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let [direct, rel] = operands else {
        return Ok(None);
    };
    let Some(direct) = operand_value_for(module, direct, ValueKind::Direct)? else {
        return Ok(None);
    };
    let Some(rel) = operand_integer(module, rel, "mcs51 relative offset")? else {
        return Ok(None);
    };
    Ok(Some(vec![
        opcode,
        direct,
        byte_value(rel, "mcs51 relative offset")?,
    ]))
}

fn encode_djnz_register(
    module: &AsmModule,
    opcode: u8,
    operands: &[Operand],
    reg: u8,
) -> Result<Option<Vec<u8>>> {
    let [lhs, rel] = operands else {
        return Ok(None);
    };
    if register_operand_matches(module, lhs, Reg::R(reg))? == Match::No {
        return Ok(None);
    }
    let Some(rel) = operand_integer(module, rel, "mcs51 relative offset")? else {
        return Ok(None);
    };
    Ok(Some(vec![
        opcode,
        byte_value(rel, "mcs51 relative offset")?,
    ]))
}

fn encode_addr11(opcode: u8, value: i128) -> Result<Option<Vec<u8>>> {
    let value = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("mcs51 11-bit address"))?;
    if value > 0x07ff {
        return Err(Error::ValueOutOfRange("mcs51 11-bit address"));
    }
    let page_bits = u8::try_from((value >> 8) & 0x07)
        .ok()
        .ok_or(Error::ValueOutOfRange("mcs51 11-bit address"))?;
    if page_bits != (opcode >> 5) {
        return Ok(None);
    }
    let low = u8::try_from(value & 0x00ff)
        .ok()
        .ok_or(Error::ValueOutOfRange("mcs51 11-bit address"))?;
    Ok(Some(vec![opcode, low]))
}

fn empty_operands(operands: &[Operand]) -> Match {
    if operands.is_empty() {
        Match::Yes
    } else {
        Match::No
    }
}

fn fixed_register(module: &AsmModule, operands: &[Operand], expected: Reg) -> Result<Match> {
    let [operand] = operands else {
        return Ok(Match::No);
    };
    register_operand_matches(module, operand, expected)
}

fn register_operand_matches(module: &AsmModule, operand: &Operand, expected: Reg) -> Result<Match> {
    let Operand::Register(register) = operand else {
        return Ok(Match::No);
    };
    let actual = register_kind(module, register)?;
    if actual == expected {
        Ok(Match::Yes)
    } else {
        Ok(Match::No)
    }
}

fn memory_base_matches(module: &AsmModule, operand: &Operand, expected: Reg) -> Result<Match> {
    let Operand::Memory(memory) = operand else {
        return Ok(Match::No);
    };
    if memory.index.is_some() || memory.displacement.is_some() || memory.scale != 1 {
        return Ok(Match::No);
    }
    let Some(base) = &memory.base else {
        return Ok(Match::No);
    };
    register_operand_matches(module, &Operand::Register(*base), expected)
}

fn memory_a_plus_matches(
    module: &AsmModule,
    operand: &Operand,
    expected_base: Reg,
) -> Result<Match> {
    let Operand::Memory(memory) = operand else {
        return Ok(Match::No);
    };
    if memory.displacement.is_some() || memory.scale != 1 {
        return Ok(Match::No);
    }
    let (Some(base), Some(index)) = (&memory.base, &memory.index) else {
        return Ok(Match::No);
    };
    if register_operand_matches(module, &Operand::Register(*base), expected_base)? == Match::Yes
        && register_operand_matches(module, &Operand::Register(*index), Reg::A)? == Match::Yes
    {
        Ok(Match::Yes)
    } else {
        Ok(Match::No)
    }
}

fn unary_value(
    module: &AsmModule,
    operands: &[Operand],
    what: &'static str,
) -> Result<Option<i128>> {
    let [operand] = operands else {
        return Ok(None);
    };
    operand_integer(module, operand, what)
}

fn operand_value_for(module: &AsmModule, operand: &Operand, kind: ValueKind) -> Result<Option<u8>> {
    let value = match kind {
        ValueKind::Imm8 => {
            let Some(value) = immediate_integer(operand, "mcs51 immediate")? else {
                return Ok(None);
            };
            byte_value(value, "mcs51 immediate")?
        }
        ValueKind::Direct => {
            let Some(value) = direct_integer(module, operand, "mcs51 direct address")? else {
                return Ok(None);
            };
            direct_byte(value)?
        }
    };
    Ok(Some(value))
}

fn bit_operand_value(module: &AsmModule, operand: &Operand, inverted: bool) -> Result<Option<u8>> {
    if let Operand::TargetSpecific { kind, fields } = operand {
        let kind = module.resolve(*kind)?;
        if inverted && matches_kind(kind, &["not_bit", "nbit", "/bit"]) {
            let Some(value) = target_value(module, fields, "mcs51 bit address")? else {
                return Ok(None);
            };
            return Ok(Some(bit_byte(value)?));
        }
        if !inverted && matches_kind(kind, &["bit", "b"]) {
            let Some(value) = target_value(module, fields, "mcs51 bit address")? else {
                return Ok(None);
            };
            return Ok(Some(bit_byte(value)?));
        }
        return Ok(None);
    }
    if inverted {
        return Ok(None);
    }
    let Some(value) = operand_integer(module, operand, "mcs51 bit address")? else {
        return Ok(None);
    };
    Ok(Some(bit_byte(value)?))
}

fn target_value(
    module: &AsmModule,
    fields: &[Operand],
    what: &'static str,
) -> Result<Option<i128>> {
    let [field] = fields else {
        return Ok(None);
    };
    operand_integer(module, field, what)
}

fn operand_integer(
    module: &AsmModule,
    operand: &Operand,
    what: &'static str,
) -> Result<Option<i128>> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what).map(Some),
        Operand::TargetSpecific { kind, fields } => {
            let kind = module.resolve(*kind)?;
            if matches_kind(kind, &["direct", "addr", "addr11", "addr16", "bit"]) {
                target_value(module, fields, what)
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
}

fn immediate_integer(operand: &Operand, what: &'static str) -> Result<Option<i128>> {
    match operand {
        Operand::Immediate(expr) => expr_value(expr, what).map(Some),
        _ => Ok(None),
    }
}

fn direct_integer(
    module: &AsmModule,
    operand: &Operand,
    what: &'static str,
) -> Result<Option<i128>> {
    match operand {
        Operand::Expression(expr) => expr_value(expr, what).map(Some),
        Operand::TargetSpecific { kind, fields } => {
            let kind = module.resolve(*kind)?;
            if matches_kind(kind, &["direct", "addr"]) {
                target_value(module, fields, what)
            } else {
                Ok(None)
            }
        }
        _ => Ok(None),
    }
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

fn direct_byte(value: i128) -> Result<u8> {
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange("mcs51 direct address"))
}

fn bit_byte(value: i128) -> Result<u8> {
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange("mcs51 bit address"))
}

fn byte_value(value: i128, what: &'static str) -> Result<u8> {
    if !(-128..=255).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let masked = value & 0xff;
    Ok(u8::try_from(masked).unwrap_or(0))
}

fn word_value(value: i128, what: &'static str) -> Result<u16> {
    let Ok(value) = u16::try_from(value) else {
        return Err(Error::ValueOutOfRange(what));
    };
    Ok(value)
}

fn high_byte(value: u16) -> u8 {
    value.to_be_bytes()[0]
}

fn low_byte(value: u16) -> u8 {
    value.to_be_bytes()[1]
}

fn byte_at(bytes: &[u8], index: usize) -> Result<u8> {
    bytes
        .get(index)
        .copied()
        .ok_or(Error::ValueOutOfRange("mcs51 instruction length"))
}

fn direct_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    Ok(Operand::Expression(Expr::Integer(i128::from(byte_at(
        bytes, index,
    )?))))
}

fn imm_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    Ok(Operand::Immediate(Expr::Integer(i128::from(byte_at(
        bytes, index,
    )?))))
}

fn rel_operand(raw: u8) -> Operand {
    Operand::Immediate(Expr::Integer(i128::from(i8::from_ne_bytes([raw]))))
}

fn bit_operand(module: &mut AsmModule, value: u8) -> Result<Operand> {
    target_specific(
        module,
        "bit",
        vec![Operand::Expression(Expr::Integer(i128::from(value)))],
    )
}

fn not_bit_operand(module: &mut AsmModule, value: u8) -> Result<Operand> {
    target_specific(
        module,
        "not_bit",
        vec![Operand::Expression(Expr::Integer(i128::from(value)))],
    )
}

fn addr11_operand(opcode: u8, low: u8) -> Operand {
    let page = u16::from(opcode & 0xe0) << 3;
    Operand::Expression(Expr::Integer(i128::from(page | u16::from(low))))
}

fn addr16_operand(bytes: &[u8], index: usize) -> Result<Operand> {
    let hi = byte_at(bytes, index)?;
    let lo = byte_at(bytes, index.saturating_add(1))?;
    Ok(Operand::Expression(Expr::Integer(i128::from(
        u16::from_be_bytes([hi, lo]),
    ))))
}

fn target_specific(module: &mut AsmModule, kind: &str, fields: Vec<Operand>) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields,
    })
}

fn mem_reg(module: &mut AsmModule, reg: u8) -> Result<Operand> {
    mem_base(module, Reg::R(reg))
}

fn mem_base(module: &mut AsmModule, base: Reg) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register(module, base)?);
    Ok(Operand::Memory(memory))
}

fn mem_a_plus(module: &mut AsmModule, base: Reg) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register(module, base)?);
    memory.index = Some(register(module, Reg::A)?);
    Ok(Operand::Memory(memory))
}

fn reg_operand(module: &mut AsmModule, reg: Reg) -> Result<Operand> {
    Ok(Operand::Register(register(module, reg)?))
}

fn register(module: &mut AsmModule, reg: Reg) -> Result<Register> {
    Ok(Register {
        name: module.intern(reg.name())?,
        class: Some(module.intern(reg.class_name())?),
        index: Some(reg.index()),
    })
}

fn register_kind(module: &AsmModule, register: &Register) -> Result<Reg> {
    let name = module.resolve(register.name)?;
    if let Some(reg) = register_name(name) {
        return Ok(reg);
    }
    if let (Some(class), Some(index)) = (register.class, register.index) {
        let class = module.resolve(class)?;
        if matches_kind(class, &["gpr", "r"]) && index <= 7 {
            let value = u8::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("mcs51 register"))?;
            return Ok(Reg::R(value));
        }
        if matches_kind(class, &["accumulator", "acc", "a"]) && index == 0 {
            return Ok(Reg::A);
        }
        if matches_kind(class, &["bit", "carry", "psw"]) && index == 7 {
            return Ok(Reg::C);
        }
        if matches_kind(class, &["dptr", "data_ptr", "pointer"]) && index == 0 {
            return Ok(Reg::Dptr);
        }
        if matches_kind(class, &["pc", "code_ptr", "pointer"]) && index == 1 {
            return Ok(Reg::Pc);
        }
        if matches_kind(class, &["pair", "muldiv"]) && index == 0 {
            return Ok(Reg::Ab);
        }
        if matches_kind(class, &["sfr"]) && index == 0 {
            return Ok(Reg::B);
        }
    }
    Err(Error::Malformed("mcs51 register"))
}

fn register_name(name: &str) -> Option<Reg> {
    let name = name.trim_start_matches(['%', '$']);
    if matches_kind(name, &["a", "acc", "accumulator"]) {
        return Some(Reg::A);
    }
    if matches_kind(name, &["b"]) {
        return Some(Reg::B);
    }
    if matches_kind(name, &["c", "cy", "carry"]) {
        return Some(Reg::C);
    }
    if matches_kind(name, &["dptr", "dp"]) {
        return Some(Reg::Dptr);
    }
    if matches_kind(name, &["pc"]) {
        return Some(Reg::Pc);
    }
    if matches_kind(name, &["ab"]) {
        return Some(Reg::Ab);
    }
    let raw = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    let Ok(value) = raw.parse::<u8>() else {
        return None;
    };
    if value <= 7 {
        Some(Reg::R(value))
    } else {
        None
    }
}

impl Reg {
    const fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
            Self::C => "c",
            Self::Dptr => "dptr",
            Self::Pc => "pc",
            Self::Ab => "ab",
            Self::R(0) => "r0",
            Self::R(1) => "r1",
            Self::R(2) => "r2",
            Self::R(3) => "r3",
            Self::R(4) => "r4",
            Self::R(5) => "r5",
            Self::R(6) => "r6",
            Self::R(_) => "r7",
        }
    }

    const fn class_name(self) -> &'static str {
        match self {
            Self::A => "accumulator",
            Self::B => "sfr",
            Self::C => "bit",
            Self::Dptr => "dptr",
            Self::Pc => "pc",
            Self::Ab => "pair",
            Self::R(_) => "gpr",
        }
    }

    const fn index(self) -> u16 {
        match self {
            Self::A | Self::B | Self::Dptr | Self::Ab => 0,
            Self::C => 7,
            Self::Pc => 1,
            Self::R(index) => index as u16,
        }
    }
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".byte", ".db", ".inst"])
}

fn matches_kind(name: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| name.eq_ignore_ascii_case(choice))
}

#[cfg(test)]
mod tests {
    use super::{Pattern, Reg, backend, def_for_opcode};
    use crate::{mem_a_plus, mem_base, register, target_specific};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSectionId, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand,
        Register, TargetBackend,
    };

    // Intel order 272383-002, Table 11, PDF pp. 56-58
    // (printed pp. 2-25 through 2-27).
    const MANUAL_RESERVED_OPCODES: &[u8] = &[0xa5];
    const MANUAL_MNEMONIC_ROWS: [[&str; 16]; 16] = [
        [
            "nop", "ajmp", "ljmp", "rr", "inc", "inc", "inc", "inc", "inc", "inc", "inc", "inc",
            "inc", "inc", "inc", "inc",
        ],
        [
            "jbc", "acall", "lcall", "rrc", "dec", "dec", "dec", "dec", "dec", "dec", "dec", "dec",
            "dec", "dec", "dec", "dec",
        ],
        [
            "jb", "ajmp", "ret", "rl", "add", "add", "add", "add", "add", "add", "add", "add",
            "add", "add", "add", "add",
        ],
        [
            "jnb", "acall", "reti", "rlc", "addc", "addc", "addc", "addc", "addc", "addc", "addc",
            "addc", "addc", "addc", "addc", "addc",
        ],
        [
            "jc", "ajmp", "orl", "orl", "orl", "orl", "orl", "orl", "orl", "orl", "orl", "orl",
            "orl", "orl", "orl", "orl",
        ],
        [
            "jnc", "acall", "anl", "anl", "anl", "anl", "anl", "anl", "anl", "anl", "anl", "anl",
            "anl", "anl", "anl", "anl",
        ],
        [
            "jz", "ajmp", "xrl", "xrl", "xrl", "xrl", "xrl", "xrl", "xrl", "xrl", "xrl", "xrl",
            "xrl", "xrl", "xrl", "xrl",
        ],
        [
            "jnz", "acall", "orl", "jmp", "mov", "mov", "mov", "mov", "mov", "mov", "mov", "mov",
            "mov", "mov", "mov", "mov",
        ],
        [
            "sjmp", "ajmp", "anl", "movc", "div", "mov", "mov", "mov", "mov", "mov", "mov", "mov",
            "mov", "mov", "mov", "mov",
        ],
        [
            "mov", "acall", "mov", "movc", "subb", "subb", "subb", "subb", "subb", "subb", "subb",
            "subb", "subb", "subb", "subb", "subb",
        ],
        [
            "orl", "ajmp", "mov", "inc", "mul", "-", "mov", "mov", "mov", "mov", "mov", "mov",
            "mov", "mov", "mov", "mov",
        ],
        [
            "anl", "acall", "cpl", "cpl", "cjne", "cjne", "cjne", "cjne", "cjne", "cjne", "cjne",
            "cjne", "cjne", "cjne", "cjne", "cjne",
        ],
        [
            "push", "ajmp", "clr", "clr", "swap", "xch", "xch", "xch", "xch", "xch", "xch", "xch",
            "xch", "xch", "xch", "xch",
        ],
        [
            "pop", "acall", "setb", "setb", "da", "djnz", "xchd", "xchd", "djnz", "djnz", "djnz",
            "djnz", "djnz", "djnz", "djnz", "djnz",
        ],
        [
            "movx", "ajmp", "movx", "movx", "clr", "mov", "mov", "mov", "mov", "mov", "mov", "mov",
            "mov", "mov", "mov", "mov",
        ],
        [
            "movx", "acall", "movx", "movx", "cpl", "mov", "mov", "mov", "mov", "mov", "mov",
            "mov", "mov", "mov", "mov", "mov",
        ],
    ];
    const MANUAL_LENGTH_ROWS: [&[u8; 16]; 16] = [
        b"1231121111111111",
        b"3231121111111111",
        b"3211221111111111",
        b"3211221111111111",
        b"2223221111111111",
        b"2223221111111111",
        b"2223221111111111",
        b"2221232222222222",
        b"2221132222222222",
        b"3221221111111111",
        b"22211-2222222222",
        b"2221333333333333",
        b"2221121111111111",
        b"2221131122222222",
        b"1211121111111111",
        b"1211121111111111",
    ];

    #[rustfmt::skip]
    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T { match result { Ok(value) => value, Err(_) => std::process::abort() } }

    #[rustfmt::skip]
    fn some<T>(option: Option<T>) -> T { match option { Some(value) => value, None => std::process::abort() } }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Mcs51))
    }

    fn reg_operand(module: &mut AsmModule, reg: Reg) -> Operand {
        Operand::Register(must(register(module, reg)))
    }

    fn direct(value: i128) -> Operand {
        Operand::Expression(Expr::Integer(value))
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn bit(module: &mut AsmModule, value: i128) -> Operand {
        must(target_specific(module, "bit", vec![direct(value)]))
    }

    fn not_bit(module: &mut AsmModule, value: i128) -> Operand {
        must(target_specific(module, "not_bit", vec![direct(value)]))
    }

    fn assert_none<T, E: core::fmt::Debug>(result: Result<Option<T>, E>) {
        assert!(must(result).is_none());
    }

    fn operands_for_pattern(module: &mut AsmModule, pattern: Pattern) -> Vec<Operand> {
        match pattern {
            Pattern::None => Vec::new(),
            Pattern::Acc => vec![reg_operand(module, Reg::A)],
            Pattern::Carry => vec![reg_operand(module, Reg::C)],
            Pattern::Ab => vec![reg_operand(module, Reg::Ab)],
            Pattern::Dptr => vec![reg_operand(module, Reg::Dptr)],
            Pattern::Direct => vec![direct(0x34)],
            Pattern::Bit => vec![bit(module, 0x21)],
            Pattern::Rel => vec![imm(-2)],
            Pattern::Addr11 => vec![direct(0)],
            Pattern::Addr16 => vec![direct(0x1234)],
            Pattern::Indirect(reg) => vec![must(mem_base(module, Reg::R(reg)))],
            Pattern::Reg(reg) => vec![reg_operand(module, Reg::R(reg))],
            Pattern::AccImm => vec![reg_operand(module, Reg::A), imm(0x56)],
            Pattern::AccDirect => vec![reg_operand(module, Reg::A), direct(0x34)],
            Pattern::AccIndirect(reg) | Pattern::MovxAccIndirect(reg) => vec![
                reg_operand(module, Reg::A),
                must(mem_base(module, Reg::R(reg))),
            ],
            Pattern::AccReg(reg) => vec![
                reg_operand(module, Reg::A),
                reg_operand(module, Reg::R(reg)),
            ],
            Pattern::DirectAcc => vec![direct(0x34), reg_operand(module, Reg::A)],
            Pattern::DirectImm => vec![direct(0x34), imm(0x56)],
            Pattern::DirectDirect => vec![direct(0x78), direct(0x34)],
            Pattern::DirectIndirect(reg) => vec![direct(0x34), must(mem_base(module, Reg::R(reg)))],
            Pattern::DirectReg(reg) => vec![direct(0x34), reg_operand(module, Reg::R(reg))],
            Pattern::IndirectImm(reg) => vec![must(mem_base(module, Reg::R(reg))), imm(0x56)],
            Pattern::IndirectDirect(reg) => vec![must(mem_base(module, Reg::R(reg))), direct(0x34)],
            Pattern::IndirectAcc(reg) | Pattern::MovxIndirectAcc(reg) => vec![
                must(mem_base(module, Reg::R(reg))),
                reg_operand(module, Reg::A),
            ],
            Pattern::RegImm(reg) => vec![reg_operand(module, Reg::R(reg)), imm(0x56)],
            Pattern::RegDirect(reg) => vec![reg_operand(module, Reg::R(reg)), direct(0x34)],
            Pattern::RegAcc(reg) => vec![
                reg_operand(module, Reg::R(reg)),
                reg_operand(module, Reg::A),
            ],
            Pattern::DptrImm16 => vec![reg_operand(module, Reg::Dptr), imm(0x1234)],
            Pattern::BitRel => vec![bit(module, 0x21), imm(-2)],
            Pattern::BitCarry => vec![bit(module, 0x21), reg_operand(module, Reg::C)],
            Pattern::CarryBit => vec![reg_operand(module, Reg::C), bit(module, 0x21)],
            Pattern::CarryNotBit => vec![reg_operand(module, Reg::C), not_bit(module, 0x21)],
            Pattern::AccMemAPlusPc => vec![
                reg_operand(module, Reg::A),
                must(mem_a_plus(module, Reg::Pc)),
            ],
            Pattern::AccMemAPlusDptr => vec![
                reg_operand(module, Reg::A),
                must(mem_a_plus(module, Reg::Dptr)),
            ],
            Pattern::MemAPlusDptr => vec![must(mem_a_plus(module, Reg::Dptr))],
            Pattern::MovxAccDptr => vec![
                reg_operand(module, Reg::A),
                must(mem_base(module, Reg::Dptr)),
            ],
            Pattern::MovxDptrAcc => vec![
                must(mem_base(module, Reg::Dptr)),
                reg_operand(module, Reg::A),
            ],
            Pattern::CjneAccImmRel => vec![reg_operand(module, Reg::A), imm(0x56), imm(-2)],
            Pattern::CjneAccDirectRel => vec![reg_operand(module, Reg::A), direct(0x34), imm(-2)],
            Pattern::CjneIndirectImmRel(reg) => {
                vec![must(mem_base(module, Reg::R(reg))), imm(0x56), imm(-2)]
            }
            Pattern::CjneRegImmRel(reg) => {
                vec![reg_operand(module, Reg::R(reg)), imm(0x56), imm(-2)]
            }
            Pattern::DjnzDirectRel => vec![direct(0x34), imm(-2)],
            Pattern::DjnzRegRel(reg) => vec![reg_operand(module, Reg::R(reg)), imm(-2)],
        }
    }

    fn bytes_for_pattern(pattern: Pattern, opcode: u8) -> Vec<u8> {
        let mut bytes = vec![opcode];
        match pattern {
            Pattern::None
            | Pattern::Acc
            | Pattern::Carry
            | Pattern::Ab
            | Pattern::Dptr
            | Pattern::AccMemAPlusPc
            | Pattern::AccMemAPlusDptr
            | Pattern::MemAPlusDptr
            | Pattern::MovxAccDptr
            | Pattern::MovxAccIndirect(_)
            | Pattern::MovxDptrAcc
            | Pattern::MovxIndirectAcc(_)
            | Pattern::Indirect(_)
            | Pattern::Reg(_)
            | Pattern::AccIndirect(_)
            | Pattern::AccReg(_)
            | Pattern::IndirectAcc(_)
            | Pattern::RegAcc(_) => {}
            Pattern::Direct
            | Pattern::AccDirect
            | Pattern::DirectAcc
            | Pattern::DirectIndirect(_)
            | Pattern::DirectReg(_)
            | Pattern::IndirectDirect(_)
            | Pattern::RegDirect(_)
            | Pattern::DjnzDirectRel
            | Pattern::CjneAccDirectRel => bytes.push(0x34),
            Pattern::Bit
            | Pattern::BitRel
            | Pattern::BitCarry
            | Pattern::CarryBit
            | Pattern::CarryNotBit => bytes.push(0x21),
            Pattern::Rel | Pattern::DjnzRegRel(_) => bytes.push(0xfe),
            Pattern::Addr11 => bytes.push(0),
            Pattern::Addr16 | Pattern::DptrImm16 => bytes.extend_from_slice(&[0x12, 0x34]),
            Pattern::AccImm
            | Pattern::IndirectImm(_)
            | Pattern::RegImm(_)
            | Pattern::CjneAccImmRel
            | Pattern::CjneIndirectImmRel(_)
            | Pattern::CjneRegImmRel(_) => bytes.push(0x56),
            Pattern::DirectImm => bytes.extend_from_slice(&[0x34, 0x56]),
            Pattern::DirectDirect => bytes.extend_from_slice(&[0x34, 0x78]),
        }
        match pattern {
            Pattern::BitRel
            | Pattern::CjneAccImmRel
            | Pattern::CjneAccDirectRel
            | Pattern::CjneIndirectImmRel(_)
            | Pattern::CjneRegImmRel(_)
            | Pattern::DjnzDirectRel => bytes.push(0xfe),
            _ => {}
        }
        bytes
    }

    fn set_boundary(expr: &mut Expr, maximum: bool) {
        let Expr::Integer(value) = expr else {
            return;
        };
        *value = if *value < 0 {
            if maximum { 127 } else { -128 }
        } else if *value > i128::from(u8::MAX) {
            if maximum { i128::from(u16::MAX) } else { 0 }
        } else if maximum {
            i128::from(u8::MAX)
        } else {
            0
        };
    }

    fn set_operand_boundary(operand: &mut Operand, maximum: bool) {
        match operand {
            Operand::Immediate(expr) | Operand::Expression(expr) => set_boundary(expr, maximum),
            Operand::Memory(memory) => {
                if let Some(displacement) = &mut memory.displacement {
                    set_boundary(displacement, maximum);
                }
            }
            Operand::TargetSpecific { fields, .. } => {
                for field in fields {
                    set_operand_boundary(field, maximum);
                }
            }
            _ => {}
        }
    }

    fn boundary_operands_for_pattern(
        module: &mut AsmModule,
        pattern: Pattern,
        opcode: u8,
        maximum: bool,
    ) -> Vec<Operand> {
        if matches!(pattern, Pattern::Addr11) {
            let page = i128::from(u16::from(opcode & 0xe0) << 3);
            let low = if maximum { i128::from(u8::MAX) } else { 0 };
            return vec![direct(page | low)];
        }
        let mut operands = operands_for_pattern(module, pattern);
        for operand in &mut operands {
            set_operand_boundary(operand, maximum);
        }
        operands
    }

    #[test]
    fn all_documented_opcode_slots_are_covered() {
        let mut count = 0_usize;
        for opcode in u8::MIN..=u8::MAX {
            let row = usize::from(opcode >> 4);
            let column = usize::from(opcode & 0x0f);
            let manual_mnemonic = some(
                MANUAL_MNEMONIC_ROWS
                    .get(row)
                    .and_then(|values| values.get(column))
                    .copied(),
            );
            let manual_length = some(
                MANUAL_LENGTH_ROWS
                    .get(row)
                    .and_then(|values| values.get(column))
                    .copied(),
            );
            if MANUAL_RESERVED_OPCODES.contains(&opcode) {
                assert_eq!(manual_mnemonic, "-");
                assert_eq!(manual_length, b'-');
                assert!(def_for_opcode(opcode).is_none());
            } else {
                let def = some(def_for_opcode(opcode));
                assert_eq!(def.opcode, opcode);
                assert_eq!(def.mnemonic, manual_mnemonic, "opcode {opcode:02x}");
                assert_eq!(
                    def.pattern.len(),
                    usize::from(manual_length - b'0'),
                    "opcode {opcode:02x}"
                );
                count += 1;
            }
        }
        assert_eq!(count, super::DOCUMENTED_FORMS);
        assert_eq!(MANUAL_RESERVED_OPCODES.len(), super::RAW_FORMS);
        assert_eq!(count + MANUAL_RESERVED_OPCODES.len(), 256);
    }

    #[test]
    fn every_documented_opcode_decodes_and_reencodes() {
        let backend = backend();
        let mut module = module();
        for opcode in u8::MIN..=u8::MAX {
            let Some(def) = def_for_opcode(opcode) else {
                continue;
            };
            let bytes = bytes_for_pattern(def.pattern, opcode);
            let (mut decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, def.pattern.len());
            assert_eq!(decoded.opcode, u32::from(opcode));
            assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
            decoded.encoding = None;
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
        }
    }

    #[test]
    fn every_documented_form_encodes_to_table_opcode() {
        let backend = backend();
        let mut module = module();
        for opcode in u8::MIN..=u8::MAX {
            let Some(def) = def_for_opcode(opcode) else {
                continue;
            };
            let mut instruction = Instruction::new(0, must(module.intern(def.mnemonic)));
            instruction.operands = operands_for_pattern(&mut module, def.pattern);
            if matches!(def.pattern, Pattern::Addr11) {
                let page_value = i128::from(u16::from(opcode & 0xe0) << 3);
                instruction.operands = vec![direct(page_value)];
            }
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                bytes_for_pattern(def.pattern, opcode)
            );
        }
    }

    #[test]
    fn raw_reserved_opcode_round_trips() {
        let backend = backend();
        let mut module = module();
        let (decoded, len) = some(must(backend.decode_instruction(&mut module, &[0xa5])));
        assert_eq!(len, 1);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
        assert!(some(decoded.encoding.as_ref()).canonical);
        assert_eq!(must(backend.encode_instruction(&module, &decoded)), [0xa5]);
    }

    #[test]
    fn every_documented_form_is_canonical_at_operand_boundaries() {
        let backend = backend();
        let mut module = module();
        let mut cases = 0_usize;
        for opcode in u8::MIN..=u8::MAX {
            let Some(def) = def_for_opcode(opcode) else {
                continue;
            };
            for maximum in [false, true] {
                let mut instruction = Instruction::new(0, must(module.intern(def.mnemonic)));
                instruction.operands =
                    boundary_operands_for_pattern(&mut module, def.pattern, opcode, maximum);
                let bytes = must(backend.encode_instruction(&module, &instruction));
                assert_eq!(bytes.first().copied(), Some(opcode));
                let (mut decoded, used) =
                    some(must(backend.decode_instruction(&mut module, &bytes)));
                assert_eq!(used, def.pattern.len());
                assert!(some(decoded.encoding.as_ref()).canonical);
                decoded.encoding = None;
                assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
                cases += 1;
            }
        }
        assert_eq!(cases, super::DOCUMENTED_FORMS * 2);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "private 8051 validation coverage is intentionally table-shaped"
    )]
    fn private_validation_edges_are_covered() {
        let mut module = module();
        let mut symbolic = Expr::Symbol(must(module.intern("boundary-symbol")));
        set_boundary(&mut symbolic, false);
        assert!(matches!(symbolic, Expr::Symbol(_)));
        let mut boundary_memory = Operand::Memory(MemoryOperand {
            displacement: Some(Expr::Integer(1)),
            ..MemoryOperand::new()
        });
        set_operand_boundary(&mut boundary_memory, true);
        assert!(matches!(
            boundary_memory,
            Operand::Memory(MemoryOperand {
                displacement: Some(Expr::Integer(255)),
                ..
            })
        ));
        let empty: &[Operand] = &[];
        let acc = reg_operand(&mut module, Reg::A);
        let carry = reg_operand(&mut module, Reg::C);
        let dptr = reg_operand(&mut module, Reg::Dptr);
        let r0 = reg_operand(&mut module, Reg::R(0));
        let r1 = reg_operand(&mut module, Reg::R(1));
        let direct_operand_value = direct(0x12);
        let imm_operand_value = imm(0x34);
        let bit_operand_value = bit(&mut module, 0x21);
        let mem_r0 = must(mem_base(&mut module, Reg::R(0)));
        let mem_r1 = must(mem_base(&mut module, Reg::R(1)));
        let mem_dptr = must(mem_base(&mut module, Reg::Dptr));
        let mem_a_dptr = must(mem_a_plus(&mut module, Reg::Dptr));

        assert_none(super::encode_with_def(
            &module,
            some(def_for_opcode(0x80)),
            empty,
        ));
        assert_none(super::encode_with_def(
            &module,
            some(def_for_opcode(0x01)),
            empty,
        ));
        assert_none(super::encode_with_def(
            &module,
            some(def_for_opcode(0x02)),
            empty,
        ));
        assert_eq!(
            must(super::encode_with_def(
                &module,
                some(def_for_opcode(0x00)),
                core::slice::from_ref(&imm_operand_value)
            )),
            None
        );
        assert_eq!(
            must(super::encode_with_def(
                &module,
                some(def_for_opcode(0x04)),
                empty
            )),
            None
        );

        assert_none(super::encode_acc_value(
            &module,
            0,
            empty,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_unary_memory(&module, 0, empty, 0));
        assert_none(super::encode_unary_register(&module, 0, empty, 0));
        assert_none(super::encode_acc_memory(&module, 0, empty, 0));
        assert_none(super::encode_acc_memory_base(&module, 0, empty, Reg::Dptr));
        assert_none(super::encode_acc_register(&module, 0, empty, 0));
        assert_none(super::encode_value_acc(&module, 0, empty));
        assert_none(super::encode_value_value(
            &module,
            0,
            empty,
            super::ValueKind::Direct,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_direct_direct(&module, 0, empty));
        assert_none(super::encode_value_memory(&module, 0, empty, 0));
        assert_none(super::encode_value_register(&module, 0, empty, 0));
        assert_none(super::encode_memory_value(
            &module,
            0,
            empty,
            0,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_memory_acc(&module, 0, empty, 0));
        assert_none(super::encode_memory_base_acc(&module, 0, empty, Reg::Dptr));
        assert_none(super::encode_register_value(
            &module,
            0,
            empty,
            0,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_register_acc(&module, 0, empty, 0));
        assert_none(super::encode_dptr_imm16(&module, 0, empty));
        assert_none(super::encode_bit_rel(&module, 0, empty));
        assert_none(super::encode_bit_carry(&module, 0, empty));
        assert_none(super::encode_carry_bit(&module, 0, empty, false));
        assert_none(super::encode_acc_mem_a_plus(&module, 0, empty, Reg::Dptr));
        assert_none(super::encode_mem_a_plus_dptr(&module, 0, empty));
        assert_none(super::encode_cjne_acc(
            &module,
            0,
            empty,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_cjne_memory(&module, 0, empty, 0));
        assert_none(super::encode_cjne_register(&module, 0, empty, 0));
        assert_none(super::encode_djnz_direct(&module, 0, empty));
        assert_none(super::encode_djnz_register(&module, 0, empty, 0));
        assert_none(super::encode_addr11(0x01, 0x0200));

        assert_none(super::encode_acc_value(
            &module,
            0,
            &[direct_operand_value.clone(), imm_operand_value.clone()],
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_unary_memory(
            &module,
            0,
            core::slice::from_ref(&mem_r1),
            0,
        ));
        assert_none(super::encode_unary_register(
            &module,
            0,
            core::slice::from_ref(&r1),
            0,
        ));
        assert_none(super::encode_acc_memory(
            &module,
            0,
            &[acc.clone(), mem_r1.clone()],
            0,
        ));
        assert_none(super::encode_acc_memory_base(
            &module,
            0,
            &[acc.clone(), mem_r0.clone()],
            Reg::Dptr,
        ));
        assert_none(super::encode_acc_register(
            &module,
            0,
            &[acc.clone(), r1.clone()],
            0,
        ));
        assert_none(super::encode_value_acc(
            &module,
            0,
            &[imm_operand_value.clone(), acc.clone()],
        ));
        assert_none(super::encode_value_value(
            &module,
            0,
            &[direct_operand_value.clone(), acc.clone()],
            super::ValueKind::Direct,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_direct_direct(
            &module,
            0,
            &[direct_operand_value.clone(), acc.clone()],
        ));
        assert_none(super::encode_value_memory(
            &module,
            0,
            &[direct_operand_value.clone(), mem_r1.clone()],
            0,
        ));
        assert_none(super::encode_value_register(
            &module,
            0,
            &[direct_operand_value.clone(), r1.clone()],
            0,
        ));
        assert_none(super::encode_memory_value(
            &module,
            0,
            &[mem_r1.clone(), imm_operand_value.clone()],
            0,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_memory_acc(
            &module,
            0,
            &[mem_r1.clone(), acc.clone()],
            0,
        ));
        assert_none(super::encode_memory_acc(
            &module,
            0,
            &[mem_r0.clone(), r1.clone()],
            0,
        ));
        assert_none(super::encode_memory_base_acc(
            &module,
            0,
            &[mem_r0.clone(), acc.clone()],
            Reg::Dptr,
        ));
        assert_none(super::encode_memory_base_acc(
            &module,
            0,
            &[mem_dptr, r1.clone()],
            Reg::Dptr,
        ));
        assert_none(super::encode_register_value(
            &module,
            0,
            &[r1.clone(), imm_operand_value.clone()],
            0,
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_register_acc(
            &module,
            0,
            &[r1.clone(), acc.clone()],
            0,
        ));
        assert_none(super::encode_register_acc(
            &module,
            0,
            &[r0.clone(), r1.clone()],
            0,
        ));
        assert_none(super::encode_dptr_imm16(
            &module,
            0,
            &[acc.clone(), imm(0x1234)],
        ));
        assert_none(super::encode_dptr_imm16(&module, 0, &[dptr, acc.clone()]));
        assert_none(super::encode_bit_rel(
            &module,
            0,
            &[acc.clone(), imm_operand_value.clone()],
        ));
        assert_none(super::encode_bit_rel(
            &module,
            0,
            &[bit_operand_value.clone(), acc.clone()],
        ));
        assert_none(super::encode_bit_carry(&module, 0, &[acc.clone(), carry]));
        let not_bit_operand_value = not_bit(&mut module, 0x21);
        assert_none(super::encode_carry_bit(
            &module,
            0,
            &[acc.clone(), not_bit_operand_value],
            true,
        ));
        assert_none(super::encode_acc_mem_a_plus(
            &module,
            0,
            &[acc.clone(), mem_a_dptr.clone()],
            Reg::Pc,
        ));
        assert_none(super::encode_acc_mem_a_plus(
            &module,
            0,
            &[r0.clone(), mem_a_dptr],
            Reg::Dptr,
        ));
        assert_none(super::encode_mem_a_plus_dptr(
            &module,
            0,
            core::slice::from_ref(&mem_r0),
        ));
        assert_none(super::encode_cjne_acc(
            &module,
            0,
            &[r0.clone(), imm_operand_value.clone(), imm(-1)],
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_cjne_acc(
            &module,
            0,
            &[acc.clone(), imm_operand_value.clone(), acc.clone()],
            super::ValueKind::Imm8,
        ));
        assert_none(super::encode_cjne_memory(
            &module,
            0,
            &[mem_r1, imm_operand_value.clone(), imm(-1)],
            0,
        ));
        assert_none(super::encode_cjne_memory(
            &module,
            0,
            &[mem_r0.clone(), direct_operand_value.clone(), imm(-1)],
            0,
        ));
        assert_none(super::encode_cjne_memory(
            &module,
            0,
            &[mem_r0, imm_operand_value.clone(), acc.clone()],
            0,
        ));
        assert_none(super::encode_cjne_register(
            &module,
            0,
            &[r1.clone(), imm_operand_value.clone(), imm(-1)],
            0,
        ));
        assert_none(super::encode_cjne_register(
            &module,
            0,
            &[r0.clone(), direct_operand_value.clone(), imm(-1)],
            0,
        ));
        assert_none(super::encode_cjne_register(
            &module,
            0,
            &[r0.clone(), imm_operand_value.clone(), acc.clone()],
            0,
        ));
        assert_none(super::encode_djnz_direct(
            &module,
            0,
            &[acc.clone(), imm(-1)],
        ));
        assert_none(super::encode_djnz_direct(
            &module,
            0,
            &[direct_operand_value.clone(), acc.clone()],
        ));
        assert_none(super::encode_djnz_register(&module, 0, &[r1, imm(-1)], 0));
        assert_none(super::encode_djnz_register(
            &module,
            0,
            &[r0, acc.clone()],
            0,
        ));

        let mut malformed_memory = MemoryOperand::new();
        malformed_memory.base = Some(must(register(&mut module, Reg::R(0))));
        malformed_memory.index = Some(must(register(&mut module, Reg::R(1))));
        assert_eq!(
            must(super::memory_base_matches(
                &module,
                &Operand::Memory(malformed_memory),
                Reg::R(0)
            )),
            super::Match::No
        );
        let memory_without_base = Operand::Memory(MemoryOperand::new());
        assert_eq!(
            must(super::memory_base_matches(
                &module,
                &memory_without_base,
                Reg::R(0)
            )),
            super::Match::No
        );
        let mut scaled_memory = MemoryOperand::new();
        scaled_memory.base = Some(must(register(&mut module, Reg::R(0))));
        scaled_memory.scale = 2;
        assert_eq!(
            must(super::memory_base_matches(
                &module,
                &Operand::Memory(scaled_memory),
                Reg::R(0)
            )),
            super::Match::No
        );
        assert_eq!(
            must(super::memory_a_plus_matches(
                &module,
                &direct_operand_value,
                Reg::Dptr
            )),
            super::Match::No
        );
        let mut displaced = MemoryOperand::new();
        displaced.displacement = Some(Expr::Integer(1));
        assert_eq!(
            must(super::memory_a_plus_matches(
                &module,
                &Operand::Memory(displaced),
                Reg::Dptr
            )),
            super::Match::No
        );
        let mut scaled_a_plus = MemoryOperand::new();
        scaled_a_plus.scale = 2;
        assert_eq!(
            must(super::memory_a_plus_matches(
                &module,
                &Operand::Memory(scaled_a_plus),
                Reg::Dptr
            )),
            super::Match::No
        );
        let mut wrong_index = MemoryOperand::new();
        wrong_index.base = Some(must(register(&mut module, Reg::Dptr)));
        wrong_index.index = Some(must(register(&mut module, Reg::R(0))));
        assert_eq!(
            must(super::memory_a_plus_matches(
                &module,
                &Operand::Memory(wrong_index),
                Reg::Dptr
            )),
            super::Match::No
        );
        assert_eq!(
            must(super::memory_a_plus_matches(
                &module,
                &memory_without_base,
                Reg::Dptr
            )),
            super::Match::No
        );

        assert_none(super::operand_value_for(
            &module,
            &direct_operand_value,
            super::ValueKind::Imm8,
        ));
        assert_none(super::operand_value_for(
            &module,
            &imm_operand_value,
            super::ValueKind::Direct,
        ));
        let empty_not_bit = must(target_specific(&mut module, "not_bit", Vec::new()));
        assert_none(super::bit_operand_value(&module, &empty_not_bit, true));
        let empty_bit = must(target_specific(&mut module, "bit", Vec::new()));
        assert_none(super::bit_operand_value(&module, &empty_bit, false));
        assert_none(super::bit_operand_value(&module, &bit_operand_value, true));
        assert_none(super::bit_operand_value(
            &module,
            &direct_operand_value,
            true,
        ));
        assert_none(super::bit_operand_value(&module, &acc, false));
        assert_none(super::target_value(&module, &[], "mcs51 target"));
        let other_target = must(target_specific(
            &mut module,
            "other",
            vec![direct_operand_value.clone()],
        ));
        assert_none(super::operand_integer(
            &module,
            &other_target,
            "mcs51 operand",
        ));
        let direct_target = must(target_specific(
            &mut module,
            "direct",
            vec![direct_operand_value],
        ));
        assert_eq!(
            must(super::direct_integer(
                &module,
                &direct_target,
                "mcs51 direct"
            )),
            Some(0x12)
        );
        assert_eq!(
            must(super::expr_value(
                &Expr::SectionOffset {
                    section: AsmSectionId::from_raw(0),
                    offset: 3,
                },
                "mcs51 expr"
            )),
            3
        );
        assert!(
            super::expr_value(&Expr::Symbol(must(module.intern("sym"))), "mcs51 expr").is_err()
        );
        assert!(super::byte_value(256, "mcs51 byte").is_err());
        assert!(super::word_value(-1, "mcs51 word").is_err());
        assert!(super::direct_operand(&[], 0).is_err());
        assert!(super::imm_operand(&[], 0).is_err());

        for (class, index, expected) in [
            ("gpr", 2, Reg::R(2)),
            ("acc", 0, Reg::A),
            ("carry", 7, Reg::C),
            ("dptr", 0, Reg::Dptr),
            ("pc", 1, Reg::Pc),
            ("pair", 0, Reg::Ab),
            ("sfr", 0, Reg::B),
        ] {
            let register = Register {
                name: must(module.intern("alias")),
                class: Some(must(module.intern(class))),
                index: Some(index),
            };
            assert_eq!(must(super::register_kind(&module, &register)), expected);
        }
        for (class, index) in [
            ("acc", 1),
            ("carry", 0),
            ("dptr", 1),
            ("pc", 0),
            ("pair", 1),
            ("sfr", 1),
        ] {
            let bad_index_register = Register {
                name: must(module.intern("alias")),
                class: Some(must(module.intern(class))),
                index: Some(index),
            };
            assert!(super::register_kind(&module, &bad_index_register).is_err());
        }
        let unknown_register = Register {
            name: must(module.intern("alias")),
            class: Some(must(module.intern("unknown"))),
            index: Some(0),
        };
        assert!(super::register_kind(&module, &unknown_register).is_err());
        let unclassified_register = Register {
            name: must(module.intern("alias")),
            class: None,
            index: None,
        };
        assert!(super::register_kind(&module, &unclassified_register).is_err());
        assert_eq!(super::register_name("b"), Some(Reg::B));
        assert_eq!(super::register_name("rX"), None);
        assert_eq!(Reg::B.name(), "b");
        assert_eq!(Reg::B.class_name(), "sfr");
    }

    #[test]
    fn helper_edges_are_covered() {
        let backend = backend();
        let mut module = module();
        assert_eq!(backend.family(), IsaFamily::Mcs51);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().family, IsaFamily::Mcs51);

        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0x02])).is_none());

        let nop = must(module.intern("nop"));
        let mut preserved = Instruction::new(0, nop);
        preserved.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![0x00],
            canonical: false,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &preserved)),
            [0x00]
        );

        let insn = must(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands = vec![imm(-1), direct(0x80)];
        assert_eq!(
            must(backend.encode_instruction(&module, &raw)),
            [0xff, 0x80]
        );
        raw.operands = Vec::new();
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![reg_operand(&mut module, Reg::A)];
        assert!(backend.encode_instruction(&module, &raw).is_err());

        let ajmp = must(module.intern("ajmp"));
        let mut jump = Instruction::new(0, ajmp);
        jump.operands = vec![direct(0x07ff)];
        assert_eq!(
            must(backend.encode_instruction(&module, &jump)),
            [0xe1, 0xff]
        );
        jump.operands = vec![direct(0x0800)];
        assert!(backend.encode_instruction(&module, &jump).is_err());
        jump.operands = vec![direct(-1)];
        assert!(backend.encode_instruction(&module, &jump).is_err());
        jump.operands = vec![direct(0x1_0000)];
        assert!(backend.encode_instruction(&module, &jump).is_err());

        let mov = must(module.intern("mov"));
        let mut move_direct = Instruction::new(0, mov);
        move_direct.operands = vec![direct(0x20), direct(0x21)];
        assert_eq!(
            must(backend.encode_instruction(&module, &move_direct)),
            [0x85, 0x21, 0x20]
        );
        move_direct.operands = vec![direct(0x100), direct(0x21)];
        assert!(backend.encode_instruction(&module, &move_direct).is_err());
        move_direct.operands = vec![reg_operand(&mut module, Reg::Dptr), imm(0x1234)];
        assert_eq!(
            must(backend.encode_instruction(&module, &move_direct)),
            [0x90, 0x12, 0x34]
        );

        let orl = must(module.intern("orl"));
        let mut carry_not = Instruction::new(0, orl);
        carry_not.operands = vec![reg_operand(&mut module, Reg::C), not_bit(&mut module, 0x21)];
        assert_eq!(
            must(backend.encode_instruction(&module, &carry_not)),
            [0xa0, 0x21]
        );
        let bad_bit = Operand::TargetSpecific {
            kind: must(module.intern("not_bit")),
            fields: vec![Operand::Expression(Expr::Integer(0x100))],
        };
        carry_not.operands = vec![reg_operand(&mut module, Reg::C), bad_bit];
        assert!(backend.encode_instruction(&module, &carry_not).is_err());

        let mut bad_memory = MemoryOperand::new();
        bad_memory.base = Some(must(register(&mut module, Reg::R(0))));
        bad_memory.displacement = Some(Expr::Integer(1));
        let mut inc = Instruction::new(0, must(module.intern("inc")));
        inc.operands = vec![Operand::Memory(bad_memory)];
        assert!(backend.encode_instruction(&module, &inc).is_err());

        let bad_reg = Register {
            name: must(module.intern("r8")),
            class: Some(must(module.intern("gpr"))),
            index: Some(8),
        };
        inc.operands = vec![Operand::Register(bad_reg)];
        assert!(backend.encode_instruction(&module, &inc).is_err());
    }
}
