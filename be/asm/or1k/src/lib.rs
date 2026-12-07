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

const RAW_FORMS: usize = 3;
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of declared `OpenRISC` 1000 instruction forms (structured plus raw preservation).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (OpenRISC 1000 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Big-endian 32-bit ORBIS32 instruction set: ALU, shifts, extensions, loads/stores, set-flag comparisons, branches/jumps, system traps, and SPR access",
    },
    TableProvenance {
        source: "Stratum first-party OpenRISC 1000 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression", "memory"];
const FEATURES: &[&str] = &["base", "alu", "memory", "branch", "flag", "system", "raw"];

/// Compatibility smoke table of canonical `OpenRISC` 1000 instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x1500_0000,
        mnemonic: "l.nop",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x15],
        big: Some(&[0x15, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x2400_0000,
        mnemonic: "l.rfe",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x24],
        big: Some(&[0x24, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x2200_0000,
        mnemonic: "l.msync",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x22],
        big: Some(&[0x22, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x2300_0000,
        mnemonic: "l.csync",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x23],
        big: Some(&[0x23, 0x00, 0x00, 0x00]),
    },
];

/// Backend family metadata for `OpenRISC` 1000.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Or1k,
    aliases: &["or1k", "or32", "openrisc", "or1k-elf", "or1k-unknown-elf"],
    modes: &["or1k", "orbis32"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// `OpenRISC` 1000 target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Or1k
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

/// Returns the `OpenRISC` 1000 target backend instance.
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
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("or1k instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(word.to_be_bytes().to_vec())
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
        let word = u32::from_be_bytes(raw);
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
    Nop,
    Fixed,
    Alu3Reg,
    Alu2Sec,
    AluSimm16,
    AluUimm16,
    ShiftImm6,
    Movhi,
    Load,
    Store,
    SetFlagReg,
    SetFlagImm,
    Branch26,
    JumpReg,
    K16,
    Mfspr,
    Mtspr,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    bits: u32,
    form: Form,
}

macro_rules! def {
    ($mnemonic:expr, $bits:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            bits: $bits,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    // Fixed and optional-immediate nop
    def!("l.nop", 0x1500_0000, Form::Nop),
    def!("l.rfe", 0x2400_0000, Form::Fixed),
    def!("l.msync", 0x2200_0000, Form::Fixed),
    def!("l.psync", 0x2280_0000, Form::Fixed),
    def!("l.csync", 0x2300_0000, Form::Fixed),
    // 3-register ALU
    def!("l.add", 0xe000_0000, Form::Alu3Reg),
    def!("l.addc", 0xe000_0001, Form::Alu3Reg),
    def!("l.sub", 0xe000_0002, Form::Alu3Reg),
    def!("l.and", 0xe000_0003, Form::Alu3Reg),
    def!("l.or", 0xe000_0004, Form::Alu3Reg),
    def!("l.xor", 0xe000_0005, Form::Alu3Reg),
    def!("l.sll", 0xe000_0008, Form::Alu3Reg),
    def!("l.srl", 0xe000_0048, Form::Alu3Reg),
    def!("l.sra", 0xe000_0088, Form::Alu3Reg),
    def!("l.ror", 0xe000_00c8, Form::Alu3Reg),
    def!("l.mul", 0xe000_0306, Form::Alu3Reg),
    def!("l.div", 0xe000_0309, Form::Alu3Reg),
    def!("l.divu", 0xe000_030a, Form::Alu3Reg),
    def!("l.mulu", 0xe000_030b, Form::Alu3Reg),
    // 2-register secondary ALU
    def!("l.exths", 0xe000_000c, Form::Alu2Sec),
    def!("l.extbs", 0xe000_004c, Form::Alu2Sec),
    def!("l.exthz", 0xe000_008c, Form::Alu2Sec),
    def!("l.extbz", 0xe000_00cc, Form::Alu2Sec),
    def!("l.ff1", 0xe000_000f, Form::Alu2Sec),
    def!("l.fl1", 0xe000_010f, Form::Alu2Sec),
    // Immediate ALU
    def!("l.addi", 0x9c00_0000, Form::AluSimm16),
    def!("l.addic", 0xa000_0000, Form::AluSimm16),
    def!("l.andi", 0xa400_0000, Form::AluUimm16),
    def!("l.ori", 0xa800_0000, Form::AluUimm16),
    def!("l.xori", 0xac00_0000, Form::AluSimm16),
    def!("l.muli", 0xb000_0000, Form::AluSimm16),
    // Immediate shifts
    def!("l.slli", 0xb800_0000, Form::ShiftImm6),
    def!("l.srli", 0xb800_0040, Form::ShiftImm6),
    def!("l.srai", 0xb800_0080, Form::ShiftImm6),
    def!("l.rori", 0xb800_00c0, Form::ShiftImm6),
    // High immediate load
    def!("l.movhi", 0x1800_0000, Form::Movhi),
    // Loads
    def!("l.lwz", 0x8400_0000, Form::Load),
    def!("l.lws", 0x8800_0000, Form::Load),
    def!("l.lbz", 0x8c00_0000, Form::Load),
    def!("l.lbs", 0x9000_0000, Form::Load),
    def!("l.lhz", 0x9400_0000, Form::Load),
    def!("l.lhs", 0x9800_0000, Form::Load),
    // Stores
    def!("l.sw", 0xd400_0000, Form::Store),
    def!("l.sb", 0xd800_0000, Form::Store),
    def!("l.sh", 0xdc00_0000, Form::Store),
    // Set-flag register comparisons
    def!("l.sfeq", 0xe400_0000, Form::SetFlagReg),
    def!("l.sfne", 0xe420_0000, Form::SetFlagReg),
    def!("l.sfgtu", 0xe440_0000, Form::SetFlagReg),
    def!("l.sfgeu", 0xe460_0000, Form::SetFlagReg),
    def!("l.sfltu", 0xe480_0000, Form::SetFlagReg),
    def!("l.sfleu", 0xe4a0_0000, Form::SetFlagReg),
    def!("l.sfgts", 0xe540_0000, Form::SetFlagReg),
    def!("l.sfges", 0xe560_0000, Form::SetFlagReg),
    def!("l.sflts", 0xe580_0000, Form::SetFlagReg),
    def!("l.sfles", 0xe5a0_0000, Form::SetFlagReg),
    // Set-flag immediate comparisons
    def!("l.sfeqi", 0xbc00_0000, Form::SetFlagImm),
    def!("l.sfnei", 0xbc20_0000, Form::SetFlagImm),
    def!("l.sfgtui", 0xbc40_0000, Form::SetFlagImm),
    def!("l.sfgeui", 0xbc60_0000, Form::SetFlagImm),
    def!("l.sfltui", 0xbc80_0000, Form::SetFlagImm),
    def!("l.sfleui", 0xbca0_0000, Form::SetFlagImm),
    def!("l.sfgtsi", 0xbd40_0000, Form::SetFlagImm),
    def!("l.sfgesi", 0xbd60_0000, Form::SetFlagImm),
    def!("l.sfltsi", 0xbd80_0000, Form::SetFlagImm),
    def!("l.sflesi", 0xbda0_0000, Form::SetFlagImm),
    // Branches and jumps
    def!("l.j", 0x0000_0000, Form::Branch26),
    def!("l.jal", 0x0400_0000, Form::Branch26),
    def!("l.bnf", 0x0c00_0000, Form::Branch26),
    def!("l.bf", 0x1000_0000, Form::Branch26),
    def!("l.jr", 0x4400_0000, Form::JumpReg),
    def!("l.jalr", 0x4800_0000, Form::JumpReg),
    // System and SPR
    def!("l.sys", 0x2000_0000, Form::K16),
    def!("l.trap", 0x2100_0000, Form::K16),
    def!("l.mfspr", 0xb400_0000, Form::Mfspr),
    def!("l.mtspr", 0xc000_0000, Form::Mtspr),
];

fn ensure_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Or1k {
        Ok(())
    } else {
        Err(Error::Unsupported("or1k target family"))
    }
}

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn try_encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if matches!(mnemonic, "insn" | "insn32" | ".insn" | ".word" | ".inst") {
        let [op] = operands else {
            return Err(Error::Malformed("or1k raw word operand count"));
        };
        return Ok(Some(
            operand_u32(op, "or1k raw word")?.to_be_bytes().to_vec(),
        ));
    }
    if matches!(mnemonic, "insn16" | ".short") {
        let [op] = operands else {
            return Err(Error::Malformed("or1k raw halfword operand count"));
        };
        return Ok(Some(
            operand_u16(op, "or1k raw halfword")?.to_be_bytes().to_vec(),
        ));
    }
    if matches!(mnemonic, "insn8" | ".byte") {
        let [op] = operands else {
            return Err(Error::Malformed("or1k raw byte operand count"));
        };
        return Ok(Some(vec![operand_u8(op, "or1k raw byte")?]));
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "single OR1K format dispatch keeps opcode and bitfield masks aligned"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Nop => match operands {
            [] => Ok(def.bits),
            [imm] => Ok(def.bits | u32::from(operand_u16(imm, "or1k nop k16")?)),
            _ => Err(Error::Malformed("or1k operand count")),
        },
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("or1k operand count"));
            }
            Ok(def.bits)
        }
        Form::Alu3Reg => {
            let [rd, ra, rb] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits
                | (reg_num(module, rd)? << 21)
                | (reg_num(module, ra)? << 16)
                | (reg_num(module, rb)? << 11))
        }
        Form::Alu2Sec => {
            let [rd, ra] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits | (reg_num(module, rd)? << 21) | (reg_num(module, ra)? << 16))
        }
        Form::AluSimm16 => {
            let [rd, ra, imm] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits
                | (reg_num(module, rd)? << 21)
                | (reg_num(module, ra)? << 16)
                | u32::from(operand_simm16(imm)?))
        }
        Form::AluUimm16 | Form::Mfspr => {
            let [rd, ra, imm] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits
                | (reg_num(module, rd)? << 21)
                | (reg_num(module, ra)? << 16)
                | u32::from(operand_u16(imm, "or1k uimm16")?))
        }
        Form::ShiftImm6 => {
            let [rd, ra, imm] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            let val = operand_value(imm, "or1k shift uimm6")?;
            if !(0..=63).contains(&val) {
                return Err(Error::ValueOutOfRange("or1k shift uimm6"));
            }
            Ok(def.bits
                | (reg_num(module, rd)? << 21)
                | (reg_num(module, ra)? << 16)
                | u32::try_from(val).unwrap_or(0))
        }
        Form::Movhi => {
            let [rd, imm] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits
                | (reg_num(module, rd)? << 21)
                | u32::from(operand_u16(imm, "or1k uimm16")?))
        }
        Form::Load => {
            let [rd, mem] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            let (ra, disp) = memory_base_disp(module, mem)?;
            Ok(def.bits | (reg_num(module, rd)? << 21) | (ra << 16) | u32::from(disp))
        }
        Form::Store => {
            let [mem, rb] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            let (ra, disp) = memory_base_disp(module, mem)?;
            let field = u32::from(disp);
            let high = (field >> 11) & 0x1f;
            let low = field & 0x7ff;
            Ok(def.bits | (high << 21) | (ra << 16) | (reg_num(module, rb)? << 11) | low)
        }
        Form::SetFlagReg => {
            let [ra, rb] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits | (reg_num(module, ra)? << 16) | (reg_num(module, rb)? << 11))
        }
        Form::SetFlagImm => {
            let [ra, imm] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits | (reg_num(module, ra)? << 16) | u32::from(operand_simm16(imm)?))
        }
        Form::Branch26 => {
            let [off] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            let val = operand_value(off, "or1k branch offset")?;
            if !(-33_554_432..=33_554_431).contains(&val) {
                return Err(Error::ValueOutOfRange("or1k branch offset"));
            }
            Ok(def.bits | u32::try_from(val & 0x03ff_ffff).unwrap_or(0))
        }
        Form::JumpReg => {
            let [rb] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits | (reg_num(module, rb)? << 11))
        }
        Form::K16 => {
            let [imm] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            Ok(def.bits | u32::from(operand_u16(imm, "or1k k16")?))
        }
        Form::Mtspr => {
            let [ra, rb, imm] = operands else {
                return Err(Error::Malformed("or1k operand count"));
            };
            let field = u32::from(operand_u16(imm, "or1k spr k16")?);
            let high = (field >> 11) & 0x1f;
            let low = field & 0x7ff;
            Ok(def.bits
                | (high << 21)
                | (reg_num(module, ra)? << 16)
                | (reg_num(module, rb)? << 11)
                | low)
        }
    }
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<(&'static Def, Vec<Operand>)>> {
    let Some(def) = DEFS.iter().find(|def| matches_def(def, word)) else {
        return Ok(None);
    };
    let rd = (word >> 21) & 0x1f;
    let ra = (word >> 16) & 0x1f;
    let rb = (word >> 11) & 0x1f;
    let imm16 = u16::try_from(word & 0xffff).unwrap_or(0);
    let simm16 = i128::from(imm16.cast_signed());
    let split16 = u16::try_from((rd << 11) | (word & 0x7ff)).unwrap_or(0);
    let operands = match def.form {
        Form::Nop => {
            if imm16 == 0 {
                Vec::new()
            } else {
                vec![imm_operand(i128::from(imm16))]
            }
        }
        Form::Fixed => Vec::new(),
        Form::Alu3Reg => vec![
            reg_operand(module, rd)?,
            reg_operand(module, ra)?,
            reg_operand(module, rb)?,
        ],
        Form::Alu2Sec => vec![reg_operand(module, rd)?, reg_operand(module, ra)?],
        Form::AluSimm16 => vec![
            reg_operand(module, rd)?,
            reg_operand(module, ra)?,
            imm_operand(simm16),
        ],
        Form::AluUimm16 | Form::Mfspr => vec![
            reg_operand(module, rd)?,
            reg_operand(module, ra)?,
            imm_operand(i128::from(imm16)),
        ],
        Form::ShiftImm6 => vec![
            reg_operand(module, rd)?,
            reg_operand(module, ra)?,
            imm_operand(i128::from(word & 0x3f)),
        ],
        Form::Movhi => vec![reg_operand(module, rd)?, imm_operand(i128::from(imm16))],
        Form::Load => vec![
            reg_operand(module, rd)?,
            memory_operand(module, ra, simm16)?,
        ],
        Form::Store => vec![
            memory_operand(module, ra, i128::from(split16.cast_signed()))?,
            reg_operand(module, rb)?,
        ],
        Form::SetFlagReg => vec![reg_operand(module, ra)?, reg_operand(module, rb)?],
        Form::SetFlagImm => vec![reg_operand(module, ra)?, imm_operand(simm16)],
        Form::Branch26 => vec![imm_operand(sign_extend(word & 0x03ff_ffff, 26))],
        Form::JumpReg => vec![reg_operand(module, rb)?],
        Form::K16 => vec![imm_operand(i128::from(imm16))],
        Form::Mtspr => vec![
            reg_operand(module, ra)?,
            reg_operand(module, rb)?,
            imm_operand(i128::from(split16)),
        ],
    };
    Ok(Some((def, operands)))
}

fn matches_def(def: &Def, word: u32) -> bool {
    match def.form {
        Form::Nop | Form::K16 => (word & 0xffff_0000) == def.bits,
        Form::Fixed => word == def.bits,
        Form::Alu3Reg => (word & 0xfc00_07ff) == def.bits,
        Form::Alu2Sec => (word & 0xfc00_ffff) == def.bits,
        Form::AluSimm16
        | Form::AluUimm16
        | Form::Load
        | Form::Store
        | Form::Mfspr
        | Form::Mtspr
        | Form::Branch26 => (word & 0xfc00_0000) == def.bits,
        Form::ShiftImm6 => (word & 0xfc00_ffc0) == def.bits,
        Form::Movhi => (word & 0xfc1f_0000) == def.bits,
        Form::SetFlagReg => (word & 0xffe0_07ff) == def.bits,
        Form::SetFlagImm => (word & 0xffe0_0000) == def.bits,
        Form::JumpReg => (word & 0xffff_07ff) == def.bits,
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
        return Err(Error::Malformed("or1k register operand"));
    };
    register_index(module, register)
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u32> {
    let name = module.resolve(register.name)?;
    let parsed = register_name(name);
    if let Some(index) = register.index {
        let idx = u32::from(index);
        if idx >= 32 {
            return Err(Error::ValueOutOfRange("or1k register"));
        }
        if let Some(named) = parsed
            && named != idx
        {
            return Err(Error::Malformed("or1k register mismatch"));
        }
        return Ok(idx);
    }
    parsed.ok_or(Error::Malformed("or1k register"))
}

fn register_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    let num = digits.parse::<u32>().ok()?;
    (num < 32).then_some(num)
}

fn reg_operand(module: &mut AsmModule, index: u32) -> Result<Operand> {
    Ok(Operand::Register(make_register(module, index)?))
}

fn make_register(module: &mut AsmModule, index: u32) -> Result<Register> {
    let name = REG_NAMES
        .get(index as usize)
        .copied()
        .ok_or(Error::ValueOutOfRange("or1k register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::try_from(index).unwrap_or(0)),
    })
}

fn memory_operand(module: &mut AsmModule, base: u32, disp: i128) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(make_register(module, base)?);
    mem.displacement = Some(Expr::Integer(disp));
    Ok(Operand::Memory(mem))
}

fn memory_base_disp(module: &AsmModule, operand: &Operand) -> Result<(u32, u16)> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("or1k memory operand"));
    };
    if mem.index.is_some() {
        return Err(Error::Malformed("or1k indexed memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("or1k memory base"));
    };
    let disp = match &mem.displacement {
        Some(expr) => {
            let value = expr_value(expr, "or1k displacement")?;
            i16::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("or1k displacement"))?
                .cast_unsigned()
        }
        None => 0,
    };
    Ok((register_index(module, &base)?, disp))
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

fn operand_simm16(operand: &Operand) -> Result<u16> {
    let value = operand_value(operand, "or1k simm16")?;
    Ok(i16::try_from(value)
        .map_err(|_| Error::ValueOutOfRange("or1k simm16"))?
        .cast_unsigned())
}

const fn sign_extend(raw: u32, bits: u32) -> i128 {
    let shift = 32 - bits;
    let signed = raw.cast_signed().wrapping_shl(shift) >> shift;
    signed as i128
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
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("valid test case should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::or1k())
    }

    fn reg(module: &mut AsmModule, idx: u32) -> Operand {
        must(super::reg_operand(module, idx))
    }

    fn imm(val: i128) -> Operand {
        Operand::Immediate(Expr::Integer(val))
    }

    fn mem(module: &mut AsmModule, base: u32, disp: i128) -> Operand {
        must(super::memory_operand(module, base, disp))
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

    fn operands_for(module: &mut AsmModule, form: Form, high: bool) -> Vec<Operand> {
        let rd = if high { 31 } else { 1 };
        let ra = if high { 30 } else { 2 };
        let rb = if high { 29 } else { 3 };
        match form {
            Form::Nop => {
                if high {
                    vec![imm(0x1234)]
                } else {
                    vec![]
                }
            }
            Form::Fixed => vec![],
            Form::Alu3Reg => vec![reg(module, rd), reg(module, ra), reg(module, rb)],
            Form::Alu2Sec => vec![reg(module, rd), reg(module, ra)],
            Form::AluSimm16 => vec![
                reg(module, rd),
                reg(module, ra),
                imm(if high { 32_767 } else { -32_768 }),
            ],
            Form::AluUimm16 | Form::Mfspr => vec![
                reg(module, rd),
                reg(module, ra),
                imm(if high { 65_535 } else { 0 }),
            ],
            Form::ShiftImm6 => vec![
                reg(module, rd),
                reg(module, ra),
                imm(if high { 63 } else { 0 }),
            ],
            Form::Movhi => vec![reg(module, rd), imm(if high { 65_535 } else { 0 })],
            Form::Load => vec![
                reg(module, rd),
                mem(module, ra, if high { 32_767 } else { -32_768 }),
            ],
            Form::Store => vec![
                mem(module, ra, if high { 32_767 } else { -32_768 }),
                reg(module, rb),
            ],
            Form::SetFlagReg => vec![reg(module, ra), reg(module, rb)],
            Form::SetFlagImm => vec![reg(module, ra), imm(if high { 32_767 } else { -32_768 })],
            Form::Branch26 => vec![imm(if high { 33_554_431 } else { -33_554_432 })],
            Form::JumpReg => vec![reg(module, rb)],
            Form::K16 => vec![imm(if high { 65_535 } else { 0 })],
            Form::Mtspr => vec![
                reg(module, ra),
                reg(module, rb),
                imm(if high { 65_535 } else { 0 }),
            ],
        }
    }

    #[test]
    fn metadata_and_accessors() {
        let be = backend();
        assert_eq!(be.family(), IsaFamily::Or1k);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Or1k);
        assert_ne!(format!("{be:?}"), "");
    }

    #[test]
    fn all_forms_cache_free_round_trip() {
        let be = backend();
        let mut m = module();
        for def in DEFS {
            for high in [false, true] {
                let ops = operands_for(&mut m, def.form, high);
                let bytes = must(try_encode(&mut m, def.mnemonic, ops));
                assert_eq!(bytes.len(), 4, "{}", def.mnemonic);

                let (mut decoded, consumed) =
                    must(must(be.decode_instruction_at(&mut m, &bytes, 0x400)).ok_or(()));
                assert_eq!(consumed, 4, "{}", def.mnemonic);
                assert_eq!(must(m.resolve(decoded.mnemonic)), def.mnemonic);

                assert_eq!(must(be.encode_instruction_at(&m, &decoded, 0x400)), bytes);
                decoded.encoding = None;
                assert_eq!(must(be.encode_instruction(&m, &decoded)), bytes);
            }
        }
    }

    #[test]
    fn known_big_endian_words() {
        let mut m = module();
        let r1 = reg(&mut m, 1);
        let r2 = reg(&mut m, 2);
        let r3 = reg(&mut m, 3);
        let r31 = reg(&mut m, 31);
        assert_eq!(
            must(try_encode(
                &mut m,
                "l.addi",
                vec![r1.clone(), r2.clone(), imm(-32_768)]
            )),
            [0x9c, 0x22, 0x80, 0x00]
        );
        assert_eq!(
            must(try_encode(&mut m, "l.movhi", vec![r31, imm(0x10)])),
            [0x1b, 0xe0, 0x00, 0x10]
        );
        assert_eq!(
            must(try_encode(&mut m, "l.add", vec![r1, r2, r3.clone()])),
            [0xe0, 0x22, 0x18, 0x00]
        );
        // Zero displacement memory operand
        let mut zero_mem = MemoryOperand::new();
        zero_mem.base = Some(must(super::make_register(&mut m, 1)));
        let m1_zero = mem(&mut m, 1, 0);
        assert_eq!(
            must(try_encode(
                &mut m,
                "l.lwz",
                vec![r3.clone(), Operand::Memory(zero_mem)]
            )),
            must(try_encode(&mut m, "l.lwz", vec![r3, m1_zero]))
        );
    }

    #[test]
    fn raw_preservation_and_fallback() {
        let be = backend();
        let mut m = module();
        assert_eq!(
            must(try_encode(&mut m, "insn32", vec![imm(0x1234_5678)])),
            [0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(
            must(try_encode(&mut m, "insn16", vec![imm(0x1234)])),
            [0x12, 0x34]
        );
        assert_eq!(must(try_encode(&mut m, "insn8", vec![imm(0xab)])), [0xab]);

        // Unrecognized opcode falls back to insn32
        let unknown = [0xfc, 0x00, 0x00, 0x01];
        let (mut dec, len) = must(must(be.decode_instruction(&mut m, &unknown)).ok_or(()));
        assert_eq!(len, 4);
        assert_eq!(must(m.resolve(dec.mnemonic)), "insn32");
        dec.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec)), unknown);

        // Truncated <4 bytes falls back to insn8; empty returns None
        let (mut dec_b, len_b) = must(must(be.decode_instruction(&mut m, &[0x99, 0x88])).ok_or(()));
        assert_eq!(len_b, 1);
        assert_eq!(must(m.resolve(dec_b.mnemonic)), "insn8");
        dec_b.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec_b)), [0x99]);
        assert!(must(be.decode_instruction(&mut m, &[])).is_none());
    }

    #[test]
    fn wrong_family_and_error_paths() {
        let be = backend();
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let nop = must(wrong.intern("l.nop"));
        assert!(
            be.encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(be.decode_instruction(&mut wrong, &[0x15, 0, 0, 0]).is_err());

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

        assert!(try_encode(&mut m, "l.nop", vec![imm(0), imm(1)]).is_err());
        assert!(try_encode(&mut m, "l.rfe", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.add", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.ff1", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.addi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.addi", vec![r0.clone(), r1.clone(), imm(32_768)]).is_err());
        assert!(try_encode(&mut m, "l.andi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.slli", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.slli", vec![r0.clone(), r1, imm(64)]).is_err());
        assert!(try_encode(&mut m, "l.movhi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.lwz", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.sw", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.sfeq", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.sfeqi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "l.j", vec![]).is_err());
        assert!(try_encode(&mut m, "l.j", vec![imm(33_554_432)]).is_err());
        assert!(try_encode(&mut m, "l.jr", vec![]).is_err());
        assert!(try_encode(&mut m, "l.sys", vec![]).is_err());
        assert!(try_encode(&mut m, "l.mtspr", vec![r0.clone()]).is_err());

        let named = Register {
            name: must(m.intern("R7")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::register_index(&m, &named)), 7);
        assert!(super::make_register(&mut m, 32).is_err());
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
        let indexed_alias = Register {
            name: must(m.intern("alias")),
            class: None,
            index: Some(9),
        };
        assert_eq!(must(super::register_index(&m, &indexed_alias)), 9);
        assert!(super::reg_num(&m, &imm(0)).is_err());

        assert!(super::memory_base_disp(&m, &imm(0)).is_err());
        let mut indexed = MemoryOperand::new();
        indexed.index = Some(must(super::make_register(&mut m, 1)));
        assert!(super::memory_base_disp(&m, &Operand::Memory(indexed)).is_err());
        assert!(super::memory_base_disp(&m, &Operand::Memory(MemoryOperand::new())).is_err());
        let bad_disp = mem(&mut m, 1, 40_000);
        assert!(super::memory_base_disp(&m, &bad_disp).is_err());

        let sym = must(m.intern("sym"));
        assert!(super::operand_value(&r0, "test").is_err());
        assert!(super::expr_value(&Expr::Symbol(sym), "test").is_err());
    }
}
