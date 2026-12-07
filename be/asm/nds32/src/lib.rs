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

const RAW_FORMS: usize = 3;
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of declared Andes NDS32 instruction forms (structured plus raw preservation).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Andes NDS32 / AndesStar V3 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "32-bit AndesStar V3 core instruction formats: ALU1, ALU2, immediate ALU, 20-bit immediate, scaled and post-increment memory, branch, jump, and system encodings",
    },
    TableProvenance {
        source: "Stratum first-party Andes NDS32 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression", "memory"];
const FEATURES: &[&str] = &["base", "alu", "memory", "branch", "system", "raw"];

/// Compatibility smoke table of canonical Andes NDS32 instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x4000_0009,
        mnemonic: "nop",
        operands: &[],
        little: &[0x09, 0x00, 0x00, 0x40],
        big: Some(&[0x40, 0x00, 0x00, 0x09]),
    },
    StaticInstructionDef {
        opcode: 0x6400_0004,
        mnemonic: "iret",
        operands: &[],
        little: &[0x04, 0x00, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x00, 0x04]),
    },
    StaticInstructionDef {
        opcode: 0x6400_0009,
        mnemonic: "isb",
        operands: &[],
        little: &[0x09, 0x00, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x00, 0x09]),
    },
    StaticInstructionDef {
        opcode: 0x6400_000c,
        mnemonic: "msync",
        operands: &[],
        little: &[0x0c, 0x00, 0x00, 0x64],
        big: Some(&[0x64, 0x00, 0x00, 0x0c]),
    },
];

/// Backend family metadata for Andes NDS32.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Nds32,
    aliases: &[
        "nds32",
        "nds32le",
        "nds32be",
        "nds32-elf",
        "nds32-unknown-elf",
    ],
    modes: &["nds32", "nds32le", "nds32be"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Andes NDS32 target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Nds32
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

/// Returns the Andes NDS32 target backend instance.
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
        if let Some(raw) = try_encode_raw(module, mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("nds32 instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(encode_u32(module, word).to_vec())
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
        let word = read_u32(module, raw);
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
    Fixed,
    Alu3Reg,
    AluShiftImm5,
    Alu2Reg,
    Alu2Imm5,
    Alu2Imm5Mid,
    RegRegSimm15,
    RegRegUimm15,
    RegSimm20,
    RegUimm20,
    LoadStore(i128),
    PostIndex(i128),
    BranchZero,
    Jump,
    SysImm15,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u32,
    subop: u32,
    form: Form,
}

macro_rules! def {
    ($mnemonic:expr, $opcode:expr, $subop:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            opcode: $opcode,
            subop: $subop,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    // Fixed forms (nop checked before srli during decode)
    def!("nop", 0x20, 0x09, Form::Fixed),
    def!("iret", 0x32, 0x04, Form::Fixed),
    def!("dsb", 0x32, 0x08, Form::Fixed),
    def!("isb", 0x32, 0x09, Form::Fixed),
    def!("msync", 0x32, 0x0c, Form::Fixed),
    // ALU1 3-register
    def!("add", 0x20, 0x00, Form::Alu3Reg),
    def!("sub", 0x20, 0x01, Form::Alu3Reg),
    def!("and", 0x20, 0x02, Form::Alu3Reg),
    def!("xor", 0x20, 0x03, Form::Alu3Reg),
    def!("or", 0x20, 0x04, Form::Alu3Reg),
    def!("nor", 0x20, 0x05, Form::Alu3Reg),
    def!("slt", 0x20, 0x06, Form::Alu3Reg),
    def!("slts", 0x20, 0x07, Form::Alu3Reg),
    def!("sll", 0x20, 0x0c, Form::Alu3Reg),
    def!("srl", 0x20, 0x0d, Form::Alu3Reg),
    def!("sra", 0x20, 0x0e, Form::Alu3Reg),
    def!("rotr", 0x20, 0x0f, Form::Alu3Reg),
    // ALU1 shift immediate
    def!("slli", 0x20, 0x08, Form::AluShiftImm5),
    def!("srli", 0x20, 0x09, Form::AluShiftImm5),
    def!("srai", 0x20, 0x0a, Form::AluShiftImm5),
    def!("rotri", 0x20, 0x0b, Form::AluShiftImm5),
    // ALU1 2-register
    def!("seb", 0x20, 0x10, Form::Alu2Reg),
    def!("seh", 0x20, 0x11, Form::Alu2Reg),
    def!("zeh", 0x20, 0x13, Form::Alu2Reg),
    def!("wsbh", 0x20, 0x14, Form::Alu2Reg),
    // ALU2 3-register
    def!("max", 0x21, 0x00, Form::Alu3Reg),
    def!("min", 0x21, 0x01, Form::Alu3Reg),
    def!("ave", 0x21, 0x02, Form::Alu3Reg),
    def!("ffb", 0x21, 0x0e, Form::Alu3Reg),
    def!("ffmism", 0x21, 0x0f, Form::Alu3Reg),
    def!("mul", 0x21, 0x24, Form::Alu3Reg),
    def!("flmism", 0x21, 0x4f, Form::Alu3Reg),
    def!("mulsr64", 0x21, 0x68, Form::Alu3Reg),
    def!("mulr64", 0x21, 0x69, Form::Alu3Reg),
    // ALU2 2-register and immediate
    def!("abs", 0x21, 0x03, Form::Alu2Reg),
    def!("clips", 0x21, 0x04, Form::Alu2Imm5),
    def!("clip", 0x21, 0x05, Form::Alu2Imm5),
    def!("clo", 0x21, 0x06, Form::Alu2Reg),
    def!("clz", 0x21, 0x07, Form::Alu2Reg),
    def!("ffbi", 0x21, 0x4e, Form::Alu2Imm5Mid),
    // Immediate ALU
    def!("addi", 0x28, 0, Form::RegRegSimm15),
    def!("subri", 0x29, 0, Form::RegRegSimm15),
    def!("andi", 0x2a, 0, Form::RegRegUimm15),
    def!("xori", 0x2b, 0, Form::RegRegUimm15),
    def!("ori", 0x2c, 0, Form::RegRegUimm15),
    def!("slti", 0x2e, 0, Form::RegRegSimm15),
    def!("sltsi", 0x2f, 0, Form::RegRegSimm15),
    // 20-bit immediates
    def!("movi", 0x22, 0, Form::RegSimm20),
    def!("sethi", 0x23, 0, Form::RegUimm20),
    // Scaled displacement load/store
    def!("lbi", 0x00, 0, Form::LoadStore(1)),
    def!("lhi", 0x01, 0, Form::LoadStore(2)),
    def!("lwi", 0x02, 0, Form::LoadStore(4)),
    def!("sbi", 0x08, 0, Form::LoadStore(1)),
    def!("shi", 0x09, 0, Form::LoadStore(2)),
    def!("swi", 0x0a, 0, Form::LoadStore(4)),
    def!("lbsi", 0x10, 0, Form::LoadStore(1)),
    def!("lhsi", 0x11, 0, Form::LoadStore(2)),
    // Post-increment load/store
    def!("lbi.bi", 0x04, 0, Form::PostIndex(1)),
    def!("lhi.bi", 0x05, 0, Form::PostIndex(2)),
    def!("lwi.bi", 0x06, 0, Form::PostIndex(4)),
    def!("sbi.bi", 0x0c, 0, Form::PostIndex(1)),
    def!("shi.bi", 0x0d, 0, Form::PostIndex(2)),
    def!("swi.bi", 0x0e, 0, Form::PostIndex(4)),
    // Branches and jumps
    def!("beqz", 0x27, 0x02, Form::BranchZero),
    def!("bnez", 0x27, 0x03, Form::BranchZero),
    def!("bgez", 0x27, 0x04, Form::BranchZero),
    def!("bltz", 0x27, 0x05, Form::BranchZero),
    def!("bgtz", 0x27, 0x06, Form::BranchZero),
    def!("blez", 0x27, 0x07, Form::BranchZero),
    def!("j", 0x48, 0, Form::Jump),
    def!("jal", 0x49, 0, Form::Jump),
    // System immediate
    def!("break", 0x32, 0x0a, Form::SysImm15),
    def!("syscall", 0x32, 0x0b, Form::SysImm15),
];

fn ensure_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Nds32 {
        Ok(())
    } else {
        Err(Error::Unsupported("nds32 target family"))
    }
}

const fn op6(value: u32) -> u32 {
    value << 25
}

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn try_encode_raw(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    if matches!(mnemonic, "insn" | "insn32" | ".insn" | ".word" | ".inst") {
        let [op] = operands else {
            return Err(Error::Malformed("nds32 raw word operand count"));
        };
        let word = operand_u32(op, "nds32 raw word")?;
        return Ok(Some(encode_u32(module, word).to_vec()));
    }
    if matches!(mnemonic, "insn16" | ".short") {
        let [op] = operands else {
            return Err(Error::Malformed("nds32 raw halfword operand count"));
        };
        let half = operand_u16(op, "nds32 raw halfword")?;
        return Ok(Some(encode_u16(module, half).to_vec()));
    }
    if matches!(mnemonic, "insn8" | ".byte") {
        let [op] = operands else {
            return Err(Error::Malformed("nds32 raw byte operand count"));
        };
        let byte = operand_u8(op, "nds32 raw byte")?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "single opcode-form dispatch keeps NDS32 bit fields directly comparable"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("nds32 operand count"));
            }
            Ok(op6(def.opcode) | def.subop)
        }
        Form::Alu3Reg => {
            let [rt, ra, rb] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            Ok(op6(def.opcode)
                | (reg_num(module, rt)? << 20)
                | (reg_num(module, ra)? << 15)
                | (reg_num(module, rb)? << 10)
                | def.subop)
        }
        Form::AluShiftImm5 | Form::Alu2Imm5 => {
            let [rt, ra, imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let imm5 = uimm_field(imm, 31, "nds32 uimm5")?;
            Ok(op6(def.opcode)
                | (reg_num(module, rt)? << 20)
                | (reg_num(module, ra)? << 15)
                | (imm5 << 10)
                | def.subop)
        }
        Form::Alu2Imm5Mid => {
            let [rt, ra, imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let imm5 = uimm_field(imm, 31, "nds32 uimm5")?;
            Ok(op6(def.opcode)
                | (reg_num(module, rt)? << 20)
                | (reg_num(module, ra)? << 15)
                | (imm5 << 7)
                | def.subop)
        }
        Form::Alu2Reg => {
            let [rt, ra] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            Ok(op6(def.opcode)
                | (reg_num(module, rt)? << 20)
                | (reg_num(module, ra)? << 15)
                | def.subop)
        }
        Form::RegRegSimm15 => {
            let [rt, ra, imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let field = simm_field(imm, -16_384, 16_383, 0x7fff, "nds32 simm15")?;
            Ok(op6(def.opcode)
                | (reg_num(module, rt)? << 20)
                | (reg_num(module, ra)? << 15)
                | field)
        }
        Form::RegRegUimm15 => {
            let [rt, ra, imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let field = uimm_field(imm, 32_767, "nds32 uimm15")?;
            Ok(op6(def.opcode)
                | (reg_num(module, rt)? << 20)
                | (reg_num(module, ra)? << 15)
                | field)
        }
        Form::RegSimm20 => {
            let [rt, imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let field = simm_field(imm, -524_288, 524_287, 0x0f_ffff, "nds32 simm20")?;
            Ok(op6(def.opcode) | (reg_num(module, rt)? << 20) | field)
        }
        Form::RegUimm20 => {
            let [rt, imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let field = uimm_field(imm, 1_048_575, "nds32 uimm20")?;
            Ok(op6(def.opcode) | (reg_num(module, rt)? << 20) | field)
        }
        Form::LoadStore(scale) => {
            let [rt, mem] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let (ra, offset) = memory_base_disp(module, mem)?;
            let field = scaled_simm15(offset, scale)?;
            Ok(op6(def.opcode) | (reg_num(module, rt)? << 20) | (ra << 15) | field)
        }
        Form::PostIndex(scale) => {
            let [rt, mem, offset_op] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let ra = memory_base_only(module, mem)?;
            let offset = operand_value(offset_op, "nds32 post-index offset")?;
            let field = scaled_simm15(offset, scale)?;
            Ok(op6(def.opcode) | (reg_num(module, rt)? << 20) | (ra << 15) | field)
        }
        Form::BranchZero => {
            let [rt, imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let offset = operand_value(imm, "nds32 branch offset")?;
            let field = scaled_signed(offset, 2, -32_768, 32_767, 0xffff, "nds32 branch offset")?;
            Ok(op6(def.opcode) | (reg_num(module, rt)? << 20) | (def.subop << 16) | field)
        }
        Form::Jump => {
            let [imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let offset = operand_value(imm, "nds32 jump offset")?;
            let field = scaled_signed(
                offset,
                2,
                -8_388_608,
                8_388_607,
                0x00ff_ffff,
                "nds32 jump offset",
            )?;
            Ok((def.opcode << 24) | field)
        }
        Form::SysImm15 => {
            let [imm] = operands else {
                return Err(Error::Malformed("nds32 operand count"));
            };
            let field = uimm_field(imm, 32_767, "nds32 sys imm15")?;
            Ok(op6(def.opcode) | (field << 5) | def.subop)
        }
    }
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<(&'static Def, Vec<Operand>)>> {
    if (word & 0x8000_0000) != 0 {
        return Ok(None);
    }
    let Some(def) = DEFS.iter().find(|def| matches_def(def, word)) else {
        return Ok(None);
    };
    let rt = (word >> 20) & 0x1f;
    let ra = (word >> 15) & 0x1f;
    let rb = (word >> 10) & 0x1f;
    let operands = match def.form {
        Form::Fixed => Vec::new(),
        Form::Alu3Reg => vec![
            reg_operand(module, rt)?,
            reg_operand(module, ra)?,
            reg_operand(module, rb)?,
        ],
        Form::AluShiftImm5 | Form::Alu2Imm5 => vec![
            reg_operand(module, rt)?,
            reg_operand(module, ra)?,
            imm_operand(i128::from(rb)),
        ],
        Form::Alu2Imm5Mid => vec![
            reg_operand(module, rt)?,
            reg_operand(module, ra)?,
            imm_operand(i128::from((word >> 7) & 0x1f)),
        ],
        Form::Alu2Reg => vec![reg_operand(module, rt)?, reg_operand(module, ra)?],
        Form::RegRegSimm15 => vec![
            reg_operand(module, rt)?,
            reg_operand(module, ra)?,
            imm_operand(sign_extend(word & 0x7fff, 15)),
        ],
        Form::RegRegUimm15 => vec![
            reg_operand(module, rt)?,
            reg_operand(module, ra)?,
            imm_operand(i128::from(word & 0x7fff)),
        ],
        Form::RegSimm20 => vec![
            reg_operand(module, rt)?,
            imm_operand(sign_extend(word & 0x0f_ffff, 20)),
        ],
        Form::RegUimm20 => vec![
            reg_operand(module, rt)?,
            imm_operand(i128::from(word & 0x0f_ffff)),
        ],
        Form::LoadStore(scale) => {
            let disp = sign_extend(word & 0x7fff, 15) * scale;
            vec![
                reg_operand(module, rt)?,
                memory_operand(module, ra, Some(disp))?,
            ]
        }
        Form::PostIndex(scale) => {
            let disp = sign_extend(word & 0x7fff, 15) * scale;
            vec![
                reg_operand(module, rt)?,
                memory_operand(module, ra, None)?,
                imm_operand(disp),
            ]
        }
        Form::BranchZero => vec![
            reg_operand(module, rt)?,
            imm_operand(sign_extend(word & 0xffff, 16) * 2),
        ],
        Form::Jump => vec![imm_operand(sign_extend(word & 0x00ff_ffff, 24) * 2)],
        Form::SysImm15 => vec![imm_operand(i128::from((word >> 5) & 0x7fff))],
    };
    Ok(Some((def, operands)))
}

fn matches_def(def: &Def, word: u32) -> bool {
    let op = (word >> 25) & 0x3f;
    match def.form {
        Form::Fixed => word == (op6(def.opcode) | def.subop),
        Form::Alu3Reg | Form::AluShiftImm5 | Form::Alu2Imm5 => {
            op == def.opcode && (word & 0x03ff) == def.subop
        }
        Form::Alu2Imm5Mid => op == def.opcode && (word & 0x707f) == def.subop,
        Form::Alu2Reg => op == def.opcode && (word & 0x7fff) == def.subop,
        Form::RegRegSimm15
        | Form::RegRegUimm15
        | Form::RegSimm20
        | Form::RegUimm20
        | Form::LoadStore(_)
        | Form::PostIndex(_) => op == def.opcode,
        Form::BranchZero => op == def.opcode && ((word >> 16) & 0x0f) == def.subop,
        Form::Jump => (word >> 24) == def.opcode,
        Form::SysImm15 => {
            op == def.opcode && (word & 0x01f0_0000) == 0 && (word & 0x1f) == def.subop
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

fn reg_num(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("nds32 register operand"));
    };
    register_index(module, register)
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u32> {
    let name = module.resolve(register.name)?;
    let parsed = register_name(name);
    if let Some(index) = register.index {
        let idx = u32::from(index);
        if idx >= 32 {
            return Err(Error::ValueOutOfRange("nds32 register"));
        }
        if let Some(named) = parsed
            && named != idx
        {
            return Err(Error::Malformed("nds32 register mismatch"));
        }
        return Ok(idx);
    }
    parsed.ok_or(Error::Malformed("nds32 register"))
}

fn register_name(name: &str) -> Option<u32> {
    let body = name.strip_prefix('$').unwrap_or(name);
    if body.eq_ignore_ascii_case("ta") {
        return Some(15);
    }
    if body.eq_ignore_ascii_case("fp") {
        return Some(28);
    }
    if body.eq_ignore_ascii_case("gp") {
        return Some(29);
    }
    if body.eq_ignore_ascii_case("lp") {
        return Some(30);
    }
    if body.eq_ignore_ascii_case("sp") {
        return Some(31);
    }
    let digits = body.strip_prefix('r').or_else(|| body.strip_prefix('R'))?;
    let number = digits.parse::<u32>().ok()?;
    (number < 32).then_some(number)
}

const REG_NAMES: [&str; 32] = [
    "$r0", "$r1", "$r2", "$r3", "$r4", "$r5", "$r6", "$r7", "$r8", "$r9", "$r10", "$r11", "$r12",
    "$r13", "$r14", "$r15", "$r16", "$r17", "$r18", "$r19", "$r20", "$r21", "$r22", "$r23", "$r24",
    "$r25", "$r26", "$r27", "$r28", "$r29", "$r30", "$r31",
];

fn reg_operand(module: &mut AsmModule, index: u32) -> Result<Operand> {
    Ok(Operand::Register(make_register(module, index)?))
}

fn make_register(module: &mut AsmModule, index: u32) -> Result<Register> {
    let name = REG_NAMES
        .get(index as usize)
        .copied()
        .ok_or(Error::ValueOutOfRange("nds32 register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::try_from(index).unwrap_or(0)),
    })
}

fn memory_operand(
    module: &mut AsmModule,
    base: u32,
    displacement: Option<i128>,
) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(make_register(module, base)?);
    mem.displacement = displacement.map(Expr::Integer);
    Ok(Operand::Memory(mem))
}

fn memory_base_disp(module: &AsmModule, operand: &Operand) -> Result<(u32, i128)> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("nds32 memory operand"));
    };
    if mem.index.is_some() {
        return Err(Error::Malformed("nds32 indexed memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("nds32 memory base"));
    };
    let disp = match &mem.displacement {
        Some(expr) => expr_value(expr, "nds32 displacement")?,
        None => 0,
    };
    Ok((register_index(module, &base)?, disp))
}

fn memory_base_only(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("nds32 memory operand"));
    };
    if mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Malformed("nds32 base memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("nds32 memory base"));
    };
    register_index(module, &base)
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

fn uimm_field(operand: &Operand, max: i128, what: &'static str) -> Result<u32> {
    let value = operand_value(operand, what)?;
    if (0..=max).contains(&value) {
        Ok(u32::try_from(value).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn simm_field(
    operand: &Operand,
    min: i128,
    max: i128,
    mask: i128,
    what: &'static str,
) -> Result<u32> {
    let value = operand_value(operand, what)?;
    if (min..=max).contains(&value) {
        Ok(u32::try_from(value & mask).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn scaled_simm15(offset: i128, scale: i128) -> Result<u32> {
    scaled_signed(
        offset,
        scale,
        -16_384,
        16_383,
        0x7fff,
        "nds32 scaled displacement",
    )
}

fn scaled_signed(
    offset: i128,
    scale: i128,
    min: i128,
    max: i128,
    mask: i128,
    what: &'static str,
) -> Result<u32> {
    if offset % scale != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    let scaled = offset / scale;
    if (min..=max).contains(&scaled) {
        Ok(u32::try_from(scaled & mask).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

const fn sign_extend(raw: u32, bits: u32) -> i128 {
    let shift = 32 - bits;
    let signed = raw.cast_signed().wrapping_shl(shift) >> shift;
    signed as i128
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn read_u32(module: &AsmModule, raw: [u8; 4]) -> u32 {
    match endian(module) {
        Endianness::Little => u32::from_le_bytes(raw),
        Endianness::Big => u32::from_be_bytes(raw),
    }
}

fn encode_u32(module: &AsmModule, value: u32) -> [u8; 4] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn encode_u16(module: &AsmModule, value: u16) -> [u8; 2] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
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
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("valid test case should succeed")
    }

    fn le_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::nds32())
    }

    fn be_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Nds32,
            Endianness::Big,
            PtrWidth::W32,
        ))
    }

    fn reg(module: &mut AsmModule, idx: u32) -> Operand {
        must(super::reg_operand(module, idx))
    }

    fn imm(val: i128) -> Operand {
        Operand::Immediate(Expr::Integer(val))
    }

    fn mem(module: &mut AsmModule, base: u32, disp: Option<i128>) -> Operand {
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
        let rt = if high { 31 } else { 1 };
        let ra = if high { 30 } else { 2 };
        let rb = if high { 29 } else { 3 };
        match form {
            Form::Fixed => vec![],
            Form::Alu3Reg => vec![reg(module, rt), reg(module, ra), reg(module, rb)],
            Form::AluShiftImm5 | Form::Alu2Imm5 | Form::Alu2Imm5Mid => {
                vec![
                    reg(module, rt),
                    reg(module, ra),
                    imm(if high { 31 } else { 1 }),
                ]
            }
            Form::Alu2Reg => vec![reg(module, rt), reg(module, ra)],
            Form::RegRegSimm15 => vec![
                reg(module, rt),
                reg(module, ra),
                imm(if high { 16_383 } else { -16_384 }),
            ],
            Form::RegRegUimm15 => vec![
                reg(module, rt),
                reg(module, ra),
                imm(if high { 32_767 } else { 0 }),
            ],
            Form::RegSimm20 => vec![reg(module, rt), imm(if high { 524_287 } else { -524_288 })],
            Form::RegUimm20 => vec![reg(module, rt), imm(if high { 1_048_575 } else { 0 })],
            Form::LoadStore(scale) => vec![
                reg(module, rt),
                mem(
                    module,
                    ra,
                    Some(if high {
                        16_383 * scale
                    } else {
                        -16_384 * scale
                    }),
                ),
            ],
            Form::PostIndex(scale) => vec![
                reg(module, rt),
                mem(module, ra, None),
                imm(if high {
                    16_383 * scale
                } else {
                    -16_384 * scale
                }),
            ],
            Form::BranchZero => vec![reg(module, rt), imm(if high { 65_534 } else { -65_536 })],
            Form::Jump => vec![imm(if high { 16_777_214 } else { -16_777_216 })],
            Form::SysImm15 => vec![imm(if high { 32_767 } else { 0 })],
        }
    }

    #[test]
    fn metadata_and_backend_accessors() {
        let be = backend();
        assert_eq!(be.family(), IsaFamily::Nds32);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Nds32);
        assert_ne!(format!("{be:?}"), "");
    }

    #[test]
    fn all_forms_cache_free_round_trip_both_endians() {
        let be = backend();
        for mut module in [le_module(), be_module()] {
            for def in DEFS {
                for high in [false, true] {
                    let ops = operands_for(&mut module, def.form, high);
                    let bytes = must(try_encode(&mut module, def.mnemonic, ops));
                    assert_eq!(bytes.len(), 4, "{}", def.mnemonic);

                    let (mut decoded, consumed) =
                        must(must(be.decode_instruction_at(&mut module, &bytes, 0x100)).ok_or(()));
                    assert_eq!(consumed, 4, "{}", def.mnemonic);
                    assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);

                    // Cached round-trip
                    assert_eq!(
                        must(be.encode_instruction_at(&module, &decoded, 0x100)),
                        bytes
                    );

                    // Cache-free structured round-trip
                    decoded.encoding = None;
                    assert_eq!(must(be.encode_instruction(&module, &decoded)), bytes);
                }
            }
        }
    }

    #[test]
    fn known_big_endian_bit_patterns() {
        let mut m = be_module();
        let r1 = reg(&mut m, 1);
        let r2 = reg(&mut m, 2);
        assert_eq!(
            must(try_encode(&mut m, "nop", vec![])),
            [0x40, 0x00, 0x00, 0x09]
        );
        assert_eq!(
            must(try_encode(
                &mut m,
                "addi",
                vec![r1.clone(), r2, imm(16_383)]
            )),
            [0x50, 0x11, 0x3f, 0xff]
        );
        assert_eq!(
            must(try_encode(&mut m, "movi", vec![r1.clone(), imm(-524_288)])),
            [0x44, 0x18, 0x00, 0x00]
        );
        assert_eq!(
            must(try_encode(&mut m, "sethi", vec![r1.clone(), imm(0xf_ffff)])),
            [0x46, 0x1f, 0xff, 0xff]
        );
        let m2_none = mem(&mut m, 2, None);
        assert_eq!(
            must(try_encode(&mut m, "lwi", vec![r1.clone(), m2_none])),
            [0x04, 0x11, 0x00, 0x00]
        );
        let m2_neg4 = mem(&mut m, 2, Some(-4));
        assert_eq!(
            must(try_encode(&mut m, "lwi", vec![r1.clone(), m2_neg4])),
            [0x04, 0x11, 0x7f, 0xff]
        );
        assert_eq!(
            must(try_encode(&mut m, "beqz", vec![r1, imm(-65_536)])),
            [0x4e, 0x12, 0x80, 0x00]
        );
        assert_eq!(
            must(try_encode(&mut m, "j", vec![imm(-4)])),
            [0x48, 0xff, 0xff, 0xfe]
        );
    }

    #[test]
    fn raw_preservation_and_fallback() {
        let be = backend();
        let mut m = le_module();
        assert_eq!(
            must(try_encode(&mut m, "insn32", vec![imm(0x1234_5678)])),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert_eq!(
            must(try_encode(&mut m, ".word", vec![imm(0x1234_5678)])),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert_eq!(
            must(try_encode(&mut m, "insn16", vec![imm(0x1234)])),
            [0x34, 0x12]
        );
        assert_eq!(must(try_encode(&mut m, "insn8", vec![imm(0xab)])), [0xab]);

        let mut bm = be_module();
        assert_eq!(
            must(try_encode(&mut bm, ".short", vec![imm(0x1234)])),
            [0x12, 0x34]
        );

        // Unrecognized 16-bit compressed bit (bit 31 = 1) falls back to insn32
        let unknown = 0x8000_0001_u32.to_le_bytes();
        let (mut dec, len) = must(must(be.decode_instruction(&mut m, &unknown)).ok_or(()));
        assert_eq!(len, 4);
        assert_eq!(must(m.resolve(dec.mnemonic)), "insn32");
        dec.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec)), unknown);

        // Unrecognized 32-bit opcode (bit 31 = 0) falls back to insn32
        let unknown_op = 0x7e00_0000_u32.to_le_bytes();
        let (mut dec2, len2) = must(must(be.decode_instruction(&mut m, &unknown_op)).ok_or(()));
        assert_eq!(len2, 4);
        assert_eq!(must(m.resolve(dec2.mnemonic)), "insn32");
        dec2.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec2)), unknown_op);

        // System-immediate opcode with non-zero reserved bits[24:20] falls back to insn32
        let bad_sys = 0x6410_000a_u32.to_le_bytes();
        let (mut dec_sys, len_sys) = must(must(be.decode_instruction(&mut m, &bad_sys)).ok_or(()));
        assert_eq!(len_sys, 4);
        assert_eq!(must(m.resolve(dec_sys.mnemonic)), "insn32");
        dec_sys.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec_sys)), bad_sys);

        // Truncated <4 bytes falls back to insn8; empty returns None
        let (mut dec_b, len_b) = must(must(be.decode_instruction(&mut m, &[0x55, 0x66])).ok_or(()));
        assert_eq!(len_b, 1);
        assert_eq!(must(m.resolve(dec_b.mnemonic)), "insn8");
        dec_b.encoding = None;
        assert_eq!(must(be.encode_instruction(&m, &dec_b)), [0x55]);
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

        let mut m = le_module();
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);

        // Unknown mnemonic
        assert!(try_encode(&mut m, "unknown", vec![]).is_err());

        // Raw operand count / range errors
        assert!(try_encode(&mut m, "insn32", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![imm(-1)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(0x1_0000)]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());

        // Wrong operand counts across all forms
        assert!(try_encode(&mut m, "nop", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "add", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "slli", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "ffbi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "seb", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "addi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "andi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "sethi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "lwi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "lwi.bi", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "beqz", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "j", vec![]).is_err());
        assert!(try_encode(&mut m, "break", vec![]).is_err());

        // Out of range immediates & misalignments
        assert!(try_encode(&mut m, "slli", vec![r0.clone(), r1.clone(), imm(32)]).is_err());
        assert!(try_encode(&mut m, "addi", vec![r0.clone(), r1, imm(16_384)]).is_err());
        let bad_align = mem(&mut m, 1, Some(2));
        assert!(try_encode(&mut m, "lwi", vec![r0.clone(), bad_align]).is_err());
        let bad_disp = mem(&mut m, 1, Some(16_384));
        assert!(try_encode(&mut m, "lbi", vec![r0.clone(), bad_disp]).is_err());
        assert!(try_encode(&mut m, "beqz", vec![r0.clone(), imm(3)]).is_err());
        assert!(try_encode(&mut m, "j", vec![imm(16_777_216)]).is_err());

        // Register names, aliases, mismatches, and malformed operands
        for (name, idx) in [
            ("ta", 15),
            ("$fp", 28),
            ("$gp", 29),
            ("$lp", 30),
            ("sp", 31),
            ("R5", 5),
        ] {
            let named = Register {
                name: must(m.intern(name)),
                class: None,
                index: None,
            };
            assert_eq!(must(super::register_index(&m, &named)), idx);
        }
        assert!(super::make_register(&mut m, 32).is_err());
        let bad_idx = Register {
            name: must(m.intern("$r0")),
            class: None,
            index: Some(32),
        };
        assert!(super::register_index(&m, &bad_idx).is_err());
        let mismatch = Register {
            name: must(m.intern("$r1")),
            class: None,
            index: Some(2),
        };
        assert!(super::register_index(&m, &mismatch).is_err());
        let custom_indexed = Register {
            name: must(m.intern("custom")),
            class: None,
            index: Some(3),
        };
        assert_eq!(must(super::register_index(&m, &custom_indexed)), 3);
        let bad_name = Register {
            name: must(m.intern("bogus")),
            class: None,
            index: None,
        };
        assert!(super::register_index(&m, &bad_name).is_err());
        assert!(super::reg_num(&m, &imm(0)).is_err());

        // Memory and expression errors
        assert!(super::memory_base_disp(&m, &imm(0)).is_err());
        let mut indexed = MemoryOperand::new();
        indexed.index = Some(must(super::make_register(&mut m, 1)));
        assert!(super::memory_base_disp(&m, &Operand::Memory(indexed.clone())).is_err());
        assert!(super::memory_base_disp(&m, &Operand::Memory(MemoryOperand::new())).is_err());
        assert!(super::memory_base_only(&m, &imm(0)).is_err());
        assert!(super::memory_base_only(&m, &Operand::Memory(indexed)).is_err());
        let displaced = mem(&mut m, 1, Some(4));
        assert!(super::memory_base_only(&m, &displaced).is_err());
        assert!(super::memory_base_only(&m, &Operand::Memory(MemoryOperand::new())).is_err());

        let sym = must(m.intern("sym"));
        assert!(super::operand_value(&r0, "test").is_err());
        assert!(super::expr_value(&Expr::Symbol(sym), "test").is_err());
    }
}
