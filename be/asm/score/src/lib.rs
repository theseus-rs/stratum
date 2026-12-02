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

const GPR_NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31",
];

const CR_NAMES: [&str; 32] = [
    "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11", "cr12",
    "cr13", "cr14", "cr15", "cr16", "cr17", "cr18", "cr19", "cr20", "cr21", "cr22", "cr23", "cr24",
    "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31",
];

const SR_NAMES: [&str; 32] = [
    "sr0", "sr1", "sr2", "sr3", "sr4", "sr5", "sr6", "sr7", "sr8", "sr9", "sr10", "sr11", "sr12",
    "sr13", "sr14", "sr15", "sr16", "sr17", "sr18", "sr19", "sr20", "sr21", "sr22", "sr23", "sr24",
    "sr25", "sr26", "sr27", "sr28", "sr29", "sr30", "sr31",
];

/// Total number of declared Sunplus S+core7 instruction forms plus raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Sunplus S+core7 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "S+core7 32-bit 15-bit-parcel instruction set encodings and raw preservation",
    },
    TableProvenance {
        source: "Stratum first-party Sunplus S+core backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];
const FEATURES: &[&str] = &["base", "memory", "system", "raw"];

/// Compatibility smoke table of Sunplus S+core7 zero-operand instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 0x0000_0000,
    mnemonic: "nop",
    operands: &[],
    little: &[0x00, 0x80, 0x00, 0x80],
    big: Some(&[0x80, 0x00, 0x80, 0x00]),
}];

/// Backend family metadata for Sunplus S+core.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Score,
    aliases: &["score", "score7", "score-elf", "score-unknown-elf"],
    modes: &["score7"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Sunplus S+core target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Score
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static family metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

/// Returns the Sunplus S+core target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        check_family(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        if let Some(raw) = encode_raw(module, mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        let def = find_def(mnemonic).ok_or(Error::Unsupported("score instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(encode_parcel_word(module, word).to_vec())
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        check_family(module)?;
        if bytes.is_empty() {
            return Ok(None);
        }
        if let Some(word_bytes) = bytes.get(..4) {
            let raw = read_u32(module, word_bytes);
            if (raw & 0x8000_8000) == 0x8000_8000 {
                let word = unpack_parcel_word(raw);
                if let Some((def, operands)) = decode_word(module, word)? {
                    let sym = module.intern(def.mnemonic)?;
                    let mut instruction = Instruction::new(def.opcode, sym);
                    instruction.operands = operands;
                    instruction.encoding = Some(InstructionEncoding {
                        bytes: word_bytes.to_vec(),
                        canonical: true,
                    });
                    return Ok(Some((instruction, 4)));
                }
            }
            let sym = module.intern("insn32")?;
            let mut instruction = Instruction::new(0, sym);
            instruction.features.push(module.intern("raw")?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(raw))));
            instruction.encoding = Some(InstructionEncoding {
                bytes: word_bytes.to_vec(),
                canonical: false,
            });
            return Ok(Some((instruction, 4)));
        }
        let byte = bytes.first().copied().unwrap_or(0);
        let sym = module.intern("insn8")?;
        let mut instruction = Instruction::new(0, sym);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(byte))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![byte],
            canonical: false,
        });
        Ok(Some((instruction, 1)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed,
    Reg3,
    Reg2Shift15,
    Reg2Shift10,
    RegJump,
    CompareReg,
    RegSimm16 { negate: bool },
    RegUimm16,
    Reg2Simm14 { negate: bool },
    Reg2Uimm14,
    Reg2Uimm5,
    MemSimm15,
    ControlReg,
    SpecialReg,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u32,
    mask: u32,
    form: Form,
    decode: bool,
}

const DEFS: &[Def] = &[
    Def {
        mnemonic: "nop",
        opcode: 0x0000_0000,
        mask: 0x3fff_ffff,
        form: Form::Fixed,
        decode: true,
    },
    Def {
        mnemonic: "add",
        opcode: 0x0000_0010,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "addc",
        opcode: 0x0000_0012,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "sub",
        opcode: 0x0000_0014,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "subc",
        opcode: 0x0000_0016,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "and",
        opcode: 0x0000_0020,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "or",
        opcode: 0x0000_0022,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "xor",
        opcode: 0x0000_0026,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "sll",
        opcode: 0x0000_0030,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "srl",
        opcode: 0x0000_0034,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "sra",
        opcode: 0x0000_0036,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "ror",
        opcode: 0x0000_0038,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "rol",
        opcode: 0x0000_003c,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "min",
        opcode: 0x3800_0006,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "max",
        opcode: 0x3800_0007,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "bitrev",
        opcode: 0x3800_000c,
        mask: 0x3e00_03ff,
        form: Form::Reg3,
        decode: true,
    },
    Def {
        mnemonic: "mv",
        opcode: 0x0000_3c56,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "not",
        opcode: 0x0000_0024,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "neg",
        opcode: 0x0000_001e,
        mask: 0x3e0f_83ff,
        form: Form::Reg2Shift10,
        decode: true,
    },
    Def {
        mnemonic: "abs",
        opcode: 0x3800_000a,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "clz",
        opcode: 0x3800_000d,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "extsb",
        opcode: 0x0000_0058,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "extsh",
        opcode: 0x0000_005a,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "extzb",
        opcode: 0x0000_005c,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "extzh",
        opcode: 0x0000_005e,
        mask: 0x3e00_7fff,
        form: Form::Reg2Shift15,
        decode: true,
    },
    Def {
        mnemonic: "br",
        opcode: 0x0000_3c08,
        mask: 0x3ff0_7fff,
        form: Form::RegJump,
        decode: true,
    },
    Def {
        mnemonic: "brl",
        opcode: 0x0000_3c09,
        mask: 0x3ff0_7fff,
        form: Form::RegJump,
        decode: true,
    },
    Def {
        mnemonic: "cmp.c",
        opcode: 0x0030_0019,
        mask: 0x3ff0_03ff,
        form: Form::CompareReg,
        decode: true,
    },
    Def {
        mnemonic: "addi",
        opcode: 0x0200_0000,
        mask: 0x3e0e_0001,
        form: Form::RegSimm16 { negate: false },
        decode: true,
    },
    Def {
        mnemonic: "subi",
        opcode: 0x0200_0000,
        mask: 0x3e0e_0001,
        form: Form::RegSimm16 { negate: true },
        decode: false,
    },
    Def {
        mnemonic: "ldi",
        opcode: 0x020c_0000,
        mask: 0x3e0e_0001,
        form: Form::RegSimm16 { negate: false },
        decode: true,
    },
    Def {
        mnemonic: "cmpi.c",
        opcode: 0x0204_0001,
        mask: 0x3e0e_0001,
        form: Form::RegSimm16 { negate: false },
        decode: true,
    },
    Def {
        mnemonic: "andi",
        opcode: 0x0208_0000,
        mask: 0x3e0e_0001,
        form: Form::RegUimm16,
        decode: true,
    },
    Def {
        mnemonic: "ori",
        opcode: 0x020a_0000,
        mask: 0x3e0e_0001,
        form: Form::RegUimm16,
        decode: true,
    },
    Def {
        mnemonic: "addri",
        opcode: 0x1000_0000,
        mask: 0x3e00_0001,
        form: Form::Reg2Simm14 { negate: false },
        decode: true,
    },
    Def {
        mnemonic: "subri",
        opcode: 0x1000_0000,
        mask: 0x3e00_0001,
        form: Form::Reg2Simm14 { negate: true },
        decode: false,
    },
    Def {
        mnemonic: "andri",
        opcode: 0x1800_0000,
        mask: 0x3e00_0001,
        form: Form::Reg2Uimm14,
        decode: true,
    },
    Def {
        mnemonic: "orri",
        opcode: 0x1a00_0000,
        mask: 0x3e00_0001,
        form: Form::Reg2Uimm14,
        decode: true,
    },
    Def {
        mnemonic: "slli",
        opcode: 0x0000_0070,
        mask: 0x3e00_03ff,
        form: Form::Reg2Uimm5,
        decode: true,
    },
    Def {
        mnemonic: "srli",
        opcode: 0x0000_0074,
        mask: 0x3e00_03ff,
        form: Form::Reg2Uimm5,
        decode: true,
    },
    Def {
        mnemonic: "srai",
        opcode: 0x0000_0076,
        mask: 0x3e00_03ff,
        form: Form::Reg2Uimm5,
        decode: true,
    },
    Def {
        mnemonic: "lw",
        opcode: 0x2000_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "lh",
        opcode: 0x2200_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "lhu",
        opcode: 0x2400_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "lb",
        opcode: 0x2600_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "lbu",
        opcode: 0x2c00_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "sw",
        opcode: 0x2800_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "sh",
        opcode: 0x2a00_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "sb",
        opcode: 0x2e00_0000,
        mask: 0x3e00_0000,
        form: Form::MemSimm15,
        decode: true,
    },
    Def {
        mnemonic: "mfcr",
        opcode: 0x0c00_0001,
        mask: 0x3e00_7fff,
        form: Form::ControlReg,
        decode: true,
    },
    Def {
        mnemonic: "mtcr",
        opcode: 0x0c00_0000,
        mask: 0x3e00_7fff,
        form: Form::ControlReg,
        decode: true,
    },
    Def {
        mnemonic: "mfsr",
        opcode: 0x0000_0050,
        mask: 0x3e0f_83ff,
        form: Form::SpecialReg,
        decode: true,
    },
];

fn check_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Score {
        Ok(())
    } else {
        Err(Error::Unsupported("score target family"))
    }
}

fn find_def(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn encode_raw(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn32")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".word")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("score raw word operand count"));
        };
        let value = u32::try_from(operand_value(operand, "score raw word")?)
            .map_err(|_| Error::ValueOutOfRange("score raw word"))?;
        return Ok(Some(encode_u32(module, value).to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("score raw byte operand count"));
        };
        let value = u8::try_from(operand_value(operand, "score raw byte")?)
            .map_err(|_| Error::ValueOutOfRange("score raw byte"))?;
        return Ok(Some(vec![value]));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("score operand count"));
            }
            Ok(def.opcode)
        }
        Form::Reg3 => {
            let [rd, rs1, rs2] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            Ok(def.opcode
                | (gpr(module, rd)? << 20)
                | (gpr(module, rs1)? << 15)
                | (gpr(module, rs2)? << 10))
        }
        Form::Reg2Shift15 => {
            let [rd, rs] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            Ok(def.opcode | (gpr(module, rd)? << 20) | (gpr(module, rs)? << 15))
        }
        Form::Reg2Shift10 => {
            let [rd, rs] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            Ok(def.opcode | (gpr(module, rd)? << 20) | (gpr(module, rs)? << 10))
        }
        Form::RegJump => {
            let [rs] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            Ok(def.opcode | (gpr(module, rs)? << 15))
        }
        Form::CompareReg => {
            let [rs1, rs2] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            Ok(def.opcode | (gpr(module, rs1)? << 15) | (gpr(module, rs2)? << 10))
        }
        _ => encode_imm_or_sys(module, def, operands),
    }
}

fn encode_imm_or_sys(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::RegSimm16 { negate } => {
            let [rd, imm] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            let mut val = operand_value(imm, "score simm16")?;
            if negate {
                val = -val;
            }
            let field = signed_field(val, 16, "score simm16")?;
            Ok(def.opcode | (gpr(module, rd)? << 20) | (field << 1))
        }
        Form::RegUimm16 => {
            let [rd, imm] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            let field = unsigned_field(operand_value(imm, "score uimm16")?, 16, "score uimm16")?;
            Ok(def.opcode | (gpr(module, rd)? << 20) | (field << 1))
        }
        Form::Reg2Simm14 { negate } => {
            let [rd, rs, imm] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            let mut val = operand_value(imm, "score simm14")?;
            if negate {
                val = -val;
            }
            let field = signed_field(val, 14, "score simm14")?;
            Ok(def.opcode | (gpr(module, rd)? << 20) | (gpr(module, rs)? << 15) | (field << 1))
        }
        Form::Reg2Uimm14 => {
            let [rd, rs, imm] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            let field = unsigned_field(operand_value(imm, "score uimm14")?, 14, "score uimm14")?;
            Ok(def.opcode | (gpr(module, rd)? << 20) | (gpr(module, rs)? << 15) | (field << 1))
        }
        Form::Reg2Uimm5 => {
            let [rd, rs, imm] = operands else {
                return Err(Error::Malformed("score operand count"));
            };
            let field = unsigned_field(operand_value(imm, "score uimm5")?, 5, "score uimm5")?;
            Ok(def.opcode | (gpr(module, rd)? << 20) | (gpr(module, rs)? << 15) | (field << 10))
        }
        Form::MemSimm15 => {
            let [reg, mem] = operands else {
                return Err(Error::Malformed("score memory operand count"));
            };
            let (base, disp) = decode_mem_operand(module, mem)?;
            let field = signed_field(disp, 15, "score simm15")?;
            Ok(def.opcode | (gpr(module, reg)? << 20) | (base << 15) | field)
        }
        Form::ControlReg => {
            let [rd, cr] = operands else {
                return Err(Error::Malformed("score control reg operand count"));
            };
            Ok(def.opcode | (gpr(module, rd)? << 20) | (prefixed_reg(module, cr, "cr")? << 15))
        }
        _ => {
            let [rd, sr] = operands else {
                return Err(Error::Malformed("score special reg operand count"));
            };
            Ok(def.opcode | (gpr(module, rd)? << 20) | (prefixed_reg(module, sr, "sr")? << 10))
        }
    }
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<(&'static Def, Vec<Operand>)>> {
    let Some(def) = DEFS
        .iter()
        .find(|def| def.decode && (word & def.mask) == def.opcode)
    else {
        return Ok(None);
    };
    let rd = ((word >> 20) & 0x1f) as u8;
    let rs1 = ((word >> 15) & 0x1f) as u8;
    let rs2 = ((word >> 10) & 0x1f) as u8;
    let operands = match def.form {
        Form::Fixed => Vec::new(),
        Form::Reg3 => vec![
            gpr_op(module, rd)?,
            gpr_op(module, rs1)?,
            gpr_op(module, rs2)?,
        ],
        Form::Reg2Shift15 => vec![gpr_op(module, rd)?, gpr_op(module, rs1)?],
        Form::Reg2Shift10 => vec![gpr_op(module, rd)?, gpr_op(module, rs2)?],
        Form::RegJump => vec![gpr_op(module, rs1)?],
        Form::CompareReg => vec![gpr_op(module, rs1)?, gpr_op(module, rs2)?],
        Form::RegSimm16 { .. } => vec![
            gpr_op(module, rd)?,
            Operand::Immediate(Expr::Integer(sign_extend((word >> 1) & 0xffff, 16))),
        ],
        Form::RegUimm16 => vec![
            gpr_op(module, rd)?,
            Operand::Immediate(Expr::Integer(i128::from((word >> 1) & 0xffff))),
        ],
        Form::Reg2Simm14 { .. } => vec![
            gpr_op(module, rd)?,
            gpr_op(module, rs1)?,
            Operand::Immediate(Expr::Integer(sign_extend((word >> 1) & 0x3fff, 14))),
        ],
        Form::Reg2Uimm14 => vec![
            gpr_op(module, rd)?,
            gpr_op(module, rs1)?,
            Operand::Immediate(Expr::Integer(i128::from((word >> 1) & 0x3fff))),
        ],
        Form::Reg2Uimm5 => vec![
            gpr_op(module, rd)?,
            gpr_op(module, rs1)?,
            Operand::Immediate(Expr::Integer(i128::from(rs2))),
        ],
        Form::MemSimm15 => {
            let mut mem = MemoryOperand::new();
            mem.base = Some(make_reg(module, rs1, &GPR_NAMES, "gpr")?);
            mem.displacement = Some(Expr::Integer(sign_extend(word & 0x7fff, 15)));
            vec![gpr_op(module, rd)?, Operand::Memory(mem)]
        }
        Form::ControlReg => vec![
            gpr_op(module, rd)?,
            Operand::Register(make_reg(module, rs1, &CR_NAMES, "cr")?),
        ],
        Form::SpecialReg => vec![
            gpr_op(module, rd)?,
            Operand::Register(make_reg(module, rs2, &SR_NAMES, "sr")?),
        ],
    };
    Ok(Some((def, operands)))
}

fn decode_mem_operand(module: &AsmModule, operand: &Operand) -> Result<(u32, i128)> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("score memory operand"));
    };
    if mem.index.is_some() {
        return Err(Error::Malformed("score indexed memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("score memory base"));
    };
    let base_idx = register_index(module, &base, "r")?;
    let disp = match &mem.displacement {
        Some(expr) => expr_value(expr, "score memory displacement")?,
        None => 0,
    };
    Ok((base_idx, disp))
}

fn gpr(module: &AsmModule, operand: &Operand) -> Result<u32> {
    prefixed_reg(module, operand, "r")
}

fn prefixed_reg(module: &AsmModule, operand: &Operand, prefix: &str) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("score register operand"));
    };
    register_index(module, register, prefix)
}

fn register_index(module: &AsmModule, register: &Register, prefix: &str) -> Result<u32> {
    if let Some(index) = register.index {
        return u32::from(index)
            .lt(&32)
            .then_some(u32::from(index))
            .ok_or(Error::ValueOutOfRange("score register"));
    }
    let name = module.resolve(register.name)?;
    let lower_len = prefix.len();
    let head = name
        .get(..lower_len)
        .ok_or(Error::Malformed("score register"))?;
    if !head.eq_ignore_ascii_case(prefix) {
        return Err(Error::Malformed("score register"));
    }
    let rest = name
        .get(lower_len..)
        .ok_or(Error::Malformed("score register"))?;
    let num = rest
        .parse::<u32>()
        .map_err(|_| Error::Malformed("score register"))?;
    if num < 32 {
        Ok(num)
    } else {
        Err(Error::ValueOutOfRange("score register"))
    }
}

fn make_reg(
    module: &mut AsmModule,
    index: u8,
    names: &[&'static str; 32],
    class: &'static str,
) -> Result<Register> {
    let name = *names
        .get(usize::from(index))
        .ok_or(Error::ValueOutOfRange("score register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern(class)?),
        index: Some(u16::from(index)),
    })
}

fn gpr_op(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(make_reg(
        module, index, &GPR_NAMES, "gpr",
    )?))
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
        _ => Err(Error::Unsupported(what)),
    }
}

fn signed_field(value: i128, bits: u32, what: &'static str) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    Ok(u32::try_from(value & mask).unwrap_or(0))
}

fn unsigned_field(value: i128, bits: u32, what: &'static str) -> Result<u32> {
    let max = (1_i128 << bits) - 1;
    if !(0..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(u32::try_from(value).unwrap_or(0))
}

const fn sign_extend(raw: u32, bits: u32) -> i128 {
    let sign_bit = 1_u32 << (bits - 1);
    if (raw & sign_bit) != 0 {
        (raw as i128) - (1_i128 << bits)
    } else {
        raw as i128
    }
}

const fn pack_parcel_word(word: u32) -> u32 {
    let high = 0x8000 | ((word >> 15) & 0x7fff);
    let low = 0x8000 | (word & 0x7fff);
    (high << 16) | low
}

const fn unpack_parcel_word(raw: u32) -> u32 {
    (((raw >> 16) & 0x7fff) << 15) | (raw & 0x7fff)
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Big, |spec| spec.endian)
}

fn encode_u32(module: &AsmModule, value: u32) -> [u8; 4] {
    match endian(module) {
        Endianness::Big => value.to_be_bytes(),
        Endianness::Little => value.to_le_bytes(),
    }
}

fn encode_parcel_word(module: &AsmModule, word: u32) -> [u8; 4] {
    encode_u32(module, pack_parcel_word(word))
}

fn read_u32(module: &AsmModule, bytes: &[u8]) -> u32 {
    let array = [
        bytes.first().copied().unwrap_or(0),
        bytes.get(1).copied().unwrap_or(0),
        bytes.get(2).copied().unwrap_or(0),
        bytes.get(3).copied().unwrap_or(0),
    ];
    match endian(module) {
        Endianness::Big => u32::from_be_bytes(array),
        Endianness::Little => u32::from_le_bytes(array),
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "tests unwrap constructed inputs that are known valid"
)]
mod tests {
    use super::{
        Backend, CR_NAMES, DEFS, Form, GPR_NAMES, INSTRUCTION_FORMS, INSTRUCTIONS, SR_NAMES,
        backend,
    };
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("operation should succeed")
    }

    fn score_be() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::score())
    }

    fn score_le() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Score,
            Endianness::Little,
            PtrWidth::W32,
        ))
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn round_trip(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
        expected_decoded: &str,
    ) -> Vec<u8> {
        let be = backend();
        let sym = ok(module.intern(mnemonic));
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        let bytes = ok(be.encode_instruction(module, &insn));
        assert_eq!(bytes.len(), 4);
        let (mut decoded, consumed) =
            ok(be.decode_instruction(module, &bytes)).expect("encoded bytes should decode");
        assert_eq!(consumed, 4, "{mnemonic}");
        assert_eq!(ok(module.resolve(decoded.mnemonic)), expected_decoded);
        assert_eq!(ok(be.encode_instruction(module, &decoded)), bytes);
        decoded.encoding = None;
        assert_eq!(ok(be.encode_instruction(module, &decoded)), bytes);
        bytes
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

    #[test]
    fn metadata_and_smoke_table_are_consistent() {
        let be = backend();
        assert_eq!(be.family(), IsaFamily::Score);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Score);
        assert_eq!(be.metadata().instruction_forms, INSTRUCTION_FORMS);
        assert_ne!(INSTRUCTIONS.len(), 0);
        assert_ne!(format!("{be:?}"), "");
        assert_ne!(format!("{Backend:?}"), "");
    }

    fn check_all_forms(module: &mut AsmModule) {
        let r1 = ok(super::gpr_op(module, 1));
        let r2 = ok(super::gpr_op(module, 2));
        let r3 = ok(super::gpr_op(module, 3));
        let cr4 = Operand::Register(ok(super::make_reg(module, 4, &CR_NAMES, "cr")));
        let sr5 = Operand::Register(ok(super::make_reg(module, 5, &SR_NAMES, "sr")));

        for def in DEFS {
            let expected = match def.mnemonic {
                "subi" => "addi",
                "subri" => "addri",
                other => other,
            };
            let operands_list: Vec<Vec<Operand>> = match def.form {
                Form::Fixed => vec![vec![]],
                Form::Reg3 => vec![vec![r1.clone(), r2.clone(), r3.clone()]],
                Form::Reg2Shift15 | Form::Reg2Shift10 | Form::CompareReg => {
                    vec![vec![r1.clone(), r2.clone()]]
                }
                Form::RegJump => vec![vec![r2.clone()]],
                Form::RegSimm16 { negate } => {
                    let v1 = if negate { 10 } else { -10 };
                    vec![vec![r1.clone(), imm(v1)], vec![r1.clone(), imm(-v1)]]
                }
                Form::RegUimm16 => vec![vec![r1.clone(), imm(0xffff)]],
                Form::Reg2Simm14 { negate } => {
                    let val = if negate { 5 } else { -5 };
                    vec![vec![r1.clone(), r2.clone(), imm(val)]]
                }
                Form::Reg2Uimm14 => vec![vec![r1.clone(), r2.clone(), imm(0x3fff)]],
                Form::Reg2Uimm5 => vec![vec![r1.clone(), r2.clone(), imm(31)]],
                Form::MemSimm15 => {
                    let base = ok(super::make_reg(module, 2, &GPR_NAMES, "gpr"));
                    let mut mem = MemoryOperand::new();
                    mem.base = Some(base);
                    mem.displacement = Some(Expr::Integer(-16));
                    let mut zero_mem = MemoryOperand::new();
                    zero_mem.base = Some(base);
                    vec![
                        vec![r1.clone(), Operand::Memory(mem)],
                        vec![r1.clone(), Operand::Memory(zero_mem)],
                    ]
                }
                Form::ControlReg => vec![vec![r1.clone(), cr4.clone()]],
                Form::SpecialReg => vec![vec![r1.clone(), sr5.clone()]],
            };
            for operands in operands_list {
                let _ = round_trip(module, def.mnemonic, operands, expected);
            }
        }
    }

    #[test]
    fn all_defined_forms_round_trip_in_both_endiannesses() {
        for mut module in [
            score_be(),
            score_le(),
            AsmModule::new(AsmTarget::new(IsaFamily::Score)),
        ] {
            check_all_forms(&mut module);
        }
    }

    #[test]
    fn raw_preservation_and_fallback_decode_are_lossless() {
        let mut module = score_be();
        assert!(ok(backend().decode_instruction(&mut module, &[])).is_none());

        // Missing parcel bits -> insn32 fallback.
        let (mut dec, len) =
            ok(backend().decode_instruction(&mut module, &[0x00, 0x00, 0x00, 0x01]))
                .expect("raw 32-bit word should decode");
        assert_eq!(len, 4);
        assert_eq!(ok(module.resolve(dec.mnemonic)), "insn32");
        dec.encoding = None;
        assert_eq!(
            ok(backend().encode_instruction(&module, &dec)),
            [0x00, 0x00, 0x00, 0x01]
        );

        // Parcel bits set, unknown opcode -> insn32 fallback.
        let (mut dec2, len2) =
            ok(backend().decode_instruction(&mut module, &[0xff, 0xff, 0xff, 0xff]))
                .expect("unknown parcel should fall back");
        assert_eq!(len2, 4);
        assert_eq!(ok(module.resolve(dec2.mnemonic)), "insn32");
        dec2.encoding = None;
        assert_eq!(
            ok(backend().encode_instruction(&module, &dec2)),
            [0xff, 0xff, 0xff, 0xff]
        );

        // Truncated tail -> insn8 fallback.
        let (mut tail, tail_len) =
            ok(backend().decode_instruction(&mut module, &[0xab, 0xcd])).expect("tail byte");
        assert_eq!(tail_len, 1);
        assert_eq!(ok(module.resolve(tail.mnemonic)), "insn8");
        tail.encoding = None;
        assert_eq!(ok(backend().encode_instruction(&module, &tail)), [0xab]);

        for alias in ["insn", ".word", ".inst"] {
            assert_eq!(
                ok(try_encode(&mut module, alias, vec![imm(0x1234_5678)])),
                [0x12, 0x34, 0x56, 0x78]
            );
        }
        assert_eq!(
            ok(try_encode(&mut module, ".byte", vec![imm(0xcd)])),
            [0xcd]
        );
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::Spu));
        let nop = ok(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong, &[0x80, 0x00, 0x80, 0x00])
                .is_err()
        );

        let mut module = score_be();
        let r1 = ok(super::gpr_op(&mut module, 1));
        let r2 = ok(super::gpr_op(&mut module, 2));

        assert!(try_encode(&mut module, "bogus", vec![]).is_err());
        assert!(try_encode(&mut module, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "add", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "mv", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "neg", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "br", vec![]).is_err());
        assert!(try_encode(&mut module, "cmp.c", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "addi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "andi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "addri", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "andri", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "slli", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "lw", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "mfcr", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "mfsr", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "insn32", vec![]).is_err());
        assert!(try_encode(&mut module, "insn32", vec![imm(-1)]).is_err());
        assert!(try_encode(&mut module, "insn8", vec![]).is_err());
        assert!(try_encode(&mut module, "insn8", vec![imm(256)]).is_err());
        assert!(try_encode(&mut module, "insn8", vec![r1.clone()]).is_err());
        let sym = ok(module.intern("sym"));
        assert!(
            try_encode(
                &mut module,
                "insn8",
                vec![Operand::Expression(Expr::Symbol(sym))]
            )
            .is_err()
        );

        // Immediate range rejections.
        assert!(try_encode(&mut module, "addi", vec![r1.clone(), imm(32_768)]).is_err());
        assert!(try_encode(&mut module, "andi", vec![r1.clone(), imm(65_536)]).is_err());
        assert!(try_encode(&mut module, "slli", vec![r1, r2, imm(32)]).is_err());
    }

    #[test]
    fn memory_register_and_cached_paths_are_validated() {
        let mut module = score_be();
        let r1 = ok(super::gpr_op(&mut module, 1));

        // Memory error paths.
        assert!(try_encode(&mut module, "lw", vec![r1.clone(), imm(0)]).is_err());
        let empty_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut module,
                "lw",
                vec![r1.clone(), Operand::Memory(empty_mem)]
            )
            .is_err()
        );
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(ok(super::make_reg(&mut module, 1, &GPR_NAMES, "gpr")));
        idx_mem.index = Some(ok(super::make_reg(&mut module, 2, &GPR_NAMES, "gpr")));
        assert!(
            try_encode(
                &mut module,
                "lw",
                vec![r1.clone(), Operand::Memory(idx_mem)]
            )
            .is_err()
        );

        // Register validation paths.
        let named = Operand::Register(Register {
            name: ok(module.intern("R31")),
            class: None,
            index: None,
        });
        assert_eq!(ok(try_encode(&mut module, "br", vec![named])).len(), 4);
        let short_name = Operand::Register(Register {
            name: ok(module.intern("x")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "mfcr", vec![r1.clone(), short_name]).is_err());
        let bad_prefix = Operand::Register(Register {
            name: ok(module.intern("xr1")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "mfcr", vec![r1, bad_prefix]).is_err());
        let bad_num = Operand::Register(Register {
            name: ok(module.intern("rzz")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "br", vec![bad_num]).is_err());
        let oob_name = Operand::Register(Register {
            name: ok(module.intern("r32")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "br", vec![oob_name]).is_err());
        let oob_idx = Operand::Register(Register {
            name: ok(module.intern("r32")),
            class: None,
            index: Some(32),
        });
        assert!(try_encode(&mut module, "br", vec![oob_idx]).is_err());
        assert!(try_encode(&mut module, "br", vec![imm(1)]).is_err());
        assert!(super::make_reg(&mut module, 32, &GPR_NAMES, "gpr").is_err());
        assert!(super::gpr_op(&mut module, 32).is_err());

        // Cached encoding fast-path.
        let mut cached = Instruction::new(0, ok(module.intern("nop")));
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3, 4],
            canonical: false,
        });
        assert_eq!(
            ok(backend().encode_instruction(&module, &cached)),
            [1, 2, 3, 4]
        );
    }
}
