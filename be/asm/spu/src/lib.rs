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

const RAW_FORMS: usize = 2;

const REG_NAMES: [&str; 128] = [
    "$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$10", "$11", "$12", "$13", "$14",
    "$15", "$16", "$17", "$18", "$19", "$20", "$21", "$22", "$23", "$24", "$25", "$26", "$27",
    "$28", "$29", "$30", "$31", "$32", "$33", "$34", "$35", "$36", "$37", "$38", "$39", "$40",
    "$41", "$42", "$43", "$44", "$45", "$46", "$47", "$48", "$49", "$50", "$51", "$52", "$53",
    "$54", "$55", "$56", "$57", "$58", "$59", "$60", "$61", "$62", "$63", "$64", "$65", "$66",
    "$67", "$68", "$69", "$70", "$71", "$72", "$73", "$74", "$75", "$76", "$77", "$78", "$79",
    "$80", "$81", "$82", "$83", "$84", "$85", "$86", "$87", "$88", "$89", "$90", "$91", "$92",
    "$93", "$94", "$95", "$96", "$97", "$98", "$99", "$100", "$101", "$102", "$103", "$104",
    "$105", "$106", "$107", "$108", "$109", "$110", "$111", "$112", "$113", "$114", "$115", "$116",
    "$117", "$118", "$119", "$120", "$121", "$122", "$123", "$124", "$125", "$126", "$127",
];

/// Total number of declared Cell SPU instruction forms plus raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (IBM Cell SPU neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Big-endian 32-bit SPU instruction set encodings and raw preservation",
    },
    TableProvenance {
        source: "Stratum first-party Cell SPU backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];
const FEATURES: &[&str] = &["base", "memory", "simd", "raw"];

/// Compatibility smoke table of Cell SPU zero-operand instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x4020_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x40, 0x20, 0x00, 0x00],
        big: Some(&[0x40, 0x20, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0020_0000,
        mnemonic: "lnop",
        operands: &[],
        little: &[0x00, 0x20, 0x00, 0x00],
        big: Some(&[0x00, 0x20, 0x00, 0x00]),
    },
];

/// Backend family metadata for IBM Cell SPU.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Spu,
    aliases: &["spu", "spu-elf", "spu-unknown-elf"],
    modes: &["spu"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// IBM Cell SPU target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Spu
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

/// Returns the IBM Cell SPU target backend instance.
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
        if let Some(raw) = encode_raw(mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        let def = find_def(mnemonic).ok_or(Error::Unsupported("spu instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(word.to_be_bytes().to_vec())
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
            let word = u32::from_be_bytes([
                word_bytes.first().copied().unwrap_or(0),
                word_bytes.get(1).copied().unwrap_or(0),
                word_bytes.get(2).copied().unwrap_or(0),
                word_bytes.get(3).copied().unwrap_or(0),
            ]);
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
            let sym = module.intern("insn32")?;
            let mut instruction = Instruction::new(0, sym);
            instruction.features.push(module.intern("raw")?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(word))));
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
    Rr,
    Ri7,
    Ri10,
    MemSimm10Quad,
    AbsSimm14Quad,
    Ri16Signed,
    Ri16Bits,
    Ri18,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u32,
    mask: u32,
    form: Form,
}

const DEFS: &[Def] = &[
    Def {
        mnemonic: "nop",
        opcode: 0x4020_0000,
        mask: 0xffff_ffff,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "lnop",
        opcode: 0x0020_0000,
        mask: 0xffff_ffff,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "sf",
        opcode: 0x0800_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "or",
        opcode: 0x0820_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "sfh",
        opcode: 0x0900_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "nor",
        opcode: 0x0920_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "rot",
        opcode: 0x0b00_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "rotm",
        opcode: 0x0b20_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "shl",
        opcode: 0x0b60_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "roth",
        opcode: 0x0b80_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "shlh",
        opcode: 0x0be0_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "a",
        opcode: 0x1800_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "and",
        opcode: 0x1820_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "ah",
        opcode: 0x1900_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "nand",
        opcode: 0x1920_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "stqx",
        opcode: 0x2880_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "lqx",
        opcode: 0x3880_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "cgt",
        opcode: 0x4800_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "xor",
        opcode: 0x4820_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "cgth",
        opcode: 0x4900_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "eqv",
        opcode: 0x4920_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "cgtb",
        opcode: 0x4a00_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "clgt",
        opcode: 0x5800_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "andc",
        opcode: 0x5820_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "clgth",
        opcode: 0x5900_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "orc",
        opcode: 0x5920_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "clgtb",
        opcode: 0x5a00_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "ceq",
        opcode: 0x7800_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "mpy",
        opcode: 0x7880_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "mpyh",
        opcode: 0x78a0_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "mpys",
        opcode: 0x78e0_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "ceqh",
        opcode: 0x7900_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "mpyu",
        opcode: 0x7980_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "ceqb",
        opcode: 0x7a00_0000,
        mask: 0xffe0_0000,
        form: Form::Rr,
    },
    Def {
        mnemonic: "roti",
        opcode: 0x0f00_0000,
        mask: 0xffe0_0000,
        form: Form::Ri7,
    },
    Def {
        mnemonic: "rotmi",
        opcode: 0x0f20_0000,
        mask: 0xffe0_0000,
        form: Form::Ri7,
    },
    Def {
        mnemonic: "shli",
        opcode: 0x0f60_0000,
        mask: 0xffe0_0000,
        form: Form::Ri7,
    },
    Def {
        mnemonic: "rothi",
        opcode: 0x0f80_0000,
        mask: 0xffe0_0000,
        form: Form::Ri7,
    },
    Def {
        mnemonic: "shlhi",
        opcode: 0x0fe0_0000,
        mask: 0xffe0_0000,
        form: Form::Ri7,
    },
    Def {
        mnemonic: "ori",
        opcode: 0x0400_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "sfhi",
        opcode: 0x0d00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "andi",
        opcode: 0x1400_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "ai",
        opcode: 0x1c00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "ahi",
        opcode: 0x1d00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "xori",
        opcode: 0x4400_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "cgti",
        opcode: 0x4c00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "cgthi",
        opcode: 0x4d00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "cgtbi",
        opcode: 0x4e00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "clgti",
        opcode: 0x5c00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "clgthi",
        opcode: 0x5d00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "clgtbi",
        opcode: 0x5e00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "ceqi",
        opcode: 0x7c00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "ceqhi",
        opcode: 0x7d00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "ceqbi",
        opcode: 0x7e00_0000,
        mask: 0xff00_0000,
        form: Form::Ri10,
    },
    Def {
        mnemonic: "stqd",
        opcode: 0x2400_0000,
        mask: 0xff00_0000,
        form: Form::MemSimm10Quad,
    },
    Def {
        mnemonic: "lqd",
        opcode: 0x3400_0000,
        mask: 0xff00_0000,
        form: Form::MemSimm10Quad,
    },
    Def {
        mnemonic: "stqa",
        opcode: 0x2080_0000,
        mask: 0xff80_0180,
        form: Form::AbsSimm14Quad,
    },
    Def {
        mnemonic: "lqa",
        opcode: 0x3080_0000,
        mask: 0xff80_0180,
        form: Form::AbsSimm14Quad,
    },
    Def {
        mnemonic: "il",
        opcode: 0x4080_0000,
        mask: 0xff80_0000,
        form: Form::Ri16Signed,
    },
    Def {
        mnemonic: "ilhu",
        opcode: 0x4100_0000,
        mask: 0xff80_0000,
        form: Form::Ri16Bits,
    },
    Def {
        mnemonic: "ilh",
        opcode: 0x4180_0000,
        mask: 0xff80_0000,
        form: Form::Ri16Bits,
    },
    Def {
        mnemonic: "iohl",
        opcode: 0x6080_0000,
        mask: 0xff80_0000,
        form: Form::Ri16Bits,
    },
    Def {
        mnemonic: "ila",
        opcode: 0x4200_0000,
        mask: 0xfe00_0000,
        form: Form::Ri18,
    },
];

fn check_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Spu {
        Ok(())
    } else {
        Err(Error::Unsupported("spu target family"))
    }
}

fn find_def(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn32")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".word")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("spu raw word operand count"));
        };
        let word = u32::try_from(operand_value(operand, "spu raw word")?)
            .map_err(|_| Error::ValueOutOfRange("spu raw word"))?;
        return Ok(Some(word.to_be_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("spu raw byte operand count"));
        };
        let byte = u8::try_from(operand_value(operand, "spu raw byte")?)
            .map_err(|_| Error::ValueOutOfRange("spu raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("spu operand count"));
            }
            Ok(def.opcode)
        }
        Form::Rr => {
            let [rt, ra, rb] = operands else {
                return Err(Error::Malformed("spu operand count"));
            };
            Ok(def.opcode
                | (reg_num(module, rb)? << 14)
                | (reg_num(module, ra)? << 7)
                | reg_num(module, rt)?)
        }
        Form::Ri7 => {
            let [rt, ra, imm] = operands else {
                return Err(Error::Malformed("spu operand count"));
            };
            let field = signed_field(operand_value(imm, "spu simm7")?, 7, "spu simm7")?;
            Ok(def.opcode | (field << 14) | (reg_num(module, ra)? << 7) | reg_num(module, rt)?)
        }
        Form::Ri10 => {
            let [rt, ra, imm] = operands else {
                return Err(Error::Malformed("spu operand count"));
            };
            let field = signed_field(operand_value(imm, "spu simm10")?, 10, "spu simm10")?;
            Ok(def.opcode | (field << 14) | (reg_num(module, ra)? << 7) | reg_num(module, rt)?)
        }
        Form::MemSimm10Quad => {
            let [rt, mem] = operands else {
                return Err(Error::Malformed("spu memory operand count"));
            };
            let (ra, disp) = decode_mem_operand(module, mem)?;
            let field = quad_offset_field(disp, 10, "spu lqd/stqd offset")?;
            Ok(def.opcode | (field << 14) | (ra << 7) | reg_num(module, rt)?)
        }
        Form::AbsSimm14Quad => {
            let [rt, addr] = operands else {
                return Err(Error::Malformed("spu abs operand count"));
            };
            let field = quad_offset_field(
                operand_value(addr, "spu lqa/stqa address")?,
                14,
                "spu lqa/stqa address",
            )?;
            Ok(def.opcode | (field << 9) | reg_num(module, rt)?)
        }
        Form::Ri16Signed => {
            let [rt, imm] = operands else {
                return Err(Error::Malformed("spu operand count"));
            };
            let field = signed_field(operand_value(imm, "spu simm16")?, 16, "spu simm16")?;
            Ok(def.opcode | (field << 7) | reg_num(module, rt)?)
        }
        Form::Ri16Bits => {
            let [rt, imm] = operands else {
                return Err(Error::Malformed("spu operand count"));
            };
            let val = operand_value(imm, "spu imm16")?;
            if !(-32_768..=65_535).contains(&val) {
                return Err(Error::ValueOutOfRange("spu imm16"));
            }
            let field = u32::try_from(val & 0xffff).unwrap_or(0);
            Ok(def.opcode | (field << 7) | reg_num(module, rt)?)
        }
        Form::Ri18 => {
            let [rt, imm] = operands else {
                return Err(Error::Malformed("spu operand count"));
            };
            let val = operand_value(imm, "spu uimm18")?;
            if !(0..=262_143).contains(&val) {
                return Err(Error::ValueOutOfRange("spu uimm18"));
            }
            let field = u32::try_from(val).unwrap_or(0);
            Ok(def.opcode | (field << 7) | reg_num(module, rt)?)
        }
    }
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<(&'static Def, Vec<Operand>)>> {
    let Some(def) = DEFS.iter().find(|def| (word & def.mask) == def.opcode) else {
        return Ok(None);
    };
    let rt = (word & 0x7f) as u8;
    let ra = ((word >> 7) & 0x7f) as u8;
    let rb = ((word >> 14) & 0x7f) as u8;
    let operands = match def.form {
        Form::Fixed => Vec::new(),
        Form::Rr => vec![
            reg_op(module, rt)?,
            reg_op(module, ra)?,
            reg_op(module, rb)?,
        ],
        Form::Ri7 => vec![
            reg_op(module, rt)?,
            reg_op(module, ra)?,
            Operand::Immediate(Expr::Integer(sign_extend((word >> 14) & 0x7f, 7))),
        ],
        Form::Ri10 => vec![
            reg_op(module, rt)?,
            reg_op(module, ra)?,
            Operand::Immediate(Expr::Integer(sign_extend((word >> 14) & 0x03ff, 10))),
        ],
        Form::MemSimm10Quad => {
            let disp = sign_extend((word >> 14) & 0x03ff, 10) * 16;
            let mut mem = MemoryOperand::new();
            mem.base = Some(make_reg(module, ra)?);
            mem.displacement = Some(Expr::Integer(disp));
            vec![reg_op(module, rt)?, Operand::Memory(mem)]
        }
        Form::AbsSimm14Quad => {
            let addr = sign_extend((word >> 9) & 0x3fff, 14) * 16;
            vec![reg_op(module, rt)?, Operand::Immediate(Expr::Integer(addr))]
        }
        Form::Ri16Signed => vec![
            reg_op(module, rt)?,
            Operand::Immediate(Expr::Integer(sign_extend((word >> 7) & 0xffff, 16))),
        ],
        Form::Ri16Bits => vec![
            reg_op(module, rt)?,
            Operand::Immediate(Expr::Integer(i128::from((word >> 7) & 0xffff))),
        ],
        Form::Ri18 => vec![
            reg_op(module, rt)?,
            Operand::Immediate(Expr::Integer(i128::from((word >> 7) & 0x0003_ffff))),
        ],
    };
    Ok(Some((def, operands)))
}

fn decode_mem_operand(module: &AsmModule, operand: &Operand) -> Result<(u32, i128)> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("spu memory operand"));
    };
    if mem.index.is_some() {
        return Err(Error::Malformed("spu indexed memory operand"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("spu memory base"));
    };
    let ra = register_index(module, &base)?;
    let disp = match &mem.displacement {
        Some(expr) => expr_value(expr, "spu memory displacement")?,
        None => 0,
    };
    Ok((ra, disp))
}

fn reg_num(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("spu register operand"));
    };
    register_index(module, register)
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u32> {
    if let Some(index) = register.index {
        return u32::from(index)
            .lt(&128)
            .then_some(u32::from(index))
            .ok_or(Error::ValueOutOfRange("spu register"));
    }
    let name = module.resolve(register.name)?;
    let body = name
        .strip_prefix('$')
        .or_else(|| name.strip_prefix('r'))
        .or_else(|| name.strip_prefix('R'))
        .unwrap_or(name);
    let num = body
        .parse::<u32>()
        .map_err(|_| Error::Malformed("spu register"))?;
    if num < 128 {
        Ok(num)
    } else {
        Err(Error::ValueOutOfRange("spu register"))
    }
}

fn make_reg(module: &mut AsmModule, index: u8) -> Result<Register> {
    let name = *REG_NAMES
        .get(usize::from(index))
        .ok_or(Error::ValueOutOfRange("spu register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

fn reg_op(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(make_reg(module, index)?))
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

fn quad_offset_field(value: i128, bits: u32, what: &'static str) -> Result<u32> {
    if value % 16 != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    signed_field(value / 16, bits, what)
}

const fn sign_extend(raw: u32, bits: u32) -> i128 {
    let sign_bit = 1_u32 << (bits - 1);
    if (raw & sign_bit) != 0 {
        (raw as i128) - (1_i128 << bits)
    } else {
        raw as i128
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "tests unwrap constructed inputs that are known valid"
)]
mod tests {
    use super::{Backend, DEFS, Form, INSTRUCTION_FORMS, INSTRUCTIONS, backend};
    use alloc::format;
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("operation should succeed")
    }

    fn spu_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::spu())
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn round_trip(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let be = backend();
        let sym = ok(module.intern(mnemonic));
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        let bytes = ok(be.encode_instruction(module, &insn));
        assert_eq!(bytes.len(), 4);
        let (mut decoded, consumed) =
            ok(be.decode_instruction(module, &bytes)).expect("encoded bytes should decode");
        assert_eq!(consumed, 4, "{mnemonic}");
        assert_eq!(ok(module.resolve(decoded.mnemonic)), mnemonic);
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
        assert_eq!(be.family(), IsaFamily::Spu);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Spu);
        assert_eq!(be.metadata().instruction_forms, INSTRUCTION_FORMS);
        assert_ne!(INSTRUCTIONS.len(), 0);
        assert_ne!(format!("{be:?}"), "");
        assert_ne!(format!("{Backend:?}"), "");
    }

    #[test]
    fn all_defined_forms_round_trip_cache_free() {
        let mut module = spu_module();
        let r1 = ok(super::reg_op(&mut module, 1));
        let r2 = ok(super::reg_op(&mut module, 2));
        let r127 = ok(super::reg_op(&mut module, 127));

        for def in DEFS {
            match def.form {
                Form::Fixed => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![]);
                }
                Form::Rr => {
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![r1.clone(), r2.clone(), r127.clone()],
                    );
                }
                Form::Ri7 => {
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![r1.clone(), r2.clone(), imm(-64)],
                    );
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![r1.clone(), r2.clone(), imm(63)],
                    );
                }
                Form::Ri10 => {
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![r1.clone(), r2.clone(), imm(-512)],
                    );
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![r1.clone(), r2.clone(), imm(511)],
                    );
                }
                Form::MemSimm10Quad => {
                    let mut mem = MemoryOperand::new();
                    mem.base = Some(ok(super::make_reg(&mut module, 2)));
                    mem.displacement = Some(Expr::Integer(-16));
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![r1.clone(), Operand::Memory(mem)],
                    );
                    let mut zero_mem = MemoryOperand::new();
                    zero_mem.base = Some(ok(super::make_reg(&mut module, 2)));
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![r1.clone(), Operand::Memory(zero_mem)],
                    );
                }
                Form::AbsSimm14Quad => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), imm(-16)]);
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), imm(64)]);
                }
                Form::Ri16Signed => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), imm(-32_768)]);
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), imm(32_767)]);
                }
                Form::Ri16Bits => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), imm(0xffff)]);
                }
                Form::Ri18 => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), imm(262_143)]);
                }
            }
        }
    }

    #[test]
    fn raw_preservation_and_fallback_decode_are_lossless() {
        let mut module = spu_module();
        assert!(ok(backend().decode_instruction(&mut module, &[])).is_none());

        let (mut dec, len) =
            ok(backend().decode_instruction(&mut module, &[0xff, 0xff, 0xff, 0xff]))
                .expect("unknown word should fall back");
        assert_eq!(len, 4);
        assert_eq!(ok(module.resolve(dec.mnemonic)), "insn32");
        dec.encoding = None;
        assert_eq!(
            ok(backend().encode_instruction(&module, &dec)),
            [0xff, 0xff, 0xff, 0xff]
        );

        let (mut tail, tail_len) =
            ok(backend().decode_instruction(&mut module, &[0x99, 0x88])).expect("tail byte");
        assert_eq!(tail_len, 1);
        assert_eq!(ok(module.resolve(tail.mnemonic)), "insn8");
        tail.encoding = None;
        assert_eq!(ok(backend().encode_instruction(&module, &tail)), [0x99]);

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
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::Score));
        let nop = ok(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong, &[0x40, 0x20, 0x00, 0x00])
                .is_err()
        );

        let mut module = spu_module();
        let r1 = ok(super::reg_op(&mut module, 1));
        let r2 = ok(super::reg_op(&mut module, 2));

        assert!(try_encode(&mut module, "bogus", vec![]).is_err());
        assert!(try_encode(&mut module, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "a", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "roti", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ai", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "lqd", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "lqa", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "il", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ilhu", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ila", vec![r1.clone()]).is_err());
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

        // Immediate range & alignment errors.
        assert!(try_encode(&mut module, "roti", vec![r1.clone(), r2, imm(64)]).is_err());
        assert!(try_encode(&mut module, "lqa", vec![r1.clone(), imm(4)]).is_err());
        assert!(try_encode(&mut module, "ilhu", vec![r1.clone(), imm(65_536)]).is_err());
        assert!(try_encode(&mut module, "ila", vec![r1, imm(262_144)]).is_err());
    }

    #[test]
    fn memory_register_and_cached_paths_are_validated() {
        let mut module = spu_module();
        let r1 = ok(super::reg_op(&mut module, 1));

        // Memory error paths.
        assert!(try_encode(&mut module, "lqd", vec![r1.clone(), imm(0)]).is_err());
        let empty_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut module,
                "lqd",
                vec![r1.clone(), Operand::Memory(empty_mem)]
            )
            .is_err()
        );
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(ok(super::make_reg(&mut module, 1)));
        idx_mem.index = Some(ok(super::make_reg(&mut module, 2)));
        assert!(try_encode(&mut module, "lqd", vec![r1, Operand::Memory(idx_mem)]).is_err());

        // Named & invalid register checks.
        let named = Operand::Register(Register {
            name: ok(module.intern("$127")),
            class: None,
            index: None,
        });
        assert_eq!(
            ok(try_encode(&mut module, "il", vec![named, imm(1)])).len(),
            4
        );
        for alt in ["r3", "R4"] {
            let alt_reg = Operand::Register(Register {
                name: ok(module.intern(alt)),
                class: None,
                index: None,
            });
            assert_eq!(
                ok(try_encode(&mut module, "il", vec![alt_reg, imm(1)])).len(),
                4
            );
        }
        let bad_name = Operand::Register(Register {
            name: ok(module.intern("$zz")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "il", vec![bad_name, imm(1)]).is_err());
        let oob_name = Operand::Register(Register {
            name: ok(module.intern("$128")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "il", vec![oob_name, imm(1)]).is_err());
        let oob_idx = Operand::Register(Register {
            name: ok(module.intern("$128")),
            class: None,
            index: Some(128),
        });
        assert!(try_encode(&mut module, "il", vec![oob_idx, imm(1)]).is_err());
        assert!(try_encode(&mut module, "il", vec![imm(1), imm(1)]).is_err());
        assert!(super::make_reg(&mut module, 128).is_err());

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
