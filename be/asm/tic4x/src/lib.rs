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

const REG_NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "ar0", "ar1", "ar2", "ar3", "ar4", "ar5",
    "ar6", "ar7", "dp", "ir0", "ir1", "bk", "sp", "st", "die", "iie", "iif", "rs", "re", "rc",
    "r8", "r9", "r10", "r11",
];

/// Total number of declared Texas Instruments `TMS320C4x` instruction forms plus raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Texas Instruments TMS320C4x neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "32-bit TMS320C4x DSP instruction set encodings and raw preservation",
    },
    TableProvenance {
        source: "Stratum first-party Texas Instruments TMS320C4x backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "target_specific",
];
const FEATURES: &[&str] = &["base", "memory", "float", "stack", "raw"];

/// Compatibility smoke table of `TMS320C4x` zero-operand instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[StaticInstructionDef {
    opcode: 0x0c80_0000,
    mnemonic: "nop",
    operands: &[],
    little: &[0x00, 0x00, 0x80, 0x0c],
    big: Some(&[0x0c, 0x80, 0x00, 0x00]),
}];

/// Backend family metadata for Texas Instruments `TMS320C4x`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Tic4x,
    aliases: &["tic4x", "tms320c4x", "c4x", "c40", "tic4x-unknown-coff"],
    modes: &["tic4x"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Texas Instruments `TMS320C4x` target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Tic4x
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

/// Returns the Texas Instruments `TMS320C4x` target backend instance.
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
        let def = find_def(mnemonic).ok_or(Error::Unsupported("tic4x instruction"))?;
        let word = encode_def(module, def, &instruction.operands)?;
        Ok(encode_u32(module, word).to_vec())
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
            let word = read_u32(module, word_bytes);
            if let Some((opcode, mnemonic, operands)) = decode_word(module, word)? {
                let sym = module.intern(mnemonic)?;
                let mut instruction = Instruction::new(opcode, sym);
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
enum RegClass {
    Any,
    Float,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed,
    RegReg(RegClass),
    TwoOrThree { three_op: u32, class: RegClass },
    AluAny { three_op: u32, imm_op: u32 },
    RegOrImm { imm_op: u32 },
    ImmReg,
    OneImm,
    StackReg,
    Ldi,
    Ldf,
    Store { dir_op: u32, class: RegClass },
    Lda,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u32,
    form: Form,
}

const DEFS: &[Def] = &[
    Def {
        mnemonic: "nop",
        opcode: 0x0c80_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "absf",
        opcode: 0x0000_0000,
        form: Form::RegReg(RegClass::Float),
    },
    Def {
        mnemonic: "absi",
        opcode: 0x0080_0000,
        form: Form::RegReg(RegClass::Any),
    },
    Def {
        mnemonic: "addc",
        opcode: 0x0100_0000,
        form: Form::TwoOrThree {
            three_op: 0x2000_0000,
            class: RegClass::Any,
        },
    },
    Def {
        mnemonic: "addf",
        opcode: 0x0180_0000,
        form: Form::TwoOrThree {
            three_op: 0x2080_0000,
            class: RegClass::Float,
        },
    },
    Def {
        mnemonic: "addi",
        opcode: 0x0200_0000,
        form: Form::AluAny {
            three_op: 0x2100_0000,
            imm_op: 0x0260_0000,
        },
    },
    Def {
        mnemonic: "and",
        opcode: 0x0280_0000,
        form: Form::AluAny {
            three_op: 0x2180_0000,
            imm_op: 0x02e0_0000,
        },
    },
    Def {
        mnemonic: "andn",
        opcode: 0x0300_0000,
        form: Form::TwoOrThree {
            three_op: 0x2200_0000,
            class: RegClass::Any,
        },
    },
    Def {
        mnemonic: "ash",
        opcode: 0x0380_0000,
        form: Form::TwoOrThree {
            three_op: 0x2280_0000,
            class: RegClass::Any,
        },
    },
    Def {
        mnemonic: "cmpf",
        opcode: 0x0400_0000,
        form: Form::RegReg(RegClass::Float),
    },
    Def {
        mnemonic: "cmpi",
        opcode: 0x0480_0000,
        form: Form::RegOrImm {
            imm_op: 0x04e0_0000,
        },
    },
    Def {
        mnemonic: "fix",
        opcode: 0x0500_0000,
        form: Form::RegReg(RegClass::Float),
    },
    Def {
        mnemonic: "float",
        opcode: 0x0580_0000,
        form: Form::RegReg(RegClass::Float),
    },
    Def {
        mnemonic: "ldf",
        opcode: 0x0700_0000,
        form: Form::Ldf,
    },
    Def {
        mnemonic: "ldi",
        opcode: 0x0800_0000,
        form: Form::Ldi,
    },
    Def {
        mnemonic: "ldiu",
        opcode: 0x5060_0000,
        form: Form::ImmReg,
    },
    Def {
        mnemonic: "lsh",
        opcode: 0x0980_0000,
        form: Form::AluAny {
            three_op: 0x2400_0000,
            imm_op: 0x09e0_0000,
        },
    },
    Def {
        mnemonic: "mpyf",
        opcode: 0x0a00_0000,
        form: Form::TwoOrThree {
            three_op: 0x2480_0000,
            class: RegClass::Float,
        },
    },
    Def {
        mnemonic: "mpyi",
        opcode: 0x0a80_0000,
        form: Form::AluAny {
            three_op: 0x2500_0000,
            imm_op: 0x0ae0_0000,
        },
    },
    Def {
        mnemonic: "negb",
        opcode: 0x0b00_0000,
        form: Form::RegReg(RegClass::Any),
    },
    Def {
        mnemonic: "negf",
        opcode: 0x0b80_0000,
        form: Form::RegReg(RegClass::Float),
    },
    Def {
        mnemonic: "negi",
        opcode: 0x0c00_0000,
        form: Form::RegReg(RegClass::Any),
    },
    Def {
        mnemonic: "norm",
        opcode: 0x0d00_0000,
        form: Form::RegReg(RegClass::Float),
    },
    Def {
        mnemonic: "not",
        opcode: 0x0d80_0000,
        form: Form::RegReg(RegClass::Any),
    },
    Def {
        mnemonic: "pop",
        opcode: 0x0e20_0000,
        form: Form::StackReg,
    },
    Def {
        mnemonic: "push",
        opcode: 0x0f20_0000,
        form: Form::StackReg,
    },
    Def {
        mnemonic: "or",
        opcode: 0x1000_0000,
        form: Form::AluAny {
            three_op: 0x2580_0000,
            imm_op: 0x1060_0000,
        },
    },
    Def {
        mnemonic: "rnd",
        opcode: 0x1100_0000,
        form: Form::RegReg(RegClass::Float),
    },
    Def {
        mnemonic: "stf",
        opcode: 0x1440_0000,
        form: Form::Store {
            dir_op: 0x1420_0000,
            class: RegClass::Float,
        },
    },
    Def {
        mnemonic: "sti",
        opcode: 0x1540_0000,
        form: Form::Store {
            dir_op: 0x1520_0000,
            class: RegClass::Any,
        },
    },
    Def {
        mnemonic: "subb",
        opcode: 0x1680_0000,
        form: Form::TwoOrThree {
            three_op: 0x2600_0000,
            class: RegClass::Any,
        },
    },
    Def {
        mnemonic: "subc",
        opcode: 0x1700_0000,
        form: Form::RegReg(RegClass::Any),
    },
    Def {
        mnemonic: "subf",
        opcode: 0x1780_0000,
        form: Form::TwoOrThree {
            three_op: 0x2680_0000,
            class: RegClass::Float,
        },
    },
    Def {
        mnemonic: "subi",
        opcode: 0x1800_0000,
        form: Form::AluAny {
            three_op: 0x2700_0000,
            imm_op: 0x1860_0000,
        },
    },
    Def {
        mnemonic: "tstb",
        opcode: 0x1a00_0000,
        form: Form::RegReg(RegClass::Any),
    },
    Def {
        mnemonic: "xor",
        opcode: 0x1a80_0000,
        form: Form::AluAny {
            three_op: 0x2800_0000,
            imm_op: 0x1ae0_0000,
        },
    },
    Def {
        mnemonic: "lda",
        opcode: 0x1ec0_0000,
        form: Form::Lda,
    },
    Def {
        mnemonic: "ldp",
        opcode: 0x5070_0000,
        form: Form::OneImm,
    },
    Def {
        mnemonic: "ldpk",
        opcode: 0x1f70_0000,
        form: Form::OneImm,
    },
];

fn check_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Tic4x {
        Ok(())
    } else {
        Err(Error::Unsupported("tic4x target family"))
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
            return Err(Error::Malformed("tic4x raw word operand count"));
        };
        let word = u32::try_from(operand_value(operand, "tic4x raw word")?)
            .map_err(|_| Error::ValueOutOfRange("tic4x raw word"))?;
        return Ok(Some(encode_u32(module, word).to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("tic4x raw byte operand count"));
        };
        let byte = u8::try_from(operand_value(operand, "tic4x raw byte")?)
            .map_err(|_| Error::ValueOutOfRange("tic4x raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("tic4x operand count"));
            }
            Ok(def.opcode)
        }
        Form::RegReg(class) => encode_reg_reg(module, def.opcode, class, operands),
        Form::TwoOrThree { three_op, class } => match operands.len() {
            2 => encode_reg_reg(module, def.opcode, class, operands),
            3 => encode_reg3(module, three_op, class, operands),
            _ => Err(Error::Malformed("tic4x operand count")),
        },
        Form::AluAny { three_op, imm_op } => match operands {
            [Operand::Immediate(_) | Operand::Expression(_), _] => {
                encode_imm_reg(module, imm_op, RegClass::Any, operands)
            }
            [_, _] => encode_reg_reg(module, def.opcode, RegClass::Any, operands),
            [_, _, _] => encode_reg3(module, three_op, RegClass::Any, operands),
            _ => Err(Error::Malformed("tic4x operand count")),
        },
        Form::RegOrImm { imm_op } => match operands {
            [Operand::Immediate(_) | Operand::Expression(_), _] => {
                encode_imm_reg(module, imm_op, RegClass::Any, operands)
            }
            [_, _] => encode_reg_reg(module, def.opcode, RegClass::Any, operands),
            _ => Err(Error::Malformed("tic4x operand count")),
        },
        Form::ImmReg => encode_imm_reg(module, def.opcode, RegClass::Any, operands),
        Form::OneImm => {
            let [imm] = operands else {
                return Err(Error::Malformed("tic4x operand count"));
            };
            Ok(def.opcode | imm16_field(operand_value(imm, "tic4x imm16")?)?)
        }
        Form::StackReg => {
            let [reg] = operands else {
                return Err(Error::Malformed("tic4x stack operand count"));
            };
            Ok(def.opcode | (checked_reg(module, reg, RegClass::Any)? << 16))
        }
        Form::Ldi => encode_ldi(module, operands),
        Form::Ldf => encode_ldf(module, operands),
        Form::Store { dir_op, class } => encode_store(module, dir_op, def.opcode, class, operands),
        Form::Lda => encode_lda(module, operands),
    }
}

fn encode_reg_reg(
    module: &AsmModule,
    opcode: u32,
    class: RegClass,
    operands: &[Operand],
) -> Result<u32> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("tic4x operand count"));
    };
    Ok(opcode | (checked_reg(module, dst, class)? << 16) | checked_reg(module, src, class)?)
}

fn encode_reg3(
    module: &AsmModule,
    opcode: u32,
    class: RegClass,
    operands: &[Operand],
) -> Result<u32> {
    let [src1, src2, dst] = operands else {
        return Err(Error::Malformed("tic4x 3-reg operand count"));
    };
    Ok(opcode
        | (checked_reg(module, dst, class)? << 16)
        | (checked_reg(module, src2, class)? << 8)
        | checked_reg(module, src1, class)?)
}

fn encode_imm_reg(
    module: &AsmModule,
    opcode: u32,
    class: RegClass,
    operands: &[Operand],
) -> Result<u32> {
    let [imm, dst] = operands else {
        return Err(Error::Malformed("tic4x imm-reg operand count"));
    };
    let field = imm16_field(operand_value(imm, "tic4x imm16")?)?;
    Ok(opcode | (checked_reg(module, dst, class)? << 16) | field)
}

fn encode_ldi(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("tic4x ldi operand count"));
    };
    let dst_reg = checked_reg(module, dst, RegClass::Any)?;
    match src {
        Operand::Register(_) => {
            Ok(0x0800_0000 | (dst_reg << 16) | checked_reg(module, src, RegClass::Any)?)
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            Ok(0x0860_0000 | (dst_reg << 16) | imm16_field(operand_value(src, "tic4x imm16")?)?)
        }
        Operand::Memory(_) | Operand::TargetSpecific { .. } => {
            let (is_direct, field) = encode_mem_operand(module, src)?;
            let op = if is_direct { 0x0820_0000 } else { 0x0840_0000 };
            Ok(op | (dst_reg << 16) | field)
        }
        _ => Err(Error::Malformed("tic4x ldi source")),
    }
}

fn encode_ldf(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("tic4x ldf operand count"));
    };
    let dst_reg = checked_reg(module, dst, RegClass::Float)?;
    match src {
        Operand::Register(_) => {
            Ok(0x0700_0000 | (dst_reg << 16) | checked_reg(module, src, RegClass::Float)?)
        }
        Operand::Immediate(_) | Operand::Expression(_) => Ok(0x0760_0000
            | (dst_reg << 16)
            | imm16_field(operand_value(src, "tic4x float imm")?)?),
        Operand::Memory(_) | Operand::TargetSpecific { .. } => {
            let (is_direct, field) = encode_mem_operand(module, src)?;
            if is_direct {
                return Err(Error::Unsupported("tic4x ldf direct"));
            }
            Ok(0x0740_0000 | (dst_reg << 16) | field)
        }
        _ => Err(Error::Malformed("tic4x ldf source")),
    }
}

fn encode_store(
    module: &AsmModule,
    dir_op: u32,
    ind_op: u32,
    class: RegClass,
    operands: &[Operand],
) -> Result<u32> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("tic4x store operand count"));
    };
    let src_reg = checked_reg(module, src, class)?;
    let (is_direct, field) = encode_mem_operand(module, dst)?;
    let op = if is_direct { dir_op } else { ind_op };
    Ok(op | (src_reg << 16) | field)
}

fn encode_lda(module: &AsmModule, operands: &[Operand]) -> Result<u32> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("tic4x lda operand count"));
    };
    let dst_reg = ar_code(module, dst)?;
    let (is_direct, field) = encode_mem_operand(module, src)?;
    let op = if is_direct { 0x1ea0_0000 } else { 0x1ec0_0000 };
    Ok(op | (dst_reg << 16) | field)
}

fn encode_mem_operand(module: &AsmModule, operand: &Operand) -> Result<(bool, u32)> {
    match operand {
        Operand::Memory(mem) => {
            if mem.index.is_some() {
                return Err(Error::Malformed("tic4x indexed memory operand"));
            }
            match (mem.base, &mem.displacement) {
                (None, Some(expr)) => {
                    Ok((true, imm16_field(expr_value(expr, "tic4x direct addr")?)?))
                }
                (Some(base), None) => {
                    let ar = ar_offset(module, &base)?;
                    Ok((false, 0xc000 | (ar << 8)))
                }
                (Some(base), Some(expr)) => {
                    let ar = ar_offset(module, &base)?;
                    let disp = disp8(expr_value(expr, "tic4x disp8")?)?;
                    Ok((false, (ar << 8) | disp))
                }
                (None, None) => Err(Error::Malformed("tic4x empty memory operand")),
            }
        }
        Operand::TargetSpecific { kind, fields } => {
            let kind_name = module.resolve(*kind)?;
            let [ar_op, second] = fields.as_slice() else {
                return Err(Error::Malformed("tic4x indirect fields"));
            };
            let ar = ar_code(module, ar_op)? - 8;
            match kind_name {
                "sub_disp" | "preinc" | "predec" | "postinc" | "postdec" => {
                    let disp = disp8(operand_value(second, "tic4x disp8")?)?;
                    let mode = match kind_name {
                        "sub_disp" => 0x0800,
                        "preinc" => 0x1000,
                        "predec" => 0x1800,
                        "postinc" => 0x2000,
                        _ => 0x2800,
                    };
                    Ok((false, mode | (ar << 8) | disp))
                }
                "preinc_ir" | "postinc_ir" => {
                    let ir = checked_reg(module, second, RegClass::Any)?;
                    let mode = match (kind_name, ir) {
                        ("preinc_ir", 0x11) => 0x5000,
                        ("preinc_ir", 0x12) => 0x9000,
                        ("postinc_ir", 0x11) => 0x6000,
                        ("postinc_ir", 0x12) => 0xa000,
                        _ => return Err(Error::Unsupported("tic4x index register")),
                    };
                    Ok((false, mode | (ar << 8)))
                }
                _ => Err(Error::Unsupported("tic4x indirect mode")),
            }
        }
        _ => Err(Error::Malformed("tic4x memory operand")),
    }
}

type DecodedWord = (u32, &'static str, Vec<Operand>);

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<DecodedWord>> {
    if word == 0x0c80_0000 {
        return Ok(Some((0x0c80_0000, "nop", Vec::new())));
    }
    let top16 = word & 0xffff_0000;
    if top16 == 0x5070_0000 || top16 == 0x1f70_0000 {
        let name = if top16 == 0x5070_0000 { "ldp" } else { "ldpk" };
        let imm = Operand::Immediate(Expr::Integer(i128::from(word & 0xffff)));
        return Ok(Some((top16, name, vec![imm])));
    }
    let top11 = word & 0xffe0_0000;
    let dst = (word >> 16) & 0x1f;
    let low16 = word & 0xffff;

    // 3-register forms (top 11 bits 0x2000_0000..=0x2800_0000).
    if let Some(def) = DEFS.iter().find(|def| match def.form {
        Form::TwoOrThree { three_op, .. } | Form::AluAny { three_op, .. } => three_op == top11,
        _ => false,
    }) {
        let class = match def.form {
            Form::TwoOrThree { class, .. } => class,
            _ => RegClass::Any,
        };
        let src1 = word & 0xff;
        let src2 = (word >> 8) & 0xff;
        if !reg_valid(src1, class) || !reg_valid(src2, class) || !reg_valid(dst, class) {
            return Ok(None);
        }
        return Ok(Some((
            def.opcode,
            def.mnemonic,
            vec![
                reg_op(module, src1)?,
                reg_op(module, src2)?,
                reg_op(module, dst)?,
            ],
        )));
    }

    // Immediate ALU / CMPI / LDIU forms.
    if let Some(def) = DEFS.iter().find(|def| match def.form {
        Form::AluAny { imm_op, .. } | Form::RegOrImm { imm_op } => imm_op == top11,
        Form::ImmReg => def.opcode == top11,
        _ => false,
    }) {
        return Ok(Some((
            def.opcode,
            def.mnemonic,
            vec![
                Operand::Immediate(Expr::Integer(i128::from(low16))),
                reg_op(module, dst)?,
            ],
        )));
    }

    decode_other_word(module, top11, dst, low16)
}

fn decode_other_word(
    module: &mut AsmModule,
    top11: u32,
    dst: u32,
    low16: u32,
) -> Result<Option<DecodedWord>> {
    // Stack ops (push/pop).
    if top11 == 0x0e20_0000 || top11 == 0x0f20_0000 {
        if low16 != 0 {
            return Ok(None);
        }
        let name = if top11 == 0x0e20_0000 { "pop" } else { "push" };
        return Ok(Some((top11, name, vec![reg_op(module, dst)?])));
    }

    // LDI / LDF / Store / LDA.
    match top11 {
        0x0800_0000 | 0x0820_0000 | 0x0840_0000 | 0x0860_0000 => {
            return decode_ldi(module, top11, dst, low16);
        }
        0x0700_0000 | 0x0740_0000 | 0x0760_0000 => {
            return decode_ldf(module, top11, dst, low16);
        }
        0x1420_0000 | 0x1440_0000 | 0x1520_0000 | 0x1540_0000 => {
            return decode_store(module, top11, dst, low16);
        }
        0x1ea0_0000 | 0x1ec0_0000 => return decode_lda(module, top11, dst, low16),
        _ => {}
    }

    // 2-register forms.
    if let Some(def) = DEFS.iter().find(|def| {
        def.opcode == top11
            && matches!(
                def.form,
                Form::RegReg(_)
                    | Form::TwoOrThree { .. }
                    | Form::AluAny { .. }
                    | Form::RegOrImm { .. }
            )
    }) {
        let class = match def.form {
            Form::RegReg(class) | Form::TwoOrThree { class, .. } => class,
            _ => RegClass::Any,
        };
        if !reg_valid(low16, class) || !reg_valid(dst, class) {
            return Ok(None);
        }
        return Ok(Some((
            def.opcode,
            def.mnemonic,
            vec![reg_op(module, low16)?, reg_op(module, dst)?],
        )));
    }

    Ok(None)
}

fn decode_ldi(
    module: &mut AsmModule,
    top11: u32,
    dst: u32,
    low16: u32,
) -> Result<Option<DecodedWord>> {
    let src = match top11 {
        0x0800_0000 => {
            if low16 >= 32 {
                return Ok(None);
            }
            reg_op(module, low16)?
        }
        0x0820_0000 => direct_mem_op(low16),
        0x0840_0000 => {
            let Some(ind) = decode_indirect(module, low16)? else {
                return Ok(None);
            };
            ind
        }
        _ => Operand::Immediate(Expr::Integer(i128::from(low16))),
    };
    Ok(Some((0x0800_0000, "ldi", vec![src, reg_op(module, dst)?])))
}

fn decode_ldf(
    module: &mut AsmModule,
    top11: u32,
    dst: u32,
    low16: u32,
) -> Result<Option<DecodedWord>> {
    if !reg_valid(dst, RegClass::Float) {
        return Ok(None);
    }
    let src = match top11 {
        0x0700_0000 => {
            if !reg_valid(low16, RegClass::Float) {
                return Ok(None);
            }
            reg_op(module, low16)?
        }
        0x0740_0000 => {
            let Some(ind) = decode_indirect(module, low16)? else {
                return Ok(None);
            };
            ind
        }
        _ => Operand::Immediate(Expr::Integer(i128::from(low16))),
    };
    Ok(Some((0x0700_0000, "ldf", vec![src, reg_op(module, dst)?])))
}

fn decode_store(
    module: &mut AsmModule,
    top11: u32,
    src: u32,
    low16: u32,
) -> Result<Option<DecodedWord>> {
    let is_float = top11 == 0x1420_0000 || top11 == 0x1440_0000;
    let class = if is_float {
        RegClass::Float
    } else {
        RegClass::Any
    };
    if !reg_valid(src, class) {
        return Ok(None);
    }
    let (opcode, name) = if is_float {
        (0x1440_0000, "stf")
    } else {
        (0x1540_0000, "sti")
    };
    let dst = if top11 == 0x1420_0000 || top11 == 0x1520_0000 {
        direct_mem_op(low16)
    } else {
        let Some(ind) = decode_indirect(module, low16)? else {
            return Ok(None);
        };
        ind
    };
    Ok(Some((opcode, name, vec![reg_op(module, src)?, dst])))
}

fn decode_lda(
    module: &mut AsmModule,
    top11: u32,
    dst: u32,
    low16: u32,
) -> Result<Option<DecodedWord>> {
    if !(8..=15).contains(&dst) {
        return Ok(None);
    }
    let src = if top11 == 0x1ea0_0000 {
        direct_mem_op(low16)
    } else {
        let Some(ind) = decode_indirect(module, low16)? else {
            return Ok(None);
        };
        ind
    };
    Ok(Some((0x1ec0_0000, "lda", vec![src, reg_op(module, dst)?])))
}

fn decode_indirect(module: &mut AsmModule, field: u32) -> Result<Option<Operand>> {
    let mode = field & 0xf800;
    let ar = ((field >> 8) & 0x07) + 8;
    let disp = field & 0xff;
    match mode {
        0xc000 if disp == 0 => {
            let mut mem = MemoryOperand::new();
            mem.base = Some(make_reg(module, ar)?);
            Ok(Some(Operand::Memory(mem)))
        }
        0x0000 => {
            let mut mem = MemoryOperand::new();
            mem.base = Some(make_reg(module, ar)?);
            mem.displacement = Some(Expr::Integer(i128::from(disp)));
            Ok(Some(Operand::Memory(mem)))
        }
        0x0800 | 0x1000 | 0x1800 | 0x2000 | 0x2800 => {
            let kind = match mode {
                0x0800 => "sub_disp",
                0x1000 => "preinc",
                0x1800 => "predec",
                0x2000 => "postinc",
                _ => "postdec",
            };
            Ok(Some(Operand::TargetSpecific {
                kind: module.intern(kind)?,
                fields: vec![
                    reg_op(module, ar)?,
                    Operand::Immediate(Expr::Integer(i128::from(disp))),
                ],
            }))
        }
        0x5000 | 0x9000 | 0x6000 | 0xa000 if disp == 0 => {
            let (kind, ir) = match mode {
                0x5000 => ("preinc_ir", 0x11_u32),
                0x9000 => ("preinc_ir", 0x12_u32),
                0x6000 => ("postinc_ir", 0x11_u32),
                _ => ("postinc_ir", 0x12_u32),
            };
            Ok(Some(Operand::TargetSpecific {
                kind: module.intern(kind)?,
                fields: vec![reg_op(module, ar)?, reg_op(module, ir)?],
            }))
        }
        _ => Ok(None),
    }
}

fn direct_mem_op(addr: u32) -> Operand {
    let mut mem = MemoryOperand::new();
    mem.displacement = Some(Expr::Integer(i128::from(addr)));
    Operand::Memory(mem)
}

const fn reg_valid(code: u32, class: RegClass) -> bool {
    match class {
        RegClass::Any => code < 32,
        RegClass::Float => code <= 7 || (code >= 0x1c && code <= 0x1f),
    }
}

fn checked_reg(module: &AsmModule, operand: &Operand, class: RegClass) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("tic4x register operand"));
    };
    let code = register_index(module, register)?;
    if reg_valid(code, class) {
        Ok(code)
    } else {
        Err(Error::Unsupported("tic4x register class"))
    }
}

fn ar_code(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let code = checked_reg(module, operand, RegClass::Any)?;
    if (8..=15).contains(&code) {
        Ok(code)
    } else {
        Err(Error::Unsupported("tic4x ar register required"))
    }
}

fn ar_offset(module: &AsmModule, register: &Register) -> Result<u32> {
    let code = register_index(module, register)?;
    if (8..=15).contains(&code) {
        Ok(code - 8)
    } else {
        Err(Error::Unsupported("tic4x ar register required"))
    }
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u32> {
    if let Some(index) = register.index {
        return u32::from(index)
            .lt(&32)
            .then_some(u32::from(index))
            .ok_or(Error::ValueOutOfRange("tic4x register"));
    }
    let name = module.resolve(register.name)?;
    REG_NAMES
        .iter()
        .position(|candidate| candidate.eq_ignore_ascii_case(name))
        .and_then(|pos| u32::try_from(pos).ok())
        .ok_or(Error::Malformed("tic4x register"))
}

fn make_reg(module: &mut AsmModule, code: u32) -> Result<Register> {
    let idx = usize::try_from(code)
        .ok()
        .ok_or(Error::ValueOutOfRange("tic4x register"))?;
    let name = *REG_NAMES
        .get(idx)
        .ok_or(Error::ValueOutOfRange("tic4x register"))?;
    let class = if reg_valid(code, RegClass::Float) {
        "float"
    } else if (8..=15).contains(&code) {
        "ar"
    } else {
        "ctrl"
    };
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern(class)?),
        index: u16::try_from(code).ok(),
    })
}

fn reg_op(module: &mut AsmModule, code: u32) -> Result<Operand> {
    Ok(Operand::Register(make_reg(module, code)?))
}

fn imm16_field(value: i128) -> Result<u32> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::ValueOutOfRange("tic4x imm16"));
    }
    Ok(u32::try_from(value & 0xffff).unwrap_or(0))
}

fn disp8(value: i128) -> Result<u32> {
    if !(-128..=255).contains(&value) {
        return Err(Error::ValueOutOfRange("tic4x disp8"));
    }
    Ok(u32::try_from(value & 0xff).unwrap_or(0))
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

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn encode_u32(module: &AsmModule, value: u32) -> [u8; 4] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn read_u32(module: &AsmModule, bytes: &[u8]) -> u32 {
    let array = [
        bytes.first().copied().unwrap_or(0),
        bytes.get(1).copied().unwrap_or(0),
        bytes.get(2).copied().unwrap_or(0),
        bytes.get(3).copied().unwrap_or(0),
    ];
    match endian(module) {
        Endianness::Little => u32::from_le_bytes(array),
        Endianness::Big => u32::from_be_bytes(array),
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
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("operation should succeed")
    }

    fn tic4x_le() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::tic4x())
    }

    fn tic4x_be() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Tic4x,
            Endianness::Big,
            PtrWidth::W32,
        ))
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
        assert_eq!(be.family(), IsaFamily::Tic4x);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Tic4x);
        assert_eq!(be.metadata().instruction_forms, INSTRUCTION_FORMS);
        assert_ne!(INSTRUCTIONS.len(), 0);
        assert_ne!(format!("{be:?}"), "");
        assert_ne!(format!("{Backend:?}"), "");
    }

    fn check_all_forms(module: &mut AsmModule) {
        let r1 = ok(super::reg_op(module, 1));
        let r2 = ok(super::reg_op(module, 2));
        let r8 = ok(super::reg_op(module, 0x1c));
        let ar0 = ok(super::make_reg(module, 8));
        let ar1 = ok(super::reg_op(module, 9));
        let dp = ok(super::reg_op(module, 0x10));
        let ir0 = ok(super::reg_op(module, 0x11));
        let ir1 = ok(super::reg_op(module, 0x12));

        let dir = super::direct_mem_op(0x0020);
        let mut plain_mem = MemoryOperand::new();
        plain_mem.base = Some(ar0);
        let plain_op = Operand::Memory(plain_mem);
        let mut disp_mem = MemoryOperand::new();
        disp_mem.base = Some(ar0);
        disp_mem.displacement = Some(Expr::Integer(5));
        let disp_op = Operand::Memory(disp_mem);

        for def in DEFS {
            let cases: Vec<Vec<Operand>> = match def.form {
                Form::Fixed => vec![vec![]],
                Form::RegReg(_) => vec![vec![r1.clone(), r8.clone()]],
                Form::TwoOrThree { .. } => vec![
                    vec![r1.clone(), r2.clone()],
                    vec![r1.clone(), r2.clone(), r8.clone()],
                ],
                Form::AluAny { .. } => vec![
                    vec![r1.clone(), r2.clone()],
                    vec![r1.clone(), r2.clone(), dp.clone()],
                    vec![imm(0x1234), r2.clone()],
                ],
                Form::RegOrImm { .. } => {
                    vec![vec![r1.clone(), r2.clone()], vec![imm(0x55), r2.clone()]]
                }
                Form::ImmReg => vec![vec![imm(0x1234), r1.clone()]],
                Form::OneImm => vec![vec![imm(0x0042)]],
                Form::StackReg => vec![vec![dp.clone()]],
                Form::Ldi => vec![
                    vec![r1.clone(), r2.clone()],
                    vec![imm(0xffff), r2.clone()],
                    vec![dir.clone(), r2.clone()],
                    vec![plain_op.clone(), r2.clone()],
                    vec![disp_op.clone(), r2.clone()],
                ],
                Form::Ldf => vec![
                    vec![r1.clone(), r8.clone()],
                    vec![imm(0x8000), r8.clone()],
                    vec![plain_op.clone(), r8.clone()],
                ],
                Form::Store { .. } => vec![
                    vec![r1.clone(), dir.clone()],
                    vec![r1.clone(), plain_op.clone()],
                ],
                Form::Lda => vec![
                    vec![dir.clone(), ar1.clone()],
                    vec![plain_op.clone(), ar1.clone()],
                ],
            };
            for operands in cases {
                let _ = round_trip(module, def.mnemonic, operands);
            }
        }

        for kind in ["sub_disp", "preinc", "predec", "postinc", "postdec"] {
            let op = Operand::TargetSpecific {
                kind: ok(module.intern(kind)),
                fields: vec![Operand::Register(ar0), imm(5)],
            };
            let _ = round_trip(module, "ldi", vec![op, r2.clone()]);
        }
        for kind in ["preinc_ir", "postinc_ir"] {
            for ir in [ir0.clone(), ir1.clone()] {
                let op = Operand::TargetSpecific {
                    kind: ok(module.intern(kind)),
                    fields: vec![Operand::Register(ar0), ir],
                };
                let _ = round_trip(module, "ldi", vec![op, r2.clone()]);
            }
        }
    }

    #[test]
    fn all_defined_forms_round_trip_in_both_endiannesses() {
        for mut module in [
            tic4x_le(),
            tic4x_be(),
            AsmModule::new(AsmTarget::new(IsaFamily::Tic4x)),
        ] {
            check_all_forms(&mut module);
        }
    }

    #[test]
    fn raw_preservation_and_fallback_decode_are_lossless() {
        let mut module = tic4x_le();
        assert!(ok(backend().decode_instruction(&mut module, &[])).is_none());

        let raw_words: &[u32] = &[
            0xff00_0000, // unknown opcode
            0x0c80_0001, // nop opcode with nonzero payload
            0x2088_0000, // addf3 with non-float dst (ar0)
            0x2080_0008, // addf3 with non-float src1 (ar0)
            0x2080_0800, // addf3 with non-float src2 (ar0)
            0x0e20_0001, // pop with nonzero low16
            0x0800_0020, // ldi reg with src >= 32
            0x0840_f000, // ldi indirect with invalid mode
            0x0708_0000, // ldf with non-float dst
            0x0700_0008, // ldf reg with non-float src
            0x0740_f000, // ldf indirect with invalid mode
            0x1448_c000, // stf with non-float src
            0x1440_f000, // stf indirect with invalid mode
            0x1ec0_c000, // lda with non-ar dst (r0)
            0x1ec8_f000, // lda indirect with invalid mode
            0x0008_0000, // absf with non-float dst
            0x0000_0008, // absf with non-float src
            0x0840_5001, // preinc_ir with nonzero disp
            0x0840_c001, // plain *arN with nonzero disp
        ];
        for &word in raw_words {
            let bytes = word.to_le_bytes();
            let (mut dec, len) = ok(backend().decode_instruction(&mut module, &bytes))
                .expect("fallback word should decode");
            assert_eq!(len, 4, "word {word:#010x}");
            assert_eq!(ok(module.resolve(dec.mnemonic)), "insn32");
            dec.encoding = None;
            assert_eq!(ok(backend().encode_instruction(&module, &dec)), bytes);
        }

        let (mut tail, len) = ok(backend().decode_instruction(&mut module, &[0xaa, 0xbb]))
            .expect("tail byte should decode");
        assert_eq!(len, 1);
        assert_eq!(ok(module.resolve(tail.mnemonic)), "insn8");
        tail.encoding = None;
        assert_eq!(ok(backend().encode_instruction(&module, &tail)), [0xaa]);

        for alias in ["insn", ".word", ".inst"] {
            assert_eq!(
                ok(try_encode(&mut module, alias, vec![imm(0x1234_5678)])),
                0x1234_5678_u32.to_le_bytes()
            );
        }
        assert_eq!(
            ok(try_encode(&mut module, ".byte", vec![imm(0x5a)])),
            [0x5a]
        );
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::Tic30));
        let nop = ok(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong, &[0x00, 0x00, 0x80, 0x0c])
                .is_err()
        );

        let mut module = tic4x_le();
        let r1 = ok(super::reg_op(&mut module, 1));
        let r2 = ok(super::reg_op(&mut module, 2));
        let ar0 = ok(super::reg_op(&mut module, 8));
        let dp = ok(super::reg_op(&mut module, 0x10));
        let dir = super::direct_mem_op(0x0010);

        assert!(try_encode(&mut module, "bogus", vec![]).is_err());
        assert!(try_encode(&mut module, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "absf", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "addc", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "addi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "cmpi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldiu", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldp", vec![]).is_err());
        assert!(try_encode(&mut module, "push", vec![]).is_err());
        assert!(try_encode(&mut module, "ldi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldi", vec![Operand::VectorLane(0), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldf", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldf", vec![dir.clone(), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldf", vec![Operand::VectorLane(0), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "sti", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "lda", vec![dir.clone()]).is_err());
        assert!(try_encode(&mut module, "lda", vec![dir, r1.clone()]).is_err());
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

        // Register class and range checks.
        assert!(try_encode(&mut module, "absf", vec![ar0, r1.clone()]).is_err());
        assert!(try_encode(&mut module, "absf", vec![imm(0), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "addi", vec![imm(70_000), r1]).is_err());
        assert!(super::encode_reg3(&module, 0x2000_0000, super::RegClass::Any, &[]).is_err());
        let _ = (r2, dp);
    }

    #[test]
    fn memory_register_and_cached_paths_are_validated() {
        let mut module = tic4x_le();
        let r1 = ok(super::reg_op(&mut module, 1));
        let r2 = ok(super::reg_op(&mut module, 2));
        let ar0 = ok(super::reg_op(&mut module, 8));
        let dp = ok(super::reg_op(&mut module, 0x10));

        // Memory validation paths.
        assert!(try_encode(&mut module, "sti", vec![r1.clone(), r2]).is_err());
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(ok(super::make_reg(&mut module, 8)));
        idx_mem.index = Some(ok(super::make_reg(&mut module, 9)));
        assert!(
            try_encode(
                &mut module,
                "ldi",
                vec![Operand::Memory(idx_mem), r1.clone()]
            )
            .is_err()
        );
        let empty_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut module,
                "ldi",
                vec![Operand::Memory(empty_mem), r1.clone()]
            )
            .is_err()
        );
        let mut non_ar_base = MemoryOperand::new();
        non_ar_base.base = Some(ok(super::make_reg(&mut module, 1)));
        assert!(
            try_encode(
                &mut module,
                "ldi",
                vec![Operand::Memory(non_ar_base), r1.clone()]
            )
            .is_err()
        );
        let mut oob_disp = MemoryOperand::new();
        oob_disp.base = Some(ok(super::make_reg(&mut module, 8)));
        oob_disp.displacement = Some(Expr::Integer(256));
        assert!(
            try_encode(
                &mut module,
                "ldi",
                vec![Operand::Memory(oob_disp), r1.clone()]
            )
            .is_err()
        );

        let bad_fields = Operand::TargetSpecific {
            kind: ok(module.intern("preinc")),
            fields: vec![ar0.clone()],
        };
        assert!(try_encode(&mut module, "ldi", vec![bad_fields, r1.clone()]).is_err());
        let bad_ir = Operand::TargetSpecific {
            kind: ok(module.intern("preinc_ir")),
            fields: vec![ar0.clone(), dp],
        };
        assert!(try_encode(&mut module, "ldi", vec![bad_ir, r1.clone()]).is_err());
        let bad_kind = Operand::TargetSpecific {
            kind: ok(module.intern("other")),
            fields: vec![ar0, imm(1)],
        };
        assert!(try_encode(&mut module, "ldi", vec![bad_kind, r1.clone()]).is_err());

        // Named & invalid registers.
        let named_r8 = Operand::Register(Register {
            name: ok(module.intern("R8")),
            class: None,
            index: None,
        });
        assert_eq!(
            ok(try_encode(&mut module, "ldi", vec![named_r8, r1.clone()])).len(),
            4
        );
        let bad_name = Operand::Register(Register {
            name: ok(module.intern("r99")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "ldi", vec![bad_name, r1.clone()]).is_err());
        let oob_idx = Operand::Register(Register {
            name: ok(module.intern("r99")),
            class: None,
            index: Some(32),
        });
        assert!(try_encode(&mut module, "ldi", vec![oob_idx, r1]).is_err());
        assert!(super::make_reg(&mut module, 32).is_err());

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
