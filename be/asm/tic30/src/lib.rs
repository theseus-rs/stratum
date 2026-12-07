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
const GPR_NAMES: [&str; 8] = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];
const AR_NAMES: [&str; 8] = ["ar0", "ar1", "ar2", "ar3", "ar4", "ar5", "ar6", "ar7"];

/// Total number of declared Texas Instruments `TMS320C3x` instruction forms plus raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Texas Instruments TMS320C30 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "32-bit TMS320C3x DSP instruction set encodings and raw preservation",
    },
    TableProvenance {
        source: "Stratum first-party Texas Instruments TMS320C30 backend implementation",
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
const FEATURES: &[&str] = &["base", "memory", "float", "raw"];

/// Compatibility smoke table of `TMS320C3x` zero-operand instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0600_0000,
        mnemonic: "idle",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x06],
        big: Some(&[0x06, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0c80_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00, 0x80, 0x0c],
        big: Some(&[0x0c, 0x80, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x7800_0000,
        mnemonic: "reti",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x78],
        big: Some(&[0x78, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x7880_0000,
        mnemonic: "rets",
        operands: &[],
        little: &[0x00, 0x00, 0x80, 0x78],
        big: Some(&[0x78, 0x80, 0x00, 0x00]),
    },
];

/// Backend family metadata for Texas Instruments `TMS320C30`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Tic30,
    aliases: &["tic30", "tms320c30", "c30", "tic30-unknown-coff"],
    modes: &["tic30"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Texas Instruments `TMS320C30` target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Tic30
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

/// Returns the Texas Instruments `TMS320C30` target backend instance.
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
        let def = find_def(mnemonic).ok_or(Error::Unsupported("tic30 instruction"))?;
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
    TwoReg,
    TwoRegSigned,
    TwoRegUnsigned,
    Store,
    ThreeReg,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u32,
    form: Form,
}

const DEFS: &[Def] = &[
    Def {
        mnemonic: "idle",
        opcode: 0x0600_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "idle2",
        opcode: 0x0600_0001,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "nop",
        opcode: 0x0c80_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "maxspeed",
        opcode: 0x1080_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "lopower",
        opcode: 0x1080_0001,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "sigi",
        opcode: 0x1600_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "swi",
        opcode: 0x6600_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "reti",
        opcode: 0x7800_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "rets",
        opcode: 0x7880_0000,
        form: Form::Fixed,
    },
    Def {
        mnemonic: "absf",
        opcode: 0x0000_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "absi",
        opcode: 0x0080_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "addf",
        opcode: 0x0180_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "addi",
        opcode: 0x0200_0000,
        form: Form::TwoRegSigned,
    },
    Def {
        mnemonic: "and",
        opcode: 0x0280_0000,
        form: Form::TwoRegUnsigned,
    },
    Def {
        mnemonic: "ash",
        opcode: 0x0380_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "fix",
        opcode: 0x0500_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "float",
        opcode: 0x0580_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "ldf",
        opcode: 0x0700_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "ldi",
        opcode: 0x0800_0000,
        form: Form::TwoRegSigned,
    },
    Def {
        mnemonic: "lsh",
        opcode: 0x0980_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "mpyf",
        opcode: 0x0a00_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "mpyi",
        opcode: 0x0a80_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "negf",
        opcode: 0x0b80_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "negi",
        opcode: 0x0c00_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "not",
        opcode: 0x0d80_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "or",
        opcode: 0x1000_0000,
        form: Form::TwoRegUnsigned,
    },
    Def {
        mnemonic: "stf",
        opcode: 0x1440_0000,
        form: Form::Store,
    },
    Def {
        mnemonic: "sti",
        opcode: 0x1540_0000,
        form: Form::Store,
    },
    Def {
        mnemonic: "subf",
        opcode: 0x1780_0000,
        form: Form::TwoReg,
    },
    Def {
        mnemonic: "subi",
        opcode: 0x1800_0000,
        form: Form::TwoRegSigned,
    },
    Def {
        mnemonic: "xor",
        opcode: 0x1a80_0000,
        form: Form::TwoRegUnsigned,
    },
    Def {
        mnemonic: "addf3",
        opcode: 0x2080_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "addi3",
        opcode: 0x2100_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "and3",
        opcode: 0x2180_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "mpyf3",
        opcode: 0x2480_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "mpyi3",
        opcode: 0x2500_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "or3",
        opcode: 0x2580_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "subf3",
        opcode: 0x2680_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "subi3",
        opcode: 0x2700_0000,
        form: Form::ThreeReg,
    },
    Def {
        mnemonic: "xor3",
        opcode: 0x2800_0000,
        form: Form::ThreeReg,
    },
];

fn check_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Tic30 {
        Ok(())
    } else {
        Err(Error::Unsupported("tic30 target family"))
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
            return Err(Error::Malformed("tic30 raw word operand count"));
        };
        let word = u32::try_from(operand_value(operand, "tic30 raw word")?)
            .map_err(|_| Error::ValueOutOfRange("tic30 raw word"))?;
        return Ok(Some(encode_u32(module, word).to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte") {
        let [operand] = operands else {
            return Err(Error::Malformed("tic30 raw byte operand count"));
        };
        let byte = u8::try_from(operand_value(operand, "tic30 raw byte")?)
            .map_err(|_| Error::ValueOutOfRange("tic30 raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<u32> {
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("tic30 operand count"));
            }
            Ok(def.opcode)
        }
        Form::TwoReg => encode_two_op(module, def.opcode, operands, None),
        Form::TwoRegSigned => encode_two_op(module, def.opcode, operands, Some(true)),
        Form::TwoRegUnsigned => encode_two_op(module, def.opcode, operands, Some(false)),
        Form::Store => {
            let [src, dst] = operands else {
                return Err(Error::Malformed("tic30 store operand count"));
            };
            let src_reg = gpr(module, src)?;
            let dst_ind = encode_indirect(module, dst)?;
            Ok(def.opcode | (src_reg << 16) | dst_ind)
        }
        Form::ThreeReg => {
            let [src1, src2, dst] = operands else {
                return Err(Error::Malformed("tic30 3-reg operand count"));
            };
            Ok(def.opcode
                | (gpr(module, dst)? << 16)
                | (gpr(module, src2)? << 8)
                | gpr(module, src1)?)
        }
    }
}

fn encode_two_op(
    module: &AsmModule,
    opcode: u32,
    operands: &[Operand],
    allow_imm_signed: Option<bool>,
) -> Result<u32> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("tic30 operand count"));
    };
    let dst_reg = gpr(module, dst)?;
    match src {
        Operand::Register(_) => Ok(opcode | (dst_reg << 16) | gpr(module, src)?),
        Operand::Memory(_) | Operand::TargetSpecific { .. } => {
            Ok(opcode | 0x0040_0000 | (dst_reg << 16) | encode_indirect(module, src)?)
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            let Some(signed) = allow_imm_signed else {
                return Err(Error::Unsupported("tic30 immediate source"));
            };
            let val = operand_value(src, "tic30 imm16")?;
            let max = if signed { 32_767 } else { 65_535 };
            if !(-32_768..=max).contains(&val) {
                return Err(Error::ValueOutOfRange("tic30 imm16"));
            }
            let field = u32::try_from(val & 0xffff).unwrap_or(0);
            Ok(opcode | 0x0060_0000 | (dst_reg << 16) | field)
        }
        _ => Err(Error::Malformed("tic30 source operand")),
    }
}

fn encode_indirect(module: &AsmModule, operand: &Operand) -> Result<u32> {
    match operand {
        Operand::Memory(mem) => {
            if mem.index.is_some() {
                return Err(Error::Malformed("tic30 indexed memory operand"));
            }
            let Some(base) = mem.base else {
                return Err(Error::Malformed("tic30 memory base"));
            };
            let ar = ar_index(module, &base)?;
            match &mem.displacement {
                None => Ok(0xc000 | (ar << 8)),
                Some(expr) => {
                    let disp = disp8(expr_value(expr, "tic30 displacement")?)?;
                    Ok((ar << 8) | disp)
                }
            }
        }
        Operand::TargetSpecific { kind, fields } => {
            let kind_name = module.resolve(*kind)?;
            let [reg_op, disp_op] = fields.as_slice() else {
                return Err(Error::Malformed("tic30 indirect modifier fields"));
            };
            let ar = ar_num(module, reg_op)?;
            let disp = disp8(operand_value(disp_op, "tic30 displacement")?)?;
            let mode = match kind_name {
                "sub_disp" => 0x0800,
                "preinc" => 0x1000,
                "predec" => 0x1800,
                "postinc" => 0x2000,
                "postdec" => 0x2800,
                _ => return Err(Error::Unsupported("tic30 indirect mode")),
            };
            Ok(mode | (ar << 8) | disp)
        }
        _ => Err(Error::Malformed("tic30 indirect operand")),
    }
}

fn decode_word(module: &mut AsmModule, word: u32) -> Result<Option<(&'static Def, Vec<Operand>)>> {
    if let Some(def) = DEFS
        .iter()
        .find(|def| def.form == Form::Fixed && def.opcode == word)
    {
        return Ok(Some((def, Vec::new())));
    }
    let top = word & 0xff80_0000;
    let Some(def) = DEFS
        .iter()
        .find(|def| def.form != Form::Fixed && (def.opcode & 0xff80_0000) == top)
    else {
        return Ok(None);
    };
    let g = word & 0x0060_0000;
    let dst = (word >> 16) & 0x1f;
    let low16 = word & 0xffff;
    match def.form {
        Form::Store => {
            if g != 0x0040_0000 || dst > 7 {
                return Ok(None);
            }
            let Some(ind) = decode_indirect(module, low16)? else {
                return Ok(None);
            };
            Ok(Some((def, vec![gpr_op(module, dst as u8)?, ind])))
        }
        Form::ThreeReg => {
            if g != 0 || dst > 7 {
                return Ok(None);
            }
            let src2 = (word >> 8) & 0xff;
            let src1 = word & 0xff;
            if src1 > 7 || src2 > 7 {
                return Ok(None);
            }
            Ok(Some((
                def,
                vec![
                    gpr_op(module, src1 as u8)?,
                    gpr_op(module, src2 as u8)?,
                    gpr_op(module, dst as u8)?,
                ],
            )))
        }
        Form::Fixed | Form::TwoReg | Form::TwoRegSigned | Form::TwoRegUnsigned => {
            if dst > 7 {
                return Ok(None);
            }
            let src = match g {
                0x0000_0000 => {
                    if low16 > 7 {
                        return Ok(None);
                    }
                    gpr_op(module, u8::try_from(low16).unwrap_or(0))?
                }
                0x0040_0000 => {
                    let Some(ind) = decode_indirect(module, low16)? else {
                        return Ok(None);
                    };
                    ind
                }
                0x0060_0000 => match def.form {
                    Form::TwoRegSigned => {
                        let signed = i16::from_le_bytes((low16 as u16).to_le_bytes());
                        Operand::Immediate(Expr::Integer(i128::from(signed)))
                    }
                    Form::TwoRegUnsigned => Operand::Immediate(Expr::Integer(i128::from(low16))),
                    _ => return Ok(None),
                },
                _ => return Ok(None),
            };
            Ok(Some((def, vec![src, gpr_op(module, dst as u8)?])))
        }
    }
}

fn decode_indirect(module: &mut AsmModule, field: u32) -> Result<Option<Operand>> {
    let mode = field & 0xf800;
    let ar = ((field >> 8) & 0x07) as u8;
    let disp = field & 0xff;
    match mode {
        0xc000 if disp == 0 => {
            let mut mem = MemoryOperand::new();
            mem.base = Some(make_reg(module, ar, &AR_NAMES, "ar")?);
            Ok(Some(Operand::Memory(mem)))
        }
        0x0000 => {
            let mut mem = MemoryOperand::new();
            mem.base = Some(make_reg(module, ar, &AR_NAMES, "ar")?);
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
                    Operand::Register(make_reg(module, ar, &AR_NAMES, "ar")?),
                    Operand::Immediate(Expr::Integer(i128::from(disp))),
                ],
            }))
        }
        _ => Ok(None),
    }
}

fn gpr(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("tic30 register operand"));
    };
    reg_index(module, register, "r")
}

fn ar_num(module: &AsmModule, operand: &Operand) -> Result<u32> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("tic30 ar register operand"));
    };
    ar_index(module, register)
}

fn ar_index(module: &AsmModule, register: &Register) -> Result<u32> {
    reg_index(module, register, "ar")
}

fn reg_index(module: &AsmModule, register: &Register, prefix: &str) -> Result<u32> {
    if let Some(index) = register.index {
        return u32::from(index)
            .lt(&8)
            .then_some(u32::from(index))
            .ok_or(Error::ValueOutOfRange("tic30 register"));
    }
    let name = module.resolve(register.name)?;
    let plen = prefix.len();
    let head = name.get(..plen).ok_or(Error::Malformed("tic30 register"))?;
    if !head.eq_ignore_ascii_case(prefix) {
        return Err(Error::Malformed("tic30 register"));
    }
    let rest = name.get(plen..).ok_or(Error::Malformed("tic30 register"))?;
    let num = rest
        .parse::<u32>()
        .map_err(|_| Error::Malformed("tic30 register"))?;
    if num < 8 {
        Ok(num)
    } else {
        Err(Error::ValueOutOfRange("tic30 register"))
    }
}

fn make_reg(
    module: &mut AsmModule,
    index: u8,
    names: &[&'static str; 8],
    class: &'static str,
) -> Result<Register> {
    let name = *names
        .get(usize::from(index))
        .ok_or(Error::ValueOutOfRange("tic30 register"))?;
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

fn disp8(value: i128) -> Result<u32> {
    u8::try_from(value)
        .map(u32::from)
        .map_err(|_| Error::ValueOutOfRange("tic30 displacement"))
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
    use super::{
        AR_NAMES, Backend, DEFS, Form, GPR_NAMES, INSTRUCTION_FORMS, INSTRUCTIONS, backend,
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

    fn tic30_le() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::tic30())
    }

    fn tic30_be() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Tic30,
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
        assert_eq!(be.family(), IsaFamily::Tic30);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Tic30);
        assert_eq!(be.metadata().instruction_forms, INSTRUCTION_FORMS);
        assert_ne!(INSTRUCTIONS.len(), 0);
        assert_ne!(format!("{be:?}"), "");
        assert_ne!(format!("{Backend:?}"), "");
    }

    #[test]
    fn all_defined_forms_round_trip_in_both_endiannesses() {
        for mut module in [
            tic30_le(),
            tic30_be(),
            AsmModule::new(AsmTarget::new(IsaFamily::Tic30)),
        ] {
            let r1 = ok(super::gpr_op(&mut module, 1));
            let r2 = ok(super::gpr_op(&mut module, 2));
            let r7 = ok(super::gpr_op(&mut module, 7));
            let ar0 = ok(super::make_reg(&mut module, 0, &AR_NAMES, "ar"));

            let mut plain_mem = MemoryOperand::new();
            plain_mem.base = Some(ar0);
            let plain_op = Operand::Memory(plain_mem);

            let mut disp_mem = MemoryOperand::new();
            disp_mem.base = Some(ar0);
            disp_mem.displacement = Some(Expr::Integer(12));
            let disp_op = Operand::Memory(disp_mem);

            for def in DEFS {
                match def.form {
                    Form::Fixed => {
                        let _ = round_trip(&mut module, def.mnemonic, vec![]);
                    }
                    Form::TwoReg => {
                        let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                        let _ = round_trip(
                            &mut module,
                            def.mnemonic,
                            vec![plain_op.clone(), r2.clone()],
                        );
                        let _ = round_trip(
                            &mut module,
                            def.mnemonic,
                            vec![disp_op.clone(), r2.clone()],
                        );
                    }
                    Form::TwoRegSigned => {
                        let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                        let _ = round_trip(&mut module, def.mnemonic, vec![imm(-123), r2.clone()]);
                        let _ = round_trip(
                            &mut module,
                            def.mnemonic,
                            vec![plain_op.clone(), r2.clone()],
                        );
                    }
                    Form::TwoRegUnsigned => {
                        let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                        let _ =
                            round_trip(&mut module, def.mnemonic, vec![imm(0xffff), r2.clone()]);
                    }
                    Form::Store => {
                        let _ = round_trip(
                            &mut module,
                            def.mnemonic,
                            vec![r1.clone(), plain_op.clone()],
                        );
                        let _ = round_trip(
                            &mut module,
                            def.mnemonic,
                            vec![r1.clone(), disp_op.clone()],
                        );
                    }
                    Form::ThreeReg => {
                        let _ = round_trip(
                            &mut module,
                            def.mnemonic,
                            vec![r1.clone(), r2.clone(), r7.clone()],
                        );
                    }
                }
            }

            for kind in ["sub_disp", "preinc", "predec", "postinc", "postdec"] {
                let op = Operand::TargetSpecific {
                    kind: ok(module.intern(kind)),
                    fields: vec![Operand::Register(ar0), imm(3)],
                };
                let _ = round_trip(&mut module, "ldi", vec![op, r2.clone()]);
            }
        }
    }

    #[test]
    fn raw_preservation_and_fallback_decode_are_lossless() {
        let mut module = tic30_le();
        assert!(ok(backend().decode_instruction(&mut module, &[])).is_none());

        // Unknown opcodes and invalid subfields fall back to insn32.
        let raw_words: &[u32] = &[
            0xff00_0000, // unknown top
            0x1400_0000, // store with wrong G
            0x1448_c000, // store with dst > 7
            0x1440_c001, // store with bad indirect disp on *arN
            0x20a0_0000, // three-reg with nonzero G
            0x2088_0000, // three-reg with dst > 7
            0x2080_0008, // three-reg with src1 > 7
            0x2080_0800, // three-reg with src2 > 7
            0x0008_0000, // two-reg with dst > 7
            0x0000_0008, // two-reg with src reg > 7
            0x0040_f000, // two-reg with unknown indirect mode
            0x0060_0001, // TwoReg form with G=11 (imm not allowed)
            0x0020_0001, // TwoReg with G=01 (direct unsupported)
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

        let (mut tail, len) = ok(backend().decode_instruction(&mut module, &[0x55, 0x66]))
            .expect("tail byte should decode");
        assert_eq!(len, 1);
        assert_eq!(ok(module.resolve(tail.mnemonic)), "insn8");
        tail.encoding = None;
        assert_eq!(ok(backend().encode_instruction(&module, &tail)), [0x55]);

        for alias in ["insn", ".word", ".inst"] {
            assert_eq!(
                ok(try_encode(&mut module, alias, vec![imm(0x1234_5678)])),
                0x1234_5678_u32.to_le_bytes()
            );
        }
        assert_eq!(
            ok(try_encode(&mut module, ".byte", vec![imm(0x55)])),
            [0x55]
        );
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::Tic4x));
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

        let mut module = tic30_le();
        let r1 = ok(super::gpr_op(&mut module, 1));
        let r2 = ok(super::gpr_op(&mut module, 2));
        let ar0 = Operand::Register(ok(super::make_reg(&mut module, 0, &AR_NAMES, "ar")));

        assert!(try_encode(&mut module, "bogus", vec![]).is_err());
        assert!(try_encode(&mut module, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "sti", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "addi3", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "absf", vec![imm(1), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldi", vec![imm(40_000), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "and", vec![imm(70_000), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldi", vec![Operand::VectorLane(0), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "sti", vec![r1.clone(), r2.clone()]).is_err());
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
        let _ = (r1, r2, ar0);
    }

    #[test]
    fn memory_register_and_cached_paths_are_validated() {
        let mut module = tic30_le();
        let r1 = ok(super::gpr_op(&mut module, 1));
        let ar0 = Operand::Register(ok(super::make_reg(&mut module, 0, &AR_NAMES, "ar")));

        // Indirect memory error paths.
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(ok(super::make_reg(&mut module, 0, &AR_NAMES, "ar")));
        idx_mem.index = Some(ok(super::make_reg(&mut module, 1, &AR_NAMES, "ar")));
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
        let mut oob_disp = MemoryOperand::new();
        oob_disp.base = Some(ok(super::make_reg(&mut module, 0, &AR_NAMES, "ar")));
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
        let bad_kind = Operand::TargetSpecific {
            kind: ok(module.intern("unknown")),
            fields: vec![ar0, imm(1)],
        };
        assert!(try_encode(&mut module, "ldi", vec![bad_kind, r1.clone()]).is_err());
        let non_reg_ar = Operand::TargetSpecific {
            kind: ok(module.intern("preinc")),
            fields: vec![imm(0), imm(1)],
        };
        assert!(try_encode(&mut module, "ldi", vec![non_reg_ar, r1]).is_err());
    }

    #[test]
    fn register_and_cached_paths_are_validated() {
        let mut module = tic30_le();
        let r1 = ok(super::gpr_op(&mut module, 1));

        // Named and invalid register validation.
        let named_r7 = Operand::Register(Register {
            name: ok(module.intern("R7")),
            class: None,
            index: None,
        });
        assert_eq!(
            ok(try_encode(&mut module, "ldi", vec![named_r7, r1.clone()])).len(),
            4
        );
        let short_ar = Operand::Register(Register {
            name: ok(module.intern("a")),
            class: None,
            index: None,
        });
        let short_op = Operand::TargetSpecific {
            kind: ok(module.intern("preinc")),
            fields: vec![short_ar, imm(1)],
        };
        assert!(try_encode(&mut module, "ldi", vec![short_op, r1.clone()]).is_err());
        let bad_prefix = Operand::Register(Register {
            name: ok(module.intern("x0")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "ldi", vec![bad_prefix, r1.clone()]).is_err());
        let bad_num = Operand::Register(Register {
            name: ok(module.intern("rz")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "ldi", vec![bad_num, r1.clone()]).is_err());
        let oob_name = Operand::Register(Register {
            name: ok(module.intern("r8")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "ldi", vec![oob_name, r1.clone()]).is_err());
        let oob_idx = Operand::Register(Register {
            name: ok(module.intern("r8")),
            class: None,
            index: Some(8),
        });
        assert!(try_encode(&mut module, "ldi", vec![oob_idx, r1.clone()]).is_err());
        assert!(try_encode(&mut module, "ldi", vec![r1, imm(0)]).is_err());
        assert!(super::make_reg(&mut module, 8, &GPR_NAMES, "gpr").is_err());
        assert!(super::gpr_op(&mut module, 8).is_err());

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
