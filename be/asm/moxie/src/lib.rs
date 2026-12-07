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

const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["insn", ".insn", ".word", ".inst"];
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of instruction forms exposed by the Moxie backend.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Anthony Green, Moxie Architecture Reference",
        license: "Author copyright; public specification; neutral facts only",
        baseline: "Page updated 2014-12-29; reviewed copy SHA-256 2cb64f51e171967c63f2e22406d9d9c5cca833c6e2bdd28c68a2400d1e0f792a; all 68 named form-1/form-2/form-3 entries",
    },
    TableProvenance {
        source: "Stratum first-party Moxie backend implementation",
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
    "opaque",
];

const FEATURES: &[&str] = &["base", "raw", "branch", "memory"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0f,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x0f],
        big: Some(&[0x0f, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x04,
        mnemonic: "ret",
        operands: &[],
        little: &[0x00, 0x04],
        big: Some(&[0x04, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x35,
        mnemonic: "brk",
        operands: &[],
        little: &[0x00, 0x35],
        big: Some(&[0x35, 0x00]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Moxie.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Moxie,
    aliases: &["moxie", "moxie-unknown-elf", "moxiebox"],
    modes: &["moxie"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Moxie assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Moxie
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
        if RAW_MNEMONICS.contains(&mnemonic) {
            return encode_raw(module, &instruction.operands);
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("moxie instruction"))?;
        encode_def(module, def, &instruction.operands)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        let Some(raw_word) = bytes.get(..2) else {
            return Ok(None);
        };
        let word = read_u16(module, raw_word)?;
        if let Some((def, operands, len)) = decode_word(module, word, bytes)? {
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(u32::from(def.opcode), mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..len).unwrap_or(raw_word).to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, len)));
        }

        let mnemonic = module.intern("insn")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw_word.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 2)))
    }
}

/// Constructs a new Moxie [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    F1Narg,
    F1A,
    F1Ab,
    F1A4,
    F1Imm32,
    F1AiB,
    F1Abi,
    F14A,
    F1AiB2,
    F1Abi2,
    F2A8V,
    F3PcRel,
}

impl Form {
    const fn len(self) -> usize {
        match self {
            Self::F1A4 | Self::F1Imm32 | Self::F14A => 6,
            Self::F1AiB2 | Self::F1Abi2 => 4,
            Self::F1Narg
            | Self::F1A
            | Self::F1Ab
            | Self::F1AiB
            | Self::F1Abi
            | Self::F2A8V
            | Self::F3PcRel => 2,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u16,
    form: Form,
}

const fn def(mnemonic: &'static str, opcode: u16, form: Form) -> Def {
    Def {
        mnemonic,
        opcode,
        form,
    }
}

const DEFS: &[Def] = &[
    def("ldi.l", 0x01, Form::F1A4),
    def("mov", 0x02, Form::F1Ab),
    def("jsra", 0x03, Form::F1Imm32),
    def("ret", 0x04, Form::F1Narg),
    def("add", 0x05, Form::F1Ab),
    def("push", 0x06, Form::F1Ab),
    def("pop", 0x07, Form::F1Ab),
    def("lda.l", 0x08, Form::F1A4),
    def("sta.l", 0x09, Form::F14A),
    def("ld.l", 0x0a, Form::F1Abi),
    def("st.l", 0x0b, Form::F1AiB),
    def("ldo.l", 0x0c, Form::F1Abi2),
    def("sto.l", 0x0d, Form::F1AiB2),
    def("cmp", 0x0e, Form::F1Ab),
    def("nop", 0x0f, Form::F1Narg),
    def("sex.b", 0x10, Form::F1Ab),
    def("sex.s", 0x11, Form::F1Ab),
    def("zex.b", 0x12, Form::F1Ab),
    def("zex.s", 0x13, Form::F1Ab),
    def("umul.x", 0x14, Form::F1Ab),
    def("mul.x", 0x15, Form::F1Ab),
    def("jsr", 0x19, Form::F1A),
    def("jmpa", 0x1a, Form::F1Imm32),
    def("ldi.b", 0x1b, Form::F1A4),
    def("ld.b", 0x1c, Form::F1Abi),
    def("lda.b", 0x1d, Form::F1A4),
    def("st.b", 0x1e, Form::F1AiB),
    def("sta.b", 0x1f, Form::F14A),
    def("ldi.s", 0x20, Form::F1A4),
    def("ld.s", 0x21, Form::F1Abi),
    def("lda.s", 0x22, Form::F1A4),
    def("st.s", 0x23, Form::F1AiB),
    def("sta.s", 0x24, Form::F14A),
    def("jmp", 0x25, Form::F1A),
    def("and", 0x26, Form::F1Ab),
    def("lshr", 0x27, Form::F1Ab),
    def("ashl", 0x28, Form::F1Ab),
    def("sub", 0x29, Form::F1Ab),
    def("neg", 0x2a, Form::F1Ab),
    def("or", 0x2b, Form::F1Ab),
    def("not", 0x2c, Form::F1Ab),
    def("ashr", 0x2d, Form::F1Ab),
    def("xor", 0x2e, Form::F1Ab),
    def("mul", 0x2f, Form::F1Ab),
    def("swi", 0x30, Form::F1Imm32),
    def("div", 0x31, Form::F1Ab),
    def("udiv", 0x32, Form::F1Ab),
    def("mod", 0x33, Form::F1Ab),
    def("umod", 0x34, Form::F1Ab),
    def("brk", 0x35, Form::F1Narg),
    def("ldo.b", 0x36, Form::F1Abi2),
    def("sto.b", 0x37, Form::F1AiB2),
    def("ldo.s", 0x38, Form::F1Abi2),
    def("sto.s", 0x39, Form::F1AiB2),
    def("inc", 0x00, Form::F2A8V),
    def("dec", 0x01, Form::F2A8V),
    def("gsr", 0x02, Form::F2A8V),
    def("ssr", 0x03, Form::F2A8V),
    def("beq", 0x00, Form::F3PcRel),
    def("bne", 0x01, Form::F3PcRel),
    def("blt", 0x02, Form::F3PcRel),
    def("bgt", 0x03, Form::F3PcRel),
    def("bltu", 0x04, Form::F3PcRel),
    def("bgtu", 0x05, Form::F3PcRel),
    def("bge", 0x06, Form::F3PcRel),
    def("ble", 0x07, Form::F3PcRel),
    def("bgeu", 0x08, Form::F3PcRel),
    def("bleu", 0x09, Form::F3PcRel),
];

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter().find(|def| def.mnemonic == mnemonic)
}

fn def_by_word(word: u16) -> Option<&'static Def> {
    let (form, opcode) = if (word & 0x8000) == 0 {
        let opcode = word >> 8;
        return DEFS.iter().find(|def| {
            def.opcode == opcode
                && matches!(
                    def.form,
                    Form::F1Narg
                        | Form::F1A
                        | Form::F1Ab
                        | Form::F1A4
                        | Form::F1Imm32
                        | Form::F1AiB
                        | Form::F1Abi
                        | Form::F14A
                        | Form::F1AiB2
                        | Form::F1Abi2
                )
        });
    } else if (word & 0x4000) == 0 {
        (Form::F2A8V, (word >> 12) & 0x03)
    } else {
        (Form::F3PcRel, (word >> 10) & 0x0f)
    };
    DEFS.iter()
        .find(|def| def.opcode == opcode && def.form == form)
}

#[expect(
    clippy::too_many_lines,
    reason = "single Moxie opcode-form table dispatch keeps encoding fields visible"
)]
fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let word = match def.form {
        Form::F1Narg => {
            expect_operand_count(operands, 0)?;
            def.opcode << 8
        }
        Form::F1A => {
            let [operand] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            (def.opcode << 8) | (u16::from(register_number(module, operand)?) << 4)
        }
        Form::F1Ab => {
            let (a, b) = two_registers(module, operands)?;
            (def.opcode << 8) | (u16::from(a) << 4) | u16::from(b)
        }
        Form::F1A4 => {
            let [reg, imm] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            let word = (def.opcode << 8) | (u16::from(register_number(module, reg)?) << 4);
            return Ok(encode_word_imm32(
                module,
                word,
                operand_u32(imm, "moxie imm32")?,
            ));
        }
        Form::F1Imm32 => {
            let [imm] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            return Ok(encode_word_imm32(
                module,
                def.opcode << 8,
                operand_u32(imm, "moxie imm32")?,
            ));
        }
        Form::F1AiB => {
            let [memory, reg] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            let a = memory_register(module, memory)?;
            let b = register_number(module, reg)?;
            (def.opcode << 8) | (u16::from(a) << 4) | u16::from(b)
        }
        Form::F1Abi => {
            let [reg, memory] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            let a = register_number(module, reg)?;
            let b = memory_register(module, memory)?;
            (def.opcode << 8) | (u16::from(a) << 4) | u16::from(b)
        }
        Form::F14A => {
            let [imm, reg] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            let word = (def.opcode << 8) | (u16::from(register_number(module, reg)?) << 4);
            return Ok(encode_word_imm32(
                module,
                word,
                operand_u32(imm, "moxie imm32")?,
            ));
        }
        Form::F1AiB2 => {
            let [memory, reg] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            let (a, displacement) = memory_displacement(module, memory)?;
            let b = register_number(module, reg)?;
            let word = (def.opcode << 8) | (u16::from(a) << 4) | u16::from(b);
            return Ok(encode_word_imm16(module, word, displacement));
        }
        Form::F1Abi2 => {
            let [reg, memory] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            let a = register_number(module, reg)?;
            let (b, displacement) = memory_displacement(module, memory)?;
            let word = (def.opcode << 8) | (u16::from(a) << 4) | u16::from(b);
            return Ok(encode_word_imm16(module, word, displacement));
        }
        Form::F2A8V => {
            let [reg, imm] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            0x8000
                | (def.opcode << 12)
                | (u16::from(register_number(module, reg)?) << 8)
                | u16::from(operand_u8(imm, "moxie imm8")?)
        }
        Form::F3PcRel => {
            let [imm] = operands else {
                return Err(Error::Malformed("moxie operand count"));
            };
            let value = operand_i16(imm, "moxie branch word offset")?;
            if !(-512..=511).contains(&value) {
                return Err(Error::ValueOutOfRange("moxie branch word offset"));
            }
            0xc000 | (def.opcode << 10) | u16::try_from(value & 0x03ff).unwrap_or(0)
        }
    };
    Ok(encode_u16(module, word).to_vec())
}

fn decode_word(
    module: &mut AsmModule,
    word: u16,
    bytes: &[u8],
) -> Result<Option<(&'static Def, Vec<Operand>, usize)>> {
    let Some(def) = def_by_word(word) else {
        return Ok(None);
    };
    let len = def.form.len();
    let Some(raw) = bytes.get(..len) else {
        return Ok(None);
    };
    let operands = match def.form {
        Form::F1Narg => Vec::new(),
        Form::F1A => vec![reg_operand(module, op_a(word))?],
        Form::F1Ab => vec![
            reg_operand(module, op_a(word))?,
            reg_operand(module, op_b(word))?,
        ],
        Form::F1A4 => vec![
            reg_operand(module, op_a(word))?,
            Operand::Immediate(Expr::Integer(i128::from(read_tail_u32(module, raw)?))),
        ],
        Form::F1Imm32 => {
            vec![Operand::Immediate(Expr::Integer(i128::from(
                read_tail_u32(module, raw)?,
            )))]
        }
        Form::F1AiB => vec![
            memory_operand(module, op_a(word), None)?,
            reg_operand(module, op_b(word))?,
        ],
        Form::F1Abi => vec![
            reg_operand(module, op_a(word))?,
            memory_operand(module, op_b(word), None)?,
        ],
        Form::F14A => vec![
            Operand::Immediate(Expr::Integer(i128::from(read_tail_u32(module, raw)?))),
            reg_operand(module, op_a(word))?,
        ],
        Form::F1AiB2 => vec![
            memory_operand(module, op_a(word), Some(read_tail_u16(module, raw)?))?,
            reg_operand(module, op_b(word))?,
        ],
        Form::F1Abi2 => vec![
            reg_operand(module, op_a(word))?,
            memory_operand(module, op_b(word), Some(read_tail_u16(module, raw)?))?,
        ],
        Form::F2A8V => vec![
            reg_operand(module, ((word >> 8) & 0x0f) as u8)?,
            Operand::Immediate(Expr::Integer(i128::from(word & 0x00ff))),
        ],
        Form::F3PcRel => {
            let raw = i16::try_from(word & 0x03ff)
                .ok()
                .ok_or(Error::ValueOutOfRange("moxie branch"))?;
            let signed = if (raw & 0x0200) != 0 {
                raw - 0x0400
            } else {
                raw
            };
            vec![Operand::Immediate(Expr::Integer(i128::from(signed)))]
        }
    };
    Ok(Some((def, operands, len)))
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Malformed("moxie raw operand count"));
    };
    let word = operand_u16(operand, "moxie raw word")?;
    Ok(encode_u16(module, word).to_vec())
}

fn encode_word_imm32(module: &AsmModule, word: u16, imm: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(6);
    bytes.extend_from_slice(&encode_u16(module, word));
    bytes.extend_from_slice(&encode_u32(module, imm));
    bytes
}

fn encode_word_imm16(module: &AsmModule, word: u16, imm: u16) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(4);
    bytes.extend_from_slice(&encode_u16(module, word));
    bytes.extend_from_slice(&encode_u16(module, imm));
    bytes
}

fn two_registers(module: &AsmModule, operands: &[Operand]) -> Result<(u8, u8)> {
    let [a, b] = operands else {
        return Err(Error::Malformed("moxie operand count"));
    };
    Ok((register_number(module, a)?, register_number(module, b)?))
}

fn expect_operand_count(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed("moxie operand count"))
    }
}

fn register_number(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("moxie register operand"));
    };
    register_index(module, register)
}

fn memory_register(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Malformed("moxie memory operand"));
    };
    if memory.index.is_some() || memory.displacement.is_some() {
        return Err(Error::Malformed("moxie indirect memory operand"));
    }
    let Some(base) = memory.base else {
        return Err(Error::Malformed("moxie memory base"));
    };
    register_index(module, &base)
}

fn memory_displacement(module: &AsmModule, operand: &Operand) -> Result<(u8, u16)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Malformed("moxie memory operand"));
    };
    if memory.index.is_some() {
        return Err(Error::Malformed("moxie indexed memory operand"));
    }
    let Some(base) = memory.base else {
        return Err(Error::Malformed("moxie memory base"));
    };
    let Some(displacement) = &memory.displacement else {
        return Err(Error::Malformed("moxie memory displacement"));
    };
    Ok((
        register_index(module, &base)?,
        expr_u16(displacement, "moxie displacement")?,
    ))
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(index) = register.index {
        return u8::try_from(index)
            .ok()
            .filter(|index| *index < 16)
            .ok_or(Error::ValueOutOfRange("moxie register"));
    }
    let name = module.resolve(register.name)?;
    register_name(name).ok_or(Error::Malformed("moxie register"))
}

fn register_name(name: &str) -> Option<u8> {
    let name = name.strip_prefix('$').unwrap_or(name);
    match name {
        "fp" => Some(0),
        "sp" => Some(1),
        _ => {
            let number = name.strip_prefix('r')?.parse::<u8>().ok()?;
            if number <= 13 { Some(number + 2) } else { None }
        }
    }
}

fn reg_operand(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(register(module, index)?))
}

fn register(module: &mut AsmModule, index: u8) -> Result<Register> {
    let name = register_text(index).ok_or(Error::ValueOutOfRange("moxie register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

fn register_text(index: u8) -> Option<&'static str> {
    match index {
        0 => Some("$fp"),
        1 => Some("$sp"),
        2 => Some("$r0"),
        3 => Some("$r1"),
        4 => Some("$r2"),
        5 => Some("$r3"),
        6 => Some("$r4"),
        7 => Some("$r5"),
        8 => Some("$r6"),
        9 => Some("$r7"),
        10 => Some("$r8"),
        11 => Some("$r9"),
        12 => Some("$r10"),
        13 => Some("$r11"),
        14 => Some("$r12"),
        15 => Some("$r13"),
        _ => None,
    }
}

fn memory_operand(module: &mut AsmModule, base: u8, displacement: Option<u16>) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(register(module, base)?);
    memory.displacement = displacement.map(|value| Expr::Integer(i128::from(value)));
    Ok(Operand::Memory(memory))
}

fn operand_u32(operand: &Operand, what: &'static str) -> Result<u32> {
    let value = operand_value(operand, what)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u16(operand: &Operand, what: &'static str) -> Result<u16> {
    let value = operand_value(operand, what)?;
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u8(operand: &Operand, what: &'static str) -> Result<u8> {
    let value = operand_value(operand, what)?;
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_i16(operand: &Operand, what: &'static str) -> Result<i16> {
    let value = operand_value(operand, what)?;
    i16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_u16(expr: &Expr, what: &'static str) -> Result<u16> {
    let value = expr_value(expr, what)?;
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

fn read_tail_u16(module: &AsmModule, bytes: &[u8]) -> Result<u16> {
    let tail = bytes
        .get(2..4)
        .ok_or(Error::Malformed("moxie imm16 tail"))?;
    read_u16(module, tail)
}

fn read_tail_u32(module: &AsmModule, bytes: &[u8]) -> Result<u32> {
    let tail = bytes
        .get(2..6)
        .ok_or(Error::Malformed("moxie imm32 tail"))?;
    let array: [u8; 4] = tail
        .try_into()
        .ok()
        .ok_or(Error::Malformed("moxie imm32 tail"))?;
    Ok(match endian(module) {
        Endianness::Little => u32::from_le_bytes(array),
        Endianness::Big => u32::from_be_bytes(array),
    })
}

fn read_u16(module: &AsmModule, bytes: &[u8]) -> Result<u16> {
    let array: [u8; 2] = bytes
        .get(..2)
        .ok_or(Error::Malformed("moxie word"))?
        .try_into()
        .ok()
        .ok_or(Error::Malformed("moxie word"))?;
    Ok(match endian(module) {
        Endianness::Little => u16::from_le_bytes(array),
        Endianness::Big => u16::from_be_bytes(array),
    })
}

fn encode_u16(module: &AsmModule, value: u16) -> [u8; 2] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn encode_u32(module: &AsmModule, value: u32) -> [u8; 4] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Big, |spec| spec.endian)
}

const fn op_a(word: u16) -> u8 {
    ((word >> 4) & 0x0f) as u8
}

const fn op_b(word: u16) -> u8 {
    (word & 0x0f) as u8
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "coverage tests unwrap values only after constructing valid fixtures"
)]
mod tests {
    use super::{Form, INSTRUCTION_FORMS, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test fixture should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::moxie())
    }

    fn encode(mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let backend = backend();
        let mut module = module();
        let mnemonic = must(module.intern(mnemonic));
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        must(backend.encode_instruction(&module, &instruction))
    }

    fn try_encode(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let mnemonic = module.intern(mnemonic)?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = operands;
        backend().encode_instruction(module, &instruction)
    }

    #[test]
    fn metadata_reports_table_coverage() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::Moxie);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().family, IsaFamily::Moxie);
    }

    #[test]
    fn core_forms_encode() {
        let mut module = module();
        let r0 = Operand::Register(must(super::register(&mut module, 2)));
        let r1 = Operand::Register(must(super::register(&mut module, 3)));
        assert_eq!(encode("nop", vec![]), [0x0f, 0x00]);
        assert_eq!(encode("ret", vec![]), [0x04, 0x00]);
        assert_eq!(encode("mov", vec![r0.clone(), r1.clone()]), [0x02, 0x23]);
        assert_eq!(
            encode(
                "ldi.l",
                vec![r0, Operand::Immediate(Expr::Integer(0x1122_3344))]
            ),
            [0x01, 0x20, 0x11, 0x22, 0x33, 0x44]
        );
        assert_eq!(
            encode("inc", vec![r1, Operand::Immediate(Expr::Integer(0x12))]),
            [0x83, 0x12]
        );
        assert_eq!(
            encode("beq", vec![Operand::Immediate(Expr::Integer(1))]),
            [0xc0, 0x01]
        );
    }

    #[test]
    fn raw_and_little_endian_forms_encode() {
        assert_eq!(
            encode("insn", vec![Operand::Immediate(Expr::Integer(0x1234))]),
            [0x12, 0x34]
        );

        let mut module = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Moxie,
            Endianness::Little,
            PtrWidth::W32,
        ));
        let mnemonic = must(module.intern("insn"));
        let mut instruction = Instruction::new(0, mnemonic);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0x1234)));
        assert_eq!(
            must(backend().encode_instruction(&module, &instruction)),
            [0x34, 0x12]
        );
    }

    #[test]
    fn decode_preserves_bytes() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Moxie));
        let bytes = [0x01, 0x20, 0x11, 0x22, 0x33, 0x44];
        let (instruction, len) =
            must(must(backend.decode_instruction(&mut module, &bytes)).ok_or(()));
        assert_eq!(len, 6);
        assert_eq!(must(module.resolve(instruction.mnemonic)), "ldi.l");
        assert_eq!(
            must(backend.encode_instruction(&module, &instruction)),
            bytes
        );
    }

    fn immediate(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn register_operand(module: &mut AsmModule, index: u8) -> Operand {
        Operand::Register(must(super::register(module, index)))
    }

    fn memory_operand(module: &mut AsmModule, index: u8, displacement: Option<u16>) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(must(super::register(module, index)));
        memory.displacement = displacement.map(|value| Expr::Integer(i128::from(value)));
        Operand::Memory(memory)
    }

    fn operands_for(module: &mut AsmModule, form: Form, high: bool) -> Vec<Operand> {
        let a = if high { 15 } else { 0 };
        let b = if high { 14 } else { 1 };
        match form {
            Form::F1Narg => vec![],
            Form::F1A => vec![register_operand(module, a)],
            Form::F1Ab => vec![register_operand(module, a), register_operand(module, b)],
            Form::F1A4 => vec![
                register_operand(module, a),
                immediate(if high { i128::from(u32::MAX) } else { 0 }),
            ],
            Form::F1Imm32 => vec![immediate(if high { i128::from(u32::MAX) } else { 0 })],
            Form::F1AiB => vec![memory_operand(module, a, None), register_operand(module, b)],
            Form::F1Abi => vec![register_operand(module, a), memory_operand(module, b, None)],
            Form::F1Abi2 => vec![
                register_operand(module, a),
                memory_operand(module, b, Some(if high { u16::MAX } else { 0 })),
            ],
            Form::F1AiB2 => vec![
                memory_operand(module, a, Some(if high { u16::MAX } else { 0 })),
                register_operand(module, b),
            ],
            Form::F14A => vec![
                immediate(if high { i128::from(u32::MAX) } else { 0 }),
                register_operand(module, a),
            ],
            Form::F2A8V => vec![
                register_operand(module, a),
                immediate(if high { i128::from(u8::MAX) } else { 0 }),
            ],
            Form::F3PcRel => vec![immediate(if high { 511 } else { -512 })],
        }
    }

    #[test]
    fn all_documented_forms_round_trip_at_field_boundaries() {
        assert_eq!(super::DEFS.len(), 68);
        let backend = backend();
        let mut module = module();

        for def in super::DEFS {
            for high in [false, true] {
                let mnemonic = must(module.intern(def.mnemonic));
                let mut instruction = Instruction::new(u32::from(def.opcode), mnemonic);
                instruction.operands = operands_for(&mut module, def.form, high);
                let bytes = must(backend.encode_instruction(&module, &instruction));
                assert_eq!(bytes.len(), def.form.len(), "{}", def.mnemonic);

                let (decoded, consumed) =
                    must(must(backend.decode_instruction(&mut module, &bytes)).ok_or(()));
                assert_eq!(consumed, bytes.len(), "{}", def.mnemonic);
                assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
                assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
            }
        }
    }

    #[test]
    fn every_first_word_is_losslessly_accounted_for() {
        let backend = backend();
        for spec in [
            TargetSpec::new(Architecture::Moxie, Endianness::Big, PtrWidth::W32),
            TargetSpec::new(Architecture::Moxie, Endianness::Little, PtrWidth::W32),
        ] {
            let mut module = AsmModule::from_target_spec(spec);
            for word in 0_u16..=u16::MAX {
                let mut bytes = Vec::from(match spec.endian {
                    Endianness::Big => word.to_be_bytes(),
                    Endianness::Little => word.to_le_bytes(),
                });
                bytes.extend_from_slice(&[0, 0, 0, 0]);
                let (decoded, consumed) =
                    must(must(backend.decode_instruction(&mut module, &bytes)).ok_or(()));
                assert!(matches!(consumed, 2 | 4 | 6));
                let encoded = must(bytes.get(..consumed).ok_or(()));
                assert_eq!(
                    must(backend.encode_instruction(&module, &decoded)),
                    encoded,
                    "word {word:#06x}"
                );
            }
        }
    }

    #[test]
    fn invalid_register_and_immediate_fields_are_rejected() {
        let mut module = module();
        let invalid_name = must(module.intern("$r14"));
        let invalid_register = Operand::Register(Register {
            name: invalid_name,
            class: Some(must(module.intern("gpr"))),
            index: Some(16),
        });
        assert!(try_encode(&mut module, "jmp", vec![invalid_register]).is_err());
        let register = register_operand(&mut module, 0);
        assert!(try_encode(&mut module, "inc", vec![register.clone(), immediate(256)]).is_err());
        assert!(try_encode(&mut module, "beq", vec![immediate(-513)]).is_err());
        assert!(try_encode(&mut module, "beq", vec![immediate(512)]).is_err());
        assert!(try_encode(&mut module, "beq", vec![immediate(32_768)]).is_err());
        assert!(try_encode(&mut module, "ldi.l", vec![register.clone(), immediate(-1)]).is_err());
        assert!(try_encode(&mut module, "insn", vec![immediate(65_536)]).is_err());

        let mut displaced = MemoryOperand::new();
        displaced.base = Some(must(super::register(&mut module, 1)));
        displaced.displacement = Some(Expr::Integer(65_536));
        assert!(
            try_encode(
                &mut module,
                "ldo.l",
                vec![register, Operand::Memory(displaced)]
            )
            .is_err()
        );
    }

    #[test]
    fn malformed_operand_shapes_and_truncated_forms_are_rejected() {
        let mut module = module();
        assert!(must(backend().decode_instruction(&mut module, &[0])).is_none());
        for def in super::DEFS {
            if def.form != Form::F1Narg {
                assert!(
                    super::encode_def(&module, def, &[]).is_err(),
                    "{}",
                    def.mnemonic
                );
            }
        }

        let ret = must(module.intern("ret"));
        let mut extra = Instruction::new(0, ret);
        extra.operands.push(immediate(0));
        assert!(backend().encode_instruction(&module, &extra).is_err());

        let raw = must(module.intern("insn"));
        assert!(
            backend()
                .encode_instruction(&module, &Instruction::new(0, raw))
                .is_err()
        );

        for def in super::DEFS.iter().filter(|def| def.form.len() > 2) {
            let mnemonic = must(module.intern(def.mnemonic));
            let mut instruction = Instruction::new(u32::from(def.opcode), mnemonic);
            instruction.operands = operands_for(&mut module, def.form, false);
            let bytes = must(backend().encode_instruction(&module, &instruction));
            let truncated = must(bytes.get(..bytes.len() - 1).ok_or(()));
            let (decoded, consumed) =
                must(must(backend().decode_instruction(&mut module, truncated)).ok_or(()));
            assert_eq!(consumed, 2);
            assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
        }

        let runtime_def = super::def(
            core::hint::black_box("coverage"),
            core::hint::black_box(7),
            core::hint::black_box(Form::F1Narg),
        );
        assert_eq!(runtime_def.mnemonic, "coverage");
    }

    #[test]
    fn register_memory_and_expression_validation_is_complete() {
        let mut module = module();
        for (name, index) in [
            ("fp", 0),
            ("$fp", 0),
            ("sp", 1),
            ("$sp", 1),
            ("r0", 2),
            ("$r13", 15),
        ] {
            assert_eq!(super::register_name(name), Some(index));
        }
        for name in ["r", "r14", "other"] {
            assert_eq!(super::register_name(name), None);
        }
        for index in 0_u8..16 {
            assert!(super::register_text(index).is_some());
        }
        assert_eq!(super::register_text(16), None);

        let named = Register {
            name: must(module.intern("$r3")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::register_index(&module, &named)), 5);
        let invalid_named = Register {
            name: must(module.intern("$r14")),
            class: None,
            index: None,
        };
        assert!(super::register_index(&module, &invalid_named).is_err());
        assert!(super::register_number(&module, &immediate(0)).is_err());

        assert!(super::memory_register(&module, &immediate(0)).is_err());
        let mut no_base = MemoryOperand::new();
        assert!(super::memory_register(&module, &Operand::Memory(no_base.clone())).is_err());
        no_base.displacement = Some(Expr::Integer(0));
        assert!(super::memory_register(&module, &Operand::Memory(no_base)).is_err());
        let mut indexed_indirect = MemoryOperand::new();
        indexed_indirect.base = Some(named);
        indexed_indirect.index = Some(named);
        assert!(super::memory_register(&module, &Operand::Memory(indexed_indirect)).is_err());

        assert!(super::memory_displacement(&module, &immediate(0)).is_err());
        let mut memory = MemoryOperand::new();
        assert!(super::memory_displacement(&module, &Operand::Memory(memory.clone())).is_err());
        memory.base = Some(named);
        assert!(super::memory_displacement(&module, &Operand::Memory(memory.clone())).is_err());
        memory.displacement = Some(Expr::Integer(0));
        memory.index = Some(named);
        assert!(super::memory_displacement(&module, &Operand::Memory(memory)).is_err());

        let symbol = must(module.intern("symbol"));
        assert!(super::operand_value(&Operand::Register(named), "test").is_err());
        assert!(super::expr_value(&Expr::Symbol(symbol), "test").is_err());
    }

    #[test]
    fn little_endian_long_immediates_round_trip() {
        let spec = TargetSpec::new(Architecture::Moxie, Endianness::Little, PtrWidth::W32);
        let mut module = AsmModule::from_target_spec(spec);
        let register = register_operand(&mut module, 2);
        let bytes = must(try_encode(
            &mut module,
            "ldi.l",
            vec![register, immediate(0x1122_3344)],
        ));
        assert_eq!(bytes, [0x20, 0x01, 0x44, 0x33, 0x22, 0x11]);
        let (decoded, consumed) =
            must(must(backend().decode_instruction(&mut module, &bytes)).ok_or(()));
        assert_eq!(consumed, 6);
        assert_eq!(must(backend().encode_instruction(&module, &decoded)), bytes);
    }
}
