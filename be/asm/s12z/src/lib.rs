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

const PAGE2_PREBYTE: u8 = 0x1b;
const RAW_FORMS: usize = 3;

/// Total number of declared Freescale/NXP S12Z instruction forms plus raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Freescale/NXP S12Z neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Big-endian variable-length S12Z instruction set encodings and raw preservation",
    },
    TableProvenance {
        source: "Stratum first-party Freescale/NXP S12Z backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];
const FEATURES: &[&str] = &["base", "memory", "stack", "raw"];

/// Compatibility smoke table of S12Z zero-operand instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x00,
        mnemonic: "bgnd",
        operands: &[],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x01,
        mnemonic: "nop",
        operands: &[],
        little: &[0x01],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x05,
        mnemonic: "rts",
        operands: &[],
        little: &[0x05],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xff,
        mnemonic: "swi",
        operands: &[],
        little: &[0xff],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x1b05,
        mnemonic: "stop",
        operands: &[],
        little: &[0x1b, 0x05],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x1b06,
        mnemonic: "wai",
        operands: &[],
        little: &[0x1b, 0x06],
        big: None,
    },
];

/// Backend family metadata for Freescale/NXP S12Z.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::S12z,
    aliases: &["s12z", "s12z-elf", "s12z-unknown-elf"],
    modes: &["s12z"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Freescale/NXP S12Z target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::S12z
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

/// Returns the Freescale/NXP S12Z target backend instance.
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
        let def = find_def(mnemonic).ok_or(Error::Unsupported("s12z instruction"))?;
        encode_def(module, def, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        check_family(module)?;
        let Some(&first) = bytes.first() else {
            return Ok(None);
        };
        if let Some((_, mnemonic, operands, len)) = decode_structured(module, first, bytes)? {
            let opcode = find_def(mnemonic).map_or(0, |def| def.opcode);
            let sym = module.intern(mnemonic)?;
            let mut instruction = Instruction::new(opcode, sym);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..len).unwrap_or_default().to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, len)));
        }
        let sym = module.intern("insn8")?;
        let mut instruction = Instruction::new(0, sym);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(first))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![first],
            canonical: false,
        });
        Ok(Some((instruction, 1)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegInfo {
    name: &'static str,
    code: u8,
    bytes: u8,
    data: bool,
}

const REGS: &[RegInfo] = &[
    RegInfo {
        name: "d2",
        code: 0,
        bytes: 2,
        data: true,
    },
    RegInfo {
        name: "d3",
        code: 1,
        bytes: 2,
        data: true,
    },
    RegInfo {
        name: "d4",
        code: 2,
        bytes: 2,
        data: true,
    },
    RegInfo {
        name: "d5",
        code: 3,
        bytes: 2,
        data: true,
    },
    RegInfo {
        name: "d0",
        code: 4,
        bytes: 1,
        data: true,
    },
    RegInfo {
        name: "d1",
        code: 5,
        bytes: 1,
        data: true,
    },
    RegInfo {
        name: "d6",
        code: 6,
        bytes: 4,
        data: true,
    },
    RegInfo {
        name: "d7",
        code: 7,
        bytes: 4,
        data: true,
    },
    RegInfo {
        name: "x",
        code: 8,
        bytes: 3,
        data: false,
    },
    RegInfo {
        name: "y",
        code: 9,
        bytes: 3,
        data: false,
    },
    RegInfo {
        name: "s",
        code: 10,
        bytes: 3,
        data: false,
    },
    RegInfo {
        name: "cch",
        code: 11,
        bytes: 1,
        data: false,
    },
];

const STACK_ENTRIES: &[(u8, u8)] = &[
    (1, 0x01),  // d3
    (0, 0x02),  // d2
    (5, 0x04),  // d1
    (4, 0x08),  // d0
    (11, 0x20), // cch
    (9, 0x41),  // y
    (8, 0x42),  // x
    (7, 0x44),  // d7
    (6, 0x48),  // d6
    (3, 0x50),  // d5
    (2, 0x60),  // d4
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed1(u8),
    Fixed2(u8, u8),
    Tfr,
    Mov { op: u8, imm_op: u8, size: u8 },
    RegInherent(u8),
    RegRotate(u8),
    Stack(u8),
    Load,
    Store,
    Lea,
    Alu { imm_op: u8, reg_op: u8, page2: bool },
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u32,
    form: Form,
}

const DEFS: &[Def] = &[
    Def {
        mnemonic: "bgnd",
        opcode: 0x00,
        form: Form::Fixed1(0x00),
    },
    Def {
        mnemonic: "nop",
        opcode: 0x01,
        form: Form::Fixed1(0x01),
    },
    Def {
        mnemonic: "rts",
        opcode: 0x05,
        form: Form::Fixed1(0x05),
    },
    Def {
        mnemonic: "swi",
        opcode: 0xff,
        form: Form::Fixed1(0xff),
    },
    Def {
        mnemonic: "stop",
        opcode: 0x1b05,
        form: Form::Fixed2(PAGE2_PREBYTE, 0x05),
    },
    Def {
        mnemonic: "wai",
        opcode: 0x1b06,
        form: Form::Fixed2(PAGE2_PREBYTE, 0x06),
    },
    Def {
        mnemonic: "tfr",
        opcode: 0x9e,
        form: Form::Tfr,
    },
    Def {
        mnemonic: "mov.b",
        opcode: 0x1c,
        form: Form::Mov {
            op: 0x1c,
            imm_op: 0x0c,
            size: 1,
        },
    },
    Def {
        mnemonic: "mov.w",
        opcode: 0x1d,
        form: Form::Mov {
            op: 0x1d,
            imm_op: 0x0d,
            size: 2,
        },
    },
    Def {
        mnemonic: "mov.l",
        opcode: 0x1f,
        form: Form::Mov {
            op: 0x1f,
            imm_op: 0x0f,
            size: 4,
        },
    },
    Def {
        mnemonic: "inc",
        opcode: 0x30,
        form: Form::RegInherent(0x30),
    },
    Def {
        mnemonic: "clr",
        opcode: 0x38,
        form: Form::RegInherent(0x38),
    },
    Def {
        mnemonic: "dec",
        opcode: 0x40,
        form: Form::RegInherent(0x40),
    },
    Def {
        mnemonic: "ror",
        opcode: 0x1024,
        form: Form::RegRotate(0x24),
    },
    Def {
        mnemonic: "rol",
        opcode: 0x1064,
        form: Form::RegRotate(0x64),
    },
    Def {
        mnemonic: "psh",
        opcode: 0x0400,
        form: Form::Stack(0x00),
    },
    Def {
        mnemonic: "pul",
        opcode: 0x0480,
        form: Form::Stack(0x80),
    },
    Def {
        mnemonic: "ld",
        opcode: 0xa0,
        form: Form::Load,
    },
    Def {
        mnemonic: "st",
        opcode: 0xc0,
        form: Form::Store,
    },
    Def {
        mnemonic: "lea",
        opcode: 0x08,
        form: Form::Lea,
    },
    Def {
        mnemonic: "add",
        opcode: 0x50,
        form: Form::Alu {
            imm_op: 0x50,
            reg_op: 0x60,
            page2: false,
        },
    },
    Def {
        mnemonic: "adc",
        opcode: 0x1b50,
        form: Form::Alu {
            imm_op: 0x50,
            reg_op: 0x60,
            page2: true,
        },
    },
    Def {
        mnemonic: "and",
        opcode: 0x58,
        form: Form::Alu {
            imm_op: 0x58,
            reg_op: 0x68,
            page2: false,
        },
    },
    Def {
        mnemonic: "sub",
        opcode: 0x70,
        form: Form::Alu {
            imm_op: 0x70,
            reg_op: 0x80,
            page2: false,
        },
    },
    Def {
        mnemonic: "sbc",
        opcode: 0x1b70,
        form: Form::Alu {
            imm_op: 0x70,
            reg_op: 0x80,
            page2: true,
        },
    },
    Def {
        mnemonic: "or",
        opcode: 0x78,
        form: Form::Alu {
            imm_op: 0x78,
            reg_op: 0x88,
            page2: false,
        },
    },
    Def {
        mnemonic: "eor",
        opcode: 0x1b78,
        form: Form::Alu {
            imm_op: 0x78,
            reg_op: 0x88,
            page2: true,
        },
    },
    Def {
        mnemonic: "cmp",
        opcode: 0xe0,
        form: Form::Alu {
            imm_op: 0xe0,
            reg_op: 0xf0,
            page2: false,
        },
    },
];

fn check_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::S12z {
        Ok(())
    } else {
        Err(Error::Unsupported("s12z target family"))
    }
}

fn find_def(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn8")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".byte")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("s12z raw byte operand count"));
        };
        let byte = u8::try_from(operand_value(operand, "s12z raw byte")?)
            .map_err(|_| Error::ValueOutOfRange("s12z raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    if mnemonic.eq_ignore_ascii_case("insn16") || mnemonic.eq_ignore_ascii_case(".short") {
        let [operand] = operands else {
            return Err(Error::Malformed("s12z raw halfword operand count"));
        };
        let half = u16::try_from(operand_value(operand, "s12z raw halfword")?)
            .map_err(|_| Error::ValueOutOfRange("s12z raw halfword"))?;
        return Ok(Some(half.to_be_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn32") || mnemonic.eq_ignore_ascii_case(".word") {
        let [operand] = operands else {
            return Err(Error::Malformed("s12z raw word operand count"));
        };
        let word = u32::try_from(operand_value(operand, "s12z raw word")?)
            .map_err(|_| Error::ValueOutOfRange("s12z raw word"))?;
        return Ok(Some(word.to_be_bytes().to_vec()));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    match def.form {
        Form::Fixed1(op) => {
            expect_count(operands, 0)?;
            Ok(vec![op])
        }
        Form::Fixed2(p0, p1) => {
            expect_count(operands, 0)?;
            Ok(vec![p0, p1])
        }
        Form::Tfr => {
            let [src, dst] = operands else {
                return Err(Error::Malformed("s12z tfr operand count"));
            };
            let r1 = transfer_reg(module, src)?;
            let r2 = transfer_reg(module, dst)?;
            Ok(vec![0x9e, (r1.code << 4) | r2.code])
        }
        Form::Mov { op, imm_op, size } => encode_mov(module, op, imm_op, size, operands),
        Form::RegInherent(op) => {
            let [reg] = operands else {
                return Err(Error::Malformed("s12z operand count"));
            };
            let info = data_reg(module, reg)?;
            Ok(vec![op | info.code])
        }
        Form::RegRotate(op) => {
            let [reg] = operands else {
                return Err(Error::Malformed("s12z operand count"));
            };
            let info = data_reg(module, reg)?;
            Ok(vec![0x10, op, 0xb8 | info.code])
        }
        Form::Stack(base) => {
            let [reg] = operands else {
                return Err(Error::Malformed("s12z stack operand count"));
            };
            let info = any_reg(module, reg)?;
            let mask = STACK_ENTRIES
                .iter()
                .find_map(|&(code, mask)| (code == info.code).then_some(mask))
                .ok_or(Error::Unsupported("s12z stack register"))?;
            Ok(vec![0x04, base | mask])
        }
        Form::Load => encode_load(module, operands),
        Form::Store => encode_store(module, operands),
        Form::Lea => encode_lea(module, operands),
        Form::Alu {
            imm_op,
            reg_op,
            page2,
        } => encode_alu(module, imm_op, reg_op, page2, operands),
    }
}

fn encode_mov(
    module: &AsmModule,
    op: u8,
    imm_op: u8,
    size: u8,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("s12z mov operand count"));
    };
    match (src, dst) {
        (Operand::Immediate(_) | Operand::Expression(_), Operand::Memory(_)) => {
            let imm = operand_value(src, "s12z mov immediate")?;
            let addr = direct_addr(dst, false)?;
            let mut out = vec![imm_op];
            out.extend_from_slice(&encode_imm_bytes(imm, size)?);
            out.extend_from_slice(&addr.to_be_bytes());
            Ok(out)
        }
        (Operand::Register(_), Operand::Register(_)) => {
            let r1 = data_reg(module, src)?;
            let r2 = data_reg(module, dst)?;
            Ok(vec![op, 0xb8 | r1.code, 0xb8 | r2.code])
        }
        (Operand::Register(_), Operand::Memory(_)) => {
            let r1 = data_reg(module, src)?;
            let addr = direct_addr(dst, true)?;
            let mut out = vec![op, 0xb8 | r1.code];
            out.extend_from_slice(&addr.to_be_bytes());
            Ok(out)
        }
        (Operand::Memory(_), Operand::Register(_)) => {
            let addr = direct_addr(src, true)?;
            let r2 = data_reg(module, dst)?;
            let mut out = vec![op];
            out.extend_from_slice(&addr.to_be_bytes());
            out.push(0xb8 | r2.code);
            Ok(out)
        }
        _ => Err(Error::Unsupported("s12z mov operand combination")),
    }
}

fn encode_load(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [dst, src] = operands else {
        return Err(Error::Malformed("s12z ld operand count"));
    };
    let dst_reg = data_reg(module, dst)?;
    match src {
        Operand::Immediate(_) | Operand::Expression(_) => {
            let mut out = vec![0x90 | dst_reg.code];
            out.extend_from_slice(&encode_imm_bytes(
                operand_value(src, "s12z ld immediate")?,
                dst_reg.bytes,
            )?);
            Ok(out)
        }
        Operand::Register(_) => {
            let src_reg = data_reg(module, src)?;
            Ok(vec![0xa0 | dst_reg.code, 0xb8 | src_reg.code])
        }
        Operand::Memory(_) => {
            let addr = direct_addr(src, true)?;
            let mut out = vec![0xa0 | dst_reg.code];
            out.extend_from_slice(&addr.to_be_bytes());
            Ok(out)
        }
        _ => Err(Error::Malformed("s12z ld source operand")),
    }
}

fn encode_store(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [src, dst] = operands else {
        return Err(Error::Malformed("s12z st operand count"));
    };
    let src_reg = data_reg(module, src)?;
    match dst {
        Operand::Register(_) => {
            let dst_reg = data_reg(module, dst)?;
            Ok(vec![0xc0 | src_reg.code, 0xb8 | dst_reg.code])
        }
        Operand::Memory(_) => {
            let addr = direct_addr(dst, true)?;
            let mut out = vec![0xc0 | src_reg.code];
            out.extend_from_slice(&addr.to_be_bytes());
            Ok(out)
        }
        _ => Err(Error::Malformed("s12z st destination operand")),
    }
}

fn encode_lea(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [dst, src] = operands else {
        return Err(Error::Malformed("s12z lea operand count"));
    };
    let reg = any_reg(module, dst)?;
    if !(8..=10).contains(&reg.code) {
        return Err(Error::Unsupported("s12z lea destination register"));
    }
    let addr = direct_addr(src, false)?;
    let mut out = vec![reg.code];
    out.extend_from_slice(&addr.to_be_bytes());
    Ok(out)
}

fn encode_alu(
    module: &AsmModule,
    imm_op: u8,
    reg_op: u8,
    page2: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [dst, src] = operands else {
        return Err(Error::Malformed("s12z alu operand count"));
    };
    let dst_reg = data_reg(module, dst)?;
    let mut out = Vec::new();
    if page2 {
        out.push(PAGE2_PREBYTE);
    }
    match src {
        Operand::Immediate(_) | Operand::Expression(_) => {
            out.push(imm_op | dst_reg.code);
            out.extend_from_slice(&encode_imm_bytes(
                operand_value(src, "s12z alu immediate")?,
                dst_reg.bytes,
            )?);
            Ok(out)
        }
        Operand::Register(_) => {
            let src_reg = data_reg(module, src)?;
            out.push(reg_op | dst_reg.code);
            out.push(0xb8 | src_reg.code);
            Ok(out)
        }
        _ => Err(Error::Malformed("s12z alu source operand")),
    }
}

type DecodedInsn = (u32, &'static str, Vec<Operand>, usize);

fn decode_structured(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    match b0 {
        0x00 => Ok(Some((0x00, "bgnd", Vec::new(), 1))),
        0x01 => Ok(Some((0x01, "nop", Vec::new(), 1))),
        0x05 => Ok(Some((0x05, "rts", Vec::new(), 1))),
        0xff => Ok(Some((0xff, "swi", Vec::new(), 1))),
        0x04 => decode_stack(module, bytes),
        0x08..=0x0a => decode_lea(module, b0, bytes),
        0x0c | 0x0d | 0x0f => Ok(decode_mov_imm(b0, bytes)),
        0x10 => decode_rotate(module, bytes),
        PAGE2_PREBYTE => decode_page2(module, bytes),
        0x1c | 0x1d | 0x1f => decode_mov(module, b0, bytes),
        0x30..=0x37 => Ok(Some((0x30, "inc", vec![reg_op(module, b0 & 0x07)?], 1))),
        0x38..=0x3f => Ok(Some((0x38, "clr", vec![reg_op(module, b0 & 0x07)?], 1))),
        0x40..=0x47 => Ok(Some((0x40, "dec", vec![reg_op(module, b0 & 0x07)?], 1))),
        0x50..=0x5f | 0x70..=0x7f | 0x90..=0x97 | 0xe0..=0xe7 => {
            decode_reg_imm(module, b0, bytes, false)
        }
        0x60..=0x6f | 0x80..=0x8f | 0xf0..=0xf7 => decode_reg_reg(module, b0, bytes, false),
        0x9e => decode_tfr(module, bytes),
        0xa0..=0xa7 => decode_ld_st(module, b0, 0xa0, "ld", bytes),
        0xc0..=0xc7 => decode_ld_st(module, b0, 0xc0, "st", bytes),
        _ => Ok(None),
    }
}

fn decode_stack(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let is_pul = (b1 & 0x80) != 0;
    let mask = b1 & 0x7f;
    let Some(&(code, _)) = STACK_ENTRIES.iter().find(|&&(_, entry)| entry == mask) else {
        return Ok(None);
    };
    let (opcode, name) = if is_pul {
        (0x0480, "pul")
    } else {
        (0x0400, "psh")
    };
    Ok(Some((opcode, name, vec![reg_op(module, code)?], 2)))
}

fn decode_lea(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(tail) = bytes.get(1..3) else {
        return Ok(None);
    };
    let addr = read_be_u16(tail);
    Ok(Some((
        0x08,
        "lea",
        vec![reg_op(module, b0)?, direct_mem_op(addr)],
        3,
    )))
}

fn decode_mov_imm(b0: u8, bytes: &[u8]) -> Option<DecodedInsn> {
    let (opcode, name, size) = match b0 {
        0x0c => (0x1c, "mov.b", 1_usize),
        0x0d => (0x1d, "mov.w", 2_usize),
        _ => (0x1f, "mov.l", 4_usize),
    };
    let imm_slice = bytes.get(1..1 + size)?;
    let addr_slice = bytes.get(1 + size..3 + size)?;
    let imm = read_be_uint(imm_slice);
    let addr = read_be_u16(addr_slice);
    Some((
        opcode,
        name,
        vec![Operand::Immediate(Expr::Integer(imm)), direct_mem_op(addr)],
        3 + size,
    ))
}

fn decode_rotate(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let (Some(&b1), Some(&b2)) = (bytes.get(1), bytes.get(2)) else {
        return Ok(None);
    };
    if !is_data_postbyte(b2) {
        return Ok(None);
    }
    let (opcode, name) = match b1 {
        0x24 => (0x1024, "ror"),
        0x64 => (0x1064, "rol"),
        _ => return Ok(None),
    };
    Ok(Some((opcode, name, vec![reg_op(module, b2 & 0x07)?], 3)))
}

fn decode_page2(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let rest = bytes.get(1..).unwrap_or_default();
    match b1 {
        0x05 => Ok(Some((0x1b05, "stop", Vec::new(), 2))),
        0x06 => Ok(Some((0x1b06, "wai", Vec::new(), 2))),
        0x50..=0x57 | 0x70..=0x7f => decode_reg_imm(module, b1, rest, true),
        0x60..=0x67 | 0x80..=0x8f => decode_reg_reg(module, b1, rest, true),
        _ => Ok(None),
    }
}

fn decode_mov(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let name = match b0 {
        0x1c => "mov.b",
        0x1d => "mov.w",
        _ => "mov.l",
    };
    if is_data_postbyte(b1) {
        let Some(&b2) = bytes.get(2) else {
            return Ok(None);
        };
        if is_data_postbyte(b2) {
            return Ok(Some((
                u32::from(b0),
                name,
                vec![reg_op(module, b1 & 0x07)?, reg_op(module, b2 & 0x07)?],
                3,
            )));
        }
        let Some(addr_slice) = bytes.get(2..4) else {
            return Ok(None);
        };
        return Ok(Some((
            u32::from(b0),
            name,
            vec![
                reg_op(module, b1 & 0x07)?,
                direct_mem_op(read_be_u16(addr_slice)),
            ],
            4,
        )));
    }
    let (Some(addr_slice), Some(&b3)) = (bytes.get(1..3), bytes.get(3)) else {
        return Ok(None);
    };
    if !is_data_postbyte(b3) {
        return Ok(None);
    }
    Ok(Some((
        u32::from(b0),
        name,
        vec![
            direct_mem_op(read_be_u16(addr_slice)),
            reg_op(module, b3 & 0x07)?,
        ],
        4,
    )))
}

fn decode_tfr(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let r1 = b1 >> 4;
    let r2 = b1 & 0x0f;
    if r1 > 10 || r2 > 10 {
        return Ok(None);
    }
    Ok(Some((
        0x9e,
        "tfr",
        vec![reg_op(module, r1)?, reg_op(module, r2)?],
        2,
    )))
}

fn decode_ld_st(
    module: &mut AsmModule,
    b0: u8,
    opcode: u32,
    name: &'static str,
    bytes: &[u8],
) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let reg = b0 & 0x07;
    if is_data_postbyte(b1) {
        return Ok(Some((
            opcode,
            name,
            vec![reg_op(module, reg)?, reg_op(module, b1 & 0x07)?],
            2,
        )));
    }
    let Some(addr_slice) = bytes.get(1..3) else {
        return Ok(None);
    };
    Ok(Some((
        opcode,
        name,
        vec![reg_op(module, reg)?, direct_mem_op(read_be_u16(addr_slice))],
        3,
    )))
}

fn decode_reg_imm(
    module: &mut AsmModule,
    op: u8,
    bytes: &[u8],
    page2: bool,
) -> Result<Option<DecodedInsn>> {
    let code = op & 0x07;
    let info = reg_by_code(code)?;
    let size = usize::from(info.bytes);
    let Some(imm_slice) = bytes.get(1..1 + size) else {
        return Ok(None);
    };
    let (opcode, name) = match (page2, op & 0xf8) {
        (false, 0x50) => (0x50, "add"),
        (true, 0x50) => (0x1b50, "adc"),
        (false, 0x58) => (0x58, "and"),
        (false, 0x70) => (0x70, "sub"),
        (true, 0x70) => (0x1b70, "sbc"),
        (false, 0x78) => (0x78, "or"),
        (true, 0x78) => (0x1b78, "eor"),
        (false, 0x90) => (0xa0, "ld"),
        _ => (0xe0, "cmp"),
    };
    let prefix_len = usize::from(page2);
    Ok(Some((
        opcode,
        name,
        vec![
            reg_op(module, code)?,
            Operand::Immediate(Expr::Integer(read_be_uint(imm_slice))),
        ],
        prefix_len + 1 + size,
    )))
}

fn decode_reg_reg(
    module: &mut AsmModule,
    op: u8,
    bytes: &[u8],
    page2: bool,
) -> Result<Option<DecodedInsn>> {
    let Some(&post) = bytes.get(1) else {
        return Ok(None);
    };
    if !is_data_postbyte(post) {
        return Ok(None);
    }
    let (opcode, name) = match (page2, op & 0xf8) {
        (false, 0x60) => (0x50, "add"),
        (true, 0x60) => (0x1b50, "adc"),
        (false, 0x68) => (0x58, "and"),
        (false, 0x80) => (0x70, "sub"),
        (true, 0x80) => (0x1b70, "sbc"),
        (false, 0x88) => (0x78, "or"),
        (true, 0x88) => (0x1b78, "eor"),
        _ => (0xe0, "cmp"),
    };
    let prefix_len = usize::from(page2);
    Ok(Some((
        opcode,
        name,
        vec![reg_op(module, op & 0x07)?, reg_op(module, post & 0x07)?],
        prefix_len + 2,
    )))
}

const fn is_data_postbyte(byte: u8) -> bool {
    (byte & 0xf8) == 0xb8
}

fn expect_count(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed("s12z operand count"))
    }
}

fn reg_by_code(code: u8) -> Result<RegInfo> {
    REGS.get(usize::from(code))
        .copied()
        .ok_or(Error::ValueOutOfRange("s12z register"))
}

fn any_reg(module: &AsmModule, operand: &Operand) -> Result<RegInfo> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("s12z register operand"));
    };
    if let Some(index) = register.index {
        let code = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("s12z register"))?;
        return reg_by_code(code);
    }
    let name = module.resolve(register.name)?;
    REGS.iter()
        .copied()
        .find(|info| info.name.eq_ignore_ascii_case(name))
        .ok_or(Error::Malformed("s12z register"))
}

fn data_reg(module: &AsmModule, operand: &Operand) -> Result<RegInfo> {
    let info = any_reg(module, operand)?;
    if info.data {
        Ok(info)
    } else {
        Err(Error::Unsupported("s12z data register required"))
    }
}

fn transfer_reg(module: &AsmModule, operand: &Operand) -> Result<RegInfo> {
    let info = any_reg(module, operand)?;
    if info.code <= 10 {
        Ok(info)
    } else {
        Err(Error::Unsupported("s12z transfer register"))
    }
}

fn reg_op(module: &mut AsmModule, code: u8) -> Result<Operand> {
    let info = reg_by_code(code)?;
    let class = if info.data { "data" } else { "addr" };
    Ok(Operand::Register(Register {
        name: module.intern(info.name)?,
        class: Some(module.intern(class)?),
        index: Some(u16::from(info.code)),
    }))
}

fn direct_mem_op(addr: u16) -> Operand {
    let mut mem = MemoryOperand::new();
    mem.displacement = Some(Expr::Integer(i128::from(addr)));
    Operand::Memory(mem)
}

fn direct_addr(operand: &Operand, avoid_reg_postbyte: bool) -> Result<u16> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Malformed("s12z direct memory operand"));
    };
    if mem.base.is_some() || mem.index.is_some() {
        return Err(Error::Unsupported("s12z indexed memory operand"));
    }
    let Some(disp) = &mem.displacement else {
        return Err(Error::Malformed("s12z direct memory address"));
    };
    let val = expr_value(disp, "s12z direct address")?;
    let addr = u16::try_from(val).map_err(|_| Error::ValueOutOfRange("s12z direct address"))?;
    if avoid_reg_postbyte && is_data_postbyte(addr.to_be_bytes()[0]) {
        return Err(Error::ValueOutOfRange("s12z direct address postbyte range"));
    }
    Ok(addr)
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

fn encode_imm_bytes(value: i128, size: u8) -> Result<Vec<u8>> {
    match size {
        1 if (-128..=255).contains(&value) => {
            let bytes = value.to_be_bytes();
            Ok(bytes.get(15..).unwrap_or_default().to_vec())
        }
        2 if (-32_768..=65_535).contains(&value) => {
            let bytes = value.to_be_bytes();
            Ok(bytes.get(14..).unwrap_or_default().to_vec())
        }
        4 if (-2_147_483_648..=4_294_967_295).contains(&value) => {
            let bytes = value.to_be_bytes();
            Ok(bytes.get(12..).unwrap_or_default().to_vec())
        }
        _ => Err(Error::ValueOutOfRange("s12z immediate")),
    }
}

fn read_be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([
        bytes.first().copied().unwrap_or(0),
        bytes.get(1).copied().unwrap_or(0),
    ])
}

fn read_be_uint(bytes: &[u8]) -> i128 {
    let mut acc = 0_i128;
    for &byte in bytes {
        acc = (acc << 8) | i128::from(byte);
    }
    acc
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

    fn s12z_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::s12z())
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
        let (mut decoded, consumed) =
            ok(be.decode_instruction(module, &bytes)).expect("encoded bytes should decode");
        assert_eq!(consumed, bytes.len(), "{mnemonic}");
        assert_eq!(ok(be.encode_instruction(module, &decoded)), bytes);
        decoded.encoding = None;
        assert_eq!(
            ok(be.encode_instruction(module, &decoded)),
            bytes,
            "cache-free round-trip failed for {mnemonic}"
        );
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
        assert_eq!(be.family(), IsaFamily::S12z);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::S12z);
        assert_eq!(be.metadata().instruction_forms, INSTRUCTION_FORMS);
        assert_ne!(INSTRUCTIONS.len(), 0);
        assert_ne!(format!("{be:?}"), "");
        assert_ne!(format!("{Backend:?}"), "");
    }

    #[test]
    fn all_defined_forms_round_trip_cache_free() {
        let mut module = s12z_module();
        let d0 = ok(super::reg_op(&mut module, 4));
        let d1 = ok(super::reg_op(&mut module, 5));
        let d2 = ok(super::reg_op(&mut module, 0));
        let d6 = ok(super::reg_op(&mut module, 6));
        let x = ok(super::reg_op(&mut module, 8));
        let addr = super::direct_mem_op(0x1234);

        for def in DEFS {
            match def.form {
                Form::Fixed1(_) | Form::Fixed2(_, _) => {
                    assert_ne!(round_trip(&mut module, def.mnemonic, vec![]), []);
                }
                Form::Tfr => {
                    assert_eq!(
                        round_trip(&mut module, "tfr", vec![d2.clone(), x.clone()]),
                        [0x9e, 0x08]
                    );
                }
                Form::Mov { size, .. } => {
                    let val = match size {
                        1 => 0x5a,
                        2 => 0x1234,
                        _ => 0x1234_5678,
                    };
                    let _ = round_trip(&mut module, def.mnemonic, vec![imm(val), addr.clone()]);
                    let _ = round_trip(&mut module, def.mnemonic, vec![d0.clone(), d1.clone()]);
                    let _ = round_trip(&mut module, def.mnemonic, vec![d0.clone(), addr.clone()]);
                    let _ = round_trip(&mut module, def.mnemonic, vec![addr.clone(), d1.clone()]);
                }
                Form::RegInherent(_) | Form::RegRotate(_) => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![d0.clone()]);
                }
                Form::Stack(_) => {
                    for code in [0_u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11] {
                        let reg = ok(super::reg_op(&mut module, code));
                        let _ = round_trip(&mut module, def.mnemonic, vec![reg]);
                    }
                }
                Form::Load => {
                    assert_eq!(
                        round_trip(&mut module, "ld", vec![d0.clone(), imm(0x42)]),
                        [0x94, 0x42]
                    );
                    assert_eq!(
                        round_trip(&mut module, "ld", vec![d2.clone(), imm(0x1234)]),
                        [0x90, 0x12, 0x34]
                    );
                    assert_eq!(
                        round_trip(&mut module, "ld", vec![d6.clone(), imm(0x1234_5678)]),
                        [0x96, 0x12, 0x34, 0x56, 0x78]
                    );
                    assert_eq!(
                        round_trip(&mut module, "ld", vec![d0.clone(), d1.clone()]),
                        [0xa4, 0xbd]
                    );
                    assert_eq!(
                        round_trip(&mut module, "ld", vec![d0.clone(), addr.clone()]),
                        [0xa4, 0x12, 0x34]
                    );
                }
                Form::Store => {
                    assert_eq!(
                        round_trip(&mut module, "st", vec![d0.clone(), d1.clone()]),
                        [0xc4, 0xbd]
                    );
                    assert_eq!(
                        round_trip(&mut module, "st", vec![d0.clone(), addr.clone()]),
                        [0xc4, 0x12, 0x34]
                    );
                }
                Form::Lea => {
                    for code in [8_u8, 9, 10] {
                        let reg = ok(super::reg_op(&mut module, code));
                        let _ = round_trip(&mut module, "lea", vec![reg, addr.clone()]);
                    }
                }
                Form::Alu { .. } => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![d0.clone(), imm(0x7f)]);
                    let _ = round_trip(&mut module, def.mnemonic, vec![d2.clone(), imm(0x1234)]);
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![d6.clone(), imm(0x1234_5678)],
                    );
                    let _ = round_trip(&mut module, def.mnemonic, vec![d0.clone(), d1.clone()]);
                }
            }
        }
    }

    #[test]
    fn raw_preservation_and_fallback_decode_are_lossless() {
        let mut module = s12z_module();
        assert!(ok(backend().decode_instruction(&mut module, &[])).is_none());
        assert_eq!(
            ok(try_encode(&mut module, "insn8", vec![imm(0xfe)])),
            [0xfe]
        );
        assert_eq!(ok(try_encode(&mut module, "insn", vec![imm(0xfe)])), [0xfe]);
        assert_eq!(
            ok(try_encode(&mut module, ".byte", vec![imm(0xfe)])),
            [0xfe]
        );
        assert_eq!(
            ok(try_encode(&mut module, ".inst", vec![imm(0xfe)])),
            [0xfe]
        );
        assert_eq!(
            ok(try_encode(&mut module, "insn16", vec![imm(0x1234)])),
            [0x12, 0x34]
        );
        assert_eq!(
            ok(try_encode(&mut module, ".short", vec![imm(0x1234)])),
            [0x12, 0x34]
        );
        assert_eq!(
            ok(try_encode(&mut module, "insn32", vec![imm(0x1234_5678)])),
            [0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(
            ok(try_encode(&mut module, ".word", vec![imm(0x1234_5678)])),
            [0x12, 0x34, 0x56, 0x78]
        );

        let fallbacks: &[&[u8]] = &[
            &[0x02],
            &[0x04],
            &[0x04, 0x00],
            &[0x08, 0x12],
            &[0x0c],
            &[0x0c, 0x01, 0x12],
            &[0x10, 0x24],
            &[0x10, 0x24, 0x00],
            &[0x10, 0x99, 0xb8],
            &[0x1b],
            &[0x1b, 0x00],
            &[0x1c],
            &[0x1c, 0xb8],
            &[0x1c, 0xb8, 0x12],
            &[0x1c, 0x12, 0x34],
            &[0x1c, 0x12, 0x34, 0x00],
            &[0x54],
            &[0x64],
            &[0x64, 0x00],
            &[0x9e],
            &[0x9e, 0xf0],
            &[0x9e, 0x0f],
            &[0xa4],
            &[0xa4, 0x12],
        ];
        for bytes in fallbacks {
            let (mut decoded, consumed) = ok(backend().decode_instruction(&mut module, bytes))
                .expect("fallback should decode");
            assert_eq!(consumed, 1, "bytes {bytes:02x?}");
            assert_eq!(ok(module.resolve(decoded.mnemonic)), "insn8");
            decoded.encoding = None;
            assert_eq!(
                ok(backend().encode_instruction(&module, &decoded)),
                bytes.get(..1).unwrap_or_default()
            );
        }
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::Rx));
        let nop = ok(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(backend().decode_instruction(&mut wrong, &[0x01]).is_err());

        let mut module = s12z_module();
        let d0 = ok(super::reg_op(&mut module, 4));
        let d2 = ok(super::reg_op(&mut module, 0));
        let d6 = ok(super::reg_op(&mut module, 6));
        let x = ok(super::reg_op(&mut module, 8));
        let s = ok(super::reg_op(&mut module, 10));
        let cch = ok(super::reg_op(&mut module, 11));
        let addr = super::direct_mem_op(0x1234);

        assert!(try_encode(&mut module, "bogus", vec![]).is_err());
        assert!(try_encode(&mut module, "nop", vec![d0.clone()]).is_err());
        assert!(try_encode(&mut module, "stop", vec![d0.clone()]).is_err());
        assert!(try_encode(&mut module, "tfr", vec![d0.clone()]).is_err());
        assert!(try_encode(&mut module, "tfr", vec![cch, d0.clone()]).is_err());
        assert!(try_encode(&mut module, "mov.b", vec![d0.clone()]).is_err());
        assert!(try_encode(&mut module, "mov.b", vec![imm(1), d0.clone()]).is_err());
        assert!(try_encode(&mut module, "inc", vec![]).is_err());
        assert!(try_encode(&mut module, "inc", vec![x.clone()]).is_err());
        assert!(try_encode(&mut module, "ror", vec![]).is_err());
        assert!(try_encode(&mut module, "psh", vec![]).is_err());
        assert!(try_encode(&mut module, "psh", vec![s]).is_err());
        assert!(try_encode(&mut module, "ld", vec![d0.clone()]).is_err());
        assert!(try_encode(&mut module, "ld", vec![d0.clone(), imm(256)]).is_err());
        assert!(try_encode(&mut module, "ld", vec![d0.clone(), Operand::VectorLane(0)]).is_err());
        assert!(try_encode(&mut module, "st", vec![d0.clone()]).is_err());
        assert!(try_encode(&mut module, "st", vec![d0.clone(), imm(1)]).is_err());
        assert!(try_encode(&mut module, "lea", vec![x]).is_err());
        assert!(try_encode(&mut module, "lea", vec![d0.clone(), addr.clone()]).is_err());
        assert!(try_encode(&mut module, "add", vec![d0.clone()]).is_err());
        assert!(try_encode(&mut module, "add", vec![d0.clone(), addr]).is_err());
        assert!(try_encode(&mut module, "add", vec![d0.clone(), imm(256)]).is_err());
        assert!(try_encode(&mut module, "add", vec![d2, imm(70_000)]).is_err());
        assert!(try_encode(&mut module, "add", vec![d6, imm(5_000_000_000)]).is_err());
        assert!(try_encode(&mut module, "insn8", vec![]).is_err());
        assert!(try_encode(&mut module, "insn8", vec![imm(256)]).is_err());
        assert!(try_encode(&mut module, "insn16", vec![]).is_err());
        assert!(try_encode(&mut module, "insn16", vec![imm(70_000)]).is_err());
        assert!(try_encode(&mut module, "insn32", vec![]).is_err());
        assert!(try_encode(&mut module, "insn32", vec![imm(-1)]).is_err());
        assert!(try_encode(&mut module, "insn8", vec![d0]).is_err());
        let sym = ok(module.intern("sym"));
        assert!(
            try_encode(
                &mut module,
                "insn8",
                vec![Operand::Expression(Expr::Symbol(sym))]
            )
            .is_err()
        );
    }

    #[test]
    fn memory_register_and_cached_paths_are_validated() {
        let mut module = s12z_module();
        let d0 = ok(super::reg_op(&mut module, 4));
        let x = ok(super::reg_op(&mut module, 8));

        // Memory validation paths.
        assert!(try_encode(&mut module, "lea", vec![x.clone(), imm(1)]).is_err());
        let mut with_base = MemoryOperand::new();
        with_base.base = Some(Register {
            name: ok(module.intern("x")),
            class: None,
            index: Some(8),
        });
        assert!(
            try_encode(
                &mut module,
                "lea",
                vec![x.clone(), Operand::Memory(with_base)]
            )
            .is_err()
        );
        let mut with_index = MemoryOperand::new();
        with_index.index = Some(Register {
            name: ok(module.intern("x")),
            class: None,
            index: Some(8),
        });
        assert!(
            try_encode(
                &mut module,
                "lea",
                vec![x.clone(), Operand::Memory(with_index)]
            )
            .is_err()
        );
        let empty_mem = MemoryOperand::new();
        assert!(
            try_encode(
                &mut module,
                "lea",
                vec![x.clone(), Operand::Memory(empty_mem)]
            )
            .is_err()
        );
        let mut oob_mem = MemoryOperand::new();
        oob_mem.displacement = Some(Expr::Integer(70_000));
        assert!(try_encode(&mut module, "lea", vec![x, Operand::Memory(oob_mem)]).is_err());
        let ambiguous_mem = super::direct_mem_op(0xb800);
        assert!(try_encode(&mut module, "ld", vec![d0, ambiguous_mem]).is_err());

        // Named register & invalid register checks.
        let named_d0 = Operand::Register(Register {
            name: ok(module.intern("D0")),
            class: None,
            index: None,
        });
        assert_eq!(ok(try_encode(&mut module, "inc", vec![named_d0])), [0x34]);
        let bad_named = Operand::Register(Register {
            name: ok(module.intern("d9")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "inc", vec![bad_named]).is_err());
        let bad_idx = Operand::Register(Register {
            name: ok(module.intern("d9")),
            class: None,
            index: Some(300),
        });
        assert!(try_encode(&mut module, "inc", vec![bad_idx]).is_err());
        assert!(try_encode(&mut module, "inc", vec![imm(0)]).is_err());
        assert!(super::reg_by_code(99).is_err());

        // Cached encoding fast-path.
        let mut cached = Instruction::new(0, ok(module.intern("nop")));
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa],
            canonical: false,
        });
        assert_eq!(ok(backend().encode_instruction(&module, &cached)), [0xaa]);
    }
}
