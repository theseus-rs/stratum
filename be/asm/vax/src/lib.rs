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

/// Number of public instruction forms, including raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (DEC VAX neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Little-endian variable-length core opcodes, operand specifiers, and branch displacements",
    },
    TableProvenance {
        source: "Stratum first-party DEC VAX backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];

const FEATURES: &[&str] = &["base", "raw", "branch", "memory"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x01,
        mnemonic: "nop",
        operands: &[],
        little: &[0x01],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x04,
        mnemonic: "ret",
        operands: &[],
        little: &[0x04],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x05,
        mnemonic: "rsb",
        operands: &[],
        little: &[0x05],
        big: None,
    },
];

/// Backend family metadata.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Vax,
    aliases: &["vax", "vax-unknown-elf", "vax-dec-netbsdelf"],
    modes: &["vax"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// DEC VAX target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Vax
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

/// Returns the target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        check_target(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?;
        if let Some(raw) = encode_raw(mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("vax instruction"))?;
        encode_def(module, def, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        check_target(module)?;
        let Some((&opcode, rest)) = bytes.split_first() else {
            return Ok(None);
        };

        if let Some((def, operands, consumed)) = decode_structured(module, opcode, rest)? {
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(u32::from(def.opcode), mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..consumed).map_or_default(<[u8]>::to_vec),
                canonical: true,
            });
            return Ok(Some((instruction, consumed)));
        }

        let mnemonic = module.intern("insn8")?;
        let mut instruction = Instruction::new(u32::from(opcode), mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(opcode))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![opcode],
            canonical: false,
        });
        Ok(Some((instruction, 1)))
    }
}

fn check_target(module: &AsmModule) -> Result<()> {
    let target = module.target();
    if target.family != IsaFamily::Vax {
        return Err(Error::Unsupported("non-vax target"));
    }
    if target
        .spec
        .is_some_and(|spec| spec.endian != Endianness::Little)
    {
        return Err(Error::Unsupported("big-endian vax target"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    Byte,
    Word,
    Long,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed,
    BranchByte,
    BranchWord,
    UnaryWrite,
    UnaryRead(Width),
    BinaryReadWrite(Width),
    BinaryReadRead(Width),
    TernaryReadReadWrite(Width, Width),
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u8,
    form: Form,
}

macro_rules! vax_def {
    ($mnemonic:expr, $opcode:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            opcode: $opcode,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    vax_def!("halt", 0x00, Form::Fixed),
    vax_def!("nop", 0x01, Form::Fixed),
    vax_def!("rei", 0x02, Form::Fixed),
    vax_def!("bpt", 0x03, Form::Fixed),
    vax_def!("ret", 0x04, Form::Fixed),
    vax_def!("rsb", 0x05, Form::Fixed),
    vax_def!("bsbb", 0x10, Form::BranchByte),
    vax_def!("brb", 0x11, Form::BranchByte),
    vax_def!("bneq", 0x12, Form::BranchByte),
    vax_def!("beql", 0x13, Form::BranchByte),
    vax_def!("bgtr", 0x14, Form::BranchByte),
    vax_def!("bleq", 0x15, Form::BranchByte),
    vax_def!("bgeq", 0x18, Form::BranchByte),
    vax_def!("blss", 0x19, Form::BranchByte),
    vax_def!("bgtru", 0x1a, Form::BranchByte),
    vax_def!("blequ", 0x1b, Form::BranchByte),
    vax_def!("bvc", 0x1c, Form::BranchByte),
    vax_def!("bvs", 0x1d, Form::BranchByte),
    vax_def!("bgequ", 0x1e, Form::BranchByte),
    vax_def!("blssu", 0x1f, Form::BranchByte),
    vax_def!("bsbw", 0x30, Form::BranchWord),
    vax_def!("brw", 0x31, Form::BranchWord),
    vax_def!("movzwl", 0x3c, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "ashl",
        0x78,
        Form::TernaryReadReadWrite(Width::Byte, Width::Long)
    ),
    vax_def!("addb2", 0x80, Form::BinaryReadWrite(Width::Byte)),
    vax_def!(
        "addb3",
        0x81,
        Form::TernaryReadReadWrite(Width::Byte, Width::Byte)
    ),
    vax_def!("subb2", 0x82, Form::BinaryReadWrite(Width::Byte)),
    vax_def!(
        "subb3",
        0x83,
        Form::TernaryReadReadWrite(Width::Byte, Width::Byte)
    ),
    vax_def!("mulb2", 0x84, Form::BinaryReadWrite(Width::Byte)),
    vax_def!(
        "mulb3",
        0x85,
        Form::TernaryReadReadWrite(Width::Byte, Width::Byte)
    ),
    vax_def!("divb2", 0x86, Form::BinaryReadWrite(Width::Byte)),
    vax_def!(
        "divb3",
        0x87,
        Form::TernaryReadReadWrite(Width::Byte, Width::Byte)
    ),
    vax_def!("bisb2", 0x88, Form::BinaryReadWrite(Width::Byte)),
    vax_def!(
        "bisb3",
        0x89,
        Form::TernaryReadReadWrite(Width::Byte, Width::Byte)
    ),
    vax_def!("bicb2", 0x8a, Form::BinaryReadWrite(Width::Byte)),
    vax_def!(
        "bicb3",
        0x8b,
        Form::TernaryReadReadWrite(Width::Byte, Width::Byte)
    ),
    vax_def!("xorb2", 0x8c, Form::BinaryReadWrite(Width::Byte)),
    vax_def!(
        "xorb3",
        0x8d,
        Form::TernaryReadReadWrite(Width::Byte, Width::Byte)
    ),
    vax_def!("mnegb", 0x8e, Form::BinaryReadWrite(Width::Byte)),
    vax_def!("movb", 0x90, Form::BinaryReadWrite(Width::Byte)),
    vax_def!("cmpb", 0x91, Form::BinaryReadRead(Width::Byte)),
    vax_def!("mcomb", 0x92, Form::BinaryReadWrite(Width::Byte)),
    vax_def!("bitb", 0x93, Form::BinaryReadRead(Width::Byte)),
    vax_def!("clrb", 0x94, Form::UnaryWrite),
    vax_def!("tstb", 0x95, Form::UnaryRead(Width::Byte)),
    vax_def!("incb", 0x96, Form::UnaryWrite),
    vax_def!("decb", 0x97, Form::UnaryWrite),
    vax_def!("movzbl", 0x9a, Form::BinaryReadWrite(Width::Byte)),
    vax_def!("addw2", 0xa0, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "addw3",
        0xa1,
        Form::TernaryReadReadWrite(Width::Word, Width::Word)
    ),
    vax_def!("subw2", 0xa2, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "subw3",
        0xa3,
        Form::TernaryReadReadWrite(Width::Word, Width::Word)
    ),
    vax_def!("mulw2", 0xa4, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "mulw3",
        0xa5,
        Form::TernaryReadReadWrite(Width::Word, Width::Word)
    ),
    vax_def!("divw2", 0xa6, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "divw3",
        0xa7,
        Form::TernaryReadReadWrite(Width::Word, Width::Word)
    ),
    vax_def!("bisw2", 0xa8, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "bisw3",
        0xa9,
        Form::TernaryReadReadWrite(Width::Word, Width::Word)
    ),
    vax_def!("bicw2", 0xaa, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "bicw3",
        0xab,
        Form::TernaryReadReadWrite(Width::Word, Width::Word)
    ),
    vax_def!("xorw2", 0xac, Form::BinaryReadWrite(Width::Word)),
    vax_def!(
        "xorw3",
        0xad,
        Form::TernaryReadReadWrite(Width::Word, Width::Word)
    ),
    vax_def!("mnegw", 0xae, Form::BinaryReadWrite(Width::Word)),
    vax_def!("movw", 0xb0, Form::BinaryReadWrite(Width::Word)),
    vax_def!("cmpw", 0xb1, Form::BinaryReadRead(Width::Word)),
    vax_def!("mcomw", 0xb2, Form::BinaryReadWrite(Width::Word)),
    vax_def!("bitw", 0xb3, Form::BinaryReadRead(Width::Word)),
    vax_def!("clrw", 0xb4, Form::UnaryWrite),
    vax_def!("tstw", 0xb5, Form::UnaryRead(Width::Word)),
    vax_def!("incw", 0xb6, Form::UnaryWrite),
    vax_def!("decw", 0xb7, Form::UnaryWrite),
    vax_def!("addl2", 0xc0, Form::BinaryReadWrite(Width::Long)),
    vax_def!(
        "addl3",
        0xc1,
        Form::TernaryReadReadWrite(Width::Long, Width::Long)
    ),
    vax_def!("subl2", 0xc2, Form::BinaryReadWrite(Width::Long)),
    vax_def!(
        "subl3",
        0xc3,
        Form::TernaryReadReadWrite(Width::Long, Width::Long)
    ),
    vax_def!("mull2", 0xc4, Form::BinaryReadWrite(Width::Long)),
    vax_def!(
        "mull3",
        0xc5,
        Form::TernaryReadReadWrite(Width::Long, Width::Long)
    ),
    vax_def!("divl2", 0xc6, Form::BinaryReadWrite(Width::Long)),
    vax_def!(
        "divl3",
        0xc7,
        Form::TernaryReadReadWrite(Width::Long, Width::Long)
    ),
    vax_def!("bisl2", 0xc8, Form::BinaryReadWrite(Width::Long)),
    vax_def!(
        "bisl3",
        0xc9,
        Form::TernaryReadReadWrite(Width::Long, Width::Long)
    ),
    vax_def!("bicl2", 0xca, Form::BinaryReadWrite(Width::Long)),
    vax_def!(
        "bicl3",
        0xcb,
        Form::TernaryReadReadWrite(Width::Long, Width::Long)
    ),
    vax_def!("xorl2", 0xcc, Form::BinaryReadWrite(Width::Long)),
    vax_def!(
        "xorl3",
        0xcd,
        Form::TernaryReadReadWrite(Width::Long, Width::Long)
    ),
    vax_def!("mnegl", 0xce, Form::BinaryReadWrite(Width::Long)),
    vax_def!("movl", 0xd0, Form::BinaryReadWrite(Width::Long)),
    vax_def!("cmpl", 0xd1, Form::BinaryReadRead(Width::Long)),
    vax_def!("mcoml", 0xd2, Form::BinaryReadWrite(Width::Long)),
    vax_def!("bitl", 0xd3, Form::BinaryReadRead(Width::Long)),
    vax_def!("clrl", 0xd4, Form::UnaryWrite),
    vax_def!("tstl", 0xd5, Form::UnaryRead(Width::Long)),
    vax_def!("incl", 0xd6, Form::UnaryWrite),
    vax_def!("decl", 0xd7, Form::UnaryWrite),
    vax_def!("pushl", 0xdd, Form::UnaryRead(Width::Long)),
];

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn def_by_opcode(opcode: u8) -> Option<&'static Def> {
    DEFS.iter().find(|def| def.opcode == opcode)
}

fn encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn8")
        || mnemonic.eq_ignore_ascii_case(".byte")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".insn")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("vax raw byte operand count"));
        };
        let value = operand_value(operand, "vax raw byte")?;
        let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("vax raw byte"))?;
        return Ok(Some(vec![byte]));
    }
    if mnemonic.eq_ignore_ascii_case("insn16")
        || mnemonic.eq_ignore_ascii_case(".short")
        || mnemonic.eq_ignore_ascii_case(".word")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("vax raw word operand count"));
        };
        let value = operand_value(operand, "vax raw word")?;
        let word = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("vax raw word"))?;
        return Ok(Some(word.to_le_bytes().to_vec()));
    }
    if mnemonic.eq_ignore_ascii_case("insn32") || mnemonic.eq_ignore_ascii_case(".inst") {
        let [operand] = operands else {
            return Err(Error::Malformed("vax raw long operand count"));
        };
        let value = operand_value(operand, "vax raw long")?;
        let long = u32::try_from(value).map_err(|_| Error::ValueOutOfRange("vax raw long"))?;
        return Ok(Some(long.to_le_bytes().to_vec()));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let mut bytes = vec![def.opcode];
    match def.form {
        Form::Fixed => {
            if !operands.is_empty() {
                return Err(Error::Malformed("vax fixed operand count"));
            }
        }
        Form::BranchByte => {
            let [target] = operands else {
                return Err(Error::Malformed("vax branch operand count"));
            };
            let value = operand_value(target, "vax branch byte displacement")?;
            let disp = i8::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("vax branch byte displacement"))?;
            bytes.extend_from_slice(&disp.to_le_bytes());
        }
        Form::BranchWord => {
            let [target] = operands else {
                return Err(Error::Malformed("vax branch operand count"));
            };
            let value = operand_value(target, "vax branch word displacement")?;
            let disp = i16::try_from(value)
                .map_err(|_| Error::ValueOutOfRange("vax branch word displacement"))?;
            bytes.extend_from_slice(&disp.to_le_bytes());
        }
        Form::UnaryWrite => {
            let [dst] = operands else {
                return Err(Error::Malformed("vax unary operand count"));
            };
            emit_write_operand(module, &mut bytes, dst)?;
        }
        Form::UnaryRead(width) => {
            let [src] = operands else {
                return Err(Error::Malformed("vax unary operand count"));
            };
            emit_read_operand(module, &mut bytes, src, width)?;
        }
        Form::BinaryReadWrite(width) => {
            let [src, dst] = operands else {
                return Err(Error::Malformed("vax binary operand count"));
            };
            emit_read_operand(module, &mut bytes, src, width)?;
            emit_write_operand(module, &mut bytes, dst)?;
        }
        Form::BinaryReadRead(width) => {
            let [src1, src2] = operands else {
                return Err(Error::Malformed("vax binary operand count"));
            };
            emit_read_operand(module, &mut bytes, src1, width)?;
            emit_read_operand(module, &mut bytes, src2, width)?;
        }
        Form::TernaryReadReadWrite(w1, w2) => {
            let [src1, src2, dst] = operands else {
                return Err(Error::Malformed("vax ternary operand count"));
            };
            emit_read_operand(module, &mut bytes, src1, w1)?;
            emit_read_operand(module, &mut bytes, src2, w2)?;
            emit_write_operand(module, &mut bytes, dst)?;
        }
    }
    Ok(bytes)
}

fn decode_structured(
    module: &mut AsmModule,
    opcode: u8,
    rest: &[u8],
) -> Result<Option<(&'static Def, Vec<Operand>, usize)>> {
    let Some(def) = def_by_opcode(opcode) else {
        return Ok(None);
    };
    let mut offset = 0;
    let operands = match def.form {
        Form::Fixed => Vec::new(),
        Form::BranchByte => {
            let Some(&disp) = rest.first() else {
                return Ok(None);
            };
            offset = 1;
            vec![Operand::Immediate(Expr::Integer(i128::from(
                i8::from_le_bytes([disp]),
            )))]
        }
        Form::BranchWord => {
            let [b0, b1, ..] = rest else {
                return Ok(None);
            };
            offset = 2;
            vec![Operand::Immediate(Expr::Integer(i128::from(
                i16::from_le_bytes([*b0, *b1]),
            )))]
        }
        Form::UnaryWrite => {
            let Some((dst, len)) = decode_operand(module, rest, None)? else {
                return Ok(None);
            };
            offset = len;
            vec![dst]
        }
        Form::UnaryRead(width) => {
            let Some((src, len)) = decode_operand(module, rest, Some(width))? else {
                return Ok(None);
            };
            offset = len;
            vec![src]
        }
        Form::BinaryReadWrite(width) => {
            let Some((src, len1)) = decode_operand(module, rest, Some(width))? else {
                return Ok(None);
            };
            let tail = rest.get(len1..).unwrap_or_default();
            let Some((dst, len2)) = decode_operand(module, tail, None)? else {
                return Ok(None);
            };
            offset = len1 + len2;
            vec![src, dst]
        }
        Form::BinaryReadRead(width) => {
            let Some((src1, len1)) = decode_operand(module, rest, Some(width))? else {
                return Ok(None);
            };
            let tail = rest.get(len1..).unwrap_or_default();
            let Some((src2, len2)) = decode_operand(module, tail, Some(width))? else {
                return Ok(None);
            };
            offset = len1 + len2;
            vec![src1, src2]
        }
        Form::TernaryReadReadWrite(w1, w2) => {
            let Some((src1, len1)) = decode_operand(module, rest, Some(w1))? else {
                return Ok(None);
            };
            let tail1 = rest.get(len1..).unwrap_or_default();
            let Some((src2, len2)) = decode_operand(module, tail1, Some(w2))? else {
                return Ok(None);
            };
            let tail2 = tail1.get(len2..).unwrap_or_default();
            let Some((dst, len3)) = decode_operand(module, tail2, None)? else {
                return Ok(None);
            };
            offset = len1 + len2 + len3;
            vec![src1, src2, dst]
        }
    };
    Ok(Some((def, operands, 1 + offset)))
}

fn emit_read_operand(
    module: &AsmModule,
    bytes: &mut Vec<u8>,
    operand: &Operand,
    width: Width,
) -> Result<()> {
    match operand {
        Operand::Register(reg) => {
            bytes.push(0x50 | register_index(module, reg)?);
            Ok(())
        }
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            emit_immediate(bytes, expr_value(expr, "vax immediate")?, width)
        }
        Operand::Memory(memory) => emit_memory(module, bytes, memory),
        _ => Err(Error::Unsupported("vax operand kind")),
    }
}

fn emit_write_operand(module: &AsmModule, bytes: &mut Vec<u8>, operand: &Operand) -> Result<()> {
    match operand {
        Operand::Register(reg) => {
            bytes.push(0x50 | register_index(module, reg)?);
            Ok(())
        }
        Operand::Memory(memory) => emit_memory(module, bytes, memory),
        _ => Err(Error::Unsupported("vax write operand")),
    }
}

fn emit_immediate(bytes: &mut Vec<u8>, value: i128, width: Width) -> Result<()> {
    let (min, max) = match width {
        Width::Byte => (-128_i128, 255_i128),
        Width::Word => (-32_768_i128, 65_535_i128),
        Width::Long => (-2_147_483_648_i128, 4_294_967_295_i128),
    };
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange("vax immediate"));
    }
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    if (0..=63).contains(&value) {
        bytes.push(b0);
        return Ok(());
    }
    bytes.push(0x8f);
    match width {
        Width::Byte => bytes.push(b0),
        Width::Word => bytes.extend_from_slice(&[b0, b1]),
        Width::Long => bytes.extend_from_slice(&[b0, b1, b2, b3]),
    }
    Ok(())
}

fn emit_memory(module: &AsmModule, bytes: &mut Vec<u8>, memory: &MemoryOperand) -> Result<()> {
    if memory.index.is_some() {
        return Err(Error::Unsupported("vax indexed memory operand"));
    }
    let Some(base_reg) = memory.base else {
        return Err(Error::Malformed("vax memory base"));
    };
    let base = register_index(module, &base_reg)?;
    let Some(disp_expr) = &memory.displacement else {
        bytes.push(0x60 | base);
        return Ok(());
    };
    let value = expr_value(disp_expr, "vax displacement")?;
    if !(-2_147_483_648_i128..=4_294_967_295_i128).contains(&value) {
        return Err(Error::ValueOutOfRange("vax displacement"));
    }
    let [b0, b1, b2, b3, ..] = value.to_le_bytes();
    if (-128..=127).contains(&value) {
        bytes.push(0xa0 | base);
        bytes.push(b0);
    } else if (-32_768..=32_767).contains(&value) {
        bytes.push(0xc0 | base);
        bytes.extend_from_slice(&[b0, b1]);
    } else {
        bytes.push(0xe0 | base);
        bytes.extend_from_slice(&[b0, b1, b2, b3]);
    }
    Ok(())
}

fn decode_operand(
    module: &mut AsmModule,
    bytes: &[u8],
    imm_width: Option<Width>,
) -> Result<Option<(Operand, usize)>> {
    let Some((&spec, tail)) = bytes.split_first() else {
        return Ok(None);
    };
    let mode = spec >> 4;
    let reg = spec & 0x0f;
    match mode {
        0x0..=0x3 => {
            if imm_width.is_none() {
                return Ok(None);
            }
            Ok(Some((
                Operand::Immediate(Expr::Integer(i128::from(spec))),
                1,
            )))
        }
        0x5 => Ok(Some((reg_operand(module, reg)?, 1))),
        0x6 => Ok(Some((memory_operand(module, reg, None)?, 1))),
        0x8 if reg == 0x0f => {
            let Some(width) = imm_width else {
                return Ok(None);
            };
            Ok(decode_immediate(tail, width))
        }
        0xa => {
            let Some(&b0) = tail.first() else {
                return Ok(None);
            };
            let val = i128::from(i8::from_le_bytes([b0]));
            Ok(Some((memory_operand(module, reg, Some(val))?, 2)))
        }
        0xc => {
            let [b0, b1, ..] = tail else {
                return Ok(None);
            };
            let val = i128::from(i16::from_le_bytes([*b0, *b1]));
            if (-128..=127).contains(&val) {
                return Ok(None);
            }
            Ok(Some((memory_operand(module, reg, Some(val))?, 3)))
        }
        0xe => {
            let [b0, b1, b2, b3, ..] = tail else {
                return Ok(None);
            };
            let val = i128::from(i32::from_le_bytes([*b0, *b1, *b2, *b3]));
            if (-32_768..=32_767).contains(&val) {
                return Ok(None);
            }
            Ok(Some((memory_operand(module, reg, Some(val))?, 5)))
        }
        _ => Ok(None),
    }
}

fn decode_immediate(tail: &[u8], width: Width) -> Option<(Operand, usize)> {
    let (val, len) = match width {
        Width::Byte => {
            let &b0 = tail.first()?;
            (i128::from(i8::from_le_bytes([b0])), 2)
        }
        Width::Word => {
            let [b0, b1, ..] = tail else {
                return None;
            };
            (i128::from(i16::from_le_bytes([*b0, *b1])), 3)
        }
        Width::Long => {
            let [b0, b1, b2, b3, ..] = tail else {
                return None;
            };
            (i128::from(i32::from_le_bytes([*b0, *b1, *b2, *b3])), 5)
        }
    };
    if (0..=63).contains(&val) {
        return None;
    }
    Some((Operand::Immediate(Expr::Integer(val)), len))
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(index) = register.index {
        return u8::try_from(index)
            .ok()
            .filter(|&index| index <= 15)
            .ok_or(Error::ValueOutOfRange("vax register"));
    }
    let name = module.resolve(register.name)?;
    register_name(name).ok_or(Error::Malformed("vax register"))
}

fn register_name(name: &str) -> Option<u8> {
    let stripped = name.strip_prefix('%').unwrap_or(name);
    if stripped.eq_ignore_ascii_case("ap") {
        return Some(12);
    }
    if stripped.eq_ignore_ascii_case("fp") {
        return Some(13);
    }
    if stripped.eq_ignore_ascii_case("sp") {
        return Some(14);
    }
    if stripped.eq_ignore_ascii_case("pc") {
        return Some(15);
    }
    let body = stripped
        .strip_prefix('r')
        .or_else(|| stripped.strip_prefix('R'))?;
    let number = body.parse::<u8>().ok()?;
    (number <= 15).then_some(number)
}

fn reg_operand(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(make_register(module, index)?))
}

fn make_register(module: &mut AsmModule, index: u8) -> Result<Register> {
    let name = REGISTER_NAMES
        .get(usize::from(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("vax register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

const REGISTER_NAMES: &[&str] = &[
    "%r0", "%r1", "%r2", "%r3", "%r4", "%r5", "%r6", "%r7", "%r8", "%r9", "%r10", "%r11", "%r12",
    "%r13", "%r14", "%r15",
];

fn memory_operand(module: &mut AsmModule, base: u8, displacement: Option<i128>) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(make_register(module, base)?);
    memory.displacement = displacement.map(Expr::Integer);
    Ok(Operand::Memory(memory))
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

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap results only for constructed valid test inputs"
)]
mod tests {
    use super::{DEFS, Form, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, Width, backend};
    use alloc::{format, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test operation should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::vax())
    }

    fn reg(module: &mut AsmModule, index: u8) -> Operand {
        must(super::reg_operand(module, index))
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn mem(module: &mut AsmModule, base: u8, disp: Option<i128>) -> Operand {
        must(super::memory_operand(module, base, disp))
    }

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let sym = must(module.intern(mnemonic));
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        must(backend().encode_instruction(module, &insn))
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

    fn rt_cache_free(module: &mut AsmModule, bytes: &[u8]) -> Instruction {
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(module, bytes)).ok_or(()));
        assert_eq!(consumed, bytes.len());
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(module, &decoded)), bytes);
        decoded
    }

    #[test]
    fn metadata_and_backend_accessors() {
        let b = backend();
        assert_ne!(format!("{b:?}"), "");
        assert_eq!(b.family(), IsaFamily::Vax);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::Vax);
        assert_eq!(METADATA.instruction_forms, DEFS.len() + 3);
        assert_ne!(INSTRUCTIONS.len(), 0);
        for seed in INSTRUCTIONS {
            let mut m = module();
            let decoded = rt_cache_free(&mut m, seed.little);
            assert_eq!(must(m.resolve(decoded.mnemonic)), seed.mnemonic);
        }
    }

    #[test]
    fn every_form_round_trips_cache_free() {
        let mut m = module();
        for def in DEFS {
            let operands_sets: Vec<Vec<Operand>> = match def.form {
                Form::Fixed => vec![vec![]],
                Form::BranchByte => vec![vec![imm(-128)], vec![imm(0)], vec![imm(127)]],
                Form::BranchWord => vec![vec![imm(-32_768)], vec![imm(0)], vec![imm(32_767)]],
                Form::UnaryWrite => vec![
                    vec![reg(&mut m, 0)],
                    vec![reg(&mut m, 15)],
                    vec![mem(&mut m, 1, None)],
                    vec![mem(&mut m, 2, Some(-128))],
                    vec![mem(&mut m, 3, Some(1000))],
                    vec![mem(&mut m, 4, Some(40_000))],
                ],
                Form::UnaryRead(width) => {
                    let big = match width {
                        Width::Byte => -1,
                        Width::Word => 1000,
                        Width::Long => 0x1234_5678,
                    };
                    vec![
                        vec![reg(&mut m, 5)],
                        vec![imm(0)],
                        vec![imm(63)],
                        vec![imm(big)],
                        vec![mem(&mut m, 6, Some(12))],
                    ]
                }
                Form::BinaryReadWrite(width) => {
                    let big = match width {
                        Width::Byte => 200,
                        Width::Word => -500,
                        Width::Long => -100_000,
                    };
                    vec![
                        vec![reg(&mut m, 0), reg(&mut m, 1)],
                        vec![imm(7), reg(&mut m, 2)],
                        vec![imm(big), mem(&mut m, 3, Some(4))],
                        vec![mem(&mut m, 4, None), mem(&mut m, 5, Some(40_000))],
                    ]
                }
                Form::BinaryReadRead(width) => {
                    let big = match width {
                        Width::Byte => -5,
                        Width::Word => 40_000,
                        Width::Long => 0x0010_0000,
                    };
                    vec![
                        vec![reg(&mut m, 0), reg(&mut m, 1)],
                        vec![imm(1), imm(big)],
                        vec![mem(&mut m, 2, Some(-12)), reg(&mut m, 3)],
                    ]
                }
                Form::TernaryReadReadWrite(w1, w2) => {
                    let imm1 = match w1 {
                        Width::Byte => -3,
                        Width::Word => 300,
                        Width::Long => 70_000,
                    };
                    let imm2 = match w2 {
                        Width::Byte => 100,
                        Width::Word => -300,
                        Width::Long => -70_000,
                    };
                    vec![
                        vec![reg(&mut m, 0), reg(&mut m, 1), reg(&mut m, 2)],
                        vec![imm(imm1), imm(imm2), mem(&mut m, 3, Some(500))],
                    ]
                }
            };
            for ops in operands_sets {
                let bytes = encode(&mut m, def.mnemonic, ops);
                let decoded = rt_cache_free(&mut m, &bytes);
                assert_eq!(must(m.resolve(decoded.mnemonic)), def.mnemonic);
                assert!(decoded.encoding.is_none());
            }
        }
    }

    #[test]
    fn exact_encodings_and_named_registers() {
        let mut m = AsmModule::new(AsmTarget::new(IsaFamily::Vax));
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);
        let r15 = reg(&mut m, 15);
        assert_eq!(encode(&mut m, "nop", vec![]), [0x01]);
        assert_eq!(encode(&mut m, "ret", vec![]), [0x04]);
        assert_eq!(encode(&mut m, "rsb", vec![]), [0x05]);
        assert_eq!(encode(&mut m, "CLRL", vec![r15.clone()]), [0xd4, 0x5f]);
        assert_eq!(
            encode(&mut m, "movl", vec![r0.clone(), r15]),
            [0xd0, 0x50, 0x5f]
        );
        assert_eq!(encode(&mut m, "pushl", vec![r0]), [0xdd, 0x50]);
        let disp_40k = mem(&mut m, 0, Some(40_000));
        assert_eq!(
            encode(&mut m, "movl", vec![disp_40k, r1.clone()]),
            [0xd0, 0xe0, 0x40, 0x9c, 0x00, 0x00, 0x51]
        );
        let disp_hi = mem(&mut m, 0, Some(2_147_483_648));
        assert_eq!(
            encode(&mut m, "movl", vec![disp_hi, r1]),
            [0xd0, 0xe0, 0x00, 0x00, 0x00, 0x80, 0x51]
        );
        assert_eq!(encode(&mut m, "brb", vec![imm(0)]), [0x11, 0x00]);
        assert_eq!(encode(&mut m, "brw", vec![imm(0x0102)]), [0x31, 0x02, 0x01]);

        for (name, expected_reg) in [
            ("ap", 12),
            ("%AP", 12),
            ("fp", 13),
            ("sp", 14),
            ("pc", 15),
            ("R7", 7),
            ("%r0", 0),
        ] {
            let named = Operand::Register(Register {
                name: must(m.intern(name)),
                class: None,
                index: None,
            });
            assert_eq!(
                encode(&mut m, "clrl", vec![named]),
                [0xd4, 0x50 | expected_reg]
            );
        }

        // Cached encoding fast path
        let nop_sym = must(m.intern("nop"));
        let mut cached = Instruction::new(0, nop_sym);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&m, &cached)),
            [0xaa, 0xbb]
        );

        // Expression operand accepted
        assert_eq!(
            encode(&mut m, "pushl", vec![Operand::Expression(Expr::Integer(5))]),
            [0xdd, 0x05]
        );
    }

    #[test]
    fn raw_preservation_and_fallback_decode() {
        let mut m = module();
        assert_eq!(encode(&mut m, "insn8", vec![imm(0xff)]), [0xff]);
        assert_eq!(encode(&mut m, ".byte", vec![imm(0x7f)]), [0x7f]);
        assert_eq!(encode(&mut m, "insn", vec![imm(0x42)]), [0x42]);
        assert_eq!(encode(&mut m, ".insn", vec![imm(0x00)]), [0x00]);
        assert_eq!(encode(&mut m, "insn16", vec![imm(0x1234)]), [0x34, 0x12]);
        assert_eq!(encode(&mut m, ".short", vec![imm(0xabcd)]), [0xcd, 0xab]);
        assert_eq!(encode(&mut m, ".word", vec![imm(0x00ff)]), [0xff, 0x00]);
        assert_eq!(
            encode(&mut m, "insn32", vec![imm(0x1122_3344)]),
            [0x44, 0x33, 0x22, 0x11]
        );
        assert_eq!(
            encode(&mut m, ".inst", vec![imm(0xdead_beef)]),
            [0xef, 0xbe, 0xad, 0xde]
        );

        assert!(must(backend().decode_instruction(&mut m, &[])).is_none());

        // Unknown opcode, truncated instructions, non-canonical immediates/displacements, invalid modes
        let fallback_cases: &[&[u8]] = &[
            &[0xff],                               // unknown opcode
            &[0x11],                               // truncated brb
            &[0x31, 0x00],                         // truncated brw
            &[0xd4],                               // truncated clrl
            &[0xd4, 0x05],                         // short literal in write slot
            &[0xd4, 0x8f, 0x00],                   // immediate in write slot
            &[0xd4, 0x80],                         // unsupported autoincrement mode (reg != 0x0f)
            &[0xd4, 0x70],                         // unsupported mode 0x7
            &[0xd4, 0xa0],                         // truncated byte disp
            &[0xd4, 0xc0, 0x01],                   // truncated word disp
            &[0xd4, 0xc0, 0x05, 0x00],             // non-canonical word disp in i8 range
            &[0xd4, 0xe0, 0x01, 0x02],             // truncated long disp
            &[0xd4, 0xe0, 0x05, 0x00, 0x00, 0x00], // non-canonical long disp in i16 range
            &[0x95],                               // truncated tstb
            &[0x95, 0x8f],                         // truncated byte imm
            &[0x95, 0x8f, 0x05],                   // non-canonical byte imm in 0..=63
            &[0xb5, 0x8f, 0x01],                   // truncated word imm
            &[0xb5, 0x8f, 0x05, 0x00],             // non-canonical word imm in 0..=63
            &[0xd5, 0x8f, 0x01, 0x02],             // truncated long imm
            &[0xd5, 0x8f, 0x05, 0x00, 0x00, 0x00], // non-canonical long imm in 0..=63
            &[0xd0],                               // truncated movl op1
            &[0xd0, 0x50],                         // truncated movl op2
            &[0xd1],                               // truncated cmpl op1
            &[0xd1, 0x50],                         // truncated cmpl op2
            &[0xc1],                               // truncated addl3 op1
            &[0xc1, 0x50],                         // truncated addl3 op2
            &[0xc1, 0x50, 0x51],                   // truncated addl3 op3
        ];
        for bytes in fallback_cases {
            let (mut decoded, consumed) =
                must(must(backend().decode_instruction(&mut m, bytes)).ok_or(()));
            assert_eq!(consumed, 1);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn8");
            decoded.encoding = None;
            assert_eq!(
                must(backend().encode_instruction(&m, &decoded)),
                bytes.get(..1).unwrap_or_default()
            );
        }
    }

    #[test]
    fn wrong_target_endianness_and_error_paths() {
        let mut wrong_family = AsmModule::new(AsmTarget::new(IsaFamily::Visium));
        let sym = must(wrong_family.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong_family, &Instruction::new(0, sym))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut wrong_family, &[0x01])
                .is_err()
        );

        let mut big_endian = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Vax,
            Endianness::Big,
            PtrWidth::W32,
        ));
        let sym_be = must(big_endian.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&big_endian, &Instruction::new(0, sym_be))
                .is_err()
        );
        assert!(
            backend()
                .decode_instruction(&mut big_endian, &[0x01])
                .is_err()
        );

        let mut m = module();
        let r0 = reg(&mut m, 0);
        let sym_op = Operand::Immediate(Expr::Symbol(must(m.intern("sym"))));
        let cc_op = Operand::ConditionCode(must(m.intern("eq")));

        assert!(try_encode(&mut m, "bogus", vec![]).is_err());
        assert!(try_encode(&mut m, "nop", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "brb", vec![]).is_err());
        assert!(try_encode(&mut m, "brb", vec![imm(200)]).is_err());
        assert!(try_encode(&mut m, "brw", vec![]).is_err());
        assert!(try_encode(&mut m, "brw", vec![imm(40_000)]).is_err());
        assert!(try_encode(&mut m, "clrl", vec![]).is_err());
        assert!(try_encode(&mut m, "clrl", vec![imm(1)]).is_err());
        assert!(try_encode(&mut m, "tstl", vec![]).is_err());
        assert!(try_encode(&mut m, "tstl", vec![cc_op]).is_err());
        assert!(try_encode(&mut m, "movl", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "cmpl", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "addl3", vec![r0.clone(), r0.clone()]).is_err());

        // Raw errors
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![r0]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![sym_op]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![imm(-1)]).is_err());

        // Immediate range errors
        assert!(try_encode(&mut m, "tstb", vec![imm(256)]).is_err());
        assert!(try_encode(&mut m, "tstw", vec![imm(65_536)]).is_err());
        assert!(try_encode(&mut m, "tstl", vec![imm(4_294_967_296)]).is_err());

        // Register & memory errors
        let bad_idx = Operand::Register(Register {
            name: must(m.intern("%r16")),
            class: None,
            index: Some(16),
        });
        assert!(try_encode(&mut m, "clrl", vec![bad_idx]).is_err());
        let bad_name = Operand::Register(Register {
            name: must(m.intern("%x0")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut m, "clrl", vec![bad_name]).is_err());
        assert!(super::make_register(&mut m, 16).is_err());

        let mut no_base = MemoryOperand::new();
        assert!(try_encode(&mut m, "clrl", vec![Operand::Memory(no_base.clone())]).is_err());
        let r0_reg = must(super::make_register(&mut m, 0));
        no_base.base = Some(r0_reg);
        no_base.index = Some(r0_reg);
        assert!(try_encode(&mut m, "clrl", vec![Operand::Memory(no_base)]).is_err());
        let huge_disp = mem(&mut m, 0, Some(4_294_967_296));
        assert!(try_encode(&mut m, "clrl", vec![huge_disp]).is_err());
    }
}
