#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryInto;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["insn", ".insn", ".word", ".inst"];
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of instruction forms exposed by the `LatticeMico32` backend.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Lattice Semiconductor LatticeMico32 Processor Reference Manual, December 2012, official PDF at https://www.latticesemi.com/-/media/LatticeSemi/Documents/UserManuals/JL/LatticeMico32ProcessorReferenceManual38.ashx?document_id=51739 (SHA-256 da6b033ad4e74dc67275bd22e597cf8559b3e032987ad39fa764927f161ac7cd)",
        license: "Lattice Semiconductor copyright; public specification access; neutral instruction-encoding facts transcribed; Stratum implementation rights recorded separately",
        baseline: "Programmer-model GPR and CSR tables (printed pages 7-9 and 27-29; PDF pages 15-17 and 35-37); Chapter 5 formats/opcode table (printed pages 49-50; PDF pages 57-58), pseudo-instructions (printed page 51; PDF page 59), and instruction descriptions (printed pages 52-88; PDF pages 60-96); reviewed December 2012 audit copy SHA-256 ff76cd756d7efa47659f8fbc2b8abb45d2364c52c997e7bd91b2a56287522edb",
    },
    TableProvenance {
        source: "Stratum first-party LatticeMico32 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERANDS: &[&str] = &[
    "register",
    "immediate",
    "expression",
    "memory",
    "csr",
    "target_specific",
    "opaque",
];

const FEATURES: &[&str] = &[
    "base",
    "raw",
    "branch",
    "call",
    "memory",
    "csr",
    "multiply",
    "divide",
    "barrel-shift",
    "user",
    "alias",
];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x3400_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00, 0x00, 0x34],
        big: Some(&[0x34, 0x00, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0xac00_0002,
        mnemonic: "break",
        operands: &[],
        little: &[0x02, 0x00, 0x00, 0xac],
        big: Some(&[0xac, 0x00, 0x00, 0x02]),
    },
    StaticInstructionDef {
        opcode: 0xc3a0_0000,
        mnemonic: "ret",
        operands: &[],
        little: &[0x00, 0x00, 0xa0, 0xc3],
        big: Some(&[0xc3, 0xa0, 0x00, 0x00]),
    },
];

/// Family metadata (aliases, modes, features, and provenance) for `LatticeMico32`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Lm32,
    aliases: &["lm32", "lm32-unknown-elf", "latticemico32"],
    modes: &["lm32"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized `LatticeMico32` assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Lm32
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

        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("lm32 instruction"))?;
        encode_def(module, def, &instruction.operands)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        let Some(raw_word) = bytes.get(..4) else {
            return Ok(None);
        };
        let word = u32::from_be_bytes(
            raw_word
                .try_into()
                .ok()
                .ok_or(Error::Malformed("lm32 instruction word"))?,
        );

        if let Some(def) = decode_def(word) {
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(def.bits, mnemonic);
            instruction.operands = decode_operands(module, def, word)?;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw_word.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 4)));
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
        Ok(Some((instruction, 4)))
    }
}

/// Constructs a new `LatticeMico32` [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmKind {
    Signed16,
    Unsigned16,
    Shift,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Rrr,
    Rri(ImmKind),
    Load,
    Store,
    Reg,
    Branch,
    Call,
    Rcsr,
    Wcsr,
    Unary,
    Fixed,
    Mvi,
    Mvu,
    Mvhi,
    User,
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    mask: u32,
    bits: u32,
    form: Form,
}

const fn def(mnemonic: &'static str, mask: u32, bits: u32, form: Form) -> Def {
    Def {
        mnemonic,
        mask,
        bits,
        form,
    }
}

const MASK_RRR: u32 = 0xfc00_07ff;
const MASK_RRI: u32 = 0xfc00_0000;
const MASK_SHIFT_IMMEDIATE: u32 = 0xfc00_ffe0;
const MASK_REG: u32 = 0xfc1f_ffff;
const MASK_RCSR: u32 = 0xfc1f_07ff;
const MASK_WCSR: u32 = 0xfc00_ffff;
const MASK_ALIAS_UNARY: u32 = 0xfc1f_07ff;
const MASK_ALIAS_IMM: u32 = 0xffe0_0000;

const DEFS: &[Def] = &[
    def("nop", 0xffff_ffff, 0x3400_0000, Form::Fixed),
    def("break", 0xffff_ffff, 0xac00_0002, Form::Fixed),
    def("scall", 0xffff_ffff, 0xac00_0007, Form::Fixed),
    def("ret", 0xffff_ffff, 0xc3a0_0000, Form::Fixed),
    def("eret", 0xffff_ffff, 0xc3c0_0000, Form::Fixed),
    def("bret", 0xffff_ffff, 0xc3e0_0000, Form::Fixed),
    def("mv", MASK_ALIAS_UNARY, 0xb800_0000, Form::Unary),
    def("not", MASK_ALIAS_UNARY, 0xa400_0000, Form::Unary),
    def("mvi", MASK_ALIAS_IMM, 0x3400_0000, Form::Mvi),
    def("mvu", MASK_ALIAS_IMM, 0x3800_0000, Form::Mvu),
    def("mvhi", MASK_ALIAS_IMM, 0x7800_0000, Form::Mvhi),
    def("add", MASK_RRR, 0xb400_0000, Form::Rrr),
    def("addi", MASK_RRI, 0x3400_0000, Form::Rri(ImmKind::Signed16)),
    def("and", MASK_RRR, 0xa000_0000, Form::Rrr),
    def(
        "andi",
        MASK_RRI,
        0x2000_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
    def(
        "andhi",
        MASK_RRI,
        0x6000_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
    def("b", MASK_REG, 0xc000_0000, Form::Reg),
    def("bi", MASK_RRI, 0xe000_0000, Form::Call),
    def("be", MASK_RRI, 0x4400_0000, Form::Branch),
    def("bg", MASK_RRI, 0x4800_0000, Form::Branch),
    def("bge", MASK_RRI, 0x4c00_0000, Form::Branch),
    def("bgeu", MASK_RRI, 0x5000_0000, Form::Branch),
    def("bgu", MASK_RRI, 0x5400_0000, Form::Branch),
    def("bne", MASK_RRI, 0x5c00_0000, Form::Branch),
    def("call", MASK_REG, 0xd800_0000, Form::Reg),
    def("calli", MASK_RRI, 0xf800_0000, Form::Call),
    def("cmpe", MASK_RRR, 0xe400_0000, Form::Rrr),
    def("cmpei", MASK_RRI, 0x6400_0000, Form::Rri(ImmKind::Signed16)),
    def("cmpg", MASK_RRR, 0xe800_0000, Form::Rrr),
    def("cmpgi", MASK_RRI, 0x6800_0000, Form::Rri(ImmKind::Signed16)),
    def("cmpge", MASK_RRR, 0xec00_0000, Form::Rrr),
    def(
        "cmpgei",
        MASK_RRI,
        0x6c00_0000,
        Form::Rri(ImmKind::Signed16),
    ),
    def("cmpgeu", MASK_RRR, 0xf000_0000, Form::Rrr),
    def(
        "cmpgeui",
        MASK_RRI,
        0x7000_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
    def("cmpgu", MASK_RRR, 0xf400_0000, Form::Rrr),
    def(
        "cmpgui",
        MASK_RRI,
        0x7400_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
    def("cmpne", MASK_RRR, 0xfc00_0000, Form::Rrr),
    def(
        "cmpnei",
        MASK_RRI,
        0x7c00_0000,
        Form::Rri(ImmKind::Signed16),
    ),
    def("div", MASK_RRR, 0x9c00_0000, Form::Rrr),
    def("divu", MASK_RRR, 0x8c00_0000, Form::Rrr),
    def("lb", MASK_RRI, 0x1000_0000, Form::Load),
    def("lbu", MASK_RRI, 0x4000_0000, Form::Load),
    def("lh", MASK_RRI, 0x1c00_0000, Form::Load),
    def("lhu", MASK_RRI, 0x2c00_0000, Form::Load),
    def("lw", MASK_RRI, 0x2800_0000, Form::Load),
    def("mod", MASK_RRR, 0xd400_0000, Form::Rrr),
    def("modu", MASK_RRR, 0xc400_0000, Form::Rrr),
    def("mul", MASK_RRR, 0x8800_0000, Form::Rrr),
    def("muli", MASK_RRI, 0x0800_0000, Form::Rri(ImmKind::Signed16)),
    def("nor", MASK_RRR, 0x8400_0000, Form::Rrr),
    def(
        "nori",
        MASK_RRI,
        0x0400_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
    def("or", MASK_RRR, 0xb800_0000, Form::Rrr),
    def("ori", MASK_RRI, 0x3800_0000, Form::Rri(ImmKind::Unsigned16)),
    def(
        "orhi",
        MASK_RRI,
        0x7800_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
    def("rcsr", MASK_RCSR, 0x9000_0000, Form::Rcsr),
    def("sb", MASK_RRI, 0x3000_0000, Form::Store),
    def("sextb", MASK_ALIAS_UNARY, 0xb000_0000, Form::Unary),
    def("sexth", MASK_ALIAS_UNARY, 0xdc00_0000, Form::Unary),
    def("sh", MASK_RRI, 0x0c00_0000, Form::Store),
    def("sl", MASK_RRR, 0xbc00_0000, Form::Rrr),
    def(
        "sli",
        MASK_SHIFT_IMMEDIATE,
        0x3c00_0000,
        Form::Rri(ImmKind::Shift),
    ),
    def("sr", MASK_RRR, 0x9400_0000, Form::Rrr),
    def(
        "sri",
        MASK_SHIFT_IMMEDIATE,
        0x1400_0000,
        Form::Rri(ImmKind::Shift),
    ),
    def("sru", MASK_RRR, 0x8000_0000, Form::Rrr),
    def(
        "srui",
        MASK_SHIFT_IMMEDIATE,
        0x0000_0000,
        Form::Rri(ImmKind::Shift),
    ),
    def("sub", MASK_RRR, 0xc800_0000, Form::Rrr),
    def("sw", MASK_RRI, 0x5800_0000, Form::Store),
    def("user", MASK_RRI, 0xcc00_0000, Form::User),
    def("wcsr", MASK_WCSR, 0xd000_0000, Form::Wcsr),
    def("xor", MASK_RRR, 0x9800_0000, Form::Rrr),
    def(
        "xori",
        MASK_RRI,
        0x1800_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
    def("xnor", MASK_RRR, 0xa400_0000, Form::Rrr),
    def(
        "xnori",
        MASK_RRI,
        0x2400_0000,
        Form::Rri(ImmKind::Unsigned16),
    ),
];

fn def_by_name(name: &str) -> Option<&'static Def> {
    DEFS.iter().find(|def| def.mnemonic == name)
}

fn decode_def(word: u32) -> Option<&'static Def> {
    DEFS.iter()
        .filter(|def| !is_pseudo(def))
        .find(|def| word & def.mask == def.bits)
}

fn is_pseudo(def: &Def) -> bool {
    matches!(
        def.mnemonic,
        "nop" | "ret" | "mv" | "not" | "mvi" | "mvu" | "mvhi"
    )
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    let word = match (def.form, operands) {
        (Form::Fixed, []) => def.bits,
        (Form::Rrr, [dest_op, left_op, right_op]) => {
            let dest = register_index(module, dest_op)?;
            let left = register_index(module, left_op)?;
            let right = register_index(module, right_op)?;
            def.bits | (u32::from(left) << 21) | (u32::from(right) << 16) | (u32::from(dest) << 11)
        }
        (Form::Rri(kind), [dest_op, left_op, imm_op]) => {
            let dest = register_index(module, dest_op)?;
            let left = register_index(module, left_op)?;
            let imm = immediate_bits(module, imm_op, kind)?;
            def.bits | (u32::from(left) << 21) | (u32::from(dest) << 16) | imm
        }
        (Form::Load, [dest_op, memory_op]) => {
            let dest = register_index(module, dest_op)?;
            let (base, displacement) = memory_base_displacement(module, memory_op)?;
            let imm = signed_16(displacement)?;
            def.bits | (u32::from(base) << 21) | (u32::from(dest) << 16) | imm
        }
        (Form::Store, [memory_op, source_op]) => {
            let (base, displacement) = memory_base_displacement(module, memory_op)?;
            let source = register_index(module, source_op)?;
            let imm = signed_16(displacement)?;
            def.bits | (u32::from(base) << 21) | (u32::from(source) << 16) | imm
        }
        (Form::Reg, [register_op]) => {
            def.bits | (u32::from(register_index(module, register_op)?) << 21)
        }
        (Form::Branch, [left_op, right_op, branch_op]) => {
            let left = register_index(module, left_op)?;
            let right = register_index(module, right_op)?;
            let branch = signed_16(immediate_value(module, branch_op)?)?;
            def.bits | (u32::from(left) << 21) | (u32::from(right) << 16) | branch
        }
        (Form::Call, [call_op]) => {
            let call = call_26(immediate_value(module, call_op)?)?;
            def.bits | call
        }
        (Form::Rcsr, [dest_op, csr_op]) => {
            let dest = register_index(module, dest_op)?;
            let csr = csr_index(module, csr_op)?;
            def.bits | (u32::from(csr) << 21) | (u32::from(dest) << 11)
        }
        (Form::Wcsr, [csr_op, source_op]) => {
            let csr = csr_index(module, csr_op)?;
            let source = register_index(module, source_op)?;
            def.bits | (u32::from(csr) << 21) | (u32::from(source) << 16)
        }
        (Form::Unary, [dest_op, source_op]) => {
            let dest = register_index(module, dest_op)?;
            let source = register_index(module, source_op)?;
            def.bits | (u32::from(source) << 21) | (u32::from(dest) << 11)
        }
        (Form::Mvi, [dest_op, imm_op]) => {
            let dest = register_index(module, dest_op)?;
            let imm = signed_16(immediate_value(module, imm_op)?)?;
            def.bits | (u32::from(dest) << 16) | imm
        }
        (Form::Mvu | Form::Mvhi, [dest_op, imm_op]) => {
            let dest = register_index(module, dest_op)?;
            let imm = unsigned_16(immediate_value(module, imm_op)?)?;
            def.bits | (u32::from(dest) << 16) | imm
        }
        (Form::User, [dest_op, left_op, right_op, imm_op]) => {
            let dest = register_index(module, dest_op)?;
            let left = register_index(module, left_op)?;
            let right = register_index(module, right_op)?;
            let imm = user_11(immediate_value(module, imm_op)?)?;
            def.bits
                | (u32::from(left) << 21)
                | (u32::from(right) << 16)
                | (u32::from(dest) << 11)
                | imm
        }
        _ => return Err(Error::Malformed("lm32 operand count")),
    };
    Ok(word.to_be_bytes().to_vec())
}

fn register_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("lm32 register operand"));
    };
    register_index_from_register(module, *register)
}

fn register_index_from_register(module: &AsmModule, register: Register) -> Result<u8> {
    if let Some(index) = register.index {
        let index = u8::try_from(index).map_err(|_| Error::ValueOutOfRange("lm32 register"))?;
        if index <= 31 {
            return Ok(index);
        }
    }
    let name = module.resolve(register.name)?;
    register_name_index(name).ok_or(Error::Malformed("lm32 register operand"))
}

fn register_name_index(name: &str) -> Option<u8> {
    match name {
        "ba" => Some(31),
        "ea" => Some(30),
        "ra" => Some(29),
        "sp" => Some(28),
        "fp" => Some(27),
        "gp" => Some(26),
        _ => {
            let number = name.strip_prefix('r')?.parse::<u8>().ok()?;
            if number <= 31 { Some(number) } else { None }
        }
    }
}

fn immediate_bits(module: &AsmModule, operand: &Operand, kind: ImmKind) -> Result<u32> {
    let value = immediate_value(module, operand)?;
    match kind {
        ImmKind::Signed16 => signed_16(value),
        ImmKind::Unsigned16 => unsigned_16(value),
        ImmKind::Shift => shift_5(value),
    }
}

fn immediate_value(module: &AsmModule, operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr),
        _ => Err(Error::Malformed("lm32 immediate operand")),
    }
}

fn expr_value(module: &AsmModule, expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::RelocModifier { modifier, expr } => {
            let modifier = module.resolve(*modifier)?;
            let value = expr_value(module, expr)?;
            match modifier {
                "hi" => Ok((value >> 16) & 0xffff),
                "lo" => Ok(value & 0xffff),
                _ => Err(Error::Malformed("lm32 relocation modifier")),
            }
        }
        _ => Err(Error::Malformed("lm32 constant expression")),
    }
}

fn signed_16(value: i128) -> Result<u32> {
    if (-32_768..=32_767).contains(&value) {
        let signed = i16::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("lm32 signed 16-bit immediate"))?;
        Ok(u32::from(signed.cast_unsigned()))
    } else {
        Err(Error::ValueOutOfRange("lm32 signed 16-bit immediate"))
    }
}

fn unsigned_16(value: i128) -> Result<u32> {
    if (0..=65_535).contains(&value) {
        let unsigned = u16::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("lm32 unsigned 16-bit immediate"))?;
        Ok(u32::from(unsigned))
    } else {
        Err(Error::ValueOutOfRange("lm32 unsigned 16-bit immediate"))
    }
}

fn shift_5(value: i128) -> Result<u32> {
    if (0..=31).contains(&value) {
        u32::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("lm32 shift immediate"))
    } else {
        Err(Error::ValueOutOfRange("lm32 shift immediate"))
    }
}

fn user_11(value: i128) -> Result<u32> {
    if (0..=2047).contains(&value) {
        u32::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("lm32 user immediate"))
    } else {
        Err(Error::ValueOutOfRange("lm32 user immediate"))
    }
}

fn call_26(value: i128) -> Result<u32> {
    if (-(1_i128 << 25)..=((1_i128 << 25) - 1)).contains(&value) {
        let signed = i32::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("lm32 call field"))?;
        Ok(signed.cast_unsigned() & 0x03ff_ffff)
    } else {
        Err(Error::ValueOutOfRange("lm32 call field"))
    }
}

fn memory_base_displacement(module: &AsmModule, operand: &Operand) -> Result<(u8, i128)> {
    let Operand::Memory(memory) = operand else {
        return Err(Error::Malformed("lm32 memory operand"));
    };
    let base = memory
        .base
        .ok_or(Error::Malformed("lm32 memory base register"))?;
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("lm32 indexed memory"));
    }
    let displacement = memory
        .displacement
        .as_ref()
        .map_or(Ok(0), |expr| expr_value(module, expr))?;
    Ok((register_index_from_register(module, base)?, displacement))
}

fn csr_index(module: &AsmModule, operand: &Operand) -> Result<u8> {
    match operand {
        Operand::TargetSpecific { kind, fields } => {
            if module.resolve(*kind)? != "csr" || fields.len() != 1 {
                return Err(Error::Malformed("lm32 csr operand"));
            }
            let field = fields.first().ok_or(Error::Malformed("lm32 csr operand"))?;
            let value = immediate_value(module, field)?;
            csr_5(value)
        }
        Operand::Opaque(name) | Operand::ConditionCode(name) => {
            let name = module.resolve(*name)?;
            csr_name_index(name).ok_or(Error::Malformed("lm32 csr operand"))
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            let value = immediate_value(module, operand)?;
            csr_5(value)
        }
        _ => Err(Error::Malformed("lm32 csr operand")),
    }
}

fn csr_5(value: i128) -> Result<u8> {
    if (0..=31).contains(&value) {
        u8::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("lm32 csr"))
    } else {
        Err(Error::ValueOutOfRange("lm32 csr"))
    }
}

fn csr_name_index(name: &str) -> Option<u8> {
    CSR_NAMES
        .iter()
        .find_map(|(candidate, index)| name.eq_ignore_ascii_case(candidate).then_some(*index))
}

const CSR_NAMES: &[(&str, u8)] = &[
    ("IE", 0x00),
    ("IM", 0x01),
    ("IP", 0x02),
    ("ICC", 0x03),
    ("DCC", 0x04),
    ("CC", 0x05),
    ("CFG", 0x06),
    ("EBA", 0x07),
    ("DC", 0x08),
    ("DEBA", 0x09),
    ("CFG2", 0x0a),
    ("JTX", 0x0e),
    ("JRX", 0x0f),
    ("BP0", 0x10),
    ("BP1", 0x11),
    ("BP2", 0x12),
    ("BP3", 0x13),
    ("WP0", 0x18),
    ("WP1", 0x19),
    ("WP2", 0x1a),
    ("WP3", 0x1b),
];

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Malformed("lm32 operand count"));
    };
    let value = immediate_value(module, operand)?;
    if !(0..=i128::from(u32::MAX)).contains(&value) {
        return Err(Error::ValueOutOfRange("lm32 raw instruction"));
    }
    let word = u32::try_from(value)
        .ok()
        .ok_or(Error::ValueOutOfRange("lm32 raw instruction"))?;
    Ok(word.to_be_bytes().to_vec())
}

fn decode_operands(module: &mut AsmModule, def: &Def, word: u32) -> Result<Vec<Operand>> {
    let operands = match def.form {
        Form::Fixed => Vec::new(),
        Form::Rrr => vec![
            Operand::Register(decode_register(module, field_r2(word))?),
            Operand::Register(decode_register(module, field_r0(word))?),
            Operand::Register(decode_register(module, field_r1(word))?),
        ],
        Form::Rri(kind) => vec![
            Operand::Register(decode_register(module, field_r1(word))?),
            Operand::Register(decode_register(module, field_r0(word))?),
            Operand::Immediate(decode_immediate(word, kind)),
        ],
        Form::Load => {
            let register = decode_register(module, field_r1(word))?;
            let memory = decode_memory(module, field_r0(word), decode_signed_16(word))?;
            vec![Operand::Register(register), Operand::Memory(memory)]
        }
        Form::Store => {
            let memory = decode_memory(module, field_r0(word), decode_signed_16(word))?;
            let register = decode_register(module, field_r1(word))?;
            vec![Operand::Memory(memory), Operand::Register(register)]
        }
        Form::Reg => vec![Operand::Register(decode_register(module, field_r0(word))?)],
        Form::Branch => vec![
            Operand::Register(decode_register(module, field_r0(word))?),
            Operand::Register(decode_register(module, field_r1(word))?),
            Operand::Immediate(Expr::Integer(i128::from(decode_signed_16(word)))),
        ],
        Form::Call => vec![Operand::Immediate(Expr::Integer(i128::from(
            decode_signed_26(word),
        )))],
        Form::Rcsr => vec![
            Operand::Register(decode_register(module, field_r2(word))?),
            decode_csr(module, field_csr(word))?,
        ],
        Form::Wcsr => vec![
            decode_csr(module, field_csr(word))?,
            Operand::Register(decode_register(module, field_r1(word))?),
        ],
        Form::Unary => vec![
            Operand::Register(decode_register(module, field_r2(word))?),
            Operand::Register(decode_register(module, field_r0(word))?),
        ],
        Form::Mvi => vec![
            Operand::Register(decode_register(module, field_r1(word))?),
            Operand::Immediate(Expr::Integer(i128::from(decode_signed_16(word)))),
        ],
        Form::Mvu | Form::Mvhi => vec![
            Operand::Register(decode_register(module, field_r1(word))?),
            Operand::Immediate(Expr::Integer(i128::from(word & 0xffff))),
        ],
        Form::User => vec![
            Operand::Register(decode_register(module, field_r2(word))?),
            Operand::Register(decode_register(module, field_r0(word))?),
            Operand::Register(decode_register(module, field_r1(word))?),
            Operand::Immediate(Expr::Integer(i128::from(word & 0x7ff))),
        ],
    };
    Ok(operands)
}

fn field_r0(word: u32) -> u8 {
    ((word >> 21) & 0x1f) as u8
}

fn field_r1(word: u32) -> u8 {
    ((word >> 16) & 0x1f) as u8
}

fn field_r2(word: u32) -> u8 {
    ((word >> 11) & 0x1f) as u8
}

fn field_csr(word: u32) -> u8 {
    field_r0(word)
}

fn decode_signed_16(word: u32) -> i16 {
    u16::try_from(word & 0xffff).unwrap_or(0).cast_signed()
}

fn decode_signed_26(word: u32) -> i32 {
    (word << 6).cast_signed() >> 6
}

fn decode_immediate(word: u32, kind: ImmKind) -> Expr {
    match kind {
        ImmKind::Signed16 => Expr::Integer(i128::from(decode_signed_16(word))),
        ImmKind::Unsigned16 => Expr::Integer(i128::from(word & 0xffff)),
        ImmKind::Shift => Expr::Integer(i128::from(word & 0x1f)),
    }
}

fn decode_register(module: &mut AsmModule, index: u8) -> Result<Register> {
    Ok(Register {
        name: module.intern(register_name(index))?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

fn register_name(index: u8) -> &'static str {
    match index {
        0 => "r0",
        1 => "r1",
        2 => "r2",
        3 => "r3",
        4 => "r4",
        5 => "r5",
        6 => "r6",
        7 => "r7",
        8 => "r8",
        9 => "r9",
        10 => "r10",
        11 => "r11",
        12 => "r12",
        13 => "r13",
        14 => "r14",
        15 => "r15",
        16 => "r16",
        17 => "r17",
        18 => "r18",
        19 => "r19",
        20 => "r20",
        21 => "r21",
        22 => "r22",
        23 => "r23",
        24 => "r24",
        25 => "r25",
        26 => "gp",
        27 => "fp",
        28 => "sp",
        29 => "ra",
        30 => "ea",
        31 => "ba",
        _ => "<bad>",
    }
}

fn decode_memory(module: &mut AsmModule, base: u8, displacement: i16) -> Result<MemoryOperand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(decode_register(module, base)?);
    memory.displacement = Some(Expr::Integer(i128::from(displacement)));
    Ok(memory)
}

fn decode_csr(module: &mut AsmModule, index: u8) -> Result<Operand> {
    let Some((name, _)) = CSR_NAMES
        .iter()
        .find(|(_, candidate_index)| *candidate_index == index)
    else {
        return Ok(Operand::Immediate(Expr::Integer(i128::from(index))));
    };
    Ok(Operand::Opaque(module.intern(name)?))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "coverage tests unwrap values only after asserting the successful path"
)]
mod tests {
    use super::{Backend, Form, backend};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test fixture should succeed")
    }

    fn some<T>(value: Option<T>) -> T {
        value.expect("test fixture should produce a value")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::lm32())
    }

    fn reg(module: &mut AsmModule, index: u16) -> Register {
        let register_index = must(u8::try_from(index));
        Register {
            name: must(module.intern(super::register_name(register_index))),
            class: Some(must(module.intern("gpr"))),
            index: Some(index),
        }
    }

    fn memory(module: &mut AsmModule, base: u16, displacement: i128) -> MemoryOperand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(reg(module, base));
        memory.displacement = Some(Expr::Integer(displacement));
        memory
    }

    fn representative_operands(module: &mut AsmModule, form: Form) -> Vec<Operand> {
        match form {
            Form::Rrr => vec![
                Operand::Register(reg(module, 1)),
                Operand::Register(reg(module, 2)),
                Operand::Register(reg(module, 3)),
            ],
            Form::Rri(kind) => vec![
                Operand::Register(reg(module, 1)),
                Operand::Register(reg(module, 2)),
                Operand::Immediate(Expr::Integer(match kind {
                    super::ImmKind::Signed16 => -7,
                    super::ImmKind::Unsigned16 => 7,
                    super::ImmKind::Shift => 17,
                })),
            ],
            Form::Load => vec![
                Operand::Register(reg(module, 1)),
                Operand::Memory(memory(module, 2, -7)),
            ],
            Form::Store => vec![
                Operand::Memory(memory(module, 2, -7)),
                Operand::Register(reg(module, 1)),
            ],
            Form::Reg => vec![Operand::Register(reg(module, 2))],
            Form::Branch => vec![
                Operand::Register(reg(module, 1)),
                Operand::Register(reg(module, 2)),
                Operand::Immediate(Expr::Integer(-7)),
            ],
            Form::Call => vec![Operand::Immediate(Expr::Integer(-7))],
            Form::Rcsr => vec![
                Operand::Register(reg(module, 1)),
                Operand::Opaque(must(module.intern("IE"))),
            ],
            Form::Wcsr => vec![
                Operand::Opaque(must(module.intern("IM"))),
                Operand::Register(reg(module, 2)),
            ],
            Form::Unary => vec![
                Operand::Register(reg(module, 1)),
                Operand::Register(reg(module, 2)),
            ],
            Form::Fixed => Vec::new(),
            Form::Mvi => vec![
                Operand::Register(reg(module, 1)),
                Operand::Immediate(Expr::Integer(-7)),
            ],
            Form::Mvu | Form::Mvhi => vec![
                Operand::Register(reg(module, 1)),
                Operand::Immediate(Expr::Integer(7)),
            ],
            Form::User => vec![
                Operand::Register(reg(module, 1)),
                Operand::Register(reg(module, 2)),
                Operand::Register(reg(module, 3)),
                Operand::Immediate(Expr::Integer(17)),
            ],
        }
    }

    #[test]
    fn metadata_identifies_lm32() {
        let backend = backend();
        assert_eq!(backend.family(), stratum_asm::IsaFamily::Lm32);
        assert_eq!(backend.instruction_count(), 74);
        assert_eq!(backend.metadata().family, stratum_asm::IsaFamily::Lm32);
        assert!(backend.metadata().features.contains(&"multiply"));
        assert!(backend.metadata().features.contains(&"divide"));
        assert!(backend.metadata().features.contains(&"barrel-shift"));
    }

    #[test]
    fn encodes_core_register_form() {
        let mut module = module();
        let add = must(module.intern("add"));
        let mut instruction = Instruction::new(0, add);
        instruction
            .operands
            .push(Operand::Register(reg(&mut module, 1)));
        instruction
            .operands
            .push(Operand::Register(reg(&mut module, 2)));
        instruction
            .operands
            .push(Operand::Register(reg(&mut module, 3)));
        assert_eq!(
            must(Backend.encode_instruction(&module, &instruction)),
            [0xb4, 0x43, 0x08, 0x00]
        );
    }

    #[test]
    fn signed_division_and_modulus_use_the_documented_rr_fields() {
        let mut module = module();
        for (mnemonic, expected) in [
            ("div", [0x9c, 0x43, 0x08, 0x00]),
            ("divu", [0x8c, 0x43, 0x08, 0x00]),
            ("mod", [0xd4, 0x43, 0x08, 0x00]),
            ("modu", [0xc4, 0x43, 0x08, 0x00]),
        ] {
            let mnemonic = must(module.intern(mnemonic));
            let mut instruction = Instruction::new(0, mnemonic);
            instruction.operands = representative_operands(&mut module, Form::Rrr);
            assert_eq!(
                must(Backend.encode_instruction(&module, &instruction)),
                expected
            );
        }
    }

    #[test]
    fn encodes_core_memory_and_csr_forms() {
        let mut module = module();
        let lw = must(module.intern("lw"));
        let mut load = Instruction::new(0, lw);
        let mut memory = MemoryOperand::new();
        memory.base = Some(reg(&mut module, 2));
        memory.displacement = Some(Expr::Integer(3));
        load.operands.push(Operand::Register(reg(&mut module, 1)));
        load.operands.push(Operand::Memory(memory));
        assert_eq!(
            must(Backend.encode_instruction(&module, &load)),
            [0x28, 0x41, 0x00, 0x03]
        );

        let rcsr = must(module.intern("rcsr"));
        let mut csr = Instruction::new(0, rcsr);
        csr.operands.push(Operand::Register(reg(&mut module, 31)));
        csr.operands
            .push(Operand::Opaque(must(module.intern("IE"))));
        assert_eq!(
            must(Backend.encode_instruction(&module, &csr)),
            [0x90, 0x00, 0xf8, 0x00]
        );
    }

    #[test]
    fn decodes_unknown_word_as_raw() {
        let mut module = module();
        let (instruction, len) = some(must(
            Backend.decode_instruction(&mut module, &[0xff, 0xff, 0xff, 0xff]),
        ));
        assert_eq!(len, 4);
        assert_eq!(must(module.resolve(instruction.mnemonic)), "insn");
        assert_eq!(
            instruction.operands,
            vec![Operand::Immediate(Expr::Integer(0xffff_ffff))]
        );
    }

    #[test]
    fn canonical_decode_uses_machine_instructions_not_pseudo_names() {
        let mut module = module();
        for (word, expected) in [
            (0x3400_0000_u32, "addi"),
            (0xc3a0_0000, "b"),
            (0xb800_0000, "or"),
            (0xa400_0000, "xnor"),
            (0x3800_0000, "ori"),
            (0x7800_0000, "orhi"),
        ] {
            let (instruction, len) = some(must(
                Backend.decode_instruction(&mut module, &word.to_be_bytes()),
            ));
            assert_eq!(len, 4);
            assert_eq!(must(module.resolve(instruction.mnemonic)), expected);
            assert_eq!(
                must(Backend.encode_instruction(&module, &instruction)),
                word.to_be_bytes()
            );
        }
    }

    #[test]
    fn every_opcode_selector_has_an_explicit_decode_policy() {
        const EXPECTED: [Option<&str>; 64] = [
            Some("srui"),
            Some("nori"),
            Some("muli"),
            Some("sh"),
            Some("lb"),
            Some("sri"),
            Some("xori"),
            Some("lh"),
            Some("andi"),
            Some("xnori"),
            Some("lw"),
            Some("lhu"),
            Some("sb"),
            Some("addi"),
            Some("ori"),
            Some("sli"),
            Some("lbu"),
            Some("be"),
            Some("bg"),
            Some("bge"),
            Some("bgeu"),
            Some("bgu"),
            Some("sw"),
            Some("bne"),
            Some("andhi"),
            Some("cmpei"),
            Some("cmpgi"),
            Some("cmpgei"),
            Some("cmpgeui"),
            Some("cmpgui"),
            Some("orhi"),
            Some("cmpnei"),
            Some("sru"),
            Some("nor"),
            Some("mul"),
            Some("divu"),
            Some("rcsr"),
            Some("sr"),
            Some("xor"),
            Some("div"),
            Some("and"),
            Some("xnor"),
            None,
            None,
            Some("sextb"),
            Some("add"),
            Some("or"),
            Some("sl"),
            Some("b"),
            Some("modu"),
            Some("sub"),
            Some("user"),
            Some("wcsr"),
            Some("mod"),
            Some("call"),
            Some("sexth"),
            Some("bi"),
            Some("cmpe"),
            Some("cmpg"),
            Some("cmpge"),
            Some("cmpgeu"),
            Some("cmpgu"),
            Some("calli"),
            Some("cmpne"),
        ];

        let mut module = module();
        for (opcode, expected) in EXPECTED.into_iter().enumerate() {
            let opcode = must(u32::try_from(opcode));
            let word = opcode << 26;
            let (mut instruction, len) = some(must(
                Backend.decode_instruction(&mut module, &word.to_be_bytes()),
            ));
            assert_eq!(len, 4);
            assert_eq!(
                must(module.resolve(instruction.mnemonic)),
                expected.unwrap_or("insn")
            );
            instruction.encoding = None;
            assert_eq!(
                must(Backend.encode_instruction(&module, &instruction)),
                word.to_be_bytes()
            );
        }
    }

    #[test]
    fn every_supported_form_round_trips_without_cached_encoding() {
        let mut module = module();
        for def in super::DEFS {
            let mnemonic = must(module.intern(def.mnemonic));
            let mut instruction = Instruction::new(def.bits, mnemonic);
            instruction.operands = representative_operands(&mut module, def.form);
            let encoded = must(Backend.encode_instruction(&module, &instruction));
            let (mut decoded, len) = some(must(Backend.decode_instruction(&mut module, &encoded)));
            assert_eq!(len, 4, "{}", def.mnemonic);
            decoded.encoding = None;
            assert_eq!(
                must(Backend.encode_instruction(&module, &decoded)),
                encoded,
                "{}",
                def.mnemonic
            );
        }
    }

    #[test]
    fn reserved_selectors_and_unnamed_raise_payloads_are_raw() {
        let mut module = module();
        for word in [
            0x2a_u32 << 26,
            (0x2a_u32 << 26) | 0x03ff_ffff,
            0x2b_u32 << 26,
            (0x2b_u32 << 26) | 1,
            (0x2b_u32 << 26) | 3,
            (0x2b_u32 << 26) | 0x03ff_ffff,
        ] {
            let (mut instruction, len) = some(must(
                Backend.decode_instruction(&mut module, &word.to_be_bytes()),
            ));
            assert_eq!(len, 4);
            assert_eq!(must(module.resolve(instruction.mnemonic)), "insn");
            instruction.encoding = None;
            assert_eq!(
                must(Backend.encode_instruction(&module, &instruction)),
                word.to_be_bytes()
            );
        }

        for (word, expected) in [(0xac00_0002_u32, "break"), (0xac00_0007, "scall")] {
            let (instruction, _) = some(must(
                Backend.decode_instruction(&mut module, &word.to_be_bytes()),
            ));
            assert_eq!(must(module.resolve(instruction.mnemonic)), expected);
        }
        let raise = must(module.intern("raise"));
        assert!(
            Backend
                .encode_instruction(&module, &Instruction::new(0, raise))
                .is_err()
        );
        assert!(Backend.metadata().features.contains(&"user"));
    }

    #[test]
    fn signed_call_fields_and_reserved_shift_bits_are_lossless() {
        let mut module = module();
        for (mnemonic, opcode) in [("bi", 0xe000_0000_u32), ("calli", 0xf800_0000)] {
            for immediate in [-(1_i128 << 25), (1_i128 << 25) - 1] {
                let mnemonic = must(module.intern(mnemonic));
                let mut instruction = Instruction::new(opcode, mnemonic);
                instruction
                    .operands
                    .push(Operand::Immediate(Expr::Integer(immediate)));
                let encoded = must(Backend.encode_instruction(&module, &instruction));
                let (mut decoded, _) =
                    some(must(Backend.decode_instruction(&mut module, &encoded)));
                assert_eq!(
                    decoded.operands,
                    vec![Operand::Immediate(Expr::Integer(immediate))]
                );
                decoded.encoding = None;
                assert_eq!(must(Backend.encode_instruction(&module, &decoded)), encoded);
            }
        }

        for opcode in [0x00_u32, 0x05, 0x0f] {
            let word = (opcode << 26) | 0x20;
            let (instruction, _) = some(must(
                Backend.decode_instruction(&mut module, &word.to_be_bytes()),
            ));
            assert_eq!(must(module.resolve(instruction.mnemonic)), "insn");
        }
    }

    #[test]
    fn csr_fields_are_five_bits() {
        let mut module = module();
        let rcsr = must(module.intern("rcsr"));
        let mut instruction = Instruction::new(0, rcsr);
        instruction
            .operands
            .push(Operand::Register(reg(&mut module, 1)));
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(31)));
        assert!(Backend.encode_instruction(&module, &instruction).is_ok());
        let csr = instruction
            .operands
            .get_mut(1)
            .expect("rcsr fixture has its CSR operand");
        *csr = Operand::Immediate(Expr::Integer(32));
        assert!(Backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn programmer_model_register_and_csr_names_are_complete() {
        for (name, index) in [
            ("gp", 26_u8),
            ("fp", 27),
            ("sp", 28),
            ("ra", 29),
            ("ea", 30),
            ("ba", 31),
        ] {
            assert_eq!(super::register_name_index(name), Some(index));
            assert_eq!(super::register_name(index), name);
        }

        let mut module = module();
        for &(name, index) in super::CSR_NAMES {
            assert_eq!(super::csr_name_index(name), Some(index));
            let expected_name = must(module.intern(name));
            assert_eq!(
                must(super::decode_csr(&mut module, index)),
                Operand::Opaque(expected_name)
            );

            let rcsr = must(module.intern("rcsr"));
            let mut instruction = Instruction::new(0, rcsr);
            instruction
                .operands
                .push(Operand::Register(reg(&mut module, 1)));
            instruction
                .operands
                .push(Operand::Opaque(must(module.intern(name))));
            let encoded = must(Backend.encode_instruction(&module, &instruction));
            assert_eq!(
                (u32::from_be_bytes(must(encoded.try_into())) >> 21) & 0x1f,
                u32::from(index)
            );
        }
    }

    #[test]
    fn validation_and_fallback_paths_are_explicit() {
        use stratum_asm::InstructionEncoding;

        let mut module = module();
        assert!(must(Backend.decode_instruction(&mut module, &[0, 1, 2])).is_none());

        let nop = must(module.intern("nop"));
        let mut cached = Instruction::new(0, nop);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3, 4],
            canonical: false,
        });
        assert_eq!(
            must(Backend.encode_instruction(&module, &cached)),
            [1, 2, 3, 4]
        );

        let add = must(module.intern("add"));
        assert!(
            Backend
                .encode_instruction(&module, &Instruction::new(0, add))
                .is_err()
        );
        let unknown = must(module.intern("not-an-lm32-opcode"));
        assert!(
            Backend
                .encode_instruction(&module, &Instruction::new(0, unknown))
                .is_err()
        );

        for (value, valid) in [
            (-32_768, true),
            (32_767, true),
            (-32_769, false),
            (32_768, false),
        ] {
            assert_eq!(super::signed_16(value).is_ok(), valid);
        }
        for (value, valid) in [(0, true), (65_535, true), (-1, false), (65_536, false)] {
            assert_eq!(super::unsigned_16(value).is_ok(), valid);
        }
        for (value, valid) in [(0, true), (31, true), (-1, false), (32, false)] {
            assert_eq!(super::shift_5(value).is_ok(), valid);
        }
        for (value, valid) in [(0, true), (2047, true), (-1, false), (2048, false)] {
            assert_eq!(super::user_11(value).is_ok(), valid);
        }
        for (value, valid) in [
            (-(1_i128 << 25), true),
            ((1_i128 << 25) - 1, true),
            (-(1_i128 << 25) - 1, false),
            (1_i128 << 25, false),
        ] {
            assert_eq!(super::call_26(value).is_ok(), valid);
        }

        let raw = must(module.intern("insn"));
        for operands in [vec![], vec![Operand::Immediate(Expr::Integer(-1))]] {
            let mut instruction = Instruction::new(0, raw);
            instruction.operands = operands;
            assert!(Backend.encode_instruction(&module, &instruction).is_err());
        }

        let runtime_def = super::def(
            core::hint::black_box("coverage"),
            core::hint::black_box(u32::MAX),
            core::hint::black_box(7),
            core::hint::black_box(Form::Fixed),
        );
        assert_eq!(runtime_def.mnemonic, "coverage");
        assert_eq!(super::register_name(32), "<bad>");
    }

    #[test]
    fn register_expression_memory_and_csr_validation_is_complete() {
        use alloc::boxed::Box;

        let mut module = module();
        for index in 0_u8..=31 {
            let text = super::register_name(index);
            assert_eq!(super::register_name_index(text), Some(index));
        }
        for text in ["r", "r32", "x1"] {
            assert_eq!(super::register_name_index(text), None);
        }

        let named = Register {
            name: must(module.intern("r7")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::register_index_from_register(&module, named)), 7);
        let invalid = Register {
            name: must(module.intern("r32")),
            class: None,
            index: Some(32),
        };
        assert!(super::register_index_from_register(&module, invalid).is_err());
        let wide_index = Register {
            name: must(module.intern("r0")),
            class: None,
            index: Some(300),
        };
        assert!(super::register_index_from_register(&module, wide_index).is_err());
        assert!(super::register_index(&module, &Operand::Immediate(Expr::Integer(0))).is_err());

        for (modifier, expected) in [("hi", 0x1234), ("lo", 0x5678)] {
            let expression = Expr::RelocModifier {
                modifier: must(module.intern(modifier)),
                expr: Box::new(Expr::Integer(0x1234_5678)),
            };
            assert_eq!(must(super::expr_value(&module, &expression)), expected);
        }
        let bad_modifier = Expr::RelocModifier {
            modifier: must(module.intern("bad")),
            expr: Box::new(Expr::Integer(1)),
        };
        assert!(super::expr_value(&module, &bad_modifier).is_err());
        let symbol = must(module.intern("symbol"));
        assert!(super::expr_value(&module, &Expr::Symbol(symbol)).is_err());
        assert!(super::immediate_value(&module, &Operand::Register(named)).is_err());

        assert!(
            super::memory_base_displacement(&module, &Operand::Immediate(Expr::Integer(0)))
                .is_err()
        );
        let empty = MemoryOperand::new();
        assert!(super::memory_base_displacement(&module, &Operand::Memory(empty)).is_err());
        let mut indexed = memory(&mut module, 1, 0);
        indexed.index = Some(reg(&mut module, 2));
        assert!(super::memory_base_displacement(&module, &Operand::Memory(indexed)).is_err());
        let mut scaled = memory(&mut module, 1, 0);
        scaled.scale = 2;
        assert!(super::memory_base_displacement(&module, &Operand::Memory(scaled)).is_err());

        let unknown = must(super::decode_csr(&mut module, 13));
        assert_eq!(unknown, Operand::Immediate(Expr::Integer(13)));
        assert!(super::csr_index(&module, &Operand::Register(named)).is_err());
        let wrong_kind = Operand::TargetSpecific {
            kind: must(module.intern("not-csr")),
            fields: vec![Operand::Immediate(Expr::Integer(0))],
        };
        assert!(super::csr_index(&module, &wrong_kind).is_err());
        let no_fields = Operand::TargetSpecific {
            kind: must(module.intern("csr")),
            fields: vec![],
        };
        assert!(super::csr_index(&module, &no_fields).is_err());
        let valid_target = Operand::TargetSpecific {
            kind: must(module.intern("csr")),
            fields: vec![Operand::Immediate(Expr::Integer(7))],
        };
        assert_eq!(must(super::csr_index(&module, &valid_target)), 7);
        assert!(super::csr_index(&module, &Operand::Immediate(Expr::Integer(32))).is_err());

        for mnemonic in ["lw", "sw", "mvi", "mvu", "mvhi"] {
            let definition = some(super::def_by_name(mnemonic));
            assert!(super::decode_operands(&mut module, definition, definition.bits).is_ok());
        }
    }
}
