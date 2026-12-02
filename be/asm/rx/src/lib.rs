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
const REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

/// Total number of declared Renesas RX instruction forms plus raw preservation forms.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Renesas RX neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Core variable-length RX instruction set encodings and raw preservation",
    },
    TableProvenance {
        source: "Stratum first-party Renesas RX backend implementation",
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

const FEATURES: &[&str] = &["base", "memory", "shift", "raw"];

/// Compatibility smoke table of Renesas RX zero-operand instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x00,
        mnemonic: "brk",
        operands: &[],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x02,
        mnemonic: "rts",
        operands: &[],
        little: &[0x02],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x03,
        mnemonic: "nop",
        operands: &[],
        little: &[0x03],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x7f94,
        mnemonic: "rtfi",
        operands: &[],
        little: &[0x7f, 0x94],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x7f96,
        mnemonic: "wait",
        operands: &[],
        little: &[0x7f, 0x96],
        big: None,
    },
];

/// Backend family metadata for Renesas RX.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Rx,
    aliases: &["rx", "rx-elf", "rx-unknown-elf"],
    modes: &["rx"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Renesas RX target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Rx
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

/// Returns the Renesas RX target backend instance.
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
        let def = find_def(mnemonic).ok_or(Error::Unsupported("rx instruction"))?;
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
enum Size {
    Byte,
    Word,
    Long,
}

impl Size {
    const fn scale(self) -> i128 {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Long => 4,
        }
    }

    const fn mnemonic(self) -> &'static str {
        match self {
            Self::Byte => "mov.b",
            Self::Word => "mov.w",
            Self::Long => "mov.l",
        }
    }

    const fn reg_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xcf,
            Self::Word => 0xdf,
            Self::Long => 0xef,
        }
    }

    const fn load_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xcc,
            Self::Word => 0xdc,
            Self::Long => 0xec,
        }
    }

    const fn store_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xc3,
            Self::Word => 0xd3,
            Self::Long => 0xe3,
        }
    }

    const fn postinc_opcode(self) -> u8 {
        match self {
            Self::Byte => 0x28,
            Self::Word => 0x29,
            Self::Long => 0x2a,
        }
    }

    const fn predec_opcode(self) -> u8 {
        match self {
            Self::Byte => 0x24,
            Self::Word => 0x25,
            Self::Long => 0x26,
        }
    }

    const fn compact_load_base(self) -> u8 {
        match self {
            Self::Byte => 0x88,
            Self::Word => 0x98,
            Self::Long => 0xa8,
        }
    }

    const fn compact_store_base(self) -> u8 {
        match self {
            Self::Byte => 0x80,
            Self::Word => 0x90,
            Self::Long => 0xa0,
        }
    }

    const fn disp_load_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xcd,
            Self::Word => 0xdd,
            Self::Long => 0xed,
        }
    }

    const fn disp_store_opcode(self) -> u8 {
        match self {
            Self::Byte => 0xc7,
            Self::Word => 0xd7,
            Self::Long => 0xe7,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmAlu {
    Add,
    Cmp,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed1(u8),
    Fixed2(u8, u8),
    Int,
    RegRange(u8),
    Mov(Size),
    RegReg(u8),
    AluRegImm {
        reg_op: u8,
        imm4_op: u8,
        kind: ImmAlu,
    },
    ExtRegImm {
        reg_op: u8,
        high_nibble: u8,
    },
    ExtRegReg(u8, u8),
    Shift {
        reg_op: u8,
        imm_op: u8,
    },
    Rotate {
        reg_op: u8,
        imm_op: u8,
    },
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u32,
    form: Form,
}

const DEFS: &[Def] = &[
    Def {
        mnemonic: "brk",
        opcode: 0x00,
        form: Form::Fixed1(0x00),
    },
    Def {
        mnemonic: "rts",
        opcode: 0x02,
        form: Form::Fixed1(0x02),
    },
    Def {
        mnemonic: "nop",
        opcode: 0x03,
        form: Form::Fixed1(0x03),
    },
    Def {
        mnemonic: "rtfi",
        opcode: 0x7f94,
        form: Form::Fixed2(0x7f, 0x94),
    },
    Def {
        mnemonic: "wait",
        opcode: 0x7f96,
        form: Form::Fixed2(0x7f, 0x96),
    },
    Def {
        mnemonic: "int",
        opcode: 0x7560,
        form: Form::Int,
    },
    Def {
        mnemonic: "pushm",
        opcode: 0x6e,
        form: Form::RegRange(0x6e),
    },
    Def {
        mnemonic: "popm",
        opcode: 0x6f,
        form: Form::RegRange(0x6f),
    },
    Def {
        mnemonic: "mov.b",
        opcode: 0xcf,
        form: Form::Mov(Size::Byte),
    },
    Def {
        mnemonic: "mov.w",
        opcode: 0xdf,
        form: Form::Mov(Size::Word),
    },
    Def {
        mnemonic: "mov.l",
        opcode: 0xef,
        form: Form::Mov(Size::Long),
    },
    Def {
        mnemonic: "add",
        opcode: 0x4b,
        form: Form::AluRegImm {
            reg_op: 0x4b,
            imm4_op: 0x62,
            kind: ImmAlu::Add,
        },
    },
    Def {
        mnemonic: "sub",
        opcode: 0x43,
        form: Form::RegReg(0x43),
    },
    Def {
        mnemonic: "cmp",
        opcode: 0x47,
        form: Form::AluRegImm {
            reg_op: 0x47,
            imm4_op: 0x61,
            kind: ImmAlu::Cmp,
        },
    },
    Def {
        mnemonic: "mul",
        opcode: 0x4f,
        form: Form::RegReg(0x4f),
    },
    Def {
        mnemonic: "and",
        opcode: 0x53,
        form: Form::AluRegImm {
            reg_op: 0x53,
            imm4_op: 0x64,
            kind: ImmAlu::And,
        },
    },
    Def {
        mnemonic: "or",
        opcode: 0x57,
        form: Form::AluRegImm {
            reg_op: 0x57,
            imm4_op: 0x65,
            kind: ImmAlu::Or,
        },
    },
    Def {
        mnemonic: "xor",
        opcode: 0xfc37,
        form: Form::ExtRegImm {
            reg_op: 0x37,
            high_nibble: 0xd0,
        },
    },
    Def {
        mnemonic: "tst",
        opcode: 0xfc33,
        form: Form::ExtRegImm {
            reg_op: 0x33,
            high_nibble: 0xc0,
        },
    },
    Def {
        mnemonic: "sbb",
        opcode: 0xfc03,
        form: Form::ExtRegReg(0xfc, 0x03),
    },
    Def {
        mnemonic: "neg",
        opcode: 0xfc07,
        form: Form::ExtRegReg(0xfc, 0x07),
    },
    Def {
        mnemonic: "adc",
        opcode: 0xfc0b,
        form: Form::ExtRegReg(0xfc, 0x0b),
    },
    Def {
        mnemonic: "abs",
        opcode: 0xfc0f,
        form: Form::ExtRegReg(0xfc, 0x0f),
    },
    Def {
        mnemonic: "max",
        opcode: 0xfc13,
        form: Form::ExtRegReg(0xfc, 0x13),
    },
    Def {
        mnemonic: "min",
        opcode: 0xfc17,
        form: Form::ExtRegReg(0xfc, 0x17),
    },
    Def {
        mnemonic: "emul",
        opcode: 0xfc1b,
        form: Form::ExtRegReg(0xfc, 0x1b),
    },
    Def {
        mnemonic: "emulu",
        opcode: 0xfc1f,
        form: Form::ExtRegReg(0xfc, 0x1f),
    },
    Def {
        mnemonic: "div",
        opcode: 0xfc23,
        form: Form::ExtRegReg(0xfc, 0x23),
    },
    Def {
        mnemonic: "divu",
        opcode: 0xfc27,
        form: Form::ExtRegReg(0xfc, 0x27),
    },
    Def {
        mnemonic: "not",
        opcode: 0xfc3b,
        form: Form::ExtRegReg(0xfc, 0x3b),
    },
    Def {
        mnemonic: "revw",
        opcode: 0xfd65,
        form: Form::ExtRegReg(0xfd, 0x65),
    },
    Def {
        mnemonic: "revl",
        opcode: 0xfd67,
        form: Form::ExtRegReg(0xfd, 0x67),
    },
    Def {
        mnemonic: "shlr",
        opcode: 0xfd60,
        form: Form::Shift {
            reg_op: 0x60,
            imm_op: 0x68,
        },
    },
    Def {
        mnemonic: "shar",
        opcode: 0xfd61,
        form: Form::Shift {
            reg_op: 0x61,
            imm_op: 0x6a,
        },
    },
    Def {
        mnemonic: "shll",
        opcode: 0xfd62,
        form: Form::Shift {
            reg_op: 0x62,
            imm_op: 0x6c,
        },
    },
    Def {
        mnemonic: "rotr",
        opcode: 0xfd64,
        form: Form::Rotate {
            reg_op: 0x64,
            imm_op: 0x6c,
        },
    },
    Def {
        mnemonic: "rotl",
        opcode: 0xfd66,
        form: Form::Rotate {
            reg_op: 0x66,
            imm_op: 0x6e,
        },
    },
];

fn check_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Rx {
        Ok(())
    } else {
        Err(Error::Unsupported("rx target family"))
    }
}

fn find_def(mnemonic: &str) -> Option<&'static Def> {
    let canonical = if mnemonic.eq_ignore_ascii_case("mov") {
        "mov.l"
    } else {
        mnemonic
    };
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(canonical))
}

fn encode_raw(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("insn8")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".byte")
        || mnemonic.eq_ignore_ascii_case(".inst")
    {
        let [operand] = operands else {
            return Err(Error::Malformed("rx raw byte operand count"));
        };
        return Ok(Some(vec![operand_u8(operand, "rx raw byte")?]));
    }
    if mnemonic.eq_ignore_ascii_case("insn16") || mnemonic.eq_ignore_ascii_case(".short") {
        let [operand] = operands else {
            return Err(Error::Malformed("rx raw halfword operand count"));
        };
        return Ok(Some(
            encode_u16(module, operand_u16(operand, "rx raw halfword")?).to_vec(),
        ));
    }
    if mnemonic.eq_ignore_ascii_case("insn32") || mnemonic.eq_ignore_ascii_case(".word") {
        let [operand] = operands else {
            return Err(Error::Malformed("rx raw word operand count"));
        };
        return Ok(Some(
            encode_u32(module, operand_u32(operand, "rx raw word")?).to_vec(),
        ));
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
        Form::Int => {
            let [imm] = operands else {
                return Err(Error::Malformed("rx int operand count"));
            };
            Ok(vec![0x75, 0x60, operand_u8(imm, "rx int vector")?])
        }
        Form::RegRange(op) => {
            let [start, end] = operands else {
                return Err(Error::Malformed("rx reg range operand count"));
            };
            let s = reg_num(module, start)?;
            let e = reg_num(module, end)?;
            if s == 0 || s > e {
                return Err(Error::ValueOutOfRange("rx reg range"));
            }
            Ok(vec![op, reg_pair(s, e)])
        }
        Form::Mov(size) => encode_mov(module, size, operands),
        Form::RegReg(op) => {
            let [src, dst] = operands else {
                return Err(Error::Malformed("rx operand count"));
            };
            Ok(vec![
                op,
                reg_pair(reg_num(module, src)?, reg_num(module, dst)?),
            ])
        }
        Form::AluRegImm {
            reg_op,
            imm4_op,
            kind,
        } => encode_alu_reg_imm(module, reg_op, imm4_op, kind, operands),
        Form::ExtRegImm {
            reg_op,
            high_nibble,
        } => encode_ext_reg_imm(module, reg_op, high_nibble, operands),
        Form::ExtRegReg(prefix, op) => {
            let [src, dst] = operands else {
                return Err(Error::Malformed("rx operand count"));
            };
            Ok(vec![
                prefix,
                op,
                reg_pair(reg_num(module, src)?, reg_num(module, dst)?),
            ])
        }
        Form::Shift { reg_op, imm_op } => encode_shift(module, reg_op, imm_op, false, operands),
        Form::Rotate { reg_op, imm_op } => encode_shift(module, reg_op, imm_op, true, operands),
    }
}

fn encode_mov(module: &AsmModule, size: Size, operands: &[Operand]) -> Result<Vec<u8>> {
    let [first, second] = operands else {
        return Err(Error::Malformed("rx mov operand count"));
    };
    if is_imm_operand(first) {
        if size != Size::Long {
            return Err(Error::Unsupported("rx sized immediate mov"));
        }
        let dst = reg_num(module, second)?;
        return encode_mov_imm(module, operand_value(first, "rx mov immediate")?, dst);
    }
    if let Some(mem) = parse_mem_operand(module, first)? {
        let dst = reg_num(module, second)?;
        return encode_mov_load(size, mem, dst);
    }
    if let Some(mem) = parse_mem_operand(module, second)? {
        let src = reg_num(module, first)?;
        return encode_mov_store(size, src, mem);
    }
    let src = reg_num(module, first)?;
    let dst = reg_num(module, second)?;
    Ok(vec![size.reg_opcode(), reg_pair(src, dst)])
}

fn encode_mov_imm(module: &AsmModule, imm: i128, dst: u8) -> Result<Vec<u8>> {
    if (0..=15).contains(&imm) {
        let low = u8::try_from(imm).unwrap_or(0);
        return Ok(vec![0x66, reg_pair(low, dst)]);
    }
    if (16..=255).contains(&imm) {
        let byte = u8::try_from(imm).unwrap_or(0);
        return Ok(vec![0x75, 0x40 | dst, byte]);
    }
    if (-128..=-1).contains(&imm) {
        let [byte] = i8::try_from(imm).unwrap_or(0).to_le_bytes();
        return Ok(vec![0xfb, (dst << 4) | 0x06, byte]);
    }
    if (256..=65_535).contains(&imm) {
        let half = u16::try_from(imm).unwrap_or(0);
        let mut out = vec![0xfb, (dst << 4) | 0x0a];
        out.extend_from_slice(&encode_u16(module, half));
        return Ok(out);
    }
    let bits = value_i32_or_u32(imm, "rx mov immediate")?;
    let mut out = vec![0xfb, (dst << 4) | 0x02];
    out.extend_from_slice(&encode_u32(module, bits));
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
enum RxMem {
    Indirect(u8),
    Displacement { base: u8, disp: i128 },
    PostInc(u8),
    PreDec(u8),
}

fn parse_mem_operand(module: &AsmModule, operand: &Operand) -> Result<Option<RxMem>> {
    match operand {
        Operand::Memory(memory) => {
            if memory.index.is_some() {
                return Err(Error::Malformed("rx indexed memory operand"));
            }
            let Some(base) = memory.base else {
                return Err(Error::Malformed("rx memory base register"));
            };
            let base_reg = register_index(module, &base)?;
            if let Some(disp) = &memory.displacement {
                Ok(Some(RxMem::Displacement {
                    base: base_reg,
                    disp: expr_value(disp, "rx memory displacement")?,
                }))
            } else {
                Ok(Some(RxMem::Indirect(base_reg)))
            }
        }
        Operand::TargetSpecific { kind, fields } => {
            let kind_name = module.resolve(*kind)?;
            let [reg_op] = fields.as_slice() else {
                return Err(Error::Malformed("rx memory modifier operand count"));
            };
            let base = reg_num(module, reg_op)?;
            if kind_name == "postinc" {
                Ok(Some(RxMem::PostInc(base)))
            } else if kind_name == "predec" {
                Ok(Some(RxMem::PreDec(base)))
            } else {
                Err(Error::Unsupported("rx memory addressing mode"))
            }
        }
        _ => Ok(None),
    }
}

fn encode_mov_load(size: Size, mem: RxMem, dst: u8) -> Result<Vec<u8>> {
    match mem {
        RxMem::Indirect(base) => Ok(vec![size.load_opcode(), reg_pair(base, dst)]),
        RxMem::PostInc(base) => Ok(vec![0xfd, size.postinc_opcode(), reg_pair(base, dst)]),
        RxMem::PreDec(_) => Err(Error::Unsupported("rx predec load")),
        RxMem::Displacement { base, disp } => encode_mov_disp(
            size,
            size.compact_load_base(),
            size.disp_load_opcode(),
            base,
            dst,
            disp,
        ),
    }
}

fn encode_mov_store(size: Size, src: u8, mem: RxMem) -> Result<Vec<u8>> {
    match mem {
        RxMem::Indirect(base) => Ok(vec![size.store_opcode(), reg_pair(base, src)]),
        RxMem::PreDec(base) => Ok(vec![0xfd, size.predec_opcode(), reg_pair(base, src)]),
        RxMem::PostInc(_) => Err(Error::Unsupported("rx postinc store")),
        RxMem::Displacement { base, disp } => encode_mov_disp(
            size,
            size.compact_store_base(),
            size.disp_store_opcode(),
            base,
            src,
            disp,
        ),
    }
}

fn encode_mov_disp(
    size: Size,
    compact_base: u8,
    disp_op: u8,
    base: u8,
    reg: u8,
    disp: i128,
) -> Result<Vec<u8>> {
    let scale = size.scale();
    if disp < 0 || disp % scale != 0 {
        return Err(Error::ValueOutOfRange("rx displacement alignment"));
    }
    let units = disp / scale;
    if units <= 31 && base <= 7 && reg <= 7 {
        let field = u8::try_from(units).unwrap_or(0);
        let split = ((field & 0x01) << 3) | ((field & 0x02) << 6);
        return Ok(vec![
            compact_base + (field >> 2),
            reg_pair(base, reg) | split,
        ]);
    }
    if units <= 255 {
        let field = u8::try_from(units).unwrap_or(0);
        return Ok(vec![disp_op, reg_pair(base, reg), field]);
    }
    Err(Error::ValueOutOfRange("rx displacement range"))
}

fn encode_alu_reg_imm(
    module: &AsmModule,
    reg_op: u8,
    imm4_op: u8,
    kind: ImmAlu,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [first, second] = operands else {
        return Err(Error::Malformed("rx alu operand count"));
    };
    let dst = reg_num(module, second)?;
    if is_imm_operand(first) {
        let imm = operand_value(first, "rx alu immediate")?;
        if (0..=15).contains(&imm) {
            return Ok(vec![imm4_op, reg_pair(u8::try_from(imm).unwrap_or(0), dst)]);
        }
        match kind {
            ImmAlu::Add => encode_add_imm(module, imm, dst),
            ImmAlu::Cmp => encode_cmp_imm(module, imm, dst),
            ImmAlu::And => encode_logic_imm(module, imm, dst, 0x20),
            ImmAlu::Or => encode_logic_imm(module, imm, dst, 0x30),
        }
    } else {
        let src = reg_num(module, first)?;
        Ok(vec![reg_op, reg_pair(src, dst)])
    }
}

fn encode_add_imm(module: &AsmModule, imm: i128, dst: u8) -> Result<Vec<u8>> {
    if (-128..=127).contains(&imm) {
        let [byte] = i8::try_from(imm).unwrap_or(0).to_le_bytes();
        return Ok(vec![0x71, reg_pair(dst, dst), byte]);
    }
    let val = value_i16_bits(imm, "rx add immediate")?;
    let mut out = vec![0x72, reg_pair(dst, dst)];
    out.extend_from_slice(&encode_u16(module, val));
    Ok(out)
}

fn encode_cmp_imm(module: &AsmModule, imm: i128, dst: u8) -> Result<Vec<u8>> {
    if (-128..=-1).contains(&imm) {
        let [byte] = i8::try_from(imm).unwrap_or(0).to_le_bytes();
        return Ok(vec![0x75, dst, byte]);
    }
    if (16..=255).contains(&imm) {
        return Ok(vec![0x75, 0x50 | dst, u8::try_from(imm).unwrap_or(0)]);
    }
    let val = value_i16_bits(imm, "rx cmp immediate")?;
    let mut out = vec![0x76, dst];
    out.extend_from_slice(&encode_u16(module, val));
    Ok(out)
}

fn encode_logic_imm(module: &AsmModule, imm: i128, dst: u8, high_nibble: u8) -> Result<Vec<u8>> {
    if (16..=127).contains(&imm) {
        return Ok(vec![
            0x75,
            high_nibble | dst,
            u8::try_from(imm).unwrap_or(0),
        ]);
    }
    let val = value_u16(imm, "rx logic immediate")?;
    let mut out = vec![0x76, high_nibble | dst];
    out.extend_from_slice(&encode_u16(module, val));
    Ok(out)
}

fn encode_ext_reg_imm(
    module: &AsmModule,
    reg_op: u8,
    high_nibble: u8,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [first, second] = operands else {
        return Err(Error::Malformed("rx extended operand count"));
    };
    let dst = reg_num(module, second)?;
    if is_imm_operand(first) {
        let imm = operand_value(first, "rx extended immediate")?;
        if (0..=127).contains(&imm) {
            return Ok(vec![
                0xfd,
                0x74,
                high_nibble | dst,
                u8::try_from(imm).unwrap_or(0),
            ]);
        }
        let val = value_u16(imm, "rx extended immediate")?;
        let mut out = vec![0xfd, 0x78, high_nibble | dst];
        out.extend_from_slice(&encode_u16(module, val));
        Ok(out)
    } else {
        let src = reg_num(module, first)?;
        Ok(vec![0xfc, reg_op, reg_pair(src, dst)])
    }
}

fn encode_shift(
    module: &AsmModule,
    reg_op: u8,
    imm_op: u8,
    prefixed_imm: bool,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [first, second] = operands else {
        return Err(Error::Malformed("rx shift operand count"));
    };
    let dst = reg_num(module, second)?;
    if is_imm_operand(first) {
        let imm = operand_value(first, "rx shift count")?;
        if !(0..=31).contains(&imm) {
            return Err(Error::ValueOutOfRange("rx shift count"));
        }
        let count = u8::try_from(imm).unwrap_or(0);
        let op = imm_op | (count >> 4);
        let pair = reg_pair(count & 0x0f, dst);
        if prefixed_imm {
            Ok(vec![0xfd, op, pair])
        } else {
            Ok(vec![op, pair])
        }
    } else {
        let src = reg_num(module, first)?;
        Ok(vec![0xfd, reg_op, reg_pair(src, dst)])
    }
}

type DecodedInsn = (u32, &'static str, Vec<Operand>, usize);

fn decode_structured(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    match b0 {
        0x00 => Ok(Some((0x00, "brk", Vec::new(), 1))),
        0x02 => Ok(Some((0x02, "rts", Vec::new(), 1))),
        0x03 => Ok(Some((0x03, "nop", Vec::new(), 1))),
        0x43 | 0x47 | 0x4b | 0x4f | 0x53 | 0x57 => decode_reg_reg(module, b0, bytes),
        0x61 | 0x62 | 0x64 | 0x65 | 0x66 => decode_imm4(module, b0, bytes),
        0x68..=0x6d => decode_shift_imm5(module, b0, bytes),
        0x6e | 0x6f => decode_reg_range(module, b0, bytes),
        0x71 | 0x72 => decode_add_imm(module, b0, bytes),
        0x75 => decode_75(module, bytes),
        0x76 => decode_76(module, bytes),
        0x7f => Ok(decode_7f(bytes)),
        0x80..=0xaf => decode_compact_mov(module, b0, bytes),
        0xc3 | 0xd3 | 0xe3 | 0xcc | 0xdc | 0xec | 0xcf | 0xdf | 0xef => {
            decode_mov_2byte(module, b0, bytes)
        }
        0xc7 | 0xd7 | 0xe7 | 0xcd | 0xdd | 0xed => decode_mov_disp8(module, b0, bytes),
        0xfb => decode_fb(module, bytes),
        0xfc => decode_fc(module, bytes),
        0xfd => decode_fd(module, bytes),
        _ => Ok(None),
    }
}

fn decode_reg_reg(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let name = match b0 {
        0x43 => "sub",
        0x47 => "cmp",
        0x4b => "add",
        0x4f => "mul",
        0x53 => "and",
        _ => "or",
    };
    Ok(Some((
        u32::from(b0),
        name,
        vec![reg_op(module, b1 >> 4)?, reg_op(module, b1 & 0x0f)?],
        2,
    )))
}

fn decode_imm4(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let (opcode, name) = match b0 {
        0x61 => (0x47, "cmp"),
        0x62 => (0x4b, "add"),
        0x64 => (0x53, "and"),
        0x65 => (0x57, "or"),
        _ => (0xef, "mov.l"),
    };
    Ok(Some((
        opcode,
        name,
        vec![imm_op(i128::from(b1 >> 4)), reg_op(module, b1 & 0x0f)?],
        2,
    )))
}

fn decode_shift_imm5(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let (opcode, name) = match b0 & 0xfe {
        0x68 => (0xfd60, "shlr"),
        0x6a => (0xfd61, "shar"),
        _ => (0xfd62, "shll"),
    };
    let count = ((b0 & 0x01) << 4) | (b1 >> 4);
    Ok(Some((
        opcode,
        name,
        vec![imm_op(i128::from(count)), reg_op(module, b1 & 0x0f)?],
        2,
    )))
}

fn decode_reg_range(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let start = b1 >> 4;
    let end = b1 & 0x0f;
    if start == 0 || start > end {
        return Ok(None);
    }
    let name = if b0 == 0x6e { "pushm" } else { "popm" };
    Ok(Some((
        u32::from(b0),
        name,
        vec![reg_op(module, start)?, reg_op(module, end)?],
        2,
    )))
}

fn decode_add_imm(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let src = b1 >> 4;
    let dst = b1 & 0x0f;
    if src != dst {
        return Ok(None);
    }
    if b0 == 0x71 {
        let Some(&b2) = bytes.get(2) else {
            return Ok(None);
        };
        let signed = i8::from_le_bytes([b2]);
        if (0..=15).contains(&signed) {
            return Ok(None);
        }
        return Ok(Some((
            0x4b,
            "add",
            vec![imm_op(i128::from(signed)), reg_op(module, dst)?],
            3,
        )));
    }
    let Some(tail) = bytes.get(2..4) else {
        return Ok(None);
    };
    let signed = read_i16(module, tail);
    if (-128..=127).contains(&signed) {
        return Ok(None);
    }
    Ok(Some((
        0x4b,
        "add",
        vec![imm_op(i128::from(signed)), reg_op(module, dst)?],
        4,
    )))
}

fn decode_75(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let (Some(&b1), Some(&b2)) = (bytes.get(1), bytes.get(2)) else {
        return Ok(None);
    };
    let dst = b1 & 0x0f;
    match b1 & 0xf0 {
        0x00 => {
            let signed = i8::from_le_bytes([b2]);
            if signed >= 0 {
                return Ok(None);
            }
            Ok(Some((
                0x47,
                "cmp",
                vec![imm_op(i128::from(signed)), reg_op(module, dst)?],
                3,
            )))
        }
        0x20 if (16..=127).contains(&b2) => Ok(Some((
            0x53,
            "and",
            vec![imm_op(i128::from(b2)), reg_op(module, dst)?],
            3,
        ))),
        0x30 if (16..=127).contains(&b2) => Ok(Some((
            0x57,
            "or",
            vec![imm_op(i128::from(b2)), reg_op(module, dst)?],
            3,
        ))),
        0x40 if b2 >= 16 => Ok(Some((
            0xef,
            "mov.l",
            vec![imm_op(i128::from(b2)), reg_op(module, dst)?],
            3,
        ))),
        0x50 if b2 >= 16 => Ok(Some((
            0x47,
            "cmp",
            vec![imm_op(i128::from(b2)), reg_op(module, dst)?],
            3,
        ))),
        0x60 if dst == 0 => Ok(Some((0x7560, "int", vec![imm_op(i128::from(b2))], 3))),
        _ => Ok(None),
    }
}

fn decode_76(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let (Some(&b1), Some(tail)) = (bytes.get(1), bytes.get(2..4)) else {
        return Ok(None);
    };
    let dst = b1 & 0x0f;
    match b1 & 0xf0 {
        0x00 => {
            let signed = read_i16(module, tail);
            if (-128..=255).contains(&signed) {
                return Ok(None);
            }
            Ok(Some((
                0x47,
                "cmp",
                vec![imm_op(i128::from(signed)), reg_op(module, dst)?],
                4,
            )))
        }
        0x20 => {
            let val = read_u16(module, tail);
            if val <= 127 {
                return Ok(None);
            }
            Ok(Some((
                0x53,
                "and",
                vec![imm_op(i128::from(val)), reg_op(module, dst)?],
                4,
            )))
        }
        0x30 => {
            let val = read_u16(module, tail);
            if val <= 127 {
                return Ok(None);
            }
            Ok(Some((
                0x57,
                "or",
                vec![imm_op(i128::from(val)), reg_op(module, dst)?],
                4,
            )))
        }
        _ => Ok(None),
    }
}

fn decode_7f(bytes: &[u8]) -> Option<DecodedInsn> {
    match bytes.get(1) {
        Some(&0x94) => Some((0x7f94, "rtfi", Vec::new(), 2)),
        Some(&0x96) => Some((0x7f96, "wait", Vec::new(), 2)),
        _ => None,
    }
}

fn decode_compact_mov(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let size = match b0 & 0xf0 {
        0x80 => Size::Byte,
        0x90 => Size::Word,
        _ => Size::Long,
    };
    let is_load = (b0 & 0x08) != 0;
    let base = (b1 >> 4) & 0x07;
    let reg = b1 & 0x07;
    let units = ((b0 & 0x07) << 2) | (((b1 >> 7) & 1) << 1) | ((b1 >> 3) & 1);
    let disp = i128::from(units) * size.scale();
    let mem = mem_op(module, base, Some(disp))?;
    let r = reg_op(module, reg)?;
    let operands = if is_load { vec![mem, r] } else { vec![r, mem] };
    Ok(Some((
        u32::from(size.reg_opcode()),
        size.mnemonic(),
        operands,
        2,
    )))
}

fn decode_mov_2byte(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let size = match b0 & 0xf0 {
        0xc0 => Size::Byte,
        0xd0 => Size::Word,
        _ => Size::Long,
    };
    let a = b1 >> 4;
    let b = b1 & 0x0f;
    let operands = match b0 & 0x0f {
        0x03 => vec![reg_op(module, b)?, mem_op(module, a, None)?],
        0x0c => vec![mem_op(module, a, None)?, reg_op(module, b)?],
        _ => vec![reg_op(module, a)?, reg_op(module, b)?],
    };
    Ok(Some((
        u32::from(size.reg_opcode()),
        size.mnemonic(),
        operands,
        2,
    )))
}

fn decode_mov_disp8(module: &mut AsmModule, b0: u8, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let (Some(&b1), Some(&b2)) = (bytes.get(1), bytes.get(2)) else {
        return Ok(None);
    };
    let base = b1 >> 4;
    let reg = b1 & 0x0f;
    if b2 <= 31 && base <= 7 && reg <= 7 {
        return Ok(None);
    }
    let size = match b0 & 0xf0 {
        0xc0 => Size::Byte,
        0xd0 => Size::Word,
        _ => Size::Long,
    };
    let disp = i128::from(b2) * size.scale();
    let mem = mem_op(module, base, Some(disp))?;
    let r = reg_op(module, reg)?;
    let operands = if (b0 & 0x0f) == 0x0d {
        vec![mem, r]
    } else {
        vec![r, mem]
    };
    Ok(Some((
        u32::from(size.reg_opcode()),
        size.mnemonic(),
        operands,
        3,
    )))
}

fn decode_fb(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let Some(&b1) = bytes.get(1) else {
        return Ok(None);
    };
    let dst = b1 >> 4;
    match b1 & 0x0f {
        0x06 => {
            let Some(&b2) = bytes.get(2) else {
                return Ok(None);
            };
            let signed = i8::from_le_bytes([b2]);
            if signed >= 0 {
                return Ok(None);
            }
            Ok(Some((
                0xef,
                "mov.l",
                vec![imm_op(i128::from(signed)), reg_op(module, dst)?],
                3,
            )))
        }
        0x0a => {
            let Some(tail) = bytes.get(2..4) else {
                return Ok(None);
            };
            let val = read_u16(module, tail);
            if val <= 255 {
                return Ok(None);
            }
            Ok(Some((
                0xef,
                "mov.l",
                vec![imm_op(i128::from(val)), reg_op(module, dst)?],
                4,
            )))
        }
        0x02 => {
            let Some(tail) = bytes.get(2..6) else {
                return Ok(None);
            };
            let val = read_u32(module, tail);
            if val <= 65_535 {
                return Ok(None);
            }
            Ok(Some((
                0xef,
                "mov.l",
                vec![imm_op(i128::from(val)), reg_op(module, dst)?],
                6,
            )))
        }
        _ => Ok(None),
    }
}

fn decode_fc(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let (Some(&b1), Some(&b2)) = (bytes.get(1), bytes.get(2)) else {
        return Ok(None);
    };
    let name = match b1 {
        0x03 => "sbb",
        0x07 => "neg",
        0x0b => "adc",
        0x0f => "abs",
        0x13 => "max",
        0x17 => "min",
        0x1b => "emul",
        0x1f => "emulu",
        0x23 => "div",
        0x27 => "divu",
        0x33 => "tst",
        0x37 => "xor",
        0x3b => "not",
        _ => return Ok(None),
    };
    Ok(Some((
        0xfc00 | u32::from(b1),
        name,
        vec![reg_op(module, b2 >> 4)?, reg_op(module, b2 & 0x0f)?],
        3,
    )))
}

fn decode_fd(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<DecodedInsn>> {
    let (Some(&b1), Some(&b2)) = (bytes.get(1), bytes.get(2)) else {
        return Ok(None);
    };
    let a = b2 >> 4;
    let b = b2 & 0x0f;
    match b1 {
        0x24..=0x26 => {
            let size = match b1 {
                0x24 => Size::Byte,
                0x25 => Size::Word,
                _ => Size::Long,
            };
            Ok(Some((
                u32::from(size.reg_opcode()),
                size.mnemonic(),
                vec![reg_op(module, b)?, target_mem_op(module, "predec", a)?],
                3,
            )))
        }
        0x28..=0x2a => {
            let size = match b1 {
                0x28 => Size::Byte,
                0x29 => Size::Word,
                _ => Size::Long,
            };
            Ok(Some((
                u32::from(size.reg_opcode()),
                size.mnemonic(),
                vec![target_mem_op(module, "postinc", a)?, reg_op(module, b)?],
                3,
            )))
        }
        0x60 | 0x61 | 0x62 | 0x64 | 0x65 | 0x66 | 0x67 => {
            let name = match b1 {
                0x60 => "shlr",
                0x61 => "shar",
                0x62 => "shll",
                0x64 => "rotr",
                0x65 => "revw",
                0x66 => "rotl",
                _ => "revl",
            };
            Ok(Some((
                0xfd00 | u32::from(b1),
                name,
                vec![reg_op(module, a)?, reg_op(module, b)?],
                3,
            )))
        }
        0x6c..=0x6f => {
            let (opcode, name) = if b1 <= 0x6d {
                (0xfd64, "rotr")
            } else {
                (0xfd66, "rotl")
            };
            let count = ((b1 & 0x01) << 4) | a;
            Ok(Some((
                opcode,
                name,
                vec![imm_op(i128::from(count)), reg_op(module, b)?],
                3,
            )))
        }
        0x74 | 0x78 => decode_fd_logic_imm(module, b1, b2, bytes),
        _ => Ok(None),
    }
}

fn decode_fd_logic_imm(
    module: &mut AsmModule,
    b1: u8,
    b2: u8,
    bytes: &[u8],
) -> Result<Option<DecodedInsn>> {
    let (opcode, name) = match b2 & 0xf0 {
        0xc0 => (0xfc33, "tst"),
        0xd0 => (0xfc37, "xor"),
        _ => return Ok(None),
    };
    let dst = b2 & 0x0f;
    if b1 == 0x74 {
        let Some(&b3) = bytes.get(3) else {
            return Ok(None);
        };
        if b3 > 127 {
            return Ok(None);
        }
        return Ok(Some((
            opcode,
            name,
            vec![imm_op(i128::from(b3)), reg_op(module, dst)?],
            4,
        )));
    }
    let Some(tail) = bytes.get(3..5) else {
        return Ok(None);
    };
    let val = read_u16(module, tail);
    if val <= 127 {
        return Ok(None);
    }
    Ok(Some((
        opcode,
        name,
        vec![imm_op(i128::from(val)), reg_op(module, dst)?],
        5,
    )))
}

fn expect_count(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed("rx operand count"))
    }
}

const fn reg_pair(high: u8, low: u8) -> u8 {
    (high << 4) | low
}

fn is_imm_operand(operand: &Operand) -> bool {
    matches!(operand, Operand::Immediate(_) | Operand::Expression(_))
}

fn reg_num(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Malformed("rx register operand"));
    };
    register_index(module, register)
}

fn register_index(module: &AsmModule, register: &Register) -> Result<u8> {
    if let Some(index) = register.index {
        return u8::try_from(index)
            .ok()
            .filter(|&value| value < 16)
            .ok_or(Error::ValueOutOfRange("rx register"));
    }
    let name = module.resolve(register.name)?;
    parse_reg_name(name).ok_or(Error::Malformed("rx register"))
}

fn parse_reg_name(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("sp") {
        return Some(0);
    }
    let body = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    body.parse::<u8>().ok().filter(|&value| value < 16)
}

fn make_reg(module: &mut AsmModule, index: u8) -> Result<Register> {
    let name = *REG_NAMES
        .get(usize::from(index))
        .ok_or(Error::ValueOutOfRange("rx register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::from(index)),
    })
}

fn reg_op(module: &mut AsmModule, index: u8) -> Result<Operand> {
    Ok(Operand::Register(make_reg(module, index)?))
}

fn imm_op(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn mem_op(module: &mut AsmModule, base: u8, disp: Option<i128>) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(make_reg(module, base)?);
    memory.displacement = disp.map(Expr::Integer);
    Ok(Operand::Memory(memory))
}

fn target_mem_op(module: &mut AsmModule, kind: &'static str, base: u8) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields: vec![reg_op(module, base)?],
    })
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

fn operand_u8(operand: &Operand, what: &'static str) -> Result<u8> {
    let value = operand_value(operand, what)?;
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u16(operand: &Operand, what: &'static str) -> Result<u16> {
    value_u16(operand_value(operand, what)?, what)
}

fn operand_u32(operand: &Operand, what: &'static str) -> Result<u32> {
    let value = operand_value(operand, what)?;
    u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn value_u16(value: i128, what: &'static str) -> Result<u16> {
    u16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
}

fn value_i16_bits(value: i128, what: &'static str) -> Result<u16> {
    let signed = i16::try_from(value).map_err(|_| Error::ValueOutOfRange(what))?;
    Ok(u16::from_le_bytes(signed.to_le_bytes()))
}

fn value_i32_or_u32(value: i128, what: &'static str) -> Result<u32> {
    if value < 0 {
        let signed = i32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))?;
        Ok(u32::from_le_bytes(signed.to_le_bytes()))
    } else {
        u32::try_from(value).map_err(|_| Error::ValueOutOfRange(what))
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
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

fn read_u16(module: &AsmModule, bytes: &[u8]) -> u16 {
    let array = [
        bytes.first().copied().unwrap_or(0),
        bytes.get(1).copied().unwrap_or(0),
    ];
    match endian(module) {
        Endianness::Little => u16::from_le_bytes(array),
        Endianness::Big => u16::from_be_bytes(array),
    }
}

fn read_i16(module: &AsmModule, bytes: &[u8]) -> i16 {
    i16::from_le_bytes(read_u16(module, bytes).to_le_bytes())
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
    use super::{Backend, DEFS, Form, INSTRUCTION_FORMS, INSTRUCTIONS, Size, backend};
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

    fn rx_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::rx())
    }

    fn rx_be_module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Rx,
            Endianness::Big,
            PtrWidth::W32,
        ))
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
        assert_eq!(be.family(), IsaFamily::Rx);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Rx);
        assert_eq!(be.metadata().instruction_forms, INSTRUCTION_FORMS);
        assert_ne!(INSTRUCTIONS.len(), 0);
        assert_ne!(format!("{be:?}"), "");
        assert_ne!(format!("{Backend:?}"), "");
    }

    #[test]
    fn all_defined_forms_round_trip_cache_free() {
        let mut module = rx_module();
        let r1 = ok(super::reg_op(&mut module, 1));
        let r2 = ok(super::reg_op(&mut module, 2));
        let r10 = ok(super::reg_op(&mut module, 10));

        for def in DEFS {
            match def.form {
                Form::Fixed1(_) | Form::Fixed2(_, _) => {
                    let bytes = round_trip(&mut module, def.mnemonic, vec![]);
                    assert_ne!(bytes, []);
                }
                Form::Int => {
                    assert_eq!(
                        round_trip(&mut module, "int", vec![super::imm_op(0x0f)]),
                        [0x75, 0x60, 0x0f]
                    );
                }
                Form::RegRange(_) => {
                    let bytes =
                        round_trip(&mut module, def.mnemonic, vec![r1.clone(), r10.clone()]);
                    assert_eq!(bytes.len(), 2);
                }
                Form::Mov(size) => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                    let ind = ok(super::mem_op(&mut module, 3, None));
                    let _ = round_trip(&mut module, def.mnemonic, vec![ind.clone(), r2.clone()]);
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), ind]);
                    let compact_disp = ok(super::mem_op(&mut module, 3, Some(4 * size.scale())));
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![compact_disp.clone(), r2.clone()],
                    );
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), compact_disp]);
                    let wide_disp = ok(super::mem_op(&mut module, 10, Some(40 * size.scale())));
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![wide_disp.clone(), r2.clone()],
                    );
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), wide_disp]);
                    let postinc = ok(super::target_mem_op(&mut module, "postinc", 4));
                    let _ = round_trip(&mut module, def.mnemonic, vec![postinc, r2.clone()]);
                    let predec = ok(super::target_mem_op(&mut module, "predec", 4));
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), predec]);
                }
                Form::RegReg(_) | Form::ExtRegReg(_, _) => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                }
                Form::AluRegImm { .. } => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![super::imm_op(5), r2.clone()],
                    );
                }
                Form::ExtRegImm { .. } => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![super::imm_op(0x55), r2.clone()],
                    );
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![super::imm_op(0x1234), r2.clone()],
                    );
                }
                Form::Shift { .. } | Form::Rotate { .. } => {
                    let _ = round_trip(&mut module, def.mnemonic, vec![r1.clone(), r2.clone()]);
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![super::imm_op(3), r2.clone()],
                    );
                    let _ = round_trip(
                        &mut module,
                        def.mnemonic,
                        vec![super::imm_op(31), r2.clone()],
                    );
                }
            }
        }
        assert_eq!(round_trip(&mut module, "mov", vec![r1, r2]), [0xef, 0x12]);
    }

    #[test]
    fn immediate_size_tiers_and_endianness_round_trip() {
        for mut module in [
            rx_module(),
            rx_be_module(),
            AsmModule::new(AsmTarget::new(IsaFamily::Rx)),
        ] {
            let r2 = ok(super::reg_op(&mut module, 2));
            for imm in [0, 15, 16, 200, -1, -128, 256, 0x1234, 0x1234_5678] {
                let _ = round_trip(&mut module, "mov.l", vec![super::imm_op(imm), r2.clone()]);
            }
            // Negative 32-bit immediate encodes cleanly and decodes as matching 32-bit pattern.
            let neg32 = ok(try_encode(
                &mut module,
                "mov.l",
                vec![super::imm_op(-200), r2.clone()],
            ));
            let (mut dec, len) = ok(backend().decode_instruction(&mut module, &neg32))
                .expect("neg32 mov.l should decode");
            assert_eq!(len, 6);
            dec.encoding = None;
            assert_eq!(ok(backend().encode_instruction(&module, &dec)), neg32);

            for imm in [-128, -1, 16, 127, -200, 300] {
                let _ = round_trip(&mut module, "add", vec![super::imm_op(imm), r2.clone()]);
            }
            for imm in [-128, -1, 16, 255, -200, 300] {
                let _ = round_trip(&mut module, "cmp", vec![super::imm_op(imm), r2.clone()]);
            }
            for name in ["and", "or"] {
                for imm in [16, 127, 128, 0x1234] {
                    let _ = round_trip(&mut module, name, vec![super::imm_op(imm), r2.clone()]);
                }
            }
        }
    }

    #[test]
    fn raw_preservation_and_fallback_decode_are_lossless() {
        let mut module = rx_module();
        assert!(ok(backend().decode_instruction(&mut module, &[])).is_none());
        assert_eq!(
            ok(try_encode(&mut module, "insn8", vec![super::imm_op(0xfe)])),
            [0xfe]
        );
        assert_eq!(
            ok(try_encode(
                &mut module,
                "insn16",
                vec![super::imm_op(0x1234)]
            )),
            [0x34, 0x12]
        );
        assert_eq!(
            ok(try_encode(
                &mut module,
                "insn32",
                vec![super::imm_op(0x1234_5678)]
            )),
            [0x78, 0x56, 0x34, 0x12]
        );

        let mut be_mod = rx_be_module();
        assert_eq!(
            ok(try_encode(
                &mut be_mod,
                ".short",
                vec![super::imm_op(0x1234)]
            )),
            [0x12, 0x34]
        );
        assert_eq!(
            ok(try_encode(
                &mut be_mod,
                ".word",
                vec![super::imm_op(0x1234_5678)]
            )),
            [0x12, 0x34, 0x56, 0x78]
        );

        // Non-canonical and truncated sequences fall back cleanly to insn8.
        let non_canonical: &[&[u8]] = &[
            &[0x01],
            &[0x43],
            &[0x61],
            &[0x68],
            &[0x6e],
            &[0x6e, 0x05],
            &[0x6e, 0x52],
            &[0x71],
            &[0x71, 0x12, 0x20],
            &[0x71, 0x11],
            &[0x71, 0x11, 0x05],
            &[0x72, 0x11, 0x05],
            &[0x72, 0x11, 0x05, 0x00],
            &[0x75, 0x00],
            &[0x75, 0x01, 0x05],
            &[0x75, 0x21, 0x05],
            &[0x75, 0x31, 0x05],
            &[0x75, 0x41, 0x05],
            &[0x75, 0x51, 0x05],
            &[0x75, 0x61, 0x05],
            &[0x75, 0x70, 0x05],
            &[0x76, 0x00, 0x01],
            &[0x76, 0x01, 0x05, 0x00],
            &[0x76, 0x21, 0x05, 0x00],
            &[0x76, 0x31, 0x05, 0x00],
            &[0x76, 0x41, 0x00, 0x10],
            &[0x7f, 0x00],
            &[0x80],
            &[0xc3],
            &[0xc7, 0x12],
            &[0xc7, 0x12, 0x05],
            &[0xfb],
            &[0xfb, 0x16],
            &[0xfb, 0x16, 0x05],
            &[0xfb, 0x1a, 0x05],
            &[0xfb, 0x1a, 0x05, 0x00],
            &[0xfb, 0x12, 0x05, 0x00],
            &[0xfb, 0x12, 0x05, 0x00, 0x00, 0x00],
            &[0xfb, 0x10, 0x00],
            &[0xfc, 0x03],
            &[0xfc, 0xff, 0x12],
            &[0xfd, 0x60],
            &[0xfd, 0xff, 0x12],
            &[0xfd, 0x74, 0x00, 0x05],
            &[0xfd, 0x74, 0xc1],
            &[0xfd, 0x74, 0xc1, 0x80],
            &[0xfd, 0x78, 0xd1, 0x05],
            &[0xfd, 0x78, 0xd1, 0x05, 0x00],
        ];
        for bytes in non_canonical {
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
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::S12z));
        let nop = ok(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(backend().decode_instruction(&mut wrong, &[0x03]).is_err());

        let mut module = rx_module();
        let r0 = ok(super::reg_op(&mut module, 0));
        let r1 = ok(super::reg_op(&mut module, 1));
        let r2 = ok(super::reg_op(&mut module, 2));

        assert!(try_encode(&mut module, "unknown_op", vec![]).is_err());
        assert!(try_encode(&mut module, "nop", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "rtfi", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "int", vec![]).is_err());
        assert!(try_encode(&mut module, "int", vec![super::imm_op(256)]).is_err());
        assert!(try_encode(&mut module, "pushm", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "pushm", vec![r0, r2.clone()]).is_err());
        assert!(try_encode(&mut module, "pushm", vec![r2, r1.clone()]).is_err());
        assert!(try_encode(&mut module, "sub", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "neg", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "add", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "xor", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "shll", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "shll", vec![super::imm_op(32), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "mov.l", vec![r1.clone()]).is_err());
        assert!(try_encode(&mut module, "mov.b", vec![super::imm_op(1), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "insn8", vec![]).is_err());
        assert!(try_encode(&mut module, "insn16", vec![]).is_err());
        assert!(try_encode(&mut module, "insn32", vec![]).is_err());
        assert!(try_encode(&mut module, "insn32", vec![super::imm_op(-1)]).is_err());
        assert!(try_encode(&mut module, "add", vec![super::imm_op(40_000), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "and", vec![super::imm_op(70_000), r1.clone()]).is_err());
        assert!(
            try_encode(
                &mut module,
                "mov.l",
                vec![super::imm_op(-3_000_000_000), r1.clone()]
            )
            .is_err()
        );
        assert!(try_encode(&mut module, "mov.l", vec![super::imm_op(5_000_000_000), r1]).is_err());
    }

    #[test]
    fn memory_register_and_cached_paths_are_validated() {
        let mut module = rx_module();
        let r1 = ok(super::reg_op(&mut module, 1));
        let r2 = ok(super::reg_op(&mut module, 2));

        let predec = ok(super::target_mem_op(&mut module, "predec", 1));
        assert!(try_encode(&mut module, "mov.l", vec![predec, r2.clone()]).is_err());
        let postinc = ok(super::target_mem_op(&mut module, "postinc", 1));
        assert!(try_encode(&mut module, "mov.l", vec![r2.clone(), postinc]).is_err());
        let bad_mode = ok(super::target_mem_op(&mut module, "other", 1));
        assert!(try_encode(&mut module, "mov.l", vec![bad_mode, r2.clone()]).is_err());
        let bad_fields = Operand::TargetSpecific {
            kind: ok(module.intern("postinc")),
            fields: vec![],
        };
        assert!(try_encode(&mut module, "mov.l", vec![bad_fields, r2.clone()]).is_err());

        let unaligned = ok(super::mem_op(&mut module, 1, Some(3)));
        assert!(try_encode(&mut module, "mov.l", vec![unaligned, r2.clone()]).is_err());
        let too_far = ok(super::mem_op(&mut module, 1, Some(300)));
        assert!(try_encode(&mut module, "mov.b", vec![too_far, r2.clone()]).is_err());

        let mut indexed = MemoryOperand::new();
        indexed.base = Some(ok(super::make_reg(&mut module, 1)));
        indexed.index = Some(ok(super::make_reg(&mut module, 2)));
        assert!(
            try_encode(
                &mut module,
                "mov.l",
                vec![Operand::Memory(indexed), r2.clone()]
            )
            .is_err()
        );

        let no_base = MemoryOperand::new();
        assert!(try_encode(&mut module, "mov.l", vec![Operand::Memory(no_base), r2]).is_err());

        let sp = Operand::Register(Register {
            name: ok(module.intern("SP")),
            class: None,
            index: None,
        });
        assert_eq!(
            ok(try_encode(&mut module, "sub", vec![sp, r1.clone()])),
            [0x43, 0x01]
        );
        let r15_named = Operand::Register(Register {
            name: ok(module.intern("R15")),
            class: None,
            index: None,
        });
        assert_eq!(
            ok(try_encode(&mut module, "sub", vec![r15_named, r1.clone()])),
            [0x43, 0xf1]
        );
        let bad_reg_name = Operand::Register(Register {
            name: ok(module.intern("x0")),
            class: None,
            index: None,
        });
        assert!(try_encode(&mut module, "sub", vec![bad_reg_name, r1.clone()]).is_err());
        let bad_reg_idx = Operand::Register(Register {
            name: ok(module.intern("r16")),
            class: None,
            index: Some(16),
        });
        assert!(try_encode(&mut module, "sub", vec![bad_reg_idx, r1.clone()]).is_err());
        assert!(try_encode(&mut module, "sub", vec![super::imm_op(1), r1.clone()]).is_err());
        assert!(try_encode(&mut module, "int", vec![r1]).is_err());
        let sym = ok(module.intern("label"));
        assert!(
            try_encode(
                &mut module,
                "int",
                vec![Operand::Expression(Expr::Symbol(sym))]
            )
            .is_err()
        );
        assert!(super::make_reg(&mut module, 16).is_err());

        // Cached encoding fast-path.
        let mut cached = Instruction::new(0, ok(module.intern("nop")));
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: false,
        });
        assert_eq!(
            ok(backend().encode_instruction(&module, &cached)),
            [0xaa, 0xbb]
        );
        assert_eq!(Size::Word.scale(), 2);
    }

    #[test]
    fn raw_aliases_and_displacement_register_boundaries() {
        let mut module = rx_module();
        for alias in ["insn", ".byte", ".inst"] {
            assert_eq!(
                ok(try_encode(&mut module, alias, vec![super::imm_op(0xfe)])),
                [0xfe]
            );
        }

        let r2 = ok(super::reg_op(&mut module, 2));
        let r8 = ok(super::reg_op(&mut module, 8));
        let neg_disp = ok(super::mem_op(&mut module, 1, Some(-4)));
        assert!(try_encode(&mut module, "mov.l", vec![neg_disp, r2.clone()]).is_err());

        // Small displacement with high base or high register selects 3-byte disp8 form.
        let high_base = ok(super::mem_op(&mut module, 8, Some(4)));
        assert_eq!(
            round_trip(&mut module, "mov.b", vec![high_base, r2]),
            [0xcd, 0x82, 0x04]
        );
        let low_base = ok(super::mem_op(&mut module, 1, Some(4)));
        assert_eq!(
            round_trip(&mut module, "mov.b", vec![low_base, r8]),
            [0xcd, 0x18, 0x04]
        );
    }
}
