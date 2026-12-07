#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use core::convert::TryFrom;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 1;

/// Total number of instruction forms exposed by the MOS 6502 backend.
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (MOS 6502 neutral architecture facts; see docs/provenance/cleanroom/mos6502.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room little-endian NMOS 6502 ISA specification covering 151 structured opcode forms across implied, accumulator, immediate, zero-page, absolute, indexed, indirect, and relative modes plus 105 raw preservation byte slots",
    },
    TableProvenance {
        source: "Stratum first-party MOS 6502 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained in docs/provenance/cleanroom/mos6502.toml and docs/provenance/backends/families.json",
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

const FEATURES: &[&str] = &["base", "nmos", "raw"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0xea,
        mnemonic: "nop",
        operands: &[],
        little: &[0xea],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x00,
        mnemonic: "brk",
        operands: &[],
        little: &[0x00],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x60,
        mnemonic: "rts",
        operands: &[],
        little: &[0x60],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for MOS 6502.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Mos6502,
    aliases: &["mos6502", "m6502", "6502"],
    modes: &["nmos6502"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized MOS 6502 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Mos6502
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
        encode_instruction(module, mnemonic, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        decode_instruction(module, bytes)
    }
}

/// Constructs a new MOS 6502 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Implied,
    Accumulator,
    Immediate,
    ZeroPage,
    ZeroPageX,
    ZeroPageY,
    Absolute,
    AbsoluteX,
    AbsoluteY,
    Indirect,
    IndexedIndirect,
    IndirectIndexed,
    Relative,
}

impl Mode {
    const fn len(self) -> usize {
        match self {
            Self::Implied | Self::Accumulator => 1,
            Self::Immediate
            | Self::ZeroPage
            | Self::ZeroPageX
            | Self::ZeroPageY
            | Self::IndexedIndirect
            | Self::IndirectIndexed
            | Self::Relative => 2,
            Self::Absolute | Self::AbsoluteX | Self::AbsoluteY | Self::Indirect => 3,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OpDef {
    mnemonic: &'static str,
    mode: Mode,
    opcode: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexRegister {
    X,
    Y,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CpuRegister {
    A,
    X,
    Y,
}

#[derive(Debug, Clone, Copy)]
enum AddressRequest {
    Implied,
    Accumulator,
    Immediate(i128),
    Direct(i128),
    Indexed { value: i128, index: IndexRegister },
    IndexedIndirect(i128),
    IndirectIndexed(i128),
    Relative(i128),
    Exact { mode: Mode, value: Option<i128> },
}

#[derive(Debug, Clone, Copy)]
struct Selected {
    def: &'static OpDef,
    value: Option<i128>,
}

const DEFS: &[OpDef] = &[
    op("brk", Mode::Implied, 0x00),
    op("ora", Mode::IndexedIndirect, 0x01),
    op("ora", Mode::ZeroPage, 0x05),
    op("asl", Mode::ZeroPage, 0x06),
    op("php", Mode::Implied, 0x08),
    op("ora", Mode::Immediate, 0x09),
    op("asl", Mode::Accumulator, 0x0a),
    op("ora", Mode::Absolute, 0x0d),
    op("asl", Mode::Absolute, 0x0e),
    op("bpl", Mode::Relative, 0x10),
    op("ora", Mode::IndirectIndexed, 0x11),
    op("ora", Mode::ZeroPageX, 0x15),
    op("asl", Mode::ZeroPageX, 0x16),
    op("clc", Mode::Implied, 0x18),
    op("ora", Mode::AbsoluteY, 0x19),
    op("ora", Mode::AbsoluteX, 0x1d),
    op("asl", Mode::AbsoluteX, 0x1e),
    op("jsr", Mode::Absolute, 0x20),
    op("and", Mode::IndexedIndirect, 0x21),
    op("bit", Mode::ZeroPage, 0x24),
    op("and", Mode::ZeroPage, 0x25),
    op("rol", Mode::ZeroPage, 0x26),
    op("plp", Mode::Implied, 0x28),
    op("and", Mode::Immediate, 0x29),
    op("rol", Mode::Accumulator, 0x2a),
    op("bit", Mode::Absolute, 0x2c),
    op("and", Mode::Absolute, 0x2d),
    op("rol", Mode::Absolute, 0x2e),
    op("bmi", Mode::Relative, 0x30),
    op("and", Mode::IndirectIndexed, 0x31),
    op("and", Mode::ZeroPageX, 0x35),
    op("rol", Mode::ZeroPageX, 0x36),
    op("sec", Mode::Implied, 0x38),
    op("and", Mode::AbsoluteY, 0x39),
    op("and", Mode::AbsoluteX, 0x3d),
    op("rol", Mode::AbsoluteX, 0x3e),
    op("rti", Mode::Implied, 0x40),
    op("eor", Mode::IndexedIndirect, 0x41),
    op("eor", Mode::ZeroPage, 0x45),
    op("lsr", Mode::ZeroPage, 0x46),
    op("pha", Mode::Implied, 0x48),
    op("eor", Mode::Immediate, 0x49),
    op("lsr", Mode::Accumulator, 0x4a),
    op("jmp", Mode::Absolute, 0x4c),
    op("eor", Mode::Absolute, 0x4d),
    op("lsr", Mode::Absolute, 0x4e),
    op("bvc", Mode::Relative, 0x50),
    op("eor", Mode::IndirectIndexed, 0x51),
    op("eor", Mode::ZeroPageX, 0x55),
    op("lsr", Mode::ZeroPageX, 0x56),
    op("cli", Mode::Implied, 0x58),
    op("eor", Mode::AbsoluteY, 0x59),
    op("eor", Mode::AbsoluteX, 0x5d),
    op("lsr", Mode::AbsoluteX, 0x5e),
    op("rts", Mode::Implied, 0x60),
    op("adc", Mode::IndexedIndirect, 0x61),
    op("adc", Mode::ZeroPage, 0x65),
    op("ror", Mode::ZeroPage, 0x66),
    op("pla", Mode::Implied, 0x68),
    op("adc", Mode::Immediate, 0x69),
    op("ror", Mode::Accumulator, 0x6a),
    op("jmp", Mode::Indirect, 0x6c),
    op("adc", Mode::Absolute, 0x6d),
    op("ror", Mode::Absolute, 0x6e),
    op("bvs", Mode::Relative, 0x70),
    op("adc", Mode::IndirectIndexed, 0x71),
    op("adc", Mode::ZeroPageX, 0x75),
    op("ror", Mode::ZeroPageX, 0x76),
    op("sei", Mode::Implied, 0x78),
    op("adc", Mode::AbsoluteY, 0x79),
    op("adc", Mode::AbsoluteX, 0x7d),
    op("ror", Mode::AbsoluteX, 0x7e),
    op("sta", Mode::IndexedIndirect, 0x81),
    op("sty", Mode::ZeroPage, 0x84),
    op("sta", Mode::ZeroPage, 0x85),
    op("stx", Mode::ZeroPage, 0x86),
    op("dey", Mode::Implied, 0x88),
    op("txa", Mode::Implied, 0x8a),
    op("sty", Mode::Absolute, 0x8c),
    op("sta", Mode::Absolute, 0x8d),
    op("stx", Mode::Absolute, 0x8e),
    op("bcc", Mode::Relative, 0x90),
    op("sta", Mode::IndirectIndexed, 0x91),
    op("sty", Mode::ZeroPageX, 0x94),
    op("sta", Mode::ZeroPageX, 0x95),
    op("stx", Mode::ZeroPageY, 0x96),
    op("tya", Mode::Implied, 0x98),
    op("sta", Mode::AbsoluteY, 0x99),
    op("txs", Mode::Implied, 0x9a),
    op("sta", Mode::AbsoluteX, 0x9d),
    op("ldy", Mode::Immediate, 0xa0),
    op("lda", Mode::IndexedIndirect, 0xa1),
    op("ldx", Mode::Immediate, 0xa2),
    op("ldy", Mode::ZeroPage, 0xa4),
    op("lda", Mode::ZeroPage, 0xa5),
    op("ldx", Mode::ZeroPage, 0xa6),
    op("tay", Mode::Implied, 0xa8),
    op("lda", Mode::Immediate, 0xa9),
    op("tax", Mode::Implied, 0xaa),
    op("ldy", Mode::Absolute, 0xac),
    op("lda", Mode::Absolute, 0xad),
    op("ldx", Mode::Absolute, 0xae),
    op("bcs", Mode::Relative, 0xb0),
    op("lda", Mode::IndirectIndexed, 0xb1),
    op("ldy", Mode::ZeroPageX, 0xb4),
    op("lda", Mode::ZeroPageX, 0xb5),
    op("ldx", Mode::ZeroPageY, 0xb6),
    op("clv", Mode::Implied, 0xb8),
    op("lda", Mode::AbsoluteY, 0xb9),
    op("tsx", Mode::Implied, 0xba),
    op("ldy", Mode::AbsoluteX, 0xbc),
    op("lda", Mode::AbsoluteX, 0xbd),
    op("ldx", Mode::AbsoluteY, 0xbe),
    op("cpy", Mode::Immediate, 0xc0),
    op("cmp", Mode::IndexedIndirect, 0xc1),
    op("cpy", Mode::ZeroPage, 0xc4),
    op("cmp", Mode::ZeroPage, 0xc5),
    op("dec", Mode::ZeroPage, 0xc6),
    op("iny", Mode::Implied, 0xc8),
    op("cmp", Mode::Immediate, 0xc9),
    op("dex", Mode::Implied, 0xca),
    op("cpy", Mode::Absolute, 0xcc),
    op("cmp", Mode::Absolute, 0xcd),
    op("dec", Mode::Absolute, 0xce),
    op("bne", Mode::Relative, 0xd0),
    op("cmp", Mode::IndirectIndexed, 0xd1),
    op("cmp", Mode::ZeroPageX, 0xd5),
    op("dec", Mode::ZeroPageX, 0xd6),
    op("cld", Mode::Implied, 0xd8),
    op("cmp", Mode::AbsoluteY, 0xd9),
    op("cmp", Mode::AbsoluteX, 0xdd),
    op("dec", Mode::AbsoluteX, 0xde),
    op("cpx", Mode::Immediate, 0xe0),
    op("sbc", Mode::IndexedIndirect, 0xe1),
    op("cpx", Mode::ZeroPage, 0xe4),
    op("sbc", Mode::ZeroPage, 0xe5),
    op("inc", Mode::ZeroPage, 0xe6),
    op("inx", Mode::Implied, 0xe8),
    op("sbc", Mode::Immediate, 0xe9),
    op("nop", Mode::Implied, 0xea),
    op("cpx", Mode::Absolute, 0xec),
    op("sbc", Mode::Absolute, 0xed),
    op("inc", Mode::Absolute, 0xee),
    op("beq", Mode::Relative, 0xf0),
    op("sbc", Mode::IndirectIndexed, 0xf1),
    op("sbc", Mode::ZeroPageX, 0xf5),
    op("inc", Mode::ZeroPageX, 0xf6),
    op("sed", Mode::Implied, 0xf8),
    op("sbc", Mode::AbsoluteY, 0xf9),
    op("sbc", Mode::AbsoluteX, 0xfd),
    op("inc", Mode::AbsoluteX, 0xfe),
];

const fn op(mnemonic: &'static str, mode: Mode, opcode: u8) -> OpDef {
    OpDef {
        mnemonic,
        mode,
        opcode,
    }
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(module, operands);
    }

    let request = request_for_operands(module, mnemonic, operands)?;
    let selected = select_def(mnemonic, request)?;
    encode_selected(selected)
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(opcode) = bytes.first().copied() else {
        return Ok(None);
    };
    let Some(def) = DEFS.iter().find(|def| def.opcode == opcode) else {
        return raw_instruction(module, opcode).map(Some);
    };
    let len = def.mode.len();
    if bytes.len() < len {
        return Ok(None);
    }
    let operands = decoded_operands(module, def.mode, bytes)?;
    decoded_instruction(module, def, operands, bytes, len).map(Some)
}

fn encode_raw(_module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("mos6502 raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value(operand, "mos6502 raw instruction")?;
        bytes.push(masked_byte(value, "mos6502 raw instruction")?);
    }
    Ok(bytes)
}

fn request_for_operands(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<AddressRequest> {
    match operands {
        [] => {
            if has_mode(mnemonic, Mode::Accumulator) {
                Ok(AddressRequest::Accumulator)
            } else {
                Ok(AddressRequest::Implied)
            }
        }
        [Operand::Immediate(expr)] => {
            let value = expr_value(expr, "mos6502 immediate")?;
            if has_mode(mnemonic, Mode::Relative) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Immediate(value))
            }
        }
        [Operand::Expression(expr)] => {
            let value = expr_value(expr, "mos6502 address")?;
            if has_mode(mnemonic, Mode::Relative) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Direct(value))
            }
        }
        [Operand::Memory(memory)] => memory_request(module, memory),
        [Operand::Register(register)] => {
            if register_kind(module, register)? == CpuRegister::A {
                Ok(AddressRequest::Accumulator)
            } else {
                Err(Error::Malformed("mos6502 accumulator operand"))
            }
        }
        [Operand::TargetSpecific { kind, fields }] => {
            target_specific_request(module, *kind, fields)
        }
        _ => Err(Error::Malformed("mos6502 instruction operands")),
    }
}

fn memory_request(module: &AsmModule, memory: &MemoryOperand) -> Result<AddressRequest> {
    if memory.base.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("mos6502 memory operand"));
    }
    let value = match &memory.displacement {
        Some(expr) => expr_value(expr, "mos6502 memory displacement")?,
        None => return Err(Error::Malformed("mos6502 memory displacement")),
    };
    match &memory.index {
        Some(register) => {
            let index = match register_kind(module, register)? {
                CpuRegister::X => IndexRegister::X,
                CpuRegister::Y => IndexRegister::Y,
                CpuRegister::A => return Err(Error::Malformed("mos6502 memory index")),
            };
            Ok(AddressRequest::Indexed { value, index })
        }
        None => Ok(AddressRequest::Direct(value)),
    }
}

fn target_specific_request(
    module: &AsmModule,
    kind: stratum_asm::Symbol,
    fields: &[Operand],
) -> Result<AddressRequest> {
    let kind = module.resolve(kind)?;
    if matches_kind(kind, &["zp", "zeropage", "zero_page"]) {
        return exact_value(Mode::ZeroPage, fields, "mos6502 zero-page operand");
    }
    if matches_kind(kind, &["zpx", "zeropage_x", "zero_page_x"]) {
        return exact_value(Mode::ZeroPageX, fields, "mos6502 zero-page x operand");
    }
    if matches_kind(kind, &["zpy", "zeropage_y", "zero_page_y"]) {
        return exact_value(Mode::ZeroPageY, fields, "mos6502 zero-page y operand");
    }
    if matches_kind(kind, &["abs", "absolute"]) {
        return exact_value(Mode::Absolute, fields, "mos6502 absolute operand");
    }
    if matches_kind(kind, &["absx", "absolute_x"]) {
        return exact_value(Mode::AbsoluteX, fields, "mos6502 absolute x operand");
    }
    if matches_kind(kind, &["absy", "absolute_y"]) {
        return exact_value(Mode::AbsoluteY, fields, "mos6502 absolute y operand");
    }
    if matches_kind(kind, &["rel", "relative"]) {
        return exact_value(Mode::Relative, fields, "mos6502 relative operand");
    }
    if matches_kind(kind, &["ind", "indirect"]) {
        return exact_value(Mode::Indirect, fields, "mos6502 indirect operand");
    }
    if matches_kind(kind, &["xind", "indexed_indirect", "indirect_x"]) {
        let value = indexed_target_value(module, fields, CpuRegister::X, "mos6502 (zp,x)")?;
        return Ok(AddressRequest::IndexedIndirect(value));
    }
    if matches_kind(kind, &["indy", "indirect_indexed", "indirect_y"]) {
        let value = indexed_target_value(module, fields, CpuRegister::Y, "mos6502 (zp),y")?;
        return Ok(AddressRequest::IndirectIndexed(value));
    }
    Err(Error::Malformed("mos6502 target-specific operand"))
}

fn exact_value(mode: Mode, fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    expect_operands(fields, 1, what)?;
    let value = operand_value(operand(fields, 0)?, what)?;
    Ok(AddressRequest::Exact {
        mode,
        value: Some(value),
    })
}

fn indexed_target_value(
    module: &AsmModule,
    fields: &[Operand],
    expected: CpuRegister,
    what: &'static str,
) -> Result<i128> {
    match fields {
        [value] => operand_value(value, what),
        [value, Operand::Register(register)] => {
            if register_kind(module, register)? == expected {
                operand_value(value, what)
            } else {
                Err(Error::Malformed(what))
            }
        }
        _ => Err(Error::Malformed(what)),
    }
}

fn select_def(mnemonic: &str, request: AddressRequest) -> Result<Selected> {
    match request {
        AddressRequest::Implied => selected_exact(mnemonic, Mode::Implied, None),
        AddressRequest::Accumulator => selected_exact(mnemonic, Mode::Accumulator, None),
        AddressRequest::Immediate(value) => selected_exact(mnemonic, Mode::Immediate, Some(value)),
        AddressRequest::Direct(value) => selected_sized(
            mnemonic,
            value,
            Mode::ZeroPage,
            Mode::Absolute,
            "mos6502 address",
        ),
        AddressRequest::Indexed { value, index } => match index {
            IndexRegister::X => selected_sized(
                mnemonic,
                value,
                Mode::ZeroPageX,
                Mode::AbsoluteX,
                "mos6502 indexed address",
            ),
            IndexRegister::Y => selected_sized(
                mnemonic,
                value,
                Mode::ZeroPageY,
                Mode::AbsoluteY,
                "mos6502 indexed address",
            ),
        },
        AddressRequest::IndexedIndirect(value) => {
            selected_exact(mnemonic, Mode::IndexedIndirect, Some(value))
        }
        AddressRequest::IndirectIndexed(value) => {
            selected_exact(mnemonic, Mode::IndirectIndexed, Some(value))
        }
        AddressRequest::Relative(value) => selected_exact(mnemonic, Mode::Relative, Some(value)),
        AddressRequest::Exact { mode, value } => selected_exact(mnemonic, mode, value),
    }
}

fn selected_sized(
    mnemonic: &str,
    value: i128,
    short: Mode,
    long: Mode,
    what: &'static str,
) -> Result<Selected> {
    if zero_page_fits(value)
        && let Some(def) = find_def(mnemonic, short)
    {
        return Ok(Selected {
            def,
            value: Some(value),
        });
    }
    if let Some(def) = find_def(mnemonic, long) {
        return Ok(Selected {
            def,
            value: Some(value),
        });
    }
    if has_mode(mnemonic, short) {
        return Err(Error::ValueOutOfRange(what));
    }
    Err(Error::Unsupported("mos6502 instruction addressing mode"))
}

fn selected_exact(mnemonic: &str, mode: Mode, value: Option<i128>) -> Result<Selected> {
    find_def(mnemonic, mode)
        .map(|def| Selected { def, value })
        .ok_or(Error::Unsupported("mos6502 instruction addressing mode"))
}

fn encode_selected(selected: Selected) -> Result<Vec<u8>> {
    let mut bytes = vec![selected.def.opcode];
    match selected.def.mode {
        Mode::Implied | Mode::Accumulator => {}
        Mode::Immediate => {
            let value = selected_value(selected)?;
            bytes.push(masked_byte(value, "mos6502 immediate operand")?);
        }
        Mode::ZeroPage | Mode::ZeroPageX | Mode::ZeroPageY => {
            let value = selected_value(selected)?;
            bytes.push(zero_page_byte(value, "mos6502 zero-page address")?);
        }
        Mode::IndexedIndirect | Mode::IndirectIndexed => {
            let value = selected_value(selected)?;
            bytes.push(zero_page_byte(value, "mos6502 indirect zero-page address")?);
        }
        Mode::Relative => {
            let value = selected_value(selected)?;
            bytes.push(relative_byte(value, "mos6502 branch displacement")?);
        }
        Mode::Absolute | Mode::AbsoluteX | Mode::AbsoluteY | Mode::Indirect => {
            let value = selected_value(selected)?;
            let address = address_word(value, "mos6502 absolute address")?;
            bytes.extend_from_slice(&word_bytes(address));
        }
    }
    Ok(bytes)
}

fn selected_value(selected: Selected) -> Result<i128> {
    selected
        .value
        .ok_or(Error::Malformed("mos6502 missing operand value"))
}

fn decoded_operands(module: &mut AsmModule, mode: Mode, bytes: &[u8]) -> Result<Vec<Operand>> {
    let operands = match mode {
        Mode::Implied => Vec::new(),
        Mode::Accumulator => vec![decoded_register_operand(module, CpuRegister::A)?],
        Mode::Immediate => {
            let value = i128::from(byte_at(bytes, 1)?);
            vec![Operand::Immediate(Expr::Integer(value))]
        }
        Mode::ZeroPage => vec![decoded_memory(module, None, u16::from(byte_at(bytes, 1)?))?],
        Mode::ZeroPageX => {
            let displacement = u16::from(byte_at(bytes, 1)?);
            let operand = decoded_memory(module, Some(IndexRegister::X), displacement)?;
            vec![operand]
        }
        Mode::ZeroPageY => {
            let displacement = u16::from(byte_at(bytes, 1)?);
            let operand = decoded_memory(module, Some(IndexRegister::Y), displacement)?;
            vec![operand]
        }
        Mode::Absolute => vec![decoded_memory(module, None, word_at(bytes, 1)?)?],
        Mode::AbsoluteX => {
            let displacement = word_at(bytes, 1)?;
            let operand = decoded_memory(module, Some(IndexRegister::X), displacement)?;
            vec![operand]
        }
        Mode::AbsoluteY => {
            let displacement = word_at(bytes, 1)?;
            let operand = decoded_memory(module, Some(IndexRegister::Y), displacement)?;
            vec![operand]
        }
        Mode::Indirect => {
            let value = i128::from(word_at(bytes, 1)?);
            let fields = vec![Operand::Expression(Expr::Integer(value))];
            let operand = decoded_target_specific(module, "indirect", fields)?;
            vec![operand]
        }
        Mode::IndexedIndirect => {
            let register = decoded_register_operand(module, CpuRegister::X)?;
            let value = i128::from(byte_at(bytes, 1)?);
            let fields = vec![Operand::Expression(Expr::Integer(value)), register];
            let operand = decoded_target_specific(module, "indexed_indirect", fields)?;
            vec![operand]
        }
        Mode::IndirectIndexed => {
            let register = decoded_register_operand(module, CpuRegister::Y)?;
            let value = i128::from(byte_at(bytes, 1)?);
            let fields = vec![Operand::Expression(Expr::Integer(value)), register];
            let operand = decoded_target_specific(module, "indirect_indexed", fields)?;
            vec![operand]
        }
        Mode::Relative => {
            let raw = byte_at(bytes, 1)?;
            let value = i8::from_ne_bytes([raw]);
            vec![Operand::Immediate(Expr::Integer(i128::from(value)))]
        }
    };
    Ok(operands)
}

fn decoded_memory(
    module: &mut AsmModule,
    index: Option<IndexRegister>,
    displacement: u16,
) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(i128::from(displacement)));
    memory.index = match index {
        Some(IndexRegister::X) => Some(decoded_register(module, CpuRegister::X)?),
        Some(IndexRegister::Y) => Some(decoded_register(module, CpuRegister::Y)?),
        None => None,
    };
    Ok(Operand::Memory(memory))
}

fn decoded_target_specific(
    module: &mut AsmModule,
    kind: &str,
    fields: Vec<Operand>,
) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields,
    })
}

fn decoded_register_operand(module: &mut AsmModule, register: CpuRegister) -> Result<Operand> {
    Ok(Operand::Register(decoded_register(module, register)?))
}

fn decoded_register(module: &mut AsmModule, register: CpuRegister) -> Result<Register> {
    Ok(Register {
        name: module.intern(register.name())?,
        class: Some(module.intern(register.class_name())?),
        index: Some(register.index()),
    })
}

fn decoded_instruction(
    module: &mut AsmModule,
    def: &OpDef,
    operands: Vec<Operand>,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(u32::from(def.opcode), module.intern(def.mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("mos6502 instruction length"))?
            .to_vec(),
        canonical: true,
    });
    Ok((instruction, len))
}

fn raw_instruction(module: &mut AsmModule, opcode: u8) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(opcode))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![opcode],
        canonical: true,
    });
    Ok((instruction, 1))
}

fn find_def(mnemonic: &str, mode: Mode) -> Option<&'static OpDef> {
    DEFS.iter()
        .find(|def| def.mode == mode && def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn has_mode(mnemonic: &str, mode: Mode) -> bool {
    find_def(mnemonic, mode).is_some()
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".byte", ".db", ".inst"])
}

fn register_kind(module: &AsmModule, register: &Register) -> Result<CpuRegister> {
    let name = module.resolve(register.name)?;
    if let Some(kind) = register_name(name) {
        return Ok(kind);
    }
    if let (Some(class), Some(index)) = (register.class, register.index) {
        let class = module.resolve(class)?;
        if matches_kind(class, &["accumulator", "acc", "a"]) && index == 0 {
            return Ok(CpuRegister::A);
        }
        if matches_kind(class, &["index", "idx"]) {
            return match index {
                0 => Ok(CpuRegister::X),
                1 => Ok(CpuRegister::Y),
                _ => Err(Error::ValueOutOfRange("mos6502 register")),
            };
        }
    }
    Err(Error::Malformed("mos6502 register"))
}

fn register_name(name: &str) -> Option<CpuRegister> {
    let name = name.trim_start_matches(['%', '$']);
    if matches_kind(name, &["a", "acc", "accumulator"]) {
        Some(CpuRegister::A)
    } else if name.eq_ignore_ascii_case("x") {
        Some(CpuRegister::X)
    } else if name.eq_ignore_ascii_case("y") {
        Some(CpuRegister::Y)
    } else {
        None
    }
}

impl CpuRegister {
    const fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::X => "x",
            Self::Y => "y",
        }
    }

    const fn class_name(self) -> &'static str {
        match self {
            Self::A => "accumulator",
            Self::X | Self::Y => "index",
        }
    }

    const fn index(self) -> u16 {
        match self {
            Self::A | Self::X => 0,
            Self::Y => 1,
        }
    }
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
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn masked_byte(value: i128, what: &'static str) -> Result<u8> {
    if !(-128..=255).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    u8::try_from(value & 0xff)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

fn relative_byte(value: i128, what: &'static str) -> Result<u8> {
    i8::try_from(value)
        .map(|value| value.to_ne_bytes()[0])
        .map_err(|_| Error::ValueOutOfRange(what))
}

fn zero_page_byte(value: i128, what: &'static str) -> Result<u8> {
    if zero_page_fits(value) {
        u8::try_from(value).ok().ok_or(Error::ValueOutOfRange(what))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn zero_page_fits(value: i128) -> bool {
    u8::try_from(value).is_ok()
}

fn address_word(value: i128, what: &'static str) -> Result<u16> {
    if (0..=i128::from(u16::MAX)).contains(&value) {
        u16::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange(what))
    } else {
        Err(Error::ValueOutOfRange(what))
    }
}

fn word_bytes(value: u16) -> [u8; 2] {
    value.to_le_bytes()
}

fn byte_at(bytes: &[u8], index: usize) -> Result<u8> {
    bytes
        .get(index)
        .copied()
        .ok_or(Error::ValueOutOfRange("mos6502 instruction length"))
}

fn word_at(bytes: &[u8], index: usize) -> Result<u16> {
    let lo = byte_at(bytes, index)?;
    let hi = byte_at(bytes, index.saturating_add(1))?;
    Ok(u16::from_le_bytes([lo, hi]))
}

fn matches_kind(name: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| name.eq_ignore_ascii_case(choice))
}

fn operand(operands: &[Operand], index: usize) -> Result<&Operand> {
    operands
        .get(index)
        .ok_or(Error::Malformed("mos6502 instruction operand"))
}

fn expect_operands(operands: &[Operand], expected: usize, what: &'static str) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::Malformed(what))
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "test helpers unwrap fixture construction failures"
)]
#[expect(
    clippy::similar_names,
    reason = "negative fixtures use deliberately similar names"
)]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustive MOS 6502 helper coverage stays in one test module"
)]
mod tests {
    use super::{DEFS, Mode, backend};
    use crate::{CpuRegister, IndexRegister};
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSectionId, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand,
        Register, TargetBackend,
    };

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test helper expected Ok")
    }

    fn some<T>(option: Option<T>) -> T {
        option.expect("test helper expected Some")
    }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::Mos6502))
    }

    fn target_operand(module: &mut AsmModule, kind: &str, value: i128) -> Operand {
        Operand::TargetSpecific {
            kind: must(module.intern(kind)),
            fields: vec![Operand::Expression(Expr::Integer(value))],
        }
    }

    fn register_value(module: &mut AsmModule, register: CpuRegister) -> Register {
        Register {
            name: must(module.intern(register.name())),
            class: Some(must(module.intern(register.class_name()))),
            index: Some(register.index()),
        }
    }

    fn register_operand(module: &mut AsmModule, register: CpuRegister) -> Operand {
        Operand::Register(register_value(module, register))
    }

    fn memory_operand(
        module: &mut AsmModule,
        value: i128,
        index: Option<IndexRegister>,
    ) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.displacement = Some(Expr::Integer(value));
        memory.index = match index {
            Some(IndexRegister::X) => Some(register_value(module, CpuRegister::X)),
            Some(IndexRegister::Y) => Some(register_value(module, CpuRegister::Y)),
            None => None,
        };
        Operand::Memory(memory)
    }

    fn operands_for_mode(module: &mut AsmModule, mode: Mode) -> Vec<Operand> {
        match mode {
            Mode::Implied => Vec::new(),
            Mode::Accumulator => vec![register_operand(module, CpuRegister::A)],
            Mode::Immediate => vec![Operand::Immediate(Expr::Integer(0x44))],
            Mode::ZeroPage => vec![target_operand(module, "zp", 0x12)],
            Mode::ZeroPageX => vec![target_operand(module, "zpx", 0x12)],
            Mode::ZeroPageY => vec![target_operand(module, "zpy", 0x12)],
            Mode::Absolute => vec![target_operand(module, "abs", 0x1234)],
            Mode::AbsoluteX => vec![target_operand(module, "absx", 0x1234)],
            Mode::AbsoluteY => vec![target_operand(module, "absy", 0x1234)],
            Mode::Indirect => vec![target_operand(module, "indirect", 0x1234)],
            Mode::IndexedIndirect => vec![target_operand(module, "indexed_indirect", 0x12)],
            Mode::IndirectIndexed => vec![target_operand(module, "indirect_indexed", 0x12)],
            Mode::Relative => vec![Operand::Immediate(Expr::Integer(-2))],
        }
    }

    fn bytes_for_mode(mode: Mode, opcode: u8) -> Vec<u8> {
        let mut bytes = vec![opcode];
        match mode {
            Mode::Implied | Mode::Accumulator => {}
            Mode::Immediate => bytes.push(0x44),
            Mode::ZeroPage
            | Mode::ZeroPageX
            | Mode::ZeroPageY
            | Mode::IndexedIndirect
            | Mode::IndirectIndexed => bytes.push(0x12),
            Mode::Relative => bytes.push(0xfe),
            Mode::Absolute | Mode::AbsoluteX | Mode::AbsoluteY | Mode::Indirect => {
                bytes.extend_from_slice(&[0x34, 0x12]);
            }
        }
        bytes
    }

    #[test]
    fn all_documented_opcodes_are_unique() {
        assert_eq!(DEFS.len(), 151);
        let mut seen = [false; 256];
        for def in DEFS {
            let slot = some(seen.get_mut(usize::from(def.opcode)));
            assert!(!*slot, "duplicate opcode {:02x}", def.opcode);
            *slot = true;
        }
    }

    #[test]
    fn every_documented_form_encodes_to_table_opcode() {
        let backend = backend();
        let mut module = module();
        for def in DEFS {
            let mut instruction = Instruction::new(0, must(module.intern(def.mnemonic)));
            instruction.operands = operands_for_mode(&mut module, def.mode);
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, bytes_for_mode(def.mode, def.opcode));
        }
    }

    #[test]
    fn every_documented_opcode_decodes_structurally() {
        let backend = backend();
        let mut module = module();
        for def in DEFS {
            let bytes = bytes_for_mode(def.mode, def.opcode);
            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, def.mode.len());
            assert_eq!(decoded.opcode, u32::from(def.opcode));
            assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
        }
    }

    #[test]
    fn all_opcode_slots_follow_the_documented_or_raw_policy() {
        let backend = backend();
        let mut module = module();
        let mut documented = 0;
        let mut raw = 0;

        for opcode in u8::MIN..=u8::MAX {
            if let Some(def) = DEFS.iter().find(|def| def.opcode == opcode) {
                documented += 1;
                let bytes = bytes_for_mode(def.mode, opcode);
                let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
                assert_eq!(len, def.mode.len());
                assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
                assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
            } else {
                raw += 1;
                let (decoded, len) = some(must(backend.decode_instruction(&mut module, &[opcode])));
                assert_eq!(len, 1);
                assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
                assert_eq!(
                    must(backend.encode_instruction(&module, &decoded)),
                    [opcode]
                );
            }
        }

        assert_eq!(documented, 151);
        assert_eq!(raw, 105);
    }

    #[test]
    fn addressing_selection_prefers_zero_page_and_uses_absolute_when_needed() {
        let backend = backend();
        let mut module = module();
        let lda = must(module.intern("lda"));

        let mut instruction = Instruction::new(0, lda);
        instruction.operands = vec![memory_operand(&mut module, 0x10, None)];
        assert_eq!(
            must(backend.encode_instruction(&module, &instruction)),
            [0xa5, 0x10]
        );

        let mut instruction = Instruction::new(0, lda);
        instruction.operands = vec![memory_operand(&mut module, 0x1234, None)];
        assert_eq!(
            must(backend.encode_instruction(&module, &instruction)),
            [0xad, 0x34, 0x12]
        );
    }

    #[test]
    fn target_specific_operand_can_force_absolute_low_address() {
        let backend = backend();
        let mut module = module();
        let mut instruction = Instruction::new(0, must(module.intern("lda")));
        instruction.operands = vec![target_operand(&mut module, "abs", 0x12)];
        assert_eq!(
            must(backend.encode_instruction(&module, &instruction)),
            [0xad, 0x12, 0x00]
        );
    }

    #[test]
    fn raw_unknown_opcode_round_trips() {
        let backend = backend();
        let mut module = module();
        let (decoded, len) = some(must(backend.decode_instruction(&mut module, &[0x02])));
        assert_eq!(len, 1);
        assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
        assert_eq!(must(backend.encode_instruction(&module, &decoded)), [0x02]);
    }

    #[test]
    fn helper_edges_are_covered() {
        let backend = backend();
        let mut module = module();
        assert_eq!(backend.family(), IsaFamily::Mos6502);
        assert_eq!(backend.instruction_count(), super::INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().family, IsaFamily::Mos6502);

        let custom = super::op("custom", Mode::Implied, 0xff);
        assert_eq!(custom.mnemonic, "custom");
        assert_eq!(custom.opcode, 0xff);

        let nop = must(module.intern("nop"));
        let mut preserved = Instruction::new(0, nop);
        preserved.encoding = Some(stratum_asm::InstructionEncoding {
            bytes: vec![0xaa],
            canonical: false,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &preserved)),
            [0xaa]
        );

        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0x20])).is_none());

        let insn = must(module.intern("insn"));
        let mut raw = Instruction::new(0, insn);
        raw.operands = vec![
            Operand::Immediate(Expr::Integer(-1)),
            Operand::Expression(Expr::Integer(0x80)),
        ];
        assert_eq!(
            must(backend.encode_instruction(&module, &raw)),
            [0xff, 0x80]
        );

        raw.operands = Vec::new();
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![register_operand(&mut module, CpuRegister::A)];
        assert!(backend.encode_instruction(&module, &raw).is_err());

        let asl = must(module.intern("asl"));
        let accumulator = Instruction::new(0, asl);
        assert_eq!(
            must(backend.encode_instruction(&module, &accumulator)),
            [0x0a]
        );

        let bpl = must(module.intern("bpl"));
        let mut branch = Instruction::new(0, bpl);
        branch.operands = vec![Operand::Expression(Expr::Integer(-2))];
        assert_eq!(
            must(backend.encode_instruction(&module, &branch)),
            [0x10, 0xfe]
        );

        let lda = must(module.intern("lda"));
        let mut direct = Instruction::new(0, lda);
        direct.operands = vec![Operand::Expression(Expr::Integer(0x34))];
        assert_eq!(
            must(backend.encode_instruction(&module, &direct)),
            [0xa5, 0x34]
        );
        direct.operands = vec![Operand::Expression(Expr::Integer(0x1234))];
        assert_eq!(
            must(backend.encode_instruction(&module, &direct)),
            [0xad, 0x34, 0x12]
        );
        direct.operands = vec![
            Operand::Expression(Expr::Integer(0)),
            Operand::Expression(Expr::Integer(1)),
        ];
        assert!(backend.encode_instruction(&module, &direct).is_err());

        let mut not_accumulator = Instruction::new(0, asl);
        not_accumulator.operands = vec![register_operand(&mut module, CpuRegister::X)];
        assert!(
            backend
                .encode_instruction(&module, &not_accumulator)
                .is_err()
        );

        let mut bad_memory = MemoryOperand::new();
        bad_memory.base = Some(register_value(&mut module, CpuRegister::X));
        bad_memory.displacement = Some(Expr::Integer(0));
        let mut bad_memory_instruction = Instruction::new(0, lda);
        bad_memory_instruction.operands = vec![Operand::Memory(bad_memory)];
        assert!(
            backend
                .encode_instruction(&module, &bad_memory_instruction)
                .is_err()
        );

        let mut scaled_memory = MemoryOperand::new();
        scaled_memory.scale = 2;
        scaled_memory.displacement = Some(Expr::Integer(0));
        bad_memory_instruction.operands = vec![Operand::Memory(scaled_memory)];
        assert!(
            backend
                .encode_instruction(&module, &bad_memory_instruction)
                .is_err()
        );

        let mut missing_displacement = MemoryOperand::new();
        missing_displacement.index = Some(register_value(&mut module, CpuRegister::X));
        bad_memory_instruction.operands = vec![Operand::Memory(missing_displacement)];
        assert!(
            backend
                .encode_instruction(&module, &bad_memory_instruction)
                .is_err()
        );

        let mut indexed = Instruction::new(0, lda);
        indexed.operands = vec![memory_operand(&mut module, 0x12, Some(IndexRegister::X))];
        assert_eq!(
            must(backend.encode_instruction(&module, &indexed)),
            [0xb5, 0x12]
        );
        indexed.operands = vec![memory_operand(&mut module, 0x1234, Some(IndexRegister::X))];
        assert_eq!(
            must(backend.encode_instruction(&module, &indexed)),
            [0xbd, 0x34, 0x12]
        );
        indexed.operands = vec![memory_operand(&mut module, 0x12, Some(IndexRegister::Y))];
        assert_eq!(
            must(backend.encode_instruction(&module, &indexed)),
            [0xb9, 0x12, 0x00]
        );

        let mut a_index = MemoryOperand::new();
        a_index.displacement = Some(Expr::Integer(0));
        a_index.index = Some(register_value(&mut module, CpuRegister::A));
        indexed.operands = vec![Operand::Memory(a_index)];
        assert!(backend.encode_instruction(&module, &indexed).is_err());

        let bad_kind = Operand::TargetSpecific {
            kind: must(module.intern("bad")),
            fields: vec![Operand::Expression(Expr::Integer(0))],
        };
        indexed.operands = vec![bad_kind];
        assert!(backend.encode_instruction(&module, &indexed).is_err());

        let rel = target_operand(&mut module, "rel", -2);
        branch.operands = vec![rel];
        assert_eq!(
            must(backend.encode_instruction(&module, &branch)),
            [0x10, 0xfe]
        );

        let value = Operand::Expression(Expr::Integer(0x12));
        let xind = Operand::TargetSpecific {
            kind: must(module.intern("xind")),
            fields: vec![value.clone(), register_operand(&mut module, CpuRegister::X)],
        };
        let mut adc = Instruction::new(0, must(module.intern("adc")));
        adc.operands = vec![xind];
        assert_eq!(
            must(backend.encode_instruction(&module, &adc)),
            [0x61, 0x12]
        );

        let wrong_xind = Operand::TargetSpecific {
            kind: must(module.intern("xind")),
            fields: vec![value.clone(), register_operand(&mut module, CpuRegister::Y)],
        };
        adc.operands = vec![wrong_xind];
        assert!(backend.encode_instruction(&module, &adc).is_err());

        let bad_xind = Operand::TargetSpecific {
            kind: must(module.intern("xind")),
            fields: vec![value.clone(), value.clone(), value],
        };
        adc.operands = vec![bad_xind];
        assert!(backend.encode_instruction(&module, &adc).is_err());

        assert!(super::selected_sized("nop", 0, Mode::ZeroPage, Mode::Absolute, "sized").is_err());
        assert!(
            super::selected_sized("bpl", 0x100, Mode::Relative, Mode::Absolute, "sized").is_err()
        );
        assert!(super::selected_exact("lda", Mode::Implied, None).is_err());
        let immediate_def = some(DEFS.iter().find(|def| def.mode == Mode::Immediate));
        assert!(
            super::encode_selected(super::Selected {
                def: immediate_def,
                value: None
            })
            .is_err()
        );

        let class = Some(must(module.intern("index")));
        let accumulator_class = Some(must(module.intern("acc")));
        let class_accumulator = Register {
            name: must(module.intern("custom")),
            class: accumulator_class,
            index: Some(0),
        };
        assert_eq!(
            must(super::register_kind(&module, &class_accumulator)),
            CpuRegister::A
        );
        let bad_accumulator = Register {
            name: must(module.intern("custom")),
            class: accumulator_class,
            index: Some(1),
        };
        assert!(super::register_kind(&module, &bad_accumulator).is_err());
        let class_x = Register {
            name: must(module.intern("custom")),
            class,
            index: Some(0),
        };
        assert_eq!(
            must(super::register_kind(&module, &class_x)),
            CpuRegister::X
        );
        let class_y = Register {
            name: must(module.intern("custom")),
            class,
            index: Some(1),
        };
        assert_eq!(
            must(super::register_kind(&module, &class_y)),
            CpuRegister::Y
        );
        let bad_index = Register {
            name: must(module.intern("custom")),
            class,
            index: Some(2),
        };
        assert!(super::register_kind(&module, &bad_index).is_err());
        let other_class = Register {
            name: must(module.intern("custom")),
            class: Some(must(module.intern("other"))),
            index: Some(0),
        };
        assert!(super::register_kind(&module, &other_class).is_err());
        let no_register = Register {
            name: must(module.intern("custom")),
            class: None,
            index: None,
        };
        assert!(super::register_kind(&module, &no_register).is_err());
        assert_eq!(super::register_name("%acc"), Some(CpuRegister::A));
        assert_eq!(super::register_name("$x"), Some(CpuRegister::X));
        assert_eq!(super::register_name("y"), Some(CpuRegister::Y));
        assert_eq!(super::register_name("sp"), None);

        assert!(super::operand_value(&Operand::Memory(MemoryOperand::new()), "value").is_err());
        let section = Expr::SectionOffset {
            section: AsmSectionId::from_raw(0),
            offset: 7,
        };
        assert_eq!(must(super::expr_value(&section, "section")), 7);
        assert!(super::expr_value(&Expr::Symbol(must(module.intern("label"))), "symbol").is_err());
        assert!(super::masked_byte(-129, "byte").is_err());
        assert_eq!(must(super::relative_byte(-128, "relative")), 0x80);
        assert_eq!(must(super::relative_byte(127, "relative")), 0x7f);
        assert!(super::relative_byte(-129, "relative").is_err());
        assert!(super::relative_byte(128, "relative").is_err());
        assert!(super::zero_page_byte(0x100, "zero page").is_err());
        assert!(super::address_word(i128::from(u16::MAX) + 1, "address").is_err());
        assert!(super::byte_at(&[], 0).is_err());
        assert!(super::word_at(&[0], 0).is_err());
        assert!(super::operand(&[], 0).is_err());
        assert!(super::expect_operands(&[], 1, "operands").is_err());
    }
}
