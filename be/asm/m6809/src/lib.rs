#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod generated;

use alloc::vec;
use alloc::vec::Vec;

use generated::{DEFS, DOCUMENTED_OPCODES};
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, Symbol, TableProvenance,
    TargetBackend,
};

const RAW_FORMS: usize = 1;

/// Total number of instruction forms exposed by the Motorola 6809 backend.
pub const INSTRUCTION_FORMS: usize = DOCUMENTED_OPCODES + RAW_FORMS;

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Motorola 6809 neutral architecture facts; see docs/provenance/cleanroom/m6809.toml and AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-04; clean-room MC6809/MC6809E primary, page-2 (0x10), and page-3 (0x11) ISA specification covering 268 structured forms, 217 indexed postbytes, 52 EXG/TFR pairs, and 498 raw slots",
    },
    TableProvenance {
        source: "Stratum first-party M6809 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-04; neutral clean-room specification facts and validation evidence are maintained in docs/provenance/cleanroom/m6809.toml and docs/provenance/backends/families.json",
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

const FEATURES: &[&str] = &["base", "indexed", "raw"];

/// Compatibility seed table for callers that inspect checked-in smoke forms directly.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x12,
        mnemonic: "nop",
        operands: &[],
        little: &[0x12],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x39,
        mnemonic: "rts",
        operands: &[],
        little: &[0x39],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x3f,
        mnemonic: "swi",
        operands: &[],
        little: &[0x3f],
        big: None,
    },
];

/// Family metadata (aliases, modes, features, and provenance) for Motorola 6809.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::M6809,
    aliases: &["m6809", "mc6809", "6809", "motorola6809", "motorola-6809"],
    modes: &["mc6809", "m6809", "mc6809e", "m6809e"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Zero-sized Motorola 6809 assembly backend implementing `stratum_asm::TargetBackend`.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the `IsaFamily` handled by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::M6809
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

/// Constructs a new Motorola 6809 [`Backend`] instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Primary,
    Page2,
    Page3,
}

impl Page {
    const fn prefix(self) -> Option<u8> {
        match self {
            Self::Primary => None,
            Self::Page2 => Some(0x10),
            Self::Page3 => Some(0x11),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Inherent,
    Immediate8,
    Immediate16,
    Direct,
    Indexed,
    Extended,
    Relative8,
    Relative16,
    RegisterPair,
    StackMask,
}

impl Mode {
    const fn fixed_operand_len(self) -> Option<usize> {
        match self {
            Self::Inherent => Some(0),
            Self::Immediate8
            | Self::Direct
            | Self::Relative8
            | Self::RegisterPair
            | Self::StackMask => Some(1),
            Self::Immediate16 | Self::Extended | Self::Relative16 => Some(2),
            Self::Indexed => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct OpDef {
    page: Page,
    mnemonic: &'static str,
    mode: Mode,
    opcode: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegisterKind {
    A,
    B,
    D,
    X,
    Y,
    U,
    S,
    Pc,
    Dp,
    Cc,
}

#[derive(Debug, Clone, Copy)]
struct IndexedEncoding {
    postbyte: u8,
    extra: Option<i128>,
}

#[derive(Debug, Clone, Copy)]
enum AddressRequest {
    Inherent,
    Register(RegisterKind),
    Immediate(i128),
    Address(i128),
    Indexed(IndexedEncoding),
    Relative(i128),
    RegisterPair(RegisterKind, RegisterKind),
    StackMask(u8),
    Exact { mode: Mode, value: ExactValue },
}

#[derive(Debug, Clone, Copy)]
enum ExactValue {
    None,
    Scalar(i128),
    Indexed(IndexedEncoding),
    Pair(u8),
    Mask(u8),
}

#[derive(Debug, Clone, Copy)]
struct Selected {
    def: &'static OpDef,
    value: ExactValue,
}

const fn def(page: Page, mnemonic: &'static str, mode: Mode, opcode: u8) -> OpDef {
    OpDef {
        page,
        mnemonic,
        mode,
        opcode,
    }
}

fn encode_instruction(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<Vec<u8>> {
    if is_raw_mnemonic(mnemonic) {
        return encode_raw(operands);
    }

    let request = request_for_operands(module, mnemonic, operands)?;
    let selected = select_def(mnemonic, request)?;
    encode_selected(selected)
}

fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(first) = bytes.first().copied() else {
        return Ok(None);
    };

    let (page, opcode, opcode_index) = match first {
        0x10 | 0x11 => {
            let Some(opcode) = bytes.get(1).copied() else {
                return Ok(None);
            };
            let page = if first == 0x10 {
                Page::Page2
            } else {
                Page::Page3
            };
            (page, opcode, 1)
        }
        opcode => (Page::Primary, opcode, 0),
    };

    let Some(def) = find_def_by_opcode(page, opcode) else {
        let len = if page == Page::Primary { 1 } else { 2 };
        let raw = bytes
            .get(..len)
            .ok_or(Error::Malformed("m6809 raw instruction length"))?;
        return raw_instruction(module, raw).map(Some);
    };

    let operand_index = opcode_index + 1;
    let indexed_operand_len = if def.mode == Mode::Indexed {
        let Some(postbyte) = bytes.get(operand_index).copied() else {
            return Ok(None);
        };
        if !indexed_postbyte_valid(postbyte) {
            let raw = bytes
                .get(..=operand_index)
                .ok_or(Error::Malformed("m6809 raw indexed instruction length"))?;
            return raw_instruction(module, raw).map(Some);
        }
        Some(1 + indexed_extra_len(postbyte))
    } else {
        None
    };
    if def.mode == Mode::RegisterPair {
        let Some(postbyte) = bytes.get(operand_index).copied() else {
            return Ok(None);
        };
        if !register_pair_postbyte_valid(postbyte) {
            let raw = bytes.get(..=operand_index).ok_or(Error::Malformed(
                "m6809 raw register-pair instruction length",
            ))?;
            return raw_instruction(module, raw).map(Some);
        }
    }
    let operand_len =
        indexed_operand_len.unwrap_or_else(|| def.mode.fixed_operand_len().unwrap_or(0));
    let len = operand_index + operand_len;
    if bytes.len() < len {
        return Ok(None);
    }

    let operands = decoded_operands(module, def, bytes, operand_index)?;
    decoded_instruction(module, def, operands, bytes, len).map(Some)
}

fn encode_raw(operands: &[Operand]) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("m6809 raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value_without_module(operand, "m6809 raw instruction")?;
        bytes.push(byte_value(value, "m6809 raw instruction")?);
    }
    Ok(bytes)
}

fn request_for_operands(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<AddressRequest> {
    if is_stack_mnemonic(mnemonic) {
        return stack_request(module, mnemonic, operands);
    }

    match operands {
        [] => Ok(AddressRequest::Inherent),
        [Operand::Immediate(expr)] => {
            let value = expr_value(module, expr, "m6809 immediate")?;
            if has_relative_mode(mnemonic) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Immediate(value))
            }
        }
        [Operand::Expression(expr)] => {
            let value = expr_value(module, expr, "m6809 expression")?;
            if has_relative_mode(mnemonic) {
                Ok(AddressRequest::Relative(value))
            } else {
                Ok(AddressRequest::Address(value))
            }
        }
        [Operand::Memory(memory)] => memory_request(module, memory),
        [Operand::Register(register)] => {
            Ok(AddressRequest::Register(register_kind(module, register)?))
        }
        [Operand::Register(left), Operand::Register(right)]
            if has_mode(mnemonic, Mode::RegisterPair) =>
        {
            Ok(AddressRequest::RegisterPair(
                register_kind(module, left)?,
                register_kind(module, right)?,
            ))
        }
        [Operand::TargetSpecific { kind, fields }] => {
            target_specific_request(module, *kind, fields)
        }
        _ => Err(Error::Malformed("m6809 instruction operands")),
    }
}

fn stack_request(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<AddressRequest> {
    if let [Operand::TargetSpecific { kind, fields }] = operands {
        let kind = module.resolve(*kind)?;
        if matches_kind(kind, &["mask", "stackmask", "stack_mask"]) {
            let [operand] = fields.as_slice() else {
                return Err(Error::Malformed("m6809 stack mask operand"));
            };
            let value = operand_value_without_module(operand, "m6809 stack mask operand")?;
            let mask = byte_value(value, "m6809 stack mask operand")?;
            return Ok(AddressRequest::StackMask(mask));
        }
    }

    let mut mask = 0u8;
    for operand in operands {
        let Operand::Register(register) = operand else {
            return Err(Error::Malformed("m6809 stack register list"));
        };
        mask |= stack_bit(
            mnemonic,
            register_kind(module, register)?,
            "m6809 stack register list",
        )?;
    }
    Ok(AddressRequest::StackMask(mask))
}

fn memory_request(module: &AsmModule, memory: &MemoryOperand) -> Result<AddressRequest> {
    if memory.scale != 1 {
        return Err(Error::Unsupported("m6809 memory operand"));
    }

    match (&memory.base, &memory.index) {
        (None, None) => {
            let Some(displacement) = &memory.displacement else {
                return Err(Error::Malformed("m6809 memory displacement"));
            };
            let value = expr_value(module, displacement, "m6809 memory displacement")?;
            Ok(AddressRequest::Address(value))
        }
        (Some(register), None) | (None, Some(register)) => {
            let register = register_kind(module, register)?;
            indexed_base_request(module, memory.displacement.as_ref(), register)
        }
        (Some(base), Some(index)) => {
            let base = register_kind(module, base)?;
            let index = register_kind(module, index)?;
            indexed_accumulator_request(base, index)
        }
    }
}

fn indexed_base_request(
    module: &AsmModule,
    displacement: Option<&Expr>,
    register: RegisterKind,
) -> Result<AddressRequest> {
    let value = match displacement {
        Some(expr) => Some(expr_value(module, expr, "m6809 indexed displacement")?),
        None => None,
    };
    if let Some(value) = value
        && !(-32_768..=32_767).contains(&value)
    {
        return Err(Error::ValueOutOfRange("m6809 indexed displacement"));
    }
    if register == RegisterKind::Pc {
        let value = value.ok_or(Error::Malformed("m6809 pcr displacement"))?;
        return Ok(AddressRequest::Indexed(pc_relative_indexed(value)));
    }
    let base = index_base_bits(register)?;
    Ok(AddressRequest::Indexed(register_offset_indexed(
        base, value,
    )))
}

fn indexed_accumulator_request(base: RegisterKind, index: RegisterKind) -> Result<AddressRequest> {
    let base = index_base_bits(base)?;
    let low = match index {
        RegisterKind::A => 0x06,
        RegisterKind::B => 0x05,
        RegisterKind::D => 0x0b,
        _ => return Err(Error::Malformed("m6809 indexed accumulator")),
    };
    Ok(AddressRequest::Indexed(IndexedEncoding {
        postbyte: 0x80 | base | low,
        extra: None,
    }))
}

fn target_specific_request(
    module: &AsmModule,
    kind: Symbol,
    fields: &[Operand],
) -> Result<AddressRequest> {
    let kind = module.resolve(kind)?;
    if matches_kind(kind, &["direct", "dir"]) {
        return exact_scalar(Mode::Direct, fields, "m6809 direct operand");
    }
    if matches_kind(kind, &["extended", "ext"]) {
        return exact_scalar(Mode::Extended, fields, "m6809 extended operand");
    }
    if matches_kind(kind, &["relative", "rel", "rel8", "relative8"]) {
        return exact_scalar(Mode::Relative8, fields, "m6809 relative operand");
    }
    if matches_kind(kind, &["long_relative", "lrel", "rel16", "relative16"]) {
        return exact_scalar(Mode::Relative16, fields, "m6809 long relative operand");
    }
    if matches_kind(kind, &["imm8", "immediate8"]) {
        return exact_scalar(Mode::Immediate8, fields, "m6809 8-bit immediate operand");
    }
    if matches_kind(kind, &["imm16", "immediate16"]) {
        return exact_scalar(Mode::Immediate16, fields, "m6809 16-bit immediate operand");
    }
    if matches_kind(kind, &["indexed", "idx"]) {
        return exact_indexed(fields, "m6809 indexed operand");
    }
    if matches_kind(kind, &["pair", "register_pair", "regpair"]) {
        return exact_pair(fields, "m6809 register pair operand");
    }
    if matches_kind(kind, &["mask", "stackmask", "stack_mask"]) {
        return exact_mask(fields, "m6809 stack mask operand");
    }
    Err(Error::Malformed("m6809 target-specific operand"))
}

fn exact_scalar(mode: Mode, fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    let [operand] = fields else {
        return Err(Error::Malformed(what));
    };
    Ok(AddressRequest::Exact {
        mode,
        value: ExactValue::Scalar(operand_value_without_module(operand, what)?),
    })
}

fn exact_indexed(fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    let [postbyte, extra @ ..] = fields else {
        return Err(Error::Malformed(what));
    };
    let postbyte = byte_value(operand_value_without_module(postbyte, what)?, what)?;
    if !indexed_postbyte_valid(postbyte) {
        return Err(Error::Unsupported("m6809 undefined indexed postbyte"));
    }
    let expected = indexed_extra_len(postbyte);
    let value = match (expected, extra) {
        (0, []) => None,
        (1 | 2, [operand]) => Some(operand_value_without_module(operand, what)?),
        _ => return Err(Error::Malformed(what)),
    };
    Ok(AddressRequest::Exact {
        mode: Mode::Indexed,
        value: ExactValue::Indexed(IndexedEncoding {
            postbyte,
            extra: value,
        }),
    })
}

fn exact_pair(fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    let [operand] = fields else {
        return Err(Error::Malformed(what));
    };
    let postbyte = byte_value(operand_value_without_module(operand, what)?, what)?;
    if !register_pair_postbyte_valid(postbyte) {
        return Err(Error::Unsupported("m6809 undefined register pair"));
    }
    Ok(AddressRequest::Exact {
        mode: Mode::RegisterPair,
        value: ExactValue::Pair(postbyte),
    })
}

fn exact_mask(fields: &[Operand], what: &'static str) -> Result<AddressRequest> {
    let [operand] = fields else {
        return Err(Error::Malformed(what));
    };
    let mask = byte_value(operand_value_without_module(operand, what)?, what)?;
    Ok(AddressRequest::Exact {
        mode: Mode::StackMask,
        value: ExactValue::Mask(mask),
    })
}

fn select_def(mnemonic: &str, request: AddressRequest) -> Result<Selected> {
    match request {
        AddressRequest::Inherent => selected_exact(mnemonic, Mode::Inherent, ExactValue::None),
        AddressRequest::Register(register) => {
            let mnemonic = register_mnemonic(mnemonic, register)?;
            selected_exact(mnemonic, Mode::Inherent, ExactValue::None)
        }
        AddressRequest::Immediate(value) => selected_immediate(mnemonic, value),
        AddressRequest::Address(value) => selected_address(mnemonic, value),
        AddressRequest::Indexed(value) => {
            selected_exact(mnemonic, Mode::Indexed, ExactValue::Indexed(value))
        }
        AddressRequest::Relative(value) => selected_relative(mnemonic, value),
        AddressRequest::RegisterPair(left, right) => {
            let postbyte = register_pair_postbyte(left, right)?;
            selected_exact(mnemonic, Mode::RegisterPair, ExactValue::Pair(postbyte))
        }
        AddressRequest::StackMask(mask) => {
            selected_exact(mnemonic, Mode::StackMask, ExactValue::Mask(mask))
        }
        AddressRequest::Exact { mode, value } => selected_exact(mnemonic, mode, value),
    }
}

fn selected_immediate(mnemonic: &str, value: i128) -> Result<Selected> {
    if let Some(def) = find_def(mnemonic, Mode::Immediate8) {
        return Ok(Selected {
            def,
            value: ExactValue::Scalar(value),
        });
    }
    if let Some(def) = find_def(mnemonic, Mode::Immediate16) {
        return Ok(Selected {
            def,
            value: ExactValue::Scalar(value),
        });
    }
    Err(Error::Unsupported("m6809 instruction addressing mode"))
}

fn selected_address(mnemonic: &str, value: i128) -> Result<Selected> {
    if direct_fits(value)
        && let Some(def) = find_def(mnemonic, Mode::Direct)
    {
        return Ok(Selected {
            def,
            value: ExactValue::Scalar(value),
        });
    }
    find_def(mnemonic, Mode::Extended)
        .map(|def| Selected {
            def,
            value: ExactValue::Scalar(value),
        })
        .ok_or(Error::Unsupported("m6809 instruction addressing mode"))
}

fn selected_relative(mnemonic: &str, value: i128) -> Result<Selected> {
    let mnemonic = canonical_mnemonic(mnemonic);
    if !mnemonic.starts_with("lb")
        && let Some(def) = find_def(mnemonic, Mode::Relative8)
    {
        return Ok(Selected {
            def,
            value: ExactValue::Scalar(value),
        });
    }
    if let Some(def) = find_def(mnemonic, Mode::Relative16) {
        return Ok(Selected {
            def,
            value: ExactValue::Scalar(value),
        });
    }
    Err(Error::Unsupported("m6809 instruction addressing mode"))
}

fn selected_exact(mnemonic: &str, mode: Mode, value: ExactValue) -> Result<Selected> {
    find_def(mnemonic, mode)
        .map(|def| Selected { def, value })
        .ok_or(Error::Unsupported("m6809 instruction addressing mode"))
}

fn encode_selected(selected: Selected) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    if let Some(prefix) = selected.def.page.prefix() {
        bytes.push(prefix);
    }
    bytes.push(selected.def.opcode);
    match selected.def.mode {
        Mode::Inherent => {}
        Mode::Immediate8 => {
            let value = selected_scalar(selected)?;
            bytes.push(byte_value(value, "m6809 8-bit immediate")?);
        }
        Mode::Immediate16 => {
            let value = selected_scalar(selected)?;
            bytes.extend_from_slice(&word_value(value, "m6809 16-bit immediate")?.to_be_bytes());
        }
        Mode::Direct => {
            let value = selected_scalar(selected)?;
            bytes.push(direct_byte(value, "m6809 direct address")?);
        }
        Mode::Indexed => encode_indexed_bytes(selected_indexed(selected)?, &mut bytes)?,
        Mode::Extended => {
            let value = selected_scalar(selected)?;
            bytes.extend_from_slice(&word_value(value, "m6809 extended address")?.to_be_bytes());
        }
        Mode::Relative8 => {
            let value = selected_scalar(selected)?;
            bytes.push(relative_byte(value, "m6809 branch displacement")?);
        }
        Mode::Relative16 => {
            let value = selected_scalar(selected)?;
            bytes.extend_from_slice(
                &relative_word(value, "m6809 long branch displacement")?.to_be_bytes(),
            );
        }
        Mode::RegisterPair => {
            bytes.push(selected_pair(selected)?);
        }
        Mode::StackMask => {
            bytes.push(selected_mask(selected)?);
        }
    }
    Ok(bytes)
}

fn encode_indexed_bytes(indexed: IndexedEncoding, bytes: &mut Vec<u8>) -> Result<()> {
    bytes.push(indexed.postbyte);
    let extra_len = indexed_extra_len(indexed.postbyte);
    if extra_len == 0 {
        if indexed.extra.is_some() {
            return Err(Error::Malformed("m6809 indexed extra operand"));
        }
    } else if extra_len == 1 {
        let value = indexed
            .extra
            .ok_or(Error::Malformed("m6809 indexed extra operand"))?;
        bytes.push(byte_value(value, "m6809 indexed 8-bit displacement")?);
    } else {
        let value = indexed
            .extra
            .ok_or(Error::Malformed("m6809 indexed extra operand"))?;
        let encoded = word_value(value, "m6809 indexed 16-bit value")?;
        bytes.extend_from_slice(&encoded.to_be_bytes());
    }
    Ok(())
}

fn selected_scalar(selected: Selected) -> Result<i128> {
    match selected.value {
        ExactValue::Scalar(value) => Ok(value),
        _ => Err(Error::Malformed("m6809 missing scalar operand")),
    }
}

fn selected_indexed(selected: Selected) -> Result<IndexedEncoding> {
    match selected.value {
        ExactValue::Indexed(value) => Ok(value),
        _ => Err(Error::Malformed("m6809 missing indexed operand")),
    }
}

fn selected_pair(selected: Selected) -> Result<u8> {
    match selected.value {
        ExactValue::Pair(value) => Ok(value),
        _ => Err(Error::Malformed("m6809 missing register pair operand")),
    }
}

fn selected_mask(selected: Selected) -> Result<u8> {
    match selected.value {
        ExactValue::Mask(value) => Ok(value),
        _ => Err(Error::Malformed("m6809 missing stack mask operand")),
    }
}

fn decoded_operands(
    module: &mut AsmModule,
    def: &OpDef,
    bytes: &[u8],
    offset: usize,
) -> Result<Vec<Operand>> {
    let operands = match def.mode {
        Mode::Inherent => Vec::new(),
        Mode::Immediate8 => {
            let value = i128::from(byte_at(bytes, offset)?);
            vec![Operand::Immediate(Expr::Integer(value))]
        }
        Mode::Immediate16 => {
            let value = i128::from(word_at(bytes, offset)?);
            vec![Operand::Immediate(Expr::Integer(value))]
        }
        Mode::Direct => {
            let displacement = u16::from(byte_at(bytes, offset)?);
            vec![decoded_absolute_memory(displacement)]
        }
        Mode::Indexed => vec![decoded_indexed_operand(module, bytes, offset)?],
        Mode::Extended => vec![decoded_absolute_memory(word_at(bytes, offset)?)],
        Mode::Relative8 => {
            let raw = byte_at(bytes, offset)?;
            let value = i8::from_ne_bytes([raw]);
            vec![Operand::Immediate(Expr::Integer(i128::from(value)))]
        }
        Mode::Relative16 => {
            let raw = word_at(bytes, offset)?;
            let value = i16::from_be_bytes(raw.to_be_bytes());
            vec![Operand::Immediate(Expr::Integer(i128::from(value)))]
        }
        Mode::RegisterPair => decoded_register_pair(module, byte_at(bytes, offset)?)?,
        Mode::StackMask => decoded_stack_mask(module, def.mnemonic, byte_at(bytes, offset)?)?,
    };
    Ok(operands)
}

fn decoded_absolute_memory(displacement: u16) -> Operand {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(i128::from(displacement)));
    Operand::Memory(memory)
}

fn decoded_indexed_operand(module: &mut AsmModule, bytes: &[u8], offset: usize) -> Result<Operand> {
    let postbyte = byte_at(bytes, offset)?;
    let extra = indexed_extra_value(bytes, offset, postbyte)?;
    if let Some(memory) = structured_indexed_memory(module, postbyte, extra)? {
        return Ok(Operand::Memory(memory));
    }
    target_operand(
        module,
        "indexed",
        indexed_target_fields(postbyte, extra).as_slice(),
    )
}

fn indexed_extra_value(bytes: &[u8], offset: usize, postbyte: u8) -> Result<Option<i128>> {
    let extra_len = indexed_extra_len(postbyte);
    if extra_len == 0 {
        Ok(None)
    } else if extra_len == 1 {
        Ok(Some(i128::from(byte_at(bytes, offset + 1)?)))
    } else {
        Ok(Some(i128::from(word_at(bytes, offset + 1)?)))
    }
}

fn indexed_target_fields(postbyte: u8, extra: Option<i128>) -> Vec<i128> {
    let mut fields = vec![i128::from(postbyte)];
    if let Some(extra) = extra {
        fields.push(extra);
    }
    fields
}

fn structured_indexed_memory(
    module: &mut AsmModule,
    postbyte: u8,
    extra: Option<i128>,
) -> Result<Option<MemoryOperand>> {
    if postbyte < 0x80 {
        let base = indexed_base_from_postbyte(module, postbyte)?;
        let mut memory = MemoryOperand::new();
        memory.base = Some(base);
        memory.displacement = Some(Expr::Integer(i128::from(sign_extend_5(postbyte & 0x1f))));
        return Ok(Some(memory));
    }

    let low = postbyte & 0x1f;
    let base = (postbyte >> 5) & 0x03;
    let memory = match low {
        0x04 => {
            let mut memory = MemoryOperand::new();
            memory.base = Some(index_base_register(module, base)?);
            memory
        }
        0x05 | 0x06 | 0x0b => {
            let mut memory = MemoryOperand::new();
            memory.base = Some(index_base_register(module, base)?);
            memory.index = Some(decoded_register(module, accumulator_offset_register(low)?)?);
            memory
        }
        0x08 => {
            let mut memory = MemoryOperand::new();
            memory.base = Some(index_base_register(module, base)?);
            let value = i8::from_ne_bytes([u8::try_from(extra_value(extra)?)
                .ok()
                .ok_or(Error::ValueOutOfRange("m6809 indexed displacement"))?]);
            memory.displacement = Some(Expr::Integer(i128::from(value)));
            memory
        }
        0x09 => {
            let mut memory = MemoryOperand::new();
            memory.base = Some(index_base_register(module, base)?);
            let raw = u16::try_from(extra_value(extra)?)
                .ok()
                .ok_or(Error::ValueOutOfRange("m6809 indexed displacement"))?;
            let value = i16::from_be_bytes(raw.to_be_bytes());
            memory.displacement = Some(Expr::Integer(i128::from(value)));
            memory
        }
        0x0c => {
            let mut memory = MemoryOperand::new();
            memory.base = Some(decoded_register(module, RegisterKind::Pc)?);
            let value = i8::from_ne_bytes([u8::try_from(extra_value(extra)?)
                .ok()
                .ok_or(Error::ValueOutOfRange("m6809 pcr displacement"))?]);
            memory.displacement = Some(Expr::Integer(i128::from(value)));
            memory
        }
        0x0d => {
            let mut memory = MemoryOperand::new();
            memory.base = Some(decoded_register(module, RegisterKind::Pc)?);
            let raw = u16::try_from(extra_value(extra)?)
                .ok()
                .ok_or(Error::ValueOutOfRange("m6809 pcr displacement"))?;
            let value = i16::from_be_bytes(raw.to_be_bytes());
            memory.displacement = Some(Expr::Integer(i128::from(value)));
            memory
        }
        _ => return Ok(None),
    };
    Ok(Some(memory))
}

fn decoded_register_pair(module: &mut AsmModule, postbyte: u8) -> Result<Vec<Operand>> {
    if !register_pair_postbyte_valid(postbyte) {
        return Err(Error::Malformed("m6809 register pair"));
    }
    let left = transfer_register_from_code(postbyte >> 4)
        .ok_or(Error::Malformed("m6809 register pair"))?;
    let right = transfer_register_from_code(postbyte & 0x0f)
        .ok_or(Error::Malformed("m6809 register pair"))?;
    Ok(vec![
        Operand::Register(decoded_register(module, left)?),
        Operand::Register(decoded_register(module, right)?),
    ])
}

fn decoded_stack_mask(module: &mut AsmModule, mnemonic: &str, mask: u8) -> Result<Vec<Operand>> {
    let mut operands = Vec::new();
    for (bit, register) in stack_registers_for_mnemonic(mnemonic)? {
        if mask & bit != 0 {
            operands.push(Operand::Register(decoded_register(module, *register)?));
        }
    }
    Ok(operands)
}

fn decoded_instruction(
    module: &mut AsmModule,
    def: &OpDef,
    operands: Vec<Operand>,
    bytes: &[u8],
    len: usize,
) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(
        opcode_id(def.page, def.opcode),
        module.intern(def.mnemonic)?,
    );
    instruction.features.push(module.intern("base")?);
    if def.mode == Mode::Indexed {
        instruction.features.push(module.intern("indexed")?);
    }
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..len)
            .ok_or(Error::ValueOutOfRange("m6809 instruction length"))?
            .to_vec(),
        canonical: decoded_encoding_is_canonical(def, bytes),
    });
    Ok((instruction, len))
}

fn raw_instruction(module: &mut AsmModule, bytes: &[u8]) -> Result<(Instruction, usize)> {
    let mut instruction = Instruction::new(0, module.intern("insn")?);
    instruction.features.push(module.intern("raw")?);
    for byte in bytes {
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(*byte))));
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes.to_vec(),
        canonical: true,
    });
    Ok((instruction, bytes.len()))
}

fn opcode_id(page: Page, opcode: u8) -> u32 {
    match page {
        Page::Primary => u32::from(opcode),
        Page::Page2 => 0x1000 | u32::from(opcode),
        Page::Page3 => 0x1100 | u32::from(opcode),
    }
}

fn find_def_by_opcode(page: Page, opcode: u8) -> Option<&'static OpDef> {
    DEFS.iter()
        .find(|def| def.page == page && def.opcode == opcode)
}

fn find_def(mnemonic: &str, mode: Mode) -> Option<&'static OpDef> {
    let mnemonic = canonical_mnemonic(mnemonic);
    DEFS.iter()
        .find(|def| def.mode == mode && def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn has_mode(mnemonic: &str, mode: Mode) -> bool {
    find_def(mnemonic, mode).is_some()
}

fn has_relative_mode(mnemonic: &str) -> bool {
    has_mode(mnemonic, Mode::Relative8) || has_mode(mnemonic, Mode::Relative16)
}

fn canonical_mnemonic(mnemonic: &str) -> &str {
    if matches_kind(mnemonic, &["bhs"]) {
        "bcc"
    } else if matches_kind(mnemonic, &["blo"]) {
        "bcs"
    } else if matches_kind(mnemonic, &["lbhs"]) {
        "lbcc"
    } else if matches_kind(mnemonic, &["lblo"]) {
        "lbcs"
    } else if matches_kind(mnemonic, &["asl"]) {
        "lsl"
    } else if matches_kind(mnemonic, &["asla"]) {
        "lsla"
    } else if matches_kind(mnemonic, &["aslb"]) {
        "lslb"
    } else if matches_kind(mnemonic, &["ldaa"]) {
        "lda"
    } else if matches_kind(mnemonic, &["ldab"]) {
        "ldb"
    } else if matches_kind(mnemonic, &["staa"]) {
        "sta"
    } else if matches_kind(mnemonic, &["stab"]) {
        "stb"
    } else if matches_kind(mnemonic, &["oraa"]) {
        "ora"
    } else {
        mnemonic
    }
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["insn", ".byte", ".db", ".inst"])
}

fn is_stack_mnemonic(mnemonic: &str) -> bool {
    matches_kind(mnemonic, &["pshs", "puls", "pshu", "pulu"])
}

fn register_mnemonic(mnemonic: &str, register: RegisterKind) -> Result<&'static str> {
    match register {
        RegisterKind::A => register_accumulator_mnemonic(mnemonic, "a"),
        RegisterKind::B => register_accumulator_mnemonic(mnemonic, "b"),
        _ => Err(Error::Unsupported("m6809 register instruction")),
    }
}

fn register_accumulator_mnemonic(mnemonic: &str, suffix: &str) -> Result<&'static str> {
    match mnemonic {
        name if matches_kind(name, &["neg"]) => Ok(if suffix == "a" { "nega" } else { "negb" }),
        name if matches_kind(name, &["com"]) => Ok(if suffix == "a" { "coma" } else { "comb" }),
        name if matches_kind(name, &["lsr"]) => Ok(if suffix == "a" { "lsra" } else { "lsrb" }),
        name if matches_kind(name, &["ror"]) => Ok(if suffix == "a" { "rora" } else { "rorb" }),
        name if matches_kind(name, &["asr"]) => Ok(if suffix == "a" { "asra" } else { "asrb" }),
        name if matches_kind(name, &["lsl", "asl"]) => {
            Ok(if suffix == "a" { "lsla" } else { "lslb" })
        }
        name if matches_kind(name, &["rol"]) => Ok(if suffix == "a" { "rola" } else { "rolb" }),
        name if matches_kind(name, &["dec"]) => Ok(if suffix == "a" { "deca" } else { "decb" }),
        name if matches_kind(name, &["inc"]) => Ok(if suffix == "a" { "inca" } else { "incb" }),
        name if matches_kind(name, &["tst"]) => Ok(if suffix == "a" { "tsta" } else { "tstb" }),
        name if matches_kind(name, &["clr"]) => Ok(if suffix == "a" { "clra" } else { "clrb" }),
        _ => Err(Error::Unsupported("m6809 accumulator instruction")),
    }
}

fn register_kind(module: &AsmModule, register: &Register) -> Result<RegisterKind> {
    let name = module.resolve(register.name)?;
    if let Some(kind) = register_name(name) {
        return Ok(kind);
    }
    if let (Some(class), Some(index)) = (register.class, register.index) {
        let class = module.resolve(class)?;
        return classed_register_kind(class, index);
    }
    Err(Error::Malformed("m6809 register"))
}

fn classed_register_kind(class: &str, index: u16) -> Result<RegisterKind> {
    if matches_kind(class, &["accumulator", "acc"]) {
        match index {
            0 => Ok(RegisterKind::A),
            1 => Ok(RegisterKind::B),
            2 => Ok(RegisterKind::D),
            _ => Err(Error::ValueOutOfRange("m6809 accumulator register")),
        }
    } else if matches_kind(class, &["index", "idx"]) {
        match index {
            0 => Ok(RegisterKind::X),
            1 => Ok(RegisterKind::Y),
            _ => Err(Error::ValueOutOfRange("m6809 index register")),
        }
    } else if matches_kind(class, &["stack", "sp"]) {
        match index {
            0 => Ok(RegisterKind::U),
            1 => Ok(RegisterKind::S),
            _ => Err(Error::ValueOutOfRange("m6809 stack register")),
        }
    } else if matches_kind(class, &["program_counter", "pc"]) && index == 0 {
        Ok(RegisterKind::Pc)
    } else if matches_kind(class, &["direct_page", "page", "dp"]) && index == 0 {
        Ok(RegisterKind::Dp)
    } else if matches_kind(class, &["condition", "cc"]) && index == 0 {
        Ok(RegisterKind::Cc)
    } else {
        Err(Error::Malformed("m6809 register"))
    }
}

fn register_name(name: &str) -> Option<RegisterKind> {
    let name = name.trim_start_matches(['%', '$']);
    if matches_kind(name, &["a", "acca"]) {
        Some(RegisterKind::A)
    } else if matches_kind(name, &["b", "accb"]) {
        Some(RegisterKind::B)
    } else if name.eq_ignore_ascii_case("d") {
        Some(RegisterKind::D)
    } else if name.eq_ignore_ascii_case("x") {
        Some(RegisterKind::X)
    } else if name.eq_ignore_ascii_case("y") {
        Some(RegisterKind::Y)
    } else if name.eq_ignore_ascii_case("u") {
        Some(RegisterKind::U)
    } else if name.eq_ignore_ascii_case("s") {
        Some(RegisterKind::S)
    } else if matches_kind(name, &["pc", "pcr"]) {
        Some(RegisterKind::Pc)
    } else if name.eq_ignore_ascii_case("dp") {
        Some(RegisterKind::Dp)
    } else if name.eq_ignore_ascii_case("cc") {
        Some(RegisterKind::Cc)
    } else {
        None
    }
}

fn decoded_register(module: &mut AsmModule, register: RegisterKind) -> Result<Register> {
    Ok(Register {
        name: module.intern(register.name())?,
        class: Some(module.intern(register.class_name())?),
        index: Some(register.index()),
    })
}

impl RegisterKind {
    const fn name(self) -> &'static str {
        match self {
            Self::A => "a",
            Self::B => "b",
            Self::D => "d",
            Self::X => "x",
            Self::Y => "y",
            Self::U => "u",
            Self::S => "s",
            Self::Pc => "pc",
            Self::Dp => "dp",
            Self::Cc => "cc",
        }
    }

    const fn class_name(self) -> &'static str {
        match self {
            Self::A | Self::B | Self::D => "accumulator",
            Self::X | Self::Y => "index",
            Self::U | Self::S => "stack",
            Self::Pc => "pc",
            Self::Dp => "direct_page",
            Self::Cc => "condition",
        }
    }

    const fn index(self) -> u16 {
        match self {
            Self::A | Self::X | Self::U | Self::Pc | Self::Dp | Self::Cc => 0,
            Self::B | Self::Y | Self::S => 1,
            Self::D => 2,
        }
    }

    const fn transfer_code(self) -> u8 {
        match self {
            Self::D => 0x0,
            Self::X => 0x1,
            Self::Y => 0x2,
            Self::U => 0x3,
            Self::S => 0x4,
            Self::Pc => 0x5,
            Self::A => 0x8,
            Self::B => 0x9,
            Self::Cc => 0xa,
            Self::Dp => 0xb,
        }
    }

    const fn transfer_width(self) -> u8 {
        match self {
            Self::A | Self::B | Self::Cc | Self::Dp => 8,
            Self::D | Self::X | Self::Y | Self::U | Self::S | Self::Pc => 16,
        }
    }
}

fn register_pair_postbyte(left: RegisterKind, right: RegisterKind) -> Result<u8> {
    if left.transfer_width() != right.transfer_width() {
        return Err(Error::Malformed("m6809 register pair width"));
    }
    let left = left.transfer_code();
    let right = right.transfer_code();
    Ok((left << 4) | right)
}

fn register_pair_postbyte_valid(postbyte: u8) -> bool {
    let Some(left) = transfer_register_from_code(postbyte >> 4) else {
        return false;
    };
    let Some(right) = transfer_register_from_code(postbyte & 0x0f) else {
        return false;
    };
    left.transfer_width() == right.transfer_width()
}

fn transfer_register_from_code(code: u8) -> Option<RegisterKind> {
    match code {
        0x0 => Some(RegisterKind::D),
        0x1 => Some(RegisterKind::X),
        0x2 => Some(RegisterKind::Y),
        0x3 => Some(RegisterKind::U),
        0x4 => Some(RegisterKind::S),
        0x5 => Some(RegisterKind::Pc),
        0x8 => Some(RegisterKind::A),
        0x9 => Some(RegisterKind::B),
        0xa => Some(RegisterKind::Cc),
        0xb => Some(RegisterKind::Dp),
        _ => None,
    }
}

fn stack_bit(mnemonic: &str, register: RegisterKind, what: &'static str) -> Result<u8> {
    for (bit, stack_register) in stack_registers_for_mnemonic(mnemonic)? {
        if *stack_register == register {
            return Ok(*bit);
        }
    }
    Err(Error::Malformed(what))
}

fn stack_registers_for_mnemonic(mnemonic: &str) -> Result<&'static [(u8, RegisterKind)]> {
    const S_STACK: &[(u8, RegisterKind)] = &[
        (0x01, RegisterKind::Cc),
        (0x02, RegisterKind::A),
        (0x04, RegisterKind::B),
        (0x08, RegisterKind::Dp),
        (0x10, RegisterKind::X),
        (0x20, RegisterKind::Y),
        (0x40, RegisterKind::U),
        (0x80, RegisterKind::Pc),
    ];
    const U_STACK: &[(u8, RegisterKind)] = &[
        (0x01, RegisterKind::Cc),
        (0x02, RegisterKind::A),
        (0x04, RegisterKind::B),
        (0x08, RegisterKind::Dp),
        (0x10, RegisterKind::X),
        (0x20, RegisterKind::Y),
        (0x40, RegisterKind::S),
        (0x80, RegisterKind::Pc),
    ];
    if matches_kind(mnemonic, &["pshs", "puls"]) {
        Ok(S_STACK)
    } else if matches_kind(mnemonic, &["pshu", "pulu"]) {
        Ok(U_STACK)
    } else {
        Err(Error::Malformed("m6809 stack mnemonic"))
    }
}

fn index_base_bits(register: RegisterKind) -> Result<u8> {
    match register {
        RegisterKind::X => Ok(0x00),
        RegisterKind::Y => Ok(0x20),
        RegisterKind::U => Ok(0x40),
        RegisterKind::S => Ok(0x60),
        _ => Err(Error::Malformed("m6809 indexed base register")),
    }
}

fn index_base_register(module: &mut AsmModule, bits: u8) -> Result<Register> {
    let register = match bits & 0x03 {
        0 => RegisterKind::X,
        1 => RegisterKind::Y,
        2 => RegisterKind::U,
        _ => RegisterKind::S,
    };
    decoded_register(module, register)
}

fn indexed_base_from_postbyte(module: &mut AsmModule, postbyte: u8) -> Result<Register> {
    index_base_register(module, (postbyte >> 5) & 0x03)
}

fn accumulator_offset_register(low: u8) -> Result<RegisterKind> {
    match low {
        0x05 => Ok(RegisterKind::B),
        0x06 => Ok(RegisterKind::A),
        0x0b => Ok(RegisterKind::D),
        _ => Err(Error::Malformed("m6809 indexed accumulator")),
    }
}

fn register_offset_indexed(base: u8, displacement: Option<i128>) -> IndexedEncoding {
    match displacement {
        None => IndexedEncoding {
            postbyte: 0x84 | base,
            extra: None,
        },
        Some(value) if (-16..=15).contains(&value) => IndexedEncoding {
            postbyte: base | (low_byte(value) & 0x1f),
            extra: None,
        },
        Some(value) if (-128..=127).contains(&value) => IndexedEncoding {
            postbyte: 0x88 | base,
            extra: Some(value),
        },
        Some(value) => IndexedEncoding {
            postbyte: 0x89 | base,
            extra: Some(value),
        },
    }
}

fn pc_relative_indexed(value: i128) -> IndexedEncoding {
    if (-128..=127).contains(&value) {
        IndexedEncoding {
            postbyte: 0x8c,
            extra: Some(value),
        }
    } else {
        IndexedEncoding {
            postbyte: 0x8d,
            extra: Some(value),
        }
    }
}

fn indexed_extra_len(postbyte: u8) -> usize {
    if postbyte < 0x80 {
        return 0;
    }
    match postbyte & 0x1f {
        0x08 | 0x0c | 0x18 | 0x1c => 1,
        0x09 | 0x0d | 0x19 | 0x1d | 0x1f => 2,
        _ => 0,
    }
}

fn indexed_postbyte_valid(postbyte: u8) -> bool {
    if postbyte < 0x80 {
        return true;
    }
    let low = postbyte & 0x1f;
    if low == 0x1f {
        return postbyte == 0x9f;
    }
    matches!(
        low,
        0x00 | 0x01
            | 0x02
            | 0x03
            | 0x04
            | 0x05
            | 0x06
            | 0x08
            | 0x09
            | 0x0b
            | 0x0c
            | 0x0d
            | 0x11
            | 0x13
            | 0x14
            | 0x15
            | 0x16
            | 0x18
            | 0x19
            | 0x1b
            | 0x1c
            | 0x1d
    )
}

fn indexed_postbyte_is_canonical(postbyte: u8) -> bool {
    if !indexed_postbyte_valid(postbyte) {
        return false;
    }
    if postbyte < 0x80 {
        return true;
    }
    !matches!(postbyte & 0x1f, 0x0c | 0x0d | 0x1c | 0x1d) || postbyte & 0x60 == 0
}

fn decoded_encoding_is_canonical(def: &OpDef, bytes: &[u8]) -> bool {
    if def.mode != Mode::Indexed {
        return true;
    }
    let postbyte_index = usize::from(def.page.prefix().is_some()) + 1;
    bytes
        .get(postbyte_index)
        .copied()
        .is_some_and(indexed_postbyte_is_canonical)
}

fn sign_extend_5(value: u8) -> i8 {
    let value = value & 0x1f;
    if value & 0x10 == 0 {
        i8::try_from(value).unwrap_or(0)
    } else {
        i8::try_from(i16::from(value) - 0x20).unwrap_or(0)
    }
}

fn extra_value(extra: Option<i128>) -> Result<i128> {
    extra.ok_or(Error::Malformed("m6809 indexed displacement"))
}

fn target_operand(module: &mut AsmModule, kind: &str, fields: &[i128]) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields: fields
            .iter()
            .map(|value| Operand::Expression(Expr::Integer(*value)))
            .collect(),
    })
}

fn operand_value_without_module(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            expr_value_without_module(expr, what)
        }
        _ => Err(Error::Malformed(what)),
    }
}

fn expr_value_without_module(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_value(module: &AsmModule, expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        Expr::Symbol(symbol) => module
            .resolve(*symbol)?
            .parse::<i128>()
            .map_err(|_| Error::Unsupported(what)),
        _ => Err(Error::Unsupported(what)),
    }
}

fn byte_value(value: i128, what: &'static str) -> Result<u8> {
    if !(-128..=255).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_byte(value))
}

fn direct_byte(value: i128, what: &'static str) -> Result<u8> {
    if !direct_fits(value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_byte(value))
}

fn direct_fits(value: i128) -> bool {
    (0..=255).contains(&value)
}

fn relative_byte(value: i128, what: &'static str) -> Result<u8> {
    if !(-128..=127).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_byte(value))
}

fn relative_word(value: i128, what: &'static str) -> Result<u16> {
    if !(-32_768..=32_767).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_word(value))
}

fn word_value(value: i128, what: &'static str) -> Result<u16> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(low_word(value))
}

fn low_byte(value: i128) -> u8 {
    let [_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, byte] = value.to_be_bytes();
    byte
}

fn low_word(value: i128) -> u16 {
    let [_, _, _, _, _, _, _, _, _, _, _, _, _, _, high, low] = value.to_be_bytes();
    u16::from_be_bytes([high, low])
}

fn byte_at(bytes: &[u8], index: usize) -> Result<u8> {
    bytes
        .get(index)
        .copied()
        .ok_or(Error::Malformed("m6809 instruction length"))
}

fn word_at(bytes: &[u8], index: usize) -> Result<u16> {
    let high = byte_at(bytes, index)?;
    let low = byte_at(bytes, index + 1)?;
    Ok(u16::from_be_bytes([high, low]))
}

fn matches_kind(value: &str, candidates: &[&str]) -> bool {
    candidates
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

#[cfg(test)]
mod tests {
    use super::{
        DEFS, DOCUMENTED_OPCODES, Expr, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, Mode, Operand,
        Page, RAW_FORMS, Register, RegisterKind, backend, byte_at, byte_value, canonical_mnemonic,
        classed_register_kind, decoded_absolute_memory, direct_byte, direct_fits, expr_value,
        expr_value_without_module, find_def, find_def_by_opcode, has_mode, has_relative_mode,
        indexed_extra_len, low_byte, low_word, register_kind, register_mnemonic, register_name,
        relative_byte, sign_extend_5, word_at, word_value,
    };
    use alloc::vec;
    use alloc::vec::Vec;
    use stratum_asm::{
        AsmModule, AsmSection, AsmTarget, Instruction, InstructionEncoding, IsaFamily,
        MemoryOperand, Operand::TargetSpecific, TargetBackend, UnaryOp,
    };
    use stratum_oir::{SectionFlags, SectionKind};

    #[rustfmt::skip]
    fn must<T, E>(result: Result<T, E>) -> T { match result { Ok(value) => value, Err(_) => std::process::abort() } }

    #[rustfmt::skip]
    fn some<T>(option: Option<T>) -> T { match option { Some(value) => value, None => std::process::abort() } }

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::M6809))
    }

    fn register(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        }
    }

    fn reg(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(register(module, name))
    }

    fn classed_reg(module: &mut AsmModule, name: &str, class: &str, index: u16) -> Register {
        Register {
            name: must(module.intern(name)),
            class: Some(must(module.intern(class))),
            index: Some(index),
        }
    }

    fn memory(value: i128) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.displacement = Some(Expr::Integer(value));
        Operand::Memory(memory)
    }

    fn indexed(module: &mut AsmModule, base: &str, displacement: Option<i128>) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register(module, base));
        memory.displacement = displacement.map(Expr::Integer);
        Operand::Memory(memory)
    }

    fn indexed_acc(module: &mut AsmModule, base: &str, acc: &str) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(register(module, base));
        memory.index = Some(register(module, acc));
        Operand::Memory(memory)
    }

    fn target(module: &mut AsmModule, kind: &str, values: &[i128]) -> Operand {
        TargetSpecific {
            kind: must(module.intern(kind)),
            fields: values
                .iter()
                .map(|value| Operand::Expression(Expr::Integer(*value)))
                .collect(),
        }
    }

    fn sample_operands(module: &mut AsmModule, def: &super::OpDef) -> Vec<Operand> {
        match def.mode {
            Mode::Inherent => Vec::new(),
            Mode::Immediate8 => vec![Operand::Immediate(Expr::Integer(0x7f))],
            Mode::Immediate16 => vec![Operand::Immediate(Expr::Integer(0x1234))],
            Mode::Direct => vec![memory(0x12)],
            Mode::Indexed => vec![indexed(module, "x", None)],
            Mode::Extended => vec![memory(0x1234)],
            Mode::Relative8 | Mode::Relative16 => vec![Operand::Immediate(Expr::Integer(-2))],
            Mode::RegisterPair => vec![reg(module, "x"), reg(module, "y")],
            Mode::StackMask => vec![reg(module, "cc"), reg(module, "a"), reg(module, "pc")],
        }
    }

    fn sample_bytes(def: &super::OpDef) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Some(prefix) = def.page.prefix() {
            bytes.push(prefix);
        }
        bytes.push(def.opcode);
        match def.mode {
            Mode::Inherent => {}
            Mode::Immediate8 => bytes.push(0x7f),
            Mode::Immediate16 | Mode::Extended => bytes.extend_from_slice(&[0x12, 0x34]),
            Mode::Direct | Mode::RegisterPair => bytes.push(0x12),
            Mode::Indexed => bytes.push(0x84),
            Mode::Relative8 => bytes.push(0xfe),
            Mode::Relative16 => bytes.extend_from_slice(&[0xff, 0xfe]),
            Mode::StackMask => bytes.push(0x83),
        }
        bytes
    }

    #[test]
    fn metadata_and_backend_report_raw_lossless_m6809() {
        let backend = backend();
        assert_eq!(backend.family(), IsaFamily::M6809);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata().family, IsaFamily::M6809);
        assert_eq!(RAW_FORMS, 1);
        assert_eq!(some(INSTRUCTIONS.first()).mnemonic, "nop");
        assert!(METADATA.aliases.contains(&"mc6809"));
        assert!(METADATA.features.contains(&"indexed"));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table keeps representative 6809 addressing forms close to expected bytes"
    )]
    fn common_forms_encode_and_decode() {
        let backend = backend();
        let mut module = module();
        let cases = vec![
            ("nop", Vec::new(), vec![0x12]),
            (
                "lda",
                vec![Operand::Immediate(Expr::Integer(0x44))],
                vec![0x86, 0x44],
            ),
            ("ldaa", vec![memory(0x20)], vec![0x96, 0x20]),
            ("lda", vec![memory(0x1234)], vec![0xb6, 0x12, 0x34]),
            (
                "sta",
                vec![indexed(&mut module, "x", None)],
                vec![0xa7, 0x84],
            ),
            (
                "jsr",
                vec![indexed(&mut module, "y", Some(5))],
                vec![0xad, 0x25],
            ),
            (
                "ldx",
                vec![indexed(&mut module, "u", Some(0x1234))],
                vec![0xae, 0xc9, 0x12, 0x34],
            ),
            (
                "lda",
                vec![indexed_acc(&mut module, "s", "b")],
                vec![0xa6, 0xe5],
            ),
            (
                "bra",
                vec![Operand::Immediate(Expr::Integer(-4))],
                vec![0x20, 0xfc],
            ),
            (
                "lbra",
                vec![Operand::Immediate(Expr::Integer(-4))],
                vec![0x16, 0xff, 0xfc],
            ),
            (
                "lbhs",
                vec![Operand::Immediate(Expr::Integer(4))],
                vec![0x10, 0x24, 0x00, 0x04],
            ),
            (
                "blo",
                vec![Operand::Immediate(Expr::Integer(4))],
                vec![0x25, 0x04],
            ),
            (
                "exg",
                vec![reg(&mut module, "x"), reg(&mut module, "y")],
                vec![0x1e, 0x12],
            ),
            (
                "tfr",
                vec![reg(&mut module, "a"), reg(&mut module, "b")],
                vec![0x1f, 0x89],
            ),
            (
                "pshs",
                vec![
                    reg(&mut module, "cc"),
                    reg(&mut module, "a"),
                    reg(&mut module, "pc"),
                ],
                vec![0x34, 0x83],
            ),
            (
                "pulu",
                vec![reg(&mut module, "s"), reg(&mut module, "pc")],
                vec![0x37, 0xc0],
            ),
            ("swi2", Vec::new(), vec![0x10, 0x3f]),
            ("swi3", Vec::new(), vec![0x11, 0x3f]),
            (
                "cmpu",
                vec![Operand::Immediate(Expr::Integer(0x1234))],
                vec![0x11, 0x83, 0x12, 0x34],
            ),
            ("ldy", vec![memory(0x1234)], vec![0x10, 0xbe, 0x12, 0x34]),
            (
                "lds",
                vec![target(&mut module, "indexed", &[0x9f, 0x4567])],
                vec![0x10, 0xee, 0x9f, 0x45, 0x67],
            ),
            (
                "andcc",
                vec![target(&mut module, "imm8", &[0xef])],
                vec![0x1c, 0xef],
            ),
            (
                "lbeq",
                vec![target(&mut module, "rel16", &[-1])],
                vec![0x10, 0x27, 0xff, 0xff],
            ),
            (
                "jmp",
                vec![target(&mut module, "extended", &[0x12])],
                vec![0x7e, 0x00, 0x12],
            ),
            (
                "lda",
                vec![target(&mut module, "direct", &[0x12])],
                vec![0x96, 0x12],
            ),
        ];

        for (mnemonic, operands, expected) in cases {
            let symbol = must(module.intern(mnemonic));
            let mut instruction = Instruction::new(0, symbol);
            instruction.operands = operands;
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                expected
            );

            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &expected)));
            assert_eq!(len, expected.len());
            assert_eq!(
                must(backend.encode_instruction(&module, &decoded)),
                expected
            );
        }
    }

    #[test]
    fn raw_and_preserved_forms_round_trip() {
        let backend = backend();
        let mut module = module();
        for (mnemonic, expected) in [
            ("insn", vec![0x10, 0x00]),
            (".byte", vec![0x87]),
            (".db", vec![0x11, 0x00]),
            (".inst", vec![0xff]),
        ] {
            let symbol = must(module.intern(mnemonic));
            let mut instruction = Instruction::new(0, symbol);
            instruction.operands = expected
                .iter()
                .map(|byte| Operand::Immediate(Expr::Integer(i128::from(*byte))))
                .collect();
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                expected
            );
        }

        let (raw, len) = some(must(backend.decode_instruction(&mut module, &[0x10, 0x00])));
        assert_eq!(len, 2);
        assert_eq!(
            must(backend.encode_instruction(&module, &raw)),
            vec![0x10, 0x00]
        );

        let symbol = must(module.intern("nop"));
        let mut preserved = Instruction::new(0, symbol);
        preserved.encoding = Some(InstructionEncoding {
            bytes: vec![0xde, 0xad],
            canonical: false,
        });
        assert_eq!(
            must(backend.encode_instruction(&module, &preserved)),
            vec![0xde, 0xad]
        );
        assert!(must(backend.decode_instruction(&mut module, &[])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0x10])).is_none());
    }

    #[test]
    fn all_documented_opcode_slots_are_unique_and_covered() {
        for (position, def) in DEFS.iter().enumerate() {
            assert!(
                !DEFS
                    .iter()
                    .skip(position + 1)
                    .any(|other| other.page == def.page && other.opcode == def.opcode)
            );
        }
        assert_eq!(DOCUMENTED_OPCODES, DEFS.len());
        assert!(find_def_by_opcode(Page::Primary, 0x12).is_some());
        assert!(find_def_by_opcode(Page::Page2, 0x21).is_some());
        assert!(find_def_by_opcode(Page::Page3, 0x83).is_some());
        assert!(find_def_by_opcode(Page::Primary, 0x87).is_none());
        assert!(find_def_by_opcode(Page::Page2, 0x20).is_none());
    }

    #[test]
    fn every_documented_opcode_decodes_and_reencodes() {
        let backend = backend();
        let mut module = module();
        for def in DEFS {
            let bytes = sample_bytes(def);
            let (instruction, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, bytes.len());
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                bytes
            );
        }
    }

    #[test]
    fn every_primary_page2_and_page3_slot_has_an_explicit_policy() {
        let backend = backend();
        let mut module = module();
        let mut documented = 0;
        let mut raw = 0;

        for page in [Page::Primary, Page::Page2, Page::Page3] {
            for opcode in u8::MIN..=u8::MAX {
                if page == Page::Primary && matches!(opcode, 0x10 | 0x11) {
                    continue;
                }
                if let Some(def) = find_def_by_opcode(page, opcode) {
                    documented += 1;
                    let bytes = sample_bytes(def);
                    let (decoded, len) =
                        some(must(backend.decode_instruction(&mut module, &bytes)));
                    assert_eq!(len, bytes.len());
                    assert_eq!(must(module.resolve(decoded.mnemonic)), def.mnemonic);
                    assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
                } else {
                    raw += 1;
                    let bytes = match page.prefix() {
                        Some(prefix) => vec![prefix, opcode],
                        None => vec![opcode],
                    };
                    let (decoded, len) =
                        some(must(backend.decode_instruction(&mut module, &bytes)));
                    assert_eq!(len, bytes.len());
                    assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
                    assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
                }
            }
        }

        assert_eq!(documented, DOCUMENTED_OPCODES);
        assert_eq!(raw, 498);
    }

    #[test]
    fn every_indexed_postbyte_is_documented_or_raw_and_canonicalized() {
        let backend = backend();
        let mut module = module();
        let mut documented = 0;
        let mut canonical = 0;
        let mut raw = 0;

        for postbyte in u8::MIN..=u8::MAX {
            let mut bytes = vec![0xa6, postbyte];
            if super::indexed_postbyte_valid(postbyte) {
                documented += 1;
                bytes.resize(2 + indexed_extra_len(postbyte), 0);
                let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
                assert_eq!(len, bytes.len());
                assert_eq!(must(module.resolve(decoded.mnemonic)), "lda");
                let is_canonical = decoded
                    .encoding
                    .as_ref()
                    .is_some_and(|encoding| encoding.canonical);
                assert_eq!(is_canonical, super::indexed_postbyte_is_canonical(postbyte));
                canonical += usize::from(is_canonical);
                assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
            } else {
                raw += 1;
                let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
                assert_eq!(len, 2);
                assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
                assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
            }
        }

        assert_eq!(documented, 217);
        assert_eq!(canonical, 205);
        assert_eq!(raw, 39);
    }

    #[test]
    fn every_register_pair_postbyte_is_documented_or_raw() {
        let backend = backend();
        let mut module = module();
        let mut documented = 0;
        let mut raw = 0;

        for postbyte in u8::MIN..=u8::MAX {
            let bytes = [0x1e, postbyte];
            let (decoded, len) = some(must(backend.decode_instruction(&mut module, &bytes)));
            assert_eq!(len, bytes.len());
            if super::register_pair_postbyte_valid(postbyte) {
                documented += 1;
                assert_eq!(must(module.resolve(decoded.mnemonic)), "exg");
            } else {
                raw += 1;
                assert_eq!(must(module.resolve(decoded.mnemonic)), "insn");
            }
            assert_eq!(must(backend.encode_instruction(&module, &decoded)), bytes);
        }

        assert_eq!(documented, 52);
        assert_eq!(raw, 204);
    }

    #[test]
    fn every_documented_form_encodes_to_table_opcode() {
        let backend = backend();
        let mut module = module();
        for def in DEFS {
            let symbol = must(module.intern(def.mnemonic));
            let mut instruction = Instruction::new(0, symbol);
            instruction.operands = sample_operands(&mut module, def);
            let encoded = must(backend.encode_instruction(&module, &instruction));
            assert_eq!(encoded, sample_bytes(def));
        }
    }

    #[test]
    fn indexed_postbyte_forms_are_preserved() {
        let backend = backend();
        let mut module = module();
        let forms: &[(u8, &[u8])] = &[
            (0x00, &[]),
            (0x1f, &[]),
            (0x84, &[]),
            (0x85, &[]),
            (0x86, &[]),
            (0x88, &[0x80]),
            (0x89, &[0x12, 0x34]),
            (0x8b, &[]),
            (0x8c, &[0xfe]),
            (0x8d, &[0x12, 0x34]),
            (0x80, &[]),
            (0x81, &[]),
            (0x82, &[]),
            (0x83, &[]),
            (0x91, &[]),
            (0x93, &[]),
            (0x94, &[]),
            (0x95, &[]),
            (0x96, &[]),
            (0x98, &[0x7f]),
            (0x99, &[0xab, 0xcd]),
            (0x9b, &[]),
            (0x9c, &[0x01]),
            (0x9d, &[0x23, 0x45]),
            (0x9f, &[0x45, 0x67]),
            (0xe4, &[]),
        ];
        for (postbyte, extra) in forms {
            let mut expected = vec![0xa6, *postbyte];
            expected.extend_from_slice(extra);
            let (instruction, len) = some(must(backend.decode_instruction(&mut module, &expected)));
            assert_eq!(len, expected.len());
            assert_eq!(
                must(backend.encode_instruction(&module, &instruction)),
                expected
            );

            let mut operands = vec![i128::from(*postbyte)];
            if let Some(high) = extra.first().copied() {
                if let Some(low) = extra.get(1).copied() {
                    operands.push(i128::from(u16::from_be_bytes([high, low])));
                } else {
                    operands.push(i128::from(high));
                }
            }
            let symbol = must(module.intern("lda"));
            let mut exact = Instruction::new(0, symbol);
            exact.operands = vec![target(&mut module, "indexed", &operands)];
            assert_eq!(must(backend.encode_instruction(&module, &exact)), expected);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "edge coverage keeps private validation helpers exercised"
    )]
    fn private_validation_edges_are_covered() {
        let backend = backend();
        let mut module = module();

        assert_eq!(
            super::def(Page::Primary, "nop", Mode::Inherent, 0x12).opcode,
            0x12
        );
        assert!(has_mode("lda", Mode::Immediate8));
        for def in DEFS {
            if has_relative_mode(def.mnemonic) {
                assert!(!has_mode(def.mnemonic, Mode::Immediate8));
                assert!(!has_mode(def.mnemonic, Mode::Immediate16));
            }
        }
        assert_eq!(canonical_mnemonic("asla"), "lsla");
        assert_eq!(canonical_mnemonic("aslb"), "lslb");
        assert_eq!(canonical_mnemonic("staa"), "sta");
        assert_eq!(canonical_mnemonic("stab"), "stb");
        assert_eq!(canonical_mnemonic("oraa"), "ora");
        assert_eq!(canonical_mnemonic("lblo"), "lbcs");
        assert_eq!(find_def("bhs", Mode::Relative8).unwrap().opcode, 0x24);

        let raw_symbol = must(module.intern("insn"));
        let mut raw = Instruction::new(0, raw_symbol);
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(backend.encode_instruction(&module, &raw).is_err());
        raw.operands = vec![memory(0)];
        assert!(backend.encode_instruction(&module, &raw).is_err());

        let lda_symbol = must(module.intern("lda"));
        let mut lda = Instruction::new(0, lda_symbol);
        lda.operands = vec![Operand::Immediate(Expr::Integer(256))];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "bad", &[1])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "direct", &[1, 2])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "indexed", &[0x88])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "indexed", &[0x84, 1])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "indexed", &[256])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "indexed", &[0x87])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![indexed(&mut module, "x", Some(32_768))];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "pair", &[0x12])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "mask", &[0xff])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![reg(&mut module, "a"), reg(&mut module, "b")];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let sta_symbol = must(module.intern("sta"));
        let mut sta = Instruction::new(0, sta_symbol);
        sta.operands = vec![Operand::Immediate(Expr::Integer(1))];
        assert!(backend.encode_instruction(&module, &sta).is_err());

        let nop_symbol = must(module.intern("nop"));
        let mut nop = Instruction::new(0, nop_symbol);
        nop.operands = vec![Operand::Expression(Expr::Integer(1))];
        assert!(backend.encode_instruction(&module, &nop).is_err());

        let bra_symbol = must(module.intern("bra"));
        let mut bra = Instruction::new(0, bra_symbol);
        bra.operands = vec![Operand::Immediate(Expr::Integer(128))];
        assert!(backend.encode_instruction(&module, &bra).is_err());

        let lbra_symbol = must(module.intern("lbra"));
        let mut lbra = Instruction::new(0, lbra_symbol);
        lbra.operands = vec![Operand::Immediate(Expr::Integer(32_768))];
        assert!(backend.encode_instruction(&module, &lbra).is_err());

        let exg_symbol = must(module.intern("exg"));
        let mut exg = Instruction::new(0, exg_symbol);
        exg.operands = vec![reg(&mut module, "a"), reg(&mut module, "x")];
        assert!(backend.encode_instruction(&module, &exg).is_err());
        exg.operands = vec![target(&mut module, "pair", &[0xff])];
        assert!(backend.encode_instruction(&module, &exg).is_err());

        let pshs_symbol = must(module.intern("pshs"));
        let mut pshs = Instruction::new(0, pshs_symbol);
        pshs.operands = vec![reg(&mut module, "d")];
        assert!(backend.encode_instruction(&module, &pshs).is_err());
        pshs.operands = vec![target(&mut module, "mask", &[0])];
        assert_eq!(
            must(backend.encode_instruction(&module, &pshs)),
            vec![0x34, 0x00]
        );
        pshs.operands = vec![reg(&mut module, "u")];
        assert_eq!(
            must(backend.encode_instruction(&module, &pshs)),
            vec![0x34, 0x40]
        );
        pshs.operands = vec![reg(&mut module, "s")];
        assert!(backend.encode_instruction(&module, &pshs).is_err());

        let push_user_stack_symbol = must(module.intern("pshu"));
        let mut push_user_stack = Instruction::new(0, push_user_stack_symbol);
        push_user_stack.operands = vec![reg(&mut module, "s")];
        assert_eq!(
            must(backend.encode_instruction(&module, &push_user_stack)),
            vec![0x36, 0x40]
        );
        push_user_stack.operands = vec![reg(&mut module, "u")];
        assert!(
            backend
                .encode_instruction(&module, &push_user_stack)
                .is_err()
        );

        let mut bad_memory = MemoryOperand::new();
        lda.operands = vec![Operand::Memory(bad_memory.clone())];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        bad_memory.scale = 2;
        bad_memory.displacement = Some(Expr::Integer(1));
        lda.operands = vec![Operand::Memory(bad_memory)];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let mut pcr_no_disp = MemoryOperand::new();
        pcr_no_disp.base = Some(register(&mut module, "pc"));
        lda.operands = vec![Operand::Memory(pcr_no_disp)];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        let mut bad_index = MemoryOperand::new();
        bad_index.base = Some(register(&mut module, "x"));
        bad_index.index = Some(register(&mut module, "y"));
        lda.operands = vec![Operand::Memory(bad_index)];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        assert_eq!(register_mnemonic("neg", RegisterKind::A).unwrap(), "nega");
        assert_eq!(register_mnemonic("neg", RegisterKind::B).unwrap(), "negb");
        assert_eq!(register_mnemonic("asl", RegisterKind::A).unwrap(), "lsla");
        assert_eq!(register_mnemonic("asl", RegisterKind::B).unwrap(), "lslb");
        assert!(register_mnemonic("neg", RegisterKind::X).is_err());
        assert_eq!(register_name("%a"), Some(RegisterKind::A));
        assert_eq!(register_name("$pcr"), Some(RegisterKind::Pc));
        assert_eq!(register_name("nope"), None);
        assert_eq!(classed_register_kind("acc", 2).unwrap(), RegisterKind::D);
        assert!(classed_register_kind("acc", 3).is_err());
        assert_eq!(classed_register_kind("idx", 1).unwrap(), RegisterKind::Y);
        assert!(classed_register_kind("idx", 2).is_err());
        assert_eq!(classed_register_kind("sp", 1).unwrap(), RegisterKind::S);
        assert!(classed_register_kind("sp", 2).is_err());
        assert_eq!(classed_register_kind("pc", 0).unwrap(), RegisterKind::Pc);
        assert!(classed_register_kind("pc", 1).is_err());
        assert_eq!(classed_register_kind("dp", 0).unwrap(), RegisterKind::Dp);
        assert!(classed_register_kind("dp", 1).is_err());
        assert_eq!(classed_register_kind("cc", 0).unwrap(), RegisterKind::Cc);
        assert!(classed_register_kind("cc", 1).is_err());
        assert!(classed_register_kind("general", 0).is_err());
        let named = classed_reg(&mut module, "r0", "idx", 0);
        assert_eq!(register_kind(&module, &named).unwrap(), RegisterKind::X);

        assert_eq!(sign_extend_5(0x0f), 15);
        assert_eq!(sign_extend_5(0x10), -16);
        assert_eq!(indexed_extra_len(0x88), 1);
        assert_eq!(indexed_extra_len(0x89), 2);
        assert_eq!(indexed_extra_len(0x84), 0);
        assert_eq!(Mode::Indexed.fixed_operand_len(), None);
        assert!(!super::indexed_postbyte_is_canonical(0x87));
        assert!(super::decoded_register_pair(&mut module, 0xff).is_err());
        assert_eq!(low_byte(-1), 0xff);
        assert_eq!(low_word(-1), 0xffff);
        assert_eq!(byte_value(-1, "byte").unwrap(), 0xff);
        assert!(byte_value(256, "byte").is_err());
        assert_eq!(direct_byte(255, "direct").unwrap(), 0xff);
        assert!(direct_byte(-1, "direct").is_err());
        assert!(direct_fits(0));
        assert_eq!(relative_byte(-1, "rel").unwrap(), 0xff);
        assert!(relative_byte(128, "rel").is_err());
        assert_eq!(super::relative_word(-32_768, "rel").unwrap(), 0x8000);
        assert_eq!(super::relative_word(32_767, "rel").unwrap(), 0x7fff);
        assert!(super::relative_word(-32_769, "rel").is_err());
        assert!(super::relative_word(32_768, "rel").is_err());
        assert_eq!(word_value(-1, "word").unwrap(), 0xffff);
        assert!(word_value(65_536, "word").is_err());
        assert_eq!(byte_at(&[1], 0).unwrap(), 1);
        assert!(byte_at(&[], 0).is_err());
        assert_eq!(word_at(&[0x12, 0x34], 0).unwrap(), 0x1234);
        assert!(word_at(&[0x12], 0).is_err());
        assert!(expr_value_without_module(&Expr::Integer(1), "expr").is_ok());
        assert!(expr_value(&module, &Expr::Integer(1), "expr").is_ok());
        assert!(decoded_absolute_memory(0x12).eq(&memory(0x12)));

        assert!(must(backend.decode_instruction(&mut module, &[0x86])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0xa6])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0x1e])).is_none());
        assert!(must(backend.decode_instruction(&mut module, &[0xa6, 0x88])).is_none());

        let mut branch_expr = Instruction::new(0, must(module.intern("bra")));
        branch_expr
            .operands
            .push(Operand::Expression(Expr::Integer(-1)));
        assert_eq!(
            must(backend.encode_instruction(&module, &branch_expr)),
            vec![0x20, 0xff]
        );

        let mut neg_reg = Instruction::new(0, must(module.intern("neg")));
        neg_reg.operands = vec![reg(&mut module, "a")];
        assert_eq!(
            must(backend.encode_instruction(&module, &neg_reg)),
            vec![0x40]
        );
        lda.operands = vec![
            Operand::Immediate(Expr::Integer(1)),
            Operand::Immediate(Expr::Integer(2)),
        ];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        pshs.operands = vec![target(&mut module, "mask", &[])];
        assert!(backend.encode_instruction(&module, &pshs).is_err());
        pshs.operands = vec![target(&mut module, "not_a_mask", &[1])];
        assert!(backend.encode_instruction(&module, &pshs).is_err());
        pshs.operands = vec![Operand::Expression(Expr::Integer(1))];
        assert!(backend.encode_instruction(&module, &pshs).is_err());

        let mut pcr = MemoryOperand::new();
        pcr.base = Some(register(&mut module, "pc"));
        pcr.displacement = Some(Expr::Integer(-2));
        lda.operands = vec![Operand::Memory(pcr)];
        assert_eq!(
            must(backend.encode_instruction(&module, &lda)),
            vec![0xa6, 0x8c, 0xfe]
        );
        let mut pcr_long = MemoryOperand::new();
        pcr_long.base = Some(register(&mut module, "pc"));
        pcr_long.displacement = Some(Expr::Integer(0x1234));
        lda.operands = vec![Operand::Memory(pcr_long)];
        assert_eq!(
            must(backend.encode_instruction(&module, &lda)),
            vec![0xa6, 0x8d, 0x12, 0x34]
        );
        lda.operands = vec![indexed_acc(&mut module, "x", "a")];
        assert_eq!(
            must(backend.encode_instruction(&module, &lda)),
            vec![0xa6, 0x86]
        );
        lda.operands = vec![indexed_acc(&mut module, "x", "d")];
        assert_eq!(
            must(backend.encode_instruction(&module, &lda)),
            vec![0xa6, 0x8b]
        );

        branch_expr.operands = vec![target(&mut module, "rel8", &[1])];
        assert_eq!(
            must(backend.encode_instruction(&module, &branch_expr)),
            vec![0x20, 0x01]
        );
        branch_expr.operands = vec![target(&mut module, "rel8", &[])];
        assert!(backend.encode_instruction(&module, &branch_expr).is_err());
        let mut ldx = Instruction::new(0, must(module.intern("ldx")));
        ldx.operands = vec![target(&mut module, "imm16", &[0x1234])];
        assert_eq!(
            must(backend.encode_instruction(&module, &ldx)),
            vec![0x8e, 0x12, 0x34]
        );
        exg.operands = vec![target(&mut module, "pair", &[])];
        assert!(backend.encode_instruction(&module, &exg).is_err());
        lda.operands = vec![target(&mut module, "indexed", &[])];
        assert!(backend.encode_instruction(&module, &lda).is_err());
        lda.operands = vec![target(&mut module, "mask", &[])];
        assert!(backend.encode_instruction(&module, &lda).is_err());

        assert!(super::selected_relative("nope", 0).is_err());
        let first_def = some(DEFS.first());
        let dummy = super::Selected {
            def: first_def,
            value: super::ExactValue::None,
        };
        assert!(super::selected_scalar(dummy).is_err());
        assert!(super::selected_indexed(dummy).is_err());
        assert!(super::selected_pair(dummy).is_err());
        assert!(super::selected_mask(dummy).is_err());
        assert!(
            super::decoded_instruction(&mut module, first_def, Vec::new(), &[0x00], 2).is_err()
        );
        assert!(
            super::encode_indexed_bytes(
                super::IndexedEncoding {
                    postbyte: 0x84,
                    extra: Some(1),
                },
                &mut Vec::new(),
            )
            .is_err()
        );

        assert_eq!(canonical_mnemonic("asl"), "lsl");
        assert_eq!(canonical_mnemonic("ldab"), "ldb");
        for op in [
            "com", "lsr", "ror", "asr", "rol", "dec", "inc", "tst", "clr",
        ] {
            assert!(register_mnemonic(op, RegisterKind::A).is_ok());
            assert!(register_mnemonic(op, RegisterKind::B).is_ok());
        }
        assert!(register_mnemonic("bad", RegisterKind::A).is_err());

        let plain_unknown = Register {
            name: must(module.intern("r9")),
            class: None,
            index: None,
        };
        assert!(register_kind(&module, &plain_unknown).is_err());
        assert_eq!(classed_register_kind("acc", 0).unwrap(), RegisterKind::A);
        assert_eq!(classed_register_kind("acc", 1).unwrap(), RegisterKind::B);
        assert_eq!(classed_register_kind("idx", 0).unwrap(), RegisterKind::X);
        assert_eq!(classed_register_kind("sp", 0).unwrap(), RegisterKind::U);
        assert_eq!(register_name("dp"), Some(RegisterKind::Dp));
        assert_eq!(register_name("cc"), Some(RegisterKind::Cc));
        assert_eq!(RegisterKind::Dp.name(), "dp");
        assert_eq!(RegisterKind::Cc.name(), "cc");
        assert_eq!(RegisterKind::Pc.class_name(), "pc");
        assert_eq!(RegisterKind::Dp.class_name(), "direct_page");
        assert_eq!(RegisterKind::Cc.class_name(), "condition");
        assert_eq!(RegisterKind::Dp.index(), 0);
        assert_eq!(RegisterKind::Cc.index(), 0);

        for register in [
            RegisterKind::D,
            RegisterKind::X,
            RegisterKind::Y,
            RegisterKind::U,
            RegisterKind::S,
            RegisterKind::Pc,
            RegisterKind::A,
            RegisterKind::B,
            RegisterKind::Cc,
            RegisterKind::Dp,
        ] {
            assert!(register.transfer_code() <= 0x0b);
        }
        for code in [0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x8, 0x9, 0xa, 0xb] {
            assert!(super::transfer_register_from_code(code).is_some());
        }
        assert!(super::transfer_register_from_code(0x6).is_none());
        for register in [
            RegisterKind::Cc,
            RegisterKind::A,
            RegisterKind::B,
            RegisterKind::Dp,
            RegisterKind::X,
            RegisterKind::Y,
            RegisterKind::U,
            RegisterKind::Pc,
        ] {
            assert!(super::stack_bit("pshs", register, "stack").is_ok());
        }
        assert_eq!(
            super::stack_bit("pshu", RegisterKind::S, "stack").unwrap(),
            0x40
        );
        assert!(super::stack_bit("pshs", RegisterKind::S, "stack").is_err());
        assert!(super::stack_bit("pshu", RegisterKind::U, "stack").is_err());
        assert!(super::stack_bit("pshs", RegisterKind::D, "stack").is_err());
        assert!(super::stack_bit("bad", RegisterKind::A, "stack").is_err());
        assert!(super::stack_registers_for_mnemonic("bad").is_err());
        assert_eq!(super::index_base_bits(RegisterKind::X).unwrap(), 0x00);
        assert_eq!(super::index_base_bits(RegisterKind::Y).unwrap(), 0x20);
        assert_eq!(super::index_base_bits(RegisterKind::U).unwrap(), 0x40);
        assert_eq!(super::index_base_bits(RegisterKind::S).unwrap(), 0x60);
        assert!(super::index_base_bits(RegisterKind::A).is_err());
        assert_eq!(
            super::accumulator_offset_register(0x06).unwrap(),
            RegisterKind::A
        );
        assert!(super::accumulator_offset_register(0x00).is_err());
        assert_eq!(super::register_offset_indexed(0, None).postbyte, 0x84);
        assert_eq!(super::register_offset_indexed(0, Some(15)).postbyte, 0x0f);
        assert_eq!(super::register_offset_indexed(0, Some(16)).postbyte, 0x88);
        assert_eq!(super::register_offset_indexed(0, Some(127)).postbyte, 0x88);
        assert_eq!(super::register_offset_indexed(0, Some(128)).postbyte, 0x89);
        assert_eq!(
            super::register_offset_indexed(0, Some(0x1234)).postbyte,
            0x89
        );
        assert_eq!(super::pc_relative_indexed(1).postbyte, 0x8c);
        assert_eq!(super::pc_relative_indexed(127).postbyte, 0x8c);
        assert_eq!(super::pc_relative_indexed(128).postbyte, 0x8d);
        assert_eq!(super::pc_relative_indexed(0x1234).postbyte, 0x8d);

        let text_name = must(module.intern(".text"));
        let text = must(module.add_section(AsmSection::new(
            text_name,
            SectionKind::Text,
            1,
            SectionFlags::code(),
        )));
        let section_expr = Expr::SectionOffset {
            section: text,
            offset: 7,
        };
        assert_eq!(expr_value_without_module(&section_expr, "expr").unwrap(), 7);
        assert_eq!(expr_value(&module, &section_expr, "expr").unwrap(), 7);
        let symbol = must(module.intern("42"));
        assert_eq!(
            expr_value(&module, &Expr::Symbol(symbol), "expr").unwrap(),
            42
        );
        let bad_symbol = must(module.intern("not_a_number"));
        assert!(expr_value(&module, &Expr::Symbol(bad_symbol), "expr").is_err());
        let unsupported = Expr::unary(UnaryOp::Neg, Expr::Integer(1));
        assert!(expr_value_without_module(&unsupported, "expr").is_err());
        assert!(expr_value(&module, &unsupported, "expr").is_err());
    }
}
