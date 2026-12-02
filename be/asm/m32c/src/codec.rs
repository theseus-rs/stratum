#![expect(
    clippy::indexing_slicing,
    reason = "reviewed form counts and parsed field widths establish these internal bounds"
)]
#![expect(
    clippy::option_option,
    clippy::type_complexity,
    reason = "form matching distinguishes not-applicable, invalid, and matched optional fields"
)]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, BinaryOp, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand,
    Register, Result, UnaryOp,
};

use super::codec_data::FORMS;
use super::{FormData, OperandData};

const INDIRECT_SINGLE: u8 = 0x09;
const INDIRECT_SOURCE: u8 = 0x41;
const INDIRECT_DESTINATION: u8 = 0x09;
const INDIRECT_BOTH: u8 = 0x49;
const NO_BIT: u8 = u8::MAX;
const MAX_OPCODE_BYTES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataSize {
    Byte,
    Word,
    Long,
}

impl DataSize {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Byte => "b",
            Self::Word => "w",
            Self::Long => "l",
        }
    }

    const fn bytes(self) -> u8 {
        match self {
            Self::Byte => 1,
            Self::Word => 2,
            Self::Long => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Generic,
    Quick,
    Short,
    Zero,
}

impl Format {
    const fn suffix(self) -> &'static str {
        match self {
            Self::Generic => "g",
            Self::Quick => "q",
            Self::Short => "s",
            Self::Zero => "z",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedMnemonic {
    base: String,
    size: Option<DataSize>,
    format: Option<Format>,
}

#[derive(Debug, Clone)]
struct Layout {
    opcode_size: u8,
    source: [u8; 5],
    destination: [u8; 5],
    size: [u8; 2],
    immediate: [u8; 8],
    condition: [u8; 4],
    bit: [u8; 3],
    direction: [u8; 4],
    selector: [u8; 8],
}

impl Layout {
    const fn new() -> Self {
        Self {
            opcode_size: 0,
            source: [NO_BIT; 5],
            destination: [NO_BIT; 5],
            size: [NO_BIT; 2],
            immediate: [NO_BIT; 8],
            condition: [NO_BIT; 4],
            bit: [NO_BIT; 3],
            direction: [NO_BIT; 4],
            selector: [NO_BIT; 8],
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Role<'a> {
    name: &'a str,
    kind: &'a str,
    bits: &'a str,
}

#[derive(Debug, Clone)]
struct EncodedAddress {
    code: u8,
    extension: Vec<u8>,
    indirect: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressField {
    Source,
    Destination,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoleKind {
    Address(AddressField),
    BitAddress(AddressField),
    ShortBit,
    Immediate,
    Branch,
    Selector,
    RegisterList,
    FixedRegister,
    FixedMemory,
}

pub(super) fn encode_instruction(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    if let Some(encoding) = &instruction.encoding {
        if encoding.bytes.is_empty() {
            return Err(Error::Malformed("m32c preserved instruction"));
        }
        return Ok(encoding.bytes.clone());
    }

    let mnemonic = module.resolve(instruction.mnemonic)?;
    if matches!(mnemonic, "insn" | ".byte" | ".short" | ".word" | ".long") {
        let width = match mnemonic {
            ".short" | ".word" => 2,
            ".long" => 4,
            _ => 1,
        };
        return encode_raw(module, &instruction.operands, width);
    }
    let parsed = parse_mnemonic(mnemonic)?;
    let mut recognized = false;
    let mut best: Option<Vec<u8>> = None;
    let mut first_error = None;
    for form in FORMS {
        if instruction.opcode != 0 && instruction.opcode != form.opcode {
            continue;
        }
        let Some((size, format, condition, direction)) = match_form_name(form, &parsed) else {
            continue;
        };
        recognized = true;
        match encode_form(
            module,
            instruction,
            form,
            size,
            format,
            condition,
            direction,
        ) {
            Ok(candidate) => {
                let replace = match &best {
                    Some(current) => candidate.len() < current.len(),
                    None => true,
                };
                if replace {
                    best = Some(candidate);
                }
            }
            Err(err @ (Error::Unsupported(_) | Error::ValueOutOfRange(_))) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
            Err(err) => return Err(err),
        }
    }
    if let Some(bytes) = best {
        Ok(bytes)
    } else if recognized {
        Err(first_error.unwrap_or(Error::Unsupported("m32c instruction operand form")))
    } else {
        Err(Error::Unsupported("m32c instruction encoding"))
    }
}

pub(super) fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut best: Option<(Instruction, usize, u32)> = None;
    for form in FORMS {
        for (offset, prefix) in decode_offsets(bytes) {
            let decoded =
                normalize_decode_result(decode_form(module, bytes, form, offset, prefix))?;
            let Some((instruction, used, score)) = decoded else {
                continue;
            };
            if best
                .as_ref()
                .is_none_or(|(_, best_used, best_score)| (score, used) > (*best_score, *best_used))
            {
                best = Some((instruction, used, score));
            }
        }
    }
    Ok(best.map(|(instruction, used, _)| (instruction, used)))
}

fn normalize_decode_result(
    result: Result<Option<(Instruction, usize, u32)>>,
) -> Result<Option<(Instruction, usize, u32)>> {
    match result {
        Err(
            Error::Malformed("truncated m32c instruction")
            | Error::Unsupported(_)
            | Error::ValueOutOfRange(_),
        ) => Ok(None),
        other => other,
    }
}

fn decode_offsets(bytes: &[u8]) -> [(usize, Option<u8>); 2] {
    let prefix = bytes
        .first()
        .copied()
        .filter(|byte| matches!(*byte, INDIRECT_SINGLE | INDIRECT_SOURCE | INDIRECT_BOTH));
    [(0, None), (usize::from(prefix.is_some()), prefix)]
}

fn parse_mnemonic(text: &str) -> Result<ParsedMnemonic> {
    let lowered = text.to_ascii_lowercase();
    let (without_format, format) = match lowered.rsplit_once(':') {
        Some((name, "g")) => (name, Some(Format::Generic)),
        Some((name, "q")) => (name, Some(Format::Quick)),
        Some((name, "s")) => (name, Some(Format::Short)),
        Some((name, "z")) => (name, Some(Format::Zero)),
        Some(_) => return Err(Error::Unsupported("m32c instruction format")),
        None => (lowered.as_str(), None),
    };
    let (base, size) = match without_format.rsplit_once('.') {
        Some((name, "b")) => (name, Some(DataSize::Byte)),
        Some((name, "w")) => (name, Some(DataSize::Word)),
        Some((name, "l")) => (name, Some(DataSize::Long)),
        Some((name, "a" | "s")) => (name, None),
        Some(_) => return Err(Error::Unsupported("m32c instruction size")),
        None => (without_format, None),
    };
    Ok(ParsedMnemonic {
        base: base.to_string(),
        size,
        format,
    })
}

fn match_form_name(
    form: &FormData,
    parsed: &ParsedMnemonic,
) -> Option<(Option<DataSize>, Option<Format>, Option<u8>, Option<u8>)> {
    let condition = condition_for_form(form, &parsed.base)?;
    let direction = direction_for_form(form, &parsed.base)?;
    #[expect(
        clippy::suspicious_operation_groupings,
        reason = "checks parsed base mnemonic against form mnemonic"
    )]
    if condition.is_none() && direction.is_none() && parsed.base != form.mnemonic {
        return None;
    }

    let required_format = syntax_format(form.syntax);
    if parsed.format.is_some() && parsed.format != required_format {
        return None;
    }
    let format = parsed.format.or(required_format);

    let fixed_size = syntax_fixed_size(form.syntax);
    let variable_size = form.syntax.contains(".<size>");
    let size = if variable_size {
        parsed.size?
    } else if let Some(required) = fixed_size {
        if parsed.size.is_some() && parsed.size != Some(required) {
            return None;
        }
        required
    } else {
        if parsed.size.is_some() {
            return None;
        }
        return Some((None, format, condition, direction));
    };
    Some((Some(size), format, condition, direction))
}

fn syntax_format(syntax: &str) -> Option<Format> {
    if syntax.contains(":g") {
        Some(Format::Generic)
    } else if syntax.contains(":q") {
        Some(Format::Quick)
    } else if syntax.contains(":s") {
        Some(Format::Short)
    } else if syntax.contains(":z") {
        Some(Format::Zero)
    } else {
        None
    }
}

fn syntax_fixed_size(syntax: &str) -> Option<DataSize> {
    let head = syntax.split_whitespace().next().unwrap_or(syntax);
    if head.contains(".l") {
        Some(DataSize::Long)
    } else if head.contains(".w") {
        Some(DataSize::Word)
    } else if head.contains(".b") && !head.contains(".<") {
        Some(DataSize::Byte)
    } else {
        None
    }
}

fn condition_for_form(form: &FormData, base: &str) -> Option<Option<u8>> {
    let prefix = match form.mnemonic {
        "bmcnd" => "bm",
        "jcnd" => "j",
        "sccnd" => "sc",
        _ => return Some(None),
    };
    let suffix = base.strip_prefix(prefix)?;
    condition_code(suffix).map(Some)
}

fn direction_for_form(form: &FormData, base: &str) -> Option<Option<u8>> {
    if form.mnemonic != "movdir" {
        return Some(None);
    }
    let direction = match base {
        "movll" => 0,
        "movhl" => 1,
        "movlh" => 2,
        "movhh" => 3,
        _ => return None,
    };
    Some(Some(direction))
}

fn condition_code(name: &str) -> Option<u8> {
    match name {
        "ltu" | "nc" => Some(0),
        "leu" => Some(1),
        "ne" | "nz" => Some(2),
        "pz" => Some(3),
        "no" => Some(4),
        "gt" => Some(5),
        "ge" => Some(6),
        "geu" | "c" => Some(8),
        "gtu" => Some(9),
        "eq" | "z" => Some(10),
        "n" => Some(11),
        "o" => Some(12),
        "le" => Some(13),
        "lt" => Some(14),
        _ => None,
    }
}

fn condition_name(code: u8) -> Result<&'static str> {
    match code {
        0 => Ok("ltu"),
        1 => Ok("leu"),
        2 => Ok("ne"),
        3 => Ok("pz"),
        4 => Ok("no"),
        5 => Ok("gt"),
        6 => Ok("ge"),
        8 => Ok("geu"),
        9 => Ok("gtu"),
        10 => Ok("eq"),
        11 => Ok("n"),
        12 => Ok("o"),
        13 => Ok("le"),
        14 => Ok("lt"),
        _ => Err(Error::ValueOutOfRange("m32c condition")),
    }
}

fn parse_layout(form: &FormData) -> Result<Layout> {
    let mut opcode_bits = 0_usize;
    for token in form.encoding_bits.split_whitespace() {
        let token = clean_token(token);
        let Some(width) = token_width(form.opcode, token, opcode_bits) else {
            break;
        };
        opcode_bits = opcode_bits
            .checked_add(width)
            .ok_or(Error::Malformed("m32c opcode bit expression"))?;
    }
    if opcode_bits == 0 || !opcode_bits.is_multiple_of(8) || opcode_bits / 8 > MAX_OPCODE_BYTES {
        return Err(Error::Malformed("m32c opcode bit expression"));
    }

    let mut layout = Layout::new();
    layout.opcode_size = u8::try_from(opcode_bits / 8)
        .ok()
        .ok_or(Error::ValueOutOfRange("m32c opcode size"))?;
    let mut sequence = 0_usize;
    for token in form.encoding_bits.split_whitespace() {
        let token = clean_token(token);
        let Some(width) = token_width(form.opcode, token, sequence) else {
            break;
        };
        record_token(&mut layout, token, width, sequence)?;
        sequence += width;
    }
    validate_layout(form, &layout)?;
    Ok(layout)
}

fn clean_token(token: &str) -> &str {
    token.trim_matches(|character: char| matches!(character, ',' | '(' | ')'))
}

fn token_width(opcode: u32, token: &str, sequence: usize) -> Option<usize> {
    if !token.is_empty() && token.bytes().all(|byte| matches!(byte, b'0' | b'1')) {
        return Some(token.len());
    }
    if matches!(token, "SIZE" | "SIZE1" | "SIZE2" | "IMM" | "C")
        || indexed_token(token, b'd').is_some()
        || indexed_token(token, b's').is_some()
        || indexed_token(token, b'i').is_some()
        || indexed_token(token, b'b').is_some()
        || indexed_token(token, b'c').is_some()
        || indexed_token(token, b'o').is_some()
    {
        return Some(1);
    }
    match token {
        "BIT" => Some(3),
        "CND" => Some(if opcode == 25 { 3 } else { 4 }),
        "DEST" | "SRC" => Some(if matches!(opcode, 145 | 153) { 8 } else { 3 }),
        "#IMM4" if opcode == 171 && !sequence.is_multiple_of(8) => Some(4),
        _ => token
            .strip_prefix("IMM")
            .and_then(|width| width.parse::<usize>().ok()),
    }
}

fn indexed_token(token: &str, prefix: u8) -> Option<usize> {
    let bytes = token.as_bytes();
    if bytes.len() != 2 || bytes.first().copied() != Some(prefix) {
        return None;
    }
    bytes
        .get(1)
        .copied()
        .filter(u8::is_ascii_digit)
        .map(|digit| usize::from(digit - b'0'))
}

fn record_token(layout: &mut Layout, token: &str, width: usize, sequence: usize) -> Result<()> {
    if token.bytes().all(|byte| matches!(byte, b'0' | b'1')) {
        return Ok(());
    }
    if let Some(index) = indexed_token(token, b'd') {
        return record_index(&mut layout.destination, index, bit_position(sequence));
    }
    if let Some(index) = indexed_token(token, b's') {
        return record_index(&mut layout.source, index, bit_position(sequence));
    }
    if let Some(index) = indexed_token(token, b'i') {
        return record_index(&mut layout.immediate, index, bit_position(sequence));
    }
    if let Some(index) = indexed_token(token, b'b') {
        return record_index(&mut layout.bit, index, bit_position(sequence));
    }
    if let Some(index) = indexed_token(token, b'c') {
        return record_index(&mut layout.condition, index, bit_position(sequence));
    }
    if let Some(index) = indexed_token(token, b'o') {
        return record_index(&mut layout.direction, index, bit_position(sequence));
    }
    match token {
        "SIZE" | "SIZE2" => record_index(&mut layout.size, 0, bit_position(sequence)),
        "SIZE1" => record_index(&mut layout.size, 1, bit_position(sequence)),
        "IMM" => record_index(&mut layout.immediate, 0, bit_position(sequence)),
        "C" => record_index(&mut layout.condition, 3, bit_position(sequence)),
        "BIT" => record_wide(&mut layout.bit, width, sequence),
        "CND" => record_wide(&mut layout.condition, width, sequence),
        "DEST" | "SRC" => record_wide(&mut layout.selector, width, sequence),
        "#IMM4" => record_wide(&mut layout.immediate, width, sequence),
        _ if token.starts_with("IMM") => record_wide(&mut layout.immediate, width, sequence),
        _ => Err(Error::Malformed("m32c opcode field")),
    }
}

fn record_wide<const N: usize>(
    positions: &mut [u8; N],
    width: usize,
    sequence: usize,
) -> Result<()> {
    if width > positions.len() {
        return Err(Error::Malformed("m32c opcode field width"));
    }
    for offset in 0..width {
        let value_bit = width - 1 - offset;
        record_index(positions, value_bit, bit_position(sequence + offset))?;
    }
    Ok(())
}

fn record_index<const N: usize>(positions: &mut [u8; N], index: usize, bit: u8) -> Result<()> {
    let slot = positions
        .get_mut(index)
        .ok_or(Error::Malformed("m32c opcode field index"))?;
    if *slot != NO_BIT {
        return Err(Error::Malformed("m32c duplicate opcode field"));
    }
    *slot = bit;
    Ok(())
}

fn bit_position(sequence: usize) -> u8 {
    let byte = sequence / 8;
    let bit = 7 - sequence % 8;
    u8::try_from(byte * 8 + bit).unwrap_or(NO_BIT)
}

fn validate_layout(form: &FormData, layout: &Layout) -> Result<()> {
    if form.source.is_empty()
        || form.operands.iter().any(|operand| {
            operand.name.is_empty() || operand.kind.is_empty() || operand.bits.is_empty()
        })
    {
        return Err(Error::Malformed("m32c missing source citation"));
    }
    let opcode_bits = u32::from(layout.opcode_size) * 8;
    // Reviewed opcodes are capped at four bytes by parse_layout.
    let low_mask = (1_u128 << opcode_bits) - 1;
    if form.value & !form.mask != 0
        || form.mask & low_mask != parsed_fixed_mask(form, layout)?
        || form.value & low_mask != parsed_fixed_value(form, layout)?
    {
        return Err(Error::Malformed("m32c reviewed mask/value mismatch"));
    }
    Ok(())
}

fn parsed_fixed_mask(form: &FormData, layout: &Layout) -> Result<u128> {
    let (mask, _) = parsed_fixed(form, layout)?;
    Ok(mask)
}

fn parsed_fixed_value(form: &FormData, layout: &Layout) -> Result<u128> {
    let (_, value) = parsed_fixed(form, layout)?;
    Ok(value)
}

fn parsed_fixed(form: &FormData, layout: &Layout) -> Result<(u128, u128)> {
    let mut mask = 0_u128;
    let mut value = 0_u128;
    let mut sequence = 0_usize;
    for token in form.encoding_bits.split_whitespace() {
        let token = clean_token(token);
        let Some(width) = token_width(form.opcode, token, sequence) else {
            break;
        };
        if token.bytes().all(|byte| matches!(byte, b'0' | b'1')) {
            for fixed in token.bytes() {
                let bit = bit_position(sequence);
                if bit == NO_BIT || bit >= 128 {
                    return Err(Error::Malformed("m32c opcode bit"));
                }
                mask |= 1_u128 << bit;
                if fixed == b'1' {
                    value |= 1_u128 << bit;
                }
                sequence += 1;
            }
        } else {
            sequence += width;
        }
    }
    let expected = usize::from(layout.opcode_size) * 8;
    if sequence != expected {
        return Err(Error::Malformed("m32c opcode width"));
    }
    Ok((mask, value))
}

fn position_count<const N: usize>(positions: &[u8; N]) -> usize {
    positions
        .iter()
        .filter(|position| **position != NO_BIT)
        .count()
}

fn set_field<const N: usize>(word: &mut u128, positions: &[u8; N], value: u128) -> Result<()> {
    for (value_bit, instruction_bit) in positions.iter().enumerate() {
        if *instruction_bit == NO_BIT {
            continue;
        }
        let mask = 1_u128 << instruction_bit;
        *word &= !mask;
        *word |= ((value >> value_bit) & 1) << instruction_bit;
    }
    let width = position_count(positions);
    if width < 128 && value >= (1_u128 << width) {
        return Err(Error::ValueOutOfRange("m32c opcode field"));
    }
    Ok(())
}

fn get_field<const N: usize>(word: u128, positions: &[u8; N]) -> u128 {
    let mut value = 0_u128;
    for (value_bit, instruction_bit) in positions.iter().enumerate() {
        if *instruction_bit != NO_BIT {
            value |= ((word >> instruction_bit) & 1) << value_bit;
        }
    }
    value
}

fn role_count(form: &FormData) -> usize {
    form.operands
        .iter()
        .filter(|operand| operand.kind != "modifier")
        .count()
}

fn role_at(form: &FormData, index: usize) -> Option<Role<'static>> {
    form.operands
        .iter()
        .filter(|operand| operand.kind != "modifier")
        .nth(index)
        .map(Role::from)
}

impl From<&'static OperandData> for Role<'static> {
    fn from(operand: &'static OperandData) -> Self {
        Self {
            name: operand.name,
            kind: operand.kind,
            bits: operand.bits,
        }
    }
}

fn role_kind(form: &FormData, layout: &Layout, role: Role<'_>) -> RoleKind {
    match role.kind {
        "immediate" => RoleKind::Immediate,
        "branch" => RoleKind::Branch,
        "memory" => RoleKind::FixedMemory,
        "register-list" => RoleKind::RegisterList,
        "register" => {
            if position_count(&layout.selector) != 0
                && selector_role(form.opcode) == Some(role.name)
            {
                return RoleKind::Selector;
            }
            let field = match role.name {
                "src" if position_count(&layout.source) != 0 => Some(AddressField::Source),
                "src" | "dest" if position_count(&layout.destination) != 0 => {
                    Some(AddressField::Destination)
                }
                "dest" if position_count(&layout.source) != 0 => Some(AddressField::Source),
                _ => None,
            };
            if form.opcode == 37 {
                RoleKind::ShortBit
            } else if let Some(field) = field {
                if position_count(&layout.bit) != 0 {
                    RoleKind::BitAddress(field)
                } else {
                    RoleKind::Address(field)
                }
            } else if role.name == "dsp_8_sp" {
                RoleKind::FixedMemory
            } else {
                RoleKind::FixedRegister
            }
        }
        _ => RoleKind::FixedRegister,
    }
}

const fn selector_role(opcode: u32) -> Option<&'static str> {
    match opcode {
        72 | 74 | 100..=105 | 126 | 142 | 144 => Some("dest"),
        150 | 152 | 182..=184 | 201 => Some("src"),
        _ => None,
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one reviewed lowering pass keeps form fields and extension order together"
)]
fn encode_form(
    module: &AsmModule,
    instruction: &Instruction,
    form: &FormData,
    size: Option<DataSize>,
    _format: Option<Format>,
    condition: Option<u8>,
    direction: Option<u8>,
) -> Result<Vec<u8>> {
    let layout = parse_layout(form)?;
    let count = role_count(form);
    if instruction.operands.len() != count {
        return Err(Error::Unsupported("m32c instruction operand form"));
    }
    validate_size(form, &layout, size)?;

    let opcode_bits = u32::from(layout.opcode_size) * 8;
    // Reviewed opcodes are capped at four bytes by parse_layout.
    let opcode_mask = (1_u128 << opcode_bits) - 1;
    let mut word = form.value & opcode_mask;
    encode_size(form, &layout, size, &mut word)?;
    if let Some(condition) = condition
        && form.opcode != 24
    {
        set_field(&mut word, &layout.condition, u128::from(condition))?;
    }
    if let Some(direction) = direction {
        let encoded = if form.opcode == 127 {
            direction + 4
        } else {
            direction
        };
        set_field(&mut word, &layout.direction, u128::from(encoded))?;
    }

    let mut addresses: Vec<(usize, AddressField, EncodedAddress)> = Vec::new();
    let mut external_immediates: Vec<(usize, i128)> = Vec::new();
    let mut external_branches: Vec<(usize, i128)> = Vec::new();
    let mut fixed_memories: Vec<(usize, i128, u8, bool)> = Vec::new();
    let mut immediate_ordinal = 0_usize;

    for index in 0..count {
        let role = role_at(form, index).ok_or(Error::Malformed("m32c operand inventory"))?;
        let operand = instruction
            .operands
            .get(index)
            .ok_or(Error::Malformed("m32c operand inventory"))?;
        match role_kind(form, &layout, role) {
            RoleKind::Address(field) => {
                let operand_size = address_data_size(form.opcode, field, size);
                let encoded = encode_address(module, operand, operand_size, false)?;
                validate_address_code(form.opcode, field, operand_size, &encoded)?;
                set_address_field(form, &mut word, &layout, field, encoded.code)?;
                addresses.push((index, field, encoded));
            }
            RoleKind::BitAddress(field) => {
                let (bit, address) = bit_operand(module, operand)?;
                let encoded = encode_address(module, address, Some(DataSize::Byte), true)?;
                set_address_field(form, &mut word, &layout, field, encoded.code)?;
                set_field(&mut word, &layout.bit, u128::from(bit))?;
                addresses.push((index, field, encoded));
            }
            RoleKind::ShortBit => {
                let (bit, address) = bit_operand(module, operand)?;
                let value = absolute_memory(module, address)?;
                if !(0..=0xffff).contains(&value) {
                    return Err(Error::ValueOutOfRange("m32c bit absolute address"));
                }
                set_field(&mut word, &layout.bit, u128::from(bit))?;
                fixed_memories.push((index, value, 2, false));
            }
            RoleKind::Immediate => {
                let value = operand_value(module, operand, "m32c immediate")?;
                validate_immediate_value(form.opcode, value)?;
                if role.bits == "0" && value != 0 {
                    return Err(Error::ValueOutOfRange("m32c literal zero"));
                }
                if position_count(&layout.immediate) != 0 {
                    let raw = encode_inline_immediate(form, value)?;
                    set_field(&mut word, &layout.immediate, raw)?;
                } else if role.bits != "0" {
                    external_immediates.push((immediate_ordinal, value));
                }
                immediate_ordinal += 1;
            }
            RoleKind::Branch => {
                let value = operand_value(module, operand, "m32c branch target delta")?;
                if form.opcode == 88 {
                    if !(2..=9).contains(&value) {
                        return Err(Error::ValueOutOfRange("m32c JMP.S target delta"));
                    }
                    set_field(
                        &mut word,
                        &layout.destination,
                        u128::try_from(value - 2).unwrap_or_default(),
                    )
                    .unwrap_or(());
                } else {
                    external_branches.push((index, value));
                }
            }
            RoleKind::Selector => {
                let value = selector_value(module, form.opcode, operand, size)?;
                set_field(&mut word, &layout.selector, u128::from(value))?;
            }
            RoleKind::RegisterList => {
                let value = register_list_value(module, form.opcode, operand)?;
                set_field(&mut word, &layout.selector, u128::from(value))?;
            }
            RoleKind::FixedRegister => {
                encode_fixed_register(module, form, role, operand, &layout, &mut word, size)?;
            }
            RoleKind::FixedMemory => {
                let value = fixed_memory_value(module, role, operand)?;
                let width = match role.name {
                    "abs24" => 3,
                    "dsp_8_sp" => 1,
                    _ => 2,
                };
                fixed_memories.push((index, value, width, role.name == "dsp_8_sp"));
            }
        }
    }

    validate_address_combination(size, &addresses)?;
    let prefix = indirect_prefix(form, &layout, &addresses)?;
    let mut bytes = Vec::new();
    if let Some(prefix) = prefix {
        bytes.push(prefix);
    }
    append_word(&mut bytes, word, layout.opcode_size)?;

    // Chapter 4 diagrams place address extensions first, in source/destination
    // order, followed by immediate data and finally branch displacement.
    addresses.sort_by_key(|(index, _, _)| *index);
    fixed_memories.sort_by_key(|(index, _, _, _)| *index);
    for index in 0..count {
        if let Some((_, _, address)) = addresses
            .iter()
            .find(|(operand_index, _, _)| *operand_index == index)
        {
            bytes.extend_from_slice(&address.extension);
        }
        if let Some((_, value, width, signed)) = fixed_memories
            .iter()
            .find(|(operand_index, _, _, _)| *operand_index == index)
        {
            append_integer(&mut bytes, *value, *width, *signed)?;
        }
    }
    if form.opcode == 24 {
        let condition = condition.ok_or(Error::Malformed("m32c bit condition"))?;
        bytes.push(condition);
    }
    for (ordinal, value) in external_immediates {
        let width = immediate_width(form, size, ordinal)?;
        append_integer(&mut bytes, value, width, true)?;
    }
    for (_, value) in external_branches {
        encode_branch_extension(&mut bytes, form.opcode, value)?;
    }

    let minimum = usize::from(form.minimum_size) + usize::from(prefix.is_some());
    if bytes.len() < minimum {
        return Err(Error::Malformed("m32c encoded instruction length"));
    }
    Ok(bytes)
}

fn validate_size(form: &FormData, layout: &Layout, size: Option<DataSize>) -> Result<()> {
    if form.syntax.contains(".<size>") && size.is_none() {
        return Err(Error::Unsupported("m32c size suffix"));
    }
    if form.opcode == 116 && !matches!(size, Some(DataSize::Word | DataSize::Long)) {
        return Err(Error::Unsupported("m32c MOV:S size"));
    }
    if position_count(&layout.size) == 2
        && !matches!(size, Some(DataSize::Byte | DataSize::Word | DataSize::Long))
    {
        return Err(Error::Unsupported("m32c quick size"));
    }
    if position_count(&layout.size) == 1
        && form.opcode != 116
        && matches!(size, Some(DataSize::Long))
    {
        return Err(Error::Unsupported("m32c long size"));
    }
    Ok(())
}

fn encode_size(
    form: &FormData,
    layout: &Layout,
    size: Option<DataSize>,
    word: &mut u128,
) -> Result<()> {
    let count = position_count(&layout.size);
    if count == 0 {
        return Ok(());
    }
    let size = size.ok_or(Error::Unsupported("m32c size suffix"))?;
    let encoded = if form.opcode == 116 {
        match size {
            DataSize::Word => 0,
            DataSize::Long => 1,
            DataSize::Byte => return Err(Error::Unsupported("m32c MOV:S byte size")),
        }
    } else if count == 2 {
        match size {
            DataSize::Byte => 0,
            DataSize::Word => 1,
            DataSize::Long => 2,
        }
    } else {
        match size {
            DataSize::Byte => 0,
            DataSize::Word => 1,
            DataSize::Long => return Err(Error::Unsupported("m32c long size")),
        }
    };
    set_field(word, &layout.size, encoded)
}

fn set_address_field(
    form: &FormData,
    word: &mut u128,
    layout: &Layout,
    field: AddressField,
    code: u8,
) -> Result<()> {
    let positions = match field {
        AddressField::Source => &layout.source,
        AddressField::Destination => &layout.destination,
    };
    let encoded = if position_count(positions) == 2 {
        match code {
            0x12 if short_address_allows_direct(form.opcode) => 0,
            0x0f => 1,
            0x06 => 2,
            0x07 => 3,
            _ => return Err(Error::Unsupported("m32c short address")),
        }
    } else {
        code
    };
    match field {
        AddressField::Source => set_field(word, &layout.source, u128::from(encoded)),
        AddressField::Destination => set_field(word, &layout.destination, u128::from(encoded)),
    }
}

const fn short_address_allows_direct(opcode: u32) -> bool {
    // The compact 2-bit map normally assigns zero to R0/R0L.  Four transfer
    // and compare diagrams reserve that value and list only dsp8[SB],
    // dsp8[FB], and abs16 in their byte/cycle rows.
    !matches!(opcode, 47 | 120 | 122 | 123)
}

const fn address_data_size(
    opcode: u32,
    field: AddressField,
    ordinary: Option<DataSize>,
) -> Option<DataSize> {
    match (opcode, field) {
        (14 | 16 | 49 | 129 | 182 | 183 | 194 | 195, AddressField::Destination) => {
            Some(DataSize::Long)
        }
        (16 | 70 | 71 | 128 | 195, AddressField::Source) | (127, AddressField::Destination) => {
            Some(DataSize::Byte)
        }
        (70 | 71 | 164 | 184, AddressField::Destination) | (103 | 133, AddressField::Source) => {
            Some(DataSize::Word)
        }
        (94 | 97 | 104 | 105, AddressField::Source) => Some(DataSize::Long),
        _ => ordinary,
    }
}

fn validate_address_code(
    opcode: u32,
    field: AddressField,
    size: Option<DataSize>,
    address: &EncodedAddress,
) -> Result<()> {
    let code = address.code;
    if address.indirect && matches!(code, 0x10..=0x13) {
        return Err(Error::Unsupported("m32c indirect data-register addressing"));
    }
    if matches!(opcode, 126 | 151) && !matches!(code, 0x04..=0x0f) {
        return Err(Error::Unsupported("m32c effective-address source"));
    }
    if opcode == 133 && matches!(code, 0x10..=0x13) && code != 0x11 {
        return Err(Error::Unsupported("m32c MULEX register source"));
    }
    if matches!(opcode, 70 | 71) && field == AddressField::Source && matches!(code, 0x02 | 0x03) {
        return Err(Error::Unsupported("m32c extend address-register source"));
    }
    if matches!(opcode, 127 | 128) && matches!(code, 0x02 | 0x03) {
        return Err(Error::Unsupported("m32c MOVDir address-register operand"));
    }
    if matches!(opcode, 130 | 131 | 134 | 135)
        && field == AddressField::Destination
        && size == Some(DataSize::Word)
        && !matches!(code, 0x02 | 0x03 | 0x10..=0x13)
    {
        return Err(Error::Unsupported("m32c word multiply destination"));
    }
    if matches!(opcode, 159 | 167 | 169 | 173 | 174)
        && field == AddressField::Destination
        && matches!(
            (size, code),
            (Some(DataSize::Byte), 0x11) | (Some(DataSize::Word | DataSize::Long), 0x13)
        )
    {
        return Err(Error::Unsupported("m32c R1H shift destination"));
    }
    Ok(())
}

fn validate_address_combination(
    size: Option<DataSize>,
    addresses: &[(usize, AddressField, EncodedAddress)],
) -> Result<()> {
    if size == Some(DataSize::Byte)
        && addresses.len() >= 2
        && addresses
            .iter()
            .filter(|(_, _, address)| matches!(address.code, 0x02 | 0x03))
            .count()
            >= 2
    {
        return Err(Error::Unsupported(
            "m32c byte operation with two address registers",
        ));
    }
    Ok(())
}

fn encode_address(
    module: &AsmModule,
    operand: &Operand,
    size: Option<DataSize>,
    bit_address: bool,
) -> Result<EncodedAddress> {
    let (operand, indirect, forced_width) = unwrap_address(module, operand)?;
    let mut encoded = match operand {
        Operand::Register(register) => EncodedAddress {
            code: register_address_code(module, register)?,
            extension: Vec::new(),
            indirect,
        },
        Operand::Memory(memory) => {
            memory_address(module, memory, forced_width, indirect, bit_address)?
        }
        _ => return Err(Error::Unsupported("m32c address operand")),
    };
    if bit_address && encoded.indirect {
        return Err(Error::Unsupported("m32c indirect bit address"));
    }
    if let Operand::Register(register) = operand {
        validate_register_size(module, register, size, bit_address)?;
    }
    encoded.indirect = indirect;
    Ok(encoded)
}

fn unwrap_address<'a>(
    module: &AsmModule,
    mut operand: &'a Operand,
) -> Result<(&'a Operand, bool, Option<u8>)> {
    let mut indirect = false;
    let mut forced = None;
    while let Operand::TargetSpecific { kind, fields } = operand {
        let name = module.resolve(*kind)?;
        match name {
            "m32c.indirect" => {
                if indirect || fields.len() != 1 {
                    return Err(Error::Unsupported("m32c indirect address"));
                }
                indirect = true;
                operand = fields
                    .first()
                    .ok_or(Error::Unsupported("m32c indirect address"))?;
            }
            "m32c.addr8" => {
                if forced.is_some() {
                    return Err(Error::Unsupported("m32c duplicate forced address width"));
                }
                forced = Some(1);
                operand = fields
                    .first()
                    .filter(|_| fields.len() == 1)
                    .ok_or(Error::Unsupported("m32c forced address width"))?;
            }
            "m32c.addr16" => {
                if forced.is_some() {
                    return Err(Error::Unsupported("m32c duplicate forced address width"));
                }
                forced = Some(2);
                operand = fields
                    .first()
                    .filter(|_| fields.len() == 1)
                    .ok_or(Error::Unsupported("m32c forced address width"))?;
            }
            "m32c.addr24" => {
                if forced.is_some() {
                    return Err(Error::Unsupported("m32c duplicate forced address width"));
                }
                forced = Some(3);
                operand = fields
                    .first()
                    .filter(|_| fields.len() == 1)
                    .ok_or(Error::Unsupported("m32c forced address width"))?;
            }
            _ => break,
        }
    }
    Ok((operand, indirect, forced))
}

fn register_address_code(module: &AsmModule, register: &Register) -> Result<u8> {
    match module.resolve(register.name)?.to_ascii_lowercase().as_str() {
        "r0l" | "r0" | "r2r0" => Ok(0x12),
        "r1l" | "r1" | "r3r1" => Ok(0x13),
        "r0h" | "r2" => Ok(0x10),
        "r1h" | "r3" => Ok(0x11),
        "a0" => Ok(0x02),
        "a1" => Ok(0x03),
        _ => Err(Error::Unsupported("m32c register address")),
    }
}

fn validate_register_size(
    module: &AsmModule,
    register: &Register,
    size: Option<DataSize>,
    bit_address: bool,
) -> Result<()> {
    let name = module.resolve(register.name)?.to_ascii_lowercase();
    if bit_address {
        if matches!(name.as_str(), "r0l" | "r0h" | "r1l" | "r1h" | "a0" | "a1") {
            return Ok(());
        }
        return Err(Error::Unsupported("m32c bit register"));
    }
    let valid = match size {
        Some(DataSize::Byte) => {
            matches!(name.as_str(), "r0l" | "r1l" | "r0h" | "r1h" | "a0" | "a1")
        }
        Some(DataSize::Word) => matches!(name.as_str(), "r0" | "r1" | "r2" | "r3" | "a0" | "a1"),
        Some(DataSize::Long) => matches!(name.as_str(), "r2r0" | "r3r1" | "a0" | "a1"),
        None => true,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Unsupported("m32c register size"))
    }
}

fn memory_address(
    module: &AsmModule,
    memory: &MemoryOperand,
    forced_width: Option<u8>,
    indirect: bool,
    _bit_address: bool,
) -> Result<EncodedAddress> {
    if memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("m32c indexed memory"));
    }
    let displacement = memory
        .displacement
        .as_ref()
        .map(|expr| expr_value(module, expr, "m32c memory displacement"))
        .transpose()?;
    let base = memory
        .base
        .as_ref()
        .map(|register| module.resolve(register.name).map(str::to_ascii_lowercase))
        .transpose()?;
    if displacement.is_none()
        && forced_width.is_none()
        && let Some(base) = base.as_deref()
    {
        let code = match base {
            "a0" => 0x00,
            "a1" => 0x01,
            _ => return Err(Error::Unsupported("m32c memory base")),
        };
        return Ok(EncodedAddress {
            code,
            extension: Vec::new(),
            indirect,
        });
    }
    let value = displacement.ok_or(Error::Unsupported("m32c memory displacement"))?;
    let (code, width, signed) = choose_memory_mode(base.as_deref(), value, forced_width)?;
    let mut extension = Vec::new();
    append_integer(&mut extension, value, width, signed)?;
    Ok(EncodedAddress {
        code,
        extension,
        indirect,
    })
}

fn choose_memory_mode(
    base: Option<&str>,
    value: i128,
    forced_width: Option<u8>,
) -> Result<(u8, u8, bool)> {
    let (width, code) = match (base, forced_width) {
        (None, Some(width @ (2 | 3))) => (width, if width == 2 { 0x0f } else { 0x0e }),
        (Some("a0"), Some(width @ 1..=3)) => (width, 0x04 + (width - 1) * 4),
        (Some("a1"), Some(width @ 1..=3)) => (width, 0x05 + (width - 1) * 4),
        (Some("sb"), Some(width @ (1 | 2))) => (width, 0x06 + (width - 1) * 4),
        (Some("fb"), Some(width @ (1 | 2))) => (width, 0x07 + (width - 1) * 4),
        (None, Some(_)) => return Err(Error::Unsupported("m32c absolute width")),
        (None, None) => {
            let width = if (0..=0xffff).contains(&value) { 2 } else { 3 };
            (width, if width == 2 { 0x0f } else { 0x0e })
        }
        (Some("a0"), None) => {
            let width = unsigned_width(value, 3)?;
            (width, 0x04 + (width - 1) * 4)
        }
        (Some("a1"), None) => {
            let width = unsigned_width(value, 3)?;
            (width, 0x05 + (width - 1) * 4)
        }
        (Some("sb"), Some(_)) => return Err(Error::Unsupported("m32c SB displacement width")),
        (Some("sb"), None) => {
            let width = unsigned_width(value, 2)?;
            (width, 0x06 + (width - 1) * 4)
        }
        (Some("fb"), Some(_)) => return Err(Error::Unsupported("m32c FB displacement width")),
        (Some("fb"), None) => {
            let width = signed_width(value, 2)?;
            (width, 0x07 + (width - 1) * 4)
        }
        _ => return Err(Error::Unsupported("m32c memory base")),
    };
    if base == Some("fb") {
        let limit = 1_i128 << (u32::from(width) * 8 - 1);
        if !(-limit..limit).contains(&value) {
            return Err(Error::ValueOutOfRange("m32c FB displacement"));
        }
    }
    Ok((code, width, base == Some("fb")))
}

fn unsigned_width(value: i128, maximum: u8) -> Result<u8> {
    if value < 0 {
        return Err(Error::ValueOutOfRange("m32c unsigned displacement"));
    }
    for width in 1..=maximum {
        if value < (1_i128 << (u32::from(width) * 8)) {
            return Ok(width);
        }
    }
    Err(Error::ValueOutOfRange("m32c unsigned displacement"))
}

fn signed_width(value: i128, maximum: u8) -> Result<u8> {
    for width in 1..=maximum {
        let limit = 1_i128 << (u32::from(width) * 8 - 1);
        if (-limit..limit).contains(&value) {
            return Ok(width);
        }
    }
    Err(Error::ValueOutOfRange("m32c signed displacement"))
}

fn bit_operand<'a>(module: &AsmModule, operand: &'a Operand) -> Result<(u8, &'a Operand)> {
    let Operand::TargetSpecific { kind, fields } = operand else {
        return Err(Error::Unsupported("m32c bit operand"));
    };
    if module.resolve(*kind)? != "m32c.bit" || fields.len() != 2 {
        return Err(Error::Unsupported("m32c bit operand"));
    }
    let bit = operand_value(
        module,
        fields
            .first()
            .ok_or(Error::Unsupported("m32c bit operand"))?,
        "m32c bit index",
    )?;
    let bit = u8::try_from(bit).map_err(|_| Error::ValueOutOfRange("m32c bit index"))?;
    if bit > 7 {
        return Err(Error::ValueOutOfRange("m32c bit index"));
    }
    Ok((
        bit,
        fields
            .get(1)
            .ok_or(Error::Unsupported("m32c bit operand"))?,
    ))
}

fn absolute_memory(module: &AsmModule, operand: &Operand) -> Result<i128> {
    let (operand, indirect, _) = unwrap_address(module, operand)?;
    if indirect {
        return Err(Error::Unsupported("m32c indirect absolute memory"));
    }
    let Operand::Memory(memory) = operand else {
        return Err(Error::Unsupported("m32c absolute memory"));
    };
    if memory.base.is_some() || memory.index.is_some() || memory.scale != 1 {
        return Err(Error::Unsupported("m32c absolute memory"));
    }
    memory
        .displacement
        .as_ref()
        .ok_or(Error::Unsupported("m32c absolute memory"))
        .and_then(|expr| expr_value(module, expr, "m32c absolute memory"))
}

fn indirect_prefix(
    form: &FormData,
    layout: &Layout,
    addresses: &[(usize, AddressField, EncodedAddress)],
) -> Result<Option<u8>> {
    let indirect: Vec<AddressField> = addresses
        .iter()
        .filter(|(_, _, address)| address.indirect)
        .map(|(_, field, _)| *field)
        .collect();
    if indirect.is_empty() {
        return Ok(None);
    }
    if !indirect_allowed(form.opcode)
        || addresses
            .iter()
            .any(|(_, _, address)| address.extension.len() > 3)
    {
        return Err(Error::Unsupported("m32c indirect instruction addressing"));
    }
    if addresses.len() <= 1 {
        return Ok(Some(INDIRECT_SINGLE));
    }
    let source = indirect.contains(&AddressField::Source);
    let destination = indirect.contains(&AddressField::Destination);
    let prefix = if source {
        if destination {
            INDIRECT_BOTH
        } else {
            INDIRECT_SOURCE
        }
    } else {
        // The non-empty indirect collection guarantees a destination here.
        debug_assert!(destination);
        INDIRECT_DESTINATION
    };
    let _ = layout;
    Ok(Some(prefix))
}

const fn indirect_allowed(opcode: u32) -> bool {
    // These are exactly the Chapter 4.2 diagrams that show an indirect
    // prefix and the corresponding byte/cycle adjustment.  Form 8's cycle
    // footnote is recorded on the rendered page even though the compact
    // transcription retains only its cycle row.
    matches!(
        opcode,
        2 | 4..=8
            | 10..=11
            | 14
            | 16
            | 18..=20
            | 41..=47
            | 49
            | 54..=55
            | 58
            | 61
            | 75
            | 112..=115
            | 117..=123
            | 129..=131
            | 133..=135
            | 137
            | 139..=141
            | 143
            | 147..=148
            | 156..=159
            | 164
            | 166..=174
            | 176
            | 186..=195
            | 201..=203
    )
}

fn selector_value(
    module: &AsmModule,
    opcode: u32,
    operand: &Operand,
    size: Option<DataSize>,
) -> Result<u8> {
    let register = register_name(module, operand)?;
    let value = match opcode {
        72 | 74 => selector_index(&register, &["c", "d", "z", "s", "b", "o", "i", "u"]),
        100 | 103 | 142 | 150 | 184 => selector_index(
            &register,
            &["dct0", "dct1", "flg", "svf", "drc0", "drc1", "dmd0", "dmd1"],
        ),
        101 | 104 | 183 => selector_index(
            &register,
            &["intb", "sp", "sb", "fb", "svp", "vct", "", "isp"],
        ),
        144 | 152 => selector_index(&register, &["intb", "sp", "sb", "fb", "", "", "", "isp"]),
        102 | 105 | 182 => selector_index(
            &register,
            &["", "", "dma0", "dma1", "dra0", "dra1", "dsa0", "dsa1"],
        ),
        126 => selector_index(&register, &["r2r0", "r3r1", "a0", "a1"]),
        201 => xchg_selector_value(&register, size),
        _ => None,
    };
    value.ok_or(Error::Unsupported("m32c selector register"))
}

fn xchg_selector_value(name: &str, size: Option<DataSize>) -> Option<u8> {
    match (size, name) {
        (Some(DataSize::Byte), "r0l") | (Some(DataSize::Word), "r0") => Some(0),
        (Some(DataSize::Byte), "r1l") | (Some(DataSize::Word), "r1") => Some(1),
        (Some(DataSize::Byte | DataSize::Word), "a0") => Some(2),
        (Some(DataSize::Byte | DataSize::Word), "a1") => Some(3),
        (Some(DataSize::Byte), "r0h") | (Some(DataSize::Word), "r2") => Some(4),
        (Some(DataSize::Byte), "r1h") | (Some(DataSize::Word), "r3") => Some(5),
        _ => None,
    }
}

fn selector_index(name: &str, names: &[&str]) -> Option<u8> {
    names
        .iter()
        .position(|candidate| !candidate.is_empty() && *candidate == name)
        .and_then(|index| u8::try_from(index).ok())
}

fn selector_operand(
    module: &mut AsmModule,
    opcode: u32,
    value: u8,
    size: Option<DataSize>,
) -> Result<Operand> {
    if opcode == 201 {
        let name = match (size, value) {
            (Some(DataSize::Byte), 0) => "r0l",
            (Some(DataSize::Word), 0) => "r0",
            (Some(DataSize::Byte), 1) => "r1l",
            (Some(DataSize::Word), 1) => "r1",
            (Some(DataSize::Byte | DataSize::Word), 2) => "a0",
            (Some(DataSize::Byte | DataSize::Word), 3) => "a1",
            (Some(DataSize::Byte), 4) => "r0h",
            (Some(DataSize::Word), 4) => "r2",
            (Some(DataSize::Byte), 5) => "r1h",
            (Some(DataSize::Word), 5) => "r3",
            _ => return Err(Error::ValueOutOfRange("m32c XCHG selector")),
        };
        return register_operand(module, name, "gpr");
    }
    let names: &[&str] = match opcode {
        72 | 74 => &["c", "d", "z", "s", "b", "o", "i", "u"],
        100 | 103 | 142 | 150 | 184 => {
            &["dct0", "dct1", "flg", "svf", "drc0", "drc1", "dmd0", "dmd1"]
        }
        101 | 104 | 183 => &["intb", "sp", "sb", "fb", "svp", "vct", "", "isp"],
        144 | 152 => &["intb", "sp", "sb", "fb", "", "", "", "isp"],
        102 | 105 | 182 => &["", "", "dma0", "dma1", "dra0", "dra1", "dsa0", "dsa1"],
        126 => &["r2r0", "r3r1", "a0", "a1"],
        _ => return Err(Error::Malformed("m32c selector form")),
    };
    let name = names
        .get(usize::from(value))
        .copied()
        .filter(|name| !name.is_empty())
        .ok_or(Error::ValueOutOfRange("m32c selector"))?;
    register_operand(module, name, "control")
}

fn register_list_value(module: &AsmModule, opcode: u32, operand: &Operand) -> Result<u8> {
    let Operand::TargetSpecific { kind, fields } = operand else {
        return Err(Error::Unsupported("m32c register list"));
    };
    if module.resolve(*kind)? != "m32c.register-list" {
        return Err(Error::Unsupported("m32c register list"));
    }
    let order: &[&str] = if opcode == 145 {
        &["r0", "r1", "r2", "r3", "a0", "a1", "sb", "fb"]
    } else {
        &["fb", "sb", "a1", "a0", "r3", "r2", "r1", "r0"]
    };
    let mut mask = 0_u8;
    for field in fields {
        let name = register_name(module, field)?;
        let index = order
            .iter()
            .position(|candidate| *candidate == name)
            .ok_or(Error::Unsupported("m32c register list register"))?;
        let bit = u32::try_from(index)
            .ok()
            .ok_or(Error::ValueOutOfRange("m32c register list"))?;
        mask |= 1_u8 << bit;
    }
    Ok(mask)
}

fn register_list_operand(module: &mut AsmModule, opcode: u32, mask: u8) -> Result<Operand> {
    let order: &[&str] = if opcode == 145 {
        &["r0", "r1", "r2", "r3", "a0", "a1", "sb", "fb"]
    } else {
        &["fb", "sb", "a1", "a0", "r3", "r2", "r1", "r0"]
    };
    let mut fields = Vec::new();
    for (bit, name) in order.iter().enumerate() {
        if mask & (1_u8 << bit) != 0 {
            fields.push(register_operand(module, name, "gpr")?);
        }
    }
    Ok(Operand::TargetSpecific {
        kind: module.intern("m32c.register-list")?,
        fields,
    })
}

fn encode_fixed_register(
    module: &AsmModule,
    form: &FormData,
    role: Role<'_>,
    operand: &Operand,
    layout: &Layout,
    word: &mut u128,
    size: Option<DataSize>,
) -> Result<()> {
    let actual = register_name(module, operand)?;
    let (allowed, encoded, positions): (&[&str], u8, &[u8]) = match role.name {
        "a0_a1" => (
            &["a0", "a1"],
            selector_index(&actual, &["a0", "a1"]).unwrap_or(2),
            &layout.destination,
        ),
        "r1h" => (&["r1h"], 0, &[]),
        "r2r0" => (&["r2r0"], 0, &[]),
        "r0l" => (&["r0l"], 0, &[]),
        "r0_r0l" | "r0l_r0" => (&["r0l", "r0"], 0, &[]),
        "r1l_r1" => (&["r1l", "r1"], 0, &[]),
        "sp" => (&["sp"], 0, &[]),
        "c" => (&["c"], 0, &[]),
        _ => return Err(Error::Unsupported("m32c fixed register role")),
    };
    if !allowed.contains(&actual.as_str()) {
        return Err(Error::Unsupported("m32c fixed register"));
    }
    if matches!(role.name, "r0_r0l" | "r0l_r0")
        && !matches!(
            (size, actual.as_str()),
            (Some(DataSize::Byte), "r0l") | (Some(DataSize::Word), "r0")
        )
    {
        return Err(Error::Unsupported("m32c fixed R0 register size"));
    }
    if role.name == "r1l_r1"
        && !matches!(
            (size, actual.as_str()),
            (Some(DataSize::Byte), "r1l") | (Some(DataSize::Word), "r1")
        )
    {
        return Err(Error::Unsupported("m32c fixed R1 register size"));
    }
    if !positions.is_empty() {
        set_dynamic_field(word, positions, u128::from(encoded))?;
    }
    let _ = form;
    Ok(())
}

fn decode_fixed_register(
    module: &mut AsmModule,
    role: Role<'_>,
    layout: &Layout,
    word: u128,
    size: Option<DataSize>,
) -> Result<Operand> {
    let name = match role.name {
        "a0_a1" => {
            let value = get_dynamic_field(word, &layout.destination);
            if value == 0 {
                "a0"
            } else if value == 1 {
                "a1"
            } else {
                return Err(Error::ValueOutOfRange("m32c address register"));
            }
        }
        "r1h" => "r1h",
        "r2r0" => "r2r0",
        "r0l" => "r0l",
        "r0_r0l" | "r0l_r0" => {
            if size == Some(DataSize::Byte) {
                "r0l"
            } else {
                "r0"
            }
        }
        "r1l_r1" => {
            if size == Some(DataSize::Byte) {
                "r1l"
            } else {
                "r1"
            }
        }
        "sp" => "sp",
        "c" => "c",
        _ => return Err(Error::Unsupported("m32c fixed register role")),
    };
    register_operand(module, name, "gpr")
}

fn set_dynamic_field(word: &mut u128, positions: &[u8], value: u128) -> Result<()> {
    let mut bit_count = 0_usize;
    for (value_bit, instruction_bit) in positions.iter().enumerate() {
        if *instruction_bit == NO_BIT {
            continue;
        }
        bit_count += 1;
        let mask = 1_u128 << instruction_bit;
        *word &= !mask;
        *word |= ((value >> value_bit) & 1) << instruction_bit;
    }
    if bit_count < 128 && value >= 1_u128 << bit_count {
        return Err(Error::ValueOutOfRange("m32c selector"));
    }
    Ok(())
}

fn get_dynamic_field(word: u128, positions: &[u8]) -> u128 {
    positions
        .iter()
        .enumerate()
        .filter(|(_, instruction_bit)| **instruction_bit != NO_BIT)
        .fold(0_u128, |value, (value_bit, instruction_bit)| {
            value | (((word >> instruction_bit) & 1) << value_bit)
        })
}

fn register_name(module: &AsmModule, operand: &Operand) -> Result<String> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("m32c register operand"));
    };
    Ok(module.resolve(register.name)?.to_ascii_lowercase())
}

fn fixed_memory_value(module: &AsmModule, role: Role<'_>, operand: &Operand) -> Result<i128> {
    if role.name == "dsp_8_sp" {
        let Operand::Memory(memory) = operand else {
            return Err(Error::Unsupported("m32c SP-relative memory"));
        };
        let base = memory
            .base
            .as_ref()
            .ok_or(Error::Unsupported("m32c SP-relative memory"))?;
        if !module.resolve(base.name)?.eq_ignore_ascii_case("sp")
            || memory.index.is_some()
            || memory.scale != 1
        {
            return Err(Error::Unsupported("m32c SP-relative memory"));
        }
        let value = memory
            .displacement
            .as_ref()
            .ok_or(Error::Unsupported("m32c SP-relative memory"))
            .and_then(|expr| expr_value(module, expr, "m32c SP displacement"))?;
        if !(-128..=127).contains(&value) {
            return Err(Error::ValueOutOfRange("m32c SP displacement"));
        }
        return Ok(value);
    }
    absolute_memory(module, operand)
}

fn validate_immediate_value(opcode: u32, value: i128) -> Result<()> {
    let valid = match opcode {
        67 => (0..=0xff).contains(&value),
        93 | 99 => (18..=0xff).contains(&value),
        168 | 170 | 172 | 176 => value != 0 && (-32..=32).contains(&value),
        _ => true,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::ValueOutOfRange("m32c immediate constraint"))
    }
}

fn encode_inline_immediate(form: &FormData, value: i128) -> Result<u128> {
    let raw: u128 = match form.opcode {
        9 => match value {
            1 => 0,
            2 => 1,
            _ => return Err(Error::ValueOutOfRange("m32c ADD.L:S immediate")),
        },
        12 => {
            if !(1..=8).contains(&value) {
                return Err(Error::ValueOutOfRange("m32c ADD.L:Q immediate"));
            }
            u128::try_from(value - 1)
                .ok()
                .ok_or(Error::ValueOutOfRange("m32c ADD.L:Q immediate"))?
        }
        85 => {
            if !(0..=63).contains(&value) {
                return Err(Error::ValueOutOfRange("m32c INT immediate"));
            }
            u128::try_from(value)
                .ok()
                .ok_or(Error::ValueOutOfRange("m32c INT immediate"))?
        }
        107 => {
            if !(0..=7).contains(&value) {
                return Err(Error::ValueOutOfRange("m32c LDIPL immediate"));
            }
            u128::try_from(value)
                .ok()
                .ok_or(Error::ValueOutOfRange("m32c LDIPL immediate"))?
        }
        158 | 166 | 171 => u128::try_from(encode_rotate_shift_immediate(form.opcode, value)?)
            .ok()
            .ok_or(Error::ValueOutOfRange("m32c shift immediate"))?,
        163 => {
            if !(-7..=8).contains(&value) {
                return Err(Error::ValueOutOfRange("m32c SBJNZ immediate"));
            }
            checked_twos_complement(-value, 4)?
        }
        _ => {
            let width = inline_width(form)?;
            let limit = 1_i128 << (width - 1);
            if !(-limit..limit).contains(&value) {
                return Err(Error::ValueOutOfRange("m32c signed inline immediate"));
            }
            checked_twos_complement(value, width)?
        }
    };
    Ok(raw)
}

fn decode_inline_immediate(form: &FormData, raw: u128) -> Result<i128> {
    let raw = i128::try_from(raw)
        .ok()
        .ok_or(Error::ValueOutOfRange("m32c immediate"))?;
    match form.opcode {
        9 | 12 => Ok(raw + 1),
        85 | 107 => Ok(raw),
        158 | 166 | 171 => decode_rotate_shift_immediate(form.opcode, raw),
        163 => sign_extend(raw, inline_width(form)?).map(|value| -value),
        _ => sign_extend(raw, inline_width(form)?),
    }
}

fn encode_rotate_shift_immediate(opcode: u32, value: i128) -> Result<i128> {
    match opcode {
        158 | 166 | 171 => match value {
            1..=8 => Ok(value - 1),
            -8..=-1 => Ok(7 - value),
            _ => Err(Error::ValueOutOfRange("m32c SHA immediate")),
        },
        _ => Err(Error::Malformed("m32c shift immediate")),
    }
}

fn decode_rotate_shift_immediate(opcode: u32, raw: i128) -> Result<i128> {
    match opcode {
        158 | 166 | 171 => {
            if raw < 8 {
                Ok(raw + 1)
            } else {
                Ok(7 - raw)
            }
        }
        _ => Err(Error::Malformed("m32c shift immediate")),
    }
}

fn inline_width(form: &FormData) -> Result<u8> {
    match form.opcode {
        7 | 17 | 43 | 114 | 158 | 163 | 166 | 171 => Ok(4),
        9 => Ok(1),
        12 | 37 | 107 => Ok(3),
        85 => Ok(6),
        _ => Err(Error::Malformed("m32c inline immediate width")),
    }
}

fn immediate_width(form: &FormData, size: Option<DataSize>, ordinal: usize) -> Result<u8> {
    if matches!(form.opcode, 40 | 187) {
        return size
            .map(DataSize::bytes)
            .ok_or(Error::Malformed("m32c two-immediate size"));
    }
    let bits = form.encoding_bits;
    if bits.contains("#IMM32") || form.syntax.contains("imm32") {
        return Ok(4);
    }
    if bits.contains("#IMM24") || form.syntax.contains("imm24") {
        if form.opcode == 116 && size == Some(DataSize::Word) {
            return Ok(2);
        }
        return Ok(3);
    }
    if bits.contains("#IMM16") || form.syntax.contains("imm16") {
        if bits.contains("#IMM8") && size == Some(DataSize::Byte) {
            return Ok(1);
        }
        return Ok(2);
    }
    if bits.contains("#IMM8") || form.syntax.contains("imm8") || form.opcode == 67 {
        return Ok(1);
    }
    if let Some(size) = size {
        return Ok(size.bytes());
    }
    let _ = ordinal;
    Err(Error::Malformed("m32c immediate width"))
}

fn encode_branch_extension(bytes: &mut Vec<u8>, opcode: u32, delta: i128) -> Result<()> {
    match opcode {
        87 | 89 => append_signed_branch(bytes, delta - 1, 1),
        90 | 96 => append_signed_branch(bytes, delta - 1, 2),
        91 | 95 if (0..=0xff_ffff).contains(&delta) => append_integer(bytes, delta, 3, false),
        91 | 95 => Err(Error::ValueOutOfRange("m32c absolute branch target")),
        17 | 163 => append_signed_branch(bytes, delta - 2, 1),
        _ => Err(Error::Malformed("m32c branch form")),
    }
}

fn append_signed_branch(bytes: &mut Vec<u8>, value: i128, width: u8) -> Result<()> {
    let limit = 1_i128 << (u32::from(width) * 8 - 1);
    if !(-limit..limit).contains(&value) {
        return Err(Error::ValueOutOfRange("m32c branch target delta"));
    }
    append_integer(bytes, value, width, true)
}

fn decode_branch_extension(bytes: &[u8], cursor: &mut usize, opcode: u32) -> Result<i128> {
    match opcode {
        87 | 89 => read_integer(bytes, cursor, 1, true).map(|value| value + 1),
        90 | 96 => read_integer(bytes, cursor, 2, true).map(|value| value + 1),
        91 | 95 => read_integer(bytes, cursor, 3, false),
        17 | 163 => read_integer(bytes, cursor, 1, true).map(|value| value + 2),
        _ => Err(Error::Malformed("m32c branch form")),
    }
}

fn append_word(bytes: &mut Vec<u8>, word: u128, width: u8) -> Result<()> {
    for byte in 0..width {
        bytes.push(
            u8::try_from((word >> (u32::from(byte) * 8)) & 0xff)
                .ok()
                .ok_or(Error::ValueOutOfRange("m32c opcode byte"))?,
        );
    }
    Ok(())
}

fn append_integer(bytes: &mut Vec<u8>, value: i128, width: u8, signed: bool) -> Result<()> {
    if width == 0 || width > 16 {
        return Err(Error::Malformed("m32c integer width"));
    }
    let bits = width * 8;
    let raw = if signed {
        checked_twos_complement(value, bits)?
    } else {
        let raw =
            u128::try_from(value).map_err(|_| Error::ValueOutOfRange("m32c unsigned integer"))?;
        if bits < 128 && raw >= 1_u128 << bits {
            return Err(Error::ValueOutOfRange("m32c unsigned integer"));
        }
        raw
    };
    for byte in 0..width {
        bytes.push(
            u8::try_from((raw >> (u32::from(byte) * 8)) & 0xff)
                .ok()
                .ok_or(Error::ValueOutOfRange("m32c integer byte"))?,
        );
    }
    Ok(())
}

fn checked_twos_complement(value: i128, bits: u8) -> Result<u128> {
    if bits == 0 || bits > 128 {
        return Err(Error::Malformed("m32c integer width"));
    }
    if bits < 128 {
        let signed_limit = 1_i128 << (bits - 1);
        let unsigned_limit = 1_u128 << bits;
        if value < -signed_limit || u128::try_from(value).is_ok_and(|raw| raw >= unsigned_limit) {
            return Err(Error::ValueOutOfRange("m32c integer"));
        }
        Ok(value.cast_unsigned() & (unsigned_limit - 1))
    } else {
        Ok(value.cast_unsigned())
    }
}

fn read_integer(bytes: &[u8], cursor: &mut usize, width: u8, signed: bool) -> Result<i128> {
    let end = cursor
        .checked_add(usize::from(width))
        .ok_or(Error::ValueOutOfRange("m32c instruction length"))?;
    let raw = bytes
        .get(*cursor..end)
        .ok_or(Error::Malformed("truncated m32c instruction"))?;
    *cursor = end;
    let mut value = 0_u128;
    for (offset, byte) in raw.iter().enumerate() {
        value |= u128::from(*byte) << (offset * 8);
    }
    if signed {
        sign_extend(
            i128::try_from(value)
                .ok()
                .ok_or(Error::ValueOutOfRange("m32c integer"))?,
            width * 8,
        )
    } else {
        i128::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("m32c integer"))
    }
}

fn sign_extend(value: i128, bits: u8) -> Result<i128> {
    if bits == 0 || bits > 127 {
        return if bits == 128 {
            Ok(value)
        } else {
            Err(Error::Malformed("m32c signed width"))
        };
    }
    let sign = 1_i128 << (bits - 1);
    let mask = (1_i128 << bits) - 1;
    let value = value & mask;
    Ok(if value & sign == 0 {
        value
    } else {
        value | !mask
    })
}

fn encode_raw(module: &AsmModule, operands: &[Operand], width: u8) -> Result<Vec<u8>> {
    if operands.is_empty() {
        return Err(Error::Malformed("m32c raw instruction"));
    }
    let mut bytes = Vec::new();
    for operand in operands {
        let value = operand_value(module, operand, "m32c raw value")?;
        append_integer(&mut bytes, value, width, true)?;
    }
    Ok(bytes)
}

fn operand_value(module: &AsmModule, operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(module, expr, what),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_value(_module: &AsmModule, expr: &Expr, what: &'static str) -> Result<i128> {
    eval_absolute(expr).map_err(|error| match error {
        AbsoluteError::Unsupported => Error::Unsupported(what),
        AbsoluteError::ValueOutOfRange => Error::ValueOutOfRange(what),
    })
}

#[derive(Debug, Clone, Copy)]
enum AbsoluteError {
    Unsupported,
    ValueOutOfRange,
}

fn eval_absolute(expr: &Expr) -> core::result::Result<i128, AbsoluteError> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Unary { op, expr } => {
            let value = eval_absolute(expr)?;
            match op {
                UnaryOp::Neg => value.checked_neg().ok_or(AbsoluteError::ValueOutOfRange),
                UnaryOp::BitNot => Ok(!value),
                UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let lhs = eval_absolute(lhs)?;
            let rhs = eval_absolute(rhs)?;
            match op {
                BinaryOp::Add => lhs.checked_add(rhs),
                BinaryOp::Sub => lhs.checked_sub(rhs),
                BinaryOp::Mul => lhs.checked_mul(rhs),
                BinaryOp::Div => lhs.checked_div(rhs),
                BinaryOp::Rem => lhs.checked_rem(rhs),
                BinaryOp::BitAnd => Some(lhs & rhs),
                BinaryOp::BitOr => Some(lhs | rhs),
                BinaryOp::BitXor => Some(lhs ^ rhs),
                BinaryOp::Shl => u32::try_from(rhs).ok().and_then(|rhs| lhs.checked_shl(rhs)),
                BinaryOp::Shr => u32::try_from(rhs).ok().and_then(|rhs| lhs.checked_shr(rhs)),
                BinaryOp::Eq => Some(if lhs == rhs { -1 } else { 0 }),
                BinaryOp::Ne => Some(if lhs == rhs { 0 } else { -1 }),
                BinaryOp::Lt => Some(if lhs < rhs { -1 } else { 0 }),
                BinaryOp::Gt => Some(if lhs > rhs { -1 } else { 0 }),
                BinaryOp::Le => Some(if lhs <= rhs { -1 } else { 0 }),
                BinaryOp::Ge => Some(if lhs >= rhs { -1 } else { 0 }),
            }
            .ok_or(AbsoluteError::ValueOutOfRange)
        }
        Expr::Symbol(_) | Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(AbsoluteError::Unsupported)
        }
    }
}

#[expect(
    clippy::needless_range_loop,
    clippy::too_many_lines,
    reason = "operand indices preserve reviewed source/destination extension order"
)]
fn decode_form(
    module: &mut AsmModule,
    bytes: &[u8],
    form: &FormData,
    offset: usize,
    prefix: Option<u8>,
) -> Result<Option<(Instruction, usize, u32)>> {
    if offset == 1 && prefix.is_none() {
        return Ok(None);
    }
    if offset == 0 && prefix.is_some() {
        return Ok(None);
    }
    let layout = parse_layout(form)?;
    let opcode_end = offset + usize::from(layout.opcode_size);
    let Some(opcode_bytes) = bytes.get(offset..opcode_end) else {
        return Ok(None);
    };
    let word = read_word(opcode_bytes);
    let opcode_bits = u32::from(layout.opcode_size) * 8;
    // Reviewed opcodes are capped at four bytes by parse_layout.
    let low_mask = (1_u128 << opcode_bits) - 1;
    let mask = form.mask & low_mask;
    if word & mask != form.value & mask {
        return Ok(None);
    }

    let size = decode_size(form, &layout, word)?;
    if validate_size(form, &layout, size).is_err() {
        return Ok(None);
    }
    let format = syntax_format(form.syntax);
    let count = role_count(form);
    let mut decoded = vec![None; count];
    let mut cursor = opcode_end;
    let mut address_roles = Vec::new();
    for index in 0..count {
        let role = role_at(form, index).ok_or(Error::Malformed("m32c operand inventory"))?;
        match role_kind(form, &layout, role) {
            RoleKind::Address(field) | RoleKind::BitAddress(field) => {
                address_roles.push((index, field, role_kind(form, &layout, role)));
            }
            _ => {}
        }
    }
    if prefix.is_some() && address_roles.is_empty() {
        return Ok(None);
    }
    if prefix.is_some() && !indirect_allowed(form.opcode) {
        return Ok(None);
    }

    // Address and fixed-memory extensions occur in syntax operand order.
    let mut decoded_addresses = Vec::new();
    for index in 0..count {
        let role = role_at(form, index).ok_or(Error::Malformed("m32c operand inventory"))?;
        match role_kind(form, &layout, role) {
            RoleKind::Address(field) => {
                let indirect = decoded_indirect(prefix, field, address_roles.len())?;
                let code = address_code(form, &layout, field, word)?;
                let operand_size = address_data_size(form.opcode, field, size);
                let encoded = EncodedAddress {
                    code,
                    extension: Vec::new(),
                    indirect,
                };
                validate_address_code(form.opcode, field, operand_size, &encoded)?;
                let operand = decode_address(
                    module,
                    bytes,
                    &mut cursor,
                    code,
                    operand_size,
                    false,
                    indirect,
                    None,
                )?;
                decoded_addresses.push((index, field, encoded));
                decoded[index] = Some(operand);
            }
            RoleKind::BitAddress(field) => {
                if prefix.is_some() {
                    return Ok(None);
                }
                let bit = u8::try_from(get_field(word, &layout.bit))
                    .ok()
                    .ok_or(Error::ValueOutOfRange("m32c bit index"))?;
                let address = decode_address(
                    module,
                    bytes,
                    &mut cursor,
                    address_code(form, &layout, field, word)?,
                    Some(DataSize::Byte),
                    true,
                    false,
                    None,
                )?;
                decoded[index] = Some(bit_target(module, bit, address)?);
            }
            RoleKind::ShortBit => {
                let bit = u8::try_from(get_field(word, &layout.bit))
                    .ok()
                    .ok_or(Error::ValueOutOfRange("m32c bit index"))?;
                let address = read_integer(bytes, &mut cursor, 2, false)?;
                let address = absolute_memory_operand(address);
                decoded[index] = Some(bit_target(module, bit, address)?);
            }
            RoleKind::FixedMemory => {
                let (width, signed) = if role.name == "abs24" {
                    (3, false)
                } else if role.name == "dsp_8_sp" {
                    (1, true)
                } else {
                    (2, false)
                };
                let value = read_integer(bytes, &mut cursor, width, signed)?;
                decoded[index] = Some(if role.name == "dsp_8_sp" {
                    based_memory_operand(module, "sp", Some(value))?
                } else {
                    absolute_memory_operand(value)
                });
            }
            _ => {}
        }
    }
    validate_address_combination(size, &decoded_addresses)?;

    let condition = if form.opcode == 24 {
        let value = read_integer(bytes, &mut cursor, 1, false)?;
        let value = u8::try_from(value)
            .ok()
            .ok_or(Error::ValueOutOfRange("m32c condition"))?;
        if value & 0xf0 != 0 || condition_name(value & 0x0f).is_err() {
            return Ok(None);
        }
        Some(value)
    } else if form.mnemonic.ends_with("cnd") {
        let value = u8::try_from(get_field(word, &layout.condition))
            .ok()
            .ok_or(Error::ValueOutOfRange("m32c condition"))?;
        if condition_name(value).is_err() {
            return Ok(None);
        }
        Some(value)
    } else {
        None
    };
    let direction = if form.mnemonic == "movdir" {
        let raw = u8::try_from(get_field(word, &layout.direction))
            .ok()
            .ok_or(Error::ValueOutOfRange("m32c MOVDir"))?;
        let value = if form.opcode == 127 {
            raw.checked_sub(4)
        } else {
            Some(raw)
        };
        Some(
            value
                .filter(|value| *value < 4)
                .ok_or(Error::ValueOutOfRange("m32c MOVDir"))?,
        )
    } else {
        None
    };

    let mut immediate_ordinal = 0_usize;
    for index in 0..count {
        let role = role_at(form, index).ok_or(Error::Malformed("m32c operand inventory"))?;
        match role_kind(form, &layout, role) {
            RoleKind::Immediate => {
                let value = if role.bits == "0" {
                    0
                } else if position_count(&layout.immediate) != 0 {
                    decode_inline_immediate(form, get_field(word, &layout.immediate))?
                } else {
                    let width = immediate_width(form, size, immediate_ordinal)?;
                    read_integer(bytes, &mut cursor, width, immediate_is_signed(form))?
                };
                validate_immediate_value(form.opcode, value)?;
                decoded[index] = Some(Operand::Immediate(Expr::Integer(value)));
                immediate_ordinal += 1;
            }
            RoleKind::Branch => {
                let value = if form.opcode == 88 {
                    i128::try_from(get_field(word, &layout.destination))
                        .ok()
                        .ok_or(Error::ValueOutOfRange("m32c JMP.S"))?
                        + 2
                } else {
                    decode_branch_extension(bytes, &mut cursor, form.opcode)?
                };
                decoded[index] = Some(Operand::Expression(Expr::Integer(value)));
            }
            RoleKind::Selector => {
                let value = u8::try_from(get_field(word, &layout.selector))
                    .ok()
                    .ok_or(Error::ValueOutOfRange("m32c selector"))?;
                decoded[index] = Some(selector_operand(module, form.opcode, value, size)?);
            }
            RoleKind::RegisterList => {
                let value = u8::try_from(get_field(word, &layout.selector))
                    .ok()
                    .ok_or(Error::ValueOutOfRange("m32c register list"))?;
                decoded[index] = Some(register_list_operand(module, form.opcode, value)?);
            }
            RoleKind::FixedRegister => {
                decoded[index] = Some(decode_fixed_register(module, role, &layout, word, size)?);
            }
            RoleKind::Address(_)
            | RoleKind::BitAddress(_)
            | RoleKind::ShortBit
            | RoleKind::FixedMemory => {}
        }
    }

    let operands = decoded
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::Malformed("m32c decoded operands"))?;
    if cursor < usize::from(form.minimum_size) + offset {
        return Ok(None);
    }
    let mnemonic = decoded_mnemonic(form, size, format, condition, direction)?;
    let symbol = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(form.opcode, symbol);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: bytes
            .get(..cursor)
            .ok_or(Error::Malformed("m32c instruction length"))?
            .to_vec(),
        canonical: true,
    });
    let score = mask.count_ones() * 8 + u32::from(layout.opcode_size);
    Ok(Some((instruction, cursor, score)))
}

fn decode_size(form: &FormData, layout: &Layout, word: u128) -> Result<Option<DataSize>> {
    let count = position_count(&layout.size);
    if count == 0 {
        return Ok(syntax_fixed_size(form.syntax));
    }
    let raw = u8::try_from(get_field(word, &layout.size))
        .ok()
        .ok_or(Error::ValueOutOfRange("m32c size"))?;
    if form.opcode == 116 {
        return match raw {
            0 => Ok(Some(DataSize::Word)),
            1 => Ok(Some(DataSize::Long)),
            _ => Err(Error::ValueOutOfRange("m32c MOV:S size")),
        };
    }
    if count == 2 {
        match raw {
            0 => Ok(Some(DataSize::Byte)),
            1 => Ok(Some(DataSize::Word)),
            2 => Ok(Some(DataSize::Long)),
            _ => Err(Error::ValueOutOfRange("m32c quick size")),
        }
    } else {
        Ok(Some(if raw == 0 {
            DataSize::Byte
        } else {
            DataSize::Word
        }))
    }
}

fn address_code(form: &FormData, layout: &Layout, field: AddressField, word: u128) -> Result<u8> {
    let positions = match field {
        AddressField::Source => &layout.source,
        AddressField::Destination => &layout.destination,
    };
    let raw = u8::try_from(get_field(word, positions))
        .ok()
        .ok_or(Error::ValueOutOfRange("m32c address code"))?;
    if position_count(positions) == 2 {
        match raw {
            0 if short_address_allows_direct(form.opcode) => Ok(0x12),
            1 => Ok(0x0f),
            2 => Ok(0x06),
            3 => Ok(0x07),
            _ => Err(Error::ValueOutOfRange("m32c short address")),
        }
    } else {
        Ok(raw)
    }
}

fn decoded_indirect(prefix: Option<u8>, field: AddressField, address_count: usize) -> Result<bool> {
    let Some(prefix) = prefix else {
        return Ok(false);
    };
    if address_count <= 1 {
        return if prefix == INDIRECT_SINGLE {
            Ok(true)
        } else {
            Err(Error::Unsupported("m32c indirect prefix"))
        };
    }
    match (prefix, field) {
        (INDIRECT_BOTH, _)
        | (INDIRECT_SOURCE, AddressField::Source)
        | (INDIRECT_DESTINATION, AddressField::Destination) => Ok(true),
        (INDIRECT_SOURCE, AddressField::Destination)
        | (INDIRECT_DESTINATION, AddressField::Source) => Ok(false),
        _ => Err(Error::Unsupported("m32c indirect prefix")),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "address decode keeps byte cursor, width, size, bit, and prefix state explicit"
)]
fn decode_address(
    module: &mut AsmModule,
    bytes: &[u8],
    cursor: &mut usize,
    code: u8,
    size: Option<DataSize>,
    bit_address: bool,
    indirect: bool,
    forced_width: Option<u8>,
) -> Result<Operand> {
    let operand = match code {
        0x10..=0x13 => {
            register_operand(module, register_for_code(code, size, bit_address)?, "gpr")?
        }
        0x02 => register_operand(module, "a0", "address")?,
        0x03 => register_operand(module, "a1", "address")?,
        0x00 => based_memory_operand(module, "a0", None)?,
        0x01 => based_memory_operand(module, "a1", None)?,
        0x04..=0x0f => {
            let (base, width, signed) = address_extension(code)?;
            if forced_width.is_some_and(|forced| forced != width) {
                return Err(Error::Unsupported("m32c address width"));
            }
            let value = read_integer(bytes, cursor, width, signed)?;
            let addressed = if let Some(base) = base {
                based_memory_operand(module, base, Some(value))?
            } else {
                absolute_memory_operand(value)
            };
            forced_width_operand(module, width, addressed)?
        }
        _ => return Err(Error::ValueOutOfRange("m32c address code")),
    };
    if indirect {
        Ok(Operand::TargetSpecific {
            kind: module.intern("m32c.indirect")?,
            fields: vec![operand],
        })
    } else {
        Ok(operand)
    }
}

fn register_for_code(code: u8, size: Option<DataSize>, bit_address: bool) -> Result<&'static str> {
    if bit_address {
        return match code {
            0x12 => Ok("r0l"),
            0x13 => Ok("r1l"),
            0x10 => Ok("r0h"),
            0x11 => Ok("r1h"),
            _ => Err(Error::ValueOutOfRange("m32c bit register")),
        };
    }
    match (code, size) {
        (0x12, Some(DataSize::Byte)) => Ok("r0l"),
        (0x13, Some(DataSize::Byte)) => Ok("r1l"),
        (0x10, Some(DataSize::Byte)) => Ok("r0h"),
        (0x11, Some(DataSize::Byte)) => Ok("r1h"),
        (0x12, Some(DataSize::Long)) => Ok("r2r0"),
        (0x13, Some(DataSize::Long)) => Ok("r3r1"),
        (0x10 | 0x11, Some(DataSize::Long)) => Err(Error::ValueOutOfRange("m32c long register")),
        (0x12, _) => Ok("r0"),
        (0x13, _) => Ok("r1"),
        (0x10, _) => Ok("r2"),
        (0x11, _) => Ok("r3"),
        _ => Err(Error::ValueOutOfRange("m32c register code")),
    }
}

fn address_extension(code: u8) -> Result<(Option<&'static str>, u8, bool)> {
    match code {
        0x04 => Ok((Some("a0"), 1, false)),
        0x05 => Ok((Some("a1"), 1, false)),
        0x06 => Ok((Some("sb"), 1, false)),
        0x07 => Ok((Some("fb"), 1, true)),
        0x08 => Ok((Some("a0"), 2, false)),
        0x09 => Ok((Some("a1"), 2, false)),
        0x0a => Ok((Some("sb"), 2, false)),
        0x0b => Ok((Some("fb"), 2, true)),
        0x0c => Ok((Some("a0"), 3, false)),
        0x0d => Ok((Some("a1"), 3, false)),
        0x0e => Ok((None, 3, false)),
        0x0f => Ok((None, 2, false)),
        _ => Err(Error::ValueOutOfRange("m32c address extension")),
    }
}

fn immediate_is_signed(form: &FormData) -> bool {
    !matches!(form.opcode, 67 | 85 | 93 | 99 | 100..=102 | 107)
}

fn decoded_mnemonic(
    form: &FormData,
    size: Option<DataSize>,
    format: Option<Format>,
    condition: Option<u8>,
    direction: Option<u8>,
) -> Result<String> {
    let mut mnemonic = if let Some(condition) = condition {
        let prefix = match form.mnemonic {
            "bmcnd" => "bm",
            "jcnd" => "j",
            "sccnd" => "sc",
            _ => return Err(Error::Malformed("m32c condition form")),
        };
        format!("{prefix}{}", condition_name(condition)?)
    } else if let Some(direction) = direction {
        let suffix = match direction {
            0 => "ll",
            1 => "hl",
            2 => "lh",
            3 => "hh",
            _ => return Err(Error::ValueOutOfRange("m32c MOVDir")),
        };
        format!("mov{suffix}")
    } else {
        form.mnemonic.to_string()
    };
    if form.syntax.contains(".<size>") {
        let size = size.ok_or(Error::Malformed("m32c decoded size"))?;
        mnemonic.push('.');
        mnemonic.push_str(size.suffix());
    } else if let Some(size) = syntax_fixed_size(form.syntax) {
        mnemonic.push('.');
        mnemonic.push_str(size.suffix());
    } else {
        let head = form.syntax.split_whitespace().next().unwrap_or_default();
        if head.strip_suffix(".a").is_some() {
            mnemonic.push_str(".a");
        } else if head.strip_suffix(".s").is_some() {
            mnemonic.push_str(".s");
        }
    }
    if let Some(format) = format {
        mnemonic.push(':');
        mnemonic.push_str(format.suffix());
    }
    Ok(mnemonic)
}

fn register_operand(module: &mut AsmModule, name: &str, class: &str) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern(class)?),
        index: register_index(name),
    }))
}

fn register_index(name: &str) -> Option<u16> {
    match name {
        "r0l" | "r0" | "r2r0" | "a0" => Some(0),
        "r1l" | "r1" | "r3r1" | "a1" => Some(1),
        "r0h" | "r2" => Some(2),
        "r1h" | "r3" => Some(3),
        _ => None,
    }
}

fn based_memory_operand(
    module: &mut AsmModule,
    base: &str,
    displacement: Option<i128>,
) -> Result<Operand> {
    let mut memory = MemoryOperand::new();
    memory.base = Some(Register {
        name: module.intern(base)?,
        class: Some(module.intern("address")?),
        index: register_index(base),
    });
    memory.displacement = displacement.map(Expr::Integer);
    Ok(Operand::Memory(memory))
}

fn forced_width_operand(module: &mut AsmModule, width: u8, operand: Operand) -> Result<Operand> {
    let kind = match width {
        1 => "m32c.addr8",
        2 => "m32c.addr16",
        3 => "m32c.addr24",
        _ => return Err(Error::ValueOutOfRange("m32c address width")),
    };
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields: vec![operand],
    })
}

fn absolute_memory_operand(address: i128) -> Operand {
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(address));
    Operand::Memory(memory)
}

fn bit_target(module: &mut AsmModule, bit: u8, address: Operand) -> Result<Operand> {
    Ok(Operand::TargetSpecific {
        kind: module.intern("m32c.bit")?,
        fields: vec![Operand::Immediate(Expr::Integer(i128::from(bit))), address],
    })
}

fn read_word(bytes: &[u8]) -> u128 {
    bytes
        .iter()
        .enumerate()
        .fold(0_u128, |word, (offset, byte)| {
            word | (u128::from(*byte) << (offset * 8))
        })
}

#[cfg(test)]
#[expect(
    clippy::panic,
    clippy::too_many_lines,
    reason = "exhaustive test diagnostics retain form IDs and reviewed boundary context"
)]
mod tests {
    use super::*;
    use stratum_asm::{AsmTarget, IsaFamily};

    fn module() -> AsmModule {
        AsmModule::new(AsmTarget::new(IsaFamily::M32c))
    }

    fn form(opcode: u32) -> &'static FormData {
        FORMS.iter().find(|form| form.opcode == opcode).unwrap()
    }

    fn synthetic_form(encoding_bits: &'static str, mask: u128, value: u128) -> FormData {
        FormData {
            opcode: 0,
            mnemonic: "synthetic",
            syntax: "synthetic",
            minimum_size: 1,
            mask,
            value,
            encoding_bits,
            source: "synthetic test fact",
            operands: &[],
        }
    }

    fn register(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        })
    }

    fn memory(module: &mut AsmModule, base: Option<&str>, displacement: i128) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = base.map(|name| Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        });
        memory.displacement = Some(Expr::Integer(displacement));
        Operand::Memory(memory)
    }

    fn direct_memory(module: &mut AsmModule, base: &str) -> Operand {
        let mut memory = MemoryOperand::new();
        memory.base = Some(Register {
            name: module.intern(base).unwrap(),
            class: None,
            index: None,
        });
        Operand::Memory(memory)
    }

    fn target(module: &mut AsmModule, kind: &str, operand: Operand) -> Operand {
        Operand::TargetSpecific {
            kind: module.intern(kind).unwrap(),
            fields: vec![operand],
        }
    }

    macro_rules! instruction {
        ($module:expr, $opcode:expr, $mnemonic:expr, $operands:expr $(,)?) => {{
            let operands = $operands;
            let mut instruction = Instruction::new($opcode, $module.intern($mnemonic).unwrap());
            instruction.operands = operands;
            instruction
        }};
    }

    fn expect_address(
        module: &AsmModule,
        operand: &Operand,
        size: DataSize,
        code: u8,
        extension: &[u8],
    ) {
        let encoded = encode_address(module, operand, Some(size), false).unwrap();
        assert_eq!(encoded.code, code);
        assert_eq!(encoded.extension, extension);
    }

    fn bit(module: &mut AsmModule) -> Operand {
        Operand::TargetSpecific {
            kind: module.intern("m32c.bit").unwrap(),
            fields: vec![
                Operand::Immediate(Expr::Integer(0)),
                register(module, "r0l"),
            ],
        }
    }

    fn sample_selector(module: &mut AsmModule, opcode: u32) -> Operand {
        let name = match opcode {
            72 | 74 => "c",
            100 | 103 | 142 | 150 | 184 => "dct0",
            101 | 104 | 144 | 152 | 183 => "intb",
            102 | 105 | 182 => "dma0",
            126 => "r2r0",
            201 => "r0l",
            _ => panic!("unexpected selector form {opcode}"),
        };
        register(module, name)
    }

    fn sample_fixed_register(module: &mut AsmModule, role: Role<'_>) -> Operand {
        let name = match role.name {
            "a0_a1" => "a0",
            "r1h" => "r1h",
            "r2r0" => "r2r0",
            "r0l" | "r0_r0l" | "r0l_r0" => "r0l",
            "r1l_r1" => "r1l",
            "sp" => "sp",
            "c" => "c",
            other => panic!("unexpected fixed register {other}"),
        };
        register(module, name)
    }

    fn sample_immediate(form: &FormData, role: Role<'_>) -> i128 {
        if role.bits == "0" {
            0
        } else {
            match form.opcode {
                9 | 12 | 158 | 166 | 168 | 170..=172 | 176 => 1,
                93 | 99 => 18,
                _ => 0,
            }
        }
    }

    fn sample_instruction(module: &mut AsmModule, form: &FormData) -> Instruction {
        let layout = parse_layout(form).unwrap();
        let size = if form.opcode == 116 {
            Some(DataSize::Word)
        } else if form.syntax.contains(".<size>") {
            Some(DataSize::Byte)
        } else {
            syntax_fixed_size(form.syntax)
        };
        let condition = form.mnemonic.ends_with("cnd").then_some(0);
        let direction = (form.mnemonic == "movdir").then_some(0);
        let mnemonic =
            decoded_mnemonic(form, size, syntax_format(form.syntax), condition, direction).unwrap();
        let mut instruction = Instruction::new(form.opcode, module.intern(&mnemonic).unwrap());
        for index in 0..role_count(form) {
            let role = role_at(form, index).unwrap();
            let operand = match role_kind(form, &layout, role) {
                RoleKind::Address(field) => {
                    if matches!(form.opcode, 126 | 151) {
                        memory(module, Some("a0"), 1)
                    } else if !short_address_allows_direct(form.opcode) {
                        memory(module, Some("sb"), 0)
                    } else {
                        let operand_size = address_data_size(form.opcode, field, size);
                        let name = if form.opcode == 133 {
                            "r3"
                        } else {
                            match operand_size {
                                Some(DataSize::Byte) => "r0l",
                                Some(DataSize::Long) => "r2r0",
                                _ => "r0",
                            }
                        };
                        register(module, name)
                    }
                }
                RoleKind::BitAddress(_) => bit(module),
                RoleKind::ShortBit => Operand::TargetSpecific {
                    kind: module.intern("m32c.bit").unwrap(),
                    fields: vec![
                        Operand::Immediate(Expr::Integer(0)),
                        memory(module, None, 0),
                    ],
                },
                RoleKind::Immediate => {
                    Operand::Immediate(Expr::Integer(sample_immediate(form, role)))
                }
                RoleKind::Branch => {
                    Operand::Expression(Expr::Integer(if form.opcode == 88 { 2 } else { 0 }))
                }
                RoleKind::Selector => sample_selector(module, form.opcode),
                RoleKind::RegisterList => Operand::TargetSpecific {
                    kind: module.intern("m32c.register-list").unwrap(),
                    fields: vec![register(module, "r0")],
                },
                RoleKind::FixedRegister => sample_fixed_register(module, role),
                RoleKind::FixedMemory => {
                    if role.name == "dsp_8_sp" {
                        memory(module, Some("sp"), 0)
                    } else {
                        memory(module, None, 0)
                    }
                }
            };
            instruction.operands.push(operand);
        }
        instruction
    }

    #[test]
    fn every_reviewed_form_has_a_valid_bit_layout() {
        assert_eq!(FORMS.len(), 203);
        for form in FORMS {
            let layout = parse_layout(form).unwrap();
            assert!(layout.opcode_size > 0, "form {}", form.opcode);
        }
    }

    #[test]
    fn opcode_independent_form_selection_encodes_every_reviewed_sample() {
        let mut module = module();
        for form in FORMS {
            let mut instruction = sample_instruction(&mut module, form);
            let expected = encode_instruction(&module, &instruction).unwrap();
            instruction.opcode = 0;
            assert!(encode_instruction(&module, &instruction).unwrap().len() <= expected.len());
        }
    }

    #[test]
    #[should_panic(expected = "unexpected selector form")]
    fn sample_selector_rejects_non_selector_forms() {
        let mut module = module();
        let _ = sample_selector(&mut module, 0);
    }

    #[test]
    #[should_panic(expected = "unexpected fixed register")]
    fn sample_fixed_register_rejects_unknown_roles() {
        let mut module = module();
        let _ = sample_fixed_register(
            &mut module,
            Role {
                name: "unknown",
                kind: "register",
                bits: "1",
            },
        );
    }

    #[test]
    fn fixed_forms_still_round_trip() {
        let fixed = [
            (32, "brk", &[0x00][..]),
            (33, "brk2", &[0x08][..]),
            (68, "exitd", &[0xfc][..]),
            (73, "freit", &[0x9f][..]),
            (86, "into", &[0xbf][..]),
            (138, "nop", &[0xde][..]),
            (155, "reit", &[0x9e][..]),
            (160, "rts", &[0xdf][..]),
            (199, "und", &[0xff][..]),
            (200, "wait", &[0xb2, 0x03][..]),
        ];
        let backend = crate::backend();
        let mut module = module();
        for (opcode, mnemonic, bytes) in fixed {
            let instruction = Instruction::new(opcode, module.intern(mnemonic).unwrap());
            assert_eq!(
                encode_instruction(&module, &instruction).unwrap(),
                bytes,
                "{mnemonic}"
            );
            let (decoded, used) = decode_instruction(&mut module, bytes).unwrap().unwrap();
            assert_eq!(used, bytes.len(), "{mnemonic}");
            assert_eq!(decoded.opcode, opcode, "{mnemonic}");
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), mnemonic);
            assert_eq!(backend.instruction_count(), 203);
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "raw transport and absolute expression boundaries form one public contract"
    )]
    fn raw_transport_cache_and_absolute_expressions_are_complete() {
        let mut module = module();
        for (mnemonic, expected) in [
            ("insn", vec![0x12, 0x34]),
            (".byte", vec![0x12, 0x34]),
            (".short", vec![0x12, 0x00, 0x34, 0x00]),
            (".word", vec![0x12, 0x00, 0x34, 0x00]),
            (
                ".long",
                vec![0x12, 0x00, 0x00, 0x00, 0x34, 0x00, 0x00, 0x00],
            ),
        ] {
            let instruction = instruction!(
                &mut module,
                0,
                mnemonic,
                vec![
                    Operand::Immediate(Expr::Integer(0x12)),
                    Operand::Expression(Expr::Integer(0x34)),
                ],
            );
            assert_eq!(encode_instruction(&module, &instruction).unwrap(), expected);
        }
        let empty = instruction!(&mut module, 0, ".byte", vec![]);
        assert!(encode_instruction(&module, &empty).is_err());
        let wrong = instruction!(&mut module, 0, ".byte", vec![register(&mut module, "r0l")],);
        assert!(encode_instruction(&module, &wrong).is_err());

        let mut cached = instruction!(&mut module, 0, "unknown", vec![]);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa],
            canonical: false,
        });
        assert_eq!(encode_instruction(&module, &cached).unwrap(), [0xaa]);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![],
            canonical: false,
        });
        assert!(encode_instruction(&module, &cached).is_err());
        let unknown = instruction!(&mut module, 0, "unknown", vec![]);
        assert!(encode_instruction(&module, &unknown).is_err());
        let wrong_opcode = instruction!(&mut module, u32::MAX, "nop", vec![]);
        assert!(encode_instruction(&module, &wrong_opcode).is_err());
        assert!(decode_instruction(&mut module, &[]).unwrap().is_none());

        assert_eq!(DataSize::Word.bytes(), 2);
        assert_eq!(DataSize::Long.bytes(), 4);
        for (op, expected) in [
            (UnaryOp::Neg, -5),
            (UnaryOp::BitNot, !5),
            (UnaryOp::LogicalNot, 0),
        ] {
            assert_eq!(
                eval_absolute(&Expr::unary(op, Expr::Integer(5))).unwrap(),
                expected
            );
        }
        for (op, expected) in [
            (BinaryOp::Add, 9),
            (BinaryOp::Sub, 3),
            (BinaryOp::Mul, 18),
            (BinaryOp::Div, 2),
            (BinaryOp::Rem, 0),
            (BinaryOp::BitAnd, 2),
            (BinaryOp::BitOr, 7),
            (BinaryOp::BitXor, 5),
            (BinaryOp::Shl, 48),
            (BinaryOp::Shr, 0),
            (BinaryOp::Eq, 0),
            (BinaryOp::Ne, -1),
            (BinaryOp::Lt, 0),
            (BinaryOp::Gt, -1),
            (BinaryOp::Le, 0),
            (BinaryOp::Ge, -1),
        ] {
            assert_eq!(
                eval_absolute(&Expr::binary(op, Expr::Integer(6), Expr::Integer(3))).unwrap(),
                expected
            );
        }
        for expression in [
            Expr::unary(UnaryOp::Neg, Expr::Integer(i128::MIN)),
            Expr::binary(BinaryOp::Add, Expr::Integer(i128::MAX), Expr::Integer(1)),
            Expr::binary(BinaryOp::Div, Expr::Integer(1), Expr::Integer(0)),
            Expr::binary(BinaryOp::Rem, Expr::Integer(1), Expr::Integer(0)),
            Expr::binary(BinaryOp::Shl, Expr::Integer(1), Expr::Integer(-1)),
            Expr::binary(BinaryOp::Shr, Expr::Integer(1), Expr::Integer(129)),
        ] {
            assert!(eval_absolute(&expression).is_err());
        }
        let symbol = module.intern("external").unwrap();
        assert!(expr_value(&module, &Expr::Symbol(symbol), "raw").is_err());
        let modifier = module.intern("hi").unwrap();
        assert!(
            expr_value(
                &module,
                &Expr::reloc_modifier(modifier, Expr::Integer(1)),
                "raw"
            )
            .is_err()
        );

        let mut bytes = Vec::new();
        assert!(append_integer(&mut bytes, 0, 0, false).is_err());
        assert!(append_integer(&mut bytes, 0, 17, false).is_err());
        assert!(append_integer(&mut bytes, -1, 1, false).is_err());
        assert!(append_integer(&mut bytes, 256, 1, false).is_err());
        assert!(append_integer(&mut bytes, -1, 16, true).is_ok());
        assert!(checked_twos_complement(0, 0).is_err());
        assert!(checked_twos_complement(0, 129).is_err());
        assert_eq!(checked_twos_complement(-1, 128).unwrap(), u128::MAX);
        assert_eq!(sign_extend(-1, 128).unwrap(), -1);
        assert!(sign_extend(0, 0).is_err());
    }

    #[test]
    fn final_xchg_and_xor_forms_match_the_reviewed_diagrams() {
        let mut module = module();

        let mut xchg = Instruction::new(201, module.intern("xchg.b").unwrap());
        xchg.operands = vec![register(&mut module, "r0h"), register(&mut module, "a0")];
        let bytes = encode_instruction(&module, &xchg).unwrap();
        assert_eq!(bytes, [0xd0, 0x8c]);
        let (mut decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded.opcode, 201);
        decoded.encoding = None;
        assert_eq!(encode_instruction(&module, &decoded).unwrap(), bytes);

        let mut reserved_xchg = Instruction::new(201, module.intern("xchg.b").unwrap());
        reserved_xchg.operands = vec![register(&mut module, "r2r0"), register(&mut module, "a0")];
        assert!(encode_instruction(&module, &reserved_xchg).is_err());

        let mut xor_immediate = Instruction::new(202, module.intern("xor.w").unwrap());
        xor_immediate.operands = vec![
            Operand::Immediate(Expr::Integer(0x1234)),
            register(&mut module, "a0"),
        ];
        let bytes = encode_instruction(&module, &xor_immediate).unwrap();
        assert_eq!(bytes, [0x91, 0x8e, 0x34, 0x12]);
        let (mut decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded.opcode, 202);
        decoded.encoding = None;
        assert_eq!(encode_instruction(&module, &decoded).unwrap(), bytes);

        let mut xor_register = Instruction::new(203, module.intern("xor.b").unwrap());
        xor_register.operands = vec![register(&mut module, "r0l"), register(&mut module, "r1l")];
        let bytes = encode_instruction(&module, &xor_register).unwrap();
        assert_eq!(bytes, [0xc8, 0xe9]);
        let (mut decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded.opcode, 203);
        decoded.encoding = None;
        assert_eq!(encode_instruction(&module, &decoded).unwrap(), bytes);
    }

    #[test]
    fn general_address_immediate_and_indirect_prefixes_encode() {
        let mut module = module();
        let add = module.intern("add.b:g").unwrap();
        let mut instruction = Instruction::new(5, add);
        instruction.operands = vec![
            Operand::Immediate(Expr::Integer(0x7f)),
            register(&mut module, "r0l"),
        ];
        let bytes = encode_instruction(&module, &instruction).unwrap();
        assert_eq!(bytes.len(), 3);
        let (decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(used, 3);
        assert_eq!(decoded.opcode, 5);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), "add.b:g");

        let mut memory = MemoryOperand::new();
        memory.base = Some(Register {
            name: module.intern("a0").unwrap(),
            class: None,
            index: None,
        });
        let indirect = Operand::TargetSpecific {
            kind: module.intern("m32c.indirect").unwrap(),
            fields: vec![Operand::Memory(memory)],
        };
        instruction.operands[1] = indirect;
        let bytes = encode_instruction(&module, &instruction).unwrap();
        assert_eq!(bytes.first(), Some(&INDIRECT_SINGLE));
        let (_, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
    }

    #[test]
    fn branch_boundaries_apply_the_manual_pc_bias() {
        let mut module = module();
        let branch = module.intern("jne").unwrap();
        for delta in [-127, 128] {
            let mut instruction = Instruction::new(87, branch);
            instruction.operands = vec![Operand::Expression(Expr::Integer(delta))];
            let bytes = encode_instruction(&module, &instruction).unwrap();
            assert_eq!(bytes.len(), 2);
            let (decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(used, 2);
            assert_eq!(decoded.operands, instruction.operands);
        }
        let mut invalid = Instruction::new(87, branch);
        invalid.operands = vec![Operand::Expression(Expr::Integer(129))];
        assert!(encode_instruction(&module, &invalid).is_err());

        for delta in [-32_767, 32_768] {
            let instruction = instruction!(
                &mut module,
                90,
                "jmp.w",
                vec![Operand::Expression(Expr::Integer(delta))]
            );
            let bytes = encode_instruction(&module, &instruction).unwrap();
            let (decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(used, 3);
            assert_eq!(decoded.operands, instruction.operands);
        }
        for delta in [-32_768, 32_769] {
            let instruction = instruction!(
                &mut module,
                90,
                "jmp.w",
                vec![Operand::Expression(Expr::Integer(delta))]
            );
            assert!(encode_instruction(&module, &instruction).is_err());
        }

        for delta in [-126, 129] {
            let instruction = instruction!(
                &mut module,
                17,
                "adjnz.b",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    register(&mut module, "r0l"),
                    Operand::Expression(Expr::Integer(delta)),
                ]
            );
            let bytes = encode_instruction(&module, &instruction).unwrap();
            let (decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(used, bytes.len());
            assert_eq!(decoded.operands[0], instruction.operands[0]);
            assert_eq!(decoded.operands[2], instruction.operands[2]);
        }
        for delta in [-127, 130] {
            let instruction = instruction!(
                &mut module,
                17,
                "adjnz.b",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    register(&mut module, "r0l"),
                    Operand::Expression(Expr::Integer(delta)),
                ]
            );
            assert!(encode_instruction(&module, &instruction).is_err());
        }

        for delta in [2, 9] {
            let instruction = instruction!(
                &mut module,
                88,
                "jmp.s",
                vec![Operand::Expression(Expr::Integer(delta))]
            );
            assert_eq!(encode_instruction(&module, &instruction).unwrap().len(), 1);
        }
        for delta in [1, 10] {
            let instruction = instruction!(
                &mut module,
                88,
                "jmp.s",
                vec![Operand::Expression(Expr::Integer(delta))]
            );
            assert!(encode_instruction(&module, &instruction).is_err());
        }

        for target in [0, 0xff_ffff] {
            let instruction = instruction!(
                &mut module,
                91,
                "jmp.a",
                vec![Operand::Expression(Expr::Integer(target))]
            );
            assert_eq!(encode_instruction(&module, &instruction).unwrap().len(), 4);
        }
        for target in [-1, 0x100_0000] {
            let instruction = instruction!(
                &mut module,
                91,
                "jmp.a",
                vec![Operand::Expression(Expr::Integer(target))]
            );
            assert!(encode_instruction(&module, &instruction).is_err());
        }
    }

    #[test]
    fn general_address_map_honors_width_and_signedness_boundaries() {
        let mut module = module();

        let operand = direct_memory(&mut module, "a0");
        expect_address(&module, &operand, DataSize::Byte, 0x00, &[]);
        let operand = direct_memory(&mut module, "a1");
        expect_address(&module, &operand, DataSize::Word, 0x01, &[]);

        for (value, code, extension) in [
            (0, 0x04, vec![0]),
            (0xff, 0x04, vec![0xff]),
            (0x100, 0x08, vec![0, 1]),
            (0x1_0000, 0x0c, vec![0, 0, 1]),
        ] {
            let operand = memory(&mut module, Some("a0"), value);
            expect_address(&module, &operand, DataSize::Byte, code, &extension);
        }
        for (value, code, extension) in [
            (-128, 0x07, vec![0x80]),
            (127, 0x07, vec![0x7f]),
            (-129, 0x0b, vec![0x7f, 0xff]),
            (128, 0x0b, vec![0x80, 0]),
        ] {
            let operand = memory(&mut module, Some("fb"), value);
            expect_address(&module, &operand, DataSize::Word, code, &extension);
        }
        for (value, code, extension) in [
            (0xffff, 0x0f, vec![0xff, 0xff]),
            (0x1_0000, 0x0e, vec![0, 0, 1]),
        ] {
            let operand = memory(&mut module, None, value);
            expect_address(&module, &operand, DataSize::Long, code, &extension);
        }

        let inner = memory(&mut module, Some("fb"), 128);
        let forced = target(&mut module, "m32c.addr8", inner);
        assert!(encode_address(&module, &forced, Some(DataSize::Word), false).is_err());
        let operand = memory(&mut module, Some("sb"), 0x1_0000);
        assert!(encode_address(&module, &operand, Some(DataSize::Word), false).is_err());
        let operand = memory(&mut module, Some("a0"), 0x100_0000);
        assert!(encode_address(&module, &operand, Some(DataSize::Long), false).is_err());
    }

    #[test]
    fn address_wrappers_modes_and_decode_maps_are_exhaustive() {
        let mut module = module();
        let register_operand = register(&mut module, "r0l");
        let unknown_wrapper = target(&mut module, "m32c.unknown", register_operand.clone());
        let (unwrapped, indirect, forced) = unwrap_address(&module, &unknown_wrapper).unwrap();
        assert_eq!(unwrapped, &unknown_wrapper);
        assert!(!indirect);
        assert_eq!(forced, None);

        for (kind, width) in [("m32c.addr16", 2), ("m32c.addr24", 3)] {
            let wrapped = target(&mut module, kind, register_operand.clone());
            let (_, indirect, forced) = unwrap_address(&module, &wrapped).unwrap();
            assert!(!indirect);
            assert_eq!(forced, Some(width));
        }
        for kind in ["m32c.indirect", "m32c.addr16", "m32c.addr24"] {
            let malformed = Operand::TargetSpecific {
                kind: module.intern(kind).unwrap(),
                fields: vec![],
            };
            assert!(unwrap_address(&module, &malformed).is_err());
        }
        let inner = target(&mut module, "m32c.indirect", register_operand.clone());
        let duplicate_indirect = target(&mut module, "m32c.indirect", inner);
        assert!(unwrap_address(&module, &duplicate_indirect).is_err());
        for outer in ["m32c.addr8", "m32c.addr16", "m32c.addr24"] {
            let inner = target(&mut module, "m32c.addr16", register_operand.clone());
            let duplicate = target(&mut module, outer, inner);
            assert!(unwrap_address(&module, &duplicate).is_err());
        }
        for inner_kind in ["m32c.addr8", "m32c.addr24"] {
            let inner = target(&mut module, inner_kind, register_operand.clone());
            let duplicate = target(&mut module, "m32c.addr16", inner);
            assert!(unwrap_address(&module, &duplicate).is_err());
        }

        let unknown_register = register(&mut module, "unknown");
        assert!(encode_address(&module, &unknown_register, None, false).is_err());
        assert!(
            encode_address(&module, &Operand::Immediate(Expr::Integer(0)), None, false).is_err()
        );
        let indirect_register = target(&mut module, "m32c.indirect", register_operand.clone());
        assert!(encode_address(&module, &indirect_register, Some(DataSize::Byte), true).is_err());
        let word_register = register(&mut module, "r0");
        assert!(encode_address(&module, &word_register, Some(DataSize::Byte), true).is_err());

        let mut indexed = MemoryOperand::new();
        indexed.index = Some(Register {
            name: module.intern("a0").unwrap(),
            class: None,
            index: None,
        });
        assert!(memory_address(&module, &indexed, None, false, false).is_err());
        let mut scaled = MemoryOperand::new();
        scaled.scale = 2;
        assert!(memory_address(&module, &scaled, None, false, false).is_err());
        let invalid_base = direct_memory(&mut module, "r0");
        assert!(encode_address(&module, &invalid_base, None, false).is_err());

        for (base, value, forced, expected) in [
            (None, 0_i128, Some(2), 0x0f),
            (None, 0x1_0000, Some(3), 0x0e),
            (Some("a0"), 0, Some(1), 0x04),
            (Some("a1"), 0, Some(1), 0x05),
            (Some("sb"), 0, Some(1), 0x06),
            (Some("fb"), 0, Some(1), 0x07),
            (Some("a0"), 0, Some(2), 0x08),
            (Some("a1"), 0, Some(2), 0x09),
            (Some("sb"), 0, Some(2), 0x0a),
            (Some("fb"), 0, Some(2), 0x0b),
            (Some("a0"), 0, Some(3), 0x0c),
            (Some("a1"), 0, Some(3), 0x0d),
        ] {
            assert_eq!(choose_memory_mode(base, value, forced).unwrap().0, expected);
        }
        assert!(choose_memory_mode(None, 0, Some(1)).is_err());
        assert!(choose_memory_mode(Some("sb"), 0, Some(3)).is_err());
        assert!(choose_memory_mode(Some("fb"), 0, Some(3)).is_err());
        assert!(choose_memory_mode(Some("sp"), 0, None).is_err());
        assert_eq!(choose_memory_mode(Some("a1"), 0, None).unwrap().0, 0x05);
        assert!(unsigned_width(-1, 3).is_err());
        assert!(unsigned_width(0x100_0000, 3).is_err());
        assert!(signed_width(0x8000, 2).is_err());

        assert!(bit_operand(&module, &register_operand).is_err());
        let wrong_bit = target(&mut module, "m32c.unknown", register_operand.clone());
        assert!(bit_operand(&module, &wrong_bit).is_err());
        let malformed_bit = Operand::TargetSpecific {
            kind: module.intern("m32c.bit").unwrap(),
            fields: vec![Operand::Immediate(Expr::Integer(0))],
        };
        assert!(bit_operand(&module, &malformed_bit).is_err());
        let oversized_bit = Operand::TargetSpecific {
            kind: module.intern("m32c.bit").unwrap(),
            fields: vec![
                Operand::Immediate(Expr::Integer(256)),
                register_operand.clone(),
            ],
        };
        assert!(bit_operand(&module, &oversized_bit).is_err());
        let invalid_bit_value = Operand::TargetSpecific {
            kind: module.intern("m32c.bit").unwrap(),
            fields: vec![register_operand.clone(), register_operand.clone()],
        };
        assert!(bit_operand(&module, &invalid_bit_value).is_err());

        let absolute = memory(&mut module, None, 0);
        let indirect_absolute = target(&mut module, "m32c.indirect", absolute);
        assert!(absolute_memory(&module, &indirect_absolute).is_err());
        assert!(absolute_memory(&module, &register_operand).is_err());
        let based = memory(&mut module, Some("a0"), 0);
        assert!(absolute_memory(&module, &based).is_err());
        let mut missing = MemoryOperand::new();
        assert!(absolute_memory(&module, &Operand::Memory(missing.clone())).is_err());
        missing.scale = 2;
        assert!(absolute_memory(&module, &Operand::Memory(missing)).is_err());

        let layout = Layout::new();
        let mut form = FORMS[0];
        let indirect_address = EncodedAddress {
            code: 0x02,
            extension: Vec::new(),
            indirect: true,
        };
        assert!(
            indirect_prefix(
                &form,
                &layout,
                &[(0, AddressField::Source, indirect_address.clone())]
            )
            .is_err()
        );
        form.opcode = 2;
        let mut long_extension = indirect_address;
        long_extension.extension = vec![0; 4];
        assert!(
            indirect_prefix(&form, &layout, &[(0, AddressField::Source, long_extension)]).is_err()
        );
        for opcode in 0..=203 {
            let _ = indirect_allowed(opcode);
        }

        assert!(!decoded_indirect(None, AddressField::Source, 1).unwrap());
        assert!(decoded_indirect(Some(INDIRECT_SINGLE), AddressField::Source, 1).unwrap());
        assert!(decoded_indirect(Some(INDIRECT_SOURCE), AddressField::Source, 1).is_err());
        for (prefix, field, expected) in [
            (INDIRECT_BOTH, AddressField::Source, true),
            (INDIRECT_SOURCE, AddressField::Source, true),
            (INDIRECT_DESTINATION, AddressField::Destination, true),
            (INDIRECT_SOURCE, AddressField::Destination, false),
            (INDIRECT_DESTINATION, AddressField::Source, false),
        ] {
            assert_eq!(decoded_indirect(Some(prefix), field, 2).unwrap(), expected);
        }
        assert!(decoded_indirect(Some(0xff), AddressField::Source, 2).is_err());

        for code in 0x04..=0x0f {
            assert!(address_extension(code).is_ok());
            let mut cursor = 0;
            assert!(
                decode_address(
                    &mut module,
                    &[1, 2, 3],
                    &mut cursor,
                    code,
                    Some(DataSize::Word),
                    false,
                    false,
                    None,
                )
                .is_ok()
            );
        }
        assert!(address_extension(0x03).is_err());
        for code in [0x00, 0x01, 0x02, 0x03] {
            let mut cursor = 0;
            assert!(
                decode_address(
                    &mut module,
                    &[],
                    &mut cursor,
                    code,
                    Some(DataSize::Word),
                    false,
                    false,
                    None,
                )
                .is_ok()
            );
        }
        let mut cursor = 0;
        assert!(
            decode_address(&mut module, &[], &mut cursor, 0x02, None, false, true, None,).is_ok()
        );
        let mut cursor = 0;
        assert!(
            decode_address(
                &mut module,
                &[0],
                &mut cursor,
                0x04,
                None,
                false,
                false,
                Some(2),
            )
            .is_err()
        );
        let mut cursor = 0;
        assert!(
            decode_address(
                &mut module,
                &[],
                &mut cursor,
                0x20,
                None,
                false,
                false,
                None,
            )
            .is_err()
        );

        for code in 0x10..=0x13 {
            assert!(register_for_code(code, Some(DataSize::Byte), true).is_ok());
        }
        assert!(register_for_code(0x09, Some(DataSize::Byte), true).is_err());
        for (code, size) in [
            (0x10, DataSize::Byte),
            (0x11, DataSize::Byte),
            (0x12, DataSize::Long),
            (0x13, DataSize::Long),
            (0x10, DataSize::Word),
            (0x11, DataSize::Word),
            (0x12, DataSize::Word),
            (0x13, DataSize::Word),
        ] {
            assert!(register_for_code(code, Some(size), false).is_ok());
        }
        assert!(register_for_code(0x10, Some(DataSize::Long), false).is_err());
        assert!(register_for_code(0x09, None, false).is_err());

        let absolute = absolute_memory_operand(0);
        assert!(forced_width_operand(&mut module, 2, absolute.clone()).is_ok());
        assert!(forced_width_operand(&mut module, 3, absolute.clone()).is_ok());
        assert!(forced_width_operand(&mut module, 4, absolute).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "synthetic facts exercise every validation boundary of the generated inventory"
    )]
    fn generated_layout_role_size_and_value_validators_reject_bad_facts() {
        let mut module = module();
        assert!(parse_mnemonic("add:x").is_err());
        assert!(parse_mnemonic("add.x").is_err());
        assert!(condition_code("invalid").is_none());

        let generic = FORMS
            .iter()
            .find(|form| form.syntax.contains(":g"))
            .unwrap();
        let parsed = ParsedMnemonic {
            base: generic.mnemonic.to_string(),
            size: generic.syntax.contains(".<size>").then_some(DataSize::Byte),
            format: Some(Format::Quick),
        };
        assert!(match_form_name(generic, &parsed).is_none());
        let fixed = FORMS
            .iter()
            .find(|form| syntax_fixed_size(form.syntax) == Some(DataSize::Byte))
            .unwrap();
        let parsed = ParsedMnemonic {
            base: fixed.mnemonic.to_string(),
            size: Some(DataSize::Word),
            format: syntax_format(fixed.syntax),
        };
        assert!(match_form_name(fixed, &parsed).is_none());
        let no_size = FORMS
            .iter()
            .find(|form| {
                syntax_fixed_size(form.syntax).is_none() && !form.syntax.contains(".<size>")
            })
            .unwrap();
        let parsed = ParsedMnemonic {
            base: no_size.mnemonic.to_string(),
            size: Some(DataSize::Byte),
            format: syntax_format(no_size.syntax),
        };
        assert!(match_form_name(no_size, &parsed).is_none());

        assert!(parse_layout(&synthetic_form("", 0, 0)).is_err());
        let mut layout = Layout::new();
        assert!(record_token(&mut layout, "UNKNOWN", 1, 0).is_err());
        assert!(record_wide(&mut [NO_BIT; 2], 3, 0).is_err());
        assert!(record_wide(&mut [NO_BIT; 2], 2, 0).is_ok());
        let mut positions = [NO_BIT; 1];
        record_index(&mut positions, 0, 0).unwrap();
        assert!(record_index(&mut positions, 0, 1).is_err());
        let valid_layout = parse_layout(&synthetic_form("00000000", 0xff, 0)).unwrap();
        let mut missing_source = synthetic_form("00000000", 0xff, 0);
        missing_source.source = "";
        assert!(validate_layout(&missing_source, &valid_layout).is_err());
        let mismatch = synthetic_form("00000000", 0, 0);
        assert!(validate_layout(&mismatch, &valid_layout).is_err());
        let long_bits = alloc::boxed::Box::leak("0".repeat(256).into_boxed_str());
        let long_form = synthetic_form(long_bits, u128::MAX, 0);
        let mut long_layout = Layout::new();
        long_layout.opcode_size = 32;
        assert!(parsed_fixed(&long_form, &long_layout).is_err());
        let short_layout = Layout {
            opcode_size: 2,
            ..Layout::new()
        };
        assert!(parsed_fixed(&synthetic_form("00000000", 0xff, 0), &short_layout).is_err());
        let mut word = 0_u128;
        assert!(set_field(&mut word, &[0], 2).is_err());
        assert!(set_field(&mut word, &[0], 1).is_ok());
        assert!(set_field(&mut word, &[NO_BIT], 0).is_ok());

        let mut role_layout = Layout::new();
        role_layout.source[0] = 0;
        assert_eq!(
            role_kind(
                form(1),
                &role_layout,
                Role {
                    name: "dest",
                    kind: "register",
                    bits: "1",
                },
            ),
            RoleKind::Address(AddressField::Source)
        );
        assert_eq!(
            role_kind(
                form(1),
                &Layout::new(),
                Role {
                    name: "dsp_8_sp",
                    kind: "register",
                    bits: "1",
                },
            ),
            RoleKind::FixedMemory
        );
        assert_eq!(
            role_kind(
                form(1),
                &Layout::new(),
                Role {
                    name: "unknown",
                    kind: "unknown",
                    bits: "1",
                },
            ),
            RoleKind::FixedRegister
        );
        assert_eq!(selector_role(0), None);
        let extra_operand = instruction!(
            &mut module,
            138,
            "nop",
            vec![Operand::Immediate(Expr::Integer(0))],
        );
        assert!(encode_form(&module, &extra_operand, form(138), None, None, None, None,).is_err());

        let movs = form(116);
        let movs_layout = parse_layout(movs).unwrap();
        assert!(validate_size(movs, &movs_layout, Some(DataSize::Byte)).is_err());
        let mut word = 0;
        assert!(encode_size(movs, &movs_layout, Some(DataSize::Byte), &mut word).is_err());
        assert!(encode_size(movs, &movs_layout, Some(DataSize::Long), &mut word).is_ok());
        let quick = FORMS
            .iter()
            .find(|form| parse_layout(form).is_ok_and(|layout| position_count(&layout.size) == 2))
            .unwrap();
        let quick_layout = parse_layout(quick).unwrap();
        assert!(validate_size(quick, &quick_layout, None).is_err());
        assert!(encode_size(quick, &quick_layout, Some(DataSize::Word), &mut word).is_ok());
        assert!(encode_size(quick, &quick_layout, Some(DataSize::Long), &mut word).is_ok());
        let one_bit = form(1);
        let one_layout = parse_layout(one_bit).unwrap();
        assert_eq!(position_count(&one_layout.size), 1);
        assert!(validate_size(one_bit, &one_layout, Some(DataSize::Long)).is_err());
        assert!(encode_size(one_bit, &one_layout, Some(DataSize::Word), &mut word).is_ok());
        assert!(encode_size(one_bit, &one_layout, Some(DataSize::Long), &mut word).is_err());
        let mut synthetic_quick_layout = Layout::new();
        synthetic_quick_layout.size[0] = 0;
        synthetic_quick_layout.size[1] = 1;
        let synthetic_quick = synthetic_form("00000000", 0xff, 0);
        assert!(validate_size(&synthetic_quick, &synthetic_quick_layout, None).is_err());

        let mut short_layout = Layout::new();
        short_layout.source[0] = 0;
        short_layout.source[1] = 1;
        let mut short_form = *form(1);
        short_form.opcode = 1;
        for code in [0x12, 0x0f, 0x06, 0x07] {
            assert!(
                set_address_field(
                    &short_form,
                    &mut word,
                    &short_layout,
                    AddressField::Source,
                    code,
                )
                .is_ok()
            );
        }
        assert!(
            set_address_field(
                &short_form,
                &mut word,
                &short_layout,
                AddressField::Source,
                0x08,
            )
            .is_err()
        );

        let address = |code| EncodedAddress {
            code,
            extension: Vec::new(),
            indirect: false,
        };
        assert!(validate_address_code(70, AddressField::Source, None, &address(0x02)).is_err());
        assert!(
            validate_address_code(127, AddressField::Destination, None, &address(0x03)).is_err()
        );
        assert!(
            validate_address_code(
                159,
                AddressField::Destination,
                Some(DataSize::Byte),
                &address(0x11),
            )
            .is_err()
        );

        let c = register(&mut module, "c");
        assert!(selector_value(&module, 0, &c, None).is_err());
        for (size, value) in [
            (DataSize::Word, 0),
            (DataSize::Byte, 1),
            (DataSize::Word, 1),
            (DataSize::Byte, 2),
            (DataSize::Word, 2),
            (DataSize::Byte, 3),
            (DataSize::Word, 3),
            (DataSize::Word, 4),
            (DataSize::Byte, 5),
            (DataSize::Word, 5),
        ] {
            assert!(selector_operand(&mut module, 201, value, Some(size)).is_ok());
        }
        assert!(selector_operand(&mut module, 201, 6, Some(DataSize::Byte)).is_err());
        assert!(selector_operand(&mut module, 0, 0, None).is_err());
        assert!(register_list_value(&module, 145, &c).is_err());
        let wrong_list = target(&mut module, "m32c.unknown", c.clone());
        assert!(register_list_value(&module, 145, &wrong_list).is_err());

        let mut fixed_word = 0;
        let unknown_role = Role {
            name: "unknown",
            kind: "register",
            bits: "1",
        };
        assert!(
            encode_fixed_register(
                &module,
                form(1),
                unknown_role,
                &c,
                &Layout::new(),
                &mut fixed_word,
                None,
            )
            .is_err()
        );
        let sp_role = Role {
            name: "sp",
            kind: "register",
            bits: "1",
        };
        assert!(
            encode_fixed_register(
                &module,
                form(1),
                sp_role,
                &c,
                &Layout::new(),
                &mut fixed_word,
                None,
            )
            .is_err()
        );
        assert!(decode_fixed_register(&mut module, unknown_role, &Layout::new(), 0, None).is_err());
        let r0_role = Role {
            name: "r0_r0l",
            kind: "register",
            bits: "1",
        };
        let r0 = register(&mut module, "r0");
        assert!(
            encode_fixed_register(
                &module,
                form(1),
                r0_role,
                &r0,
                &Layout::new(),
                &mut fixed_word,
                Some(DataSize::Byte),
            )
            .is_err()
        );
        let r1_role = Role {
            name: "r1l_r1",
            kind: "register",
            bits: "1",
        };
        let r1 = register(&mut module, "r1");
        assert!(
            encode_fixed_register(
                &module,
                form(1),
                r1_role,
                &r1,
                &Layout::new(),
                &mut fixed_word,
                Some(DataSize::Byte),
            )
            .is_err()
        );
        assert!(
            decode_fixed_register(
                &mut module,
                r0_role,
                &Layout::new(),
                0,
                Some(DataSize::Word)
            )
            .is_ok()
        );
        assert!(
            decode_fixed_register(
                &mut module,
                r1_role,
                &Layout::new(),
                0,
                Some(DataSize::Word)
            )
            .is_ok()
        );
        let mut dynamic_layout = Layout::new();
        dynamic_layout.destination[0] = 0;
        dynamic_layout.destination[1] = 1;
        let address_role = Role {
            name: "a0_a1",
            kind: "register",
            bits: "1",
        };
        assert!(
            decode_fixed_register(&mut module, address_role, &dynamic_layout, 1, None,).is_ok()
        );
        assert!(
            decode_fixed_register(&mut module, address_role, &dynamic_layout, 2, None,).is_err()
        );
        assert!(set_dynamic_field(&mut fixed_word, &[0], 2).is_err());
        assert!(register_name(&module, &Operand::Immediate(Expr::Integer(0))).is_err());

        let sp_memory_role = Role {
            name: "dsp_8_sp",
            kind: "memory",
            bits: "8",
        };
        assert!(fixed_memory_value(&module, sp_memory_role, &c).is_err());
        let wrong_sp = memory(&mut module, Some("a0"), 0);
        assert!(fixed_memory_value(&module, sp_memory_role, &wrong_sp).is_err());
        let too_far = memory(&mut module, Some("sp"), 128);
        assert!(fixed_memory_value(&module, sp_memory_role, &too_far).is_err());

        for (opcode, value) in [(9, 0), (12, 9), (85, 64), (107, 8), (163, 9), (7, 8)] {
            assert!(encode_inline_immediate(form(opcode), value).is_err());
        }
        assert!(encode_inline_immediate(form(9), 2).is_ok());
        assert!(encode_rotate_shift_immediate(0, 1).is_err());
        assert!(decode_rotate_shift_immediate(0, 1).is_err());
        for opcode in [9, 12, 37, 107, 85] {
            assert!(inline_width(form(opcode)).is_ok());
        }
        assert!(inline_width(form(1)).is_err());
        let no_immediate_width = synthetic_form("00000000", 0xff, 0);
        assert_eq!(
            immediate_width(&no_immediate_width, Some(DataSize::Word), 0).unwrap(),
            2
        );
        assert!(immediate_width(&no_immediate_width, None, 0).is_err());
        assert!(immediate_width(form(40), None, 0).is_err());
        let mut branch = Vec::new();
        assert!(encode_branch_extension(&mut branch, 0, 0).is_err());
        let mut cursor = 0;
        assert!(decode_branch_extension(&[], &mut cursor, 0).is_err());
        assert!(checked_twos_complement(256, 8).is_err());
        assert!(
            expr_value(
                &module,
                &Expr::binary(BinaryOp::Add, Expr::Integer(i128::MAX), Expr::Integer(1)),
                "expression",
            )
            .is_err()
        );

        let mut size_layout = Layout::new();
        size_layout.size[0] = 0;
        size_layout.size[1] = 1;
        assert!(decode_size(movs, &size_layout, 1).is_ok());
        assert!(decode_size(movs, &size_layout, 2).is_err());
        assert!(decode_size(quick, &size_layout, 3).is_err());
        let mut address_layout = Layout::new();
        address_layout.source[0] = 0;
        address_layout.source[1] = 1;
        for raw in [1_u128, 3] {
            assert_eq!(
                address_code(form(1), &address_layout, AddressField::Source, raw).unwrap(),
                if raw == 1 { 0x0f } else { 0x07 }
            );
        }

        assert!(decoded_mnemonic(form(1), None, None, Some(0), None).is_err());
        assert!(decoded_mnemonic(form(1), None, None, None, Some(4)).is_err());

        let synthetic_minimum = FormData {
            minimum_size: 2,
            ..synthetic_form("00000000", 0xff, 0)
        };
        let synthetic_instruction = instruction!(&mut module, 0, "synthetic", vec![]);
        assert!(
            encode_form(
                &module,
                &synthetic_instruction,
                &synthetic_minimum,
                None,
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            decode_form(&mut module, &[0], &synthetic_minimum, 0, None)
                .unwrap()
                .is_none()
        );
        assert!(
            decode_form(&mut module, &[0], form(138), 1, None)
                .unwrap()
                .is_none()
        );
        assert!(
            decode_form(&mut module, &[0], form(138), 0, Some(INDIRECT_SINGLE))
                .unwrap()
                .is_none()
        );
        assert!(
            decode_form(
                &mut module,
                &[INDIRECT_SINGLE, 0xde],
                form(138),
                1,
                Some(INDIRECT_SINGLE),
            )
            .unwrap()
            .is_none()
        );

        let address_operands: &'static [OperandData] = alloc::boxed::Box::leak(
            vec![OperandData {
                name: "src",
                kind: "register",
                bits: "s2 s1 s0",
            }]
            .into_boxed_slice(),
        );
        let synthetic_address = FormData {
            opcode: 0,
            mnemonic: "synthetic",
            syntax: "synthetic src",
            minimum_size: 1,
            mask: 0xf8,
            value: 0,
            encoding_bits: "00000 s2 s1 s0",
            source: "synthetic test fact",
            operands: address_operands,
        };
        assert!(
            decode_form(
                &mut module,
                &[INDIRECT_SINGLE, 0],
                &synthetic_address,
                1,
                Some(INDIRECT_SINGLE),
            )
            .unwrap()
            .is_none()
        );
        let synthetic_bit_address = FormData {
            opcode: 2,
            mask: 0x03,
            encoding_bits: "s2 s1 s0 b2 b1 b0 00",
            ..synthetic_address
        };
        assert!(
            decode_form(
                &mut module,
                &[INDIRECT_SINGLE, 0],
                &synthetic_bit_address,
                1,
                Some(INDIRECT_SINGLE),
            )
            .unwrap()
            .is_none()
        );
        let variable_without_size = FormData {
            syntax: "synthetic.<size>",
            ..synthetic_form("00000000", 0xff, 0)
        };
        assert!(
            decode_form(&mut module, &[0], &variable_without_size, 0, None)
                .unwrap()
                .is_none()
        );
        assert!(normalize_decode_result(Err(Error::Malformed("synthetic fatal decode"))).is_err());

        let mut symbol_source = self::module();
        let mut foreign_symbol = symbol_source.intern("foreign-0").unwrap();
        for index in 1..256 {
            foreign_symbol = symbol_source.intern(&format!("foreign-{index}")).unwrap();
        }
        let mut local_module = self::module();
        let mut foreign_instruction = sample_instruction(&mut local_module, form(203));
        foreign_instruction.operands[0] = Operand::Register(Register {
            name: foreign_symbol,
            class: None,
            index: None,
        });
        assert!(encode_instruction(&local_module, &foreign_instruction).is_err());

        let condition_form = form(24);
        let condition_instruction = sample_instruction(&mut module, condition_form);
        let mut condition_bytes = encode_instruction(&module, &condition_instruction).unwrap();
        *condition_bytes.last_mut().unwrap() = 0xff;
        assert!(
            decode_form(&mut module, &condition_bytes, condition_form, 0, None)
                .unwrap()
                .is_none()
        );

        let short_bit_form = form(37);
        let mut short_bit_instruction = sample_instruction(&mut module, short_bit_form);
        let absolute = memory(&mut module, None, 0x1_0000);
        short_bit_instruction.operands[0] = bit_target(&mut module, 0, absolute).unwrap();
        let parsed =
            parse_mnemonic(module.resolve(short_bit_instruction.mnemonic).unwrap()).unwrap();
        let (size, format, condition, direction) =
            match_form_name(short_bit_form, &parsed).unwrap();
        assert!(
            encode_form(
                &module,
                &short_bit_instruction,
                short_bit_form,
                size,
                format,
                condition,
                direction,
            )
            .is_err()
        );

        let literal_zero_form = FORMS
            .iter()
            .find(|form| {
                form.operands
                    .iter()
                    .any(|operand| operand.kind == "immediate" && operand.bits == "0")
            })
            .unwrap();
        let mut literal_zero_instruction = sample_instruction(&mut module, literal_zero_form);
        let zero_role = role_at(literal_zero_form, 0).unwrap();
        assert_eq!(zero_role.kind, "immediate");
        assert_eq!(zero_role.bits, "0");
        literal_zero_instruction.operands[0] = Operand::Immediate(Expr::Integer(1));
        let parsed =
            parse_mnemonic(module.resolve(literal_zero_instruction.mnemonic).unwrap()).unwrap();
        let (size, format, condition, direction) =
            match_form_name(literal_zero_form, &parsed).unwrap();
        assert!(
            encode_form(
                &module,
                &literal_zero_instruction,
                literal_zero_form,
                size,
                format,
                condition,
                direction,
            )
            .is_err()
        );
    }

    #[test]
    fn indirect_prefixes_follow_the_reviewed_diagrams() {
        let mut module = module();
        let source_register = register(&mut module, "a0");
        let source = target(&mut module, "m32c.indirect", source_register);
        let destination_register = register(&mut module, "a1");
        let destination = target(&mut module, "m32c.indirect", destination_register);
        let instruction = instruction!(
            &mut module,
            118,
            "mov.w:g",
            vec![source.clone(), register(&mut module, "r0")],
        );
        assert_eq!(
            encode_instruction(&module, &instruction).unwrap()[0],
            INDIRECT_SOURCE
        );

        let instruction = instruction!(
            &mut module,
            118,
            "mov.w:g",
            vec![register(&mut module, "r0"), destination.clone()],
        );
        assert_eq!(
            encode_instruction(&module, &instruction).unwrap()[0],
            INDIRECT_DESTINATION
        );

        let instruction = instruction!(&mut module, 118, "mov.w:g", vec![source, destination],);
        assert_eq!(
            encode_instruction(&module, &instruction).unwrap()[0],
            INDIRECT_BOTH
        );

        let data_register = register(&mut module, "r0l");
        let data_register = target(&mut module, "m32c.indirect", data_register);
        let instruction = instruction!(&mut module, 2, "abs.b", vec![data_register],);
        assert!(encode_instruction(&module, &instruction).is_err());

        let jump_source = register(&mut module, "r0");
        let jump_source = target(&mut module, "m32c.indirect", jump_source);
        let instruction = instruction!(&mut module, 92, "jmpi.w", vec![jump_source]);
        assert!(encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn selector_and_register_list_maps_are_not_interchangeable() {
        let mut module = module();
        let immediate = Operand::Immediate(Expr::Integer(0));
        let instruction = instruction!(
            &mut module,
            101,
            "ldc",
            vec![immediate, register(&mut module, "svp")],
        );
        let bytes = encode_instruction(&module, &instruction).unwrap();
        assert_eq!(bytes, [0xd5, 0x2c, 0, 0, 0]);

        let instruction =
            instruction!(&mut module, 144, "popc", vec![register(&mut module, "svp")],);
        assert!(encode_instruction(&module, &instruction).is_err());

        let pop_list = Operand::TargetSpecific {
            kind: module.intern("m32c.register-list").unwrap(),
            fields: vec![register(&mut module, "r0")],
        };
        let instruction = instruction!(&mut module, 145, "popm", vec![pop_list]);
        assert_eq!(
            encode_instruction(&module, &instruction).unwrap(),
            [0x8e, 0x01]
        );

        let push_list = Operand::TargetSpecific {
            kind: module.intern("m32c.register-list").unwrap(),
            fields: vec![register(&mut module, "r0")],
        };
        let instruction = instruction!(&mut module, 153, "pushm", vec![push_list]);
        assert_eq!(
            encode_instruction(&module, &instruction).unwrap(),
            [0x8f, 0x80]
        );
    }

    #[test]
    fn immediate_tables_enforce_non_linear_and_special_page_ranges() {
        let mut module = module();
        let int = instruction!(
            &mut module,
            85,
            "int",
            vec![Operand::Immediate(Expr::Integer(63))],
        );
        assert_eq!(encode_instruction(&module, &int).unwrap(), [0xbe, 0xfc]);

        for opcode in [158, 166, 171] {
            for value in [-8, -1, 1, 8] {
                let operand = register(&mut module, "r0l");
                let instruction = instruction!(
                    &mut module,
                    opcode,
                    match opcode {
                        158 => "rot.b",
                        166 => "sha.b",
                        _ => "shl.b",
                    },
                    vec![Operand::Immediate(Expr::Integer(value)), operand],
                );
                let bytes = encode_instruction(&module, &instruction).unwrap();
                let (decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
                assert_eq!(used, bytes.len());
                assert_eq!(
                    decoded.operands[0],
                    Operand::Immediate(Expr::Integer(value))
                );
            }
            let operand = register(&mut module, "r0l");
            let instruction = instruction!(
                &mut module,
                opcode,
                match opcode {
                    158 => "rot.b",
                    166 => "sha.b",
                    _ => "shl.b",
                },
                vec![Operand::Immediate(Expr::Integer(0)), operand],
            );
            assert!(encode_instruction(&module, &instruction).is_err());
        }

        for value in [-32, -1, 1, 32] {
            let operand = register(&mut module, "r2r0");
            let instruction = instruction!(
                &mut module,
                168,
                "sha.l",
                vec![Operand::Immediate(Expr::Integer(value)), operand],
            );
            assert!(encode_instruction(&module, &instruction).is_ok());
        }
        for value in [-33, 0, 33] {
            let operand = register(&mut module, "r2r0");
            let instruction = instruction!(
                &mut module,
                168,
                "sha.l",
                vec![Operand::Immediate(Expr::Integer(value)), operand],
            );
            assert!(encode_instruction(&module, &instruction).is_err());
        }

        for (opcode, mnemonic) in [(93, "jmps"), (99, "jsrs")] {
            for value in [18, 255] {
                let instruction = instruction!(
                    &mut module,
                    opcode,
                    mnemonic,
                    vec![Operand::Immediate(Expr::Integer(value))],
                );
                assert!(encode_instruction(&module, &instruction).is_ok());
            }
            let instruction = instruction!(
                &mut module,
                opcode,
                mnemonic,
                vec![Operand::Immediate(Expr::Integer(17))],
            );
            assert!(encode_instruction(&module, &instruction).is_err());
        }
    }

    #[test]
    fn form_specific_operand_subsets_are_enforced() {
        let mut module = module();

        let valid = instruction!(
            &mut module,
            14,
            "addx",
            vec![
                Operand::Immediate(Expr::Integer(1)),
                register(&mut module, "r2r0"),
            ],
        );
        assert!(encode_instruction(&module, &valid).is_ok());
        let invalid = instruction!(
            &mut module,
            14,
            "addx",
            vec![
                Operand::Immediate(Expr::Integer(1)),
                register(&mut module, "r0"),
            ],
        );
        assert!(encode_instruction(&module, &invalid).is_err());

        let valid = instruction!(
            &mut module,
            70,
            "exts.b",
            vec![register(&mut module, "r0l"), register(&mut module, "r0")],
        );
        assert!(encode_instruction(&module, &valid).is_ok());
        let invalid = instruction!(
            &mut module,
            70,
            "exts.b",
            vec![register(&mut module, "r0l"), register(&mut module, "r0l")],
        );
        assert!(encode_instruction(&module, &invalid).is_err());

        let valid = instruction!(&mut module, 133, "mulex", vec![register(&mut module, "r3")]);
        assert!(encode_instruction(&module, &valid).is_ok());
        let invalid = instruction!(&mut module, 133, "mulex", vec![register(&mut module, "r2")]);
        assert!(encode_instruction(&module, &invalid).is_err());

        let valid = instruction!(
            &mut module,
            126,
            "mova",
            vec![
                memory(&mut module, Some("a0"), 1),
                register(&mut module, "a0")
            ],
        );
        assert!(encode_instruction(&module, &valid).is_ok());
        let invalid = instruction!(
            &mut module,
            126,
            "mova",
            vec![register(&mut module, "a0"), register(&mut module, "a0")],
        );
        assert!(encode_instruction(&module, &invalid).is_err());

        let invalid = instruction!(
            &mut module,
            130,
            "mul.w",
            vec![
                Operand::Immediate(Expr::Integer(1)),
                direct_memory(&mut module, "a0"),
            ],
        );
        assert!(encode_instruction(&module, &invalid).is_err());

        let invalid = instruction!(
            &mut module,
            118,
            "mov.b:g",
            vec![register(&mut module, "a0"), register(&mut module, "a1")],
        );
        assert!(encode_instruction(&module, &invalid).is_err());
    }

    #[test]
    fn conditions_bits_directions_and_extension_order_round_trip() {
        let mut module = module();
        for (name, code) in [
            ("ltu", 0),
            ("leu", 1),
            ("ne", 2),
            ("pz", 3),
            ("no", 4),
            ("gt", 5),
            ("ge", 6),
            ("geu", 8),
            ("gtu", 9),
            ("eq", 10),
            ("n", 11),
            ("o", 12),
            ("le", 13),
            ("lt", 14),
        ] {
            let mnemonic = format!("j{name}");
            let instruction = instruction!(
                &mut module,
                87,
                mnemonic.as_str(),
                vec![Operand::Expression(Expr::Integer(0))]
            );
            let bytes = encode_instruction(&module, &instruction).unwrap();
            let form = &FORMS[86];
            let layout = parse_layout(form).unwrap();
            assert_eq!(get_field(read_word(&bytes[..1]), &layout.condition), code);
            let (decoded, _) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), mnemonic);
        }

        let bit_operand = Operand::TargetSpecific {
            kind: module.intern("m32c.bit").unwrap(),
            fields: vec![
                Operand::Immediate(Expr::Integer(7)),
                register(&mut module, "r0l"),
            ],
        };
        let instruction = instruction!(&mut module, 21, "band", vec![bit_operand]);
        let bytes = encode_instruction(&module, &instruction).unwrap();
        let (decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(decoded.opcode, 21);

        let invalid_bit = Operand::TargetSpecific {
            kind: module.intern("m32c.bit").unwrap(),
            fields: vec![
                Operand::Immediate(Expr::Integer(8)),
                register(&mut module, "r0l"),
            ],
        };
        let instruction = instruction!(&mut module, 21, "band", vec![invalid_bit]);
        assert!(encode_instruction(&module, &instruction).is_err());

        for (mnemonic, direction) in [("movll", 0_u8), ("movhl", 1), ("movlh", 2), ("movhh", 3)] {
            let instruction = instruction!(
                &mut module,
                127,
                mnemonic,
                vec![register(&mut module, "r0l"), register(&mut module, "r1l")]
            );
            let bytes = encode_instruction(&module, &instruction).unwrap();
            let layout = parse_layout(&FORMS[126]).unwrap();
            assert_eq!(
                get_field(read_word(&bytes[..3]), &layout.direction),
                u128::from(direction + 4)
            );
            let (decoded, _) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), mnemonic);
        }

        let instruction = instruction!(
            &mut module,
            40,
            "clip.b",
            vec![
                Operand::Immediate(Expr::Integer(0x12)),
                Operand::Immediate(Expr::Integer(0x34)),
                memory(&mut module, Some("a0"), 5),
            ]
        );
        let bytes = encode_instruction(&module, &instruction).unwrap();
        assert_eq!(&bytes[3..], &[5, 0x12, 0x34]);
        let (mut decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
        assert_eq!(used, bytes.len());
        decoded.encoding = None;
        assert_eq!(encode_instruction(&module, &decoded).unwrap(), bytes);
    }

    #[test]
    fn every_sample_rejects_each_truncated_prefix() {
        let mut module = module();
        for form in FORMS {
            let instruction = sample_instruction(&mut module, form);
            let bytes = encode_instruction(&module, &instruction).unwrap();
            for cut in 0..bytes.len() {
                assert!(!matches!(
                    decode_form(&mut module, &bytes[..cut], form, 0, None),
                    Ok(Some(_))
                ));
            }
        }
    }

    #[test]
    fn every_reviewed_form_has_an_encodable_exact_length_sample() {
        let mut module = module();
        for form in FORMS {
            let instruction = sample_instruction(&mut module, form);
            let bytes = encode_instruction(&module, &instruction).unwrap();
            assert!(bytes.len() >= usize::from(form.minimum_size));
            let (decoded, used) = decode_instruction(&mut module, &bytes).unwrap().unwrap();
            assert_eq!(
                used,
                bytes.len(),
                "form {} ({}) bytes={bytes:02x?} decoded-form={}",
                form.opcode,
                form.syntax,
                decoded.opcode
            );
            let canonical_opcode = if form.opcode == 163 { 17 } else { form.opcode };
            assert_eq!(
                decoded.opcode, canonical_opcode,
                "form {} ({})",
                form.opcode, form.syntax
            );
            assert_eq!(decoded.operands.len(), instruction.operands.len());
            let mut structured = decoded;
            structured.encoding = None;
            let rebuilt = encode_instruction(&module, &structured).unwrap();
            assert_eq!(
                rebuilt, bytes,
                "form {} ({}) did not structurally re-encode",
                form.opcode, form.syntax
            );
        }
    }

    #[test]
    fn xchg_selectors_and_memory_resolution_errors_are_covered() {
        for (size, name, expected) in [
            (Some(DataSize::Byte), "r0l", Some(0)),
            (Some(DataSize::Word), "r0", Some(0)),
            (Some(DataSize::Byte), "r1l", Some(1)),
            (Some(DataSize::Word), "r1", Some(1)),
            (Some(DataSize::Byte), "a0", Some(2)),
            (Some(DataSize::Word), "a1", Some(3)),
            (Some(DataSize::Byte), "r0h", Some(4)),
            (Some(DataSize::Word), "r2", Some(4)),
            (Some(DataSize::Byte), "r1h", Some(5)),
            (Some(DataSize::Word), "r3", Some(5)),
        ] {
            assert_eq!(xchg_selector_value(name, size), expected);
        }

        let mut local = module();
        let sym = local.intern("sym").unwrap();
        let reloc_mem = MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Symbol(sym)),
        };
        assert!(memory_address(&local, &reloc_mem, None, false, false).is_err());

        let mut foreign = module();
        let mut foreign_sym = foreign.intern("foreign0").unwrap();
        for index in 1..64 {
            foreign_sym = foreign.intern(&format!("foreign{index}")).unwrap();
        }
        let invalid_base_mem = MemoryOperand {
            base: Some(Register {
                name: foreign_sym,
                class: None,
                index: None,
            }),
            index: None,
            scale: 1,
            displacement: None,
        };
        assert!(memory_address(&local, &invalid_base_mem, None, false, false).is_err());
    }

    #[test]
    fn branch_and_validation_boundaries_are_covered() {
        let mut module = module();

        assert_eq!(syntax_fixed_size("synthetic.b.<size>"), None);

        assert!(parse_layout(&synthetic_form("0000", 0, 0)).is_err());
        assert!(
            parse_layout(&synthetic_form(
                "00000000 00000000 00000000 00000000 00000000",
                0,
                0,
            ))
            .is_err()
        );
        assert!(parse_layout(&synthetic_form("()", 0, 0)).is_err());
        assert_eq!(token_width(0, "", 0), None);
        assert_eq!(token_width(0, "#IMM4", 4), None);
        assert_eq!(token_width(171, "#IMM4", 8), None);

        let valid_layout = parse_layout(&synthetic_form("00000000", 0xff, 0)).unwrap();
        let empty_name: &'static [OperandData] = &[OperandData {
            name: "",
            kind: "register",
            bits: "1",
        }];
        let empty_kind: &'static [OperandData] = &[OperandData {
            name: "src",
            kind: "",
            bits: "1",
        }];
        let empty_bits: &'static [OperandData] = &[OperandData {
            name: "src",
            kind: "register",
            bits: "",
        }];
        for operands in [empty_name, empty_kind, empty_bits] {
            let mut bad_operand = synthetic_form("00000000", 0xff, 0);
            bad_operand.operands = operands;
            assert!(validate_layout(&bad_operand, &valid_layout).is_err());
        }
        assert!(validate_layout(&synthetic_form("00000000", 0xfe, 0x01), &valid_layout).is_err());
        assert!(validate_layout(&synthetic_form("00000000", 0xff, 0x01), &valid_layout).is_err());

        let mut wide_layout = Layout::new();
        wide_layout.opcode_size = 33;
        assert!(parsed_fixed(&synthetic_form("IMM256 0", 0, 0), &wide_layout).is_err());

        let all_bits = core::array::from_fn::<u8, 128, _>(|bit| u8::try_from(bit).unwrap());
        let mut wide_word = 0_u128;
        assert!(set_field(&mut wide_word, &all_bits, u128::MAX).is_ok());
        assert_eq!(wide_word, u128::MAX);
        let mut wide_dynamic = 0_u128;
        assert!(set_dynamic_field(&mut wide_dynamic, &all_bits, u128::MAX).is_ok());
        assert_eq!(wide_dynamic, u128::MAX);

        assert_eq!(
            role_kind(
                form(1),
                &Layout::new(),
                Role {
                    name: "dest",
                    kind: "register",
                    bits: "1",
                },
            ),
            RoleKind::FixedRegister
        );

        let valid_mul_word = instruction!(
            &mut module,
            130,
            "mul.w",
            vec![
                Operand::Immediate(Expr::Integer(1)),
                register(&mut module, "r0"),
            ],
        );
        let mul_bytes = encode_instruction(&module, &valid_mul_word).unwrap();
        let (decoded_mul, used_mul) = decode_instruction(&mut module, &mul_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(used_mul, mul_bytes.len());
        assert_eq!(decoded_mul.opcode, 130);

        let address = EncodedAddress {
            code: 0x11,
            extension: Vec::new(),
            indirect: false,
        };
        assert!(
            validate_address_code(159, AddressField::Source, Some(DataSize::Byte), &address)
                .is_ok()
        );

        let a0_register = Register {
            name: module.intern("a0").unwrap(),
            class: None,
            index: None,
        };
        let sp_register = Register {
            name: module.intern("sp").unwrap(),
            class: None,
            index: None,
        };
        let mut direct_a0 = MemoryOperand::new();
        direct_a0.base = Some(a0_register);
        assert!(memory_address(&module, &direct_a0, Some(1), false, false).is_err());
        assert!(memory_address(&module, &MemoryOperand::new(), None, false, false).is_err());

        let mut indexed_abs = MemoryOperand::new();
        indexed_abs.index = Some(a0_register);
        assert!(absolute_memory(&module, &Operand::Memory(indexed_abs)).is_err());

        let sp_role = Role {
            name: "dsp_8_sp",
            kind: "memory",
            bits: "8",
        };
        let mut indexed_sp = MemoryOperand::new();
        indexed_sp.base = Some(sp_register);
        indexed_sp.index = Some(a0_register);
        indexed_sp.displacement = Some(Expr::Integer(0));
        assert!(fixed_memory_value(&module, sp_role, &Operand::Memory(indexed_sp)).is_err());
        let mut scaled_sp = MemoryOperand::new();
        scaled_sp.base = Some(sp_register);
        scaled_sp.scale = 2;
        scaled_sp.displacement = Some(Expr::Integer(0));
        assert!(fixed_memory_value(&module, sp_role, &Operand::Memory(scaled_sp)).is_err());

        for (syntax, expected) in [
            ("synthetic imm32", 4_u8),
            ("synthetic imm24", 3),
            ("synthetic imm16", 2),
            ("synthetic imm8", 1),
        ] {
            let synthetic_imm = FormData {
                syntax,
                ..synthetic_form("00000000", 0xff, 0)
            };
            assert_eq!(immediate_width(&synthetic_imm, None, 0).unwrap(), expected);
        }
        let synthetic_enter = FormData {
            opcode: 67,
            ..synthetic_form("00000000", 0xff, 0)
        };
        assert_eq!(immediate_width(&synthetic_enter, None, 0).unwrap(), 1);

        let mov_long_short = instruction!(
            &mut module,
            116,
            "mov.l:s",
            vec![
                Operand::Immediate(Expr::Integer(0x12_3456)),
                register(&mut module, "a0"),
            ],
        );
        let mov_bytes = encode_instruction(&module, &mov_long_short).unwrap();
        assert_eq!(mov_bytes.len(), 4);
        let (decoded_mov, used_mov) = decode_instruction(&mut module, &mov_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(used_mov, mov_bytes.len());
        assert_eq!(decoded_mov.opcode, 116);

        let mut raw_bytes = Vec::new();
        assert!(append_integer(&mut raw_bytes, 1, 16, false).is_ok());
        assert_eq!(raw_bytes.len(), 16);
        assert!(checked_twos_complement(-129, 8).is_err());

        for (op, lhs, rhs, expected) in [
            (BinaryOp::Eq, 3_i128, 3_i128, -1_i128),
            (BinaryOp::Ne, 3, 3, 0),
            (BinaryOp::Lt, 3, 6, -1),
            (BinaryOp::Gt, 3, 6, 0),
            (BinaryOp::Le, 3, 6, -1),
            (BinaryOp::Ge, 3, 6, 0),
        ] {
            assert_eq!(
                eval_absolute(&Expr::binary(op, Expr::Integer(lhs), Expr::Integer(rhs))).unwrap(),
                expected
            );
        }

        let condition_form = form(24);
        let condition_instruction = sample_instruction(&mut module, condition_form);
        let mut condition_bytes = encode_instruction(&module, &condition_instruction).unwrap();
        *condition_bytes.last_mut().unwrap() = 0x07;
        assert!(
            decode_form(&mut module, &condition_bytes, condition_form, 0, None)
                .unwrap()
                .is_none()
        );
    }
}
