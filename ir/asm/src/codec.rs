//! Declarative instruction codec primitives for generated target backends.

use crate::alloc_prelude::*;
use crate::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand, Operand,
    OperandKind, Register, Result, TargetBackend,
};
use stratum_oir::Endianness;

/// Byte order used by a declarative instruction form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodecEndianness {
    /// Least-significant byte first.
    Little,
    /// Most-significant byte first.
    Big,
    /// Use the selected target's byte order, defaulting to little endian when unspecified.
    Target,
}

/// One contiguous mapping between an operand value and an instruction word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BitSlice {
    /// Least-significant bit in the logical instruction word.
    pub instruction_lsb: u8,
    /// Least-significant bit in the normalized operand value.
    pub value_lsb: u8,
    /// Number of bits in the slice.
    pub width: u8,
}

/// Encoding rule for one scalar operand value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueCodec {
    /// Discontiguous instruction fields that carry this value.
    ///
    /// An empty slice list represents a source-backed implicit constant only
    /// when `allowed` contains exactly one value. This is useful for syntax
    /// operands such as an implicit status register or a required literal.
    pub slices: &'static [BitSlice],
    /// Whether the assembled field is a signed two's-complement integer.
    pub signed: bool,
    /// Scale applied after decoding and removed before encoding.
    pub scale: i128,
    /// Bias applied after scaling during decoding.
    pub bias: i128,
    /// Inclusive semantic minimum after scale and bias, when narrower than the field range.
    pub minimum: Option<i128>,
    /// Inclusive semantic maximum after scale and bias, when narrower than the field range.
    pub maximum: Option<i128>,
    /// Explicitly permitted semantic values; empty means the range alone is authoritative.
    pub allowed: &'static [i128],
    /// Canonical names indexed by the encoded value, for symbolic operands.
    pub names: &'static [&'static str],
    /// Prefix used to construct canonical register names when `names` is empty.
    pub register_prefix: &'static str,
    /// Optional canonical register-class name.
    pub register_class: Option<&'static str>,
}

impl ValueCodec {
    /// Creates an unscaled unsigned scalar codec.
    #[must_use]
    pub const fn unsigned(slices: &'static [BitSlice]) -> Self {
        Self {
            slices,
            signed: false,
            scale: 1,
            bias: 0,
            minimum: None,
            maximum: None,
            allowed: &[],
            names: &[],
            register_prefix: "r",
            register_class: None,
        }
    }
}

/// Declarative encoding for one structured operand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperandCodec {
    /// Required neutral operand shape.
    pub kind: OperandKind,
    /// Scalar rule for registers, immediates, expressions, lanes, or symbolic operands.
    pub value: Option<ValueCodec>,
    /// Memory base-register rule.
    pub memory_base: Option<ValueCodec>,
    /// Memory index-register rule.
    pub memory_index: Option<ValueCodec>,
    /// Memory displacement rule.
    pub memory_displacement: Option<ValueCodec>,
    /// Required memory index scale, or zero for the canonical unscaled value `1`.
    pub memory_scale: u8,
}

impl OperandCodec {
    /// Creates a scalar operand rule.
    #[must_use]
    pub const fn scalar(kind: OperandKind, value: ValueCodec) -> Self {
        Self {
            kind,
            value: Some(value),
            memory_base: None,
            memory_index: None,
            memory_displacement: None,
            memory_scale: 0,
        }
    }
}

/// A complete declarative machine-instruction form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodecInstructionDef {
    /// Stable opcode identifier within the family.
    pub opcode: u32,
    /// Canonical mnemonic.
    pub mnemonic: &'static str,
    /// Encoded instruction size in bytes. Declarative forms support up to 16 bytes.
    pub size: u8,
    /// Instruction byte order.
    pub endian: CodecEndianness,
    /// Bits that identify the instruction form.
    pub mask: u128,
    /// Fixed value under `mask`.
    pub value: u128,
    /// Ordered structured operand rules.
    pub operands: &'static [OperandCodec],
    /// Required target mode, when any.
    pub mode: Option<&'static str>,
    /// Required non-base target features.
    pub features: &'static [&'static str],
}

/// Generated table-driven [`TargetBackend`] for concrete machine instructions.
///
/// Matches instructions against a static slice of [`CodecInstructionDef`] records, extracting and
/// packing operand bit slices according to each form's [`OperandCodec`] and [`ValueCodec`] rules.
#[derive(Debug, Clone, Copy)]
pub struct TableCodecBackend {
    family: IsaFamily,
    instructions: &'static [CodecInstructionDef],
}

impl TableCodecBackend {
    /// Creates a table-driven codec.
    #[must_use]
    pub const fn new(family: IsaFamily, instructions: &'static [CodecInstructionDef]) -> Self {
        Self {
            family,
            instructions,
        }
    }

    /// Returns the family served by the table.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        self.family
    }

    /// Returns the number of declarative instruction forms.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        self.instructions.len()
    }
}

impl TargetBackend for TableCodecBackend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let mut recognized = false;
        let mut operand_error = None;
        for def in self.instructions {
            if def.mnemonic != mnemonic
                || (instruction.opcode != 0 && instruction.opcode != def.opcode)
                || !form_enabled(module, def)?
            {
                continue;
            }
            recognized = true;
            match encode_form(module, instruction, def) {
                Ok(bytes) => return Ok(bytes),
                Err(err @ (Error::Unsupported(_) | Error::ValueOutOfRange(_))) => {
                    if operand_error.is_none() {
                        operand_error = Some(err);
                    }
                }
                Err(err) => return Err(err),
            }
        }
        if recognized {
            Err(operand_error.unwrap_or(Error::Unsupported("instruction operand form")))
        } else {
            Err(Error::Unsupported("instruction encoding"))
        }
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        for def in self.instructions {
            validate_definition(def)?;
            let size = usize::from(def.size);
            let Some(prefix) = bytes.get(..size) else {
                continue;
            };
            if !form_enabled(module, def)? {
                continue;
            }
            let word = word_from_bytes(prefix, selected_endianness(module, def.endian))?;
            if word & def.mask != def.value & def.mask {
                continue;
            }
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(def.opcode, mnemonic);
            let mut decoded_operands = Vec::with_capacity(def.operands.len());
            let mut rejected = false;
            for operand in def.operands {
                match decode_operand(module, word, operand) {
                    Ok(decoded) => decoded_operands.push(decoded),
                    Err(Error::Unsupported(_) | Error::ValueOutOfRange(_)) => {
                        rejected = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
            if rejected {
                continue;
            }
            instruction.operands = decoded_operands;
            for feature in def.features {
                instruction.features.push(module.intern(feature)?);
            }
            instruction.encoding = Some(InstructionEncoding {
                bytes: prefix.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, size)));
        }
        Ok(None)
    }
}

fn form_enabled(module: &AsmModule, def: &CodecInstructionDef) -> Result<bool> {
    if let Some(required) = def.mode {
        let Some(actual) = module.target().mode else {
            return Ok(false);
        };
        if module.resolve(actual)? != required {
            return Ok(false);
        }
    }
    for required in def.features {
        if *required == "base" {
            continue;
        }
        let mut found = false;
        for actual in &module.target().features {
            if module.resolve(*actual)? == *required {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(false);
        }
    }
    Ok(true)
}

fn selected_endianness(module: &AsmModule, requested: CodecEndianness) -> Endianness {
    match requested {
        CodecEndianness::Little => Endianness::Little,
        CodecEndianness::Big => Endianness::Big,
        CodecEndianness::Target => module
            .target()
            .spec
            .map_or(Endianness::Little, |spec| spec.endian),
    }
}

fn encode_form(
    module: &AsmModule,
    instruction: &Instruction,
    def: &CodecInstructionDef,
) -> Result<Vec<u8>> {
    validate_definition(def)?;
    if instruction.operands.len() != def.operands.len() {
        return Err(Error::Unsupported("instruction operand form"));
    }
    let mut word = def.value;
    for (operand, codec) in instruction.operands.iter().zip(def.operands) {
        if !codec.kind.matches(module, operand)? {
            return Err(Error::Unsupported("instruction operand form"));
        }
        encode_operand(module, operand, codec, &mut word)?;
    }
    bytes_from_word(word, def.size, selected_endianness(module, def.endian))
}

fn encode_operand(
    module: &AsmModule,
    operand: &Operand,
    codec: &OperandCodec,
    word: &mut u128,
) -> Result<()> {
    match operand {
        Operand::Register(register) => encode_scalar(
            register_value(module, register, scalar(codec)?)?,
            scalar(codec)?,
            word,
        ),
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            encode_scalar(eval_absolute(expr)?, scalar(codec)?, word)
        }
        Operand::Memory(memory) => encode_memory(module, memory, codec, word),
        Operand::VectorLane(lane) => encode_scalar(i128::from(*lane), scalar(codec)?, word),
        Operand::Predicate(symbol) | Operand::Mask(symbol) | Operand::ConditionCode(symbol) => {
            encode_scalar(
                symbol_value(module, *symbol, scalar(codec)?)?,
                scalar(codec)?,
                word,
            )
        }
        Operand::TargetSpecific { .. } | Operand::Opaque(_) => {
            Err(Error::Unsupported("declarative target-specific operand"))
        }
    }
}

fn scalar(codec: &OperandCodec) -> Result<&ValueCodec> {
    codec
        .value
        .as_ref()
        .ok_or(Error::Malformed("missing scalar operand codec"))
}

fn encode_memory(
    module: &AsmModule,
    memory: &MemoryOperand,
    codec: &OperandCodec,
    word: &mut u128,
) -> Result<()> {
    let expected_scale = if codec.memory_scale == 0 {
        1
    } else {
        codec.memory_scale
    };
    if memory.scale != expected_scale {
        return Err(Error::Unsupported("memory index scale"));
    }
    encode_optional_register(
        module,
        memory.base.as_ref(),
        codec.memory_base.as_ref(),
        word,
    )?;
    encode_optional_register(
        module,
        memory.index.as_ref(),
        codec.memory_index.as_ref(),
        word,
    )?;
    match (&memory.displacement, codec.memory_displacement.as_ref()) {
        (Some(expr), Some(rule)) => encode_scalar(eval_absolute(expr)?, rule, word),
        (None, None) => Ok(()),
        (None, Some(_)) | (Some(_), None) => Err(Error::Unsupported("memory displacement")),
    }
}

fn encode_optional_register(
    module: &AsmModule,
    register: Option<&Register>,
    codec: Option<&ValueCodec>,
    word: &mut u128,
) -> Result<()> {
    match (register, codec) {
        (Some(register), Some(rule)) => {
            encode_scalar(register_value(module, register, rule)?, rule, word)
        }
        (None, None) => Ok(()),
        (None, Some(_)) | (Some(_), None) => Err(Error::Unsupported("memory register")),
    }
}

fn register_value(module: &AsmModule, register: &Register, codec: &ValueCodec) -> Result<i128> {
    if let Some(expected_class) = codec.register_class {
        let class_matches = if let Some(actual_class) = register.class {
            module.resolve(actual_class)? == expected_class
        } else {
            let name = module.resolve(register.name)?;
            (codec.names.is_empty()
                && !codec.register_prefix.is_empty()
                && name.starts_with(codec.register_prefix))
                || codec.names.contains(&name)
        };
        if !class_matches {
            return Err(Error::Unsupported("register class"));
        }
    }
    let named = symbol_value(module, register.name, codec)?;
    if let Some(index) = register.index {
        if named != i128::from(index) {
            return Err(Error::Malformed("register name/index mismatch"));
        }
        Ok(i128::from(index))
    } else {
        Ok(named)
    }
}

fn symbol_value(
    module: &AsmModule,
    symbol: stratum_arena::Symbol,
    codec: &ValueCodec,
) -> Result<i128> {
    let name = module.resolve(symbol)?;
    for (index, candidate) in codec.names.iter().enumerate() {
        if *candidate == name {
            return i128::try_from(index)
                .ok()
                .ok_or(Error::ValueOutOfRange("symbol operand"));
        }
    }
    if codec.names.is_empty()
        && !codec.register_prefix.is_empty()
        && let Some(suffix) = name.strip_prefix(codec.register_prefix)
    {
        return suffix
            .parse::<i128>()
            .map_err(|_| Error::Unsupported("register name"));
    }
    Err(Error::Unsupported("symbol operand"))
}

fn encode_scalar(value: i128, codec: &ValueCodec, word: &mut u128) -> Result<()> {
    validate_semantic_value(value, codec)?;
    if codec.scale == 0 {
        return Err(Error::Malformed("zero operand scale"));
    }
    if implicit_constant(codec)?.is_some() {
        return Ok(());
    }
    let adjusted = value
        .checked_sub(codec.bias)
        .ok_or(Error::ValueOutOfRange("operand"))?;
    if adjusted % codec.scale != 0 {
        return Err(Error::ValueOutOfRange("scaled operand"));
    }
    let normalized = adjusted / codec.scale;
    let width = value_width(codec.slices)?;
    let raw = checked_raw(normalized, width, codec.signed)?;
    let value_mask = mapped_value_mask(codec.slices)?;
    if raw & !value_mask != 0 {
        return Err(Error::ValueOutOfRange("unmapped operand bits"));
    }
    for slice in codec.slices {
        validate_slice(*slice)?;
        let value_mask = bit_mask(slice.width)?;
        let part = (raw >> slice.value_lsb) & value_mask;
        let instruction_mask = value_mask << slice.instruction_lsb;
        if *word & instruction_mask != 0 {
            return Err(Error::Malformed("operand field overlaps encoded bits"));
        }
        *word |= part << slice.instruction_lsb;
    }
    Ok(())
}

fn decode_operand(module: &mut AsmModule, word: u128, codec: &OperandCodec) -> Result<Operand> {
    match codec.kind {
        OperandKind::Register => Ok(Operand::Register(decode_register(
            module,
            word,
            scalar(codec)?,
        )?)),
        OperandKind::Immediate => {
            let value = decode_scalar(word, scalar(codec)?)?;
            Ok(Operand::Immediate(Expr::Integer(value)))
        }
        OperandKind::Expression => {
            let value = decode_scalar(word, scalar(codec)?)?;
            Ok(Operand::Expression(Expr::Integer(value)))
        }
        OperandKind::Memory => Ok(Operand::Memory(decode_memory(module, word, codec)?)),
        OperandKind::VectorLane => {
            let lane = u8::try_from(decode_scalar(word, scalar(codec)?)?)
                .map_err(|_| Error::ValueOutOfRange("vector lane"))?;
            Ok(Operand::VectorLane(lane))
        }
        OperandKind::Predicate => {
            let symbol = decode_symbol(module, word, scalar(codec)?)?;
            Ok(Operand::Predicate(symbol))
        }
        OperandKind::Mask => {
            let symbol = decode_symbol(module, word, scalar(codec)?)?;
            Ok(Operand::Mask(symbol))
        }
        OperandKind::ConditionCode => {
            let symbol = decode_symbol(module, word, scalar(codec)?)?;
            Ok(Operand::ConditionCode(symbol))
        }
        OperandKind::TargetSpecific(_) | OperandKind::Opaque => {
            Err(Error::Unsupported("declarative target-specific operand"))
        }
    }
}

fn decode_memory(
    module: &mut AsmModule,
    word: u128,
    codec: &OperandCodec,
) -> Result<MemoryOperand> {
    let base = codec
        .memory_base
        .as_ref()
        .map(|rule| decode_register(module, word, rule))
        .transpose()?;
    let index = codec
        .memory_index
        .as_ref()
        .map(|rule| decode_register(module, word, rule))
        .transpose()?;
    let displacement = codec
        .memory_displacement
        .as_ref()
        .map(|rule| decode_scalar(word, rule).map(Expr::Integer))
        .transpose()?;
    Ok(MemoryOperand {
        base,
        index,
        scale: if codec.memory_scale == 0 {
            1
        } else {
            codec.memory_scale
        },
        displacement,
    })
}

fn decode_register(module: &mut AsmModule, word: u128, codec: &ValueCodec) -> Result<Register> {
    let value = decode_scalar(word, codec)?;
    let index = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("register index"))?;
    let name = if codec.names.is_empty() {
        format!("{}{index}", codec.register_prefix)
    } else {
        let slot = usize::from(index);
        codec
            .names
            .get(slot)
            .ok_or(Error::ValueOutOfRange("register index"))?
            .to_string()
    };
    let name = module.intern(&name)?;
    let class = match codec.register_class {
        Some(class) => Some(module.intern(class)?),
        None => None,
    };
    Ok(Register {
        name,
        class,
        index: Some(index),
    })
}

fn decode_symbol(
    module: &mut AsmModule,
    word: u128,
    codec: &ValueCodec,
) -> Result<stratum_arena::Symbol> {
    let value = decode_scalar(word, codec)?;
    let index = usize::try_from(value).map_err(|_| Error::ValueOutOfRange("symbol operand"))?;
    let name = codec
        .names
        .get(index)
        .ok_or(Error::ValueOutOfRange("symbol operand"))?;
    module.intern(name)
}

fn decode_scalar(word: u128, codec: &ValueCodec) -> Result<i128> {
    if codec.scale == 0 {
        return Err(Error::Malformed("zero operand scale"));
    }
    if let Some(constant) = implicit_constant(codec)? {
        validate_semantic_value(constant, codec)?;
        return Ok(constant);
    }
    let width = value_width(codec.slices)?;
    let mut raw = 0_u128;
    for slice in codec.slices {
        validate_slice(*slice)?;
        let part = (word >> slice.instruction_lsb) & bit_mask(slice.width)?;
        raw |= part << slice.value_lsb;
    }
    let normalized = if codec.signed {
        sign_extend(raw, width)?
    } else {
        i128::try_from(raw).map_err(|_| Error::ValueOutOfRange("operand"))?
    };
    let value = normalized
        .checked_mul(codec.scale)
        .and_then(|value| value.checked_add(codec.bias))
        .ok_or(Error::ValueOutOfRange("operand"))?;
    validate_semantic_value(value, codec)?;
    Ok(value)
}

fn implicit_constant(codec: &ValueCodec) -> Result<Option<i128>> {
    if !codec.slices.is_empty() {
        return Ok(None);
    }
    match codec.allowed {
        [constant] if codec.scale == 1 && codec.bias == 0 => Ok(Some(*constant)),
        _ => Err(Error::Malformed("empty operand bit slices")),
    }
}

fn validate_semantic_value(value: i128, codec: &ValueCodec) -> Result<()> {
    if codec.minimum.is_some_and(|minimum| value < minimum)
        || codec.maximum.is_some_and(|maximum| value > maximum)
        || (!codec.allowed.is_empty() && !codec.allowed.contains(&value))
    {
        Err(Error::ValueOutOfRange("constrained operand"))
    } else {
        Ok(())
    }
}

fn checked_raw(value: i128, width: u8, signed: bool) -> Result<u128> {
    if width == 0 || width > 128 {
        return Err(Error::Malformed("operand bit width"));
    }
    if signed {
        if width == 128 {
            return Ok(value.cast_unsigned());
        }
        let limit = 1_i128 << (width - 1);
        if value < -limit || value >= limit {
            return Err(Error::ValueOutOfRange("signed operand"));
        }
        Ok(value.cast_unsigned() & bit_mask(width)?)
    } else {
        let raw = u128::try_from(value).map_err(|_| Error::ValueOutOfRange("unsigned operand"))?;
        if width < 128 && raw > bit_mask(width)? {
            return Err(Error::ValueOutOfRange("unsigned operand"));
        }
        Ok(raw)
    }
}

fn sign_extend(raw: u128, width: u8) -> Result<i128> {
    if width == 0 || width > 128 {
        return Err(Error::Malformed("operand bit width"));
    }
    if width == 128 {
        return Ok(raw.cast_signed());
    }
    let sign = 1_u128 << (width - 1);
    let extended = if raw & sign == 0 {
        raw
    } else {
        raw | !bit_mask(width)?
    };
    Ok(extended.cast_signed())
}

fn value_width(slices: &[BitSlice]) -> Result<u8> {
    let mut width = 0_u8;
    for slice in slices {
        validate_slice(*slice)?;
        let end = slice
            .value_lsb
            .checked_add(slice.width)
            .ok_or(Error::Malformed("operand bit slice"))?;
        width = width.max(end);
    }
    if width == 0 {
        Err(Error::Malformed("empty operand bit slices"))
    } else {
        Ok(width)
    }
}

fn mapped_value_mask(slices: &[BitSlice]) -> Result<u128> {
    let mut occupied = 0_u128;
    for slice in slices {
        validate_slice(*slice)?;
        let mask = bit_mask(slice.width)? << slice.value_lsb;
        if occupied & mask != 0 {
            return Err(Error::Malformed("overlapping operand value slices"));
        }
        occupied |= mask;
    }
    if occupied == 0 {
        Err(Error::Malformed("empty operand bit slices"))
    } else {
        Ok(occupied)
    }
}

fn validate_definition(def: &CodecInstructionDef) -> Result<()> {
    if def.size == 0 || def.size > 16 || def.value & !def.mask != 0 {
        return Err(Error::Malformed("declarative instruction definition"));
    }
    let instruction_width = def.size.saturating_mul(8);
    let instruction_limit = bit_mask(instruction_width)?;
    if (def.mask | def.value) & !instruction_limit != 0 {
        return Err(Error::Malformed(
            "instruction definition exceeds encoded width",
        ));
    }
    let mut occupied = def.mask;
    for operand in def.operands {
        for codec in [
            operand.value.as_ref(),
            operand.memory_base.as_ref(),
            operand.memory_index.as_ref(),
            operand.memory_displacement.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if codec.slices.is_empty() {
                implicit_constant(codec)?;
                continue;
            }
            mapped_value_mask(codec.slices)?;
            for slice in codec.slices {
                let end = slice
                    .instruction_lsb
                    .checked_add(slice.width)
                    .ok_or(Error::Malformed("operand bit slice"))?;
                if end > instruction_width {
                    return Err(Error::Malformed("operand field exceeds encoded width"));
                }
                let mask = bit_mask(slice.width)? << slice.instruction_lsb;
                if occupied & mask != 0 {
                    return Err(Error::Malformed("overlapping instruction bit fields"));
                }
                occupied |= mask;
            }
        }
    }
    Ok(())
}

fn validate_slice(slice: BitSlice) -> Result<()> {
    if slice.width == 0
        || slice
            .instruction_lsb
            .checked_add(slice.width)
            .is_none_or(|end| end > 128)
        || slice
            .value_lsb
            .checked_add(slice.width)
            .is_none_or(|end| end > 128)
    {
        Err(Error::Malformed("operand bit slice"))
    } else {
        Ok(())
    }
}

fn bit_mask(width: u8) -> Result<u128> {
    match width {
        0 => Err(Error::Malformed("zero-width bit field")),
        128 => Ok(u128::MAX),
        1..=127 => Ok((1_u128 << width) - 1),
        _ => Err(Error::Malformed("bit field wider than 128 bits")),
    }
}

fn bytes_from_word(word: u128, size: u8, endian: Endianness) -> Result<Vec<u8>> {
    if size == 0 || size > 16 {
        return Err(Error::Malformed("declarative instruction size"));
    }
    let mut bytes = Vec::with_capacity(usize::from(size));
    for offset in 0..size {
        let shift = match endian {
            Endianness::Little => u32::from(offset) * 8,
            Endianness::Big => u32::from(size - 1 - offset) * 8,
        };
        let byte = u8::try_from((word >> shift) & 0xff)
            .ok()
            .ok_or(Error::ValueOutOfRange("instruction byte"))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

fn word_from_bytes(bytes: &[u8], endian: Endianness) -> Result<u128> {
    if bytes.is_empty() || bytes.len() > 16 {
        return Err(Error::Malformed("declarative instruction size"));
    }
    let mut word = 0_u128;
    for (offset, byte) in bytes.iter().enumerate() {
        let offset = u32::try_from(offset)
            .ok()
            .ok_or(Error::ValueOutOfRange("instruction byte offset"))?;
        let shift = match endian {
            Endianness::Little => offset * 8,
            Endianness::Big => {
                let len = u32::try_from(bytes.len())
                    .ok()
                    .ok_or(Error::ValueOutOfRange("instruction size"))?;
                (len - 1 - offset) * 8
            }
        };
        word |= u128::from(*byte) << shift;
    }
    Ok(word)
}

fn eval_absolute(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Unary { op, expr } => {
            let value = eval_absolute(expr)?;
            match op {
                crate::UnaryOp::Neg => value
                    .checked_neg()
                    .ok_or(Error::ValueOutOfRange("expression")),
                crate::UnaryOp::BitNot => Ok(!value),
                crate::UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let lhs = eval_absolute(lhs)?;
            let rhs = eval_absolute(rhs)?;
            match op {
                crate::BinaryOp::Add => lhs.checked_add(rhs),
                crate::BinaryOp::Sub => lhs.checked_sub(rhs),
                crate::BinaryOp::Mul => lhs.checked_mul(rhs),
                crate::BinaryOp::Div => lhs.checked_div(rhs),
                crate::BinaryOp::Rem => lhs.checked_rem(rhs),
                crate::BinaryOp::BitAnd => Some(lhs & rhs),
                crate::BinaryOp::BitOr => Some(lhs | rhs),
                crate::BinaryOp::BitXor => Some(lhs ^ rhs),
                crate::BinaryOp::Shl => {
                    u32::try_from(rhs).ok().and_then(|rhs| lhs.checked_shl(rhs))
                }
                crate::BinaryOp::Shr => {
                    u32::try_from(rhs).ok().and_then(|rhs| lhs.checked_shr(rhs))
                }
                crate::BinaryOp::Eq => Some(if lhs == rhs { -1 } else { 0 }),
                crate::BinaryOp::Ne => Some(if lhs == rhs { 0 } else { -1 }),
                crate::BinaryOp::Lt => Some(if lhs < rhs { -1 } else { 0 }),
                crate::BinaryOp::Gt => Some(if lhs > rhs { -1 } else { 0 }),
                crate::BinaryOp::Le => Some(if lhs <= rhs { -1 } else { 0 }),
                crate::BinaryOp::Ge => Some(if lhs >= rhs { -1 } else { 0 }),
            }
            .ok_or(Error::ValueOutOfRange("expression"))
        }
        Expr::Symbol(_) | Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(Error::Unsupported("relocatable expression"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AsmTarget, FamilyMetadata, TableProvenance};
    use stratum_oir::{Architecture, PtrWidth, TargetSpec};

    const RD_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 21,
        value_lsb: 0,
        width: 5,
    }];
    const RS_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 16,
        value_lsb: 0,
        width: 5,
    }];
    const IMM_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 0,
        value_lsb: 0,
        width: 16,
    }];
    const DISP_BITS: &[BitSlice] = &[
        BitSlice {
            instruction_lsb: 0,
            value_lsb: 1,
            width: 4,
        },
        BitSlice {
            instruction_lsb: 8,
            value_lsb: 5,
            width: 3,
        },
    ];
    const CONDITION_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 0,
        value_lsb: 0,
        width: 2,
    }];
    const CONDITION_NAMES: &[&str] = &["eq", "ne"];
    const CONDITION_ALLOWED: &[i128] = &[0, 1];
    const BYTE_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 0,
        value_lsb: 0,
        width: 8,
    }];
    const WIDE_LANE_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 0,
        value_lsb: 0,
        width: 9,
    }];
    const INDEX_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 12,
        value_lsb: 0,
        width: 4,
    }];
    const REG: ValueCodec = ValueCodec {
        slices: RD_BITS,
        signed: false,
        scale: 1,
        bias: 0,
        minimum: None,
        maximum: None,
        allowed: &[],
        names: &[],
        register_prefix: "r",
        register_class: Some("gpr"),
    };
    const BASE: ValueCodec = ValueCodec {
        slices: RS_BITS,
        ..REG
    };
    const IMM: ValueCodec = ValueCodec {
        slices: IMM_BITS,
        signed: true,
        scale: 1,
        bias: 0,
        minimum: None,
        maximum: None,
        allowed: &[],
        names: &[],
        register_prefix: "",
        register_class: None,
    };
    const DISP: ValueCodec = ValueCodec {
        slices: DISP_BITS,
        signed: true,
        scale: 2,
        bias: 0,
        minimum: Some(-128),
        maximum: Some(126),
        allowed: &[],
        names: &[],
        register_prefix: "",
        register_class: None,
    };
    const CONDITION: ValueCodec = ValueCodec {
        slices: CONDITION_BITS,
        signed: false,
        scale: 1,
        bias: 0,
        minimum: None,
        maximum: None,
        allowed: CONDITION_ALLOWED,
        names: CONDITION_NAMES,
        register_prefix: "",
        register_class: None,
    };
    const BYTE_VALUE: ValueCodec = ValueCodec {
        slices: BYTE_BITS,
        signed: false,
        scale: 1,
        bias: 0,
        minimum: None,
        maximum: None,
        allowed: &[],
        names: &[],
        register_prefix: "r",
        register_class: None,
    };
    const INDEX: ValueCodec = ValueCodec {
        slices: INDEX_BITS,
        ..BYTE_VALUE
    };
    const WIDE_LANE: ValueCodec = ValueCodec {
        slices: WIDE_LANE_BITS,
        ..BYTE_VALUE
    };
    const IMPLICIT: ValueCodec = ValueCodec {
        slices: &[],
        allowed: &[7],
        ..BYTE_VALUE
    };
    const IMPLICIT_OPERANDS: &[OperandCodec] =
        &[OperandCodec::scalar(OperandKind::Immediate, IMPLICIT)];
    const IMPLICIT_FORM: CodecInstructionDef = CodecInstructionDef {
        opcode: 99,
        mnemonic: "implicit",
        size: 1,
        endian: CodecEndianness::Little,
        mask: 0xff,
        value: 0,
        operands: IMPLICIT_OPERANDS,
        mode: None,
        features: &[],
    };
    const ADD_OPS: &[OperandCodec] = &[
        OperandCodec::scalar(OperandKind::Register, REG),
        OperandCodec::scalar(OperandKind::Register, BASE),
        OperandCodec::scalar(OperandKind::Immediate, IMM),
    ];
    const LOAD_OPS: &[OperandCodec] = &[
        OperandCodec::scalar(OperandKind::Register, REG),
        OperandCodec {
            kind: OperandKind::Memory,
            value: None,
            memory_base: Some(BASE),
            memory_index: None,
            memory_displacement: Some(DISP),
            memory_scale: 1,
        },
    ];
    const CONDITION_OPS: &[OperandCodec] =
        &[OperandCodec::scalar(OperandKind::ConditionCode, CONDITION)];
    const FORMS: &[CodecInstructionDef] = &[
        CodecInstructionDef {
            opcode: 1,
            mnemonic: "addi",
            size: 4,
            endian: CodecEndianness::Big,
            mask: 0xfc00_0000,
            value: 0x2000_0000,
            operands: ADD_OPS,
            mode: None,
            features: &[],
        },
        CodecInstructionDef {
            opcode: 2,
            mnemonic: "loadx",
            size: 4,
            endian: CodecEndianness::Little,
            mask: 0xfc00_00e0,
            value: 0x8c00_0000,
            operands: LOAD_OPS,
            mode: Some("wide"),
            features: &["indexed"],
        },
        CodecInstructionDef {
            opcode: 3,
            mnemonic: "branchc",
            size: 1,
            endian: CodecEndianness::Little,
            mask: 0xfc,
            value: 0xa0,
            operands: CONDITION_OPS,
            mode: None,
            features: &[],
        },
    ];
    const NO_OPERANDS: &[OperandCodec] = &[];
    const MALFORMED_FORMS: &[CodecInstructionDef] = &[CodecInstructionDef {
        opcode: 9,
        mnemonic: "broken",
        size: 0,
        endian: CodecEndianness::Little,
        mask: 0,
        value: 0,
        operands: NO_OPERANDS,
        mode: None,
        features: &[],
    }];
    const MISSING_SCALAR_OPERANDS: &[OperandCodec] = &[OperandCodec {
        kind: OperandKind::Immediate,
        value: None,
        memory_base: None,
        memory_index: None,
        memory_displacement: None,
        memory_scale: 0,
    }];
    const MISSING_SCALAR_FORMS: &[CodecInstructionDef] = &[CodecInstructionDef {
        opcode: 10,
        mnemonic: "baddecode",
        size: 1,
        endian: CodecEndianness::Little,
        mask: 0xff,
        value: 0xaa,
        operands: MISSING_SCALAR_OPERANDS,
        mode: None,
        features: &[],
    }];
    const LOW_NIBBLE_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 0,
        value_lsb: 0,
        width: 4,
    }];
    const OUT_OF_BYTE_BITS: &[BitSlice] = &[BitSlice {
        instruction_lsb: 7,
        value_lsb: 0,
        width: 2,
    }];
    const GAPPED_VALUE_BITS: &[BitSlice] = &[
        BitSlice {
            instruction_lsb: 0,
            value_lsb: 0,
            width: 1,
        },
        BitSlice {
            instruction_lsb: 1,
            value_lsb: 2,
            width: 1,
        },
    ];
    const LOW_NIBBLE: ValueCodec = ValueCodec::unsigned(LOW_NIBBLE_BITS);
    const OUT_OF_BYTE: ValueCodec = ValueCodec::unsigned(OUT_OF_BYTE_BITS);
    const FIXED_ZERO_OPS: &[OperandCodec] =
        &[OperandCodec::scalar(OperandKind::Immediate, LOW_NIBBLE)];
    const OVERLAPPING_ZERO_OPS: &[OperandCodec] = &[
        OperandCodec::scalar(OperandKind::Immediate, LOW_NIBBLE),
        OperandCodec::scalar(OperandKind::Immediate, LOW_NIBBLE),
    ];
    const OUT_OF_BYTE_OPS: &[OperandCodec] =
        &[OperandCodec::scalar(OperandKind::Immediate, OUT_OF_BYTE)];
    const INVALID_OCCUPANCY_FORMS: &[CodecInstructionDef] = &[
        CodecInstructionDef {
            opcode: 20,
            mnemonic: "fixed_zero_overlap",
            size: 1,
            endian: CodecEndianness::Little,
            mask: 0x0f,
            value: 0,
            operands: FIXED_ZERO_OPS,
            mode: None,
            features: &[],
        },
        CodecInstructionDef {
            opcode: 21,
            mnemonic: "operand_overlap",
            size: 1,
            endian: CodecEndianness::Little,
            mask: 0,
            value: 0,
            operands: OVERLAPPING_ZERO_OPS,
            mode: None,
            features: &[],
        },
        CodecInstructionDef {
            opcode: 22,
            mnemonic: "operand_too_wide",
            size: 1,
            endian: CodecEndianness::Little,
            mask: 0,
            value: 0,
            operands: OUT_OF_BYTE_OPS,
            mode: None,
            features: &[],
        },
        CodecInstructionDef {
            opcode: 23,
            mnemonic: "mask_too_wide",
            size: 1,
            endian: CodecEndianness::Little,
            mask: 0x100,
            value: 0,
            operands: NO_OPERANDS,
            mode: None,
            features: &[],
        },
    ];

    fn register(module: &mut AsmModule, index: u16) -> Register {
        Register {
            name: module.intern(&format!("r{index}")).unwrap(),
            class: Some(module.intern("gpr").unwrap()),
            index: Some(index),
        }
    }

    #[test]
    fn codec_inserts_and_extracts_register_and_immediate_fields() {
        let mut module = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Other(1),
            Endianness::Little,
            PtrWidth::W32,
        ));
        let mnemonic = module.intern("addi").unwrap();
        let mut instruction = Instruction::new(1, mnemonic);
        instruction.operands = vec![
            Operand::Register(register(&mut module, 3)),
            Operand::Register(register(&mut module, 4)),
            Operand::Immediate(Expr::Integer(-2)),
        ];
        let backend = TableCodecBackend::new(IsaFamily::Other(1), FORMS);
        let bytes = backend.encode_instruction(&module, &instruction).unwrap();
        assert_eq!(bytes, [0x20, 0x64, 0xff, 0xfe]);

        let (decoded, used) = backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(used, 4);
        assert_eq!(decoded.opcode, 1);
        assert_eq!(decoded.operands, instruction.operands);
    }

    #[test]
    fn codec_handles_discontiguous_scaled_memory_fields_and_gates_target_facts() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let wide = module.intern("wide").unwrap();
        let indexed = module.intern("indexed").unwrap();
        module.target_mut().mode = Some(wide);
        module.target_mut().features.push(indexed);
        let mnemonic = module.intern("loadx").unwrap();
        let mut instruction = Instruction::new(2, mnemonic);
        instruction.operands = vec![
            Operand::Register(register(&mut module, 2)),
            Operand::Memory(MemoryOperand {
                base: Some(register(&mut module, 7)),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(-4)),
            }),
        ];
        let backend = TableCodecBackend::new(IsaFamily::Other(1), FORMS);
        let bytes = backend.encode_instruction(&module, &instruction).unwrap();
        let (decoded, used) = backend
            .decode_instruction(&mut module, &bytes)
            .unwrap()
            .unwrap();
        assert_eq!(used, 4);
        assert_eq!(decoded.operands, instruction.operands);

        module.target_mut().features.clear();
        assert!(backend.encode_instruction(&module, &instruction).is_err());
        assert!(
            backend
                .decode_instruction(&mut module, &bytes)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn codec_rejects_out_of_range_unaligned_and_relocatable_values() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let mnemonic = module.intern("addi").unwrap();
        let mut instruction = Instruction::new(1, mnemonic);
        instruction.operands = vec![
            Operand::Register(register(&mut module, 32)),
            Operand::Register(register(&mut module, 0)),
            Operand::Immediate(Expr::Integer(0)),
        ];
        let backend = TableCodecBackend::new(IsaFamily::Other(1), FORMS);
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let wrong_class = module.intern("fpr").unwrap();
        let mut bad_reg = register(&mut module, 1);
        bad_reg.class = Some(wrong_class);
        instruction.operands = vec![
            Operand::Register(bad_reg),
            Operand::Register(register(&mut module, 0)),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        instruction.operands = vec![
            Operand::Register(register(&mut module, 1)),
            Operand::Register(register(&mut module, 0)),
            Operand::Immediate(Expr::Integer(1 << 16)),
        ];
        assert!(backend.encode_instruction(&module, &instruction).is_err());

        let symbol = module.intern("external").unwrap();
        instruction.operands = vec![
            Operand::Register(register(&mut module, 1)),
            Operand::Register(register(&mut module, 0)),
            Operand::Immediate(Expr::Symbol(symbol)),
        ];
        assert!(backend.encode_instruction(&module, &instruction).is_err());
    }

    #[test]
    fn codec_maps_symbolic_values_and_skips_reserved_field_encodings() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let mnemonic = module.intern("branchc").unwrap();
        let ne = module.intern("ne").unwrap();
        let mut instruction = Instruction::new(3, mnemonic);
        instruction.operands.push(Operand::ConditionCode(ne));
        let backend = TableCodecBackend::new(IsaFamily::Other(1), FORMS);
        assert_eq!(
            backend.encode_instruction(&module, &instruction).unwrap(),
            [0xa1]
        );
        let (decoded, used) = backend
            .decode_instruction(&mut module, &[0xa1])
            .unwrap()
            .unwrap();
        assert_eq!(used, 1);
        assert_eq!(decoded.operands, instruction.operands);
        assert!(
            backend
                .decode_instruction(&mut module, &[0xa2])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn codec_public_helpers_and_absolute_expression_operators_are_covered() {
        let unsigned = ValueCodec::unsigned(BYTE_BITS);
        assert!(!unsigned.signed);
        let scalar = OperandCodec::scalar(OperandKind::Immediate, unsigned);
        assert_eq!(scalar.kind, OperandKind::Immediate);
        let backend = TableCodecBackend::new(IsaFamily::Other(7), FORMS);
        assert_eq!(backend.family(), IsaFamily::Other(7));
        assert_eq!(backend.instruction_count(), 3);

        let unary = [
            (crate::UnaryOp::Neg, -2),
            (crate::UnaryOp::BitNot, !2),
            (crate::UnaryOp::LogicalNot, 0),
        ];
        for (op, expected) in unary {
            assert_eq!(
                eval_absolute(&Expr::unary(op, Expr::Integer(2))).unwrap(),
                expected
            );
        }
        assert_eq!(
            eval_absolute(&Expr::unary(crate::UnaryOp::LogicalNot, Expr::Integer(0))).unwrap(),
            1
        );

        let binary = [
            (crate::BinaryOp::Add, 9),
            (crate::BinaryOp::Sub, 3),
            (crate::BinaryOp::Mul, 18),
            (crate::BinaryOp::Div, 2),
            (crate::BinaryOp::Rem, 0),
            (crate::BinaryOp::BitAnd, 2),
            (crate::BinaryOp::BitOr, 7),
            (crate::BinaryOp::BitXor, 5),
            (crate::BinaryOp::Shl, 48),
            (crate::BinaryOp::Shr, 0),
            (crate::BinaryOp::Eq, 0),
            (crate::BinaryOp::Ne, -1),
            (crate::BinaryOp::Lt, 0),
            (crate::BinaryOp::Gt, -1),
            (crate::BinaryOp::Le, 0),
            (crate::BinaryOp::Ge, -1),
        ];
        for (op, expected) in binary {
            assert_eq!(
                eval_absolute(&Expr::binary(op, Expr::Integer(6), Expr::Integer(3))).unwrap(),
                expected
            );
        }
        assert!(
            eval_absolute(&Expr::binary(
                crate::BinaryOp::Div,
                Expr::Integer(1),
                Expr::Integer(0),
            ))
            .is_err()
        );
        assert!(
            eval_absolute(&Expr::unary(crate::UnaryOp::Neg, Expr::Integer(i128::MIN))).is_err()
        );
    }

    #[test]
    fn codec_handles_all_scalar_shapes_and_memory_combinations() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let predicate = module.intern("eq").unwrap();
        let mask = module.intern("ne").unwrap();
        let predicate_codec = OperandCodec::scalar(OperandKind::Predicate, CONDITION);
        let mask_codec = OperandCodec::scalar(OperandKind::Mask, CONDITION);
        let lane_codec = OperandCodec::scalar(OperandKind::VectorLane, BYTE_VALUE);
        let mut word = 0_u128;
        encode_operand(
            &module,
            &Operand::Predicate(predicate),
            &predicate_codec,
            &mut word,
        )
        .unwrap();
        assert!(matches!(
            decode_operand(&mut module, word, &predicate_codec).unwrap(),
            Operand::Predicate(_)
        ));
        word = 0;
        encode_operand(&module, &Operand::Mask(mask), &mask_codec, &mut word).unwrap();
        assert!(matches!(
            decode_operand(&mut module, word, &mask_codec).unwrap(),
            Operand::Mask(_)
        ));
        word = 0;
        encode_operand(&module, &Operand::VectorLane(255), &lane_codec, &mut word).unwrap();
        assert_eq!(
            decode_operand(&mut module, word, &lane_codec).unwrap(),
            Operand::VectorLane(255)
        );
        let immediate_codec = OperandCodec::scalar(OperandKind::Immediate, BYTE_VALUE);
        assert_eq!(
            decode_operand(&mut module, 7, &immediate_codec).unwrap(),
            Operand::Immediate(Expr::Integer(7))
        );
        let expression_codec = OperandCodec::scalar(OperandKind::Expression, BYTE_VALUE);
        assert_eq!(
            decode_operand(&mut module, 8, &expression_codec).unwrap(),
            Operand::Expression(Expr::Integer(8))
        );
        let named_register_codec = OperandCodec::scalar(OperandKind::Register, CONDITION);
        let named_register = decode_operand(&mut module, 1, &named_register_codec).unwrap();
        let named_register_name = module.intern("ne").unwrap();
        assert_eq!(
            named_register,
            Operand::Register(Register {
                name: named_register_name,
                class: None,
                index: Some(1),
            })
        );
        assert!(decode_operand(&mut module, 2, &named_register_codec).is_err());
        assert!(decode_operand(&mut module, 0, MISSING_SCALAR_OPERANDS.first().unwrap()).is_err());
        let missing_expression = OperandCodec {
            kind: OperandKind::Expression,
            ..*MISSING_SCALAR_OPERANDS.first().unwrap()
        };
        assert!(decode_operand(&mut module, 0, &missing_expression).is_err());
        let too_wide_lane = OperandCodec::scalar(OperandKind::VectorLane, WIDE_LANE);
        assert!(decode_operand(&mut module, 0x100, &too_wide_lane).is_err());
    }

    #[test]
    fn codec_handles_memory_combinations() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let memory_codec = OperandCodec {
            kind: OperandKind::Memory,
            value: None,
            memory_base: Some(REG),
            memory_index: Some(INDEX),
            memory_displacement: None,
            memory_scale: 0,
        };
        let memory = MemoryOperand {
            base: Some(register(&mut module, 2)),
            index: Some(register(&mut module, 3)),
            scale: 4,
            displacement: None,
        };
        let mut word = 0;
        assert!(encode_memory(&module, &memory, &memory_codec, &mut word).is_err());
        let memory = MemoryOperand { scale: 1, ..memory };
        encode_memory(&module, &memory, &memory_codec, &mut word).unwrap();
        let decoded = decode_memory(&mut module, word, &memory_codec).unwrap();
        assert_eq!(decoded.base.unwrap().index, Some(2));
        assert_eq!(decoded.index.unwrap().index, Some(3));
        assert_eq!(decoded.scale, 1);

        let no_fields = OperandCodec {
            kind: OperandKind::Memory,
            value: None,
            memory_base: None,
            memory_index: None,
            memory_displacement: None,
            memory_scale: 0,
        };
        word = 0;
        encode_memory(&module, &MemoryOperand::new(), &no_fields, &mut word).unwrap();
        let unexpected_register = MemoryOperand {
            base: Some(register(&mut module, 1)),
            ..MemoryOperand::new()
        };
        assert!(encode_memory(&module, &unexpected_register, &no_fields, &mut word).is_err());
        let unexpected_index = MemoryOperand {
            index: Some(register(&mut module, 1)),
            ..MemoryOperand::new()
        };
        assert!(encode_memory(&module, &unexpected_index, &no_fields, &mut word).is_err());
        let missing_register = OperandCodec {
            memory_base: Some(REG),
            ..no_fields
        };
        assert!(
            encode_memory(&module, &MemoryOperand::new(), &missing_register, &mut word).is_err()
        );
        let unexpected_displacement = MemoryOperand {
            displacement: Some(Expr::Integer(1)),
            ..MemoryOperand::new()
        };
        assert!(encode_memory(&module, &unexpected_displacement, &no_fields, &mut word).is_err());
        let required_scale = OperandCodec {
            memory_scale: 2,
            ..no_fields
        };
        assert!(encode_memory(&module, &MemoryOperand::new(), &required_scale, &mut word).is_err());
        let default_displacement = OperandCodec {
            memory_displacement: Some(IMM),
            ..no_fields
        };
        assert!(
            encode_memory(
                &module,
                &MemoryOperand::new(),
                &default_displacement,
                &mut word,
            )
            .is_err()
        );
    }

    #[test]
    fn codec_defensive_definition_and_bit_helpers_are_covered() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let broken = module.intern("broken").unwrap();
        let malformed = TableCodecBackend::new(IsaFamily::Other(1), MALFORMED_FORMS);
        assert!(matches!(
            malformed.encode_instruction(&module, &Instruction::new(9, broken)),
            Err(Error::Malformed(_))
        ));
        let missing = TableCodecBackend::new(IsaFamily::Other(1), MISSING_SCALAR_FORMS);
        assert!(matches!(
            missing.decode_instruction(&mut module, &[0xaa]),
            Err(Error::Malformed(_))
        ));

        let add = FORMS.first().unwrap();
        let add_name = module.intern("addi").unwrap();
        assert!(encode_form(&module, &Instruction::new(1, add_name), add).is_err());
        let mut wrong_kind = Instruction::new(1, add_name);
        wrong_kind.operands = vec![
            Operand::Immediate(Expr::Integer(0)),
            Operand::Register(register(&mut module, 0)),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(encode_form(&module, &wrong_kind, add).is_err());

        let wide = module.intern("wide").unwrap();
        let indexed = module.intern("indexed").unwrap();
        let unrelated = module.intern("unrelated").unwrap();
        let load = FORMS.get(1).unwrap();
        assert!(!form_enabled(&module, load).unwrap());
        module.target_mut().mode = Some(indexed);
        assert!(!form_enabled(&module, load).unwrap());
        module.target_mut().mode = Some(wide);
        module.target_mut().features.push(unrelated);
        module.target_mut().features.push(indexed);
        assert!(form_enabled(&module, load).unwrap());

        let mut base_feature = *FORMS.first().unwrap();
        base_feature.features = &["base"];
        assert!(form_enabled(&module, &base_feature).unwrap());
        assert_eq!(
            selected_endianness(&module, CodecEndianness::Target),
            Endianness::Little
        );
        let specified = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::Other(1),
            Endianness::Big,
            PtrWidth::W32,
        ));
        assert_eq!(
            selected_endianness(&specified, CodecEndianness::Target),
            Endianness::Big
        );
    }

    #[test]
    fn codec_rejects_definition_overlap_and_out_of_width_bits_even_when_zero() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let backend = TableCodecBackend::new(IsaFamily::Other(1), INVALID_OCCUPANCY_FORMS);
        for (opcode, mnemonic, operand_count) in [
            (20, "fixed_zero_overlap", 1),
            (21, "operand_overlap", 2),
            (22, "operand_too_wide", 1),
            (23, "mask_too_wide", 0),
        ] {
            let mnemonic = module.intern(mnemonic).unwrap();
            let mut instruction = Instruction::new(opcode, mnemonic);
            instruction.operands =
                core::iter::repeat_n(Operand::Immediate(Expr::Integer(0)), operand_count).collect();
            assert!(matches!(
                backend.encode_instruction(&module, &instruction),
                Err(Error::Malformed(_))
            ));
        }
        for def in INVALID_OCCUPANCY_FORMS {
            assert!(validate_definition(def).is_err());
        }
        assert!(matches!(
            backend.decode_instruction(&mut module, &[0]),
            Err(Error::Malformed(_))
        ));
    }

    #[test]
    fn codec_rejects_unmapped_bits_in_gapped_value_slices() {
        let codec = ValueCodec::unsigned(GAPPED_VALUE_BITS);
        let mut word = 0_u128;
        assert!(matches!(
            encode_scalar(2, &codec, &mut word),
            Err(Error::ValueOutOfRange("unmapped operand bits"))
        ));
        encode_scalar(5, &codec, &mut word).unwrap();
        assert_eq!(word, 3);
        assert_eq!(decode_scalar(word, &codec).unwrap(), 5);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one defensive matrix keeps scalar, slice, and register invariants together"
    )]
    fn codec_defensive_scalar_and_bit_helpers_are_covered() {
        assert!(checked_raw(0, 0, false).is_err());
        assert_eq!(checked_raw(-1, 128, true).unwrap(), u128::MAX);
        assert!(checked_raw(-1, 8, false).is_err());
        assert!(checked_raw(256, 8, false).is_err());
        assert!(sign_extend(0, 0).is_err());
        assert_eq!(sign_extend(u128::MAX, 128).unwrap(), -1);
        assert_eq!(sign_extend(0x7f, 8).unwrap(), 127);
        assert!(value_width(&[]).is_err());
        assert!(
            validate_slice(BitSlice {
                instruction_lsb: 127,
                value_lsb: 0,
                width: 2,
            })
            .is_err()
        );
        assert!(
            validate_slice(BitSlice {
                instruction_lsb: 0,
                value_lsb: 127,
                width: 2,
            })
            .is_err()
        );
        assert!(bit_mask(0).is_err());
        assert_eq!(bit_mask(128).unwrap(), u128::MAX);
        assert!(bit_mask(129).is_err());
        assert!(bytes_from_word(0, 0, Endianness::Little).is_err());
        assert!(word_from_bytes(&[], Endianness::Little).is_err());
        assert!(word_from_bytes(&[0; 17], Endianness::Big).is_err());

        let zero_scale = ValueCodec {
            scale: 0,
            ..BYTE_VALUE
        };
        assert!(encode_scalar(0, &zero_scale, &mut 0).is_err());
        assert!(decode_scalar(0, &zero_scale).is_err());
        let scaled = ValueCodec {
            scale: 2,
            ..BYTE_VALUE
        };
        assert!(encode_scalar(1, &scaled, &mut 0).is_err());
        let constrained = ValueCodec {
            minimum: Some(2),
            maximum: Some(3),
            ..BYTE_VALUE
        };
        assert!(validate_semantic_value(1, &constrained).is_err());
        assert!(validate_semantic_value(4, &constrained).is_err());
        let overlap = ValueCodec {
            slices: BYTE_BITS,
            ..BYTE_VALUE
        };
        assert!(encode_scalar(1, &overlap, &mut 1).is_err());
        assert!(mapped_value_mask(&[]).is_err());
        let overlapping_value_bits = [
            BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 2,
            },
            BitSlice {
                instruction_lsb: 2,
                value_lsb: 1,
                width: 2,
            },
        ];
        assert!(mapped_value_mask(&overlapping_value_bits).is_err());

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let register_without_class = Register {
            name: module.intern("r3").unwrap(),
            class: None,
            index: Some(3),
        };
        assert_eq!(
            register_value(&module, &register_without_class, &REG).unwrap(),
            3
        );
        let mismatched_register = Register {
            index: Some(2),
            ..register_without_class
        };
        assert!(matches!(
            register_value(&module, &mismatched_register, &REG),
            Err(Error::Malformed("register name/index mismatch"))
        ));
        let named_class_codec = ValueCodec {
            names: &["alias"],
            register_prefix: "",
            ..REG
        };
        let named_register_without_class = Register {
            name: module.intern("alias").unwrap(),
            class: None,
            index: Some(0),
        };
        assert_eq!(
            register_value(&module, &named_register_without_class, &named_class_codec).unwrap(),
            0
        );
        let names_override_prefix = ValueCodec {
            names: &["sp", "lr"],
            register_prefix: "r",
            ..REG
        };
        let r0 = module.intern("r0").unwrap();
        assert!(symbol_value(&module, r0, &names_override_prefix).is_err());
        assert!(
            register_value(
                &module,
                &Register {
                    name: r0,
                    class: None,
                    index: Some(0),
                },
                &names_override_prefix,
            )
            .is_err()
        );

        assert!(validate_definition(&IMPLICIT_FORM).is_ok());

        let constant = ValueCodec {
            slices: &[],
            allowed: &[7],
            ..BYTE_VALUE
        };
        let mut unchanged = 0x55;
        encode_scalar(7, &constant, &mut unchanged).unwrap();
        assert_eq!(unchanged, 0x55);
        assert!(encode_scalar(6, &constant, &mut unchanged).is_err());
        assert_eq!(decode_scalar(0xffff, &constant).unwrap(), 7);
        let missing_constant = ValueCodec {
            slices: &[],
            allowed: &[],
            ..BYTE_VALUE
        };
        assert!(decode_scalar(0, &missing_constant).is_err());
        let biased_constant = ValueCodec {
            bias: 1,
            ..constant
        };
        assert!(decode_scalar(0, &biased_constant).is_err());

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let by_name = Register {
            name: module.intern("r12").unwrap(),
            class: None,
            index: None,
        };
        assert_eq!(register_value(&module, &by_name, &BYTE_VALUE).unwrap(), 12);
        let bad_name = module.intern("rnot-a-number").unwrap();
        assert!(symbol_value(&module, bad_name, &BYTE_VALUE).is_err());
        let unknown_name = module.intern("unknown").unwrap();
        assert!(symbol_value(&module, unknown_name, &BYTE_VALUE).is_err());

        let target_kind = module.intern("custom").unwrap();
        let target_operand = Operand::TargetSpecific {
            kind: target_kind,
            fields: Vec::new(),
        };
        let target_codec = OperandCodec {
            kind: OperandKind::TargetSpecific("custom"),
            value: None,
            memory_base: None,
            memory_index: None,
            memory_displacement: None,
            memory_scale: 0,
        };
        assert!(encode_operand(&module, &target_operand, &target_codec, &mut 0).is_err());
        assert!(decode_operand(&mut module, 0, &target_codec).is_err());
    }

    #[test]
    fn declarative_types_are_debuggable_and_metadata_remains_compatible() {
        const PROVENANCE: &[TableProvenance] = &[TableProvenance {
            source: "test",
            license: "Apache-2.0 OR MIT",
            baseline: "test",
        }];
        let metadata = FamilyMetadata {
            family: IsaFamily::Other(1),
            aliases: &["test"],
            modes: &["wide"],
            features: &["indexed"],
            operand_kinds: &["register", "immediate", "memory"],
            provenance: PROVENANCE,
            instruction_forms: FORMS.len(),
        };
        assert_eq!(metadata.instruction_forms, 3);
        assert!(format!("{FORMS:?}").contains("addi"));
    }

    #[test]
    fn codec_covers_duplicate_mnemonic_errors_and_decode_bounds() {
        const DUP_OPS: &[OperandCodec] =
            &[OperandCodec::scalar(OperandKind::Immediate, LOW_NIBBLE)];
        const DUP_FORMS: &[CodecInstructionDef] = &[
            CodecInstructionDef {
                opcode: 1,
                mnemonic: "dup",
                size: 1,
                endian: CodecEndianness::Little,
                mask: 0xf0,
                value: 0x00,
                operands: DUP_OPS,
                mode: None,
                features: &[],
            },
            CodecInstructionDef {
                opcode: 2,
                mnemonic: "dup",
                size: 1,
                endian: CodecEndianness::Little,
                mask: 0xf0,
                value: 0x10,
                operands: DUP_OPS,
                mode: None,
                features: &[],
            },
        ];
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let dup = module.intern("dup").unwrap();
        let backend = TableCodecBackend::new(IsaFamily::Other(1), DUP_FORMS);
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(0, dup))
                .is_err()
        );

        let signed_byte = ValueCodec {
            signed: true,
            ..BYTE_VALUE
        };
        assert!(decode_register(&mut module, 0xff, &signed_byte).is_err());
        assert!(decode_symbol(&mut module, 0xff, &signed_byte).is_err());

        let full_u128 = ValueCodec {
            slices: &[BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 128,
            }],
            signed: false,
            ..BYTE_VALUE
        };
        assert!(decode_scalar(u128::MAX, &full_u128).is_err());

        let invalid_value = ValueCodec {
            scale: 0,
            ..BYTE_VALUE
        };
        assert!(
            decode_memory(
                &mut module,
                0,
                &OperandCodec {
                    kind: OperandKind::Memory,
                    value: None,
                    memory_base: Some(invalid_value),
                    memory_index: None,
                    memory_displacement: None,
                    memory_scale: 1,
                }
            )
            .is_err()
        );
        assert!(
            decode_memory(
                &mut module,
                0,
                &OperandCodec {
                    kind: OperandKind::Memory,
                    value: None,
                    memory_base: None,
                    memory_index: Some(invalid_value),
                    memory_displacement: None,
                    memory_scale: 1,
                }
            )
            .is_err()
        );
        assert!(
            decode_memory(
                &mut module,
                0,
                &OperandCodec {
                    kind: OperandKind::Memory,
                    value: None,
                    memory_base: None,
                    memory_index: None,
                    memory_displacement: Some(invalid_value),
                    memory_scale: 1,
                }
            )
            .is_err()
        );
    }

    #[test]
    fn codec_covers_remaining_validation_and_eval_branches() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Other(1)));
        let backend = TableCodecBackend::new(IsaFamily::Other(1), FORMS);
        let addi = module.intern("addi").unwrap();
        assert!(
            backend
                .encode_instruction(&module, &Instruction::new(999, addi))
                .is_err()
        );

        let x0 = module.intern("x0").unwrap();
        let reg_x0 = Register {
            name: x0,
            class: None,
            index: None,
        };
        let empty_prefix_class = ValueCodec {
            register_class: Some("gpr"),
            register_prefix: "",
            names: &[],
            ..BYTE_VALUE
        };
        assert!(register_value(&module, &reg_x0, &empty_prefix_class).is_err());

        let r_prefix_class = ValueCodec {
            register_class: Some("gpr"),
            register_prefix: "r",
            names: &[],
            ..BYTE_VALUE
        };
        assert!(register_value(&module, &reg_x0, &r_prefix_class).is_err());

        let empty_prefix_symbol = ValueCodec {
            register_class: None,
            register_prefix: "",
            names: &[],
            ..BYTE_VALUE
        };
        assert!(symbol_value(&module, x0, &empty_prefix_symbol).is_err());

        let scaled_implicit = ValueCodec {
            slices: &[],
            allowed: &[5],
            scale: 2,
            bias: 0,
            ..BYTE_VALUE
        };
        assert!(implicit_constant(&scaled_implicit).is_err());

        assert!(checked_raw(0, 129, false).is_err());
        assert!(checked_raw(-9, 4, true).is_err());
        assert_eq!(checked_raw(42, 128, false).unwrap(), 42);
        assert!(sign_extend(0, 129).is_err());

        let oversize_def = CodecInstructionDef {
            opcode: 1,
            mnemonic: "big",
            size: 17,
            endian: CodecEndianness::Little,
            mask: 0,
            value: 0,
            operands: &[],
            mode: None,
            features: &[],
        };
        assert!(validate_definition(&oversize_def).is_err());

        let unmasked_value_def = CodecInstructionDef {
            opcode: 1,
            mnemonic: "bad",
            size: 1,
            endian: CodecEndianness::Little,
            mask: 0x0f,
            value: 0x10,
            operands: &[],
            mode: None,
            features: &[],
        };
        assert!(validate_definition(&unmasked_value_def).is_err());

        assert!(
            validate_slice(BitSlice {
                instruction_lsb: 0,
                value_lsb: 0,
                width: 0,
            })
            .is_err()
        );
        assert!(bytes_from_word(0, 17, Endianness::Little).is_err());
    }

    #[test]
    fn codec_covers_eval_absolute_comparison_branches() {
        assert_eq!(
            eval_absolute(&Expr::binary(
                crate::BinaryOp::Eq,
                Expr::Integer(5),
                Expr::Integer(5),
            ))
            .unwrap(),
            -1
        );
        assert_eq!(
            eval_absolute(&Expr::binary(
                crate::BinaryOp::Ne,
                Expr::Integer(5),
                Expr::Integer(5),
            ))
            .unwrap(),
            0
        );
        assert_eq!(
            eval_absolute(&Expr::binary(
                crate::BinaryOp::Lt,
                Expr::Integer(3),
                Expr::Integer(5),
            ))
            .unwrap(),
            -1
        );
        assert_eq!(
            eval_absolute(&Expr::binary(
                crate::BinaryOp::Gt,
                Expr::Integer(3),
                Expr::Integer(5),
            ))
            .unwrap(),
            0
        );
        assert_eq!(
            eval_absolute(&Expr::binary(
                crate::BinaryOp::Le,
                Expr::Integer(5),
                Expr::Integer(5),
            ))
            .unwrap(),
            -1
        );
        assert_eq!(
            eval_absolute(&Expr::binary(
                crate::BinaryOp::Ge,
                Expr::Integer(3),
                Expr::Integer(5),
            ))
            .unwrap(),
            0
        );
    }
}
