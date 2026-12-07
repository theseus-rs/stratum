//! Clean-room Xtensa instruction encoder and decoder.

use crate::alloc_prelude::Vec;
use crate::tables::{
    B4CONST, B4CONSTU, FORMS, FieldCodec, FormDef, OperandSpec, RegClass, SPECIAL_REGISTERS,
    USER_REGISTERS,
};
use alloc::format;
use stratum_asm::{
    AsmModule, BinaryOp, BitSlice, Error, Expr, Instruction, InstructionEncoding, Operand,
    Register, Result, UnaryOp,
};

/// Encodes one Xtensa instruction into its fetch-order byte stream `[b0, b1(, b2)]`.
///
/// # Errors
///
/// Returns an error if the mnemonic is unsupported, an operand has the wrong shape or register
/// class, an immediate or offset is out of range/misaligned, or an operand expression is
/// relocatable.
pub fn encode_instruction(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;

    if is_raw_mnemonic(mnemonic) {
        return encode_raw(mnemonic, instruction);
    }

    let form = FORMS
        .iter()
        .find(|def| {
            def.mnemonic == mnemonic
                && (instruction.opcode == 0 || instruction.opcode == def.opcode)
        })
        .ok_or(Error::Unsupported("Xtensa instruction encoding"))?;

    encode_form(module, instruction, form)
}

/// Decodes one Xtensa instruction from the start of `bytes`.
///
/// Returns `Ok(None)` only when `bytes` is empty. Any unassigned bit pattern or truncated stream
/// tail is preserved losslessly as `insn24`, `insn16`, or `insn8` with `canonical: false`.
///
/// # Errors
///
/// Returns an error only if interning into `module` fails.
pub fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(&b0) = bytes.first() else {
        return Ok(None);
    };

    for form in FORMS {
        let size = usize::from(form.size);
        let Some(prefix) = bytes.get(..size) else {
            continue;
        };
        let word = read_fetch_word(prefix);
        if (word & form.mask) != (form.value & form.mask) {
            continue;
        }
        if let Some(decoded) = decode_form(module, form, word, prefix)? {
            return Ok(Some((decoded, size)));
        }
    }

    decode_raw_fallback(module, bytes, b0).map(Some)
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    mnemonic == "insn24"
        || mnemonic == "insn16"
        || mnemonic == "insn8"
        || mnemonic.eq_ignore_ascii_case(".byte")
        || mnemonic.eq_ignore_ascii_case(".inst")
}

fn encode_raw(mnemonic: &str, instruction: &Instruction) -> Result<Vec<u8>> {
    let [operand] = instruction.operands.as_slice() else {
        return Err(Error::Malformed("raw Xtensa instruction operand count"));
    };
    let raw = match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_absolute(expr)?,
        _ => return Err(Error::Malformed("raw Xtensa instruction operand")),
    };

    if mnemonic == "insn24" {
        let word = u32::try_from(raw)
            .ok()
            .filter(|value| *value <= 0x00ff_ffff)
            .ok_or(Error::ValueOutOfRange("insn24"))?;
        Ok(Vec::from([
            (word & 0xff) as u8,
            ((word >> 8) & 0xff) as u8,
            ((word >> 16) & 0xff) as u8,
        ]))
    } else if mnemonic == "insn16" {
        let word = u16::try_from(raw).map_err(|_| Error::ValueOutOfRange("insn16"))?;
        Ok(Vec::from([(word & 0xff) as u8, (word >> 8) as u8]))
    } else {
        let byte = u8::try_from(raw).map_err(|_| Error::ValueOutOfRange("insn8"))?;
        Ok(Vec::from([byte]))
    }
}

fn decode_raw_fallback(
    module: &mut AsmModule,
    bytes: &[u8],
    b0: u8,
) -> Result<(Instruction, usize)> {
    let is_narrow = (b0 & 0x0f) >= 8;
    if !is_narrow && let [w0, w1, w2, ..] = bytes {
        let word = u32::from(*w0) | (u32::from(*w1) << 8) | (u32::from(*w2) << 16);
        let mut insn = Instruction::new(0, module.intern("insn24")?);
        insn.operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        insn.encoding = Some(InstructionEncoding {
            bytes: Vec::from([*w0, *w1, *w2]),
            canonical: false,
        });
        return Ok((insn, 3));
    }
    if let [w0, w1, ..] = bytes {
        let word = u16::from(*w0) | (u16::from(*w1) << 8);
        let mut insn = Instruction::new(0, module.intern("insn16")?);
        insn.operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        insn.encoding = Some(InstructionEncoding {
            bytes: Vec::from([*w0, *w1]),
            canonical: false,
        });
        return Ok((insn, 2));
    }
    let mut insn = Instruction::new(0, module.intern("insn8")?);
    insn.operands
        .push(Operand::Immediate(Expr::Integer(i128::from(b0))));
    insn.encoding = Some(InstructionEncoding {
        bytes: Vec::from([b0]),
        canonical: false,
    });
    Ok((insn, 1))
}

fn read_fetch_word(bytes: &[u8]) -> u32 {
    let mut word = 0_u32;
    for (idx, &byte) in bytes.iter().enumerate() {
        word |= u32::from(byte) << (idx * 8);
    }
    word
}

fn write_fetch_word(word: u32, size: u8) -> Vec<u8> {
    word.to_le_bytes()
        .into_iter()
        .take(usize::from(size))
        .collect()
}

fn encode_form(module: &AsmModule, instruction: &Instruction, form: &FormDef) -> Result<Vec<u8>> {
    if instruction.operands.len() != form.operands.len() {
        return Err(Error::Unsupported("Xtensa instruction operand count"));
    }

    let mut word = form.value;
    let mut extui_shift: Option<i32> = None;
    let mut extui_mask: Option<i32> = None;

    for (idx, (operand, spec)) in instruction
        .operands
        .iter()
        .zip(form.operands.iter())
        .enumerate()
    {
        match spec {
            OperandSpec::Reg { class, slices } => {
                let Operand::Register(reg) = operand else {
                    return Err(Error::Unsupported("Xtensa expected register operand"));
                };
                let reg_idx = resolve_register(module, reg, *class)?;
                let value_mask = mapped_value_mask(slices);
                if (u32::from(reg_idx) & !value_mask) != 0 {
                    return Err(Error::ValueOutOfRange("Xtensa register alignment"));
                }
                insert_slices(&mut word, u32::from(reg_idx), slices);
            }
            OperandSpec::Imm {
                codec,
                slices,
                scale,
                bias,
                min,
                max,
                is_branch: _,
            } => {
                let sem = resolve_imm_value(module, operand, form.mnemonic, idx)?;
                if form.mnemonic == "extui" {
                    if idx == 2 {
                        extui_shift = Some(sem);
                    } else {
                        extui_mask = Some(sem);
                    }
                }
                let raw = encode_field(*codec, slices, *scale, *bias, *min, *max, sem)?;
                insert_slices(&mut word, raw, slices);
            }
        }
    }

    if let (Some(shift), Some(mask)) = (extui_shift, extui_mask)
        && shift + mask > 32
    {
        return Err(Error::ValueOutOfRange("extui shift + mask exceeds 32"));
    }

    Ok(write_fetch_word(word, form.size))
}

fn decode_form(
    module: &mut AsmModule,
    form: &FormDef,
    word: u32,
    prefix: &[u8],
) -> Result<Option<Instruction>> {
    let mut decoded_operands = Vec::with_capacity(form.operands.len());
    let mut extui_shift: Option<i32> = None;
    let mut extui_mask: Option<i32> = None;

    for (idx, spec) in form.operands.iter().enumerate() {
        match spec {
            OperandSpec::Reg { class, slices } => {
                let raw = extract_slices(word, slices);
                let reg_num = (raw & 0x0f) as u16;
                let (prefix_ch, class_name) = match class {
                    RegClass::Ar => ("a", "ar"),
                    RegClass::Fr => ("f", "fr"),
                    RegClass::Br => ("b", "br"),
                };
                let name = module.intern(&format!("{prefix_ch}{reg_num}"))?;
                let class_sym = module.intern(class_name)?;
                decoded_operands.push(Operand::Register(Register {
                    name,
                    class: Some(class_sym),
                    index: Some(reg_num),
                }));
            }
            OperandSpec::Imm {
                codec,
                slices,
                scale,
                bias,
                min,
                max,
                is_branch,
            } => {
                let raw = extract_slices(word, slices);
                let Some(sem) = decode_field(*codec, slices, *scale, *bias, *min, *max, raw) else {
                    return Ok(None);
                };
                if form.mnemonic == "extui" {
                    if idx == 2 {
                        extui_shift = Some(sem);
                    } else {
                        extui_mask = Some(sem);
                    }
                }
                let expr = Expr::Integer(i128::from(sem));
                decoded_operands.push(if *is_branch {
                    Operand::Expression(expr)
                } else {
                    Operand::Immediate(expr)
                });
            }
        }
    }

    if let (Some(shift), Some(mask)) = (extui_shift, extui_mask)
        && shift + mask > 32
    {
        return Ok(None);
    }

    let mnemonic = module.intern(form.mnemonic)?;
    let mut insn = Instruction::new(form.opcode, mnemonic);
    insn.operands = decoded_operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: prefix.to_vec(),
        canonical: true,
    });
    Ok(Some(insn))
}

fn resolve_register(module: &AsmModule, reg: &Register, expected: RegClass) -> Result<u8> {
    if let Some(actual_class) = reg.class {
        let actual_name = module.resolve(actual_class)?;
        let expected_name = match expected {
            RegClass::Ar => "ar",
            RegClass::Fr => "fr",
            RegClass::Br => "br",
        };
        if !actual_name.eq_ignore_ascii_case(expected_name) {
            return Err(Error::Unsupported("Xtensa register class"));
        }
    }

    let reg_name = module.resolve(reg.name)?;
    let parsed = match expected {
        RegClass::Ar => {
            if reg_name.eq_ignore_ascii_case("sp") {
                Some(1)
            } else {
                parse_prefixed_reg(reg_name, b'a')
            }
        }
        RegClass::Fr => parse_prefixed_reg(reg_name, b'f'),
        RegClass::Br => parse_prefixed_reg(reg_name, b'b'),
    };

    let idx = parsed.ok_or(Error::Unsupported("Xtensa register name"))?;
    if let Some(explicit) = reg.index
        && explicit != u16::from(idx)
    {
        return Err(Error::Malformed("Xtensa register name/index mismatch"));
    }
    Ok(idx)
}

fn parse_prefixed_reg(name: &str, prefix: u8) -> Option<u8> {
    let bytes = name.as_bytes();
    let first = *bytes.first()?;
    if !first.eq_ignore_ascii_case(&prefix) {
        return None;
    }
    let rest = name.get(1..)?;
    if rest.is_empty() || (rest.len() > 1 && rest.starts_with('0')) {
        return None;
    }
    let idx: u8 = rest.parse().ok()?;
    (idx < 16).then_some(idx)
}

fn resolve_imm_value(
    module: &AsmModule,
    operand: &Operand,
    mnemonic: &str,
    operand_idx: usize,
) -> Result<i32> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            let value = eval_absolute(expr)?;
            i32::try_from(value).map_err(|_| Error::ValueOutOfRange("Xtensa immediate"))
        }
        Operand::Register(reg)
            if operand_idx == 1 && matches!(mnemonic, "rsr" | "wsr" | "xsr" | "rur" | "wur") =>
        {
            let name = module.resolve(reg.name)?;
            let table = if matches!(mnemonic, "rur" | "wur") {
                USER_REGISTERS
            } else {
                SPECIAL_REGISTERS
            };
            let found = table
                .iter()
                .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
                .map(|(_, num)| i32::from(*num));
            if let Some(num) = found {
                if let Some(explicit) = reg.index
                    && i32::from(explicit) != num
                {
                    return Err(Error::Malformed("Xtensa special register index mismatch"));
                }
                return Ok(num);
            }
            if let Some(explicit) = reg.index
                && explicit <= 255
            {
                return Ok(i32::from(explicit));
            }
            Err(Error::Unsupported("Xtensa special/user register name"))
        }
        _ => Err(Error::Unsupported("Xtensa expected immediate operand")),
    }
}

fn encode_field(
    codec: FieldCodec,
    slices: &[BitSlice],
    scale: i32,
    bias: i32,
    min: i32,
    max: i32,
    value: i32,
) -> Result<u32> {
    match codec {
        FieldCodec::Unsigned => {
            if value < min || value > max {
                return Err(Error::ValueOutOfRange("Xtensa unsigned immediate"));
            }
            let shifted = value
                .checked_sub(bias)
                .ok_or(Error::ValueOutOfRange("Xtensa immediate bias"))?;
            if shifted % scale != 0 {
                return Err(Error::ValueOutOfRange("Xtensa immediate alignment"));
            }
            Ok((shifted / scale).cast_unsigned())
        }
        FieldCodec::Signed => {
            if value < min || value > max {
                return Err(Error::ValueOutOfRange("Xtensa signed immediate"));
            }
            let shifted = value
                .checked_sub(bias)
                .ok_or(Error::ValueOutOfRange("Xtensa immediate bias"))?;
            if shifted % scale != 0 {
                return Err(Error::ValueOutOfRange("Xtensa immediate alignment"));
            }
            let width = total_width(slices);
            Ok((shifted / scale).cast_unsigned() & bit_mask_u32(width))
        }
        FieldCodec::SlliShift => {
            if !(1..=31).contains(&value) {
                return Err(Error::ValueOutOfRange("slli shift amount"));
            }
            Ok((32 - value).cast_unsigned())
        }
        FieldCodec::AddiN => {
            if value == -1 {
                Ok(0)
            } else if (1..=15).contains(&value) {
                Ok(value.cast_unsigned())
            } else {
                Err(Error::ValueOutOfRange("addi.n immediate"))
            }
        }
        FieldCodec::MoviN => {
            if !(-32..=95).contains(&value) {
                return Err(Error::ValueOutOfRange("movi.n immediate"));
            }
            Ok(value.cast_unsigned() & 0x7f)
        }
        FieldCodec::B4Const => B4CONST
            .iter()
            .position(|candidate| *candidate == value)
            .and_then(|pos| u32::try_from(pos).ok())
            .ok_or(Error::ValueOutOfRange("b4const immediate")),
        FieldCodec::B4ConstU => B4CONSTU
            .iter()
            .position(|candidate| *candidate == value)
            .and_then(|pos| u32::try_from(pos).ok())
            .ok_or(Error::ValueOutOfRange("b4constu immediate")),
        FieldCodec::L32rOffset => {
            if !(-262_144..=-4).contains(&value) || value % 4 != 0 {
                return Err(Error::ValueOutOfRange("l32r offset"));
            }
            let words = value / 4;
            Ok(words.cast_unsigned() & 0xffff)
        }
    }
}

fn decode_field(
    codec: FieldCodec,
    slices: &[BitSlice],
    scale: i32,
    bias: i32,
    min: i32,
    max: i32,
    raw: u32,
) -> Option<i32> {
    let val = match codec {
        FieldCodec::Unsigned => {
            let scaled = i32::try_from(raw).ok()?.checked_mul(scale)?;
            scaled.checked_add(bias)?
        }
        FieldCodec::Signed => {
            let width = total_width(slices);
            let sign_bit = 1_u32 << (width - 1);
            let extended = if (raw & sign_bit) == 0 {
                raw
            } else {
                raw | !bit_mask_u32(width)
            };
            let norm = extended.cast_signed();
            norm.checked_mul(scale)?.checked_add(bias)?
        }
        FieldCodec::SlliShift => 32 - i32::try_from(raw).ok()?,
        FieldCodec::AddiN => {
            if raw == 0 {
                -1
            } else {
                i32::try_from(raw).ok()?
            }
        }
        FieldCodec::MoviN => {
            let low = raw & 0x7f;
            if low >= 0x60 {
                (low | !0x7f_u32).cast_signed()
            } else {
                low.cast_signed()
            }
        }
        FieldCodec::B4Const => *B4CONST.get(usize::try_from(raw).ok()?)?,
        FieldCodec::B4ConstU => *B4CONSTU.get(usize::try_from(raw).ok()?)?,
        FieldCodec::L32rOffset => {
            let signed_words = (raw | 0xffff_0000).cast_signed();
            signed_words.checked_mul(4)?
        }
    };
    (min..=max).contains(&val).then_some(val)
}

fn total_width(slices: &[BitSlice]) -> u8 {
    let mut width = 0_u8;
    for slice in slices {
        width = width.max(slice.value_lsb.saturating_add(slice.width));
    }
    width
}

fn mapped_value_mask(slices: &[BitSlice]) -> u32 {
    let mut mask = 0_u32;
    for slice in slices {
        mask |= bit_mask_u32(slice.width) << slice.value_lsb;
    }
    mask
}

fn bit_mask_u32(width: u8) -> u32 {
    1_u32.unbounded_shl(u32::from(width)).wrapping_sub(1)
}

fn insert_slices(word: &mut u32, raw: u32, slices: &[BitSlice]) {
    for slice in slices {
        let mask = bit_mask_u32(slice.width);
        let part = (raw >> slice.value_lsb) & mask;
        *word |= part << slice.instruction_lsb;
    }
}

fn extract_slices(word: u32, slices: &[BitSlice]) -> u32 {
    let mut raw = 0_u32;
    for slice in slices {
        let part = (word >> slice.instruction_lsb) & bit_mask_u32(slice.width);
        raw |= part << slice.value_lsb;
    }
    raw
}

fn eval_absolute(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::Unary { op, expr } => {
            let value = eval_absolute(expr)?;
            match op {
                UnaryOp::Neg => value
                    .checked_neg()
                    .ok_or(Error::ValueOutOfRange("expression")),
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
            .ok_or(Error::ValueOutOfRange("expression"))
        }
        Expr::Symbol(_) | Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(Error::Unsupported("relocatable expression"))
        }
    }
}
