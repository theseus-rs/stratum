//! Clean-room table-driven x86/x86-64 hardware instruction encoder and decoder.
//!
//! Encodes and decodes all pairwise-disjoint hardware forms in [`crate::table::FORMS`]
//! (legacy fixed, legacy `ModRM` primary/`0F`/`0F38`/`0F3A` with `imm8`/`imm16`/`imm32`,
//! accumulator memory-offset `0xA0..=0xA3`, PC-relative `rel8`/`rel16`/`rel32` branches and
//! calls, opcode-embedded `+rb`/`+rw`/`+rd` forms with `imm8`/`imm16`/`imm32`/`imm64`,
//! immediate/accumulator-immediate forms, VEX `C4`/`C5`, and EVEX `62`) across 16-, 32-, and
//! 64-bit modes including 16-, 32-, and 64-bit memory addressing.

use alloc::vec::Vec;
use core::fmt::Write as _;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

use crate::table::{
    ENCODING_EVEX, ENCODING_FIXED, ENCODING_IMM, ENCODING_LEGACY_MODRM, ENCODING_MOFFS,
    ENCODING_REG_OP, ENCODING_REL, ENCODING_VEX, FORMS, InstructionForm,
};
use crate::{
    decode_mem_operand, encode_memory_operand_for_bitness, integer, modrm_byte, register_operand,
    u8_operand,
};

const fn bitness_mode_bit(bitness: u32) -> u8 {
    match bitness {
        16 => 0b001,
        32 => 0b010,
        _ => 0b100,
    }
}

const fn prefix_byte(prefix: u8) -> Option<u8> {
    match prefix {
        1 => Some(0x66),
        2 => Some(0xf3),
        3 => Some(0xf2),
        _ => None,
    }
}

fn push_map_escape(bytes: &mut Vec<u8>, map: u8) {
    match map {
        1 => bytes.push(0x0f),
        2 => bytes.extend_from_slice(&[0x0f, 0x38]),
        3 => bytes.extend_from_slice(&[0x0f, 0x3a]),
        _ => {}
    }
}

fn table_register_index(module: &AsmModule, operand: &Operand, max_index: u8) -> Result<u8> {
    let Operand::Register(register) = operand else {
        return Err(Error::Unsupported("x86 register operand"));
    };
    let name = module.resolve(register.name)?;
    let lower = crate::lower_ascii(name);
    let index = if let Some(info) = crate::register_info(&lower) {
        if let Some(explicit) = register.index
            && explicit != info.index
            && explicit != u16::from(info.code())
        {
            return Err(Error::ValueOutOfRange("x86 register index"));
        }
        info.code()
    } else if let Some(index) = register.index {
        u8::try_from(index).map_err(|_| Error::ValueOutOfRange("x86 register index"))?
    } else {
        parse_generic_reg_index(name).ok_or(Error::Unsupported("x86 register name"))?
    };
    if index > max_index {
        return Err(Error::ValueOutOfRange("x86 register index"));
    }
    Ok(index)
}

fn parse_generic_reg_index(name: &str) -> Option<u8> {
    let lower = crate::lower_ascii(name);
    for prefix in ["zmm", "ymm", "xmm", "mm", "st", "k", "r"] {
        if let Some(rest) = lower.strip_prefix(prefix)
            && !rest.is_empty()
            && let Ok(num) = rest.parse::<u8>()
            && num <= 31
        {
            return Some(num);
        }
    }
    None
}

fn make_table_register(
    module: &mut AsmModule,
    index: u8,
    vec_class: bool,
    vec_len: u8,
) -> Result<Register> {
    let (prefix, class_name) = if vec_class {
        match vec_len {
            2 => ("zmm", "zmm"),
            1 => ("ymm", "ymm"),
            _ => ("xmm", "xmm"),
        }
    } else {
        ("r", "gpr")
    };
    let mut name = alloc::string::String::from(prefix);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    let _ = write!(name, "{index}");
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class_name)?),
        index: Some(u16::from(index)),
    })
}

const fn gpr_width_for_form(bitness: u32, form: &InstructionForm) -> u16 {
    if form.encoding == ENCODING_REG_OP && form.map == 0 && form.opcode == 0xb0 {
        return 8;
    }
    if form.encoding == ENCODING_MOFFS && matches!(form.reg_ext, 0 | 2) {
        return 8;
    }
    if form.encoding == ENCODING_IMM && form.reg_ext == 0 {
        return 8;
    }
    if form.rex_w != 0 {
        return 64;
    }
    if form.prefix == 1 {
        return 16;
    }
    if bitness == 16 {
        return 16;
    }
    if bitness == 64
        && form.encoding == ENCODING_REG_OP
        && form.map == 0
        && matches!(form.opcode, 0x50 | 0x58)
    {
        return 64;
    }
    32
}

fn push_imm_value(
    bytes: &mut Vec<u8>,
    value: i128,
    imm_bytes: u8,
    signed_only: bool,
) -> Result<()> {
    match imm_bytes {
        1 => {
            if signed_only {
                let v = i8::try_from(value).map_err(|_| Error::ValueOutOfRange("x86 rel8"))?;
                bytes.push(v.to_le_bytes()[0]);
            } else if let Ok(v) = u8::try_from(value) {
                bytes.push(v);
            } else if let Ok(v) = i8::try_from(value) {
                bytes.push(v.to_le_bytes()[0]);
            } else {
                return Err(Error::ValueOutOfRange("x86 imm8"));
            }
        }
        2 => {
            if signed_only {
                let v = i16::try_from(value).map_err(|_| Error::ValueOutOfRange("x86 rel16"))?;
                bytes.extend_from_slice(&v.to_le_bytes());
            } else if let Ok(v) = u16::try_from(value) {
                bytes.extend_from_slice(&v.to_le_bytes());
            } else if let Ok(v) = i16::try_from(value) {
                bytes.extend_from_slice(&v.to_le_bytes());
            } else {
                return Err(Error::ValueOutOfRange("x86 imm16"));
            }
        }
        4 => {
            if signed_only {
                let v = i32::try_from(value).map_err(|_| Error::ValueOutOfRange("x86 rel32"))?;
                bytes.extend_from_slice(&v.to_le_bytes());
            } else if let Ok(v) = u32::try_from(value) {
                bytes.extend_from_slice(&v.to_le_bytes());
            } else if let Ok(v) = i32::try_from(value) {
                bytes.extend_from_slice(&v.to_le_bytes());
            } else {
                return Err(Error::ValueOutOfRange("x86 imm32"));
            }
        }
        _ => {
            if let Ok(v) = u64::try_from(value) {
                bytes.extend_from_slice(&v.to_le_bytes());
            } else if let Ok(v) = i64::try_from(value) {
                bytes.extend_from_slice(&v.to_le_bytes());
            } else {
                return Err(Error::ValueOutOfRange("x86 imm64"));
            }
        }
    }
    Ok(())
}

fn push_imm_operand(
    bytes: &mut Vec<u8>,
    operand: &Operand,
    imm_bytes: u8,
    signed_only: bool,
) -> Result<()> {
    let (Operand::Immediate(expr) | Operand::Expression(expr)) = operand else {
        return Err(Error::Unsupported("x86 immediate operand"));
    };
    let value = integer(expr)?;
    push_imm_value(bytes, value, imm_bytes, signed_only)
}

fn read_imm_bytes(bytes: &[u8], offset: &mut usize, imm_bytes: u8, signed: bool) -> Option<i128> {
    let width = usize::from(imm_bytes);
    let slice = bytes.get(*offset..offset.checked_add(width)?)?;
    let val = match imm_bytes {
        1 => {
            let b = *slice.first()?;
            if signed {
                i128::from(i8::from_le_bytes([b]))
            } else {
                i128::from(b)
            }
        }
        2 => {
            let arr = <[u8; 2]>::try_from(slice).ok()?;
            if signed {
                i128::from(i16::from_le_bytes(arr))
            } else {
                i128::from(u16::from_le_bytes(arr))
            }
        }
        4 => {
            let arr = <[u8; 4]>::try_from(slice).ok()?;
            if signed {
                i128::from(i32::from_le_bytes(arr))
            } else {
                i128::from(u32::from_le_bytes(arr))
            }
        }
        _ => {
            let arr = <[u8; 8]>::try_from(slice).ok()?;
            i128::from(u64::from_le_bytes(arr))
        }
    };
    *offset += width;
    Some(val)
}

fn moffs_addr_bytes(bitness: u32) -> u8 {
    match bitness {
        16 => 2,
        32 => 4,
        _ => 8,
    }
}

fn form_matches_operands(form: &InstructionForm, operands: &[Operand]) -> bool {
    let has_reg = form.reg_ext == 0xff;
    let has_imm = form.imm_bytes > 0;
    let expected = match form.encoding {
        ENCODING_FIXED => 0,
        ENCODING_LEGACY_MODRM => usize::from(has_reg) + 1 + usize::from(has_imm),
        ENCODING_VEX => usize::from(has_reg) + 2 + usize::from(has_imm),
        ENCODING_EVEX => usize::from(has_reg) + 3 + usize::from(has_imm),
        ENCODING_MOFFS => 2,
        ENCODING_REL => 1,
        ENCODING_REG_OP => {
            if form.reg_ext == 1 {
                2
            } else {
                1 + usize::from(has_imm)
            }
        }
        _ => usize::from(form.reg_ext != 0xff) + 1,
    };
    if operands.len() != expected {
        return false;
    }
    match form.encoding {
        ENCODING_FIXED | ENCODING_REL => true,
        ENCODING_MOFFS => {
            let is_load = matches!(form.reg_ext, 0 | 1);
            if is_load {
                matches!(operands, [Operand::Register(_), Operand::Memory(_)])
            } else {
                matches!(operands, [Operand::Memory(_), Operand::Register(_)])
            }
        }
        ENCODING_REG_OP => {
            matches!(operands.first(), Some(Operand::Register(_)))
                && (form.reg_ext != 1 || matches!(operands.get(1), Some(Operand::Register(_))))
                && (!has_imm
                    || matches!(
                        operands.get(1),
                        Some(Operand::Immediate(_) | Operand::Expression(_))
                    ))
        }
        ENCODING_IMM => {
            if form.reg_ext == 0xff {
                matches!(
                    operands.first(),
                    Some(Operand::Immediate(_) | Operand::Expression(_))
                )
            } else {
                matches!(
                    operands,
                    [
                        Operand::Register(_),
                        Operand::Immediate(_) | Operand::Expression(_)
                    ]
                )
            }
        }
        _ => {
            let rm_idx = match form.encoding {
                ENCODING_LEGACY_MODRM => usize::from(has_reg),
                _ => usize::from(has_reg) + 1,
            };
            !matches!(
                (form.mod_c, operands.get(rm_idx)),
                (1, Some(Operand::Memory(_))) | (2, Some(Operand::Register(_)))
            )
        }
    }
}

fn lookup_form_for_encode(
    bitness: u32,
    opcode_id: u32,
    mnemonic: &str,
    operands: &[Operand],
) -> Option<&'static InstructionForm> {
    let mode_bit = bitness_mode_bit(bitness);
    if opcode_id >= 100 {
        let idx = usize::try_from(opcode_id - 100).ok()?;
        let form = FORMS.get(idx)?;
        if (form.modes & mode_bit) != 0 && (mnemonic.is_empty() || form.mnemonic == mnemonic) {
            return Some(form);
        }
        return None;
    }
    FORMS
        .iter()
        .find(|form| {
            form.mnemonic == mnemonic
                && (form.modes & mode_bit) != 0
                && form_matches_operands(form, operands)
        })
        .or_else(|| {
            FORMS
                .iter()
                .find(|form| form.mnemonic == mnemonic && (form.modes & mode_bit) != 0)
        })
}

fn register_matches_form_width(
    module: &AsmModule,
    bitness: u32,
    form: &InstructionForm,
    operands: &[Operand],
) -> bool {
    let reg_op = match form.encoding {
        ENCODING_MOFFS => {
            if matches!(form.reg_ext, 0 | 1) {
                operands.first()
            } else {
                operands.get(1)
            }
        }
        ENCODING_REG_OP | ENCODING_IMM => {
            if form.reg_ext == 0xff {
                None
            } else {
                operands.first()
            }
        }
        _ => None,
    };
    match reg_op {
        Some(Operand::Register(register)) => module
            .resolve(register.name)
            .ok()
            .and_then(crate::register_info)
            .is_none_or(|info| info.width == gpr_width_for_form(bitness, form)),
        _ => true,
    }
}

/// Encodes an instruction backed by [`FORMS`].
pub(crate) fn encode_table_form(
    module: &AsmModule,
    bitness: u32,
    opcode_id: u32,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<Vec<u8>>> {
    let mode_bit = bitness_mode_bit(bitness);
    if opcode_id == 0 {
        let mut best: Option<Vec<u8>> = None;
        let mut first_err: Option<Error> = None;
        for form in FORMS {
            if form.mnemonic != mnemonic || (form.modes & mode_bit) == 0 {
                continue;
            }
            if !form_matches_operands(form, operands)
                || !register_matches_form_width(module, bitness, form, operands)
            {
                continue;
            }
            match encode_specific_form(module, form, bitness, operands) {
                Ok(bytes) => {
                    if best.as_ref().is_none_or(|prev| bytes.len() < prev.len()) {
                        best = Some(bytes);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(bytes) = best {
            return Ok(Some(bytes));
        }
        if let Some(err) = first_err {
            return Err(err);
        }
    }
    let Some(form) = lookup_form_for_encode(bitness, opcode_id, mnemonic, operands) else {
        return Ok(None);
    };
    Ok(Some(encode_specific_form(module, form, bitness, operands)?))
}

fn encode_specific_form(
    module: &AsmModule,
    form: &InstructionForm,
    bitness: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    match form.encoding {
        ENCODING_FIXED => encode_fixed(form, operands),
        ENCODING_LEGACY_MODRM => encode_legacy_modrm(module, form, bitness, operands),
        ENCODING_VEX => encode_vex(module, form, bitness, operands),
        ENCODING_EVEX => encode_evex(module, form, bitness, operands),
        ENCODING_MOFFS => encode_moffs(module, form, bitness, operands),
        ENCODING_REL => encode_rel(form, operands),
        ENCODING_REG_OP => encode_reg_op(module, form, bitness, operands),
        _ => encode_imm(module, form, operands),
    }
}

fn encode_fixed(form: &InstructionForm, operands: &[Operand]) -> Result<Vec<u8>> {
    if !operands.is_empty() {
        return Err(Error::Unsupported("x86 fixed instruction operand count"));
    }
    if form.vec_len == 1 {
        return Ok(alloc::vec![0xc5, 0xf8, form.opcode]);
    }
    if form.vec_len == 2 {
        return Ok(alloc::vec![0xc5, 0xfc, form.opcode]);
    }
    let mut bytes = Vec::with_capacity(6);
    if let Some(p) = prefix_byte(form.prefix) {
        bytes.push(p);
    }
    if form.rex_w != 0 {
        bytes.push(0x48);
    }
    push_map_escape(&mut bytes, form.map);
    bytes.push(form.opcode);
    if form.mod_c == 1 {
        bytes.push(form.reg_ext);
    }
    Ok(bytes)
}

fn extract_moffs_offset(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Memory(memory) => {
            if memory.base.is_some() || memory.index.is_some() || memory.scale != 1 {
                return Err(Error::Unsupported("x86 moffs memory must be offset-only"));
            }
            let Some(expr) = &memory.displacement else {
                return Ok(0);
            };
            integer(expr)
        }
        Operand::Immediate(expr) | Operand::Expression(expr) => integer(expr),
        _ => Err(Error::Unsupported("x86 moffs operand")),
    }
}

fn encode_moffs(
    module: &AsmModule,
    form: &InstructionForm,
    bitness: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let [first, second] = operands else {
        return Err(Error::Unsupported("x86 moffs operand count"));
    };
    let is_load = matches!(form.reg_ext, 0 | 1);
    let (reg_op, moffs_op) = if is_load {
        (first, second)
    } else {
        (second, first)
    };
    let reg_idx = table_register_index(module, reg_op, 15)?;
    if reg_idx != 0 {
        return Err(Error::Unsupported(
            "x86 moffs requires accumulator register",
        ));
    }
    let moffs = extract_moffs_offset(moffs_op)?;
    let addr_bytes = moffs_addr_bytes(bitness);
    let mut bytes = Vec::with_capacity(11);
    if let Some(p) = prefix_byte(form.prefix) {
        bytes.push(p);
    }
    if form.rex_w != 0 {
        bytes.push(0x48);
    }
    bytes.push(form.opcode);
    push_imm_value(&mut bytes, moffs, addr_bytes, false)?;
    Ok(bytes)
}

fn encode_rel(form: &InstructionForm, operands: &[Operand]) -> Result<Vec<u8>> {
    let [target] = operands else {
        return Err(Error::Unsupported("x86 rel branch operand count"));
    };
    let mut bytes = Vec::with_capacity(6);
    push_map_escape(&mut bytes, form.map);
    bytes.push(form.opcode);
    push_imm_operand(&mut bytes, target, form.imm_bytes, true)?;
    Ok(bytes)
}

fn encode_reg_op(
    module: &AsmModule,
    form: &InstructionForm,
    bitness: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let max_reg = if bitness == 64 { 15 } else { 7 };
    let (reg_idx, imm_op) = if form.reg_ext == 1 {
        let [acc, other] = operands else {
            return Err(Error::Unsupported("x86 xchg accumulator operand count"));
        };
        if table_register_index(module, acc, max_reg)? != 0 {
            return Err(Error::Unsupported(
                "x86 xchg short form requires accumulator",
            ));
        }
        let idx = table_register_index(module, other, max_reg)?;
        if idx == 0 {
            return Err(Error::Unsupported(
                "x86 xchg short form requires non-zero reg",
            ));
        }
        (idx, None)
    } else if form.imm_bytes > 0 {
        let [reg, imm] = operands else {
            return Err(Error::Unsupported("x86 reg-imm operand count"));
        };
        (table_register_index(module, reg, max_reg)?, Some(imm))
    } else {
        let [reg] = operands else {
            return Err(Error::Unsupported("x86 +rd operand count"));
        };
        (table_register_index(module, reg, max_reg)?, None)
    };

    let mut bytes = Vec::with_capacity(12);
    if let Some(p) = prefix_byte(form.prefix) {
        bytes.push(p);
    }
    let rex_b = (reg_idx & 8) != 0;
    let rex = 0x40 | (u8::from(form.rex_w != 0) << 3) | u8::from(rex_b);
    if rex != 0x40 {
        bytes.push(rex);
    }
    push_map_escape(&mut bytes, form.map);
    bytes.push(form.opcode | (reg_idx & 7));
    if let Some(imm) = imm_op {
        push_imm_operand(&mut bytes, imm, form.imm_bytes, false)?;
    }
    Ok(bytes)
}

fn encode_imm(module: &AsmModule, form: &InstructionForm, operands: &[Operand]) -> Result<Vec<u8>> {
    let imm_op = if form.reg_ext == 0xff {
        let [imm] = operands else {
            return Err(Error::Unsupported(
                "x86 immediate instruction operand count",
            ));
        };
        imm
    } else {
        let [acc, imm] = operands else {
            return Err(Error::Unsupported(
                "x86 accumulator immediate operand count",
            ));
        };
        if table_register_index(module, acc, 15)? != 0 {
            return Err(Error::Unsupported(
                "x86 accumulator immediate requires accumulator register",
            ));
        }
        imm
    };
    let mut bytes = Vec::with_capacity(8);
    if let Some(p) = prefix_byte(form.prefix) {
        bytes.push(p);
    }
    if form.rex_w != 0 {
        bytes.push(0x48);
    }
    push_map_escape(&mut bytes, form.map);
    bytes.push(form.opcode);
    push_imm_operand(&mut bytes, imm_op, form.imm_bytes, false)?;
    Ok(bytes)
}

fn encode_rm_fields(
    module: &AsmModule,
    bitness: u32,
    rm_op: &Operand,
    mod_c: u8,
    max_reg: u8,
) -> Result<(u8, u8, bool, bool, bool, Vec<u8>)> {
    match rm_op {
        Operand::Register(_) => {
            if mod_c == 2 {
                return Err(Error::Unsupported("x86 form requires memory operand"));
            }
            let idx = table_register_index(module, rm_op, max_reg)?;
            Ok((
                0b11,
                idx & 7,
                (idx & 8) != 0,
                (idx & 16) != 0,
                false,
                Vec::new(),
            ))
        }
        Operand::Memory(memory) => {
            if mod_c == 1 {
                return Err(Error::Unsupported("x86 memory operand mode"));
            }
            let enc = encode_memory_operand_for_bitness(module, memory, bitness)?;
            Ok((
                enc.mode,
                enc.rm,
                enc.base_ext,
                enc.index_ext,
                enc.index_ext,
                enc.extra,
            ))
        }
        _ => Err(Error::Unsupported("x86 r/m operand")),
    }
}

fn encode_legacy_modrm(
    module: &AsmModule,
    form: &InstructionForm,
    bitness: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let has_reg = form.reg_ext == 0xff;
    let has_imm = form.imm_bytes > 0;
    let expected = usize::from(has_reg) + 1 + usize::from(has_imm);
    if operands.len() != expected {
        return Err(Error::Unsupported("x86 ModRM operand count"));
    }
    let max_reg = if bitness == 64 { 15 } else { 7 };
    let mut cursor = 0usize;
    let (reg_low3, reg_ext_bit) = if has_reg {
        let op = operands
            .get(cursor)
            .ok_or(Error::Malformed("x86 operand"))?;
        cursor += 1;
        let idx = table_register_index(module, op, max_reg)?;
        (idx & 7, (idx & 8) != 0)
    } else {
        (form.reg_ext & 7, false)
    };
    let rm_op = operands
        .get(cursor)
        .ok_or(Error::Malformed("x86 operand"))?;
    cursor += 1;
    let (mode, rm_low3, rm_b, _rm_x4, rm_x, extra) =
        encode_rm_fields(module, bitness, rm_op, form.mod_c, max_reg)?;
    let rex_byte = 0x40
        | (u8::from(form.rex_w != 0) << 3)
        | (u8::from(reg_ext_bit) << 2)
        | (u8::from(rm_x) << 1)
        | u8::from(rm_b);
    let mut bytes = Vec::with_capacity(14);
    if let Some(p) = prefix_byte(form.prefix) {
        bytes.push(p);
    }
    if rex_byte != 0x40 {
        bytes.push(rex_byte);
    }
    push_map_escape(&mut bytes, form.map);
    bytes.push(form.opcode);
    bytes.push(modrm_byte(mode, reg_low3, rm_low3));
    bytes.extend_from_slice(&extra);
    if has_imm {
        let imm_op = operands
            .get(cursor)
            .ok_or(Error::Malformed("x86 imm operand"))?;
        push_imm_operand(&mut bytes, imm_op, form.imm_bytes, false)?;
    }
    Ok(bytes)
}

fn encode_vex(
    module: &AsmModule,
    form: &InstructionForm,
    bitness: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let has_reg = form.reg_ext == 0xff;
    let has_imm = form.imm_bytes == 1;
    let expected = usize::from(has_reg) + 2 + usize::from(has_imm);
    if operands.len() != expected {
        return Err(Error::Unsupported("x86 VEX operand count"));
    }
    let max_reg = if bitness == 64 { 15 } else { 7 };
    let mut cursor = 0usize;
    let (reg_low3, reg_r) = if has_reg {
        let op = operands
            .get(cursor)
            .ok_or(Error::Malformed("x86 VEX reg"))?;
        cursor += 1;
        let idx = table_register_index(module, op, max_reg)?;
        (idx & 7, (idx & 8) != 0)
    } else {
        (form.reg_ext & 7, false)
    };
    let vvvv_op = operands
        .get(cursor)
        .ok_or(Error::Malformed("x86 VEX vvvv"))?;
    cursor += 1;
    let vvvv = table_register_index(module, vvvv_op, max_reg)?;
    let rm_op = operands.get(cursor).ok_or(Error::Malformed("x86 VEX rm"))?;
    cursor += 1;
    let (mode, rm_low3, rm_b, _rm_x4, rm_x, extra) =
        encode_rm_fields(module, bitness, rm_op, form.mod_c, max_reg)?;
    let inv_v = (!vvvv) & 0x0f;
    let l_bit = u8::from(form.vec_len != 0) << 2;
    let pp = form.prefix & 0x03;
    let mut bytes = Vec::with_capacity(14);
    if form.map == 1 && form.rex_w == 0 && !rm_x && !rm_b {
        bytes.push(0xc5);
        bytes.push((u8::from(!reg_r) << 7) | (inv_v << 3) | l_bit | pp);
    } else {
        bytes.push(0xc4);
        bytes.push(
            (u8::from(!reg_r) << 7)
                | (u8::from(!rm_x) << 6)
                | (u8::from(!rm_b) << 5)
                | (form.map & 0x1f),
        );
        bytes.push((u8::from(form.rex_w != 0) << 7) | (inv_v << 3) | l_bit | pp);
    }
    bytes.push(form.opcode);
    bytes.push(modrm_byte(mode, reg_low3, rm_low3));
    bytes.extend_from_slice(&extra);
    if has_imm {
        let imm_op = operands
            .get(cursor)
            .ok_or(Error::Malformed("x86 VEX imm8"))?;
        bytes.push(u8_operand(module, imm_op, "x86 VEX imm8")?);
    }
    Ok(bytes)
}

fn encode_evex(
    module: &AsmModule,
    form: &InstructionForm,
    bitness: u32,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    let has_reg = form.reg_ext == 0xff;
    let has_imm = form.imm_bytes == 1;
    let expected = usize::from(has_reg) + 3 + usize::from(has_imm);
    if operands.len() != expected {
        return Err(Error::Unsupported("x86 EVEX operand count"));
    }
    let mut cursor = 0usize;
    let (reg_low3, reg_r, reg_rp) = if has_reg {
        let op = operands
            .get(cursor)
            .ok_or(Error::Malformed("x86 EVEX reg"))?;
        cursor += 1;
        let idx = table_register_index(module, op, 31)?;
        (idx & 7, (idx & 8) != 0, (idx & 16) != 0)
    } else {
        (form.reg_ext & 7, false, false)
    };
    let vvvv_op = operands
        .get(cursor)
        .ok_or(Error::Malformed("x86 EVEX vvvv"))?;
    cursor += 1;
    let vvvv = table_register_index(module, vvvv_op, 31)?;
    let rm_op = operands
        .get(cursor)
        .ok_or(Error::Malformed("x86 EVEX rm"))?;
    cursor += 1;
    let (mode, rm_low3, rm_b, rm_x_bit, _rm_mem_x, extra) =
        encode_rm_fields(module, bitness, rm_op, form.mod_c, 31)?;
    let meta_op = operands
        .get(cursor)
        .ok_or(Error::Malformed("x86 EVEX meta"))?;
    cursor += 1;
    let meta = u8_operand(module, meta_op, "x86 EVEX metadata")?;
    if meta > 0x1f {
        return Err(Error::ValueOutOfRange("x86 EVEX metadata"));
    }
    let z = (meta >> 4) & 1;
    let b = (meta >> 3) & 1;
    let aaa = meta & 7;
    let inv_v = (!vvvv) & 0x0f;
    let inv_vp = u8::from((vvvv & 16) == 0);
    let p0 = (u8::from(!reg_r) << 7)
        | (u8::from(!rm_x_bit) << 6)
        | (u8::from(!rm_b) << 5)
        | (u8::from(!reg_rp) << 4)
        | (form.map & 0x07);
    let p1 = (u8::from(form.rex_w != 0) << 7) | (inv_v << 3) | 0x04 | (form.prefix & 0x03);
    let p2 = (z << 7) | ((form.vec_len & 0x03) << 5) | (b << 4) | (inv_vp << 3) | aaa;
    let mut bytes = Vec::with_capacity(15);
    bytes.extend_from_slice(&[
        0x62,
        p0,
        p1,
        p2,
        form.opcode,
        modrm_byte(mode, reg_low3, rm_low3),
    ]);
    bytes.extend_from_slice(&extra);
    if has_imm {
        let imm_op = operands
            .get(cursor)
            .ok_or(Error::Malformed("x86 EVEX imm8"))?;
        bytes.push(u8_operand(module, imm_op, "x86 EVEX imm8")?);
    }
    Ok(bytes)
}

#[derive(Clone, Copy)]
struct FormQuery {
    bitness: u32,
    encoding: u8,
    map: u8,
    prefix: u8,
    opcode: u8,
    reg_field: u8,
    mod_bits: u8,
    rex_w: u8,
    vec_len: u8,
    fixed_b2: Option<u8>,
}

fn find_matching_form(query: FormQuery) -> Option<&'static InstructionForm> {
    let mode_bit = bitness_mode_bit(query.bitness);
    FORMS.iter().find(|form| {
        if form.encoding != query.encoding
            || form.map != query.map
            || form.prefix != query.prefix
            || form.opcode != query.opcode
            || form.rex_w != query.rex_w
            || form.vec_len != query.vec_len
            || (form.modes & mode_bit) == 0
        {
            return false;
        }
        match form.encoding {
            ENCODING_FIXED => form.mod_c == 0 || query.fixed_b2 == Some(form.reg_ext),
            ENCODING_MOFFS | ENCODING_REL | ENCODING_REG_OP | ENCODING_IMM => true,
            _ => {
                (form.reg_ext == 0xff || form.reg_ext == query.reg_field)
                    && match form.mod_c {
                        1 => query.mod_bits == 0b11,
                        2 => query.mod_bits != 0b11,
                        _ => true,
                    }
            }
        }
    })
}

/// Decodes an instruction backed by [`FORMS`].
pub(crate) fn decode_table_form(
    module: &mut AsmModule,
    bitness: u32,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(&first) = bytes.first() else {
        return Ok(None);
    };
    if first == 0x62 && bitness == 64 {
        return decode_evex(module, bitness, bytes);
    }
    if matches!(first, 0xc4 | 0xc5)
        && let Some(decoded) = decode_vex(module, bitness, first, bytes)?
    {
        return Ok(Some(decoded));
    }
    decode_legacy(module, bitness, bytes)
}

fn decode_evex(
    module: &mut AsmModule,
    bitness: u32,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let [_, p0, p1, p2, op, modrm, ..] = *bytes else {
        return Ok(None);
    };
    if (p0 & 0x08) != 0 || (p1 & 0x04) == 0 {
        return Ok(None);
    }
    let map = p0 & 0x07;
    let pp = p1 & 0x03;
    let w = (p1 >> 7) & 1;
    let vl = (p2 >> 5) & 0x03;
    let mode = modrm >> 6;
    let reg_low3 = (modrm >> 3) & 7;
    let rm_low3 = modrm & 7;
    let Some(form) = find_matching_form(FormQuery {
        bitness,
        encoding: ENCODING_EVEX,
        map,
        prefix: pp,
        opcode: op,
        reg_field: reg_low3,
        mod_bits: mode,
        rex_w: w,
        vec_len: vl,
        fixed_b2: None,
    }) else {
        return Ok(None);
    };
    let r_bit = (p0 & 0x80) == 0;
    let x_bit = (p0 & 0x40) == 0;
    let b_bit = (p0 & 0x20) == 0;
    let rprime_bit = (p0 & 0x10) == 0;
    let reg_idx = reg_low3 | (u8::from(r_bit) << 3) | (u8::from(rprime_bit) << 4);
    let vvvv = ((!p1 >> 3) & 0x0f) | (u8::from((p2 & 0x08) == 0) << 4);
    let mut offset = 6usize;
    let rm_operand = if mode == 0b11 {
        let rm_idx = rm_low3 | (u8::from(b_bit) << 3) | (u8::from(x_bit) << 4);
        Operand::Register(make_table_register(module, rm_idx, true, vl)?)
    } else {
        let Some(mem) = decode_mem_operand(
            module,
            bytes,
            &mut offset,
            bitness,
            mode,
            rm_low3,
            b_bit,
            x_bit,
        )?
        else {
            return Ok(None);
        };
        Operand::Memory(mem)
    };
    let mut operands = Vec::with_capacity(5);
    if form.reg_ext == 0xff {
        let reg_op = make_table_register(module, reg_idx, true, vl)?;
        operands.push(Operand::Register(reg_op));
    }
    let vvvv_op = make_table_register(module, vvvv, true, vl)?;
    operands.push(Operand::Register(vvvv_op));
    operands.push(rm_operand);
    let meta = (((p2 >> 7) & 1) << 4) | (((p2 >> 4) & 1) << 3) | (p2 & 7);
    operands.push(Operand::Immediate(Expr::Integer(i128::from(meta))));
    if form.imm_bytes == 1 {
        let Some(&imm) = bytes.get(offset) else {
            return Ok(None);
        };
        offset += 1;
        operands.push(Operand::Immediate(Expr::Integer(i128::from(imm))));
    }
    let raw = bytes
        .get(..offset)
        .ok_or(Error::Malformed("x86 EVEX slice"))?;
    Ok(Some((finish_decoded(module, form, operands, raw)?, offset)))
}

#[expect(
    clippy::too_many_arguments,
    reason = "matches decoded VEX header fields directly"
)]
fn decode_vex_fixed(
    module: &mut AsmModule,
    bitness: u32,
    bytes: &[u8],
    op_off: usize,
    op: u8,
    map: u8,
    pp: u8,
    w: u8,
    vl: u8,
    r_bit: bool,
    x_bit: bool,
    b_bit: bool,
    vvvv: u8,
) -> Result<Option<(Instruction, usize)>> {
    if op == 0x77 && map == 1 && pp == 0 && w == 0 && !r_bit && !x_bit && !b_bit && vvvv == 0 {
        let form = find_matching_form(FormQuery {
            bitness,
            encoding: ENCODING_FIXED,
            map: 1,
            prefix: 0,
            opcode: op,
            reg_field: 0,
            mod_bits: 0,
            rex_w: 0,
            vec_len: vl + 1,
            fixed_b2: None,
        })
        .ok_or(Error::Malformed("x86 VEX fixed form"))?;
        let len = op_off + 1;
        let raw = bytes.get(..len).ok_or(Error::Malformed("x86 VEX slice"))?;
        return Ok(Some((finish_decoded(module, form, Vec::new(), raw)?, len)));
    }
    Ok(None)
}

struct VexHeader {
    r_bit: bool,
    x_bit: bool,
    b_bit: bool,
    map: u8,
    w: u8,
    vvvv: u8,
    vl: u8,
    pp: u8,
    op_off: usize,
}

fn parse_vex_header(bitness: u32, lead: u8, bytes: &[u8]) -> Option<VexHeader> {
    if lead == 0xc5 {
        let &p1 = bytes.get(1)?;
        if bitness != 64 && (p1 & 0x80) == 0 {
            return None;
        }
        Some(VexHeader {
            r_bit: (p1 & 0x80) == 0,
            x_bit: false,
            b_bit: false,
            map: 1,
            w: 0,
            vvvv: (!p1 >> 3) & 0x0f,
            vl: (p1 >> 2) & 1,
            pp: p1 & 0x03,
            op_off: 2,
        })
    } else {
        let (&p1, &p2) = (bytes.get(1)?, bytes.get(2)?);
        if bitness != 64 && (p1 & 0xc0) != 0xc0 {
            return None;
        }
        Some(VexHeader {
            r_bit: (p1 & 0x80) == 0,
            x_bit: (p1 & 0x40) == 0,
            b_bit: (p1 & 0x20) == 0,
            map: p1 & 0x1f,
            w: (p2 >> 7) & 1,
            vvvv: (!p2 >> 3) & 0x0f,
            vl: (p2 >> 2) & 1,
            pp: p2 & 0x03,
            op_off: 3,
        })
    }
}

fn decode_vex(
    module: &mut AsmModule,
    bitness: u32,
    lead: u8,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(hdr) = parse_vex_header(bitness, lead, bytes) else {
        return Ok(None);
    };
    let Some(&op) = bytes.get(hdr.op_off) else {
        return Ok(None);
    };
    if let Some(fixed) = decode_vex_fixed(
        module, bitness, bytes, hdr.op_off, op, hdr.map, hdr.pp, hdr.w, hdr.vl, hdr.r_bit,
        hdr.x_bit, hdr.b_bit, hdr.vvvv,
    )? {
        return Ok(Some(fixed));
    }
    let Some(&modrm) = bytes.get(hdr.op_off + 1) else {
        return Ok(None);
    };
    let mode = modrm >> 6;
    let reg_low3 = (modrm >> 3) & 7;
    let rm_low3 = modrm & 7;
    let Some(form) = find_matching_form(FormQuery {
        bitness,
        encoding: ENCODING_VEX,
        map: hdr.map,
        prefix: hdr.pp,
        opcode: op,
        reg_field: reg_low3,
        mod_bits: mode,
        rex_w: hdr.w,
        vec_len: hdr.vl,
        fixed_b2: None,
    }) else {
        return Ok(None);
    };
    let reg_idx = reg_low3 | (u8::from(hdr.r_bit) << 3);
    let mut offset = hdr.op_off + 2;
    let rm_operand = if mode == 0b11 {
        let rm_idx = rm_low3 | (u8::from(hdr.b_bit) << 3);
        Operand::Register(make_table_register(module, rm_idx, true, hdr.vl)?)
    } else {
        let Some(mem) = decode_mem_operand(
            module,
            bytes,
            &mut offset,
            bitness,
            mode,
            rm_low3,
            hdr.b_bit,
            hdr.x_bit,
        )?
        else {
            return Ok(None);
        };
        Operand::Memory(mem)
    };
    let mut operands = Vec::with_capacity(4);
    if form.reg_ext == 0xff {
        let reg_op = make_table_register(module, reg_idx, true, hdr.vl)?;
        operands.push(Operand::Register(reg_op));
    }
    let vvvv_op = make_table_register(module, hdr.vvvv, true, hdr.vl)?;
    operands.push(Operand::Register(vvvv_op));
    operands.push(rm_operand);
    if form.imm_bytes == 1 {
        let Some(&imm) = bytes.get(offset) else {
            return Ok(None);
        };
        offset += 1;
        operands.push(Operand::Immediate(Expr::Integer(i128::from(imm))));
    }
    let raw = bytes
        .get(..offset)
        .ok_or(Error::Malformed("x86 VEX slice"))?;
    Ok(Some((finish_decoded(module, form, operands, raw)?, offset)))
}

struct LegacyHeader {
    prefix: u8,
    rex_w: u8,
    rex_r: bool,
    rex_x: bool,
    rex_b: bool,
    map: u8,
    opcode: u8,
    offset: usize,
}

fn parse_legacy_header(bitness: u32, bytes: &[u8]) -> Option<LegacyHeader> {
    let mut offset = 0usize;
    let prefix = match bytes.first().copied() {
        Some(0x66) => {
            offset = 1;
            1u8
        }
        Some(0xf3) => {
            offset = 1;
            2u8
        }
        Some(0xf2) => {
            offset = 1;
            3u8
        }
        _ => 0u8,
    };
    let rex = if bitness == 64
        && let Some(&b) = bytes.get(offset)
        && (0x40..=0x4f).contains(&b)
    {
        offset += 1;
        Some(b)
    } else {
        None
    };
    let op0 = *bytes.get(offset)?;
    let (map, opcode) = if op0 == 0x0f {
        let op1 = *bytes.get(offset + 1)?;
        if op1 == 0x38 {
            let op2 = *bytes.get(offset + 2)?;
            offset += 3;
            (2u8, op2)
        } else if op1 == 0x3a {
            let op2 = *bytes.get(offset + 2)?;
            offset += 3;
            (3u8, op2)
        } else {
            offset += 2;
            (1u8, op1)
        }
    } else {
        offset += 1;
        (0u8, op0)
    };
    Some(LegacyHeader {
        prefix,
        rex_w: u8::from(rex.is_some_and(|r| (r & 0x08) != 0)),
        rex_r: rex.is_some_and(|r| (r & 0x04) != 0),
        rex_x: rex.is_some_and(|r| (r & 0x02) != 0),
        rex_b: rex.is_some_and(|r| (r & 0x01) != 0),
        map,
        opcode,
        offset,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "sequential dispatch over fixed, moffs, rel, +rd, and imm non-ModRM x86 forms"
)]
fn decode_legacy_no_modrm(
    module: &mut AsmModule,
    bitness: u32,
    bytes: &[u8],
    hdr: &LegacyHeader,
) -> Result<Option<(Instruction, usize)>> {
    let mut offset = hdr.offset;
    let no_rxb = !hdr.rex_r && !hdr.rex_x && !hdr.rex_b;

    // 1. Legacy fixed 0-operand form
    if no_rxb
        && let Some(form) = find_matching_form(FormQuery {
            bitness,
            encoding: ENCODING_FIXED,
            map: hdr.map,
            prefix: hdr.prefix,
            opcode: hdr.opcode,
            reg_field: 0,
            mod_bits: 0,
            rex_w: hdr.rex_w,
            vec_len: 0,
            fixed_b2: bytes.get(offset).copied(),
        })
    {
        if form.mod_c == 1 {
            offset += 1;
        }
        let raw = bytes
            .get(..offset)
            .ok_or(Error::Malformed("x86 fixed slice"))?;
        return Ok(Some((
            finish_decoded(module, form, Vec::new(), raw)?,
            offset,
        )));
    }

    // 2. Accumulator memory-offset mov forms (0xa0..=0xa3)
    if no_rxb
        && let Some(form) = find_matching_form(FormQuery {
            bitness,
            encoding: ENCODING_MOFFS,
            map: hdr.map,
            prefix: hdr.prefix,
            opcode: hdr.opcode,
            reg_field: 0,
            mod_bits: 0,
            rex_w: hdr.rex_w,
            vec_len: 0,
            fixed_b2: None,
        })
    {
        let Some(moffs) = read_imm_bytes(bytes, &mut offset, moffs_addr_bytes(bitness), false)
        else {
            return Ok(None);
        };
        let width = gpr_width_for_form(bitness, form);
        let reg = Operand::Register(register_operand(module, 0, width)?);
        let mut mem = MemoryOperand::new();
        mem.displacement = Some(Expr::Integer(moffs));
        let mem = Operand::Memory(mem);
        let operands = if matches!(form.reg_ext, 0 | 1) {
            alloc::vec![reg, mem]
        } else {
            alloc::vec![mem, reg]
        };
        let raw = bytes
            .get(..offset)
            .ok_or(Error::Malformed("x86 moffs slice"))?;
        return Ok(Some((finish_decoded(module, form, operands, raw)?, offset)));
    }

    // 3. PC-relative branches and calls (rel8/rel16/rel32)
    if no_rxb
        && let Some(form) = find_matching_form(FormQuery {
            bitness,
            encoding: ENCODING_REL,
            map: hdr.map,
            prefix: hdr.prefix,
            opcode: hdr.opcode,
            reg_field: 0,
            mod_bits: 0,
            rex_w: hdr.rex_w,
            vec_len: 0,
            fixed_b2: None,
        })
    {
        let Some(rel) = read_imm_bytes(bytes, &mut offset, form.imm_bytes, true) else {
            return Ok(None);
        };
        let operands = alloc::vec![Operand::Immediate(Expr::Integer(rel))];
        let raw = bytes
            .get(..offset)
            .ok_or(Error::Malformed("x86 rel slice"))?;
        return Ok(Some((finish_decoded(module, form, operands, raw)?, offset)));
    }

    // 4. Opcode-embedded +rd/+rb/+rw forms
    if !hdr.rex_r
        && !hdr.rex_x
        && let Some(form) = find_matching_form(FormQuery {
            bitness,
            encoding: ENCODING_REG_OP,
            map: hdr.map,
            prefix: hdr.prefix,
            opcode: hdr.opcode & 0xf8,
            reg_field: 0,
            mod_bits: 0,
            rex_w: hdr.rex_w,
            vec_len: 0,
            fixed_b2: None,
        })
    {
        let reg_idx = (hdr.opcode & 7) | (u8::from(hdr.rex_b) << 3);
        if form.reg_ext == 1 && reg_idx == 0 {
            return Ok(None);
        }
        let width = gpr_width_for_form(bitness, form);
        let reg_op = Operand::Register(register_operand(module, reg_idx, width)?);
        let mut operands = Vec::with_capacity(2);
        if form.reg_ext == 1 {
            operands.push(Operand::Register(register_operand(module, 0, width)?));
            operands.push(reg_op);
        } else {
            operands.push(reg_op);
            if form.imm_bytes > 0 {
                let Some(imm) = read_imm_bytes(bytes, &mut offset, form.imm_bytes, false) else {
                    return Ok(None);
                };
                operands.push(Operand::Immediate(Expr::Integer(imm)));
            }
        }
        let raw = bytes
            .get(..offset)
            .ok_or(Error::Malformed("x86 reg-op slice"))?;
        return Ok(Some((finish_decoded(module, form, operands, raw)?, offset)));
    }

    // 5. Fixed-opcode immediate and accumulator-immediate forms
    if no_rxb
        && let Some(form) = find_matching_form(FormQuery {
            bitness,
            encoding: ENCODING_IMM,
            map: hdr.map,
            prefix: hdr.prefix,
            opcode: hdr.opcode,
            reg_field: 0,
            mod_bits: 0,
            rex_w: hdr.rex_w,
            vec_len: 0,
            fixed_b2: None,
        })
    {
        let Some(imm) = read_imm_bytes(bytes, &mut offset, form.imm_bytes, false) else {
            return Ok(None);
        };
        let mut operands = Vec::with_capacity(2);
        if form.reg_ext != 0xff {
            let width = gpr_width_for_form(bitness, form);
            operands.push(Operand::Register(register_operand(module, 0, width)?));
        }
        operands.push(Operand::Immediate(Expr::Integer(imm)));
        let raw = bytes
            .get(..offset)
            .ok_or(Error::Malformed("x86 imm slice"))?;
        return Ok(Some((finish_decoded(module, form, operands, raw)?, offset)));
    }

    Ok(None)
}

fn decode_legacy(
    module: &mut AsmModule,
    bitness: u32,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(hdr) = parse_legacy_header(bitness, bytes) else {
        return Ok(None);
    };
    if let Some(decoded) = decode_legacy_no_modrm(module, bitness, bytes, &hdr)? {
        return Ok(Some(decoded));
    }

    let mut offset = hdr.offset;
    let Some(&modrm) = bytes.get(offset) else {
        return Ok(None);
    };
    let mode = modrm >> 6;
    let reg_low3 = (modrm >> 3) & 7;
    let rm_low3 = modrm & 7;
    let Some(form) = find_matching_form(FormQuery {
        bitness,
        encoding: ENCODING_LEGACY_MODRM,
        map: hdr.map,
        prefix: hdr.prefix,
        opcode: hdr.opcode,
        reg_field: reg_low3,
        mod_bits: mode,
        rex_w: hdr.rex_w,
        vec_len: 0,
        fixed_b2: None,
    }) else {
        return Ok(None);
    };
    if form.reg_ext != 0xff && hdr.rex_r {
        return Ok(None);
    }
    offset += 1;
    let rm_operand = if mode == 0b11 {
        if hdr.rex_x {
            return Ok(None);
        }
        let rm_idx = rm_low3 | (u8::from(hdr.rex_b) << 3);
        Operand::Register(make_table_register(module, rm_idx, false, 0)?)
    } else {
        let Some(mem) = decode_mem_operand(
            module,
            bytes,
            &mut offset,
            bitness,
            mode,
            rm_low3,
            hdr.rex_b,
            hdr.rex_x,
        )?
        else {
            return Ok(None);
        };
        Operand::Memory(mem)
    };
    let mut operands = Vec::with_capacity(3);
    if form.reg_ext == 0xff {
        let reg_idx = reg_low3 | (u8::from(hdr.rex_r) << 3);
        let reg_op = make_table_register(module, reg_idx, false, 0)?;
        operands.push(Operand::Register(reg_op));
    }
    operands.push(rm_operand);
    if form.imm_bytes > 0 {
        let Some(imm) = read_imm_bytes(bytes, &mut offset, form.imm_bytes, false) else {
            return Ok(None);
        };
        operands.push(Operand::Immediate(Expr::Integer(imm)));
    }
    let raw = bytes
        .get(..offset)
        .ok_or(Error::Malformed("x86 ModRM slice"))?;
    Ok(Some((finish_decoded(module, form, operands, raw)?, offset)))
}

fn finish_decoded(
    module: &mut AsmModule,
    form: &InstructionForm,
    operands: Vec<Operand>,
    raw: &[u8],
) -> Result<Instruction> {
    let mut instruction = Instruction::new(form.opcode_id, module.intern(form.mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw.to_vec(),
        canonical: true,
    });
    Ok(instruction)
}
