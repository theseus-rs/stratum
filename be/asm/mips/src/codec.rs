//! Instruction encoder and decoder for the MIPS32/MIPS64 ISA family.

use crate::table::{DECODE_ORDER, FORMS, FormDef, FormOperandKind, RegClassSpec, SpecialKind};
use alloc::format;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, BinaryOp, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand,
    Register, Result, UnaryOp,
};
use stratum_oir::Endianness;

pub(crate) fn encode_instruction_at(
    module: &AsmModule,
    instruction: &Instruction,
    address: u64,
) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    let endian = selected_endianness(module);

    if instruction.opcode == 0 && is_raw_mnemonic(mnemonic) {
        let word = encode_raw_word(&instruction.operands)?;
        return Ok(word_to_bytes(word, endian));
    }

    let mut recognized = false;
    let mut first_operand_error = None;

    for form in FORMS {
        if !form.mnemonic.eq_ignore_ascii_case(mnemonic) {
            continue;
        }
        if instruction.opcode != 0 && instruction.opcode != form.opcode {
            continue;
        }
        recognized = true;
        match encode_form(module, form, &instruction.operands, address) {
            Ok(word) => return Ok(word_to_bytes(word, endian)),
            Err(
                err @ (Error::Unsupported(_) | Error::ValueOutOfRange(_) | Error::Malformed(_)),
            ) => {
                if first_operand_error.is_none() {
                    first_operand_error = Some(err);
                }
            }
            Err(err) => return Err(err),
        }
    }

    if recognized {
        Err(first_operand_error.unwrap_or(Error::Unsupported("instruction operand form")))
    } else {
        Err(Error::Unsupported("instruction encoding"))
    }
}

pub(crate) fn decode_instruction_at(
    module: &mut AsmModule,
    bytes: &[u8],
    address: u64,
) -> Result<Option<(Instruction, usize)>> {
    let Some(prefix) = bytes.first_chunk::<4>() else {
        return Ok(None);
    };
    let word = bytes_to_word(*prefix, selected_endianness(module));

    for form in DECODE_ORDER.iter().filter_map(|&idx| FORMS.get(idx)) {
        if word & form.mask != form.value & form.mask {
            continue;
        }
        if let Some(instruction) = try_decode_form(module, form, word, *prefix, address)? {
            return Ok(Some((instruction, 4)));
        }
    }

    let mnemonic = module.intern("insn")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(word))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: prefix.to_vec(),
        canonical: false,
    });
    Ok(Some((instruction, 4)))
}

const fn selected_endianness(module: &AsmModule) -> Endianness {
    match module.target().spec {
        Some(spec) => spec.endian,
        None => Endianness::Little,
    }
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    ["insn", "insn32", ".word", ".inst"]
        .iter()
        .any(|candidate| mnemonic.eq_ignore_ascii_case(candidate))
}

fn word_to_bytes(word: u32, endian: Endianness) -> Vec<u8> {
    match endian {
        Endianness::Little => word.to_le_bytes().to_vec(),
        Endianness::Big => word.to_be_bytes().to_vec(),
    }
}

const fn bytes_to_word(bytes: [u8; 4], endian: Endianness) -> u32 {
    match endian {
        Endianness::Little => u32::from_le_bytes(bytes),
        Endianness::Big => u32::from_be_bytes(bytes),
    }
}

fn encode_raw_word(operands: &[Operand]) -> Result<u32> {
    let [operand] = operands else {
        return Err(Error::Malformed("raw insn requires one 32-bit operand"));
    };
    let value = match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_absolute(expr)?,
        _ => return Err(Error::Malformed("raw insn requires an immediate operand")),
    };
    if value >= 0 {
        u32::try_from(value).map_err(|_| Error::ValueOutOfRange("raw insn word"))
    } else {
        i32::try_from(value)
            .map(i32::cast_unsigned)
            .map_err(|_| Error::ValueOutOfRange("raw insn word"))
    }
}

fn is_div_zero_prefix_form(mnemonic: &str) -> bool {
    ["div", "divu", "ddiv", "ddivu"]
        .iter()
        .any(|candidate| mnemonic.eq_ignore_ascii_case(candidate))
}

fn encode_form(
    module: &AsmModule,
    form: &FormDef,
    operands: &[Operand],
    address: u64,
) -> Result<u32> {
    if is_div_zero_prefix_form(form.mnemonic)
        && let Some((first, rest)) = operands.split_first()
        && rest.len() == 2
    {
        let Operand::Register(first_reg) = first else {
            return Err(Error::Unsupported("instruction operand form"));
        };
        let num = resolve_register(module, first_reg, RegClassSpec::Gpr)?;
        if num != 0 {
            return Err(Error::Unsupported("div 3-operand destination must be $0"));
        }
        return encode_normalized_operands(module, form, rest, address);
    }

    if form.has_memory_tail
        && let Some((last, prefix_ops)) = operands.split_last()
        && prefix_ops.len() + 2 == form.operands.len()
    {
        let Operand::Memory(mem) = last else {
            return Err(Error::Unsupported("instruction operand form"));
        };
        return encode_memory_tail(module, form, prefix_ops, mem, address);
    }

    encode_normalized_operands(module, form, operands, address)
}

fn encode_memory_tail(
    module: &AsmModule,
    form: &FormDef,
    prefix_ops: &[Operand],
    mem: &MemoryOperand,
    address: u64,
) -> Result<u32> {
    if mem.scale != 1 {
        return Err(Error::Unsupported("MIPS memory operand scale must be 1"));
    }
    let Some(base) = &mem.base else {
        return Err(Error::Unsupported(
            "MIPS memory operand requires base register",
        ));
    };
    let mut flat = Vec::with_capacity(form.operands.len());
    flat.extend_from_slice(prefix_ops);
    if form.memory_indexed {
        if mem.displacement.is_some() {
            return Err(Error::Unsupported(
                "MIPS indexed FP memory operand does not take displacement",
            ));
        }
        let Some(index) = &mem.index else {
            return Err(Error::Unsupported(
                "MIPS indexed FP memory operand requires index register",
            ));
        };
        flat.push(Operand::Register(*index));
    } else {
        if mem.index.is_some() {
            return Err(Error::Unsupported(
                "MIPS displacement memory operand does not take index register",
            ));
        }
        let disp = match &mem.displacement {
            Some(expr) => expr.clone(),
            None => Expr::Integer(0),
        };
        flat.push(Operand::Immediate(disp));
    }
    flat.push(Operand::Register(*base));
    encode_normalized_operands(module, form, &flat, address)
}

fn encode_normalized_operands(
    module: &AsmModule,
    form: &FormDef,
    operands: &[Operand],
    address: u64,
) -> Result<u32> {
    if operands.len() != form.operands.len() {
        return Err(Error::Unsupported("instruction operand form"));
    }

    let mut word = form.value;
    let mut reg_nums = [0_u8; 4];
    let mut imm_vals = [0_i128; 4];

    for (idx, (((operand, spec), reg_slot), imm_slot)) in operands
        .iter()
        .zip(form.operands)
        .zip(&mut reg_nums)
        .zip(&mut imm_vals)
        .enumerate()
    {
        match *spec {
            FormOperandKind::Reg { class, lsb } => {
                let Operand::Register(reg) = operand else {
                    return Err(Error::Unsupported("instruction operand form"));
                };
                let num = resolve_register(module, reg, class)?;
                *reg_slot = num;
                word |= u32::from(num) << lsb;
            }
            FormOperandKind::Imm {
                lsb,
                width,
                signed: _,
                bias,
                min,
                max,
            } => {
                let val = eval_operand_int(operand)?;
                if val < min || val > max {
                    return Err(Error::ValueOutOfRange("instruction immediate"));
                }
                *imm_slot = val;
                let suppress_direct = matches!(
                    (idx, form.special),
                    (
                        3,
                        SpecialKind::BitfieldIns32
                            | SpecialKind::BitfieldDinsm
                            | SpecialKind::BitfieldDinsu
                    )
                );
                if !suppress_direct {
                    let adjusted = val - bias;
                    let field_bits =
                        u32::try_from(adjusted & i128::from(mask_u32(width))).unwrap_or_default();
                    word |= field_bits << lsb;
                }
            }
            FormOperandKind::Branch16 => {
                let target = eval_operand_int(operand)?;
                let pc_plus_4 = i128::from(address) + 4;
                let disp = target - pc_plus_4;
                if disp % 4 != 0 {
                    return Err(Error::ValueOutOfRange("branch target alignment"));
                }
                let scaled = i16::try_from(disp / 4)
                    .map_err(|_| Error::ValueOutOfRange("signed immediate"))?;
                word |= u32::from(scaled.cast_unsigned());
            }
            FormOperandKind::Jump26 => {
                let target = eval_operand_int(operand)?;
                if target < 0 || target % 4 != 0 {
                    return Err(Error::ValueOutOfRange("jump target"));
                }
                let target_u64 =
                    u64::try_from(target).map_err(|_| Error::ValueOutOfRange("jump target"))?;
                if (target_u64 & !0x0fff_ffff) != (address & !0x0fff_ffff) {
                    return Err(Error::ValueOutOfRange("jump target region"));
                }
                let field_bits = ((target_u64 & 0x0fff_ffff) >> 2) as u32;
                word |= field_bits;
            }
        }
    }

    apply_encode_special(form.special, reg_nums, &imm_vals, &mut word)?;
    Ok(word)
}

fn apply_encode_special(
    special: SpecialKind,
    reg_nums: [u8; 4],
    imm_vals: &[i128; 4],
    word: &mut u32,
) -> Result<()> {
    match special {
        SpecialKind::None => Ok(()),
        SpecialKind::DupRd20_16 => {
            *word |= (u32::from(reg_nums[0]) << 16) | (u32::from(reg_nums[0]) << 11);
            Ok(())
        }
        SpecialKind::BitfieldExt32 => {
            if imm_vals[2] + imm_vals[3] > 32 {
                return Err(Error::ValueOutOfRange("ext pos + size exceeds 32"));
            }
            Ok(())
        }
        SpecialKind::BitfieldDextm => {
            if imm_vals[2] + imm_vals[3] > 64 {
                return Err(Error::ValueOutOfRange("dextm pos + size exceeds 64"));
            }
            Ok(())
        }
        SpecialKind::BitfieldDextu => {
            if imm_vals[2] + imm_vals[3] > 64 {
                return Err(Error::ValueOutOfRange("dextu pos + size exceeds 64"));
            }
            Ok(())
        }
        SpecialKind::BitfieldIns32 => {
            let sum = imm_vals[2] + imm_vals[3];
            if sum > 32 {
                return Err(Error::ValueOutOfRange("ins pos + size exceeds 32"));
            }
            let msb = u32::try_from(sum - 1).unwrap_or_default();
            *word |= (msb & 0x1f) << 11;
            Ok(())
        }
        SpecialKind::BitfieldDinsm => {
            let sum = imm_vals[2] + imm_vals[3];
            if !(33..=64).contains(&sum) {
                return Err(Error::ValueOutOfRange(
                    "dinsm pos + size must be in 33..=64",
                ));
            }
            let msb_m32 = u32::try_from(sum - 33).unwrap_or_default();
            *word |= (msb_m32 & 0x1f) << 11;
            Ok(())
        }
        SpecialKind::BitfieldDinsu => {
            let sum = imm_vals[2] + imm_vals[3];
            if sum > 64 {
                return Err(Error::ValueOutOfRange("dinsu pos + size exceeds 64"));
            }
            let msb_m32 = u32::try_from(sum - 33).unwrap_or_default();
            *word |= (msb_m32 & 0x1f) << 11;
            Ok(())
        }
        SpecialKind::JalrDistinct => {
            if reg_nums[0] == reg_nums[1] {
                return Err(Error::Unsupported("jalr requires rd != rs"));
            }
            Ok(())
        }
        SpecialKind::RsNotRa => {
            if reg_nums[0] == 31 {
                return Err(Error::Unsupported("instruction requires rs != $31"));
            }
            Ok(())
        }
    }
}

fn try_decode_form(
    module: &mut AsmModule,
    form: &FormDef,
    word: u32,
    prefix: [u8; 4],
    address: u64,
) -> Result<Option<Instruction>> {
    if !validate_decode_special(form.special, word) {
        return Ok(None);
    }

    let prefix_len = if form.has_memory_tail {
        form.operands.len().saturating_sub(2)
    } else {
        form.operands.len()
    };
    let mut operands = Vec::with_capacity(form.operands.len());
    let mut pos_val = 0_i128;

    for (idx, spec) in form.operands.iter().take(prefix_len).enumerate() {
        match *spec {
            FormOperandKind::Reg { class, lsb } => {
                let width = match class {
                    RegClassSpec::Fcc => 3_u32,
                    _ => 5_u32,
                };
                let mask = (1_u32 << width) - 1;
                let num = u8::try_from((word >> lsb) & mask).unwrap_or_default();
                let reg = build_register(module, class, num)?;
                operands.push(Operand::Register(reg));
            }
            FormOperandKind::Imm {
                lsb,
                width,
                signed,
                bias,
                min: _,
                max: _,
            } => {
                let value = match (idx, form.special) {
                    (3, SpecialKind::BitfieldIns32) => {
                        i128::from((word >> 11) & 0x1f) - pos_val + 1
                    }
                    (3, SpecialKind::BitfieldDinsm | SpecialKind::BitfieldDinsu) => {
                        i128::from((word >> 11) & 0x1f) + 32 - pos_val + 1
                    }
                    _ => {
                        let raw = (word >> lsb) & mask_u32(width);
                        let extended = if signed {
                            sign_extend(raw, width)
                        } else {
                            i128::from(raw)
                        };
                        extended + bias
                    }
                };
                if idx == 2 {
                    pos_val = value;
                }
                operands.push(Operand::Immediate(Expr::Integer(value)));
            }
            FormOperandKind::Branch16 => {
                let imm16 = sign_extend(word & 0xffff, 16);
                let target = i128::from(address) + 4 + imm16 * 4;
                operands.push(Operand::Immediate(Expr::Integer(target)));
            }
            FormOperandKind::Jump26 => {
                let imm26 = u64::from(word & 0x03ff_ffff);
                let target = (address & !0x0fff_ffff) | (imm26 << 2);
                operands.push(Operand::Immediate(Expr::Integer(i128::from(target))));
            }
        }
    }

    if form.has_memory_tail {
        let base_num = ((word >> 21) & 0x1f) as u8;
        let base = build_register(module, RegClassSpec::Gpr, base_num)?;
        let mem = if form.memory_indexed {
            let index_num = ((word >> 16) & 0x1f) as u8;
            let index = build_register(module, RegClassSpec::Gpr, index_num)?;
            MemoryOperand {
                base: Some(base),
                index: Some(index),
                scale: 1,
                displacement: None,
            }
        } else {
            let disp = sign_extend(word & 0xffff, 16);
            MemoryOperand {
                base: Some(base),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(disp)),
            }
        };
        operands.push(Operand::Memory(mem));
    }

    let mnemonic = module.intern(form.mnemonic)?;
    let mut instruction = Instruction::new(form.opcode, mnemonic);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes: prefix.to_vec(),
        canonical: true,
    });
    Ok(Some(instruction))
}

const fn validate_decode_special(special: SpecialKind, word: u32) -> bool {
    match special {
        SpecialKind::None | SpecialKind::BitfieldDinsm => true,
        SpecialKind::DupRd20_16 => ((word >> 16) & 0x1f) == ((word >> 11) & 0x1f),
        SpecialKind::BitfieldExt32 => {
            let pos = (word >> 6) & 0x1f;
            let size = ((word >> 11) & 0x1f) + 1;
            pos + size <= 32
        }
        SpecialKind::BitfieldDextm => {
            let pos = (word >> 6) & 0x1f;
            let size = ((word >> 11) & 0x1f) + 33;
            pos + size <= 64
        }
        SpecialKind::BitfieldDextu => {
            let pos = ((word >> 6) & 0x1f) + 32;
            let size = ((word >> 11) & 0x1f) + 1;
            pos + size <= 64
        }
        SpecialKind::BitfieldIns32 | SpecialKind::BitfieldDinsu => {
            let lsb = (word >> 6) & 0x1f;
            let msb = (word >> 11) & 0x1f;
            msb >= lsb
        }
        SpecialKind::JalrDistinct => ((word >> 11) & 0x1f) != ((word >> 21) & 0x1f),
        SpecialKind::RsNotRa => ((word >> 21) & 0x1f) != 31,
    }
}

const fn mask_u32(width: u8) -> u32 {
    u32::MAX >> (32 - width)
}

fn sign_extend(raw: u32, width: u8) -> i128 {
    let shift = 32 - u32::from(width);
    i128::from((raw << shift).cast_signed() >> shift)
}

fn eval_operand_int(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_absolute(expr),
        _ => Err(Error::Unsupported("expected immediate operand")),
    }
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

const fn class_name(class: RegClassSpec) -> &'static str {
    match class {
        RegClassSpec::Gpr => "gpr",
        RegClassSpec::Fpr => "fpr",
        RegClassSpec::Fcc => "fcc",
        RegClassSpec::Cp0 => "cp0",
        RegClassSpec::Cp1Cr => "cp1_cr",
        RegClassSpec::Hwr => "hwr",
    }
}

fn build_register(module: &mut AsmModule, class: RegClassSpec, num: u8) -> Result<Register> {
    let text = match class {
        RegClassSpec::Fpr => format!("$f{num}"),
        RegClassSpec::Fcc => format!("$fcc{num}"),
        RegClassSpec::Gpr | RegClassSpec::Cp0 | RegClassSpec::Cp1Cr | RegClassSpec::Hwr => {
            format!("${num}")
        }
    };
    let name = module.intern(&text)?;
    let class_sym = module.intern(class_name(class))?;
    Ok(Register {
        name,
        class: Some(class_sym),
        index: Some(u16::from(num)),
    })
}

fn resolve_register(module: &AsmModule, register: &Register, expected: RegClassSpec) -> Result<u8> {
    if let Some(actual_class_sym) = register.class {
        let actual_class = module.resolve(actual_class_sym)?;
        let expected_str = class_name(expected);
        let compatible = actual_class == expected_str
            || (matches!(
                expected,
                RegClassSpec::Cp0 | RegClassSpec::Cp1Cr | RegClassSpec::Hwr
            ) && actual_class == "gpr");
        if !compatible {
            return Err(Error::Unsupported("register class"));
        }
    }

    let max_reg = match expected {
        RegClassSpec::Fcc => 7_u8,
        _ => 31_u8,
    };
    let name = module.resolve(register.name)?;

    if let Some(index) = register.index {
        let idx = u8::try_from(index)
            .ok()
            .filter(|&v| v <= max_reg)
            .ok_or(Error::ValueOutOfRange("register index"))?;
        if !name.is_empty() && !name_matches_index(name, expected, idx) {
            return Err(Error::Malformed("register name/index mismatch"));
        }
        return Ok(idx);
    }

    parse_register_name(name, expected)
}

fn name_matches_index(name: &str, class: RegClassSpec, idx: u8) -> bool {
    let bare = name.strip_prefix('$').unwrap_or(name);
    if let Ok(n) = bare.parse::<u8>() {
        return n == idx;
    }
    match class {
        RegClassSpec::Gpr => gpr_alias_candidates(bare).contains(&idx),
        RegClassSpec::Fpr => bare
            .strip_prefix(['f', 'F'])
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|n| n == idx),
        RegClassSpec::Fcc => bare
            .strip_prefix("fcc")
            .or_else(|| bare.strip_prefix("FCC"))
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|n| n == idx),
        RegClassSpec::Cp0 | RegClassSpec::Cp1Cr | RegClassSpec::Hwr => false,
    }
}

fn parse_register_name(name: &str, class: RegClassSpec) -> Result<u8> {
    let bare = name.strip_prefix('$').unwrap_or(name);
    match class {
        RegClassSpec::Gpr => {
            if let Ok(n) = bare.parse::<u8>() {
                if n <= 31 {
                    return Ok(n);
                }
                return Err(Error::ValueOutOfRange("GPR index"));
            }
            gpr_alias_default(bare).ok_or(Error::Unsupported("GPR register name"))
        }
        RegClassSpec::Fpr => {
            let num = bare
                .strip_prefix(['f', 'F'])
                .and_then(|s| s.parse::<u8>().ok())
                .ok_or(Error::Unsupported("FPR register name"))?;
            if num <= 31 {
                Ok(num)
            } else {
                Err(Error::ValueOutOfRange("FPR index"))
            }
        }
        RegClassSpec::Fcc => {
            let suffix = bare
                .strip_prefix("fcc")
                .or_else(|| bare.strip_prefix("FCC"))
                .unwrap_or(bare);
            let num = suffix
                .parse::<u8>()
                .map_err(|_| Error::Unsupported("FCC register name"))?;
            if num <= 7 {
                Ok(num)
            } else {
                Err(Error::ValueOutOfRange("FCC index"))
            }
        }
        RegClassSpec::Cp0 | RegClassSpec::Cp1Cr | RegClassSpec::Hwr => {
            let num = bare
                .parse::<u8>()
                .map_err(|_| Error::Unsupported("coprocessor register name"))?;
            if num <= 31 {
                Ok(num)
            } else {
                Err(Error::ValueOutOfRange("coprocessor register index"))
            }
        }
    }
}

fn gpr_alias_candidates(bare: &str) -> &'static [u8] {
    match bare.to_ascii_lowercase().as_str() {
        "zero" => &[0],
        "at" => &[1],
        "v0" => &[2],
        "v1" => &[3],
        "a0" => &[4],
        "a1" => &[5],
        "a2" => &[6],
        "a3" => &[7],
        "a4" => &[8],
        "a5" => &[9],
        "a6" => &[10],
        "a7" => &[11],
        "t0" | "t4" | "ta0" => &[8, 12],
        "t1" | "t5" | "ta1" => &[9, 13],
        "t2" | "t6" | "ta2" => &[10, 14],
        "t3" | "t7" | "ta3" => &[11, 15],
        "s0" => &[16],
        "s1" => &[17],
        "s2" => &[18],
        "s3" => &[19],
        "s4" => &[20],
        "s5" => &[21],
        "s6" => &[22],
        "s7" => &[23],
        "t8" => &[24],
        "t9" => &[25],
        "k0" | "kt0" => &[26],
        "k1" | "kt1" => &[27],
        "gp" => &[28],
        "sp" => &[29],
        "fp" | "s8" => &[30],
        "ra" => &[31],
        _ => &[],
    }
}

fn gpr_alias_default(bare: &str) -> Option<u8> {
    match bare.to_ascii_lowercase().as_str() {
        "zero" => Some(0),
        "at" => Some(1),
        "v0" => Some(2),
        "v1" => Some(3),
        "a0" => Some(4),
        "a1" => Some(5),
        "a2" => Some(6),
        "a3" => Some(7),
        "a4" | "t0" => Some(8),
        "a5" | "t1" => Some(9),
        "a6" | "t2" => Some(10),
        "a7" | "t3" => Some(11),
        "t4" | "ta0" => Some(12),
        "t5" | "ta1" => Some(13),
        "t6" | "ta2" => Some(14),
        "t7" | "ta3" => Some(15),
        "s0" => Some(16),
        "s1" => Some(17),
        "s2" => Some(18),
        "s3" => Some(19),
        "s4" => Some(20),
        "s5" => Some(21),
        "s6" => Some(22),
        "s7" => Some(23),
        "t8" => Some(24),
        "t9" => Some(25),
        "k0" | "kt0" => Some(26),
        "k1" | "kt1" => Some(27),
        "gp" => Some(28),
        "sp" => Some(29),
        "fp" | "s8" => Some(30),
        "ra" => Some(31),
        _ => None,
    }
}
