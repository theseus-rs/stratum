//! C-SKY V2 halfword-stream encoder and decoder codec.

use crate::tables::{CskyForm, OperandRule, RegClass, STRUCTURED_TABLE};
use crate::{parse_cr_name, parse_fpr_name, parse_gpr_name};
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, BitSlice, Error, Expr, Instruction, InstructionEncoding, Operand, Register, Result,
};
use stratum_oir::Endianness;

#[must_use]
fn target_endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

#[must_use]
fn encode_halfword(hw: u16, endian: Endianness) -> [u8; 2] {
    match endian {
        Endianness::Little => hw.to_le_bytes(),
        Endianness::Big => hw.to_be_bytes(),
    }
}

#[must_use]
fn decode_halfword(bytes: [u8; 2], endian: Endianness) -> u16 {
    match endian {
        Endianness::Little => u16::from_le_bytes(bytes),
        Endianness::Big => u16::from_be_bytes(bytes),
    }
}

/// Converts a canonical C-SKY 32-bit word into target-ordered halfword-stream bytes.
fn encode_word32(word: u32, endian: Endianness) -> Vec<u8> {
    let [b0, b1, b2, b3] = word.to_be_bytes();
    let [h0, h1] = encode_halfword(u16::from_be_bytes([b0, b1]), endian);
    let [l0, l1] = encode_halfword(u16::from_be_bytes([b2, b3]), endian);
    Vec::from([h0, h1, l0, l1])
}

/// Converts a canonical C-SKY 16-bit or 32-bit word into target-ordered halfword-stream bytes.
fn bytes_from_word(word: u32, size: u8, endian: Endianness) -> Vec<u8> {
    if size == 2 {
        let [_, _, b2, b3] = word.to_be_bytes();
        encode_halfword(u16::from_be_bytes([b2, b3]), endian).to_vec()
    } else {
        encode_word32(word, endian)
    }
}

fn low_u32(val: i128) -> u32 {
    let [b0, b1, b2, b3, ..] = val.to_le_bytes();
    u32::from_le_bytes([b0, b1, b2, b3])
}

fn form_enabled(module: &AsmModule, required: &str) -> Result<bool> {
    let features = &module.target().features;
    if features.is_empty() {
        return Ok(true);
    }
    for sym in features {
        let feat = module.resolve(*sym)?;
        let allowed = match feat {
            "ck860f" => true,
            "ck860" | "ck800" => matches!(required, "ck801" | "ck802" | "ck810" | "ck860"),
            "ck810" => matches!(required, "ck801" | "ck802" | "ck810"),
            "ck802" => matches!(required, "ck801" | "ck802"),
            _ => feat == required,
        };
        if allowed {
            return Ok(true);
        }
    }
    Ok(false)
}

fn encode_slices(word: &mut u32, slices: &[BitSlice], raw_val: u32) {
    for slice in slices {
        let mask = u32::MAX >> (32_u8 - slice.width);
        let part = (raw_val >> slice.value_lsb) & mask;
        *word |= part << slice.instruction_lsb;
    }
}

fn decode_slices(word: u32, slices: &[BitSlice]) -> u32 {
    let mut acc = 0_u32;
    for slice in slices {
        let mask = u32::MAX >> (32_u8 - slice.width);
        let part = (word >> slice.instruction_lsb) & mask;
        acc |= part << slice.value_lsb;
    }
    acc
}

fn total_slice_width(slices: &[BitSlice]) -> u8 {
    let mut max_end = 0_u8;
    for slice in slices {
        let end = slice.value_lsb.saturating_add(slice.width);
        max_end = max_end.max(end);
    }
    max_end
}

fn register_number(module: &AsmModule, reg: &Register, class: RegClass) -> Result<u32> {
    let name = module.resolve(reg.name)?;
    let parsed = match class {
        RegClass::Gpr | RegClass::GprLow16 | RegClass::GprLow8 => parse_gpr_name(name),
        RegClass::Fpr => parse_fpr_name(name),
        RegClass::Cr => parse_cr_name(name),
    };
    let idx = if let Some(num) = parsed {
        if let Some(explicit) = reg.index
            && explicit != u16::from(num)
        {
            return Err(Error::Malformed("register name and index mismatch"));
        }
        num
    } else if name.is_empty() {
        let Some(explicit) = reg.index else {
            return Err(Error::Malformed("missing register index"));
        };
        u8::try_from(explicit).map_err(|_| Error::ValueOutOfRange("register index"))?
    } else {
        return Err(Error::Unsupported("register class mismatch"));
    };

    let limit = match class {
        RegClass::Gpr | RegClass::Fpr | RegClass::Cr => 32,
        RegClass::GprLow16 => 16,
        RegClass::GprLow8 => 8,
    };
    if idx >= limit {
        return Err(Error::ValueOutOfRange("register out of class range"));
    }
    Ok(u32::from(idx))
}

fn eval_int(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(val) => Ok(*val),
        _ => Err(Error::Unsupported("symbolic expression in csky encoder")),
    }
}

fn check_one_hot_shift(bits: u32) -> Result<i128> {
    match bits {
        0b0001 => Ok(0),
        0b0010 => Ok(1),
        0b0100 => Ok(2),
        0b1000 => Ok(3),
        _ => Err(Error::ValueOutOfRange("one-hot shift bitmask")),
    }
}

fn is_sp_reg(module: &AsmModule, reg: &Register) -> Result<bool> {
    Ok(register_number(module, reg, RegClass::Gpr)? == 14)
}

fn flatten_sp_operands(
    module: &AsmModule,
    instruction: &Instruction,
    form: &CskyForm,
) -> Result<Option<[Operand; 4]>> {
    let operands = &instruction.operands;
    let rules = form.operands;
    let placeholder = Operand::Immediate(Expr::Integer(0));

    // SP-relative forms where `sp` is implicit in `csky.toml` operand rules.
    if (form.mnemonic == "addi16" || form.mnemonic == "subi16") && rules.len() == 1 {
        match operands.as_slice() {
            [
                Operand::Register(r0),
                Operand::Register(r1),
                imm @ (Operand::Immediate(_) | Operand::Expression(_)),
            ] if is_sp_reg(module, r0)? && is_sp_reg(module, r1)? => {
                return Ok(Some([
                    imm.clone(),
                    placeholder.clone(),
                    placeholder.clone(),
                    placeholder,
                ]));
            }
            [
                Operand::Register(r0),
                imm @ (Operand::Immediate(_) | Operand::Expression(_)),
            ] if is_sp_reg(module, r0)? => {
                return Ok(Some([
                    imm.clone(),
                    placeholder.clone(),
                    placeholder.clone(),
                    placeholder,
                ]));
            }
            _ => {}
        }
    }
    if form.mnemonic == "addi16"
        && rules.len() == 2
        && let [
            rz @ Operand::Register(_),
            Operand::Register(r1),
            imm @ (Operand::Immediate(_) | Operand::Expression(_)),
        ] = operands.as_slice()
        && is_sp_reg(module, r1)?
    {
        return Ok(Some([
            rz.clone(),
            imm.clone(),
            placeholder.clone(),
            placeholder,
        ]));
    }
    if (form.mnemonic == "ld16.w" || form.mnemonic == "st16.w") && rules.len() == 2 {
        match operands.as_slice() {
            [
                rz @ Operand::Register(_),
                Operand::Register(r1),
                disp @ (Operand::Immediate(_) | Operand::Expression(_)),
            ] if is_sp_reg(module, r1)? => {
                return Ok(Some([
                    rz.clone(),
                    disp.clone(),
                    placeholder.clone(),
                    placeholder,
                ]));
            }
            [rz @ Operand::Register(_), Operand::Memory(mem)] => {
                if mem.index.is_some() {
                    return Err(Error::Unsupported("indexed memory on sp displacement form"));
                }
                let Some(base) = mem.base else {
                    return Err(Error::Malformed("memory operand missing base register"));
                };
                if is_sp_reg(module, &base)? {
                    let disp = mem.displacement.clone().unwrap_or(Expr::Integer(0));
                    return Ok(Some([
                        rz.clone(),
                        Operand::Immediate(disp),
                        placeholder.clone(),
                        placeholder,
                    ]));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

fn flatten_memory_operands(
    module: &AsmModule,
    instruction: &Instruction,
    form: &CskyForm,
) -> Result<Option<[Operand; 4]>> {
    if let Some(sp_ops) = flatten_sp_operands(module, instruction, form)? {
        return Ok(Some(sp_ops));
    }
    let operands = &instruction.operands;
    let rules = form.operands;
    let placeholder = Operand::Immediate(Expr::Integer(0));

    // Support MemoryOperand on load/store instructions:
    // 3-rule form: [rz, (rx, disp)] -> [Register(rz), Register(rx), Immediate(disp)]
    // 4-rule form: [rz, (rx, ry << shift)] -> [Register(rz), Register(rx), Register(ry), Immediate(shift)]
    let [first, Operand::Memory(mem)] = operands.as_slice() else {
        return Ok(None);
    };
    let first = first.clone();
    match rules {
        [
            OperandRule::Register { .. },
            OperandRule::Register { .. },
            OperandRule::Immediate { .. },
        ] => {
            if mem.index.is_some() {
                return Err(Error::Unsupported("indexed memory on displacement form"));
            }
            let Some(base) = mem.base else {
                return Err(Error::Malformed("memory operand missing base register"));
            };
            let disp = mem.displacement.clone().unwrap_or(Expr::Integer(0));
            Ok(Some([
                first,
                Operand::Register(base),
                Operand::Immediate(disp),
                placeholder,
            ]))
        }
        [
            OperandRule::Register { .. },
            OperandRule::Register { .. },
            OperandRule::Register { .. },
            OperandRule::Immediate { .. },
        ] => {
            if mem.displacement.is_some() {
                return Err(Error::Unsupported("displacement on indexed memory form"));
            }
            let Some(base) = mem.base else {
                return Err(Error::Malformed("indexed memory missing base register"));
            };
            let Some(index) = mem.index else {
                return Err(Error::Malformed("indexed memory missing index register"));
            };
            let shift = match mem.scale {
                0 | 1 => 0_i128,
                2 => 1,
                4 => 2,
                8 => 3,
                _ => return Err(Error::ValueOutOfRange("indexed memory scale")),
            };
            Ok(Some([
                first,
                Operand::Register(base),
                Operand::Register(index),
                Operand::Immediate(Expr::Integer(shift)),
            ]))
        }
        _ => Ok(None),
    }
}

fn encode_form(module: &AsmModule, instruction: &Instruction, form: &CskyForm) -> Result<Vec<u8>> {
    let flattened = flatten_memory_operands(module, instruction, form)?;
    let ops_slice: &[Operand] = match &flattened {
        Some(arr) => arr
            .get(..form.operands.len())
            .ok_or(Error::Malformed("operand slice"))?,
        None => &instruction.operands,
    };

    if ops_slice.len() != form.operands.len() {
        return Err(Error::Unsupported("instruction operand form"));
    }

    let mut word = form.value;
    let lsb_for_ins32 = if form.mnemonic == "ins32"
        && let Some(Operand::Immediate(expr) | Operand::Expression(expr)) = ops_slice.get(3)
    {
        Some(eval_int(expr)?)
    } else {
        None
    };

    for (operand, rule) in ops_slice.iter().zip(form.operands) {
        match (operand, rule) {
            (Operand::Register(reg), OperandRule::Register { class, slices }) => {
                let val = register_number(module, reg, *class)?;
                encode_slices(&mut word, slices, val);
            }
            (
                Operand::Immediate(expr) | Operand::Expression(expr),
                OperandRule::Immediate {
                    slices,
                    scale,
                    bias,
                    min,
                    max,
                    one_hot_shift,
                    sub_lsb,
                },
            ) => {
                let val = eval_int(expr)?;
                if val < *min || val > *max {
                    return Err(Error::ValueOutOfRange("csky immediate"));
                }
                let encoded_num = if *one_hot_shift {
                    match val {
                        0 => 0b0001_u32,
                        1 => 0b0010,
                        2 => 0b0100,
                        _ => 0b1000,
                    }
                } else if *sub_lsb {
                    let lsb = lsb_for_ins32.ok_or(Error::Malformed("missing ins32 lsb"))?;
                    if val < lsb {
                        return Err(Error::ValueOutOfRange("ins32 msb < lsb"));
                    }
                    low_u32(val - lsb)
                } else {
                    let adjusted = val - *bias;
                    if adjusted % *scale != 0 {
                        return Err(Error::ValueOutOfRange("csky immediate alignment"));
                    }
                    low_u32(adjusted / *scale)
                };
                encode_slices(&mut word, slices, encoded_num);
            }
            (
                Operand::Immediate(expr) | Operand::Expression(expr),
                OperandRule::Branch {
                    slices,
                    scale,
                    min,
                    max,
                },
            ) => {
                let val = eval_int(expr)?;
                if val < *min || val > *max || val % *scale != 0 {
                    return Err(Error::ValueOutOfRange("csky branch displacement"));
                }
                let scaled = val / *scale;
                let width = total_slice_width(slices);
                let mask = u32::MAX >> (32_u8 - width);
                encode_slices(&mut word, slices, low_u32(scaled) & mask);
            }
            _ => return Err(Error::Unsupported("instruction operand form")),
        }
    }

    Ok(bytes_from_word(word, form.size, target_endian(module)))
}

fn reg_operand(module: &mut AsmModule, idx: u8, class: RegClass) -> Result<Operand> {
    let (name_str, class_str) = match class {
        RegClass::Gpr | RegClass::GprLow16 | RegClass::GprLow8 => (gpr_canonical_name(idx)?, "gpr"),
        RegClass::Fpr => (fpr_canonical_name(idx)?, "fpr"),
        RegClass::Cr => (cr_canonical_name(idx)?, "cr"),
    };
    let name = module.intern(name_str)?;
    let class_sym = module.intern(class_str)?;
    Ok(Operand::Register(Register {
        name,
        class: Some(class_sym),
        index: Some(u16::from(idx)),
    }))
}

fn gpr_canonical_name(idx: u8) -> Result<&'static str> {
    const NAMES: [&str; 32] = [
        "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26",
        "r27", "r28", "r29", "r30", "r31",
    ];
    NAMES
        .get(usize::from(idx))
        .copied()
        .ok_or(Error::ValueOutOfRange("gpr"))
}

fn fpr_canonical_name(idx: u8) -> Result<&'static str> {
    const NAMES: [&str; 32] = [
        "vr0", "vr1", "vr2", "vr3", "vr4", "vr5", "vr6", "vr7", "vr8", "vr9", "vr10", "vr11",
        "vr12", "vr13", "vr14", "vr15", "vr16", "vr17", "vr18", "vr19", "vr20", "vr21", "vr22",
        "vr23", "vr24", "vr25", "vr26", "vr27", "vr28", "vr29", "vr30", "vr31",
    ];
    NAMES
        .get(usize::from(idx))
        .copied()
        .ok_or(Error::ValueOutOfRange("fpr"))
}

fn cr_canonical_name(idx: u8) -> Result<&'static str> {
    const NAMES: [&str; 32] = [
        "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11",
        "cr12", "cr13", "cr14", "cr15", "cr16", "cr17", "cr18", "cr19", "cr20", "cr21", "cr22",
        "cr23", "cr24", "cr25", "cr26", "cr27", "cr28", "cr29", "cr30", "cr31",
    ];
    NAMES
        .get(usize::from(idx))
        .copied()
        .ok_or(Error::ValueOutOfRange("cr"))
}

fn sign_extend(raw: u32, width: u8) -> i128 {
    let shift = 32_u8 - width;
    i128::from((raw << shift).cast_signed() >> shift)
}

fn decode_form_operands(
    module: &mut AsmModule,
    word: u32,
    form: &CskyForm,
) -> Result<Vec<Operand>> {
    let mut decoded = Vec::with_capacity(form.operands.len());

    for rule in form.operands {
        match rule {
            OperandRule::Register { class, slices } => {
                let [idx, ..] = decode_slices(word, slices).to_le_bytes();
                decoded.push(reg_operand(module, idx, *class)?);
            }
            OperandRule::Immediate {
                slices,
                scale,
                bias,
                min: _,
                max,
                one_hot_shift,
                sub_lsb,
            } => {
                let raw = decode_slices(word, slices);
                let val = if *one_hot_shift {
                    check_one_hot_shift(raw)?
                } else if *sub_lsb {
                    let lsb = i128::from(word & 0x1f);
                    lsb + i128::from(raw)
                } else {
                    i128::from(raw) * *scale + *bias
                };
                if val > *max {
                    return Err(Error::ValueOutOfRange("decoded immediate"));
                }
                decoded.push(Operand::Immediate(Expr::Integer(val)));
            }
            OperandRule::Branch {
                slices,
                scale,
                min: _,
                max: _,
            } => {
                let raw = decode_slices(word, slices);
                let val = sign_extend(raw, total_slice_width(slices)) * *scale;
                decoded.push(Operand::Expression(Expr::Integer(val)));
            }
        }
    }
    Ok(decoded)
}

fn encode_raw(
    module: &AsmModule,
    mnemonic: &str,
    instruction: &Instruction,
) -> Result<Option<Vec<u8>>> {
    enum RawKind {
        Byte,
        Halfword,
        Insn32,
        Word,
        Insn,
    }

    let kind = match mnemonic.to_ascii_lowercase().as_str() {
        "insn8" | ".byte" => RawKind::Byte,
        "insn16" | ".short" => RawKind::Halfword,
        "insn32" | ".inst" => RawKind::Insn32,
        ".word" => RawKind::Word,
        "insn" => RawKind::Insn,
        _ => return Ok(None),
    };
    let endian = target_endian(module);

    if let Some(encoding) = &instruction.encoding {
        let valid_len = match kind {
            RawKind::Byte => encoding.bytes.len() == 1,
            RawKind::Halfword => encoding.bytes.len() == 2,
            RawKind::Insn32 | RawKind::Word => encoding.bytes.len() == 4,
            RawKind::Insn => matches!(encoding.bytes.len(), 1 | 2 | 4),
        };
        if valid_len {
            return Ok(Some(encoding.bytes.clone()));
        }
    }

    let [operand] = instruction.operands.as_slice() else {
        return Err(Error::Malformed("raw csky instruction operand count"));
    };
    let val = match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_int(expr)?,
        _ => return Err(Error::Malformed("raw csky instruction operand")),
    };

    let bytes = match kind {
        RawKind::Byte => {
            let b = u8::try_from(val).map_err(|_| Error::ValueOutOfRange("raw byte"))?;
            Vec::from([b])
        }
        RawKind::Halfword => {
            let hw = u16::try_from(val).map_err(|_| Error::ValueOutOfRange("raw halfword"))?;
            encode_halfword(hw, endian).to_vec()
        }
        RawKind::Insn32 => {
            let w = u32::try_from(val).map_err(|_| Error::ValueOutOfRange("raw 32-bit insn"))?;
            encode_word32(w, endian)
        }
        RawKind::Word => {
            let w = u32::try_from(val).map_err(|_| Error::ValueOutOfRange("raw word"))?;
            match endian {
                Endianness::Little => w.to_le_bytes().to_vec(),
                Endianness::Big => w.to_be_bytes().to_vec(),
            }
        }
        RawKind::Insn => {
            if let Ok(hw) = u16::try_from(val) {
                encode_halfword(hw, endian).to_vec()
            } else {
                let w = u32::try_from(val).map_err(|_| Error::ValueOutOfRange("raw insn"))?;
                encode_word32(w, endian)
            }
        }
    };
    Ok(Some(bytes))
}

pub(crate) fn encode_instruction(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    if let Some(raw_bytes) = encode_raw(module, mnemonic, instruction)? {
        return Ok(raw_bytes);
    }

    let mut last_err: Option<Error> = None;
    for form in STRUCTURED_TABLE {
        if form.mnemonic != mnemonic
            || (instruction.opcode != 0 && instruction.opcode != form.opcode)
            || !form_enabled(module, form.feature)?
        {
            continue;
        }
        match encode_form(module, instruction, form) {
            Ok(bytes) => return Ok(bytes),
            Err(err @ (Error::Unsupported(_) | Error::ValueOutOfRange(_))) => {
                if last_err.is_none() {
                    last_err = Some(err);
                }
            }
            Err(err) => return Err(err),
        }
    }

    Err(last_err.unwrap_or(Error::Unsupported("instruction encoding")))
}

pub(crate) fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let [b0, b1, ..] = bytes else {
        let [byte] = *bytes else {
            return Ok(None);
        };
        let mut insn = Instruction::new(1003, module.intern("insn8")?);
        insn.operands
            .push(Operand::Immediate(Expr::Integer(i128::from(byte))));
        insn.encoding = Some(InstructionEncoding {
            bytes: Vec::from([byte]),
            canonical: false,
        });
        return Ok(Some((insn, 1)));
    };
    let endian = target_endian(module);
    let hw0 = decode_halfword([*b0, *b1], endian);

    if (hw0 >> 14) == 0b11 {
        if let [_, _, b2, b3, ..] = bytes {
            let hw1 = decode_halfword([*b2, *b3], endian);
            let word = (u32::from(hw0) << 16) | u32::from(hw1);
            for form in STRUCTURED_TABLE {
                if form.size != 4
                    || !form_enabled(module, form.feature)?
                    || (word & form.mask) != (form.value & form.mask)
                {
                    continue;
                }
                if let Ok(operands) = decode_form_operands(module, word, form) {
                    let mnemonic = module.intern(form.mnemonic)?;
                    let mut insn = Instruction::new(form.opcode, mnemonic);
                    insn.operands = operands;
                    insn.features.push(module.intern(form.feature)?);
                    insn.encoding = Some(InstructionEncoding {
                        bytes: Vec::from([*b0, *b1, *b2, *b3]),
                        canonical: true,
                    });
                    return Ok(Some((insn, 4)));
                }
            }
            let mut insn = Instruction::new(1001, module.intern("insn32")?);
            insn.operands
                .push(Operand::Immediate(Expr::Integer(i128::from(word))));
            insn.encoding = Some(InstructionEncoding {
                bytes: Vec::from([*b0, *b1, *b2, *b3]),
                canonical: false,
            });
            return Ok(Some((insn, 4)));
        }

        // Fallback for truncated 32-bit prefix with only 2 or 3 bytes left: emit insn16.
        let mut insn = Instruction::new(1002, module.intern("insn16")?);
        insn.operands
            .push(Operand::Immediate(Expr::Integer(i128::from(hw0))));
        insn.encoding = Some(InstructionEncoding {
            bytes: Vec::from([*b0, *b1]),
            canonical: false,
        });
        return Ok(Some((insn, 2)));
    }

    let word = u32::from(hw0);
    // Canonicalize 0x0000 to `bkpt` (opcode 235, shared encoding with `bkpt16`).
    if word == 0 && form_enabled(module, "ck801")? {
        let mnemonic = module.intern("bkpt")?;
        let mut insn = Instruction::new(235, mnemonic);
        insn.features.push(module.intern("ck801")?);
        insn.encoding = Some(InstructionEncoding {
            bytes: Vec::from([*b0, *b1]),
            canonical: true,
        });
        return Ok(Some((insn, 2)));
    }
    for form in STRUCTURED_TABLE {
        if form.size != 2
            || !form_enabled(module, form.feature)?
            || (word & form.mask) != (form.value & form.mask)
        {
            continue;
        }
        let operands = decode_form_operands(module, word, form)?;
        let mnemonic = module.intern(form.mnemonic)?;
        let mut insn = Instruction::new(form.opcode, mnemonic);
        insn.operands = operands;
        insn.features.push(module.intern(form.feature)?);
        insn.encoding = Some(InstructionEncoding {
            bytes: Vec::from([*b0, *b1]),
            canonical: true,
        });
        return Ok(Some((insn, 2)));
    }
    let mut insn = Instruction::new(1002, module.intern("insn16")?);
    insn.operands
        .push(Operand::Immediate(Expr::Integer(i128::from(hw0))));
    insn.encoding = Some(InstructionEncoding {
        bytes: Vec::from([*b0, *b1]),
        canonical: false,
    });
    Ok(Some((insn, 2)))
}
