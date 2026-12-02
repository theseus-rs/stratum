use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{AsmModule, Error, Expr, Instruction, MemoryOperand, Operand, Register, Result};

use crate::a64_table::{A64_TABLE, AssignmentDesc, FieldSpec};
use crate::{
    TABLE_OPCODE_BASE, condition_code, condition_name, decoded_simple, expect_operands,
    immediate_value, operand, sign_extend, unsigned_immediate,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegKind {
    W,
    X,
    B,
    H,
    S,
    D,
    Q,
    V,
    Z,
}

impl RegKind {
    const fn prefix_and_class(self) -> (char, &'static str) {
        match self {
            Self::W => ('w', "gpr32"),
            Self::X => ('x', "gpr64"),
            Self::B => ('b', "fpr8"),
            Self::H => ('h', "fpr16"),
            Self::S => ('s', "fpr32"),
            Self::D => ('d', "fpr64"),
            Self::Q => ('q', "fpr128"),
            Self::V => ('v', "vreg"),
            Self::Z => ('z', "zreg"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemAddrMode {
    Offset,
    PreIndex,
    PostIndex,
}

#[derive(Debug, Clone, Copy)]
enum MemOffset {
    None,
    Uimm12 { field: FieldSpec, shift: u8 },
    Simm9 { field: FieldSpec },
    Simm7 { field: FieldSpec, shift: u8 },
    IndexReg { field: FieldSpec, kind: RegKind },
}

#[derive(Debug, Clone, Copy)]
enum Slot {
    Reg {
        field: FieldSpec,
        kind: RegKind,
        sp_allowed: bool,
    },
    Predicate {
        field: FieldSpec,
    },
    Cond {
        field: FieldSpec,
    },
    Memory {
        base: FieldSpec,
        offset: MemOffset,
        mode: MemAddrMode,
    },
    ShiftReg {
        rm: FieldSpec,
        shift_type: FieldSpec,
        amount: FieldSpec,
        kind: RegKind,
    },
    ExtendReg {
        rm: FieldSpec,
        option: FieldSpec,
        amount: FieldSpec,
        kind: RegKind,
    },
    ShiftImm12 {
        imm12: FieldSpec,
        shift: FieldSpec,
    },
    Imm {
        field: FieldSpec,
    },
}

pub(crate) fn encode_table_by_opcode(
    module: &AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<u32> {
    let Some((_, desc)) = (TABLE_OPCODE_BASE..)
        .zip(A64_TABLE.iter())
        .find(|(code, _)| *code == opcode)
    else {
        return Err(Error::Unsupported("aarch64 table opcode"));
    };
    if !desc.mnemonic.eq_ignore_ascii_case(mnemonic) && desc.name != mnemonic {
        return Err(Error::Malformed("aarch64 table mnemonic mismatch"));
    }
    encode_table_desc(module, *desc, operands)
}

pub(crate) fn encode_table_by_name(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<u32> {
    if let Some(desc) = A64_TABLE.iter().find(|desc| desc.name == mnemonic) {
        return encode_table_desc(module, *desc, operands);
    }
    for desc in A64_TABLE {
        if desc.mnemonic.eq_ignore_ascii_case(mnemonic)
            && let Ok(word) = encode_table_desc(module, *desc, operands)
        {
            return Ok(word);
        }
    }
    Err(Error::Unsupported("aarch64 instruction encoding"))
}

pub(crate) fn encode_table_desc(
    module: &AsmModule,
    desc: AssignmentDesc,
    operands: &[Operand],
) -> Result<u32> {
    let slots = plan_slots(desc);
    expect_operands(operands, slots.len(), "aarch64 table instruction")?;
    let mut word = desc.value;
    for (&slot, op) in slots.iter().zip(operands.iter()) {
        encode_slot(module, &mut word, desc, slot, op)?;
    }
    Ok(word)
}

pub(crate) fn decode_table_word(
    module: &mut AsmModule,
    word: u32,
    raw: [u8; 4],
) -> Result<Option<Instruction>> {
    let Some((opcode, desc)) = (TABLE_OPCODE_BASE..)
        .zip(A64_TABLE.iter())
        .find(|(_, desc)| (word & desc.mask) == desc.value)
    else {
        return Ok(None);
    };
    let mut instruction = decoded_simple(module, opcode, desc.mnemonic, raw)?;
    for slot in plan_slots(*desc) {
        instruction.operands.push(decode_slot(module, word, slot)?);
    }
    Ok(Some(instruction))
}

fn plan_slots(desc: AssignmentDesc) -> Vec<Slot> {
    let fields = desc.fields();
    let op0 = (desc.value >> 25) & 0xf;
    let mut consumed = 0_u16;
    let mut slots = Vec::with_capacity(fields.len());

    let mem_slot = detect_memory(desc, op0, fields, &mut consumed);
    let shift_reg = detect_shift_reg(desc, op0, fields, &mut consumed);
    let extend_reg = detect_extend_reg(desc, op0, fields, &mut consumed);
    let shift_imm12 = detect_shift_imm12(op0, fields, &mut consumed);
    let cond_slot = detect_cond(desc, fields, &mut consumed);

    for (index, &field) in fields.iter().enumerate() {
        if (consumed & (1_u16 << index)) != 0 {
            continue;
        }
        slots.push(classify_plain_field(desc, op0, field));
    }

    if let Some(slot) = mem_slot {
        slots.push(slot);
    }
    if let Some(slot) = shift_reg {
        slots.push(slot);
    }
    if let Some(slot) = extend_reg {
        slots.push(slot);
    }
    if let Some(slot) = shift_imm12 {
        slots.push(slot);
    }
    if let Some(slot) = cond_slot {
        slots.push(slot);
    }

    slots
}

fn find_field(fields: &[FieldSpec], start: u8, width: u8) -> Option<(usize, FieldSpec)> {
    fields
        .iter()
        .copied()
        .enumerate()
        .find(|(_, field)| field.start == start && field.width == width)
}

fn mark(consumed: &mut u16, index: usize) {
    *consumed |= 1_u16 << index;
}

fn detect_memory(
    desc: AssignmentDesc,
    op0: u32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot> {
    if !matches!(op0, 4 | 6 | 12 | 14) {
        return None;
    }
    let (base_idx, base) = find_field(fields, 5, 5)?;
    mark(consumed, base_idx);

    if let Some((off_idx, field)) = find_field(fields, 10, 12) {
        mark(consumed, off_idx);
        let shift = uimm12_scale_shift(desc.value);
        return Some(Slot::Memory {
            base,
            offset: MemOffset::Uimm12 { field, shift },
            mode: MemAddrMode::Offset,
        });
    }
    if let Some((off_idx, field)) = find_field(fields, 12, 9)
        && find_field(fields, 22, 1).is_none()
    {
        mark(consumed, off_idx);
        let mode = match (desc.value >> 10) & 3 {
            1 => MemAddrMode::PostIndex,
            3 => MemAddrMode::PreIndex,
            _ => MemAddrMode::Offset,
        };
        return Some(Slot::Memory {
            base,
            offset: MemOffset::Simm9 { field },
            mode,
        });
    }
    if let Some((off_idx, field)) = find_field(fields, 15, 7) {
        mark(consumed, off_idx);
        let mode = match (desc.value >> 23) & 3 {
            1 => MemAddrMode::PostIndex,
            3 => MemAddrMode::PreIndex,
            _ => MemAddrMode::Offset,
        };
        let shift = simm7_scale_shift(desc);
        return Some(Slot::Memory {
            base,
            offset: MemOffset::Simm7 { field, shift },
            mode,
        });
    }
    if let Some((idx_pos, field)) = find_field(fields, 16, 5)
        && (desc.value & 0x3b20_0c00) == 0x3820_0800
    {
        mark(consumed, idx_pos);
        let fixed_opt = (desc.mask & (0x7 << 13)) == (0x7 << 13);
        let kind = if fixed_opt && ((desc.value >> 13) & 3) != 3 {
            RegKind::W
        } else {
            RegKind::X
        };
        return Some(Slot::Memory {
            base,
            offset: MemOffset::IndexReg { field, kind },
            mode: MemAddrMode::Offset,
        });
    }

    Some(Slot::Memory {
        base,
        offset: MemOffset::None,
        mode: MemAddrMode::Offset,
    })
}

fn detect_shift_reg(
    desc: AssignmentDesc,
    op0: u32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot> {
    if op0 != 5 {
        return None;
    }
    let (rm_i, rm) = find_field(fields, 16, 5)?;
    let (amt_i, amount) = find_field(fields, 10, 6)?;
    let (sh_i, shift_type) = find_field(fields, 22, 2)?;
    mark(consumed, rm_i);
    mark(consumed, amt_i);
    mark(consumed, sh_i);
    Some(Slot::ShiftReg {
        rm,
        shift_type,
        amount,
        kind: gpr_kind_from_sf(desc),
    })
}

fn detect_extend_reg(
    desc: AssignmentDesc,
    op0: u32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot> {
    if op0 != 5 {
        return None;
    }
    let (rm_i, rm) = find_field(fields, 16, 5)?;
    let (amt_i, amount) = find_field(fields, 10, 3)?;
    let (opt_i, option) = find_field(fields, 13, 3)?;
    mark(consumed, rm_i);
    mark(consumed, amt_i);
    mark(consumed, opt_i);
    Some(Slot::ExtendReg {
        rm,
        option,
        amount,
        kind: gpr_kind_from_sf(desc),
    })
}

fn detect_shift_imm12(op0: u32, fields: &[FieldSpec], consumed: &mut u16) -> Option<Slot> {
    if op0 != 8 {
        return None;
    }
    let (imm_i, imm12) = find_field(fields, 10, 12)?;
    let (sh_i, shift) = find_field(fields, 22, 1)?;
    mark(consumed, imm_i);
    mark(consumed, sh_i);
    Some(Slot::ShiftImm12 { imm12, shift })
}

fn detect_cond(desc: AssignmentDesc, fields: &[FieldSpec], consumed: &mut u16) -> Option<Slot> {
    if let Some((idx, field)) = find_field(fields, 0, 4)
        && matches!(desc.mnemonic, "b.cond" | "bc.cond")
    {
        mark(consumed, idx);
        return Some(Slot::Cond { field });
    }
    if let Some((idx, field)) = find_field(fields, 12, 4)
        && matches!(
            desc.mnemonic,
            "csel" | "csinc" | "csinv" | "csneg" | "ccmp" | "ccmn" | "fcsel" | "fccmp" | "fccmpe"
        )
    {
        mark(consumed, idx);
        return Some(Slot::Cond { field });
    }
    None
}

fn classify_plain_field(desc: AssignmentDesc, op0: u32, field: FieldSpec) -> Slot {
    if op0 == 2 && field.start == 10 && field.width == 3 {
        return Slot::Predicate { field };
    }
    if field.width == 5
        && matches!(field.start, 0 | 5 | 10 | 16)
        && let Some((kind, sp_allowed)) = register_slot_kind(desc, op0, field.start)
    {
        return Slot::Reg {
            field,
            kind,
            sp_allowed,
        };
    }
    Slot::Imm { field }
}

fn register_slot_kind(desc: AssignmentDesc, op0: u32, start: u8) -> Option<(RegKind, bool)> {
    match op0 {
        2 => Some((RegKind::Z, false)),
        4 | 6 | 12 | 14 => Some((ldst_reg_kind(desc, start), false)),
        5 => {
            let kind = gpr_kind_from_sf(desc);
            let is_addsub_ext = (desc.value & 0x1fe0_0000) == 0x0b20_0000;
            let sets_flags = (desc.value & 0x2000_0000) != 0;
            let sp_allowed = is_addsub_ext && (start == 5 || !sets_flags);
            Some((kind, sp_allowed))
        }
        8 => {
            let kind = gpr_kind_from_sf(desc);
            let sets_flags = (desc.value & 0x2000_0000) != 0;
            let sp_allowed = start == 5 || !sets_flags;
            Some((kind, sp_allowed))
        }
        9 => {
            let kind = gpr_kind_from_sf(desc);
            let is_logical_imm = (desc.value & 0x1f80_0000) == 0x1200_0000;
            let is_ands = (desc.value & 0x6000_0000) == 0x6000_0000;
            let sp_allowed = is_logical_imm && start == 0 && !is_ands;
            Some((kind, sp_allowed))
        }
        10 | 11 => {
            if (desc.value & 0xffff_f000) == 0xd503_2000 {
                return None;
            }
            Some((gpr_kind_from_sf(desc), false))
        }
        13 => Some((gpr_kind_from_sf(desc), false)),
        7 | 15 => Some((fp_simd_reg_kind(desc), false)),
        _ => None,
    }
}

fn gpr_kind_from_sf(desc: AssignmentDesc) -> RegKind {
    if (desc.mask & (1 << 31)) != 0 && (desc.value & (1 << 31)) == 0 {
        RegKind::W
    } else {
        RegKind::X
    }
}

fn fp_simd_reg_kind(desc: AssignmentDesc) -> RegKind {
    if (desc.mask & (0x3 << 22)) == (0x3 << 22) && (desc.value & 0x5f20_0000) == 0x1e20_0000 {
        match (desc.value >> 22) & 3 {
            0 => RegKind::S,
            1 => RegKind::D,
            3 => RegKind::H,
            _ => RegKind::V,
        }
    } else {
        RegKind::V
    }
}

fn ldst_reg_kind(desc: AssignmentDesc, start: u8) -> RegKind {
    let v = (desc.value >> 26) & 1;
    let size = (desc.value >> 30) & 3;
    let opc = (desc.value >> 22) & 3;
    let op0 = (desc.value >> 25) & 0xf;

    // Load/store pair (op0 == 4 or 6 with simm7).
    if matches!(op0, 4 | 6) && (desc.value & 0x3800_0000) == 0x2800_0000 {
        return if v == 1 {
            match size {
                0 => RegKind::S,
                1 => RegKind::D,
                _ => RegKind::Q,
            }
        } else if size == 0 || (size == 1 && desc.mnemonic == "ldpsw") {
            RegKind::W
        } else {
            RegKind::X
        };
    }

    // Load literal (PC-relative, bits 29:27 == 0b011 and bit 24 == 0).
    if matches!(op0, 12 | 14) && (desc.value & 0x3b00_0000) == 0x1800_0000 {
        return if v == 1 {
            match size {
                0 => RegKind::S,
                1 => RegKind::D,
                _ => RegKind::Q,
            }
        } else if size == 0 {
            RegKind::W
        } else {
            RegKind::X
        };
    }

    // Single-register load/store (bits 29:27 == 0b111, bit 25 == 0).
    if matches!(op0, 12 | 14) && (desc.value & 0x3a00_0000) == 0x3800_0000 && start == 0 {
        if v == 1 {
            return match (size, opc & 2) {
                (0, 0) => RegKind::B,
                (0, _) => RegKind::Q,
                (1, _) => RegKind::H,
                (2, _) => RegKind::S,
                _ => RegKind::D,
            };
        }
        return if size == 3
            || desc.mnemonic == "ldrsw"
            || (matches!(desc.mnemonic, "ldrsb" | "ldrsh") && opc == 2)
        {
            RegKind::X
        } else {
            RegKind::W
        };
    }

    if v == 1 {
        RegKind::V
    } else if size == 3 || start != 0 {
        RegKind::X
    } else {
        RegKind::W
    }
}

fn uimm12_scale_shift(value: u32) -> u8 {
    let v = (value >> 26) & 1;
    let opc = (value >> 22) & 3;
    match (value >> 30) & 3 {
        0 if v == 1 && (opc & 2) != 0 => 4,
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 3,
    }
}

fn simm7_scale_shift(desc: AssignmentDesc) -> u8 {
    if desc.mnemonic == "stgp" {
        return 4;
    }
    let v = (desc.value >> 26) & 1;
    let opc = (desc.value >> 30) & 3;
    if v == 1 {
        match opc {
            0 => 2,
            1 => 3,
            _ => 4,
        }
    } else if opc <= 1 {
        2
    } else {
        3
    }
}

fn field_mask(field: FieldSpec) -> u32 {
    (1_u32 << field.width) - 1
}

fn extract_field(word: u32, field: FieldSpec) -> u32 {
    (word >> field.start) & field_mask(field)
}

fn insert_field(
    word: &mut u32,
    desc: AssignmentDesc,
    field: FieldSpec,
    raw: u32,
    what: &'static str,
) -> Result<()> {
    let max = field_mask(field);
    if raw > max {
        return Err(Error::ValueOutOfRange(what));
    }
    let fixed_mask = (desc.mask >> field.start) & max;
    let fixed_val = (desc.value >> field.start) & max;
    if (raw & fixed_mask) != fixed_val {
        return Err(Error::ValueOutOfRange("aarch64 fixed field bits"));
    }
    *word |= raw << field.start;
    Ok(())
}

fn decode_slot(module: &mut AsmModule, word: u32, slot: Slot) -> Result<Operand> {
    match slot {
        Slot::Reg {
            field,
            kind,
            sp_allowed,
        } => Ok(Operand::Register(decode_reg(
            module,
            extract_field(word, field),
            kind,
            sp_allowed,
        )?)),
        Slot::Predicate { field } => {
            let idx = extract_field(word, field);
            let name = format!("p{idx}");
            Ok(Operand::Predicate(module.intern(&name)?))
        }
        Slot::Cond { field } => {
            let name = condition_name(extract_field(word, field))
                .ok_or(Error::ValueOutOfRange("aarch64 condition"))?;
            Ok(Operand::ConditionCode(module.intern(name)?))
        }
        Slot::Memory { base, offset, mode } => decode_memory_slot(module, word, base, offset, mode),
        Slot::ShiftReg {
            rm,
            shift_type,
            amount,
            kind,
        } => {
            let rm_reg = decode_reg(module, extract_field(word, rm), kind, false)?;
            let sh_name = shift_name(extract_field(word, shift_type));
            let amt = extract_field(word, amount);
            Ok(Operand::TargetSpecific {
                kind: module.intern("shift")?,
                fields: vec![
                    Operand::Register(rm_reg),
                    Operand::Opaque(module.intern(sh_name)?),
                    Operand::Immediate(Expr::Integer(i128::from(amt))),
                ],
            })
        }
        Slot::ExtendReg {
            rm,
            option,
            amount,
            kind,
        } => {
            let opt_raw = extract_field(word, option);
            let ext_name = extend_name(opt_raw);
            let rm_kind = if kind == RegKind::X && (opt_raw & 3) == 3 {
                RegKind::X
            } else {
                RegKind::W
            };
            let rm_reg = decode_reg(module, extract_field(word, rm), rm_kind, false)?;
            let amt = extract_field(word, amount);
            Ok(Operand::TargetSpecific {
                kind: module.intern("extend")?,
                fields: vec![
                    Operand::Register(rm_reg),
                    Operand::Opaque(module.intern(ext_name)?),
                    Operand::Immediate(Expr::Integer(i128::from(amt))),
                ],
            })
        }
        Slot::ShiftImm12 { imm12, shift } => {
            let imm = extract_field(word, imm12);
            let sh = extract_field(word, shift);
            if sh == 0 {
                Ok(Operand::Immediate(Expr::Integer(i128::from(imm))))
            } else {
                Ok(Operand::TargetSpecific {
                    kind: module.intern("shift")?,
                    fields: vec![
                        Operand::Immediate(Expr::Integer(i128::from(imm))),
                        Operand::Opaque(module.intern("lsl")?),
                        Operand::Immediate(Expr::Integer(12)),
                    ],
                })
            }
        }
        Slot::Imm { field } => Ok(Operand::Immediate(Expr::Integer(i128::from(
            extract_field(word, field),
        )))),
    }
}

fn decode_memory_slot(
    module: &mut AsmModule,
    word: u32,
    base: FieldSpec,
    offset: MemOffset,
    mode: MemAddrMode,
) -> Result<Operand> {
    let base_reg = decode_reg(module, extract_field(word, base), RegKind::X, true)?;
    let mut mem = MemoryOperand {
        base: Some(base_reg),
        index: None,
        scale: 1,
        displacement: None,
    };
    match offset {
        MemOffset::None => {}
        MemOffset::Uimm12 { field, shift } => {
            let raw = extract_field(word, field);
            if raw != 0 {
                mem.displacement = Some(Expr::Integer(i128::from(raw) << u32::from(shift)));
            }
        }
        MemOffset::Simm9 { field } => {
            let val = sign_extend(extract_field(word, field), 9);
            if val != 0 {
                mem.displacement = Some(Expr::Integer(val));
            }
        }
        MemOffset::Simm7 { field, shift } => {
            let val = sign_extend(extract_field(word, field), 7) << u32::from(shift);
            if val != 0 {
                mem.displacement = Some(Expr::Integer(val));
            }
        }
        MemOffset::IndexReg { field, kind } => {
            mem.index = Some(decode_reg(module, extract_field(word, field), kind, false)?);
        }
    }
    let mem_op = Operand::Memory(mem);
    match mode {
        MemAddrMode::Offset => Ok(mem_op),
        MemAddrMode::PreIndex => Ok(Operand::TargetSpecific {
            kind: module.intern("pre_index")?,
            fields: vec![mem_op],
        }),
        MemAddrMode::PostIndex => Ok(Operand::TargetSpecific {
            kind: module.intern("post_index")?,
            fields: vec![mem_op],
        }),
    }
}

fn encode_slot(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc,
    slot: Slot,
    op: &Operand,
) -> Result<()> {
    match slot {
        Slot::Reg {
            field,
            kind,
            sp_allowed,
        } => {
            let raw = encode_reg_operand(module, op, kind, sp_allowed)?;
            insert_field(word, desc, field, raw, "aarch64 register")
        }
        Slot::Predicate { field } => {
            let raw = encode_predicate(module, op)?;
            insert_field(word, desc, field, raw, "aarch64 predicate")
        }
        Slot::Cond { field } => {
            let Operand::ConditionCode(sym) = op else {
                return Err(Error::Malformed("aarch64 condition operand"));
            };
            let code = condition_code(module.resolve(*sym)?)
                .ok_or(Error::Unsupported("aarch64 condition code"))?;
            insert_field(word, desc, field, code, "aarch64 condition")
        }
        Slot::Memory { base, offset, mode } => {
            encode_memory_slot(module, word, desc, base, offset, mode, op)
        }
        Slot::ShiftReg {
            rm,
            shift_type,
            amount,
            kind,
        } => encode_shift_reg(module, word, desc, rm, shift_type, amount, kind, op),
        Slot::ExtendReg {
            rm,
            option,
            amount,
            kind,
        } => encode_extend_reg(module, word, desc, rm, option, amount, kind, op),
        Slot::ShiftImm12 { imm12, shift } => {
            encode_shift_imm12(module, word, desc, imm12, shift, op)
        }
        Slot::Imm { field } => {
            let max = field_mask(field);
            let raw = unsigned_immediate(module, op, max, "aarch64 field")?;
            insert_field(word, desc, field, raw, "aarch64 field")
        }
    }
}

fn encode_memory_slot(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc,
    base: FieldSpec,
    offset: MemOffset,
    mode: MemAddrMode,
    op: &Operand,
) -> Result<()> {
    let mem = unwrap_memory_mode(module, op, mode)?;
    if mem.scale != 1 {
        return Err(Error::ValueOutOfRange("aarch64 memory scale"));
    }
    let Some(base_reg) = mem.base else {
        return Err(Error::Malformed("aarch64 memory base"));
    };
    let base_raw = encode_reg_struct(module, &base_reg, RegKind::X, true)?;
    insert_field(word, desc, base, base_raw, "aarch64 memory base")?;

    match offset {
        MemOffset::None => {
            if mem.index.is_some() || mem.displacement.is_some() {
                return Err(Error::Malformed("aarch64 base-only memory operand"));
            }
            Ok(())
        }
        MemOffset::Uimm12 { field, shift } => {
            if mem.index.is_some() {
                return Err(Error::Malformed("aarch64 immediate memory operand"));
            }
            let disp = mem_displacement(mem.displacement.as_ref())?;
            let step = 1_i128 << u32::from(shift);
            if disp < 0 || disp % step != 0 {
                return Err(Error::ValueOutOfRange("aarch64 memory offset"));
            }
            let raw = u32::try_from(disp / step)
                .map_err(|_| Error::ValueOutOfRange("aarch64 memory offset"))?;
            insert_field(word, desc, field, raw, "aarch64 memory offset")
        }
        MemOffset::Simm9 { field } => {
            if mem.index.is_some() {
                return Err(Error::Malformed("aarch64 immediate memory operand"));
            }
            let disp = mem_displacement(mem.displacement.as_ref())?;
            let raw = encode_signed_bits(disp, 9, "aarch64 memory simm9")?;
            insert_field(word, desc, field, raw, "aarch64 memory simm9")
        }
        MemOffset::Simm7 { field, shift } => {
            if mem.index.is_some() {
                return Err(Error::Malformed("aarch64 immediate memory operand"));
            }
            let disp = mem_displacement(mem.displacement.as_ref())?;
            let step = 1_i128 << u32::from(shift);
            if disp % step != 0 {
                return Err(Error::ValueOutOfRange("aarch64 memory simm7"));
            }
            let raw = encode_signed_bits(disp / step, 7, "aarch64 memory simm7")?;
            insert_field(word, desc, field, raw, "aarch64 memory simm7")
        }
        MemOffset::IndexReg { field, kind } => {
            if mem.displacement.is_some() {
                return Err(Error::Malformed("aarch64 register-index memory operand"));
            }
            let Some(index_reg) = mem.index else {
                return Err(Error::Malformed("aarch64 memory index register"));
            };
            let idx_raw = encode_reg_struct(module, &index_reg, kind, false)?;
            insert_field(word, desc, field, idx_raw, "aarch64 memory index")
        }
    }
}

fn unwrap_memory_mode<'a>(
    module: &AsmModule,
    op: &'a Operand,
    mode: MemAddrMode,
) -> Result<&'a MemoryOperand> {
    match mode {
        MemAddrMode::Offset => match op {
            Operand::Memory(mem) => Ok(mem),
            _ => Err(Error::Malformed("aarch64 memory operand")),
        },
        MemAddrMode::PreIndex | MemAddrMode::PostIndex => {
            let expected = if mode == MemAddrMode::PreIndex {
                "pre_index"
            } else {
                "post_index"
            };
            let Operand::TargetSpecific { kind, fields } = op else {
                return Err(Error::Malformed("aarch64 indexed memory operand"));
            };
            if !module.resolve(*kind)?.eq_ignore_ascii_case(expected) || fields.len() != 1 {
                return Err(Error::Malformed("aarch64 indexed memory operand"));
            }
            let Operand::Memory(mem) = operand(fields, 0)? else {
                return Err(Error::Malformed("aarch64 indexed memory operand"));
            };
            Ok(mem)
        }
    }
}

fn mem_displacement(expr: Option<&Expr>) -> Result<i128> {
    match expr {
        None => Ok(0),
        Some(Expr::Integer(value)) => Ok(*value),
        Some(_) => Err(Error::Unsupported("aarch64 symbolic memory offset")),
    }
}

fn encode_signed_bits(value: i128, bits: u8, what: &'static str) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&value) {
        return Err(Error::ValueOutOfRange(what));
    }
    let mask = (1_i128 << bits) - 1;
    u32::try_from(value & mask)
        .ok()
        .ok_or(Error::ValueOutOfRange(what))
}

#[expect(
    clippy::too_many_arguments,
    reason = "all encoding parameters represent distinct hardware bitfields of the shifted-register slot"
)]
fn encode_shift_reg(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc,
    rm: FieldSpec,
    shift_type: FieldSpec,
    amount: FieldSpec,
    kind: RegKind,
    op: &Operand,
) -> Result<()> {
    if let Operand::Register(_) = op {
        let rm_raw = encode_reg_operand(module, op, kind, false)?;
        insert_field(word, desc, rm, rm_raw, "aarch64 shift register")?;
        insert_field(word, desc, shift_type, 0, "aarch64 shift type")?;
        return insert_field(word, desc, amount, 0, "aarch64 shift amount");
    }
    let Operand::TargetSpecific { kind: tag, fields } = op else {
        return Err(Error::Malformed("aarch64 shift operand"));
    };
    if !module.resolve(*tag)?.eq_ignore_ascii_case("shift") || fields.len() != 3 {
        return Err(Error::Malformed("aarch64 shift operand"));
    }
    let rm_raw = encode_reg_operand(module, operand(fields, 0)?, kind, false)?;
    let Operand::Opaque(sh_sym) = operand(fields, 1)? else {
        return Err(Error::Malformed("aarch64 shift kind"));
    };
    let sh_raw =
        shift_code(module.resolve(*sh_sym)?).ok_or(Error::Unsupported("aarch64 shift kind"))?;
    let amt_raw = unsigned_immediate(
        module,
        operand(fields, 2)?,
        field_mask(amount),
        "aarch64 shift amount",
    )?;
    insert_field(word, desc, rm, rm_raw, "aarch64 shift register")?;
    insert_field(word, desc, shift_type, sh_raw, "aarch64 shift type")?;
    insert_field(word, desc, amount, amt_raw, "aarch64 shift amount")
}

#[expect(
    clippy::too_many_arguments,
    reason = "all encoding parameters represent distinct hardware bitfields of the extended-register slot"
)]
fn encode_extend_reg(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc,
    rm: FieldSpec,
    option: FieldSpec,
    amount: FieldSpec,
    kind: RegKind,
    op: &Operand,
) -> Result<()> {
    let Operand::TargetSpecific { kind: tag, fields } = op else {
        return Err(Error::Malformed("aarch64 extend operand"));
    };
    if !module.resolve(*tag)?.eq_ignore_ascii_case("extend") || fields.len() != 3 {
        return Err(Error::Malformed("aarch64 extend operand"));
    }
    let Operand::Opaque(ext_sym) = operand(fields, 1)? else {
        return Err(Error::Malformed("aarch64 extend kind"));
    };
    let opt_raw =
        extend_code(module.resolve(*ext_sym)?).ok_or(Error::Unsupported("aarch64 extend kind"))?;
    let rm_kind = if kind == RegKind::X && (opt_raw & 3) == 3 {
        RegKind::X
    } else {
        RegKind::W
    };
    let rm_raw = encode_reg_operand(module, operand(fields, 0)?, rm_kind, false)?;
    let amt_raw = unsigned_immediate(
        module,
        operand(fields, 2)?,
        field_mask(amount),
        "aarch64 extend amount",
    )?;
    insert_field(word, desc, rm, rm_raw, "aarch64 extend register")?;
    insert_field(word, desc, option, opt_raw, "aarch64 extend option")?;
    insert_field(word, desc, amount, amt_raw, "aarch64 extend amount")
}

fn encode_shift_imm12(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc,
    imm12: FieldSpec,
    shift: FieldSpec,
    op: &Operand,
) -> Result<()> {
    if let Operand::TargetSpecific { kind, fields } = op
        && module.resolve(*kind)?.eq_ignore_ascii_case("shift")
    {
        if fields.len() != 3 {
            return Err(Error::Malformed("aarch64 shifted immediate"));
        }
        let Operand::Opaque(sh_sym) = operand(fields, 1)? else {
            return Err(Error::Malformed("aarch64 shifted immediate"));
        };
        if !module.resolve(*sh_sym)?.eq_ignore_ascii_case("lsl") {
            return Err(Error::Unsupported("aarch64 shifted immediate kind"));
        }
        let sh_amt = immediate_value(module, operand(fields, 2)?, "aarch64 imm12 shift")?;
        let sh_bit = match sh_amt {
            0 => 0,
            12 => 1,
            _ => return Err(Error::ValueOutOfRange("aarch64 imm12 shift")),
        };
        let imm_raw = unsigned_immediate(
            module,
            operand(fields, 0)?,
            field_mask(imm12),
            "aarch64 imm12",
        )?;
        insert_field(word, desc, imm12, imm_raw, "aarch64 imm12")?;
        return insert_field(word, desc, shift, sh_bit, "aarch64 imm12 shift");
    }
    let imm_raw = unsigned_immediate(module, op, field_mask(imm12), "aarch64 imm12")?;
    insert_field(word, desc, imm12, imm_raw, "aarch64 imm12")?;
    insert_field(word, desc, shift, 0, "aarch64 imm12 shift")
}

fn decode_reg(
    module: &mut AsmModule,
    index: u32,
    kind: RegKind,
    sp_allowed: bool,
) -> Result<Register> {
    let (prefix, class) = kind.prefix_and_class();
    let name = match (kind, index) {
        (RegKind::W, 31) => {
            if sp_allowed {
                alloc::string::String::from("wsp")
            } else {
                alloc::string::String::from("wzr")
            }
        }
        (RegKind::X, 31) => {
            if sp_allowed {
                alloc::string::String::from("sp")
            } else {
                alloc::string::String::from("xzr")
            }
        }
        _ => format!("{prefix}{index}"),
    };
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class)?),
        index: u16::try_from(index).ok(),
    })
}

fn encode_reg_operand(
    module: &AsmModule,
    op: &Operand,
    kind: RegKind,
    sp_allowed: bool,
) -> Result<u32> {
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("aarch64 register operand"));
    };
    encode_reg_struct(module, reg, kind, sp_allowed)
}

fn encode_reg_struct(
    module: &AsmModule,
    reg: &Register,
    expected_kind: RegKind,
    sp_allowed: bool,
) -> Result<u32> {
    let name = module.resolve(reg.name)?;
    let (parsed_kind, index, is_sp) =
        parse_typed_reg(name).ok_or(Error::Unsupported("aarch64 register"))?;
    if parsed_kind != expected_kind {
        return Err(Error::Malformed("aarch64 register class mismatch"));
    }
    if index == 31 && matches!(expected_kind, RegKind::W | RegKind::X) && is_sp != sp_allowed {
        return Err(Error::ValueOutOfRange("aarch64 sp/zr mismatch"));
    }
    if let Some(explicit) = reg.index
        && u32::from(explicit) != index
    {
        return Err(Error::Malformed("aarch64 register index mismatch"));
    }
    if let Some(class_sym) = reg.class {
        let (_, expected_class) = expected_kind.prefix_and_class();
        if !module
            .resolve(class_sym)?
            .eq_ignore_ascii_case(expected_class)
        {
            return Err(Error::Malformed("aarch64 register class mismatch"));
        }
    }
    Ok(index)
}

fn parse_typed_reg(name: &str) -> Option<(RegKind, u32, bool)> {
    let name = name.trim_start_matches(['%', '$']);
    if name.eq_ignore_ascii_case("sp") {
        return Some((RegKind::X, 31, true));
    }
    if name.eq_ignore_ascii_case("wsp") {
        return Some((RegKind::W, 31, true));
    }
    if name.eq_ignore_ascii_case("xzr") {
        return Some((RegKind::X, 31, false));
    }
    if name.eq_ignore_ascii_case("wzr") {
        return Some((RegKind::W, 31, false));
    }
    let mut chars = name.chars();
    let prefix = chars.next()?.to_ascii_lowercase();
    let rest = chars.as_str();
    let (kind, max) = match prefix {
        'w' => (RegKind::W, 30),
        'x' => (RegKind::X, 30),
        'b' => (RegKind::B, 31),
        'h' => (RegKind::H, 31),
        's' => (RegKind::S, 31),
        'd' => (RegKind::D, 31),
        'q' => (RegKind::Q, 31),
        'v' => (RegKind::V, 31),
        'z' => (RegKind::Z, 31),
        _ => return None,
    };
    let index = rest.parse::<u32>().ok()?;
    (index <= max).then_some((kind, index, false))
}

fn encode_predicate(module: &AsmModule, op: &Operand) -> Result<u32> {
    let Operand::Predicate(sym) = op else {
        return Err(Error::Malformed("aarch64 predicate operand"));
    };
    let name = module.resolve(*sym)?;
    let rest = name
        .strip_prefix('p')
        .or_else(|| name.strip_prefix('P'))
        .ok_or(Error::Unsupported("aarch64 predicate"))?;
    let idx = rest
        .parse::<u32>()
        .map_err(|_| Error::Unsupported("aarch64 predicate"))?;
    if idx > 7 {
        return Err(Error::ValueOutOfRange("aarch64 predicate"));
    }
    Ok(idx)
}

const fn shift_name(value: u32) -> &'static str {
    match value & 3 {
        0 => "lsl",
        1 => "lsr",
        2 => "asr",
        _ => "ror",
    }
}

fn shift_code(name: &str) -> Option<u32> {
    if name.eq_ignore_ascii_case("lsl") {
        Some(0)
    } else if name.eq_ignore_ascii_case("lsr") {
        Some(1)
    } else if name.eq_ignore_ascii_case("asr") {
        Some(2)
    } else if name.eq_ignore_ascii_case("ror") {
        Some(3)
    } else {
        None
    }
}

const fn extend_name(value: u32) -> &'static str {
    match value & 7 {
        0 => "uxtb",
        1 => "uxth",
        2 => "uxtw",
        3 => "uxtx",
        4 => "sxtb",
        5 => "sxth",
        6 => "sxtw",
        _ => "sxtx",
    }
}

fn extend_code(name: &str) -> Option<u32> {
    (0..8).find(|&code| extend_name(code).eq_ignore_ascii_case(name))
}
