use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

use crate::tables::{
    A32_TABLE, AssignmentDesc16, AssignmentDesc32, FieldSpec, T16_TABLE, T32_TABLE,
};
use crate::{
    A32_TABLE_OPCODE_BASE, COND_AL, CONDITION_SUFFIXES, ShiftKind, T16_TABLE_OPCODE_BASE,
    T32_TABLE_OPCODE_BASE, condition_by_name, condition_name, expect_operands, halfword_bytes,
    immediate_u16, immediate_u32, operand, register, register_index, register_struct,
    shift_kind_from_bits, shift_kind_operand, strip_suffix_ignore_ascii_case, thumb_word_bytes,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableKind {
    A32,
    T32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VfpRegKind {
    S,
    D,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemMode {
    Offset,
    PreIndex,
    PostIndex,
}

#[derive(Debug, Clone, Copy)]
enum Mem32Offset {
    Uimm {
        field: FieldSpec,
        u_bit: Option<FieldSpec>,
        neg_only: bool,
        scale: u8,
    },
    SplitUimm8 {
        hi4: FieldSpec,
        lo4: FieldSpec,
        u_bit: FieldSpec,
    },
    ScaledIndex {
        rm: FieldSpec,
        shift2: FieldSpec,
    },
    ShiftedIndex {
        rm: FieldSpec,
        shift_type: FieldSpec,
        imm5: FieldSpec,
        u_bit: FieldSpec,
    },
    RegIndex {
        rm: FieldSpec,
        u_bit: FieldSpec,
    },
}

#[derive(Debug, Clone, Copy)]
enum Slot32 {
    CoreReg {
        field: FieldSpec,
    },
    VfpReg {
        lo4: FieldSpec,
        hi1: FieldSpec,
        kind: VfpRegKind,
    },
    Cond {
        field: FieldSpec,
        optional: bool,
    },
    Memory {
        base: Option<FieldSpec>,
        offset: Mem32Offset,
        mode: MemMode,
    },
    ShiftImm {
        rm: FieldSpec,
        shift_type: FieldSpec,
        imm_hi: FieldSpec,
        imm_lo: Option<FieldSpec>,
    },
    ShiftReg {
        rm: FieldSpec,
        shift_type: FieldSpec,
        rs: FieldSpec,
    },
    Imm {
        field: FieldSpec,
    },
}

pub(crate) fn encode_table32_by_opcode(
    module: &AsmModule,
    kind: TableKind,
    opcode: u32,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<u32> {
    let (table, base) = table_for_kind(kind);
    let Some((_, desc)) = (base..).zip(table.iter()).find(|(code, _)| *code == opcode) else {
        return Err(Error::Unsupported("arm table opcode"));
    };
    if !desc.mnemonic.eq_ignore_ascii_case(mnemonic) && desc.name != mnemonic {
        return Err(Error::Malformed("arm table mnemonic mismatch"));
    }
    encode_table32_desc(module, kind, *desc, operands, None)
}

pub(crate) fn encode_a32_by_name(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<u32> {
    if let Some(desc) = A32_TABLE.iter().find(|desc| desc.name == mnemonic) {
        return encode_table32_desc(module, TableKind::A32, *desc, operands, None);
    }
    for desc in A32_TABLE {
        if desc.mnemonic.eq_ignore_ascii_case(mnemonic)
            && let Ok(word) = encode_table32_desc(module, TableKind::A32, *desc, operands, None)
        {
            return Ok(word);
        }
    }
    for &(suffix, cond) in CONDITION_SUFFIXES {
        if let Some(base) = strip_suffix_ignore_ascii_case(mnemonic, suffix) {
            for desc in A32_TABLE {
                if desc.mnemonic.eq_ignore_ascii_case(base)
                    && let Ok(word) =
                        encode_table32_desc(module, TableKind::A32, *desc, operands, Some(cond))
                {
                    return Ok(word);
                }
            }
        }
    }
    Err(Error::Unsupported("arm instruction"))
}

pub(crate) fn encode_thumb_by_name(
    module: &AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Vec<u8>> {
    if let Some(desc) = T16_TABLE.iter().find(|desc| desc.name == mnemonic) {
        return Ok(halfword_bytes(
            module,
            encode_table16_desc(module, *desc, operands)?,
        ));
    }
    if let Some(desc) = T32_TABLE.iter().find(|desc| desc.name == mnemonic) {
        return Ok(thumb_word_bytes(
            encode_table32_desc(module, TableKind::T32, *desc, operands, None)?,
            module,
        ));
    }
    for desc in T16_TABLE {
        if desc.mnemonic.eq_ignore_ascii_case(mnemonic)
            && let Ok(halfword) = encode_table16_desc(module, *desc, operands)
        {
            return Ok(halfword_bytes(module, halfword));
        }
    }
    for desc in T32_TABLE {
        if desc.mnemonic.eq_ignore_ascii_case(mnemonic)
            && let Ok(word) = encode_table32_desc(module, TableKind::T32, *desc, operands, None)
        {
            return Ok(thumb_word_bytes(word, module));
        }
    }
    Err(Error::Unsupported("thumb instruction"))
}

pub(crate) fn encode_table16_by_opcode(
    module: &AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<u16> {
    let Some((_, desc)) = (T16_TABLE_OPCODE_BASE..)
        .zip(T16_TABLE.iter())
        .find(|(code, _)| *code == opcode)
    else {
        return Err(Error::Unsupported("thumb16 table opcode"));
    };
    if !desc.mnemonic.eq_ignore_ascii_case(mnemonic) && desc.name != mnemonic {
        return Err(Error::Malformed("thumb16 table mnemonic mismatch"));
    }
    encode_table16_desc(module, *desc, operands)
}

pub(crate) fn decode_table32(
    module: &mut AsmModule,
    kind: TableKind,
    word: u32,
    bytes: Vec<u8>,
) -> Result<Option<(Instruction, usize)>> {
    let (table, base) = table_for_kind(kind);
    let Some((opcode, desc)) = (base..)
        .zip(table.iter())
        .find(|(_, desc)| (word & desc.mask) == desc.value)
    else {
        return Ok(None);
    };
    let mut operands = Vec::new();
    for slot in plan_slots32(kind, *desc) {
        if let Some(op) = decode_slot32(module, word, slot)? {
            operands.push(op);
        }
    }
    let mut instruction = Instruction::new(opcode, module.intern(desc.mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes,
        canonical: true,
    });
    Ok(Some((instruction, 4)))
}

pub(crate) fn decode_table16(
    module: &mut AsmModule,
    halfword: u16,
    bytes: Vec<u8>,
) -> Result<Option<(Instruction, usize)>> {
    let Some((opcode, desc)) = (T16_TABLE_OPCODE_BASE..)
        .zip(T16_TABLE.iter())
        .find(|(_, desc)| (halfword & desc.mask) == desc.value)
    else {
        return Ok(None);
    };
    let operands = decode_t16_operands(module, *desc, halfword)?;
    let mut instruction = Instruction::new(opcode, module.intern(desc.mnemonic)?);
    instruction.operands = operands;
    instruction.encoding = Some(InstructionEncoding {
        bytes,
        canonical: true,
    });
    Ok(Some((instruction, 2)))
}

pub(crate) fn encode_table32_desc(
    module: &AsmModule,
    kind: TableKind,
    desc: AssignmentDesc32,
    operands: &[Operand],
    suffix_cond: Option<u8>,
) -> Result<u32> {
    let slots = plan_slots32(kind, desc);
    let has_opt_cond = matches!(slots.last(), Some(Slot32::Cond { optional: true, .. }));
    if !has_opt_cond && suffix_cond.is_some() {
        return Err(Error::Unsupported("unconditional arm instruction"));
    }

    let (body_slots, cond_slot) = if has_opt_cond {
        let split = slots.len().saturating_sub(1);
        (slots.get(..split).unwrap_or(&[]), slots.get(split).copied())
    } else {
        (slots.as_slice(), None)
    };

    let (body_ops, cond_val) = if cond_slot.is_some() {
        if operands.len() == body_slots.len() + 1 {
            let cond_op = operand(operands, body_slots.len())?;
            let explicit = decode_cond_operand(module, cond_op)?;
            if let Some(from_suffix) = suffix_cond
                && u32::from(from_suffix) != explicit
            {
                return Err(Error::Malformed("conflicting arm condition codes"));
            }
            (operands.get(..body_slots.len()).unwrap_or(&[]), explicit)
        } else {
            expect_operands(operands, body_slots.len(), "arm table instruction")?;
            (operands, u32::from(suffix_cond.unwrap_or(COND_AL)))
        }
    } else {
        expect_operands(operands, body_slots.len(), "arm table instruction")?;
        (operands, 0)
    };

    let mut word = desc.value;
    for (&slot, op) in body_slots.iter().zip(body_ops.iter()) {
        encode_slot32(module, &mut word, desc, slot, op)?;
    }
    if let Some(Slot32::Cond { field, .. }) = cond_slot {
        insert_field32(&mut word, desc, field, cond_val, "arm condition")?;
    }
    Ok(word)
}

const fn table_for_kind(kind: TableKind) -> (&'static [AssignmentDesc32], u32) {
    match kind {
        TableKind::A32 => (A32_TABLE, A32_TABLE_OPCODE_BASE),
        TableKind::T32 => (T32_TABLE, T32_TABLE_OPCODE_BASE),
    }
}

fn find_field(fields: &[FieldSpec], start: u8, width: u8) -> Option<(usize, FieldSpec)> {
    fields
        .iter()
        .copied()
        .enumerate()
        .find(|(_, f)| f.start == start && f.width == width)
}

fn mark(consumed: &mut u16, idx: usize) {
    *consumed |= 1_u16 << idx;
}

fn is_marked(consumed: u16, idx: usize) -> bool {
    (consumed & (1_u16 << idx)) != 0
}

fn plan_slots32(kind: TableKind, desc: AssignmentDesc32) -> Vec<Slot32> {
    let fields = desc.fields();
    let mut consumed = 0_u16;
    let mut slots = Vec::with_capacity(fields.len());

    let cond_slot = detect_cond32(kind, desc, fields, &mut consumed);
    let mem_slot = detect_memory32(kind, desc, fields, &mut consumed);
    let shift_imm = detect_shift_imm32(kind, fields, &mut consumed);
    let shift_reg = detect_shift_reg32(kind, desc, fields, &mut consumed);

    let vfp_slots = detect_vfp_regs32(desc, fields, &mut consumed);
    slots.extend(vfp_slots);

    // For T32 shifted-register data processing, place Rd (8,4) before Rn (16,4) to match ARM UAL.
    if kind == TableKind::T32
        && shift_imm.is_some()
        && let Some((rd_i, rd)) = find_field(fields, 8, 4)
    {
        mark(&mut consumed, rd_i);
        slots.push(Slot32::CoreReg { field: rd });
    }

    for (idx, &field) in fields.iter().enumerate() {
        if is_marked(consumed, idx) {
            continue;
        }
        slots.push(classify_plain32(desc, field));
    }

    if let Some(slot) = mem_slot {
        slots.push(slot);
    }
    if let Some(slot) = shift_imm {
        slots.push(slot);
    }
    if let Some(slot) = shift_reg {
        slots.push(slot);
    }
    if let Some(slot) = cond_slot {
        slots.push(slot);
    }

    slots
}

fn detect_cond32(
    kind: TableKind,
    desc: AssignmentDesc32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot32> {
    match kind {
        TableKind::A32 => {
            let (idx, field) = find_field(fields, 28, 4)?;
            mark(consumed, idx);
            Some(Slot32::Cond {
                field,
                optional: true,
            })
        }
        TableKind::T32 => {
            if desc.mnemonic == "b"
                && let Some((idx, field)) = find_field(fields, 22, 4)
            {
                mark(consumed, idx);
                return Some(Slot32::Cond {
                    field,
                    optional: false,
                });
            }
            None
        }
    }
}

fn detect_memory32(
    kind: TableKind,
    desc: AssignmentDesc32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot32> {
    if matches!(desc.mnemonic, "vldr" | "vstr") {
        let (u_i, u_bit) = find_field(fields, 23, 1)?;
        let (imm_i, field) = find_field(fields, 0, 8)?;
        let base = find_field(fields, 16, 4).map(|(b_i, base_f)| {
            mark(consumed, b_i);
            base_f
        });
        mark(consumed, u_i);
        mark(consumed, imm_i);
        return Some(Slot32::Memory {
            base,
            offset: Mem32Offset::Uimm {
                field,
                u_bit: Some(u_bit),
                neg_only: false,
                scale: 4,
            },
            mode: MemMode::Offset,
        });
    }

    match kind {
        TableKind::A32 => detect_a32_memory(desc, fields, consumed),
        TableKind::T32 => detect_t32_memory(desc, fields, consumed),
    }
}

fn detect_a32_memory(
    desc: AssignmentDesc32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot32> {
    let is_word_byte = matches!(
        desc.mnemonic,
        "ldr"
            | "str"
            | "ldrb"
            | "strb"
            | "ldrt"
            | "strt"
            | "ldrbt"
            | "strbt"
            | "pld"
            | "pldw"
            | "pli"
    );
    let is_half_double = matches!(
        desc.mnemonic,
        "ldrh"
            | "strh"
            | "ldrsb"
            | "ldrsh"
            | "ldrd"
            | "strd"
            | "ldrht"
            | "strht"
            | "ldrsbt"
            | "ldrsht"
    );
    if !is_word_byte && !is_half_double {
        return None;
    }
    let (b_i, base) = find_field(fields, 16, 4)?;
    let (u_i, u_bit) = find_field(fields, 23, 1)?;
    let mode = a32_mem_mode(desc.value);

    if is_word_byte {
        if let Some((off_i, field)) = find_field(fields, 0, 12) {
            mark(consumed, b_i);
            mark(consumed, u_i);
            mark(consumed, off_i);
            return Some(Slot32::Memory {
                base: Some(base),
                offset: Mem32Offset::Uimm {
                    field,
                    u_bit: Some(u_bit),
                    neg_only: false,
                    scale: 1,
                },
                mode,
            });
        }
        if let (Some((rm_i, rm)), Some((st_i, shift_type)), Some((am_i, imm5))) = (
            find_field(fields, 0, 4),
            find_field(fields, 5, 2),
            find_field(fields, 7, 5),
        ) {
            mark(consumed, b_i);
            mark(consumed, u_i);
            mark(consumed, rm_i);
            mark(consumed, st_i);
            mark(consumed, am_i);
            return Some(Slot32::Memory {
                base: Some(base),
                offset: Mem32Offset::ShiftedIndex {
                    rm,
                    shift_type,
                    imm5,
                    u_bit,
                },
                mode,
            });
        }
        return None;
    }

    if let (Some((hi_i, hi4)), Some((lo_i, lo4))) =
        (find_field(fields, 8, 4), find_field(fields, 0, 4))
    {
        mark(consumed, b_i);
        mark(consumed, u_i);
        mark(consumed, hi_i);
        mark(consumed, lo_i);
        return Some(Slot32::Memory {
            base: Some(base),
            offset: Mem32Offset::SplitUimm8 { hi4, lo4, u_bit },
            mode,
        });
    }
    let (rm_i, rm) = find_field(fields, 0, 4)?;
    mark(consumed, b_i);
    mark(consumed, u_i);
    mark(consumed, rm_i);
    Some(Slot32::Memory {
        base: Some(base),
        offset: Mem32Offset::RegIndex { rm, u_bit },
        mode,
    })
}

fn is_t32_single_mem_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "ldr"
            | "str"
            | "ldrb"
            | "strb"
            | "ldrh"
            | "strh"
            | "ldrsb"
            | "ldrsh"
            | "ldrt"
            | "strt"
            | "ldrbt"
            | "strbt"
            | "ldrht"
            | "strht"
            | "ldrsbt"
            | "ldrsht"
    )
}

fn detect_t32_memory(
    desc: AssignmentDesc32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot32> {
    if matches!(desc.mnemonic, "ldrd" | "strd") {
        let (b_i, base) = find_field(fields, 16, 4)?;
        let (u_i, u_bit) = find_field(fields, 23, 1)?;
        let (imm_i, field) = find_field(fields, 0, 8)?;
        mark(consumed, b_i);
        mark(consumed, u_i);
        mark(consumed, imm_i);
        return Some(Slot32::Memory {
            base: Some(base),
            offset: Mem32Offset::Uimm {
                field,
                u_bit: Some(u_bit),
                neg_only: false,
                scale: 4,
            },
            mode: a32_mem_mode(desc.value),
        });
    }
    if !is_t32_single_mem_mnemonic(desc.mnemonic) {
        return None;
    }
    let (b_i, base) = find_field(fields, 16, 4)?;
    if let (Some((rm_i, rm)), Some((sh_i, shift2))) =
        (find_field(fields, 0, 4), find_field(fields, 4, 2))
    {
        mark(consumed, b_i);
        mark(consumed, rm_i);
        mark(consumed, sh_i);
        return Some(Slot32::Memory {
            base: Some(base),
            offset: Mem32Offset::ScaledIndex { rm, shift2 },
            mode: MemMode::Offset,
        });
    }
    if let Some((off_i, field)) = find_field(fields, 0, 12) {
        mark(consumed, b_i);
        mark(consumed, off_i);
        return Some(Slot32::Memory {
            base: Some(base),
            offset: Mem32Offset::Uimm {
                field,
                u_bit: None,
                neg_only: false,
                scale: 1,
            },
            mode: MemMode::Offset,
        });
    }
    let (off_i, field) = find_field(fields, 0, 8)?;
    mark(consumed, b_i);
    mark(consumed, off_i);
    if let Some((u_i, u_bit)) = find_field(fields, 9, 1) {
        mark(consumed, u_i);
        let mode = if (desc.value & 0x0000_0400) != 0 {
            MemMode::PreIndex
        } else {
            MemMode::PostIndex
        };
        return Some(Slot32::Memory {
            base: Some(base),
            offset: Mem32Offset::Uimm {
                field,
                u_bit: Some(u_bit),
                neg_only: false,
                scale: 1,
            },
            mode,
        });
    }
    let neg_only = (desc.value & 0x0000_0200) == 0;
    Some(Slot32::Memory {
        base: Some(base),
        offset: Mem32Offset::Uimm {
            field,
            u_bit: None,
            neg_only,
            scale: 1,
        },
        mode: MemMode::Offset,
    })
}

const fn a32_mem_mode(value: u32) -> MemMode {
    let p = (value >> 24) & 1;
    let w = (value >> 21) & 1;
    match (p, w) {
        (1, 0) => MemMode::Offset,
        (1, _) => MemMode::PreIndex,
        _ => MemMode::PostIndex,
    }
}

fn detect_shift_imm32(kind: TableKind, fields: &[FieldSpec], consumed: &mut u16) -> Option<Slot32> {
    match kind {
        TableKind::A32 => {
            let (rm_i, rm) = find_field(fields, 0, 4)?;
            let (st_i, shift_type) = find_field(fields, 5, 2)?;
            let (am_i, imm_hi) = find_field(fields, 7, 5)?;
            if is_marked(*consumed, rm_i) {
                return None;
            }
            mark(consumed, rm_i);
            mark(consumed, st_i);
            mark(consumed, am_i);
            Some(Slot32::ShiftImm {
                rm,
                shift_type,
                imm_hi,
                imm_lo: None,
            })
        }
        TableKind::T32 => {
            let (rm_i, rm) = find_field(fields, 0, 4)?;
            let (st_i, shift_type) = find_field(fields, 4, 2)?;
            let (lo_i, imm_lo) = find_field(fields, 6, 2)?;
            let (hi_i, imm_hi) = find_field(fields, 12, 3)?;
            mark(consumed, rm_i);
            mark(consumed, st_i);
            mark(consumed, lo_i);
            mark(consumed, hi_i);
            Some(Slot32::ShiftImm {
                rm,
                shift_type,
                imm_hi,
                imm_lo: Some(imm_lo),
            })
        }
    }
}

fn detect_shift_reg32(
    kind: TableKind,
    desc: AssignmentDesc32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Option<Slot32> {
    if kind != TableKind::A32 || (desc.value & 0x0e00_0090) != 0x0000_0010 {
        return None;
    }
    let (rm_i, rm) = find_field(fields, 0, 4)?;
    let (st_i, shift_type) = find_field(fields, 5, 2)?;
    let (amt_i, rs) = find_field(fields, 8, 4)?;
    mark(consumed, rm_i);
    mark(consumed, st_i);
    mark(consumed, amt_i);
    Some(Slot32::ShiftReg { rm, shift_type, rs })
}

fn detect_vfp_regs32(
    desc: AssignmentDesc32,
    fields: &[FieldSpec],
    consumed: &mut u16,
) -> Vec<Slot32> {
    if !desc.mnemonic.starts_with('v') {
        return Vec::new();
    }
    let vfp_kind = if (desc.value & 0x0000_0f00) == 0x0000_0a00 {
        VfpRegKind::S
    } else {
        VfpRegKind::D
    };
    let mut out = Vec::new();
    for (lo_start, hi_start) in [(12_u8, 22_u8), (16_u8, 7_u8), (0_u8, 5_u8)] {
        if let (Some((lo_i, lo4)), Some((hi_i, hi1))) = (
            find_field(fields, lo_start, 4),
            find_field(fields, hi_start, 1),
        ) {
            mark(consumed, lo_i);
            mark(consumed, hi_i);
            out.push(Slot32::VfpReg {
                lo4,
                hi1,
                kind: vfp_kind,
            });
        }
    }
    out
}

fn classify_plain32(desc: AssignmentDesc32, field: FieldSpec) -> Slot32 {
    if field.width != 4 || (desc.mask & (0xf << field.start)) != 0 {
        return Slot32::Imm { field };
    }
    let is_vfp = desc.mnemonic.starts_with('v');
    if is_vfp {
        if field.start == 16 {
            return Slot32::CoreReg { field };
        }
        return Slot32::Imm { field };
    }
    if matches!(
        desc.mnemonic,
        "dsb"
            | "dmb"
            | "isb"
            | "cps"
            | "cpsie"
            | "cpsid"
            | "mrs"
            | "msr"
            | "mrc"
            | "mcr"
            | "mrc2"
            | "mcr2"
            | "mrrc"
            | "mcrr"
            | "cdp"
            | "cdp2"
            | "ldc"
            | "stc"
            | "bkpt"
            | "hlt"
            | "svc"
            | "smc"
            | "hvc"
            | "udf"
            | "dbg"
            | "movw"
            | "movt"
            | "bfc"
            | "bfi"
            | "sbfx"
            | "ubfx"
    ) && field.start != 12
    {
        return Slot32::Imm { field };
    }
    Slot32::CoreReg { field }
}

fn field_mask32(field: FieldSpec) -> u32 {
    (1_u32 << field.width) - 1
}

fn extract32(word: u32, field: FieldSpec) -> u32 {
    (word >> field.start) & field_mask32(field)
}

fn insert_field32(
    word: &mut u32,
    desc: AssignmentDesc32,
    field: FieldSpec,
    raw: u32,
    what: &'static str,
) -> Result<()> {
    let max = field_mask32(field);
    if raw > max {
        return Err(Error::ValueOutOfRange(what));
    }
    let fixed_mask = (desc.mask >> field.start) & max;
    let fixed_val = (desc.value >> field.start) & max;
    if (raw & fixed_mask) != fixed_val {
        return Err(Error::ValueOutOfRange("arm fixed field bits"));
    }
    *word |= raw << field.start;
    Ok(())
}

fn decode_slot32(module: &mut AsmModule, word: u32, slot: Slot32) -> Result<Option<Operand>> {
    match slot {
        Slot32::CoreReg { field } => Ok(Some(register(module, extract32(word, field))?)),
        Slot32::VfpReg { lo4, hi1, kind } => {
            let lo = extract32(word, lo4);
            let hi = extract32(word, hi1);
            let idx = match kind {
                VfpRegKind::S => (lo << 1) | hi,
                VfpRegKind::D => (hi << 4) | lo,
            };
            Ok(Some(decode_vfp_reg(module, idx, kind)?))
        }
        Slot32::Cond { field, optional } => {
            let code = extract32(word, field);
            if optional && code == u32::from(COND_AL) {
                return Ok(None);
            }
            let name = table_cond_name(code);
            Ok(Some(Operand::ConditionCode(module.intern(name)?)))
        }
        Slot32::Memory { base, offset, mode } => {
            Ok(Some(decode_memory32(module, word, base, offset, mode)?))
        }
        Slot32::ShiftImm {
            rm,
            shift_type,
            imm_hi,
            imm_lo,
        } => {
            let rm_val = extract32(word, rm);
            let st_val = extract32(word, shift_type);
            let imm5 = match imm_lo {
                Some(lo) => (extract32(word, imm_hi) << 2) | extract32(word, lo),
                None => extract32(word, imm_hi),
            };
            Ok(Some(decode_shift_imm_operand(
                module, rm_val, st_val, imm5,
            )?))
        }
        Slot32::ShiftReg { rm, shift_type, rs } => {
            let rm_op = register(module, extract32(word, rm))?;
            let sh = shift_kind_from_bits(extract32(word, shift_type))?;
            let amt_op = register(module, extract32(word, rs))?;
            Ok(Some(Operand::TargetSpecific {
                kind: module.intern("shift")?,
                fields: vec![rm_op, Operand::Opaque(module.intern(sh.name())?), amt_op],
            }))
        }
        Slot32::Imm { field } => Ok(Some(Operand::Immediate(Expr::Integer(i128::from(
            extract32(word, field),
        ))))),
    }
}

fn decode_memory32(
    module: &mut AsmModule,
    word: u32,
    base: Option<FieldSpec>,
    offset: Mem32Offset,
    mode: MemMode,
) -> Result<Operand> {
    let base_idx = base.map_or(15, |f| extract32(word, f));
    let base_reg = register_struct(module, base_idx)?;
    let inner = match offset {
        Mem32Offset::Uimm {
            field,
            u_bit,
            neg_only,
            scale,
        } => {
            let raw = extract32(word, field);
            let positive = if neg_only {
                false
            } else {
                u_bit.is_none_or(|u| extract32(word, u) != 0)
            };
            let mag = i128::from(raw) * i128::from(scale);
            decode_signed_mem_operand(module, base_reg, positive, mag)?
        }
        Mem32Offset::SplitUimm8 { hi4, lo4, u_bit } => {
            let raw = (extract32(word, hi4) << 4) | extract32(word, lo4);
            let positive = extract32(word, u_bit) != 0;
            decode_signed_mem_operand(module, base_reg, positive, i128::from(raw))?
        }
        Mem32Offset::ScaledIndex { rm, shift2 } => {
            let idx_reg = register_struct(module, extract32(word, rm))?;
            let scale = 1_u8 << extract32(word, shift2);
            Operand::Memory(MemoryOperand {
                base: Some(base_reg),
                index: Some(idx_reg),
                scale,
                displacement: None,
            })
        }
        Mem32Offset::ShiftedIndex {
            rm,
            shift_type,
            imm5,
            u_bit,
        } => {
            let rm_val = extract32(word, rm);
            let st_val = extract32(word, shift_type);
            let amt_val = extract32(word, imm5);
            let positive = extract32(word, u_bit) != 0;
            if positive && st_val == 0 && amt_val == 0 {
                Operand::Memory(MemoryOperand {
                    base: Some(base_reg),
                    index: Some(register_struct(module, rm_val)?),
                    scale: 1,
                    displacement: None,
                })
            } else {
                let sign = if positive { "+" } else { "-" };
                let shifted = decode_shift_imm_operand(module, rm_val, st_val, amt_val)?;
                Operand::TargetSpecific {
                    kind: module.intern("shifted_memory")?,
                    fields: vec![
                        Operand::Memory(MemoryOperand {
                            base: Some(base_reg),
                            index: None,
                            scale: 1,
                            displacement: None,
                        }),
                        Operand::Opaque(module.intern(sign)?),
                        shifted,
                    ],
                }
            }
        }
        Mem32Offset::RegIndex { rm, u_bit } => {
            let rm_reg = register_struct(module, extract32(word, rm))?;
            let positive = extract32(word, u_bit) != 0;
            if positive {
                Operand::Memory(MemoryOperand {
                    base: Some(base_reg),
                    index: Some(rm_reg),
                    scale: 1,
                    displacement: None,
                })
            } else {
                Operand::TargetSpecific {
                    kind: module.intern("neg_index")?,
                    fields: vec![Operand::Memory(MemoryOperand {
                        base: Some(base_reg),
                        index: Some(rm_reg),
                        scale: 1,
                        displacement: None,
                    })],
                }
            }
        }
    };
    wrap_mem_mode(module, inner, mode)
}

fn decode_signed_mem_operand(
    module: &mut AsmModule,
    base_reg: Register,
    positive: bool,
    mag: i128,
) -> Result<Operand> {
    if !positive && mag == 0 {
        return Ok(Operand::TargetSpecific {
            kind: module.intern("neg_zero")?,
            fields: vec![Operand::Memory(MemoryOperand {
                base: Some(base_reg),
                index: None,
                scale: 1,
                displacement: None,
            })],
        });
    }
    let displacement = if mag == 0 {
        None
    } else if positive {
        Some(Expr::Integer(mag))
    } else {
        Some(Expr::Integer(-mag))
    };
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base_reg),
        index: None,
        scale: 1,
        displacement,
    }))
}

fn wrap_mem_mode(module: &mut AsmModule, inner: Operand, mode: MemMode) -> Result<Operand> {
    match mode {
        MemMode::Offset => Ok(inner),
        MemMode::PreIndex => Ok(Operand::TargetSpecific {
            kind: module.intern("pre_index")?,
            fields: vec![inner],
        }),
        MemMode::PostIndex => Ok(Operand::TargetSpecific {
            kind: module.intern("post_index")?,
            fields: vec![inner],
        }),
    }
}

fn encode_slot32(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc32,
    slot: Slot32,
    op: &Operand,
) -> Result<()> {
    match slot {
        Slot32::CoreReg { field } => {
            let Operand::Register(reg) = op else {
                return Err(Error::Malformed("arm register operand"));
            };
            let idx = u32::from(register_index(module, reg)?);
            insert_field32(word, desc, field, idx, "arm register")
        }
        Slot32::VfpReg { lo4, hi1, kind } => {
            let idx = encode_vfp_reg(module, op, kind)?;
            let (lo, hi) = match kind {
                VfpRegKind::S => (idx >> 1, idx & 1),
                VfpRegKind::D => (idx & 0xf, idx >> 4),
            };
            insert_field32(word, desc, lo4, lo, "arm vfp register")?;
            insert_field32(word, desc, hi1, hi, "arm vfp register")
        }
        Slot32::Cond { field, .. } => {
            let code = decode_cond_operand(module, op)?;
            insert_field32(word, desc, field, code, "arm condition")
        }
        Slot32::Memory { base, offset, mode } => {
            encode_memory32(module, word, desc, base, offset, mode, op)
        }
        Slot32::ShiftImm {
            rm,
            shift_type,
            imm_hi,
            imm_lo,
        } => {
            let (rm_val, st_val, imm5) = encode_shift_imm_operand(module, op)?;
            insert_field32(word, desc, rm, rm_val, "arm shift register")?;
            insert_field32(word, desc, shift_type, st_val, "arm shift kind")?;
            match imm_lo {
                Some(lo) => {
                    insert_field32(word, desc, imm_hi, imm5 >> 2, "arm shift amount")?;
                    insert_field32(word, desc, lo, imm5 & 3, "arm shift amount")
                }
                None => insert_field32(word, desc, imm_hi, imm5, "arm shift amount"),
            }
        }
        Slot32::ShiftReg { rm, shift_type, rs } => {
            let Operand::TargetSpecific { kind, fields } = op else {
                return Err(Error::Malformed("arm register shift operand"));
            };
            if !module.resolve(*kind)?.eq_ignore_ascii_case("shift") || fields.len() != 3 {
                return Err(Error::Malformed("arm register shift operand"));
            }
            let Operand::Register(rm_reg) = operand(fields, 0)? else {
                return Err(Error::Malformed("arm shift register"));
            };
            let shift = shift_kind_operand(module, operand(fields, 1)?)?;
            if shift == ShiftKind::Rrx {
                return Err(Error::Malformed("arm register shift kind"));
            }
            let Operand::Register(amt_reg) = operand(fields, 2)? else {
                return Err(Error::Malformed("arm shift amount register"));
            };
            let rm_idx = u32::from(register_index(module, rm_reg)?);
            let amt_idx = u32::from(register_index(module, amt_reg)?);
            insert_field32(word, desc, rm, rm_idx, "arm shift register")?;
            insert_field32(word, desc, shift_type, shift.bits(), "arm shift kind")?;
            insert_field32(word, desc, rs, amt_idx, "arm shift amount")
        }
        Slot32::Imm { field } => {
            let raw = immediate_u32(module, op, field_mask32(field), "arm field")?;
            insert_field32(word, desc, field, raw, "arm field")
        }
    }
}

fn encode_memory32(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc32,
    base: Option<FieldSpec>,
    offset: Mem32Offset,
    mode: MemMode,
    op: &Operand,
) -> Result<()> {
    let inner = unwrap_mem_mode(module, op, mode)?;
    match offset {
        Mem32Offset::Uimm {
            field,
            u_bit,
            neg_only,
            scale,
        } => {
            let (mem, neg_zero) = unwrap_neg_zero(module, inner)?;
            encode_mem_base32(module, word, desc, base, mem, 1)?;
            if mem.index.is_some() {
                return Err(Error::Malformed("arm immediate memory operand"));
            }
            let (positive, raw) = encode_signed_disp(
                mem.displacement.as_ref(),
                neg_zero,
                scale,
                neg_only,
                u_bit.is_some(),
            )?;
            if let Some(u) = u_bit {
                insert_field32(word, desc, u, u32::from(positive), "arm memory sign")?;
            }
            insert_field32(word, desc, field, raw, "arm memory offset")
        }
        Mem32Offset::SplitUimm8 { hi4, lo4, u_bit } => {
            let (mem, neg_zero) = unwrap_neg_zero(module, inner)?;
            encode_mem_base32(module, word, desc, base, mem, 1)?;
            if mem.index.is_some() {
                return Err(Error::Malformed("arm immediate memory operand"));
            }
            let (positive, raw) =
                encode_signed_disp(mem.displacement.as_ref(), neg_zero, 1, false, true)?;
            if raw > 0xff {
                return Err(Error::ValueOutOfRange("arm memory imm8"));
            }
            insert_field32(word, desc, u_bit, u32::from(positive), "arm memory sign")?;
            insert_field32(word, desc, hi4, raw >> 4, "arm memory imm8")?;
            insert_field32(word, desc, lo4, raw & 0xf, "arm memory imm8")
        }
        Mem32Offset::ScaledIndex { rm, shift2 } => {
            let Operand::Memory(mem) = inner else {
                return Err(Error::Malformed("arm indexed memory operand"));
            };
            let shift_bits = match mem.scale {
                1 => 0,
                2 => 1,
                4 => 2,
                8 => 3,
                _ => return Err(Error::ValueOutOfRange("arm memory scale")),
            };
            encode_mem_base32(module, word, desc, base, mem, mem.scale)?;
            if mem.displacement.is_some() {
                return Err(Error::Malformed("arm indexed memory operand"));
            }
            let Some(idx_reg) = mem.index else {
                return Err(Error::Malformed("arm memory index register"));
            };
            let idx = u32::from(register_index(module, &idx_reg)?);
            insert_field32(word, desc, rm, idx, "arm memory index")?;
            insert_field32(word, desc, shift2, shift_bits, "arm memory shift")
        }
        Mem32Offset::ShiftedIndex {
            rm,
            shift_type,
            imm5,
            u_bit,
        } => encode_shifted_index_mem(module, word, desc, base, rm, shift_type, imm5, u_bit, inner),
        Mem32Offset::RegIndex { rm, u_bit } => {
            encode_reg_index_mem(module, word, desc, base, rm, u_bit, inner)
        }
    }
}

fn encode_reg_index_mem(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc32,
    base: Option<FieldSpec>,
    rm: FieldSpec,
    u_bit: FieldSpec,
    inner: &Operand,
) -> Result<()> {
    let (mem, positive) = if let Operand::Memory(mem) = inner {
        (mem, true)
    } else if let Operand::TargetSpecific { kind, fields } = inner
        && module.resolve(*kind)?.eq_ignore_ascii_case("neg_index")
        && fields.len() == 1
        && let Operand::Memory(mem) = operand(fields, 0)?
    {
        (mem, false)
    } else {
        return Err(Error::Malformed("arm register-index memory operand"));
    };
    encode_mem_base32(module, word, desc, base, mem, 1)?;
    if mem.displacement.is_some() {
        return Err(Error::Malformed("arm register-index memory operand"));
    }
    let Some(idx_reg) = mem.index else {
        return Err(Error::Malformed("arm memory index register"));
    };
    insert_field32(word, desc, u_bit, u32::from(positive), "arm memory sign")?;
    insert_field32(
        word,
        desc,
        rm,
        u32::from(register_index(module, &idx_reg)?),
        "arm memory index",
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "all parameters map directly to A32 shifted-index memory bitfields"
)]
fn encode_shifted_index_mem(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc32,
    base: Option<FieldSpec>,
    rm: FieldSpec,
    shift_type: FieldSpec,
    imm5: FieldSpec,
    u_bit: FieldSpec,
    inner: &Operand,
) -> Result<()> {
    if let Operand::Memory(mem) = inner {
        encode_mem_base32(module, word, desc, base, mem, 1)?;
        if mem.displacement.is_some() {
            return Err(Error::Malformed("arm indexed memory operand"));
        }
        let Some(idx_reg) = mem.index else {
            return Err(Error::Malformed("arm memory index register"));
        };
        let idx_val = u32::from(register_index(module, &idx_reg)?);
        insert_field32(word, desc, u_bit, 1, "arm memory sign")?;
        insert_field32(word, desc, rm, idx_val, "arm memory index")?;
        insert_field32(word, desc, shift_type, 0, "arm memory shift")?;
        return insert_field32(word, desc, imm5, 0, "arm memory shift");
    }
    let Operand::TargetSpecific { kind, fields } = inner else {
        return Err(Error::Malformed("arm shifted memory operand"));
    };
    if !module
        .resolve(*kind)?
        .eq_ignore_ascii_case("shifted_memory")
        || fields.len() != 3
    {
        return Err(Error::Malformed("arm shifted memory operand"));
    }
    let Operand::Memory(mem) = operand(fields, 0)? else {
        return Err(Error::Malformed("arm shifted memory base"));
    };
    encode_mem_base32(module, word, desc, base, mem, 1)?;
    if mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Malformed("arm shifted memory base"));
    }
    let Operand::Opaque(sign_sym) = operand(fields, 1)? else {
        return Err(Error::Malformed("arm shifted memory sign"));
    };
    let positive = match module.resolve(*sign_sym)? {
        "+" => true,
        "-" => false,
        _ => return Err(Error::Unsupported("arm shifted memory sign")),
    };
    let (rm_val, st_val, amt_val) = encode_shift_imm_operand(module, operand(fields, 2)?)?;
    insert_field32(word, desc, u_bit, u32::from(positive), "arm memory sign")?;
    insert_field32(word, desc, rm, rm_val, "arm memory index")?;
    insert_field32(word, desc, shift_type, st_val, "arm memory shift")?;
    insert_field32(word, desc, imm5, amt_val, "arm memory shift")
}

fn unwrap_mem_mode<'a>(module: &AsmModule, op: &'a Operand, mode: MemMode) -> Result<&'a Operand> {
    match mode {
        MemMode::Offset => Ok(op),
        MemMode::PreIndex | MemMode::PostIndex => {
            let expected = if mode == MemMode::PreIndex {
                "pre_index"
            } else {
                "post_index"
            };
            let Operand::TargetSpecific { kind, fields } = op else {
                return Err(Error::Malformed("arm indexed memory operand"));
            };
            if !module.resolve(*kind)?.eq_ignore_ascii_case(expected) || fields.len() != 1 {
                return Err(Error::Malformed("arm indexed memory operand"));
            }
            operand(fields, 0)
        }
    }
}

fn unwrap_neg_zero<'a>(module: &AsmModule, op: &'a Operand) -> Result<(&'a MemoryOperand, bool)> {
    if let Operand::Memory(mem) = op {
        return Ok((mem, false));
    }
    if let Operand::TargetSpecific { kind, fields } = op
        && module.resolve(*kind)?.eq_ignore_ascii_case("neg_zero")
        && fields.len() == 1
        && let Operand::Memory(mem) = operand(fields, 0)?
    {
        return Ok((mem, true));
    }
    Err(Error::Malformed("arm memory operand"))
}

fn encode_mem_base32(
    module: &AsmModule,
    word: &mut u32,
    desc: AssignmentDesc32,
    base_field: Option<FieldSpec>,
    mem: &MemoryOperand,
    expected_scale: u8,
) -> Result<()> {
    if mem.scale != expected_scale {
        return Err(Error::ValueOutOfRange("arm memory scale"));
    }
    let Some(base_reg) = mem.base else {
        return Err(Error::Malformed("arm memory base"));
    };
    let idx = u32::from(register_index(module, &base_reg)?);
    if let Some(field) = base_field {
        insert_field32(word, desc, field, idx, "arm memory base")
    } else if idx == 15 {
        Ok(())
    } else {
        Err(Error::ValueOutOfRange("arm pc-relative memory base"))
    }
}

fn encode_signed_disp(
    disp: Option<&Expr>,
    neg_zero: bool,
    scale: u8,
    neg_only: bool,
    allow_both_signs: bool,
) -> Result<(bool, u32)> {
    let val = match disp {
        None => 0_i128,
        Some(Expr::Integer(v)) => *v,
        Some(_) => return Err(Error::Unsupported("arm symbolic memory offset")),
    };
    if neg_zero {
        if val != 0 || (!allow_both_signs && !neg_only) {
            return Err(Error::Malformed("arm neg_zero memory offset"));
        }
        return Ok((false, 0));
    }
    let positive = if neg_only {
        if val >= 0 {
            return Err(Error::ValueOutOfRange("arm negative memory offset"));
        }
        false
    } else if val < 0 {
        if !allow_both_signs {
            return Err(Error::ValueOutOfRange("arm unsigned memory offset"));
        }
        false
    } else {
        true
    };
    let mag = val.abs();
    let step = i128::from(scale);
    if mag % step != 0 {
        return Err(Error::ValueOutOfRange("arm memory offset alignment"));
    }
    let raw = u32::try_from(mag / step).map_err(|_| Error::ValueOutOfRange("arm memory offset"))?;
    Ok((positive, raw))
}

fn decode_shift_imm_operand(
    module: &mut AsmModule,
    rm: u32,
    st: u32,
    imm5: u32,
) -> Result<Operand> {
    let rm_op = register(module, rm)?;
    let kind = shift_kind_from_bits(st)?;
    let mut fields = vec![rm_op];
    match (kind, imm5) {
        (ShiftKind::Ror, 0) => {
            fields.push(Operand::Opaque(module.intern("rrx")?));
        }
        (ShiftKind::Lsr | ShiftKind::Asr, 0) => {
            fields.push(Operand::Opaque(module.intern(kind.name())?));
            fields.push(Operand::Immediate(Expr::Integer(32)));
        }
        _ => {
            fields.push(Operand::Opaque(module.intern(kind.name())?));
            fields.push(Operand::Immediate(Expr::Integer(i128::from(imm5))));
        }
    }
    Ok(Operand::TargetSpecific {
        kind: module.intern("shift")?,
        fields,
    })
}

fn encode_shift_imm_operand(module: &AsmModule, op: &Operand) -> Result<(u32, u32, u32)> {
    if let Operand::Register(reg) = op {
        return Ok((u32::from(register_index(module, reg)?), 0, 0));
    }
    let Operand::TargetSpecific { kind, fields } = op else {
        return Err(Error::Malformed("arm shift operand"));
    };
    if !module.resolve(*kind)?.eq_ignore_ascii_case("shift") || !(2..=3).contains(&fields.len()) {
        return Err(Error::Malformed("arm shift operand"));
    }
    let Operand::Register(rm_reg) = operand(fields, 0)? else {
        return Err(Error::Malformed("arm shift register"));
    };
    let rm = u32::from(register_index(module, rm_reg)?);
    let shift = shift_kind_operand(module, operand(fields, 1)?)?;
    if shift == ShiftKind::Rrx {
        if fields.len() != 2 {
            return Err(Error::Malformed("arm rrx shift"));
        }
        return Ok((rm, ShiftKind::Ror.bits(), 0));
    }
    let amt = immediate_u32(module, operand(fields, 2)?, 32, "arm shift immediate")?;
    let imm5 = match shift {
        ShiftKind::Lsl if amt <= 31 => amt,
        ShiftKind::Lsr | ShiftKind::Asr if (1..=32).contains(&amt) => amt & 31,
        ShiftKind::Ror if (1..=31).contains(&amt) => amt,
        _ => return Err(Error::ValueOutOfRange("arm shift immediate")),
    };
    Ok((rm, shift.bits(), imm5))
}

fn decode_vfp_reg(module: &mut AsmModule, index: u32, kind: VfpRegKind) -> Result<Operand> {
    let (prefix, class) = match kind {
        VfpRegKind::S => ('s', "fpr32"),
        VfpRegKind::D => ('d', "fpr64"),
    };
    let name = format!("{prefix}{index}");
    Ok(Operand::Register(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class)?),
        index: u16::try_from(index).ok(),
    }))
}

fn encode_vfp_reg(module: &AsmModule, op: &Operand, kind: VfpRegKind) -> Result<u32> {
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("arm vfp register"));
    };
    let name = module.resolve(reg.name)?;
    let (expected_prefix, expected_class) = match kind {
        VfpRegKind::S => ('s', "fpr32"),
        VfpRegKind::D => ('d', "fpr64"),
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return Err(Error::Unsupported("arm vfp register"));
    };
    if !first.eq_ignore_ascii_case(&expected_prefix) {
        return Err(Error::Malformed("arm vfp register class mismatch"));
    }
    let idx = chars
        .as_str()
        .parse::<u32>()
        .map_err(|_| Error::Unsupported("arm vfp register"))?;
    if idx > 31 {
        return Err(Error::ValueOutOfRange("arm vfp register"));
    }
    if let Some(explicit) = reg.index
        && u32::from(explicit) != idx
    {
        return Err(Error::Malformed("arm vfp register index mismatch"));
    }
    if let Some(class_sym) = reg.class
        && !module
            .resolve(class_sym)?
            .eq_ignore_ascii_case(expected_class)
    {
        return Err(Error::Malformed("arm vfp register class mismatch"));
    }
    Ok(idx)
}

fn table_cond_name(code: u32) -> &'static str {
    if code == 15 {
        "nv"
    } else {
        condition_name(u8::try_from(code).unwrap_or(COND_AL)).unwrap_or("al")
    }
}

fn decode_cond_operand(module: &AsmModule, op: &Operand) -> Result<u32> {
    let Operand::ConditionCode(sym) = op else {
        return Err(Error::Malformed("arm condition operand"));
    };
    let name = module.resolve(*sym)?;
    if name.eq_ignore_ascii_case("nv") {
        return Ok(15);
    }
    condition_by_name(name)
        .map(u32::from)
        .ok_or(Error::Unsupported("arm condition code"))
}

// ============================================================================
// Thumb-16 typed codec (all 83 T16_TABLE forms)
// ============================================================================

#[derive(Debug, Clone, Copy)]
enum T16Form {
    PlainFields,
    Reg4At3,                   // bx / blx / add sp, Rm
    AddSpSelf,                 // add Rd, sp, Rd (0x4468)
    TwoLowRegs,                // 0x4000..0x43c0, 0xb200..0xb2c0, 0xba00/40/c0
    SpImm7,                    // 0xb000 / 0xb080 (add/sub sp, #imm7*4)
    TwoHiRegs,                 // 0x4400 / 0x4500 / 0x4600
    ThreeLowRegs,              // 0x1800 / 0x1a00
    TwoLowImm3,                // 0x1c00 / 0x1e00
    MemRegIndex,               // 0x5000..0x5e00
    Cbz,                       // 0xb100 / 0xb900
    LowRegImm8,                // 0x2000..0x3800
    MemPcImm8,                 // 0x4800
    MemImm5 { scale: u16 },    // 0x6000..0x8800
    MemSpImm8,                 // 0x9000 / 0x9800
    AddPcSpImm8 { base: u32 }, // 0xa000 (pc=15) / 0xa800 (sp=13)
    LdmStm,                    // 0xc000 / 0xc800
    BCond,                     // 0xd000
    ShiftImm5,                 // 0x0000
}

const fn classify_t16(desc: AssignmentDesc16) -> T16Form {
    match (desc.mask, desc.value) {
        (0xff87, 0x4485 | 0x4700 | 0x4780) => T16Form::Reg4At3,
        (0xff78, 0x4468) => T16Form::AddSpSelf,
        (
            0xffc0,
            0x4000 | 0x4040 | 0x4080 | 0x40c0 | 0x4100 | 0x4140 | 0x4180 | 0x41c0 | 0x4200 | 0x4240
            | 0x4280 | 0x42c0 | 0x4300 | 0x4340 | 0x4380 | 0x43c0 | 0xb200 | 0xb240 | 0xb280
            | 0xb2c0 | 0xba00 | 0xba40 | 0xbac0,
        ) => T16Form::TwoLowRegs,
        (0xff80, 0xb000 | 0xb080) => T16Form::SpImm7,
        (0xff00, 0x4400 | 0x4500 | 0x4600) => T16Form::TwoHiRegs,
        (0xfe00, 0x1800 | 0x1a00) => T16Form::ThreeLowRegs,
        (0xfe00, 0x1c00 | 0x1e00) => T16Form::TwoLowImm3,
        (0xfe00, 0x5000 | 0x5200 | 0x5400 | 0x5600 | 0x5800 | 0x5a00 | 0x5c00 | 0x5e00) => {
            T16Form::MemRegIndex
        }
        (0xfd00, 0xb100 | 0xb900) => T16Form::Cbz,
        (0xf800, 0x2000 | 0x2800 | 0x3000 | 0x3800) => T16Form::LowRegImm8,
        (0xf800, 0x4800) => T16Form::MemPcImm8,
        (0xf800, 0x6000 | 0x6800) => T16Form::MemImm5 { scale: 4 },
        (0xf800, 0x7000 | 0x7800) => T16Form::MemImm5 { scale: 1 },
        (0xf800, 0x8000 | 0x8800) => T16Form::MemImm5 { scale: 2 },
        (0xf800, 0x9000 | 0x9800) => T16Form::MemSpImm8,
        (0xf800, 0xa000) => T16Form::AddPcSpImm8 { base: 15 },
        (0xf800, 0xa800) => T16Form::AddPcSpImm8 { base: 13 },
        (0xf800, 0xc000 | 0xc800) => T16Form::LdmStm,
        (0xf000, 0xd000) => T16Form::BCond,
        (0xe000, 0x0000) => T16Form::ShiftImm5,
        _ => T16Form::PlainFields,
    }
}

fn decode_t16_operands(
    module: &mut AsmModule,
    desc: AssignmentDesc16,
    hw: u16,
) -> Result<Vec<Operand>> {
    match classify_t16(desc) {
        T16Form::PlainFields => {
            let mut ops = Vec::with_capacity(usize::from(desc.fields_len));
            for field in desc.fields() {
                let mask = (1_u16 << field.width) - 1;
                ops.push(Operand::Immediate(Expr::Integer(i128::from(
                    (hw >> field.start) & mask,
                ))));
            }
            Ok(ops)
        }
        T16Form::Reg4At3 => Ok(vec![register(module, u32::from((hw >> 3) & 0xf))?]),
        T16Form::AddSpSelf => {
            let rd = ((hw >> 4) & 8) | (hw & 7);
            Ok(vec![register(module, u32::from(rd))?])
        }
        T16Form::TwoLowRegs => Ok(vec![
            register(module, u32::from(hw & 7))?,
            register(module, u32::from((hw >> 3) & 7))?,
        ]),
        T16Form::SpImm7 => Ok(vec![
            register(module, 13)?,
            Operand::Immediate(Expr::Integer(i128::from(hw & 0x7f) * 4)),
        ]),
        T16Form::TwoHiRegs => {
            let rd = ((hw >> 4) & 8) | (hw & 7);
            let rm = (hw >> 3) & 0xf;
            Ok(vec![
                register(module, u32::from(rd))?,
                register(module, u32::from(rm))?,
            ])
        }
        T16Form::ThreeLowRegs => Ok(vec![
            register(module, u32::from(hw & 7))?,
            register(module, u32::from((hw >> 3) & 7))?,
            register(module, u32::from((hw >> 6) & 7))?,
        ]),
        T16Form::TwoLowImm3 => Ok(vec![
            register(module, u32::from(hw & 7))?,
            register(module, u32::from((hw >> 3) & 7))?,
            Operand::Immediate(Expr::Integer(i128::from((hw >> 6) & 7))),
        ]),
        T16Form::MemRegIndex => decode_t16_reg_index_mem(module, hw),
        T16Form::Cbz => {
            let rn = register(module, u32::from(hw & 7))?;
            let imm6 = (((hw >> 9) & 1) << 5) | ((hw >> 3) & 0x1f);
            Ok(vec![
                rn,
                Operand::Immediate(Expr::Integer(i128::from(imm6) * 2)),
            ])
        }
        T16Form::LowRegImm8 | T16Form::LdmStm => Ok(vec![
            register(module, u32::from((hw >> 8) & 7))?,
            Operand::Immediate(Expr::Integer(i128::from(hw & 0xff))),
        ]),
        T16Form::MemPcImm8 => decode_t16_fixed_base_mem(module, hw, 15),
        T16Form::MemImm5 { scale } => decode_t16_imm5_mem(module, hw, scale),
        T16Form::MemSpImm8 => decode_t16_fixed_base_mem(module, hw, 13),
        T16Form::AddPcSpImm8 { base } => Ok(vec![
            register(module, u32::from((hw >> 8) & 7))?,
            register(module, base)?,
            Operand::Immediate(Expr::Integer(i128::from(hw & 0xff) * 4)),
        ]),
        T16Form::BCond => {
            let cond = table_cond_name(u32::from((hw >> 8) & 0xf));
            let simm8 = i128::from(i8::from_be_bytes([(hw & 0xff) as u8])) * 2;
            Ok(vec![
                Operand::Immediate(Expr::Integer(simm8)),
                Operand::ConditionCode(module.intern(cond)?),
            ])
        }
        T16Form::ShiftImm5 => {
            let rd = register(module, u32::from(hw & 7))?;
            let rm = u32::from((hw >> 3) & 7);
            let imm5 = u32::from((hw >> 6) & 0x1f);
            let st = u32::from((hw >> 11) & 3);
            Ok(vec![rd, decode_shift_imm_operand(module, rm, st, imm5)?])
        }
    }
}

fn decode_t16_reg_index_mem(module: &mut AsmModule, hw: u16) -> Result<Vec<Operand>> {
    let rt = register(module, u32::from(hw & 7))?;
    let rn = register_struct(module, u32::from((hw >> 3) & 7))?;
    let rm = register_struct(module, u32::from((hw >> 6) & 7))?;
    Ok(vec![
        rt,
        Operand::Memory(MemoryOperand {
            base: Some(rn),
            index: Some(rm),
            scale: 1,
            displacement: None,
        }),
    ])
}

fn decode_t16_imm5_mem(module: &mut AsmModule, hw: u16, scale: u16) -> Result<Vec<Operand>> {
    let rt = register(module, u32::from(hw & 7))?;
    let rn = register_struct(module, u32::from((hw >> 3) & 7))?;
    let disp = i128::from((hw >> 6) & 0x1f) * i128::from(scale);
    Ok(vec![
        rt,
        Operand::Memory(MemoryOperand {
            base: Some(rn),
            index: None,
            scale: 1,
            displacement: (disp != 0).then_some(Expr::Integer(disp)),
        }),
    ])
}

fn decode_t16_fixed_base_mem(module: &mut AsmModule, hw: u16, base: u32) -> Result<Vec<Operand>> {
    let rt = register(module, u32::from((hw >> 8) & 7))?;
    let disp = i128::from(hw & 0xff) * 4;
    Ok(vec![
        rt,
        Operand::Memory(MemoryOperand {
            base: Some(register_struct(module, base)?),
            index: None,
            scale: 1,
            displacement: (disp != 0).then_some(Expr::Integer(disp)),
        }),
    ])
}

fn encode_table16_desc(
    module: &AsmModule,
    desc: AssignmentDesc16,
    operands: &[Operand],
) -> Result<u16> {
    let mut hw = desc.value;
    match classify_t16(desc) {
        T16Form::PlainFields => {
            let fields = desc.fields();
            expect_operands(operands, fields.len(), "thumb16 table instruction")?;
            for (field, op) in fields.iter().zip(operands.iter()) {
                let max = (1_u16 << field.width) - 1;
                let value = immediate_u16(module, op, max, "thumb16 field")?;
                hw |= value << field.start;
            }
            Ok(hw)
        }
        T16Form::Reg4At3 => {
            expect_operands(operands, 1, "thumb16 register")?;
            let rm = core_reg16(module, operand(operands, 0)?)?;
            Ok(hw | (rm << 3))
        }
        T16Form::AddSpSelf => {
            expect_operands(operands, 1, "thumb16 add sp")?;
            let rd = core_reg16(module, operand(operands, 0)?)?;
            Ok(hw | ((rd & 8) << 4) | (rd & 7))
        }
        T16Form::TwoLowRegs => {
            expect_operands(operands, 2, "thumb16 two low regs")?;
            let rd = low_reg16(module, operand(operands, 0)?)?;
            let rm = low_reg16(module, operand(operands, 1)?)?;
            Ok(hw | (rm << 3) | rd)
        }
        T16Form::SpImm7 => {
            expect_operands(operands, 2, "thumb16 sp imm7")?;
            let sp = core_reg16(module, operand(operands, 0)?)?;
            if sp != 13 {
                return Err(Error::ValueOutOfRange("thumb16 sp register"));
            }
            let imm = scaled_u16(module, operand(operands, 1)?, 4, 0x7f, "thumb16 sp imm7")?;
            Ok(hw | imm)
        }
        T16Form::TwoHiRegs => {
            expect_operands(operands, 2, "thumb16 high regs")?;
            let rd = core_reg16(module, operand(operands, 0)?)?;
            let rm = core_reg16(module, operand(operands, 1)?)?;
            Ok(hw | ((rd & 8) << 4) | (rm << 3) | (rd & 7))
        }
        T16Form::ThreeLowRegs => {
            expect_operands(operands, 3, "thumb16 three low regs")?;
            let rd = low_reg16(module, operand(operands, 0)?)?;
            let rn = low_reg16(module, operand(operands, 1)?)?;
            let rm = low_reg16(module, operand(operands, 2)?)?;
            Ok(hw | (rm << 6) | (rn << 3) | rd)
        }
        T16Form::TwoLowImm3 => {
            expect_operands(operands, 3, "thumb16 imm3")?;
            let rd = low_reg16(module, operand(operands, 0)?)?;
            let rn = low_reg16(module, operand(operands, 1)?)?;
            let imm3 = immediate_u16(module, operand(operands, 2)?, 7, "thumb16 imm3")?;
            Ok(hw | (imm3 << 6) | (rn << 3) | rd)
        }
        T16Form::MemRegIndex => encode_t16_reg_index_mem(module, hw, operands),
        T16Form::Cbz => {
            expect_operands(operands, 2, "thumb16 cbz")?;
            let rn = low_reg16(module, operand(operands, 0)?)?;
            let imm6 = scaled_u16(module, operand(operands, 1)?, 2, 0x3f, "thumb16 cbz offset")?;
            Ok(hw | ((imm6 >> 5) << 9) | ((imm6 & 0x1f) << 3) | rn)
        }
        T16Form::LowRegImm8 | T16Form::LdmStm => {
            expect_operands(operands, 2, "thumb16 reg imm8")?;
            let rd = low_reg16(module, operand(operands, 0)?)?;
            let imm8 = immediate_u16(module, operand(operands, 1)?, 0xff, "thumb16 imm8")?;
            Ok(hw | (rd << 8) | imm8)
        }
        T16Form::MemPcImm8 => encode_t16_fixed_base_mem(module, hw, operands, 15),
        T16Form::MemSpImm8 => encode_t16_fixed_base_mem(module, hw, operands, 13),
        T16Form::MemImm5 { scale } => encode_t16_imm5_mem(module, hw, operands, scale),
        T16Form::AddPcSpImm8 { base } => {
            expect_operands(operands, 3, "thumb16 add pc/sp")?;
            let rd = low_reg16(module, operand(operands, 0)?)?;
            let src = core_reg16(module, operand(operands, 1)?)?;
            if u32::from(src) != base {
                return Err(Error::ValueOutOfRange("thumb16 pc/sp source register"));
            }
            let imm8 = scaled_u16(module, operand(operands, 2)?, 4, 0xff, "thumb16 imm8")?;
            Ok(hw | (rd << 8) | imm8)
        }
        T16Form::BCond => encode_t16_bcond(module, hw, operands),
        T16Form::ShiftImm5 => encode_t16_shift_imm5(module, hw, operands),
    }
}

fn encode_t16_reg_index_mem(module: &AsmModule, hw: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "thumb16 reg-index memory")?;
    let rt = low_reg16(module, operand(operands, 0)?)?;
    let Operand::Memory(mem) = operand(operands, 1)? else {
        return Err(Error::Malformed("thumb16 memory operand"));
    };
    if mem.scale != 1 || mem.displacement.is_some() {
        return Err(Error::Malformed("thumb16 reg-index memory"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("thumb16 memory base"));
    };
    let Some(index) = mem.index else {
        return Err(Error::Malformed("thumb16 memory index"));
    };
    let rn = low_reg_struct16(module, &base)?;
    let rm = low_reg_struct16(module, &index)?;
    Ok(hw | (rm << 6) | (rn << 3) | rt)
}

fn encode_t16_imm5_mem(
    module: &AsmModule,
    hw: u16,
    operands: &[Operand],
    scale: u16,
) -> Result<u16> {
    expect_operands(operands, 2, "thumb16 imm5 memory")?;
    let rt = low_reg16(module, operand(operands, 0)?)?;
    let Operand::Memory(mem) = operand(operands, 1)? else {
        return Err(Error::Malformed("thumb16 memory operand"));
    };
    if mem.scale != 1 || mem.index.is_some() {
        return Err(Error::Malformed("thumb16 imm5 memory"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("thumb16 memory base"));
    };
    let rn = low_reg_struct16(module, &base)?;
    let imm5 = mem_scaled_u16(mem.displacement.as_ref(), scale, 0x1f)?;
    Ok(hw | (imm5 << 6) | (rn << 3) | rt)
}

fn encode_t16_bcond(module: &AsmModule, hw: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "thumb16 conditional branch")?;
    let Operand::Immediate(Expr::Integer(offset)) = operand(operands, 0)? else {
        return Err(Error::Malformed("thumb16 branch offset"));
    };
    if offset % 2 != 0 || !(-256..=254).contains(offset) {
        return Err(Error::ValueOutOfRange("thumb16 branch offset"));
    }
    let cond = u16::try_from(decode_cond_operand(module, operand(operands, 1)?)?)
        .ok()
        .ok_or(Error::ValueOutOfRange("thumb16 branch condition"))?;
    let imm8 = u16::try_from((offset / 2) & 0xff)
        .ok()
        .ok_or(Error::ValueOutOfRange("thumb16 branch offset"))?;
    Ok(hw | (cond << 8) | imm8)
}

fn encode_t16_shift_imm5(module: &AsmModule, hw: u16, operands: &[Operand]) -> Result<u16> {
    expect_operands(operands, 2, "thumb16 shift")?;
    let rd = low_reg16(module, operand(operands, 0)?)?;
    let (rm, st, imm5) = encode_shift_imm_operand(module, operand(operands, 1)?)?;
    if rm > 7 {
        return Err(Error::ValueOutOfRange("thumb16 shift register"));
    }
    let st16 = u16::try_from(st)
        .ok()
        .ok_or(Error::ValueOutOfRange("thumb16 shift"))?;
    let imm16 = u16::try_from(imm5)
        .ok()
        .ok_or(Error::ValueOutOfRange("thumb16 shift"))?;
    let rm16 = u16::try_from(rm)
        .ok()
        .ok_or(Error::ValueOutOfRange("thumb16 shift"))?;
    Ok(hw | (st16 << 11) | (imm16 << 6) | (rm16 << 3) | rd)
}

fn encode_t16_fixed_base_mem(
    module: &AsmModule,
    hw: u16,
    operands: &[Operand],
    expected_base: u16,
) -> Result<u16> {
    expect_operands(operands, 2, "thumb16 pc/sp memory")?;
    let rt = low_reg16(module, operand(operands, 0)?)?;
    let Operand::Memory(mem) = operand(operands, 1)? else {
        return Err(Error::Malformed("thumb16 memory operand"));
    };
    if mem.scale != 1 || mem.index.is_some() {
        return Err(Error::Malformed("thumb16 pc/sp memory"));
    }
    let Some(base) = mem.base else {
        return Err(Error::Malformed("thumb16 memory base"));
    };
    if u16::from(register_index(module, &base)?) != expected_base {
        return Err(Error::ValueOutOfRange("thumb16 pc/sp memory base"));
    }
    let imm8 = mem_scaled_u16(mem.displacement.as_ref(), 4, 0xff)?;
    Ok(hw | (rt << 8) | imm8)
}

fn core_reg16(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("thumb16 register"));
    };
    Ok(u16::from(register_index(module, reg)?))
}

fn low_reg16(module: &AsmModule, op: &Operand) -> Result<u16> {
    let idx = core_reg16(module, op)?;
    if idx > 7 {
        return Err(Error::ValueOutOfRange("thumb16 low register"));
    }
    Ok(idx)
}

fn low_reg_struct16(module: &AsmModule, reg: &Register) -> Result<u16> {
    let idx = u16::from(register_index(module, reg)?);
    if idx > 7 {
        return Err(Error::ValueOutOfRange("thumb16 low register"));
    }
    Ok(idx)
}

fn scaled_u16(
    module: &AsmModule,
    op: &Operand,
    scale: u16,
    max_raw: u16,
    what: &'static str,
) -> Result<u16> {
    let val = immediate_u16(module, op, max_raw * scale, what)?;
    if val % scale != 0 {
        return Err(Error::ValueOutOfRange(what));
    }
    Ok(val / scale)
}

fn mem_scaled_u16(disp: Option<&Expr>, scale: u16, max_raw: u16) -> Result<u16> {
    let val = match disp {
        None => 0_i128,
        Some(Expr::Integer(v)) => *v,
        Some(_) => return Err(Error::Unsupported("thumb16 symbolic memory offset")),
    };
    let step = i128::from(scale);
    if val < 0 || val % step != 0 {
        return Err(Error::ValueOutOfRange("thumb16 memory offset"));
    }
    let raw = u16::try_from(val / step)
        .ok()
        .ok_or(Error::ValueOutOfRange("thumb16 memory offset"))?;
    if raw > max_raw {
        return Err(Error::ValueOutOfRange("thumb16 memory offset"));
    }
    Ok(raw)
}
