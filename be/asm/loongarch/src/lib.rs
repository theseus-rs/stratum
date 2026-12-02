#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod tables;

use alloc::borrow::Cow;
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, BinaryOp, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    Operand, Register, Result, TableProvenance, TargetBackend, UnaryOp,
};
use stratum_oir::Endianness;
use tables::{BitSlice, FORMS, FormConstraint, FormDef, OperandSpec, RAW_FORMS, RegClass};

pub use tables::INSTRUCTIONS;

/// Total number of instruction forms exposed by the LoongArch backend
/// (`451` structured forms from `docs/provenance/cleanroom/loongarch.toml` plus `3` raw transport forms).
pub const INSTRUCTION_FORMS: usize = FORMS.len() + RAW_FORMS;

const NOP_WORD: u32 = 0x0340_0000;
const RET_WORD: u32 = 0x4c00_0020;
const OR_BASE_WORD: u32 = 0x0015_0000;
const JIRL_BASE_WORD: u32 = 0x4c00_0000;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "docs/provenance/cleanroom/loongarch.toml; be/asm/loongarch/AUDIT.md",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-02; cleanroom-black-box; loongarch64-linux-gnu-as 2.47 (2026-12-04)",
    },
    TableProvenance {
        source: "Stratum first-party LoongArch64 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-02; docs/provenance/backends/families.json",
    },
];

/// Target metadata for the LoongArch backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::LoongArch,
    aliases: &["loongarch", "loongarch64", "loongarch32", "la64", "la32"],
    modes: &["la64", "la32"],
    features: &["base", "fpu", "lsx", "raw"],
    operand_kinds: &["register", "immediate", "branch"],
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// `LoongArch` (`LA64`/`LA32`) target backend implementing [`TargetBackend`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Backend;

/// Returns the singleton [`Backend`] handle for LoongArch.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl Backend {
    /// Returns the canonical ISA family served by this backend.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::LoongArch
    }

    /// Returns the total number of instruction forms supported by this backend.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns static [`FamilyMetadata`] for LoongArch.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }

    /// Returns `true` if `mnemonic` is recognized by this backend.
    #[must_use]
    pub fn supports_mnemonic(self, mnemonic: &str) -> bool {
        if is_raw8_mnemonic(mnemonic)
            || is_raw32_mnemonic(mnemonic)
            || matches!(mnemonic, "nop" | "ret" | "jr" | "move")
        {
            return true;
        }
        FORMS.iter().any(|form| form.mnemonic == mnemonic)
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_little_endian(module)?;
        let mnemonic = module.resolve(instruction.mnemonic)?;

        if is_raw8_mnemonic(mnemonic) {
            return encode_raw8(instruction);
        }
        if is_raw32_mnemonic(mnemonic) {
            return encode_raw32(instruction);
        }

        if let Some(bytes) = encode_canonical_alias(module, mnemonic, instruction)? {
            return Ok(bytes);
        }

        let Some(form) = FORMS.iter().find(|form| form.mnemonic == mnemonic) else {
            return Err(Error::Unsupported("LoongArch instruction mnemonic"));
        };
        if instruction.opcode != 0 && instruction.opcode != form.opcode {
            return Err(Error::Unsupported("LoongArch instruction opcode"));
        }
        if !form_enabled(module, form)? {
            return Err(Error::Unsupported("LoongArch target feature disabled"));
        }
        encode_form(module, form, &instruction.operands)
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        ensure_little_endian(module)?;
        let Some((&b0, rest)) = bytes.split_first() else {
            return Ok(None);
        };
        if let [b1, b2, b3, ..] = *rest {
            let raw = [b0, b1, b2, b3];
            let word = u32::from_le_bytes(raw);

            if word == NOP_WORD {
                let mut instruction = Instruction::new(tables::NOP_OPCODE, module.intern("nop")?);
                instruction.encoding = Some(InstructionEncoding {
                    bytes: raw.to_vec(),
                    canonical: true,
                });
                return Ok(Some((instruction, 4)));
            }
            if word == RET_WORD {
                let mut instruction = Instruction::new(tables::RET_OPCODE, module.intern("ret")?);
                instruction.encoding = Some(InstructionEncoding {
                    bytes: raw.to_vec(),
                    canonical: true,
                });
                return Ok(Some((instruction, 4)));
            }

            for form in FORMS {
                if word & form.mask != form.value & form.mask {
                    continue;
                }
                if !form_enabled(module, form)? {
                    continue;
                }
                if let Some(instruction) = decode_form(module, form, word, raw)? {
                    return Ok(Some((instruction, 4)));
                }
            }

            let mut instruction = Instruction::new(0, module.intern("insn")?);
            instruction
                .operands
                .push(Operand::Immediate(Expr::Integer(i128::from(word))));
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw.to_vec(),
                canonical: false,
            });
            return Ok(Some((instruction, 4)));
        }

        let mut instruction = Instruction::new(0, module.intern("insn8")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(b0))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![b0],
            canonical: false,
        });
        Ok(Some((instruction, 1)))
    }
}

fn ensure_little_endian(module: &AsmModule) -> Result<()> {
    if module
        .target()
        .spec
        .is_some_and(|spec| spec.endian == Endianness::Big)
    {
        return Err(Error::Unsupported("big-endian LoongArch"));
    }
    Ok(())
}

fn is_raw8_mnemonic(mnemonic: &str) -> bool {
    mnemonic.eq_ignore_ascii_case("insn8") || mnemonic.eq_ignore_ascii_case(".byte")
}

fn is_raw32_mnemonic(mnemonic: &str) -> bool {
    mnemonic.eq_ignore_ascii_case("insn32")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".inst")
        || mnemonic.eq_ignore_ascii_case(".word")
}

fn encode_raw8(instruction: &Instruction) -> Result<Vec<u8>> {
    if let Some(encoding) = &instruction.encoding {
        if encoding.bytes.len() == 1 {
            return Ok(encoding.bytes.clone());
        }
        return Err(Error::Malformed("raw 8-bit transport width"));
    }
    let [operand] = instruction.operands.as_slice() else {
        return Err(Error::Malformed("raw 8-bit operand count"));
    };
    let val = eval_operand_int(operand)?;
    let byte = u8::try_from(val).map_err(|_| Error::ValueOutOfRange("raw byte"))?;
    Ok(vec![byte])
}

fn encode_raw32(instruction: &Instruction) -> Result<Vec<u8>> {
    if let Some(encoding) = &instruction.encoding {
        if encoding.bytes.len() == 4 {
            return Ok(encoding.bytes.clone());
        }
        return Err(Error::Malformed("raw 32-bit transport width"));
    }
    let [operand] = instruction.operands.as_slice() else {
        return Err(Error::Malformed("raw 32-bit operand count"));
    };
    let val = eval_operand_int(operand)?;
    let word = u32::try_from(val).map_err(|_| Error::ValueOutOfRange("raw 32-bit word"))?;
    Ok(word.to_le_bytes().to_vec())
}

fn encode_canonical_alias(
    module: &AsmModule,
    mnemonic: &str,
    instruction: &Instruction,
) -> Result<Option<Vec<u8>>> {
    match mnemonic {
        "nop" => {
            if instruction.opcode != 0 && instruction.opcode != tables::NOP_OPCODE {
                return Err(Error::Unsupported("LoongArch instruction opcode"));
            }
            if !instruction.operands.is_empty() {
                return Err(Error::Unsupported("nop takes no operands"));
            }
            Ok(Some(NOP_WORD.to_le_bytes().to_vec()))
        }
        "ret" => {
            if instruction.opcode != 0 && instruction.opcode != tables::RET_OPCODE {
                return Err(Error::Unsupported("LoongArch instruction opcode"));
            }
            if !instruction.operands.is_empty() {
                return Err(Error::Unsupported("ret takes no operands"));
            }
            Ok(Some(RET_WORD.to_le_bytes().to_vec()))
        }
        "jr" => {
            let [op] = instruction.operands.as_slice() else {
                return Err(Error::Unsupported("jr expects one GPR operand"));
            };
            let rj = encode_reg_operand(module, op, RegClass::Gpr)?;
            let word = JIRL_BASE_WORD | ((rj & 0x1f) << 5);
            Ok(Some(word.to_le_bytes().to_vec()))
        }
        "move" => {
            let [dst_op, src_op] = instruction.operands.as_slice() else {
                return Err(Error::Unsupported("move expects two GPR operands"));
            };
            let rd = encode_reg_operand(module, dst_op, RegClass::Gpr)?;
            let rj = encode_reg_operand(module, src_op, RegClass::Gpr)?;
            let word = OR_BASE_WORD | (rd & 0x1f) | ((rj & 0x1f) << 5);
            Ok(Some(word.to_le_bytes().to_vec()))
        }
        _ => Ok(None),
    }
}

fn form_enabled(module: &AsmModule, form: &FormDef) -> Result<bool> {
    if module.target().features.is_empty() || form.feature == "base" {
        return Ok(true);
    }
    for feature in &module.target().features {
        if module.resolve(*feature)? == form.feature {
            return Ok(true);
        }
    }
    Ok(false)
}

fn encode_form(module: &AsmModule, form: &FormDef, operands: &[Operand]) -> Result<Vec<u8>> {
    let operands = maybe_flatten_memory_operands(form.mnemonic, operands)?;
    if operands.len() != form.operands.len() {
        return Err(Error::Unsupported("LoongArch operand count"));
    }
    let mut word = form.value;
    let mut imm_values = [0_i128; 4];
    for (idx, (operand, spec)) in operands.iter().zip(form.operands).enumerate() {
        match *spec {
            OperandSpec::Reg {
                class,
                slice,
                min_index,
                max_index,
            } => {
                let reg_num = encode_reg_operand(module, operand, class)?;
                if !(u32::from(min_index)..=u32::from(max_index)).contains(&reg_num) {
                    return Err(Error::ValueOutOfRange(
                        "LoongArch register index out of allowed range",
                    ));
                }
                let mask = slice_mask(slice.width)?;
                let part = (reg_num >> slice.value_lsb) & mask;
                let insn_mask = mask << slice.instruction_lsb;
                if word & insn_mask != 0 {
                    return Err(Error::Malformed("overlapping register bit field"));
                }
                word |= part << slice.instruction_lsb;
            }
            OperandSpec::Imm {
                slices,
                signed,
                scale,
                bias,
                minimum,
                maximum,
                is_branch: _,
            } => {
                let val = eval_operand_int(operand)?;
                if val < minimum || val > maximum {
                    return Err(Error::ValueOutOfRange("LoongArch immediate out of range"));
                }
                if let Some(slot) = imm_values.get_mut(idx) {
                    *slot = val;
                }
                let adjusted = val
                    .checked_sub(bias)
                    .ok_or(Error::ValueOutOfRange("LoongArch immediate bias"))?;
                if scale <= 0 || adjusted % scale != 0 {
                    return Err(Error::ValueOutOfRange("LoongArch immediate alignment"));
                }
                let normalized = adjusted / scale;
                let width = slices_width(slices)?;
                let raw = encode_raw_bits(normalized, width, signed)?;
                for slice in slices {
                    let mask = slice_mask(slice.width)?;
                    let part = (raw >> slice.value_lsb) & mask;
                    let insn_mask = mask << slice.instruction_lsb;
                    if word & insn_mask != 0 {
                        return Err(Error::Malformed("overlapping immediate bit field"));
                    }
                    word |= part << slice.instruction_lsb;
                }
            }
        }
    }

    if form.constraint == FormConstraint::BitstringOrder {
        let msbd = imm_values.get(2).copied().unwrap_or(0);
        let lsbd = imm_values.get(3).copied().unwrap_or(0);
        if msbd < lsbd {
            return Err(Error::ValueOutOfRange(
                "LoongArch bitstring requires msbd >= lsbd",
            ));
        }
    }

    Ok(word.to_le_bytes().to_vec())
}

fn maybe_flatten_memory_operands<'a>(
    mnemonic: &str,
    operands: &'a [Operand],
) -> Result<Cow<'a, [Operand]>> {
    let [first, Operand::Memory(mem)] = operands else {
        return Ok(Cow::Borrowed(operands));
    };
    if is_base_disp_memory_mnemonic(mnemonic) {
        let base = mem
            .base
            .ok_or(Error::Unsupported("LoongArch memory operand requires base"))?;
        if mem.index.is_some() || mem.scale != 1 {
            return Err(Error::Unsupported(
                "LoongArch base+disp memory operand forbids index or scale",
            ));
        }
        let disp = mem.displacement.clone().unwrap_or(Expr::Integer(0));
        return Ok(Cow::Owned(vec![
            first.clone(),
            Operand::Register(base),
            Operand::Immediate(disp),
        ]));
    }
    if is_indexed_memory_mnemonic(mnemonic) {
        let base = mem
            .base
            .ok_or(Error::Unsupported("LoongArch memory operand requires base"))?;
        let index = mem.index.ok_or(Error::Unsupported(
            "LoongArch indexed memory operand requires index",
        ))?;
        if mem.displacement.is_some() || mem.scale != 1 {
            return Err(Error::Unsupported(
                "LoongArch indexed memory operand forbids displacement or scale",
            ));
        }
        return Ok(Cow::Owned(vec![
            first.clone(),
            Operand::Register(base),
            Operand::Register(index),
        ]));
    }
    Ok(Cow::Borrowed(operands))
}

fn is_base_disp_memory_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "ld.b"
            | "ld.h"
            | "ld.w"
            | "ld.d"
            | "ld.bu"
            | "ld.hu"
            | "ld.wu"
            | "st.b"
            | "st.h"
            | "st.w"
            | "st.d"
            | "ldptr.w"
            | "ldptr.d"
            | "stptr.w"
            | "stptr.d"
            | "ll.w"
            | "ll.d"
            | "sc.w"
            | "sc.d"
            | "preld"
            | "cacop"
            | "fld.s"
            | "fld.d"
            | "fst.s"
            | "fst.d"
            | "vld"
            | "vst"
    )
}

fn is_indexed_memory_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "ldx.b"
            | "ldx.h"
            | "ldx.w"
            | "ldx.d"
            | "ldx.bu"
            | "ldx.hu"
            | "ldx.wu"
            | "stx.b"
            | "stx.h"
            | "stx.w"
            | "stx.d"
            | "ldgt.b"
            | "ldgt.h"
            | "ldgt.w"
            | "ldgt.d"
            | "ldle.b"
            | "ldle.h"
            | "ldle.w"
            | "ldle.d"
            | "stgt.b"
            | "stgt.h"
            | "stgt.w"
            | "stgt.d"
            | "stle.b"
            | "stle.h"
            | "stle.w"
            | "stle.d"
            | "preldx"
            | "fldx.s"
            | "fldx.d"
            | "fstx.s"
            | "fstx.d"
            | "fldgt.s"
            | "fldgt.d"
            | "fldle.s"
            | "fldle.d"
            | "fstgt.s"
            | "fstgt.d"
            | "fstle.s"
            | "fstle.d"
            | "vldx"
            | "vstx"
    )
}

fn decode_form(
    module: &mut AsmModule,
    form: &FormDef,
    word: u32,
    raw_bytes: [u8; 4],
) -> Result<Option<Instruction>> {
    let mut operands = Vec::with_capacity(form.operands.len());
    let mut imm_values = [0_i128; 4];

    for (idx, spec) in form.operands.iter().enumerate() {
        match *spec {
            OperandSpec::Reg {
                class,
                slice,
                min_index,
                max_index,
            } => {
                let mask = slice_mask(slice.width)?;
                let reg_num = ((word >> slice.instruction_lsb) & mask) << slice.value_lsb;
                if !(u32::from(min_index)..=u32::from(max_index)).contains(&reg_num) {
                    return Ok(None);
                }
                let [lo, hi, ..] = reg_num.to_le_bytes();
                let reg_idx = u16::from_le_bytes([lo, hi]);
                let name_str = format!("{}{reg_idx}", class.prefix());
                let name = module.intern(&name_str)?;
                let reg_class = module.intern(class.as_str())?;
                operands.push(Operand::Register(Register {
                    name,
                    class: Some(reg_class),
                    index: Some(reg_idx),
                }));
            }
            OperandSpec::Imm {
                slices,
                signed,
                scale,
                bias,
                minimum,
                maximum,
                is_branch,
            } => {
                let width = slices_width(slices)?;
                let mut raw = 0_u32;
                for slice in slices {
                    let mask = slice_mask(slice.width)?;
                    let part = (word >> slice.instruction_lsb) & mask;
                    raw |= part << slice.value_lsb;
                }
                let normalized = if signed {
                    sign_extend(raw, width)
                } else {
                    i128::from(raw)
                };
                let value = normalized
                    .checked_mul(scale)
                    .and_then(|v| v.checked_add(bias))
                    .ok_or(Error::ValueOutOfRange("LoongArch decoded immediate"))?;
                if value < minimum || value > maximum {
                    return Ok(None);
                }
                if let Some(slot) = imm_values.get_mut(idx) {
                    *slot = value;
                }
                let expr = Expr::Integer(value);
                if is_branch {
                    operands.push(Operand::Expression(expr));
                } else {
                    operands.push(Operand::Immediate(expr));
                }
            }
        }
    }

    if form.constraint == FormConstraint::BitstringOrder {
        let msbd = imm_values.get(2).copied().unwrap_or(0);
        let lsbd = imm_values.get(3).copied().unwrap_or(0);
        if msbd < lsbd {
            return Ok(None);
        }
    }

    let mut instruction = Instruction::new(form.opcode, module.intern(form.mnemonic)?);
    instruction.operands = operands;
    if form.feature != "base" {
        instruction.features.push(module.intern(form.feature)?);
    }
    instruction.encoding = Some(InstructionEncoding {
        bytes: raw_bytes.to_vec(),
        canonical: true,
    });
    Ok(Some(instruction))
}

fn encode_reg_operand(module: &AsmModule, operand: &Operand, class: RegClass) -> Result<u32> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Unsupported("expected LoongArch register operand"));
    };
    if let Some(actual_class) = reg.class
        && module.resolve(actual_class)? != class.as_str()
    {
        return Err(Error::Unsupported("LoongArch register class mismatch"));
    }
    let name = module.resolve(reg.name)?;
    let parsed = parse_register_for_class(class, name)
        .ok_or(Error::Unsupported("invalid LoongArch register name"))?;
    if let Some(index) = reg.index
        && index != parsed
    {
        return Err(Error::Malformed("LoongArch register name/index mismatch"));
    }
    Ok(u32::from(parsed))
}

fn parse_register_for_class(class: RegClass, name: &str) -> Option<u16> {
    let bare = name.strip_prefix('$').unwrap_or(name);
    match class {
        RegClass::Gpr => parse_gpr(bare),
        RegClass::Fpr => parse_fpr(bare),
        RegClass::Fcc => parse_prefixed_index(bare, "fcc", 7),
        RegClass::Fcsr => parse_prefixed_index(bare, "fcsr", 3),
        RegClass::Vr => parse_prefixed_index(bare, "vr", 31),
    }
}

fn parse_prefixed_index(name: &str, prefix: &str, max: u16) -> Option<u16> {
    let rest = name.strip_prefix(prefix)?;
    if rest.is_empty() || (rest.len() > 1 && rest.starts_with('0')) {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: u16 = rest.parse().ok()?;
    if idx <= max { Some(idx) } else { None }
}

fn parse_gpr(name: &str) -> Option<u16> {
    if let Some(idx) = parse_prefixed_index(name, "r", 31) {
        return Some(idx);
    }
    match name {
        "zero" => Some(0),
        "ra" => Some(1),
        "tp" => Some(2),
        "sp" => Some(3),
        "a0" | "v0" => Some(4),
        "a1" | "v1" => Some(5),
        "a2" => Some(6),
        "a3" => Some(7),
        "a4" => Some(8),
        "a5" => Some(9),
        "a6" => Some(10),
        "a7" => Some(11),
        "t0" => Some(12),
        "t1" => Some(13),
        "t2" => Some(14),
        "t3" => Some(15),
        "t4" => Some(16),
        "t5" => Some(17),
        "t6" => Some(18),
        "t7" => Some(19),
        "t8" => Some(20),
        "x" => Some(21),
        "fp" | "s9" => Some(22),
        "s0" => Some(23),
        "s1" => Some(24),
        "s2" => Some(25),
        "s3" => Some(26),
        "s4" => Some(27),
        "s5" => Some(28),
        "s6" => Some(29),
        "s7" => Some(30),
        "s8" => Some(31),
        _ => None,
    }
}

fn parse_fpr(name: &str) -> Option<u16> {
    if let Some(idx) = parse_prefixed_index(name, "f", 31) {
        return Some(idx);
    }
    match name {
        "fa0" | "fv0" => Some(0),
        "fa1" | "fv1" => Some(1),
        "fa2" => Some(2),
        "fa3" => Some(3),
        "fa4" => Some(4),
        "fa5" => Some(5),
        "fa6" => Some(6),
        "fa7" => Some(7),
        "ft0" => Some(8),
        "ft1" => Some(9),
        "ft2" => Some(10),
        "ft3" => Some(11),
        "ft4" => Some(12),
        "ft5" => Some(13),
        "ft6" => Some(14),
        "ft7" => Some(15),
        "ft8" => Some(16),
        "ft9" => Some(17),
        "ft10" => Some(18),
        "ft11" => Some(19),
        "ft12" => Some(20),
        "ft13" => Some(21),
        "ft14" => Some(22),
        "ft15" => Some(23),
        "fs0" => Some(24),
        "fs1" => Some(25),
        "fs2" => Some(26),
        "fs3" => Some(27),
        "fs4" => Some(28),
        "fs5" => Some(29),
        "fs6" => Some(30),
        "fs7" => Some(31),
        _ => None,
    }
}

fn eval_operand_int(operand: &Operand) -> Result<i128> {
    let (Operand::Immediate(expr) | Operand::Expression(expr)) = operand else {
        return Err(Error::Unsupported("expected LoongArch immediate operand"));
    };
    eval_expr(expr)
}

fn eval_expr(expr: &Expr) -> Result<i128> {
    match expr {
        Expr::Integer(val) => Ok(*val),
        Expr::Unary { op, expr } => {
            let val = eval_expr(expr)?;
            match op {
                UnaryOp::Neg => val
                    .checked_neg()
                    .ok_or(Error::ValueOutOfRange("integer negation overflow")),
                UnaryOp::BitNot => Ok(!val),
                UnaryOp::LogicalNot => Ok(i128::from(val == 0)),
            }
        }
        Expr::Binary { op, lhs, rhs } => {
            let l = eval_expr(lhs)?;
            let r = eval_expr(rhs)?;
            match op {
                BinaryOp::Add => l
                    .checked_add(r)
                    .ok_or(Error::ValueOutOfRange("integer addition overflow")),
                BinaryOp::Sub => l
                    .checked_sub(r)
                    .ok_or(Error::ValueOutOfRange("integer subtraction overflow")),
                BinaryOp::Mul => l
                    .checked_mul(r)
                    .ok_or(Error::ValueOutOfRange("integer multiplication overflow")),
                BinaryOp::Div => {
                    if r == 0 {
                        Err(Error::Malformed("division by zero"))
                    } else {
                        l.checked_div(r)
                            .ok_or(Error::ValueOutOfRange("integer division overflow"))
                    }
                }
                BinaryOp::Rem => {
                    if r == 0 {
                        Err(Error::Malformed("remainder by zero"))
                    } else {
                        l.checked_rem(r)
                            .ok_or(Error::ValueOutOfRange("integer remainder overflow"))
                    }
                }
                BinaryOp::BitAnd => Ok(l & r),
                BinaryOp::BitOr => Ok(l | r),
                BinaryOp::BitXor => Ok(l ^ r),
                BinaryOp::Shl => {
                    let shift =
                        u32::try_from(r).map_err(|_| Error::ValueOutOfRange("shift amount"))?;
                    l.checked_shl(shift)
                        .ok_or(Error::ValueOutOfRange("left shift overflow"))
                }
                BinaryOp::Shr => {
                    let shift =
                        u32::try_from(r).map_err(|_| Error::ValueOutOfRange("shift amount"))?;
                    l.checked_shr(shift)
                        .ok_or(Error::ValueOutOfRange("right shift overflow"))
                }
                BinaryOp::Eq => Ok(if l == r { -1 } else { 0 }),
                BinaryOp::Ne => Ok(if l == r { 0 } else { -1 }),
                BinaryOp::Lt => Ok(if l < r { -1 } else { 0 }),
                BinaryOp::Gt => Ok(if l > r { -1 } else { 0 }),
                BinaryOp::Le => Ok(if l <= r { -1 } else { 0 }),
                BinaryOp::Ge => Ok(if l >= r { -1 } else { 0 }),
            }
        }
        Expr::Symbol(_) | Expr::SectionOffset { .. } | Expr::RelocModifier { .. } => {
            Err(Error::Unsupported("symbolic LoongArch expression"))
        }
    }
}

fn slice_mask(width: u8) -> Result<u32> {
    match width {
        0 => Err(Error::Malformed("zero-width LoongArch bit slice")),
        32 => Ok(u32::MAX),
        1..=31 => Ok((1_u32 << width) - 1),
        _ => Err(Error::Malformed("LoongArch bit slice exceeds 32 bits")),
    }
}

fn slices_width(slices: &[BitSlice]) -> Result<u8> {
    let mut width = 0_u8;
    for slice in slices {
        let end = slice
            .value_lsb
            .checked_add(slice.width)
            .ok_or(Error::Malformed("LoongArch slice overflow"))?;
        width = width.max(end);
    }
    if width == 0 || width > 32 {
        Err(Error::Malformed("invalid LoongArch immediate width"))
    } else {
        Ok(width)
    }
}

fn encode_raw_bits(value: i128, width: u8, signed: bool) -> Result<u32> {
    let mask = slice_mask(width)?;
    if signed {
        let limit = 1_i128 << (width - 1);
        if value < -limit || value >= limit {
            return Err(Error::ValueOutOfRange("LoongArch signed immediate"));
        }
        let [b0, b1, b2, b3, ..] = value.to_le_bytes();
        Ok(u32::from_le_bytes([b0, b1, b2, b3]) & mask)
    } else {
        if value < 0 || value > i128::from(mask) {
            return Err(Error::ValueOutOfRange("LoongArch unsigned immediate"));
        }
        let [b0, b1, b2, b3, ..] = value.to_le_bytes();
        Ok(u32::from_le_bytes([b0, b1, b2, b3]))
    }
}

fn sign_extend(raw: u32, width: u8) -> i128 {
    if width == 32 {
        return i128::from(raw.cast_signed());
    }
    let shift = 32 - u32::from(width);
    i128::from((raw << shift).cast_signed() >> shift)
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_asm::{AsmBridge, AsmSection, AsmTarget, MemoryOperand, ObjectLowering};
    use stratum_oir::{BinaryFormat, SectionFlags, SectionKind, TargetSpec};

    fn reg_op(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        })
    }

    #[test]
    fn backend_metadata_and_counts_match() {
        assert_eq!(METADATA.family, IsaFamily::LoongArch);
        assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
        assert_eq!(backend().family(), IsaFamily::LoongArch);
        assert_eq!(backend().metadata().family, IsaFamily::LoongArch);
        assert_eq!(backend().metadata().instruction_forms, INSTRUCTION_FORMS);
        assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
        const { assert!(INSTRUCTION_FORMS >= 454) };
        const { assert!(INSTRUCTIONS.len() == 451) };
        for mnemonic in [
            "add.w", "vldi", "nop", "ret", "jr", "move", "insn8", ".byte", "insn32", "insn",
            ".inst", ".word",
        ] {
            assert!(backend().supports_mnemonic(mnemonic));
        }
        assert!(!backend().supports_mnemonic("nonexistent.insn"));
    }

    #[test]
    fn round_trip_representative_instructions() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());

        // add.w $a0, $a1, $a2
        let mut addw = Instruction::new(0, module.intern("add.w").unwrap());
        addw.operands = vec![
            Operand::Register(Register {
                name: module.intern("$a0").unwrap(),
                class: None,
                index: Some(4),
            }),
            Operand::Register(Register {
                name: module.intern("$r5").unwrap(),
                class: None,
                index: None,
            }),
            Operand::Register(Register {
                name: module.intern("$a2").unwrap(),
                class: None,
                index: Some(6),
            }),
        ];
        let encoded = b.encode_instruction(&module, &addw).unwrap();
        assert_eq!(encoded, [0xa4, 0x18, 0x10, 0x00]);
        let (decoded, len) = b
            .decode_instruction(&mut module, &encoded)
            .unwrap()
            .unwrap();
        assert_eq!(len, 4);
        assert_eq!(module.resolve(decoded.mnemonic).unwrap(), "add.w");
        assert_eq!(b.encode_instruction(&module, &decoded).unwrap(), encoded);

        // nop and ret canonical decoding and re-encoding
        let nop = Instruction::new(0, module.intern("nop").unwrap());
        let nop_bytes = b.encode_instruction(&module, &nop).unwrap();
        assert_eq!(nop_bytes, [0x00, 0x00, 0x40, 0x03]);
        let (dec_nop, _) = b
            .decode_instruction(&mut module, &nop_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(module.resolve(dec_nop.mnemonic).unwrap(), "nop");
        assert_eq!(b.encode_instruction(&module, &dec_nop).unwrap(), nop_bytes);

        let ret = Instruction::new(0, module.intern("ret").unwrap());
        let ret_bytes = b.encode_instruction(&module, &ret).unwrap();
        assert_eq!(ret_bytes, [0x20, 0x00, 0x00, 0x4c]);
        let (dec_ret, _) = b
            .decode_instruction(&mut module, &ret_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(module.resolve(dec_ret.mnemonic).unwrap(), "ret");
        assert_eq!(b.encode_instruction(&module, &dec_ret).unwrap(), ret_bytes);

        // bl -16 (discontiguous 26-bit branch offset)
        let mut bl = Instruction::new(0, module.intern("bl").unwrap());
        bl.operands = vec![Operand::Expression(Expr::Integer(-16))];
        let bl_bytes = b.encode_instruction(&module, &bl).unwrap();
        assert_eq!(bl_bytes, [0xff, 0xf3, 0xff, 0x57]);
        let (dec_bl, _) = b
            .decode_instruction(&mut module, &bl_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(module.resolve(dec_bl.mnemonic).unwrap(), "bl");
        assert_eq!(b.encode_instruction(&module, &dec_bl).unwrap(), bl_bytes);

        // Empty input decodes to None
        assert!(b.decode_instruction(&mut module, &[]).unwrap().is_none());
    }

    #[test]
    fn raw_transport_round_trips_and_validates() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::LoongArch));
        let unallocated = [0xff_u8, 0xff, 0xff, 0xff];
        let (dec32, len32) = b
            .decode_instruction(&mut module, &unallocated)
            .unwrap()
            .unwrap();
        assert_eq!(len32, 4);
        assert_eq!(module.resolve(dec32.mnemonic).unwrap(), "insn");
        assert_eq!(b.encode_instruction(&module, &dec32).unwrap(), unallocated);

        let trailing = [0xa5_u8, 0x5a];
        let (dec8, len8) = b
            .decode_instruction(&mut module, &trailing)
            .unwrap()
            .unwrap();
        assert_eq!(len8, 1);
        assert_eq!(module.resolve(dec8.mnemonic).unwrap(), "insn8");
        assert_eq!(b.encode_instruction(&module, &dec8).unwrap(), [0xa5]);

        // Raw 8-bit without pre-encoded bytes and error paths
        let mut raw8 = Instruction::new(0, module.intern(".byte").unwrap());
        assert!(b.encode_instruction(&module, &raw8).is_err());
        raw8.operands = vec![Operand::Immediate(Expr::Integer(0xab))];
        assert_eq!(b.encode_instruction(&module, &raw8).unwrap(), [0xab]);
        raw8.operands = vec![Operand::Immediate(Expr::Integer(0x100))];
        assert!(b.encode_instruction(&module, &raw8).is_err());
        raw8.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2],
            canonical: false,
        });
        assert!(b.encode_instruction(&module, &raw8).is_err());

        // Raw 32-bit without pre-encoded bytes and error paths
        let mut raw32 = Instruction::new(0, module.intern(".inst").unwrap());
        assert!(b.encode_instruction(&module, &raw32).is_err());
        raw32.operands = vec![Operand::Immediate(Expr::Integer(0x1234_5678))];
        assert_eq!(
            b.encode_instruction(&module, &raw32).unwrap(),
            [0x78, 0x56, 0x34, 0x12]
        );
        let mut raw_word = Instruction::new(0, module.intern(".word").unwrap());
        raw_word.operands = vec![Operand::Immediate(Expr::Integer(-1))];
        assert!(b.encode_instruction(&module, &raw_word).is_err());
        raw32.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2],
            canonical: false,
        });
        assert!(b.encode_instruction(&module, &raw32).is_err());
    }

    #[test]
    fn canonical_aliases_encode_and_reject_invalid_forms() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());

        // nop errors: bad opcode and unexpected operand
        let bad_nop_op = Instruction::new(1, module.intern("nop").unwrap());
        assert!(b.encode_instruction(&module, &bad_nop_op).is_err());
        let mut nop_with_arg = Instruction::new(0, module.intern("nop").unwrap());
        nop_with_arg.operands = vec![Operand::Immediate(Expr::Integer(0))];
        assert!(b.encode_instruction(&module, &nop_with_arg).is_err());

        // ret errors: bad opcode and unexpected operand
        let bad_ret_op = Instruction::new(1, module.intern("ret").unwrap());
        assert!(b.encode_instruction(&module, &bad_ret_op).is_err());
        let mut ret_with_arg = Instruction::new(0, module.intern("ret").unwrap());
        ret_with_arg.operands = vec![Operand::Immediate(Expr::Integer(0))];
        assert!(b.encode_instruction(&module, &ret_with_arg).is_err());

        // jr alias: valid and invalid operand counts
        let mut jr = Instruction::new(0, module.intern("jr").unwrap());
        assert!(b.encode_instruction(&module, &jr).is_err());
        jr.operands = vec![reg_op(&mut module, "$ra")];
        assert_eq!(
            b.encode_instruction(&module, &jr).unwrap(),
            [0x20, 0x00, 0x00, 0x4c]
        );

        // move alias: valid and invalid operand counts
        let mut mv = Instruction::new(0, module.intern("move").unwrap());
        mv.operands = vec![reg_op(&mut module, "$a0")];
        assert!(b.encode_instruction(&module, &mv).is_err());
        mv.operands.push(reg_op(&mut module, "$a1"));
        assert_eq!(
            b.encode_instruction(&module, &mv).unwrap(),
            [0xa4, 0x00, 0x15, 0x00]
        );
    }

    #[test]
    fn instruction_validation_features_and_constraints() {
        let b = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::LoongArch));
        let base_feat = module.intern("base").unwrap();
        module.target_mut().add_feature(base_feat);

        // Base instruction succeeds when feature list is non-empty
        let mut addw = Instruction::new(0, module.intern("add.w").unwrap());
        addw.operands = vec![
            reg_op(&mut module, "$r10"),
            reg_op(&mut module, "$r11"),
            reg_op(&mut module, "$r12"),
        ];
        assert_eq!(
            b.encode_instruction(&module, &addw).unwrap(),
            [0x6a, 0x31, 0x10, 0x00]
        );

        // Disabled LSX instruction falls back to raw insn during decode
        let lsx_bytes = [0x20_u8, 0x08, 0x0a, 0x70];
        let (dec_lsx, len) = b
            .decode_instruction(&mut module, &lsx_bytes)
            .unwrap()
            .unwrap();
        assert_eq!(len, 4);
        assert_eq!(module.resolve(dec_lsx.mnemonic).unwrap(), "insn");

        // Unknown mnemonic, opcode mismatch, and operand count mismatch
        let unknown = Instruction::new(0, module.intern("no.such.op").unwrap());
        assert!(b.encode_instruction(&module, &unknown).is_err());

        let mut bad_opcode = Instruction::new(9999, module.intern("add.w").unwrap());
        bad_opcode.operands = addw.operands;
        assert!(b.encode_instruction(&module, &bad_opcode).is_err());

        let mut bad_arity = Instruction::new(0, module.intern("add.w").unwrap());
        bad_arity.operands = vec![reg_op(&mut module, "$a0")];
        assert!(b.encode_instruction(&module, &bad_arity).is_err());

        // Restricted register index (csrxchg forbids rj < 2)
        let mut csrxchg = Instruction::new(0, module.intern("csrxchg").unwrap());
        csrxchg.operands = vec![
            reg_op(&mut module, "$a0"),
            reg_op(&mut module, "$zero"),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(b.encode_instruction(&module, &csrxchg).is_err());

        // Immediate below minimum (alsl.w requires 1..=4)
        let mut alsl = Instruction::new(0, module.intern("alsl.w").unwrap());
        alsl.operands = vec![
            reg_op(&mut module, "$a0"),
            reg_op(&mut module, "$a1"),
            reg_op(&mut module, "$a2"),
            Operand::Immediate(Expr::Integer(0)),
        ];
        assert!(b.encode_instruction(&module, &alsl).is_err());

        // Bitstring msbd < lsbd rejected in both encode and decode
        let mut bstr = Instruction::new(0, module.intern("bstrins.w").unwrap());
        bstr.operands = vec![
            reg_op(&mut module, "$a0"),
            reg_op(&mut module, "$a1"),
            Operand::Immediate(Expr::Integer(1)),
            Operand::Immediate(Expr::Integer(4)),
        ];
        assert!(b.encode_instruction(&module, &bstr).is_err());

        let invalid_bstr_word = (0x0060_0000_u32 | (1 << 16) | (4 << 10)).to_le_bytes();
        let (dec_bstr, _) = b
            .decode_instruction(&mut module, &invalid_bstr_word)
            .unwrap()
            .unwrap();
        assert_eq!(module.resolve(dec_bstr.mnemonic).unwrap(), "insn");
    }

    #[test]
    fn memory_flattening_and_error_cases() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        let sp = Register {
            name: module.intern("$sp").unwrap(),
            class: None,
            index: Some(3),
        };
        let a1 = Register {
            name: module.intern("$a1").unwrap(),
            class: None,
            index: Some(5),
        };

        // Valid base+disp and indexed forms
        let mut ld = Instruction::new(0, module.intern("ld.d").unwrap());
        ld.operands = vec![
            reg_op(&mut module, "$a0"),
            Operand::Memory(MemoryOperand {
                base: Some(sp),
                index: None,
                scale: 1,
                displacement: Some(Expr::Integer(16)),
            }),
        ];
        assert_eq!(
            b.encode_instruction(&module, &ld).unwrap(),
            [0x64, 0x40, 0xc0, 0x28]
        );

        let mut ldx = Instruction::new(0, module.intern("ldx.d").unwrap());
        ldx.operands = vec![
            reg_op(&mut module, "$a0"),
            Operand::Memory(MemoryOperand {
                base: Some(sp),
                index: Some(a1),
                scale: 1,
                displacement: None,
            }),
        ];
        assert_eq!(
            b.encode_instruction(&module, &ldx).unwrap(),
            [0x64, 0x14, 0x0c, 0x38]
        );

        // Base+disp rejects index
        ld.operands = vec![
            reg_op(&mut module, "$a0"),
            Operand::Memory(MemoryOperand {
                base: Some(sp),
                index: Some(a1),
                scale: 1,
                displacement: None,
            }),
        ];
        assert!(b.encode_instruction(&module, &ld).is_err());

        // Indexed rejects displacement and non-unit scale
        ldx.operands = vec![
            reg_op(&mut module, "$a0"),
            Operand::Memory(MemoryOperand {
                base: Some(sp),
                index: Some(a1),
                scale: 1,
                displacement: Some(Expr::Integer(4)),
            }),
        ];
        assert!(b.encode_instruction(&module, &ldx).is_err());

        ldx.operands = vec![
            reg_op(&mut module, "$a0"),
            Operand::Memory(MemoryOperand {
                base: Some(sp),
                index: Some(a1),
                scale: 2,
                displacement: None,
            }),
        ];
        assert!(b.encode_instruction(&module, &ldx).is_err());

        // Non-memory mnemonic leaves memory operand unflattened (fails arity)
        let mut addw = Instruction::new(0, module.intern("add.w").unwrap());
        addw.operands = vec![
            reg_op(&mut module, "$a0"),
            Operand::Memory(MemoryOperand {
                base: Some(sp),
                index: None,
                scale: 1,
                displacement: None,
            }),
        ];
        assert!(b.encode_instruction(&module, &addw).is_err());
    }

    #[test]
    fn register_parsing_aliases_and_errors() {
        let b = backend();
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());

        // Non-register operand, wrong class, and name/index mismatch
        let mut addw = Instruction::new(0, module.intern("add.w").unwrap());
        addw.operands = vec![
            Operand::Immediate(Expr::Integer(0)),
            reg_op(&mut module, "$a1"),
            reg_op(&mut module, "$a2"),
        ];
        assert!(b.encode_instruction(&module, &addw).is_err());

        let fpr_class = module.intern("fpr").unwrap();
        addw.operands = vec![
            Operand::Register(Register {
                name: module.intern("$a0").unwrap(),
                class: Some(fpr_class),
                index: Some(4),
            }),
            reg_op(&mut module, "$a1"),
            reg_op(&mut module, "$a2"),
        ];
        assert!(b.encode_instruction(&module, &addw).is_err());

        addw.operands = vec![
            Operand::Register(Register {
                name: module.intern("$r4").unwrap(),
                class: None,
                index: Some(5),
            }),
            reg_op(&mut module, "$a1"),
            reg_op(&mut module, "$a2"),
        ];
        assert!(b.encode_instruction(&module, &addw).is_err());

        // Exercise FPR encoding through public API (hits parse_fpr in lib-test binary)
        let mut fadd = Instruction::new(0, module.intern("fadd.s").unwrap());
        fadd.operands = vec![
            reg_op(&mut module, "$fa0"),
            reg_op(&mut module, "$ft0"),
            reg_op(&mut module, "$fs0"),
        ];
        assert_eq!(
            b.encode_instruction(&module, &fadd).unwrap(),
            [0x00, 0xe1, 0x00, 0x01]
        );

        // Prefixed index edge cases
        assert_eq!(parse_prefixed_index("r", "r", 31), None);
        assert_eq!(parse_prefixed_index("r01", "r", 31), None);
        assert_eq!(parse_prefixed_index("r10", "r", 31), Some(10));
        assert_eq!(parse_prefixed_index("r32", "r", 31), None);
        assert_eq!(parse_prefixed_index("rx", "r", 31), None);

        // Exhaustive GPR ABI names
        assert_gpr_aliases();

        // Exhaustive FPR ABI names
        assert_fpr_aliases();
    }

    fn assert_gpr_aliases() {
        let gpr_cases = [
            ("zero", 0),
            ("ra", 1),
            ("tp", 2),
            ("sp", 3),
            ("a0", 4),
            ("v0", 4),
            ("a1", 5),
            ("v1", 5),
            ("a2", 6),
            ("a3", 7),
            ("a4", 8),
            ("a5", 9),
            ("a6", 10),
            ("a7", 11),
            ("t0", 12),
            ("t1", 13),
            ("t2", 14),
            ("t3", 15),
            ("t4", 16),
            ("t5", 17),
            ("t6", 18),
            ("t7", 19),
            ("t8", 20),
            ("x", 21),
            ("fp", 22),
            ("s9", 22),
            ("s0", 23),
            ("s1", 24),
            ("s2", 25),
            ("s3", 26),
            ("s4", 27),
            ("s5", 28),
            ("s6", 29),
            ("s7", 30),
            ("s8", 31),
        ];
        for (name, expected) in gpr_cases {
            assert_eq!(parse_gpr(name), Some(expected));
        }
        assert_eq!(parse_gpr("bogus"), None);
    }

    fn assert_fpr_aliases() {
        let fpr_cases = [
            ("f0", 0),
            ("f31", 31),
            ("fa0", 0),
            ("fv0", 0),
            ("fa1", 1),
            ("fv1", 1),
            ("fa2", 2),
            ("fa3", 3),
            ("fa4", 4),
            ("fa5", 5),
            ("fa6", 6),
            ("fa7", 7),
            ("ft0", 8),
            ("ft1", 9),
            ("ft2", 10),
            ("ft3", 11),
            ("ft4", 12),
            ("ft5", 13),
            ("ft6", 14),
            ("ft7", 15),
            ("ft8", 16),
            ("ft9", 17),
            ("ft10", 18),
            ("ft11", 19),
            ("ft12", 20),
            ("ft13", 21),
            ("ft14", 22),
            ("ft15", 23),
            ("fs0", 24),
            ("fs1", 25),
            ("fs2", 26),
            ("fs3", 27),
            ("fs4", 28),
            ("fs5", 29),
            ("fs6", 30),
            ("fs7", 31),
        ];
        for (name, expected) in fpr_cases {
            assert_eq!(parse_fpr(name), Some(expected));
        }
        assert_eq!(parse_fpr("bogus"), None);
    }

    fn eval_bin(op: BinaryOp, l: i128, r: i128) -> Result<i128> {
        eval_expr(&Expr::binary(op, Expr::Integer(l), Expr::Integer(r)))
    }

    #[test]
    fn expression_evaluation_covers_all_operators_and_errors() {
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        assert!(eval_operand_int(&reg_op(&mut module, "$a0")).is_err());

        // Unary ops
        assert_eq!(
            eval_expr(&Expr::unary(UnaryOp::Neg, Expr::Integer(5))).unwrap(),
            -5
        );
        assert!(eval_expr(&Expr::unary(UnaryOp::Neg, Expr::Integer(i128::MIN))).is_err());
        assert_eq!(
            eval_expr(&Expr::unary(UnaryOp::BitNot, Expr::Integer(0))).unwrap(),
            -1
        );
        assert_eq!(
            eval_expr(&Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0))).unwrap(),
            1
        );
        assert_eq!(
            eval_expr(&Expr::unary(UnaryOp::LogicalNot, Expr::Integer(7))).unwrap(),
            0
        );

        // Arithmetic and bitwise binary ops
        assert_eq!(eval_bin(BinaryOp::Add, 2, 3).unwrap(), 5);
        assert!(eval_bin(BinaryOp::Add, i128::MAX, 1).is_err());
        assert_eq!(eval_bin(BinaryOp::Sub, 9, 4).unwrap(), 5);
        assert!(eval_bin(BinaryOp::Sub, i128::MIN, 1).is_err());
        assert_eq!(eval_bin(BinaryOp::Mul, 3, 4).unwrap(), 12);
        assert!(eval_bin(BinaryOp::Mul, i128::MAX, 2).is_err());
        assert_eq!(eval_bin(BinaryOp::Div, 10, 3).unwrap(), 3);
        assert!(eval_bin(BinaryOp::Div, 10, 0).is_err());
        assert!(eval_bin(BinaryOp::Div, i128::MIN, -1).is_err());
        assert_eq!(eval_bin(BinaryOp::Rem, 10, 3).unwrap(), 1);
        assert!(eval_bin(BinaryOp::Rem, 10, 0).is_err());
        assert!(eval_bin(BinaryOp::Rem, i128::MIN, -1).is_err());
        assert_eq!(eval_bin(BinaryOp::BitAnd, 0b110, 0b101).unwrap(), 0b100);
        assert_eq!(eval_bin(BinaryOp::BitOr, 0b110, 0b101).unwrap(), 0b111);
        assert_eq!(eval_bin(BinaryOp::BitXor, 0b110, 0b101).unwrap(), 0b011);
    }

    #[test]
    fn expression_shifts_comparisons_and_symbols() {
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        assert_eq!(
            eval_expr(&Expr::binary(
                BinaryOp::Shl,
                Expr::Integer(1),
                Expr::Integer(4)
            ))
            .unwrap(),
            16
        );
        assert!(
            eval_expr(&Expr::binary(
                BinaryOp::Shl,
                Expr::Integer(1),
                Expr::Integer(-1)
            ))
            .is_err()
        );
        assert!(
            eval_expr(&Expr::binary(
                BinaryOp::Shl,
                Expr::Integer(1),
                Expr::Integer(128)
            ))
            .is_err()
        );
        assert_eq!(
            eval_expr(&Expr::binary(
                BinaryOp::Shr,
                Expr::Integer(16),
                Expr::Integer(2)
            ))
            .unwrap(),
            4
        );
        assert!(
            eval_expr(&Expr::binary(
                BinaryOp::Shr,
                Expr::Integer(16),
                Expr::Integer(-1)
            ))
            .is_err()
        );
        assert!(
            eval_expr(&Expr::binary(
                BinaryOp::Shr,
                Expr::Integer(16),
                Expr::Integer(128)
            ))
            .is_err()
        );

        let cmp_cases = [
            (BinaryOp::Eq, 5, 5, -1),
            (BinaryOp::Eq, 5, 6, 0),
            (BinaryOp::Ne, 5, 5, 0),
            (BinaryOp::Ne, 5, 6, -1),
            (BinaryOp::Lt, 4, 5, -1),
            (BinaryOp::Lt, 5, 5, 0),
            (BinaryOp::Gt, 6, 5, -1),
            (BinaryOp::Gt, 5, 5, 0),
            (BinaryOp::Le, 5, 5, -1),
            (BinaryOp::Le, 6, 5, 0),
            (BinaryOp::Ge, 5, 5, -1),
            (BinaryOp::Ge, 4, 5, 0),
        ];
        for (op, l, r, expected) in cmp_cases {
            assert_eq!(
                eval_expr(&Expr::binary(op, Expr::Integer(l), Expr::Integer(r))).unwrap(),
                expected
            );
        }

        let sym = module.intern("target_sym").unwrap();
        let text = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                text,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();
        assert!(eval_expr(&Expr::Symbol(sym)).is_err());
        assert!(eval_expr(&Expr::SectionOffset { section, offset: 0 }).is_err());
        assert!(eval_expr(&Expr::reloc_modifier(sym, Expr::Integer(0))).is_err());
    }

    #[test]
    fn bit_helpers_validate_edge_widths_and_bounds() {
        // slice_mask
        assert!(slice_mask(0).is_err());
        assert_eq!(slice_mask(32).unwrap(), u32::MAX);
        assert!(slice_mask(33).is_err());

        // slices_width
        assert!(slices_width(&[]).is_err());
        assert!(
            slices_width(&[BitSlice {
                instruction_lsb: 0,
                value_lsb: 20,
                width: 16,
            }])
            .is_err()
        );
        assert!(
            slices_width(&[BitSlice {
                instruction_lsb: 0,
                value_lsb: 250,
                width: 10,
            }])
            .is_err()
        );

        // encode_raw_bits
        assert!(encode_raw_bits(-9, 4, true).is_err());
        assert!(encode_raw_bits(8, 4, true).is_err());
        assert_eq!(encode_raw_bits(-1, 32, true).unwrap(), u32::MAX);
        assert!(encode_raw_bits(-1, 4, false).is_err());
        assert!(encode_raw_bits(16, 4, false).is_err());
        assert_eq!(
            encode_raw_bits(i128::from(u32::MAX), 32, false).unwrap(),
            u32::MAX
        );

        // sign_extend 32-bit
        assert_eq!(sign_extend(u32::MAX, 32), -1);
        assert_eq!(sign_extend(0x7fff_ffff, 32), i128::from(i32::MAX));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive synthetic form overlap, scale, and decode-bounds test"
    )]
    fn synthetic_form_guards_cover_overlap_scale_and_decode_bounds() {
        const IMM_SLICE_4: &[BitSlice] = &[BitSlice {
            instruction_lsb: 0,
            value_lsb: 0,
            width: 4,
        }];
        const OVERLAP_REG: FormDef = FormDef {
            opcode: 0,
            mnemonic: "syn.reg",
            mask: 0xffff_ffff,
            value: 0x0000_0001,
            feature: "base",
            constraint: FormConstraint::None,
            operands: &[OperandSpec::Reg {
                class: RegClass::Gpr,
                slice: BitSlice {
                    instruction_lsb: 0,
                    value_lsb: 0,
                    width: 5,
                },
                min_index: 0,
                max_index: 31,
            }],
        };
        const OVERLAP_IMM: FormDef = FormDef {
            opcode: 0,
            mnemonic: "syn.imm",
            mask: 0xffff_fff0,
            value: 0x0000_0001,
            feature: "base",
            constraint: FormConstraint::None,
            operands: &[OperandSpec::Imm {
                slices: IMM_SLICE_4,
                signed: false,
                scale: 1,
                bias: 0,
                minimum: 0,
                maximum: 15,
                is_branch: false,
            }],
        };
        const BAD_SCALE: FormDef = FormDef {
            opcode: 0,
            mnemonic: "syn.scale",
            mask: 0xffff_fff0,
            value: 0,
            feature: "base",
            constraint: FormConstraint::None,
            operands: &[OperandSpec::Imm {
                slices: IMM_SLICE_4,
                signed: false,
                scale: 0,
                bias: 0,
                minimum: 0,
                maximum: 15,
                is_branch: false,
            }],
        };
        const BOUNDED_IMM: FormDef = FormDef {
            opcode: 0,
            mnemonic: "syn.bound",
            mask: 0xffff_fff0,
            value: 0,
            feature: "base",
            constraint: FormConstraint::None,
            operands: &[OperandSpec::Imm {
                slices: IMM_SLICE_4,
                signed: false,
                scale: 1,
                bias: 0,
                minimum: 2,
                maximum: 5,
                is_branch: false,
            }],
        };

        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        let r0 = reg_op(&mut module, "$r0");
        assert!(encode_form(&module, &OVERLAP_REG, &[r0]).is_err());
        assert!(
            encode_form(
                &module,
                &OVERLAP_IMM,
                &[Operand::Immediate(Expr::Integer(0))]
            )
            .is_err()
        );
        assert!(encode_form(&module, &BAD_SCALE, &[Operand::Immediate(Expr::Integer(0))]).is_err());

        // decode_form register out-of-range (csrxchg with rj = 0)
        let csrxchg_form = FORMS.iter().find(|f| f.mnemonic == "csrxchg").unwrap();
        assert!(
            decode_form(&mut module, csrxchg_form, 0x0400_0000, [0, 0, 0, 4])
                .unwrap()
                .is_none()
        );

        // decode_form immediate below min, above max, and in range
        assert!(
            decode_form(&mut module, &BOUNDED_IMM, 1, [1, 0, 0, 0])
                .unwrap()
                .is_none()
        );
        assert!(
            decode_form(&mut module, &BOUNDED_IMM, 6, [6, 0, 0, 0])
                .unwrap()
                .is_none()
        );
        assert!(
            decode_form(&mut module, &BOUNDED_IMM, 3, [3, 0, 0, 0])
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn synthetic_five_operand_form_skips_imm_tracking_slot() {
        const SLICE_BIT20: &[BitSlice] = &[BitSlice {
            instruction_lsb: 20,
            value_lsb: 0,
            width: 1,
        }];
        const FIVE_OP: FormDef = FormDef {
            opcode: 0,
            mnemonic: "syn.five",
            mask: 0xffe0_0000,
            value: 0,
            feature: "base",
            constraint: FormConstraint::None,
            operands: &[
                OperandSpec::Reg {
                    class: RegClass::Gpr,
                    slice: BitSlice {
                        instruction_lsb: 0,
                        value_lsb: 0,
                        width: 5,
                    },
                    min_index: 0,
                    max_index: 31,
                },
                OperandSpec::Reg {
                    class: RegClass::Gpr,
                    slice: BitSlice {
                        instruction_lsb: 5,
                        value_lsb: 0,
                        width: 5,
                    },
                    min_index: 0,
                    max_index: 31,
                },
                OperandSpec::Reg {
                    class: RegClass::Gpr,
                    slice: BitSlice {
                        instruction_lsb: 10,
                        value_lsb: 0,
                        width: 5,
                    },
                    min_index: 0,
                    max_index: 31,
                },
                OperandSpec::Reg {
                    class: RegClass::Gpr,
                    slice: BitSlice {
                        instruction_lsb: 15,
                        value_lsb: 0,
                        width: 5,
                    },
                    min_index: 0,
                    max_index: 31,
                },
                OperandSpec::Imm {
                    slices: SLICE_BIT20,
                    signed: false,
                    scale: 1,
                    bias: 0,
                    minimum: 0,
                    maximum: 1,
                    is_branch: false,
                },
            ],
        };

        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        let five_ops = vec![
            reg_op(&mut module, "$r0"),
            reg_op(&mut module, "$r1"),
            reg_op(&mut module, "$r2"),
            reg_op(&mut module, "$r3"),
            Operand::Immediate(Expr::Integer(1)),
        ];
        let encoded = encode_form(&module, &FIVE_OP, &five_ops).unwrap();
        let raw: [u8; 4] = encoded.try_into().unwrap();
        let word = u32::from_le_bytes(raw);
        assert!(
            decode_form(&mut module, &FIVE_OP, word, raw)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn object_lowering_round_trips_elf() {
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        let text = module.intern(".text").unwrap();
        let _sec = module
            .add_section(AsmSection::new(
                text,
                SectionKind::Text,
                4,
                SectionFlags::code(),
            ))
            .unwrap();

        let bridge = ObjectLowering::new(backend());
        let obj = bridge.lower_to_oir(&module, BinaryFormat::Elf).unwrap();
        let raised = bridge.raise_from_oir(&obj).unwrap();
        assert_eq!(raised.section_count(), 1);
    }
}
