//! The byte-identical ARM (A32) and Thumb (T16/T32) instruction encoder.
#![expect(
    clippy::similar_names,
    reason = "ARM operand field names mirror architecture notation"
)]

use crate::encode_thumb::{encode_thumb, parse_arm_barrier_opt};
use crate::encode_vfp::encode_vfp;
use crate::error::{Error, ErrorKind, Result};
use crate::operand::{
    Mem, MemMode, RegList, RichOperand, Shift, ShiftAmount, ShiftKind, parse_rich,
};
use crate::reg::Register;
use crate::reloc::{Encoded, RelocKind, RelocReq};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::AsmSectionId;
use stratum_gas_expr::{
    BinaryOp as GasBinaryOp, Expr, FoldValue, contains_location as contains_dot, eval,
    eval_dot_relative, eval_with_location,
};

const COND_AL_CODE: u8 = 14;

/// Encodes a single ARM (A32) instruction into its four little-endian machine-code bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, an immediate is out of range, or the operand combination is
/// unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_with_relocs(mnemonic, operands)?.bytes)
}

/// Encodes a single ARM (A32) instruction, reporting any relocations its symbolic operands need.
///
/// # Errors
///
/// Returns an [`Error`] under the same conditions as [`encode`].
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    let lower = mnemonic.to_ascii_lowercase();
    let ops = parse_rich(operands)?;
    if let Some(res) = try_vfp_with_cond(&lower, &ops) {
        let word = res?;
        return Ok(Encoded {
            bytes: word.to_le_bytes().to_vec(),
            relocations: Vec::new(),
        });
    }
    let parsed = parse_a32_mnemonic(&lower)?;
    let (word, relocations) = parsed.encode(&ops)?;
    Ok(Encoded {
        bytes: word.to_le_bytes().to_vec(),
        relocations,
    })
}

/// Encodes one instruction in Thumb mode (Thumb-16 or Thumb-32).
///
/// # Errors
///
/// Returns an [`Error`] when the mnemonic or operand form is unsupported or malformed.
pub fn encode_thumb_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    encode_thumb(mnemonic, operands)
}

fn try_vfp_with_cond(lower: &str, ops: &[RichOperand]) -> Option<Result<u32>> {
    if !lower.starts_with('v') {
        return None;
    }
    if let Some(res) = encode_vfp(lower, u32::from(COND_AL_CODE) << 28, ops) {
        return Some(res);
    }
    // Support conditional VFP mnemonics like `vaddeq.f32` or `vmovne`.
    let (head, tail) = match lower.split_once('.') {
        Some((h, t)) => (h, Some(t)),
        None => (lower, None),
    };
    if head.len() >= 4 {
        let split = head.len() - 2;
        if let (Some(stem), Some(suffix)) = (head.get(..split), head.get(split..))
            && let Some(cond) = parse_cond_code(suffix)
        {
            let rebuilt = match tail {
                Some(t) => alloc::format!("{stem}.{t}"),
                None => String::from(stem),
            };
            return encode_vfp(&rebuilt, u32::from(cond) << 28, ops);
        }
    }
    None
}

/// Parses an ARM 4-bit condition suffix (`eq`..`al`, plus `hs`/`lo`).
pub(crate) fn parse_cond_code(suffix: &str) -> Option<u8> {
    match suffix {
        "eq" => Some(0),
        "ne" => Some(1),
        "cs" | "hs" => Some(2),
        "cc" | "lo" => Some(3),
        "mi" => Some(4),
        "pl" => Some(5),
        "vs" => Some(6),
        "vc" => Some(7),
        "hi" => Some(8),
        "ls" => Some(9),
        "ge" => Some(10),
        "lt" => Some(11),
        "gt" => Some(12),
        "le" => Some(13),
        "al" => Some(14),
        _ => None,
    }
}

/// Extracts the symbol name and constant offset from a symbolic branch expression.
pub(crate) fn symbol_ref(expr: &Expr) -> Option<(String, i64)> {
    match expr {
        Expr::Symbol { name, .. } => Some((name.clone(), 0)),
        Expr::Reloc { expr, .. } => symbol_ref(expr),
        Expr::Binary {
            op: GasBinaryOp::Add,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, 1).or_else(|| symbol_plus_const(rhs, lhs, 1)),
        Expr::Binary {
            op: GasBinaryOp::Sub,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, -1),
        _ => None,
    }
}

fn symbol_plus_const(symbol: &Expr, constant: &Expr, sign: i64) -> Option<(String, i64)> {
    let (name, base) = symbol_ref(symbol)?;
    let value = eval(constant, &no_symbols)?;
    let narrowed = i64::try_from(value).ok()?;
    Some((name, base.wrapping_add(sign.wrapping_mul(narrowed))))
}

mod op {
    pub const AND: u32 = 0b0000;
    pub const EOR: u32 = 0b0001;
    pub const SUB: u32 = 0b0010;
    pub const RSB: u32 = 0b0011;
    pub const ADD: u32 = 0b0100;
    pub const ADC: u32 = 0b0101;
    pub const SBC: u32 = 0b0110;
    pub const RSC: u32 = 0b0111;
    pub const TST: u32 = 0b1000;
    pub const TEQ: u32 = 0b1001;
    pub const CMP: u32 = 0b1010;
    pub const CMN: u32 = 0b1011;
    pub const ORR: u32 = 0b1100;
    pub const MOV: u32 = 0b1101;
    pub const BIC: u32 = 0b1110;
    pub const MVN: u32 = 0b1111;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum A32Op {
    Nop,
    Dp(u32),
    Movw,
    Movt,
    Shift(ShiftKind),
    Mul,
    Mla,
    Mls,
    Umull,
    Umlal,
    Smull,
    Smlal,
    Sdiv,
    Udiv,
    Clz,
    Rbit,
    Rev,
    Rev16,
    Uxtb,
    Uxth,
    Sxtb,
    Sxth,
    Ubfx,
    Sbfx,
    Bfi,
    Bfc,
    Ldr,
    Str,
    Ldrb,
    Strb,
    Ldrh,
    Strh,
    Ldrsb,
    Ldrsh,
    Ldrd,
    Strd,
    Ldm(u32),
    Stm(u32),
    Push,
    Pop,
    B,
    Bl,
    Bx,
    Blx,
    Svc,
    Dmb,
    Dsb,
    Isb,
}

impl A32Op {
    const fn supports_s(self) -> bool {
        matches!(
            self,
            Self::Dp(
                op::AND
                    | op::EOR
                    | op::SUB
                    | op::RSB
                    | op::ADD
                    | op::ADC
                    | op::SBC
                    | op::RSC
                    | op::ORR
                    | op::MOV
                    | op::BIC
                    | op::MVN
            ) | Self::Shift(_)
                | Self::Mul
                | Self::Mla
                | Self::Umull
                | Self::Umlal
                | Self::Smull
                | Self::Smlal
        )
    }

    const fn is_unconditional_only(self) -> bool {
        matches!(self, Self::Dmb | Self::Dsb | Self::Isb)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedA32 {
    op: A32Op,
    cond: u8,
    set_flags: bool,
}

fn base_a32_op(name: &str) -> Option<A32Op> {
    match name {
        "nop" => Some(A32Op::Nop),
        "and" => Some(A32Op::Dp(op::AND)),
        "eor" => Some(A32Op::Dp(op::EOR)),
        "sub" => Some(A32Op::Dp(op::SUB)),
        "rsb" => Some(A32Op::Dp(op::RSB)),
        "add" => Some(A32Op::Dp(op::ADD)),
        "adc" => Some(A32Op::Dp(op::ADC)),
        "sbc" => Some(A32Op::Dp(op::SBC)),
        "rsc" => Some(A32Op::Dp(op::RSC)),
        "tst" => Some(A32Op::Dp(op::TST)),
        "teq" => Some(A32Op::Dp(op::TEQ)),
        "cmp" => Some(A32Op::Dp(op::CMP)),
        "cmn" => Some(A32Op::Dp(op::CMN)),
        "orr" => Some(A32Op::Dp(op::ORR)),
        "mov" => Some(A32Op::Dp(op::MOV)),
        "bic" => Some(A32Op::Dp(op::BIC)),
        "mvn" => Some(A32Op::Dp(op::MVN)),
        "movw" => Some(A32Op::Movw),
        "movt" => Some(A32Op::Movt),
        "lsl" | "asl" => Some(A32Op::Shift(ShiftKind::Lsl)),
        "lsr" => Some(A32Op::Shift(ShiftKind::Lsr)),
        "asr" => Some(A32Op::Shift(ShiftKind::Asr)),
        "ror" => Some(A32Op::Shift(ShiftKind::Ror)),
        "rrx" => Some(A32Op::Shift(ShiftKind::Rrx)),
        "mul" => Some(A32Op::Mul),
        "mla" => Some(A32Op::Mla),
        "mls" => Some(A32Op::Mls),
        "umull" => Some(A32Op::Umull),
        "umlal" => Some(A32Op::Umlal),
        "smull" => Some(A32Op::Smull),
        "smlal" => Some(A32Op::Smlal),
        "sdiv" => Some(A32Op::Sdiv),
        "udiv" => Some(A32Op::Udiv),
        "clz" => Some(A32Op::Clz),
        "rbit" => Some(A32Op::Rbit),
        "rev" => Some(A32Op::Rev),
        "rev16" => Some(A32Op::Rev16),
        "uxtb" => Some(A32Op::Uxtb),
        "uxth" => Some(A32Op::Uxth),
        "sxtb" => Some(A32Op::Sxtb),
        "sxth" => Some(A32Op::Sxth),
        "ubfx" => Some(A32Op::Ubfx),
        "sbfx" => Some(A32Op::Sbfx),
        "bfi" => Some(A32Op::Bfi),
        "bfc" => Some(A32Op::Bfc),
        "ldr" => Some(A32Op::Ldr),
        "str" => Some(A32Op::Str),
        "ldrb" => Some(A32Op::Ldrb),
        "strb" => Some(A32Op::Strb),
        "ldrh" => Some(A32Op::Ldrh),
        "strh" => Some(A32Op::Strh),
        "ldrsb" => Some(A32Op::Ldrsb),
        "ldrsh" => Some(A32Op::Ldrsh),
        "ldrd" => Some(A32Op::Ldrd),
        "strd" => Some(A32Op::Strd),
        // LDM/STM addressing mode (P << 1 | U): da=00, ia=01, db=10, ib=11
        "ldm" | "ldmia" | "ldmfd" => Some(A32Op::Ldm(0b01)),
        "ldmib" | "ldmed" => Some(A32Op::Ldm(0b11)),
        "ldmda" | "ldmfa" => Some(A32Op::Ldm(0b00)),
        "ldmdb" | "ldmea" => Some(A32Op::Ldm(0b10)),
        "stm" | "stmia" | "stmea" => Some(A32Op::Stm(0b01)),
        "stmib" | "stmfa" => Some(A32Op::Stm(0b11)),
        "stmda" | "stmed" => Some(A32Op::Stm(0b00)),
        "stmdb" | "stmfd" => Some(A32Op::Stm(0b10)),
        "push" => Some(A32Op::Push),
        "pop" => Some(A32Op::Pop),
        "b" => Some(A32Op::B),
        "bl" => Some(A32Op::Bl),
        "bx" => Some(A32Op::Bx),
        "blx" => Some(A32Op::Blx),
        "svc" | "swi" => Some(A32Op::Svc),
        "dmb" => Some(A32Op::Dmb),
        "dsb" => Some(A32Op::Dsb),
        "isb" => Some(A32Op::Isb),
        _ => None,
    }
}

fn parse_a32_mnemonic(lower: &str) -> Result<ParsedA32> {
    if let Some(op) = base_a32_op(lower) {
        return Ok(ParsedA32 {
            op,
            cond: COND_AL_CODE,
            set_flags: false,
        });
    }
    if let Some(stem) = lower.strip_suffix('s')
        && let Some(op) = base_a32_op(stem)
        && op.supports_s()
    {
        return Ok(ParsedA32 {
            op,
            cond: COND_AL_CODE,
            set_flags: true,
        });
    }
    // Check UAL conditional form: `<op>[s]<cond>` (e.g. `addeq`, `addseq`, `ldreqb` -> `ldrbeq`).
    if lower.len() >= 3 {
        let split = lower.len() - 2;
        if let (Some(prefix), Some(suffix)) = (lower.get(..split), lower.get(split..))
            && let Some(cond) = parse_cond_code(suffix)
        {
            if let Some(op) = base_a32_op(prefix)
                && !op.is_unconditional_only()
            {
                return Ok(ParsedA32 {
                    op,
                    cond,
                    set_flags: false,
                });
            }
            if let Some(stem) = prefix.strip_suffix('s')
                && let Some(op) = base_a32_op(stem)
                && op.supports_s()
            {
                return Ok(ParsedA32 {
                    op,
                    cond,
                    set_flags: true,
                });
            }
        }
    }
    // Check legacy `<op><cond>s` (e.g. `addeqs`).
    if lower.len() >= 4
        && let Some(without_s) = lower.strip_suffix('s')
    {
        let split = without_s.len() - 2;
        if let (Some(stem), Some(suffix)) = (without_s.get(..split), without_s.get(split..))
            && let Some(cond) = parse_cond_code(suffix)
            && let Some(op) = base_a32_op(stem)
            && op.supports_s()
        {
            return Ok(ParsedA32 {
                op,
                cond,
                set_flags: true,
            });
        }
    }
    Err(Error::new(ErrorKind::UnknownMnemonic))
}

impl ParsedA32 {
    fn encode(self, ops: &[RichOperand]) -> Result<(u32, Vec<RelocReq>)> {
        let cond = u32::from(self.cond) << 28;
        let plain = |word: Result<u32>| word.map(|w| (w, Vec::new()));
        match self.op {
            A32Op::Nop => plain(encode_nop(cond, ops)),
            A32Op::Dp(opcode) => plain(encode_dp(cond, opcode, self.set_flags, ops)),
            A32Op::Movw => plain(encode_move_imm16(cond | 0x0300_0000, ops)),
            A32Op::Movt => plain(encode_move_imm16(cond | 0x0340_0000, ops)),
            A32Op::Shift(kind) => plain(encode_shift_mnemonic(cond, kind, self.set_flags, ops)),
            A32Op::Mul => plain(encode_mul(cond, self.set_flags, ops)),
            A32Op::Mla => plain(encode_mla_mls(cond, 0x0020_0090, self.set_flags, ops)),
            A32Op::Mls => plain(encode_mla_mls(cond, 0x0060_0090, false, ops)),
            A32Op::Umull => plain(encode_mull(cond, 0x0080_0090, self.set_flags, ops)),
            A32Op::Umlal => plain(encode_mull(cond, 0x00a0_0090, self.set_flags, ops)),
            A32Op::Smull => plain(encode_mull(cond, 0x00c0_0090, self.set_flags, ops)),
            A32Op::Smlal => plain(encode_mull(cond, 0x00e0_0090, self.set_flags, ops)),
            A32Op::Sdiv => plain(encode_div(cond, 0x0710_f010, ops)),
            A32Op::Udiv => plain(encode_div(cond, 0x0730_f010, ops)),
            A32Op::Clz => plain(encode_unary_rm(cond | 0x016f_0f10, ops)),
            A32Op::Rbit => plain(encode_unary_rm(cond | 0x06ff_0f30, ops)),
            A32Op::Rev => plain(encode_unary_rm(cond | 0x06bf_0f30, ops)),
            A32Op::Rev16 => plain(encode_unary_rm(cond | 0x06bf_0fb0, ops)),
            A32Op::Uxtb => plain(encode_extend(cond | 0x06ef_0070, ops)),
            A32Op::Uxth => plain(encode_extend(cond | 0x06ff_0070, ops)),
            A32Op::Sxtb => plain(encode_extend(cond | 0x06af_0070, ops)),
            A32Op::Sxth => plain(encode_extend(cond | 0x06bf_0070, ops)),
            A32Op::Ubfx => plain(encode_bfx(cond | 0x07e0_0050, ops)),
            A32Op::Sbfx => plain(encode_bfx(cond | 0x07a0_0050, ops)),
            A32Op::Bfi => plain(encode_bfi(cond, ops)),
            A32Op::Bfc => plain(encode_bfc(cond, ops)),
            A32Op::Ldr => plain(encode_ldst_word_byte(cond, true, false, ops)),
            A32Op::Str => plain(encode_ldst_word_byte(cond, false, false, ops)),
            A32Op::Ldrb => plain(encode_ldst_word_byte(cond, true, true, ops)),
            A32Op::Strb => plain(encode_ldst_word_byte(cond, false, true, ops)),
            A32Op::Ldrh => plain(encode_ldst_extra(cond, 1, 0b1011, ops)),
            A32Op::Strh => plain(encode_ldst_extra(cond, 0, 0b1011, ops)),
            A32Op::Ldrsb => plain(encode_ldst_extra(cond, 1, 0b1101, ops)),
            A32Op::Ldrsh => plain(encode_ldst_extra(cond, 1, 0b1111, ops)),
            A32Op::Ldrd => plain(encode_ldst_double(cond, 0b1101, ops)),
            A32Op::Strd => plain(encode_ldst_double(cond, 0b1111, ops)),
            A32Op::Ldm(pu) => plain(encode_ldm_stm(cond, true, pu, ops)),
            A32Op::Stm(pu) => plain(encode_ldm_stm(cond, false, pu, ops)),
            A32Op::Push => plain(encode_push(cond, ops)),
            A32Op::Pop => plain(encode_pop(cond, ops)),
            A32Op::B => encode_branch(cond, false, ops),
            A32Op::Bl => encode_branch(cond, true, ops),
            A32Op::Bx => plain(encode_bx(cond, false, ops)),
            A32Op::Blx => encode_blx(cond, ops),
            A32Op::Svc => plain(encode_svc(cond, ops)),
            A32Op::Dmb => plain(encode_a32_barrier(0xf57f_f050, ops)),
            A32Op::Dsb => plain(encode_a32_barrier(0xf57f_f040, ops)),
            A32Op::Isb => plain(encode_a32_barrier(0xf57f_f060, ops)),
        }
    }
}

fn no_symbols(_: &str) -> Option<i128> {
    None
}

pub(crate) fn eval_const(expr: &Expr) -> Result<i128> {
    match eval(expr, &no_symbols) {
        Some(value) => Ok(value),
        None => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn dot_relative_offset(expr: &Expr) -> Option<i128> {
    eval_dot_relative(expr, &no_symbols)
}

fn encode_arm_immediate(val: u32) -> Option<u32> {
    if val <= 0xff {
        return Some(val);
    }
    let mut rotate = 2u32;
    while rotate < 32 {
        let candidate = val.rotate_left(rotate);
        if candidate <= 0xff {
            return Some(candidate | ((rotate / 2) << 8));
        }
        rotate += 2;
    }
    None
}

fn modified_immediate(value: i128) -> Result<u32> {
    if value < 0 || value > i128::from(u32::MAX) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let raw = u32::try_from(value).unwrap_or(0);
    encode_arm_immediate(raw).ok_or(Error::new(ErrorKind::ImmediateOutOfRange))
}

pub(crate) fn expect_zero(ops: &[RichOperand]) -> Result<()> {
    if ops.is_empty() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

pub(crate) fn expect_one(ops: &[RichOperand]) -> Result<&RichOperand> {
    match ops {
        [single] => Ok(single),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

pub(crate) fn expect_two(ops: &[RichOperand]) -> Result<(&RichOperand, &RichOperand)> {
    match ops {
        [first, second] => Ok((first, second)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

pub(crate) fn expect_three(
    ops: &[RichOperand],
) -> Result<(&RichOperand, &RichOperand, &RichOperand)> {
    match ops {
        [first, second, third] => Ok((first, second, third)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

pub(crate) fn as_plain_reg(operand: &RichOperand) -> Result<Register> {
    match operand {
        RichOperand::Register { reg, shift: None } if !reg.writeback() => Ok(*reg),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn as_gpr(operand: &RichOperand) -> Result<u8> {
    let reg = as_plain_reg(operand)?;
    if reg.is_gpr() {
        Ok(reg.number())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

pub(crate) fn as_list(operand: &RichOperand) -> Result<RegList> {
    match operand {
        RichOperand::List(list) => Ok(*list),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn rn(number: u8) -> u32 {
    u32::from(number) << 16
}

fn rd(number: u8) -> u32 {
    u32::from(number) << 12
}

fn s_bit(set_flags: bool) -> u32 {
    if set_flags { 1 << 20 } else { 0 }
}

fn encode_operand2(src2: &RichOperand) -> Result<(bool, u32)> {
    match src2 {
        RichOperand::Register { reg, shift } if reg.is_gpr() && !reg.writeback() => {
            let rm = u32::from(reg.number());
            let Some(sh) = shift else {
                return Ok((false, rm));
            };
            Ok((false, encode_shift_field(rm, sh)?))
        }
        RichOperand::Immediate(expr) => Ok((true, modified_immediate(eval_const(expr)?)?)),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_shift_field(rm: u32, sh: &Shift) -> Result<u32> {
    if sh.kind == ShiftKind::Rrx {
        return Ok((0b11 << 5) | rm);
    }
    match &sh.amount {
        ShiftAmount::Immediate(expr) => {
            let val = eval_const(expr)?;
            let imm5 = encode_shift_imm(val, sh.kind)?;
            Ok((imm5 << 7) | (sh.kind.bits() << 5) | rm)
        }
        ShiftAmount::Register(rs) if rs.is_gpr() => {
            Ok((u32::from(rs.number()) << 8) | (sh.kind.bits() << 5) | (1 << 4) | rm)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_shift_imm(value: i128, kind: ShiftKind) -> Result<u32> {
    match kind {
        ShiftKind::Lsl | ShiftKind::Rrx => {
            if !(0..=31).contains(&value) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            Ok(u32::try_from(value).unwrap_or(0))
        }
        ShiftKind::Lsr | ShiftKind::Asr => {
            if !(1..=32).contains(&value) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            Ok(u32::try_from(value & 31).unwrap_or(0))
        }
        ShiftKind::Ror => {
            if !(1..=31).contains(&value) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            Ok(u32::try_from(value).unwrap_or(0))
        }
    }
}

fn encode_nop(cond: u32, ops: &[RichOperand]) -> Result<u32> {
    expect_zero(ops)?;
    Ok(cond | 0x01a0_0000)
}

fn encode_dp(cond: u32, opcode: u32, set_flags: bool, ops: &[RichOperand]) -> Result<u32> {
    let is_compare = matches!(opcode, op::TST | op::TEQ | op::CMP | op::CMN);
    let is_unary = matches!(opcode, op::MOV | op::MVN);
    let (rd_num, rn_num, src2) = if is_compare {
        let (lhs, rhs) = expect_two(ops)?;
        (0u8, as_gpr(lhs)?, rhs)
    } else if is_unary {
        let (dst, src) = expect_two(ops)?;
        (as_gpr(dst)?, 0u8, src)
    } else {
        match ops {
            [dst, rhs] => {
                let d = as_gpr(dst)?;
                (d, d, rhs)
            }
            [dst, lhs, rhs] => (as_gpr(dst)?, as_gpr(lhs)?, rhs),
            _ => return Err(Error::new(ErrorKind::OperandCount)),
        }
    };
    let (is_imm, op2) = encode_operand2(src2)?;
    let s = s_bit(set_flags || is_compare);
    Ok(cond | (u32::from(is_imm) << 25) | (opcode << 21) | s | rn(rn_num) | rd(rd_num) | op2)
}

fn encode_move_imm16(base: u32, ops: &[RichOperand]) -> Result<u32> {
    let (dest, src) = expect_two(ops)?;
    let rd_num = as_gpr(dest)?;
    let RichOperand::Immediate(expr) = src else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let value = eval_const(expr)?;
    if !(0..=0xffff).contains(&value) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let imm = u32::try_from(value).unwrap_or(0);
    Ok(base | ((imm >> 12) << 16) | rd(rd_num) | (imm & 0xfff))
}

fn encode_shift_mnemonic(
    cond: u32,
    kind: ShiftKind,
    set_flags: bool,
    ops: &[RichOperand],
) -> Result<u32> {
    if kind == ShiftKind::Rrx {
        let (dst, src) = expect_two(ops)?;
        let rd_num = as_gpr(dst)?;
        let rm = as_gpr(src)?;
        return Ok(cond | 0x01a0_0060 | s_bit(set_flags) | rd(rd_num) | u32::from(rm));
    }
    let (rd_num, rm_num, amount) = match ops {
        [d, a] => {
            let r = as_gpr(d)?;
            (r, r, a)
        }
        [d, s, a] => (as_gpr(d)?, as_gpr(s)?, a),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let sh_bits = match amount {
        RichOperand::Immediate(expr) => {
            let imm5 = encode_shift_imm(eval_const(expr)?, kind)?;
            (imm5 << 7) | (kind.bits() << 5) | u32::from(rm_num)
        }
        RichOperand::Register { reg, shift: None } if reg.is_gpr() => {
            (u32::from(reg.number()) << 8) | (kind.bits() << 5) | (1 << 4) | u32::from(rm_num)
        }
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(cond | 0x01a0_0000 | s_bit(set_flags) | rd(rd_num) | sh_bits)
}

fn encode_mul(cond: u32, set_flags: bool, ops: &[RichOperand]) -> Result<u32> {
    let (rd_op, rn_op, rm_op) = expect_three(ops)?;
    let rd_n = as_gpr(rd_op)?;
    let rn_n = as_gpr(rn_op)?;
    let rm_n = as_gpr(rm_op)?;
    Ok(cond
        | 0x0000_0090
        | s_bit(set_flags)
        | (u32::from(rd_n) << 16)
        | (u32::from(rm_n) << 8)
        | u32::from(rn_n))
}

fn encode_mla_mls(cond: u32, base: u32, set_flags: bool, ops: &[RichOperand]) -> Result<u32> {
    let [rd_op, rn_op, rm_op, ra_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_n = as_gpr(rd_op)?;
    let rn_n = as_gpr(rn_op)?;
    let rm_n = as_gpr(rm_op)?;
    let ra_n = as_gpr(ra_op)?;
    Ok(cond
        | base
        | s_bit(set_flags)
        | (u32::from(rd_n) << 16)
        | (u32::from(ra_n) << 12)
        | (u32::from(rm_n) << 8)
        | u32::from(rn_n))
}

fn encode_mull(cond: u32, base: u32, set_flags: bool, ops: &[RichOperand]) -> Result<u32> {
    let [rdlo_op, rdhi_op, rn_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rdlo = as_gpr(rdlo_op)?;
    let rdhi = as_gpr(rdhi_op)?;
    let rn_n = as_gpr(rn_op)?;
    let rm_n = as_gpr(rm_op)?;
    Ok(cond
        | base
        | s_bit(set_flags)
        | (u32::from(rdhi) << 16)
        | (u32::from(rdlo) << 12)
        | (u32::from(rm_n) << 8)
        | u32::from(rn_n))
}

fn encode_div(cond: u32, base: u32, ops: &[RichOperand]) -> Result<u32> {
    let (rd_op, rn_op, rm_op) = expect_three(ops)?;
    let rd_n = as_gpr(rd_op)?;
    let rn_n = as_gpr(rn_op)?;
    let rm_n = as_gpr(rm_op)?;
    Ok(cond | base | (u32::from(rd_n) << 16) | (u32::from(rm_n) << 8) | u32::from(rn_n))
}

fn encode_unary_rm(base: u32, ops: &[RichOperand]) -> Result<u32> {
    let (rd_op, rm_op) = expect_two(ops)?;
    Ok(base | rd(as_gpr(rd_op)?) | u32::from(as_gpr(rm_op)?))
}

fn encode_extend(base: u32, ops: &[RichOperand]) -> Result<u32> {
    let (rd_op, rm_op) = expect_two(ops)?;
    let rd_n = as_gpr(rd_op)?;
    let RichOperand::Register { reg, shift } = rm_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rot = match shift {
        None => 0u32,
        Some(Shift {
            kind: ShiftKind::Ror,
            amount: ShiftAmount::Immediate(expr),
        }) => match eval_const(expr)? {
            0 => 0,
            8 => 1,
            16 => 2,
            24 => 3,
            _ => return Err(Error::new(ErrorKind::ImmediateOutOfRange)),
        },
        Some(_) => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(base | rd(rd_n) | (rot << 10) | u32::from(reg.number()))
}

fn encode_bfx(base: u32, ops: &[RichOperand]) -> Result<u32> {
    let [rd_op, rn_op, lsb_op, w_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_n = as_gpr(rd_op)?;
    let rn_n = as_gpr(rn_op)?;
    let (RichOperand::Immediate(lsb_e), RichOperand::Immediate(w_e)) = (lsb_op, w_op) else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let lsb = eval_const(lsb_e)?;
    let width = eval_const(w_e)?;
    if lsb < 0 || width < 1 || lsb + width > 32 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let wm1 = u32::try_from(width - 1).unwrap_or(0);
    let lsb_u = u32::try_from(lsb).unwrap_or(0);
    Ok(base | (wm1 << 16) | rd(rd_n) | (lsb_u << 7) | u32::from(rn_n))
}

fn encode_bfi(cond: u32, ops: &[RichOperand]) -> Result<u32> {
    let [rd_op, rn_op, lsb_op, w_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_n = as_gpr(rd_op)?;
    let rn_n = as_gpr(rn_op)?;
    let (RichOperand::Immediate(lsb_e), RichOperand::Immediate(w_e)) = (lsb_op, w_op) else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let lsb = eval_const(lsb_e)?;
    let width = eval_const(w_e)?;
    if lsb < 0 || width < 1 || lsb + width > 32 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let msb = u32::try_from(lsb + width - 1).unwrap_or(0);
    let lsb_u = u32::try_from(lsb).unwrap_or(0);
    Ok(cond | 0x07c0_0010 | (msb << 16) | rd(rd_n) | (lsb_u << 7) | u32::from(rn_n))
}

fn encode_bfc(cond: u32, ops: &[RichOperand]) -> Result<u32> {
    let (rd_op, lsb_op, w_op) = expect_three(ops)?;
    let rd_n = as_gpr(rd_op)?;
    let (RichOperand::Immediate(lsb_e), RichOperand::Immediate(w_e)) = (lsb_op, w_op) else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let lsb = eval_const(lsb_e)?;
    let width = eval_const(w_e)?;
    if lsb < 0 || width < 1 || lsb + width > 32 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let msb = u32::try_from(lsb + width - 1).unwrap_or(0);
    let lsb_u = u32::try_from(lsb).unwrap_or(0);
    Ok(cond | 0x07c0_001f | (msb << 16) | rd(rd_n) | (lsb_u << 7))
}

// ---- Load / Store ----------------------------------------------------------

fn encode_ldst_word_byte(
    cond: u32,
    is_load: bool,
    is_byte: bool,
    ops: &[RichOperand],
) -> Result<u32> {
    let (transfer, address) = expect_two(ops)?;
    let rt_num = as_gpr(transfer)?;
    let RichOperand::Memory(mem) = address else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !mem.base().is_gpr() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let l_bit = u32::from(is_load) << 20;
    let b_bit = u32::from(is_byte) << 22;
    let (p_bit, w_bit) = match mem.mode() {
        MemMode::Offset => (1u32, 0u32),
        MemMode::PreIndex => (1u32, 1u32),
        MemMode::PostIndex => (0u32, 0u32),
    };
    if let Some(idx) = mem.index() {
        if !idx.is_gpr() {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let u_bit = u32::from(mem.index_add());
        let rm = u32::from(idx.number());
        let off12 = match mem.index_shift() {
            None => rm,
            Some(sh) => {
                if matches!(sh.amount, ShiftAmount::Register(_)) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                encode_shift_field(rm, sh)?
            }
        };
        return Ok(cond
            | 0x0600_0000
            | (p_bit << 24)
            | (u_bit << 23)
            | b_bit
            | (w_bit << 21)
            | l_bit
            | rn(mem.base().number())
            | rd(rt_num)
            | off12);
    }
    let (add, offset) = mem_offset12(mem)?;
    let u_bit = u32::from(add);
    Ok(cond
        | 0x0400_0000
        | (p_bit << 24)
        | (u_bit << 23)
        | b_bit
        | (w_bit << 21)
        | l_bit
        | rn(mem.base().number())
        | rd(rt_num)
        | offset)
}

fn mem_offset12(mem: &Mem) -> Result<(bool, u32)> {
    let Some(expr) = mem.offset() else {
        return Ok((true, 0));
    };
    let value = eval_const(expr)?;
    let (add, magnitude) = if value < 0 {
        (false, -value)
    } else {
        (true, value)
    };
    if magnitude > 4095 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok((add, u32::try_from(magnitude).unwrap_or(0)))
}

fn encode_ldst_extra(cond: u32, l: u32, op2: u32, ops: &[RichOperand]) -> Result<u32> {
    let (transfer, address) = expect_two(ops)?;
    let rt_num = as_gpr(transfer)?;
    encode_ldst_extra_raw(cond, l, op2, rt_num, address)
}

fn encode_ldst_double(cond: u32, op2: u32, ops: &[RichOperand]) -> Result<u32> {
    let (rt_num, address) = match ops {
        [rt, addr] => (as_gpr(rt)?, addr),
        [rt, rt2, addr] => {
            let r1 = as_gpr(rt)?;
            let r2 = as_gpr(rt2)?;
            if r1 % 2 != 0 || r2 != r1 + 1 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            (r1, addr)
        }
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    encode_ldst_extra_raw(cond, 0, op2, rt_num, address)
}

fn encode_ldst_extra_raw(
    cond: u32,
    l: u32,
    op2: u32,
    rt_num: u8,
    address: &RichOperand,
) -> Result<u32> {
    let RichOperand::Memory(mem) = address else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !mem.base().is_gpr() || mem.index_shift().is_some() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let (p, w) = match mem.mode() {
        MemMode::Offset => (1u32, 0u32),
        MemMode::PreIndex => (1u32, 1u32),
        MemMode::PostIndex => (0u32, 0u32),
    };
    if let Some(idx) = mem.index() {
        if !idx.is_gpr() {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let u = u32::from(mem.index_add());
        return Ok(cond
            | (p << 24)
            | (u << 23)
            | (w << 21)
            | (l << 20)
            | rn(mem.base().number())
            | rd(rt_num)
            | (op2 << 4)
            | u32::from(idx.number()));
    }
    let val = match mem.offset() {
        Some(expr) => eval_const(expr)?,
        None => 0,
    };
    let (u, mag) = if val < 0 { (0u32, -val) } else { (1u32, val) };
    if mag > 255 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let imm8 = u32::try_from(mag).unwrap_or(0);
    let hi = (imm8 >> 4) & 0xf;
    let lo = imm8 & 0xf;
    Ok(cond
        | (p << 24)
        | (u << 23)
        | (1 << 22)
        | (w << 21)
        | (l << 20)
        | rn(mem.base().number())
        | rd(rt_num)
        | (hi << 8)
        | (op2 << 4)
        | lo)
}

fn encode_ldm_stm(cond: u32, is_load: bool, pu: u32, ops: &[RichOperand]) -> Result<u32> {
    let (base_op, list_op) = expect_two(ops)?;
    let RichOperand::Register { reg, shift: None } = base_op else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let list = as_list(list_op)?;
    if list.vfp().is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let w = u32::from(reg.writeback());
    let l = u32::from(is_load);
    Ok(cond
        | 0x0800_0000
        | (pu << 23)
        | (w << 21)
        | (l << 20)
        | rn(reg.number())
        | u32::from(list.mask()))
}

fn encode_push(cond: u32, ops: &[RichOperand]) -> Result<u32> {
    let list = as_list(expect_one(ops)?)?;
    if list.vfp().is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if list.len() == 1 {
        let rt = list.lowest().unwrap_or(0);
        if rt != 13 {
            return Ok(cond | 0x052d_0004 | rd(rt));
        }
    }
    Ok(cond | 0x092d_0000 | u32::from(list.mask()))
}

fn encode_pop(cond: u32, ops: &[RichOperand]) -> Result<u32> {
    let list = as_list(expect_one(ops)?)?;
    if list.vfp().is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if list.len() == 1 {
        let rt = list.lowest().unwrap_or(0);
        return Ok(cond | 0x049d_0004 | rd(rt));
    }
    Ok(cond | 0x08bd_0000 | u32::from(list.mask()))
}

// ---- Branches & System -----------------------------------------------------

fn encode_branch(cond: u32, link: bool, ops: &[RichOperand]) -> Result<(u32, Vec<RelocReq>)> {
    let RichOperand::Target(expr) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let addend = branch_addend(expr)?;
    let imm24 = branch_imm24(addend)?;
    let l = if link { 1 << 24 } else { 0 };
    let relocations = if let Some((symbol, sym_addend)) = symbol_ref(expr) {
        vec![RelocReq {
            offset: 0,
            kind: if link {
                RelocKind::Call
            } else {
                RelocKind::Jump24
            },
            symbol,
            addend: sym_addend,
        }]
    } else {
        Vec::new()
    };
    Ok((cond | 0x0a00_0000 | l | imm24, relocations))
}

pub(crate) fn branch_addend(expr: &Expr) -> Result<i128> {
    if let Some((_, addend)) = symbol_ref(expr) {
        return Ok(i128::from(addend));
    }
    branch_constant(expr)?.ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))
}

pub(crate) fn branch_constant(expr: &Expr) -> Result<Option<i128>> {
    if contains_dot(expr) {
        return dot_relative_offset(expr).map_or_else(
            || Err(Error::new(ErrorKind::UnsupportedForm)),
            |offset| Ok(Some(offset)),
        );
    }
    let value = eval_with_location(expr, AsmSectionId::from_raw(0), 0, &|_| None);
    Ok(value.map(|folded| match folded {
        FoldValue::Absolute(value) | FoldValue::SectionRelative { offset: value, .. } => value,
    }))
}

fn branch_imm24(addend: i128) -> Result<u32> {
    let displacement = addend.wrapping_sub(8);
    if displacement % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let words = displacement / 4;
    if !(-0x80_0000..=0x7f_ffff).contains(&words) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let narrowed = i32::try_from(words).unwrap_or(0);
    let raw = u32::from_ne_bytes(narrowed.to_ne_bytes());
    Ok(raw & 0x00ff_ffff)
}

fn encode_bx(cond: u32, link: bool, ops: &[RichOperand]) -> Result<u32> {
    let rm = as_gpr(expect_one(ops)?)?;
    let base = if link { 0x012f_ff30 } else { 0x012f_ff10 };
    Ok(cond | base | u32::from(rm))
}

fn encode_blx(cond: u32, ops: &[RichOperand]) -> Result<(u32, Vec<RelocReq>)> {
    let single = expect_one(ops)?;
    if matches!(single, RichOperand::Register { .. }) {
        return Ok((encode_bx(cond, true, ops)?, Vec::new()));
    }
    if cond != (u32::from(COND_AL_CODE) << 28) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let RichOperand::Target(expr) = single else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let addend = branch_addend(expr)?;
    let disp = addend.wrapping_sub(8);
    if disp % 2 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let h = u32::from((disp & 2) != 0);
    let words = disp >> 2;
    if !(-0x80_0000..=0x7f_ffff).contains(&words) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let imm24 = u32::from_ne_bytes((i32::try_from(words).unwrap_or(0)).to_ne_bytes()) & 0x00ff_ffff;
    let relocations = if let Some((symbol, sym_addend)) = symbol_ref(expr) {
        vec![RelocReq {
            offset: 0,
            kind: RelocKind::Call,
            symbol,
            addend: sym_addend,
        }]
    } else {
        Vec::new()
    };
    Ok((0xfa00_0000 | (h << 24) | imm24, relocations))
}

fn encode_svc(cond: u32, ops: &[RichOperand]) -> Result<u32> {
    let RichOperand::Immediate(expr) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let value = eval_const(expr)?;
    if !(0..=0x00ff_ffff).contains(&value) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(cond | 0x0f00_0000 | u32::try_from(value).unwrap_or(0))
}

fn encode_a32_barrier(base: u32, ops: &[RichOperand]) -> Result<u32> {
    let opt = match ops {
        [] => 0xfu32,
        [RichOperand::Target(Expr::Symbol { name, .. })] => {
            u32::from(parse_arm_barrier_opt(name).ok_or(Error::new(ErrorKind::UnsupportedForm))?)
        }
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    Ok(base | opt)
}

#[cfg(test)]
mod tests {
    use super::{encode, encode_arm_immediate, encode_thumb_with_relocs, encode_with_relocs};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reloc::RelocKind;

    const FIXTURES: &str = include_str!("../../../../fixtures/gas/arm/insn/core.txt");

    fn decode_hex(hex: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut index = 0;
        while index + 2 <= hex.len() {
            let pair = hex.get(index..index + 2).unwrap_or("");
            out.push(u8::from_str_radix(pair, 16).unwrap_or(0));
            index += 2;
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut text = String::new();
        for byte in bytes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    #[test]
    fn byte_identical_against_gnu_as() {
        let mut count = 0;
        for line in FIXTURES.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let (expected_hex, instruction) = line.split_once('\t').unwrap();
            let expected = decode_hex(expected_hex);
            let (mnemonic, operands) = match instruction.split_once(' ') {
                Some((mnemonic, operands)) => (mnemonic, operands),
                None => (instruction, ""),
            };
            let result = encode(mnemonic, operands);
            assert!(result.is_ok(), "encode {instruction:?} failed: {result:?}");
            let actual = result.unwrap_or_default();
            assert_eq!(hex(&actual), hex(&expected), "mismatch for {instruction:?}");
            count += 1;
        }
        assert!(count > 50);
    }

    #[test]
    fn modified_immediate_and_relocs() {
        assert_eq!(encode_arm_immediate(0xff), Some(0x0ff));
        assert_eq!(encode_arm_immediate(0x100), Some(0xc01));
        assert!(encode_arm_immediate(0x101).is_none());

        let branch = encode_with_relocs("b", "foo").unwrap();
        assert_eq!(branch.bytes, vec![0xfe, 0xff, 0xff, 0xea]);
        assert_eq!(branch.relocations.first().unwrap().kind, RelocKind::Jump24);

        let call = encode_with_relocs("bl", "callee+4").unwrap();
        assert_eq!(call.bytes, vec![0xff, 0xff, 0xff, 0xeb]);
        assert_eq!(call.relocations.first().unwrap().kind, RelocKind::Call);

        let thumb_bl = encode_thumb_with_relocs("bl", "callee").unwrap();
        assert_eq!(
            thumb_bl.relocations.first().unwrap().kind,
            RelocKind::ThmCall
        );

        let thumb_bw = encode_thumb_with_relocs("b.w", "target").unwrap();
        assert_eq!(
            thumb_bw.relocations.first().unwrap().kind,
            RelocKind::ThmJump24
        );

        let thumb_b = encode_thumb_with_relocs("b", "target").unwrap();
        assert_eq!(
            thumb_b.relocations.first().unwrap().kind,
            RelocKind::ThmJump11
        );

        let thumb_beq = encode_thumb_with_relocs("beq", "target").unwrap();
        let wide = encode_thumb_with_relocs("beq.w", "target").unwrap();
        assert_eq!(wide.bytes, [0x3f, 0xf4, 0xfe, 0xaf]);
        assert_eq!(wide.relocations.first().unwrap().kind, RelocKind::ThmJump19);
        assert_eq!(
            encode_thumb_with_relocs("bne.w", "4").unwrap().bytes,
            [0x40, 0xf0, 0, 0x80]
        );
        assert!(encode_thumb_with_relocs("beq.w", "1048578").is_ok());
        assert!(encode_thumb_with_relocs("beq.w", "-1048572").is_ok());
        assert!(encode_thumb_with_relocs("beq.w", "1048580").is_err());
        assert!(encode_thumb_with_relocs("beq.w", "-1048574").is_err());
        assert!(encode_thumb_with_relocs("b.n", "2052").is_err());
        assert_eq!(
            encode_thumb_with_relocs("b.n", "2050").unwrap().bytes,
            [0xff, 0xe3]
        );
        assert_eq!(
            thumb_beq.relocations.first().unwrap().kind,
            RelocKind::ThmJump8
        );

        assert_eq!(encode("NOP", "").unwrap(), vec![0x00, 0x00, 0xa0, 0xe1]);
        assert_eq!(
            encode("frobnicate", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive A32, VFP/NEON, and Thumb edge-case and error-path test matrix"
    )]
    fn full_a32_vfp_and_thumb_edge_and_error_coverage() {
        // Additional valid A32 & VFP & Thumb edge cases
        for valid in [
            ("add", "r0, #1"),
            ("lsl", "r0, #2"),
            ("uxtb", "r0, r1, ror #0"),
            ("ldrh", "r0, [r1]"),
            ("b", "foo@plt"),
            ("b", "4+foo"),
            ("b", "foo-4"),
            ("b", "8"),
            ("blx", "foo"),
            ("blx", "10"),
            ("dmb", "nsh"),
            ("dmb", "nshst"),
            ("dmb", "osh"),
            ("dmb", "oshst"),
            ("dmb", "st"),
            ("vmov.f64", "d0, d1"),
            ("vmoveq", "d0, d1"),
            ("vldr", "s0, [r0]"),
            ("nop", ""),
            ("nopeq", ""),
        ] {
            assert!(encode(valid.0, valid.1).is_ok(), "A32 {valid:?}");
        }

        for valid_thumb in [
            ("nop.n", ""),
            ("mov.w", "r0, #0x00ff00ff"),
            ("mov.w", "r0, #0xff00ff00"),
            ("mov.w", "r0, #0xaaaaaaaa"),
            ("add", "r0, r1, #0x100"),
            ("add", "r0, r1, r2"),
            ("add", "r0, r1, #0x333"),
            ("sub", "r0, r1, #0x333"),
            ("add.w", "r0, r1, r2, rrx"),
            ("add.w", "r0, r1, r2, ror #4"),
            ("add.w", "r0, r1, r2, asr #32"),
            ("lsl", "r0, r1, #2"),
            ("lsr", "r0, r1, #2"),
            ("asr", "r0, r1, #2"),
            ("lsl", "r0, r1, r2"),
            ("lsr", "r0, r1, r2"),
            ("asr", "r0, r1, r2"),
            ("ror", "r0, r1, r2"),
            ("muls", "r0, r1"),
            ("ldr", "r8, [r1, #4]"),
            ("ldr", "r0, [r8, #4]"),
            ("ldrsb", "r0, [r1, #1]"),
            ("ldr.w", "r0, [r1]"),
            ("strb.w", "r0, [r1, #1]"),
            ("ldrh.w", "r0, [r1, #2]"),
            ("ldr.w", "r8, [r9, r10]"),
            ("push.w", "{r8}"),
            ("pop.w", "{r8}"),
            ("ldm", "r8!, {r0, r1}"),
            ("stm", "r8!, {r0, r1}"),
            ("b", "4"),
            ("b", ".+4096"),
            ("bl", "4"),
            ("bl", "foo+4"),
        ] {
            assert!(
                encode_thumb_with_relocs(valid_thumb.0, valid_thumb.1).is_ok(),
                "Thumb {valid_thumb:?}"
            );
        }

        // A32 & VFP error paths
        let span = stratum_diagnostics::Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 3);
        let reloc_expr = stratum_gas_expr::Expr::reloc(
            String::from("plt"),
            stratum_gas_expr::Expr::Symbol {
                name: String::from("foo"),
                span,
            },
            span,
        );
        assert_eq!(
            super::symbol_ref(&reloc_expr),
            Some((String::from("foo"), 0))
        );

        let bad_a32: &[(&str, &str)] = &[
            ("v0", ""),
            ("ab", ""),
            ("nops", ""),
            ("vbogus", "s0"),
            ("vboguseq", "s0"),
            ("dmbne", "sy"),
            ("add", "r0"),
            ("b", "foo, bar"),
            ("mov", "#1, r0"),
            ("add", "r0, r1, #0x101"),
            ("add", "r0, r1, #-1"),
            ("add", "r0, r1, #sym"),
            ("add", "r0, r1, {r2}"),
            ("add", "s0, r1, r2"),
            ("add", "r0, r1, r2, lsl #32"),
            ("add", "r0, r1, r2, lsr #0"),
            ("add", "r0, r1, r2, ror #32"),
            ("add", "r0, r1, r2, lsl s0"),
            ("nop", "r0"),
            ("mov", "r0"),
            ("movw", "r0, r1"),
            ("movw", "r0, #0x10000"),
            ("lsl", "r0"),
            ("lsl", "r0, r1, {r2}"),
            ("mla", "r0, r1, r2"),
            ("umull", "r0, r1, r2"),
            ("sdiv", "r0, r1"),
            ("uxtb", "r0, #1"),
            ("uxtb", "r0, s1"),
            ("uxtb", "r0, r1, ror #4"),
            ("uxtb", "r0, r1, lsl #8"),
            ("ubfx", "r0, r1, #1"),
            ("ubfx", "r0, r1, r2, #4"),
            ("ubfx", "r0, r1, #30, #4"),
            ("bfi", "r0, r1, #1"),
            ("bfi", "r0, r1, r2, #4"),
            ("bfi", "r0, r1, #30, #4"),
            ("bfc", "r0, #1"),
            ("bfc", "r0, r1, #4"),
            ("bfc", "r0, #30, #4"),
            ("ldr", "r0, r1"),
            ("ldr", "r0, [s1]"),
            ("ldr", "r0, [r1, s2]"),
            ("ldr", "r0, [r1, r2, lsl r3]"),
            ("ldr", "r0, [r1, #4096]"),
            ("ldrh", "r0, r1"),
            ("ldrh", "r0, [s1]"),
            ("ldrh", "r0, [r1, r2, lsl #1]"),
            ("ldrh", "r0, [r1, s2]"),
            ("ldrh", "r0, [r1, #256]"),
            ("ldrd", "r0"),
            ("ldrd", "r1, r2, [r3]"),
            ("ldm", "r0, r1"),
            ("ldm", "#1, {r0}"),
            ("ldm", "s0, {r0}"),
            ("ldm", "r0, {d0}"),
            ("push", "r0"),
            ("push", "{d0}"),
            ("pop", "{d0}"),
            ("b", "r0"),
            ("b", "2"),
            ("b", "0x02000008"),
            ("b", "foo+bar"),
            ("b", "1-."),
            ("blx", "#1"),
            ("blxeq", "foo"),
            ("blx", "1"),
            ("blx", "0x02000008"),
            ("svc", "r0"),
            ("svc", "#0x1000000"),
            ("dmb", "bogus"),
            ("dmb", "sy, sy"),
            // VFP / NEON error paths
            ("vadd.f32", "d0, d1, d2"),
            ("vmov", "s0, d1"),
            ("vcmp.f32", "d0, d1"),
            ("vcmp.f32", "s0, #1"),
            ("vcmp.f32", "s0, d1"),
            ("vmrs", "r0, #1"),
            ("vmrs", "r0, 1"),
            ("vmrs", "r0, bogus"),
            ("vmrs", "#1, fpscr"),
            ("vcvt.f64.f32", "s0, s1"),
            ("vcvt.f32.f64", "d0, d1"),
            ("vcvt.s32.f32", "d0, s1"),
            ("vcvt.f32.s32", "d0, s1"),
            ("vldr", "s0, r0"),
            ("vldr", "s0, [r0, #4]!"),
            ("vldr", "r0, [r1]"),
            ("vldr", "s0, [r1, #3]"),
            ("vpush", "r0"),
            ("vpush", "{r0}"),
            ("vpush", "{d0-d16}"),
            ("vadd.i32", "d0, q1, q2"),
            ("vadd.i32", "s0, s1, s2"),
        ];
        for &(m, o) in bad_a32 {
            assert!(encode(m, o).is_err(), "expected A32 err for {m} {o}");
        }

        // Thumb error paths
        let bad_thumb: &[(&str, &str)] = &[
            ("bogus", ""),
            ("it", "#1"),
            ("it", "al"),
            ("it", "bogus"),
            ("svc", "r0"),
            ("svc", "#256"),
            ("movw", "r0, r1"),
            ("movw", "r0, #0x10000"),
            ("mov", "r0, #0x123456"),
            ("mov", "r0, #-1"),
            ("mov", "r0, {r1}"),
            ("add", "r0"),
            ("add", "r0, r1, #-1"),
            ("add", "r0, r1, #0x123456"),
            ("add", "r0, r1, {r2}"),
            ("add.w", "r0, r1, r2, lsl r3"),
            ("add.w", "r0, r1, r2, lsl #32"),
            ("and", "r0"),
            ("and", "r0, r1, #-1"),
            ("and", "r0, r1, #0x123456"),
            ("and", "r0, r1, {r2}"),
            ("mvn", "r0, #1"),
            ("neg", "r8, r9"),
            ("cmp", "r0, #-1"),
            ("cmp", "r0, #0x123456"),
            ("cmp", "r0, {r1}"),
            ("cmn", "r8, r9"),
            ("lsl", "r0"),
            ("lsl", "r0, r1, #32"),
            ("lsr", "r0, r1, #0"),
            ("lsl", "r0, r1, {r2}"),
            ("ror", "r0"),
            ("mul", "r0"),
            ("muls", "r8, r9, r10"),
            ("mla", "r0, r1, r2"),
            ("ldr", "r0, r1"),
            ("ldr", "r0, [s1]"),
            ("ldr", "r0, [r1, #5000]"),
            ("ldr", "r0, [r1, #-300]"),
            ("ldr.w", "r0, [r1, r2, lsl r3]"),
            ("ldr.w", "r0, [r1, r2, lsl #4]"),
            ("ldr.w", "r0, [r1, r2, lsr #1]"),
            ("ldr.w", "r0, [r1, #300]!"),
            ("ldr", "r0, [r1, -r2]"),
            ("push", "{d0}"),
            ("ldm", "#1, {r0}"),
            ("ldm", "s0, {r0}"),
            ("b", "r0"),
            ("b", "1"),
            ("beq", "0x200"),
            ("b.w", "0x02000000"),
            ("bl", "r0"),
            ("bl", "1"),
            ("cbz", "r8, .+8"),
            ("cbz", "r0, r1"),
            ("cbz", "r0, .+200"),
            ("dmb", "bogus"),
            ("dmb", "sy, sy"),
        ];
        for &(m, o) in bad_thumb {
            assert!(
                encode_thumb_with_relocs(m, o).is_err(),
                "expected Thumb err for {m} {o}"
            );
        }
        assert_eq!(
            encode_thumb_with_relocs("adc", "r0, r1, r2").unwrap().bytes,
            [0x41, 0xeb, 0x02, 0x00]
        );
        assert_eq!(
            encode_thumb_with_relocs("sbc", "r0, r1, r2").unwrap().bytes,
            [0x61, 0xeb, 0x02, 0x00]
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "matrix of valid and invalid A32, VFP/NEON, and Thumb branch conditions"
    )]
    fn a32_vfp_and_thumb_branch_matrix() {
        let valid_a32: &[(&str, &str)] = &[
            ("mul", "r0, r1, r2"),
            ("clz", "r0, r1"),
            ("vadd.i32", "q0, q1, q2"),
        ];
        for &(m, o) in valid_a32 {
            assert!(encode(m, o).is_ok(), "expected A32 ok for {m} {o}");
        }

        let bad_a32: &[(&str, &str)] = &[
            ("v\u{00e9}a", ""),
            ("\u{00e9}as", ""),
            ("nopseq", ""),
            ("fooeqs", ""),
            ("nopeqs", ""),
            ("add", "r0, r1, #0x100000000"),
            ("mov", "r0!, r1"),
            ("add", "r0, r1, s2"),
            ("add", "r0, r1, r2!"),
            ("lsl", "r0, r1, s2"),
            ("ubfx", "r0, r1, #-1, #4"),
            ("ubfx", "r0, r1, #0, #0"),
            ("bfi", "r0, r1, #-1, #4"),
            ("bfi", "r0, r1, #0, #0"),
            ("bfc", "r0, #-1, #4"),
            ("bfc", "r0, #0, #0"),
            ("ldrd", "r0, r2, [r3]"),
            ("vadd.f32", "s0, d1, s2"),
            ("vadd.f32", "s0, s1, d2"),
            ("vmrs", "bogus, fpscr"),
            ("vmrs", "s0, fpscr"),
            ("vcvt.f64.f32", "d0, d1"),
            ("vcvt.f32.f64", "s0, s1"),
            ("vcvt.s32.f32", "s0, d1"),
            ("vcvt.f32.s32", "s0, d1"),
            ("vldr", "s0, [r0, r1]"),
            ("vldr", "s0, [s1]"),
            ("vldr", "s0, [r1, #1024]"),
            ("vadd.i32", "q0, q1, d2"),
        ];
        for &(m, o) in bad_a32 {
            assert!(encode(m, o).is_err(), "expected A32 err for {m} {o}");
        }

        let valid_thumb: &[(&str, &str)] = &[
            ("ite", "eq"),
            ("itt", "eq"),
            ("sdiv", "r0, r1, r2"),
            ("clz", "r0, r1"),
            ("rev", "r0, r1"),
            ("rev", "r8, r1"),
            ("rev", "r0, r8"),
            ("movs", "r8, r1"),
            ("movs", "r0, r8"),
            ("movs", "r8, #1"),
            ("movs", "r0, #0x100"),
            ("add", "sp, r0, #4"),
            ("add", "sp, sp, #2"),
            ("add", "sp, sp, #512"),
            ("add", "r0, sp, #2"),
            ("add", "r0, sp, #1024"),
            ("adds", "r8, r8, #1"),
            ("adds", "r0, r8, #1"),
            ("adds", "r0, r0, #0x100"),
            ("add.w", "r0, r1, r2"),
            ("adds", "r8, r1, r2"),
            ("adds", "r0, r8, r2"),
            ("adds", "r0, r1, r8"),
            ("sub", "r0, r0, r1"),
            ("ands", "r0, r0, r1, lsl #1"),
            ("ands", "r0, r1, r2"),
            ("ands", "r8, r8, r1"),
            ("ands", "r0, r0, r8"),
            ("mvn", "r0, r1"),
            ("mvns", "r0, r1, lsl #1"),
            ("mvns", "r8, r1"),
            ("mvns", "r0, r8"),
            ("cmp", "r0, r8"),
            ("lsls", "r8, r1, #2"),
            ("lsls", "r0, r8, #2"),
            ("lsls", "r0, r1, r2"),
            ("lsls", "r8, r8, r1"),
            ("lsls", "r0, r0, r8"),
            ("ror", "r8, r8, r1"),
            ("ror", "r0, r0, r8"),
            ("mul.w", "r0, r1, r2"),
            ("ldr", "r0, [r1, r2, lsl #2]"),
            ("ldr", "r8, [r1, r2]"),
            ("ldr", "r0, [r8, r2]"),
            ("ldr", "r0, [r1, r8]"),
            ("ldr", "r0, [sp, #2]"),
            ("ldr", "r0, [sp, #1024]"),
            ("ldr", "r0, [r1, #2]"),
            ("push", "{r8, r9}"),
            ("ldm", "r0!, {r8, r9}"),
            ("stm", "r0, {r1, r2}"),
            ("ldm", "r0, {r0, r1}"),
            ("ldm", "r0, {r1, r2}"),
        ];
        for &(m, o) in valid_thumb {
            assert!(
                encode_thumb_with_relocs(m, o).is_ok(),
                "expected Thumb ok for {m} {o}"
            );
        }

        let bad_thumb: &[(&str, &str)] = &[
            ("ittttt", "eq"),
            ("itx", "eq"),
            ("xyz", ""),
            ("bal", ".+4"),
            ("mov", "r0, s1"),
            ("adds", "r0, r1, #0x333"),
            ("add", "r0, r1, s2"),
            ("add.w", "r0, r1, r2, lsr #0"),
            ("add.w", "r0, r1, r2, ror #0"),
            ("and", "r0, r1, s2"),
            ("mvn", "r0, s1"),
            ("neg", "r0, r8"),
            ("cmp", "r0, s1"),
            ("cmn", "r0, r8"),
            ("lsl", "r0, r1, s2"),
            ("muls", "r8, r1, r8"),
            ("muls", "r0, r8, r0"),
            ("ldr", "r0, [r1, s2]"),
            ("ldr", "r0, [r1, r2]!"),
            ("cbz", "r0, .+5"),
        ];
        for &(m, o) in bad_thumb {
            assert!(
                encode_thumb_with_relocs(m, o).is_err(),
                "expected Thumb err for {m} {o}"
            );
        }
    }
}
