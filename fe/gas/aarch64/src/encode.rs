//! The byte-identical `AArch64` (A64) instruction encoder.
#![expect(
    clippy::similar_names,
    clippy::single_match_else,
    clippy::unreadable_literal,
    clippy::unusual_byte_groupings,
    reason = "AArch64 operand field names and bitfield literals mirror architectural notation"
)]

use crate::encode_extra::{
    LseKind, encode_barrier, encode_bitmask_imm, encode_exclusive_load, encode_fcmp, encode_fcvt,
    encode_fcvt_int, encode_fmov, encode_fp_binop, encode_fp_madd, encode_ldst1, encode_lse_atomic,
    encode_mrs, encode_msr, encode_stlr, encode_stxr, encode_vec_addsub, encode_vec_logic,
    expr_symbol_name, parse_cond,
};
use crate::error::{Error, ErrorKind, Result};
use crate::operand::{IndexMode, Mem, Operand, Shift, ShiftKind, parse};
use crate::reg::{RegKind, Register};
use crate::reloc::{Encoded, RelocKind, RelocReq};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::AsmSectionId;
use stratum_gas_expr::{
    BinaryOp as GasBinaryOp, Expr, FoldValue, contains_location as contains_dot, eval,
    eval_dot_relative, eval_with_location,
};

/// Encodes a single `AArch64` instruction into its four machine-code bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, two registers disagree in width, an immediate or shift is out of
/// range, or the operand combination is unsupported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_with_relocs(mnemonic, operands)?.bytes)
}

/// Encodes a single `AArch64` instruction, reporting any relocations its symbolic operands need.
///
/// # Errors
///
/// Returns an [`Error`] under the same conditions as [`encode`].
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    let base = Mnemonic::from_name(mnemonic).ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    let ops = parse(operands)?;
    let (word, relocations) = base.encode(&ops)?;
    Ok(Encoded {
        bytes: word.to_le_bytes().to_vec(),
        relocations,
    })
}

/// Extracts the symbol name and constant offset from a symbolic expression.
fn symbol_ref(expr: &Expr) -> Option<(String, i64)> {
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

fn reloc_modifier(expr: &Expr) -> Option<(&str, &Expr)> {
    match expr {
        Expr::Reloc { modifier, expr, .. } => Some((modifier.as_str(), expr)),
        _ => None,
    }
}

fn symbol_plus_const(symbol: &Expr, constant: &Expr, sign: i64) -> Option<(String, i64)> {
    let (name, base) = symbol_ref(symbol)?;
    let value = eval(constant, &no_symbols)?;
    let narrowed = i64::try_from(value).ok()?;
    Some((name, base.wrapping_add(sign.wrapping_mul(narrowed))))
}

fn make_reloc(kind: RelocKind, expr: &Expr) -> Result<Vec<RelocReq>> {
    let (symbol, addend) =
        symbol_ref(expr).ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
    Ok(vec![RelocReq {
        offset: 0,
        kind,
        symbol,
        addend,
    }])
}

/// The mnemonics this encoder covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mnemonic {
    // Hints / barriers / system
    Nop,
    Yield,
    Wfe,
    Wfi,
    Sev,
    Dmb,
    Dsb,
    Isb,
    Mrs,
    Msr,
    Svc,
    Hvc,
    Smc,
    Brk,
    // Branches
    B,
    Bl,
    BCond(u32),
    Cbz,
    Cbnz,
    Tbz,
    Tbnz,
    Br,
    Blr,
    Ret,
    // Address & moves
    Adr,
    Adrp,
    Mov,
    Mvn,
    Neg,
    Negs,
    Movz,
    Movn,
    Movk,
    // Add/sub & carry
    Add,
    Sub,
    Adds,
    Subs,
    Adc,
    Adcs,
    Sbc,
    Sbcs,
    Cmp,
    Cmn,
    // Logical
    And,
    Ands,
    Orr,
    Orn,
    Eor,
    Eon,
    Bic,
    Bics,
    Tst,
    // Shifts, bitfields, extends
    Lsl,
    Lsr,
    Asr,
    Ror,
    Extr,
    Ubfm,
    Sbfm,
    Bfm,
    Ubfx,
    Sbfx,
    Uxtb,
    Uxth,
    Uxtw,
    Sxtb,
    Sxth,
    Sxtw,
    // Multiply, divide, bitops
    Mul,
    Madd,
    Msub,
    Umull,
    Smull,
    Udiv,
    Sdiv,
    Clz,
    Rbit,
    Rev,
    Rev16,
    Rev32,
    // Conditional select
    Csel,
    Csinc,
    Csinv,
    Csneg,
    Cset,
    Csetm,
    Cinc,
    Cinv,
    Cneg,
    // Load/store
    Ldr,
    Str,
    Ldrb,
    Strb,
    Ldrh,
    Strh,
    Ldrsb,
    Ldrsh,
    Ldrsw,
    Ldur,
    Stur,
    Ldp,
    Stp,
    // Exclusive / acquire-release
    Ldxr,
    Stxr,
    Ldaxr,
    Stlxr,
    Ldar,
    Stlr,
    Ldxrb,
    Stxrb,
    Ldarb,
    Stlrb,
    Ldxrh,
    Stxrh,
    Ldarh,
    Stlrh,
    // LSE atomics
    Lse {
        kind: LseKind,
        size: Option<u32>,
        a: u32,
        r: u32,
    },
    // Core FP / NEON
    Fadd,
    Fsub,
    Fmul,
    Fdiv,
    Fmadd,
    Fmsub,
    Fcmp,
    Fmov,
    Fcvt,
    Fcvtzs,
    Fcvtzu,
    Scvtf,
    Ucvtf,
    Ld1,
    St1,
}

impl Mnemonic {
    #[expect(clippy::too_many_lines, reason = "flat A64 mnemonic dispatch table")]
    fn from_name(name: &str) -> Option<Self> {
        let lower = name.to_ascii_lowercase();
        if let Some(cond_str) = lower.strip_prefix("b.") {
            return parse_cond(cond_str).map(Self::BCond);
        }
        if let Some(lse) = parse_lse_mnemonic(&lower) {
            return Some(lse);
        }
        let mnemonic = match lower.as_str() {
            "nop" => Self::Nop,
            "yield" => Self::Yield,
            "wfe" => Self::Wfe,
            "wfi" => Self::Wfi,
            "sev" => Self::Sev,
            "dmb" => Self::Dmb,
            "dsb" => Self::Dsb,
            "isb" => Self::Isb,
            "mrs" => Self::Mrs,
            "msr" => Self::Msr,
            "svc" => Self::Svc,
            "hvc" => Self::Hvc,
            "smc" => Self::Smc,
            "brk" => Self::Brk,
            "b" => Self::B,
            "bl" => Self::Bl,
            "cbz" => Self::Cbz,
            "cbnz" => Self::Cbnz,
            "tbz" => Self::Tbz,
            "tbnz" => Self::Tbnz,
            "br" => Self::Br,
            "blr" => Self::Blr,
            "ret" => Self::Ret,
            "adr" => Self::Adr,
            "adrp" => Self::Adrp,
            "mov" => Self::Mov,
            "mvn" => Self::Mvn,
            "neg" => Self::Neg,
            "negs" => Self::Negs,
            "movz" => Self::Movz,
            "movn" => Self::Movn,
            "movk" => Self::Movk,
            "add" => Self::Add,
            "sub" => Self::Sub,
            "adds" => Self::Adds,
            "subs" => Self::Subs,
            "adc" => Self::Adc,
            "adcs" => Self::Adcs,
            "sbc" => Self::Sbc,
            "sbcs" => Self::Sbcs,
            "cmp" => Self::Cmp,
            "cmn" => Self::Cmn,
            "and" => Self::And,
            "ands" => Self::Ands,
            "orr" => Self::Orr,
            "orn" => Self::Orn,
            "eor" => Self::Eor,
            "eon" => Self::Eon,
            "bic" => Self::Bic,
            "bics" => Self::Bics,
            "tst" => Self::Tst,
            "lsl" => Self::Lsl,
            "lsr" => Self::Lsr,
            "asr" => Self::Asr,
            "ror" => Self::Ror,
            "extr" => Self::Extr,
            "ubfm" => Self::Ubfm,
            "sbfm" => Self::Sbfm,
            "bfm" => Self::Bfm,
            "ubfx" => Self::Ubfx,
            "sbfx" => Self::Sbfx,
            "uxtb" => Self::Uxtb,
            "uxth" => Self::Uxth,
            "uxtw" => Self::Uxtw,
            "sxtb" => Self::Sxtb,
            "sxth" => Self::Sxth,
            "sxtw" => Self::Sxtw,
            "mul" => Self::Mul,
            "madd" => Self::Madd,
            "msub" => Self::Msub,
            "umull" => Self::Umull,
            "smull" => Self::Smull,
            "udiv" => Self::Udiv,
            "sdiv" => Self::Sdiv,
            "clz" => Self::Clz,
            "rbit" => Self::Rbit,
            "rev" => Self::Rev,
            "rev16" => Self::Rev16,
            "rev32" => Self::Rev32,
            "csel" => Self::Csel,
            "csinc" => Self::Csinc,
            "csinv" => Self::Csinv,
            "csneg" => Self::Csneg,
            "cset" => Self::Cset,
            "csetm" => Self::Csetm,
            "cinc" => Self::Cinc,
            "cinv" => Self::Cinv,
            "cneg" => Self::Cneg,
            "ldr" => Self::Ldr,
            "str" => Self::Str,
            "ldrb" => Self::Ldrb,
            "strb" => Self::Strb,
            "ldrh" => Self::Ldrh,
            "strh" => Self::Strh,
            "ldrsb" => Self::Ldrsb,
            "ldrsh" => Self::Ldrsh,
            "ldrsw" => Self::Ldrsw,
            "ldur" => Self::Ldur,
            "stur" => Self::Stur,
            "ldp" => Self::Ldp,
            "stp" => Self::Stp,
            "ldxr" => Self::Ldxr,
            "stxr" => Self::Stxr,
            "ldaxr" => Self::Ldaxr,
            "stlxr" => Self::Stlxr,
            "ldar" => Self::Ldar,
            "stlr" => Self::Stlr,
            "ldxrb" => Self::Ldxrb,
            "stxrb" => Self::Stxrb,
            "ldarb" => Self::Ldarb,
            "stlrb" => Self::Stlrb,
            "ldxrh" => Self::Ldxrh,
            "stxrh" => Self::Stxrh,
            "ldarh" => Self::Ldarh,
            "stlrh" => Self::Stlrh,
            "fadd" => Self::Fadd,
            "fsub" => Self::Fsub,
            "fmul" => Self::Fmul,
            "fdiv" => Self::Fdiv,
            "fmadd" => Self::Fmadd,
            "fmsub" => Self::Fmsub,
            "fcmp" => Self::Fcmp,
            "fmov" => Self::Fmov,
            "fcvt" => Self::Fcvt,
            "fcvtzs" => Self::Fcvtzs,
            "fcvtzu" => Self::Fcvtzu,
            "scvtf" => Self::Scvtf,
            "ucvtf" => Self::Ucvtf,
            "ld1" => Self::Ld1,
            "st1" => Self::St1,
            _ => return None,
        };
        Some(mnemonic)
    }

    #[expect(clippy::too_many_lines, reason = "flat A64 encoder dispatch table")]
    fn encode(self, ops: &[Operand]) -> Result<(u32, Vec<RelocReq>)> {
        let plain = |word: Result<u32>| word.map(|w| (w, Vec::new()));
        match self {
            Self::Nop => plain(encode_hint(ops, 0xd503_201f)),
            Self::Yield => plain(encode_hint(ops, 0xd503_203f)),
            Self::Wfe => plain(encode_hint(ops, 0xd503_205f)),
            Self::Wfi => plain(encode_hint(ops, 0xd503_207f)),
            Self::Sev => plain(encode_hint(ops, 0xd503_209f)),
            Self::Dmb => plain(encode_barrier(ops, 0b101)),
            Self::Dsb => plain(encode_barrier(ops, 0b100)),
            Self::Isb => plain(encode_barrier(ops, 0b110)),
            Self::Mrs => plain(encode_mrs(ops)),
            Self::Msr => plain(encode_msr(ops)),
            Self::Svc => plain(encode_exception(ops, 0xd400_0001)),
            Self::Hvc => plain(encode_exception(ops, 0xd400_0002)),
            Self::Smc => plain(encode_exception(ops, 0xd400_0003)),
            Self::Brk => plain(encode_exception(ops, 0xd420_0000)),
            Self::B => encode_branch(ops, false),
            Self::Bl => encode_branch(ops, true),
            Self::BCond(cond) => encode_bcond(ops, cond),
            Self::Cbz => encode_cbz(ops, false),
            Self::Cbnz => encode_cbz(ops, true),
            Self::Tbz => encode_tbz(ops, false),
            Self::Tbnz => encode_tbz(ops, true),
            Self::Br => plain(encode_reg_branch(ops, 0xd61f_0000)),
            Self::Blr => plain(encode_reg_branch(ops, 0xd63f_0000)),
            Self::Ret => plain(encode_ret(ops)),
            Self::Adr => encode_adr_adrp(ops, false),
            Self::Adrp => encode_adr_adrp(ops, true),
            Self::Mov => plain(encode_mov(ops)),
            Self::Mvn => plain(encode_mvn(ops)),
            Self::Neg => plain(encode_neg(ops, AddSub::SUB)),
            Self::Negs => plain(encode_neg(ops, AddSub::SUBS)),
            Self::Movz => plain(encode_movewide(ops, 0b10)),
            Self::Movn => plain(encode_movewide(ops, 0b00)),
            Self::Movk => plain(encode_movewide(ops, 0b11)),
            Self::Add => encode_addsub(ops, AddSub::ADD),
            Self::Sub => encode_addsub(ops, AddSub::SUB),
            Self::Adds => encode_addsub(ops, AddSub::ADDS),
            Self::Subs => encode_addsub(ops, AddSub::SUBS),
            Self::Adc => plain(encode_adc_sbc(ops, 0, 0)),
            Self::Adcs => plain(encode_adc_sbc(ops, 0, 1)),
            Self::Sbc => plain(encode_adc_sbc(ops, 1, 0)),
            Self::Sbcs => plain(encode_adc_sbc(ops, 1, 1)),
            Self::Cmp => plain(encode_compare(ops, AddSub::SUBS)),
            Self::Cmn => plain(encode_compare(ops, AddSub::ADDS)),
            Self::And => plain(encode_logical(ops, 0b00, false, true)),
            Self::Ands => plain(encode_logical(ops, 0b11, false, true)),
            Self::Orr => plain(encode_logical(ops, 0b01, false, true)),
            Self::Orn => plain(encode_logical(ops, 0b01, true, false)),
            Self::Eor => plain(encode_logical(ops, 0b10, false, true)),
            Self::Eon => plain(encode_logical(ops, 0b10, true, false)),
            Self::Bic => plain(encode_logical(ops, 0b00, true, false)),
            Self::Bics => plain(encode_logical(ops, 0b11, true, false)),
            Self::Tst => plain(encode_tst(ops)),
            Self::Lsl => plain(encode_shift_op(ops, ShiftOp::Lsl)),
            Self::Lsr => plain(encode_shift_op(ops, ShiftOp::Lsr)),
            Self::Asr => plain(encode_shift_op(ops, ShiftOp::Asr)),
            Self::Ror => plain(encode_shift_op(ops, ShiftOp::Ror)),
            Self::Extr => plain(encode_extr(ops)),
            Self::Ubfm => plain(encode_bitfield(ops, 0b10)),
            Self::Sbfm => plain(encode_bitfield(ops, 0b00)),
            Self::Bfm => plain(encode_bitfield(ops, 0b01)),
            Self::Ubfx => plain(encode_bfx(ops, 0b10)),
            Self::Sbfx => plain(encode_bfx(ops, 0b00)),
            Self::Uxtb => plain(encode_extend_alias(ops, false, 7)),
            Self::Uxth => plain(encode_extend_alias(ops, false, 15)),
            Self::Uxtw => plain(encode_extend_alias(ops, false, 31)),
            Self::Sxtb => plain(encode_extend_alias(ops, true, 7)),
            Self::Sxth => plain(encode_extend_alias(ops, true, 15)),
            Self::Sxtw => plain(encode_extend_alias(ops, true, 31)),
            Self::Mul => plain(encode_mul(ops)),
            Self::Madd => plain(encode_madd_msub(ops, 0)),
            Self::Msub => plain(encode_madd_msub(ops, 1)),
            Self::Umull => plain(encode_mull(ops, true)),
            Self::Smull => plain(encode_mull(ops, false)),
            Self::Udiv => plain(encode_div(ops, 0b00_0010)),
            Self::Sdiv => plain(encode_div(ops, 0b00_0011)),
            Self::Clz => plain(encode_1src(ops, OneSrc::Clz)),
            Self::Rbit => plain(encode_1src(ops, OneSrc::Rbit)),
            Self::Rev => plain(encode_1src(ops, OneSrc::Rev)),
            Self::Rev16 => plain(encode_1src(ops, OneSrc::Rev16)),
            Self::Rev32 => plain(encode_1src(ops, OneSrc::Rev32)),
            Self::Csel => plain(encode_cond_select(ops, 0, 0b00)),
            Self::Csinc => plain(encode_cond_select(ops, 0, 0b01)),
            Self::Csinv => plain(encode_cond_select(ops, 1, 0b00)),
            Self::Csneg => plain(encode_cond_select(ops, 1, 0b01)),
            Self::Cset => plain(encode_cset(ops, 0, 0b01)),
            Self::Csetm => plain(encode_cset(ops, 1, 0b00)),
            Self::Cinc => plain(encode_cmod(ops, 0, 0b01)),
            Self::Cinv => plain(encode_cmod(ops, 1, 0b00)),
            Self::Cneg => plain(encode_cmod(ops, 1, 0b01)),
            Self::Ldr => encode_ldst(ops, LdstOp::Ldr),
            Self::Str => encode_ldst(ops, LdstOp::Str),
            Self::Ldrb => encode_ldst(ops, LdstOp::Ldrb),
            Self::Strb => encode_ldst(ops, LdstOp::Strb),
            Self::Ldrh => encode_ldst(ops, LdstOp::Ldrh),
            Self::Strh => encode_ldst(ops, LdstOp::Strh),
            Self::Ldrsb => encode_ldst(ops, LdstOp::Ldrsb),
            Self::Ldrsh => encode_ldst(ops, LdstOp::Ldrsh),
            Self::Ldrsw => encode_ldst(ops, LdstOp::Ldrsw),
            Self::Ldur => plain(encode_ldur_stur(ops, true)),
            Self::Stur => plain(encode_ldur_stur(ops, false)),
            Self::Ldp => plain(encode_ldstp(ops, true)),
            Self::Stp => plain(encode_ldstp(ops, false)),
            Self::Ldxr => plain(encode_exclusive_load(ops, None, 0, 0)),
            Self::Ldaxr => plain(encode_exclusive_load(ops, None, 1, 0)),
            Self::Ldar => plain(encode_exclusive_load(ops, None, 1, 1)),
            Self::Ldxrb => plain(encode_exclusive_load(ops, Some(0), 0, 0)),
            Self::Ldarb => plain(encode_exclusive_load(ops, Some(0), 1, 1)),
            Self::Ldxrh => plain(encode_exclusive_load(ops, Some(1), 0, 0)),
            Self::Ldarh => plain(encode_exclusive_load(ops, Some(1), 1, 1)),
            Self::Stxr => plain(encode_stxr(ops, None, 0)),
            Self::Stlxr => plain(encode_stxr(ops, None, 1)),
            Self::Stxrb => plain(encode_stxr(ops, Some(0), 0)),
            Self::Stxrh => plain(encode_stxr(ops, Some(1), 0)),
            Self::Stlr => plain(encode_stlr(ops, None)),
            Self::Stlrb => plain(encode_stlr(ops, Some(0))),
            Self::Stlrh => plain(encode_stlr(ops, Some(1))),
            Self::Lse { kind, size, a, r } => plain(encode_lse_atomic(ops, kind, size, a, r)),
            Self::Fadd => plain(encode_fp_binop(ops, 0b0010, (0, 0, 0b1101_01))),
            Self::Fsub => plain(encode_fp_binop(ops, 0b0011, (0, 1, 0b1101_01))),
            Self::Fmul => plain(encode_fp_binop(ops, 0b0000, (1, 0, 0b1101_11))),
            Self::Fdiv => plain(encode_fp_binop(ops, 0b0001, (1, 0, 0b1111_11))),
            Self::Fmadd => plain(encode_fp_madd(ops, 0)),
            Self::Fmsub => plain(encode_fp_madd(ops, 1)),
            Self::Fcmp => plain(encode_fcmp(ops)),
            Self::Fmov => plain(encode_fmov(ops)),
            Self::Fcvt => plain(encode_fcvt(ops)),
            Self::Fcvtzs => plain(encode_fcvt_int(ops, true, false)),
            Self::Fcvtzu => plain(encode_fcvt_int(ops, true, true)),
            Self::Scvtf => plain(encode_fcvt_int(ops, false, false)),
            Self::Ucvtf => plain(encode_fcvt_int(ops, false, true)),
            Self::Ld1 => plain(encode_ldst1(ops, true)),
            Self::St1 => plain(encode_ldst1(ops, false)),
        }
    }
}

fn parse_lse_mnemonic(lower: &str) -> Option<Mnemonic> {
    let (kind, rest) = if let Some(r) = lower.strip_prefix("cas") {
        (LseKind::Cas, r)
    } else if let Some(r) = lower.strip_prefix("ldadd") {
        (LseKind::Ldadd, r)
    } else {
        (LseKind::Swp, lower.strip_prefix("swp")?)
    };
    let (a, r, rest) = if let Some(tail) = rest.strip_prefix("al") {
        (1, 1, tail)
    } else if let Some(tail) = rest.strip_prefix('a') {
        (1, 0, tail)
    } else if let Some(tail) = rest.strip_prefix('l') {
        (0, 1, tail)
    } else {
        (0, 0, rest)
    };
    let size = match rest {
        "" => None,
        "b" => Some(0),
        "h" => Some(1),
        _ => return None,
    };
    Some(Mnemonic::Lse { kind, size, a, r })
}

#[derive(Clone, Copy, Debug)]
struct AddSub {
    op: u32,
    s: u32,
}

impl AddSub {
    const ADD: Self = Self { op: 0, s: 0 };
    const SUB: Self = Self { op: 1, s: 0 };
    const ADDS: Self = Self { op: 0, s: 1 };
    const SUBS: Self = Self { op: 1, s: 1 };

    fn flipped(self) -> Self {
        Self {
            op: self.op ^ 1,
            s: self.s,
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

pub(crate) fn out_of_range() -> Error {
    Error::new(ErrorKind::ImmediateOutOfRange)
}

pub(crate) fn field_gpr_zr(reg: Register) -> Result<u32> {
    if !reg.is_int_reg() || reg.is_sp() {
        Err(Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(u32::from(reg.enc()))
    }
}

pub(crate) fn field_gpr_sp(reg: Register) -> Result<u32> {
    if !reg.is_int_reg() || reg.is_zr() {
        Err(Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(u32::from(reg.enc()))
    }
}

pub(crate) fn same_width(a: Register, b: Register) -> Result<bool> {
    if !a.is_int_reg() || !b.is_int_reg() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if a.is64() == b.is64() {
        Ok(a.is64())
    } else {
        Err(Error::new(ErrorKind::SizeMismatch))
    }
}

pub(crate) fn sf_bit(is64: bool) -> u32 {
    u32::from(is64)
}

pub(crate) fn as_plain_reg(op: &Operand) -> Result<Register> {
    match op {
        Operand::Register { reg, shift: None } => Ok(*reg),
        Operand::Register { shift: Some(_), .. } => Err(Error::new(ErrorKind::InvalidShift)),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn as_reg_with_shift(op: &Operand) -> Result<(Register, Option<&Shift>)> {
    match op {
        Operand::Register { reg, shift } => Ok((*reg, shift.as_ref())),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn as_imm(op: &Operand) -> Result<(&Expr, Option<&Shift>)> {
    match op {
        Operand::Immediate { expr, shift } => Ok((expr, shift.as_ref())),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

pub(crate) fn as_mem(op: &Operand) -> Result<&Mem> {
    match op {
        Operand::Memory(mem) => Ok(mem),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

// ---- Hints, exceptions, branches -------------------------------------------

fn encode_hint(ops: &[Operand], word: u32) -> Result<u32> {
    match ops {
        [] => Ok(word),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_exception(ops: &[Operand], base: u32) -> Result<u32> {
    let [imm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let (expr, shift) = as_imm(imm_op)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let imm = eval_const(expr)?;
    if !(0..=0xffff).contains(&imm) {
        return Err(out_of_range());
    }
    Ok(base | (u32::try_from(imm).unwrap_or(0) << 5))
}

fn encode_reg_branch(ops: &[Operand], base: u32) -> Result<u32> {
    let [single] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let reg = as_plain_reg(single)?;
    if !reg.is_int_reg() || !reg.is64() || reg.is_sp() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(base | (u32::from(reg.enc()) << 5))
}

fn encode_ret(ops: &[Operand]) -> Result<u32> {
    let reg = match ops {
        [] => 30,
        [single] => {
            let reg = as_plain_reg(single)?;
            if !reg.is_gpr() || !reg.is64() {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            u32::from(reg.enc())
        }
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    Ok(0xd65f_0000 | (reg << 5))
}

fn encode_branch(ops: &[Operand], link: bool) -> Result<(u32, Vec<RelocReq>)> {
    let [target] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let (expr, shift) = as_imm(target)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let (value, relocs) = resolve_branch_target(
        expr,
        if link {
            RelocKind::Call26
        } else {
            RelocKind::Jump26
        },
    )?;
    if value % 4 != 0 || !(-(1 << 27)..=(1 << 27) - 4).contains(&value) {
        return Err(out_of_range());
    }
    let imm26 = u32::try_from((value / 4) & 0x03ff_ffff).unwrap_or(0);
    Ok(((u32::from(link) << 31) | (0b00101 << 26) | imm26, relocs))
}

fn encode_bcond(ops: &[Operand], cond: u32) -> Result<(u32, Vec<RelocReq>)> {
    let [target] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let (expr, shift) = as_imm(target)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let (value, relocs) = resolve_branch_target(expr, RelocKind::CondBr19)?;
    let imm19 = signed_scaled_imm(value, 4, 19)?;
    Ok((0x5400_0000 | (imm19 << 5) | cond, relocs))
}

fn encode_cbz(ops: &[Operand], non_zero: bool) -> Result<(u32, Vec<RelocReq>)> {
    let [rt_op, target] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rt_reg = as_plain_reg(rt_op)?;
    let rt = field_gpr_zr(rt_reg)?;
    let (expr, shift) = as_imm(target)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let (value, relocs) = resolve_branch_target(expr, RelocKind::CondBr19)?;
    let imm19 = signed_scaled_imm(value, 4, 19)?;
    let word = (sf_bit(rt_reg.is64()) << 31)
        | (0b011010 << 25)
        | (u32::from(non_zero) << 24)
        | (imm19 << 5)
        | rt;
    Ok((word, relocs))
}

fn encode_tbz(ops: &[Operand], non_zero: bool) -> Result<(u32, Vec<RelocReq>)> {
    let [rt_op, bit_op, target] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rt_reg = as_plain_reg(rt_op)?;
    let rt = field_gpr_zr(rt_reg)?;
    let (bit_expr, bit_shift) = as_imm(bit_op)?;
    if bit_shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let bit = eval_const(bit_expr)?;
    let max_bit = if rt_reg.is64() { 63 } else { 31 };
    if !(0..=max_bit).contains(&bit) {
        return Err(out_of_range());
    }
    let bit_u32 = u32::try_from(bit).unwrap_or(0);
    let b5 = (bit_u32 >> 5) & 1;
    let b40 = bit_u32 & 0x1f;
    let (expr, shift) = as_imm(target)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let (value, relocs) = resolve_branch_target(expr, RelocKind::TstBr14)?;
    let imm14 = signed_scaled_imm(value, 4, 14)?;
    let word = (b5 << 31)
        | (0b011011 << 25)
        | (u32::from(non_zero) << 24)
        | (b40 << 19)
        | (imm14 << 5)
        | rt;
    Ok((word, relocs))
}

fn signed_scaled_imm(value: i128, scale: i128, bits: u32) -> Result<u32> {
    if value % scale != 0 {
        return Err(out_of_range());
    }
    let scaled = value / scale;
    let min = -(1i128 << (bits - 1));
    let max = (1i128 << (bits - 1)) - 1;
    if !(min..=max).contains(&scaled) {
        return Err(out_of_range());
    }
    let mask = (1i128 << bits) - 1;
    Ok(u32::try_from(scaled & mask).unwrap_or(0))
}

fn resolve_branch_target(expr: &Expr, kind: RelocKind) -> Result<(i128, Vec<RelocReq>)> {
    if let Some(value) = target_constant(expr)? {
        return Ok((value, Vec::new()));
    }
    let relocs = make_reloc(kind, expr)?;
    Ok((0, relocs))
}

// ---- Moves, logical, arithmetic --------------------------------------------

#[expect(
    clippy::too_many_arguments,
    reason = "logical shifted-register encoding carries architectural fields directly"
)]
fn logical_word(
    opc: u32,
    sf: u32,
    n_invert: bool,
    rm: u32,
    shift_type: u32,
    imm6: u32,
    rn: u32,
    rd: u32,
) -> u32 {
    (sf << 31)
        | (opc << 29)
        | (0b0_1010 << 24)
        | (shift_type << 22)
        | (u32::from(n_invert) << 21)
        | (rm << 16)
        | (imm6 << 10)
        | (rn << 5)
        | rd
}

fn logical_imm_word(opc: u32, sf: u32, n: u32, immr: u32, imms: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (opc << 29)
        | (0b100100 << 23)
        | (n << 22)
        | (immr << 16)
        | (imms << 10)
        | (rn << 5)
        | rd
}

fn addsub_imm_word(sel: AddSub, sf: u32, sh: u32, imm12: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (sel.op << 30)
        | (sel.s << 29)
        | (0b10_0010 << 23)
        | (sh << 22)
        | (imm12 << 10)
        | (rn << 5)
        | rd
}

fn addsub_reg_word(
    sel: AddSub,
    sf: u32,
    shift_type: u32,
    rm: u32,
    imm6: u32,
    rn: u32,
    rd: u32,
) -> u32 {
    (sf << 31)
        | (sel.op << 30)
        | (sel.s << 29)
        | (0b0_1011 << 24)
        | (shift_type << 22)
        | (rm << 16)
        | (imm6 << 10)
        | (rn << 5)
        | rd
}

fn addsub_ext_word(sel: AddSub, sf: u32, rm: u32, option: u32, imm3: u32, rn: u32, rd: u32) -> u32 {
    (sf << 31)
        | (sel.op << 30)
        | (sel.s << 29)
        | (0b0_1011_001 << 21)
        | (rm << 16)
        | (option << 13)
        | (imm3 << 10)
        | (rn << 5)
        | rd
}

fn encode_mov(ops: &[Operand]) -> Result<u32> {
    let [first, second] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let dst = as_plain_reg(first)?;
    if let Operand::Register { .. } = second {
        let src = as_plain_reg(second)?;
        let is64 = same_width(dst, src)?;
        if dst.is_sp() || src.is_sp() {
            let rd = field_gpr_sp(dst)?;
            let rn = field_gpr_sp(src)?;
            return Ok(addsub_imm_word(AddSub::ADD, sf_bit(is64), 0, 0, rn, rd));
        }
        let rd = field_gpr_zr(dst)?;
        let rm = field_gpr_zr(src)?;
        return Ok(logical_word(0b01, sf_bit(is64), false, rm, 0, 0, 31, rd));
    }
    let (expr, shift) = as_imm(second)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    encode_mov_immediate(dst, eval_const(expr)?)
}

fn encode_mov_immediate(dst: Register, value: i128) -> Result<u32> {
    if !dst.is_int_reg() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let is64 = dst.is64();
    if dst.is_sp() {
        let (n, immr, imms) =
            encode_bitmask_imm(value, is64).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok(logical_imm_word(0b01, sf_bit(is64), n, immr, imms, 31, 31));
    }
    let rd = field_gpr_zr(dst)?;
    let width: u32 = if is64 { 64 } else { 32 };
    check_move_range(value, is64)?;
    let mask = (1i128 << width) - 1;
    let masked = value & mask;
    if let Some((imm16, hw)) = single_chunk(masked, width) {
        return Ok(movewide_word(0b10, sf_bit(is64), hw, imm16, rd));
    }
    let inverted = masked ^ mask;
    if let Some((imm16, hw)) = single_chunk(inverted, width) {
        return Ok(movewide_word(0b00, sf_bit(is64), hw, imm16, rd));
    }
    if let Some((n, immr, imms)) = encode_bitmask_imm(value, is64) {
        return Ok(logical_imm_word(0b01, sf_bit(is64), n, immr, imms, 31, rd));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn check_move_range(value: i128, is64: bool) -> Result<()> {
    let ok = if is64 {
        let lo = -(1i128 << 63);
        let hi = (1i128 << 64) - 1;
        lo <= value && value <= hi
    } else {
        let lo = -(1i128 << 31);
        let hi = (1i128 << 32) - 1;
        lo <= value && value <= hi
    };
    if ok { Ok(()) } else { Err(out_of_range()) }
}

fn single_chunk(value: i128, width: u32) -> Option<(u32, u32)> {
    let mut found: Option<(u32, u32)> = None;
    let mut shift = 0u32;
    while shift < width {
        let chunk = (value >> shift) & 0xffff;
        if chunk != 0 {
            if found.is_some() {
                return None;
            }
            let chunk16 = u32::try_from(chunk).unwrap_or(0);
            found = Some((chunk16, shift / 16));
        }
        shift = shift.saturating_add(16);
    }
    Some(found.unwrap_or((0, 0)))
}

fn movewide_word(opc: u32, sf: u32, hw: u32, imm16: u32, rd: u32) -> u32 {
    (sf << 31) | (opc << 29) | (0b10_0101 << 23) | (hw << 21) | (imm16 << 5) | rd
}

fn encode_movewide(ops: &[Operand], opc: u32) -> Result<u32> {
    let [first, second] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let dst = as_plain_reg(first)?;
    let rd = field_gpr_zr(dst)?;
    let is64 = dst.is64();
    let (expr, shift) = as_imm(second)?;
    let imm = eval_const(expr)?;
    if !(0..=0xffff).contains(&imm) {
        return Err(out_of_range());
    }
    let imm16 = u32::try_from(imm).unwrap_or(0);
    let hw = movewide_shift(shift, is64)?;
    Ok(movewide_word(opc, sf_bit(is64), hw, imm16, rd))
}

fn movewide_shift(shift: Option<&Shift>, is64: bool) -> Result<u32> {
    let Some(shift) = shift else { return Ok(0) };
    if shift.kind() != ShiftKind::Lsl {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let amount = eval_const(shift.amount())?;
    let valid = if is64 {
        matches!(amount, 0 | 16 | 32 | 48)
    } else {
        matches!(amount, 0 | 16)
    };
    if valid {
        Ok(u32::try_from(amount / 16).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::InvalidShift))
    }
}

fn encode_mvn(ops: &[Operand]) -> Result<u32> {
    let [rd_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let (rm_reg, shift) = as_reg_with_shift(rm_op)?;
    let is64 = same_width(rd_reg, rm_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    let (shift_type, imm6) = resolve_reg_shift(shift, is64, true)?;
    Ok(logical_word(
        0b01,
        sf_bit(is64),
        true,
        rm,
        shift_type,
        imm6,
        31,
        rd,
    ))
}

fn encode_neg(ops: &[Operand], sel: AddSub) -> Result<u32> {
    let [rd_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let (rm_reg, shift) = as_reg_with_shift(rm_op)?;
    let is64 = same_width(rd_reg, rm_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    let (shift_type, imm6) = resolve_reg_shift(shift, is64, false)?;
    Ok(addsub_reg_word(
        sel,
        sf_bit(is64),
        shift_type,
        rm,
        imm6,
        31,
        rd,
    ))
}

fn shift_type_bits(kind: ShiftKind, allow_ror: bool) -> Result<u32> {
    match kind {
        ShiftKind::Lsl => Ok(0),
        ShiftKind::Lsr => Ok(1),
        ShiftKind::Asr => Ok(2),
        ShiftKind::Ror if allow_ror => Ok(3),
        _ => Err(Error::new(ErrorKind::InvalidShift)),
    }
}

fn resolve_reg_shift(shift: Option<&Shift>, is64: bool, allow_ror: bool) -> Result<(u32, u32)> {
    let Some(shift) = shift else {
        return Ok((0, 0));
    };
    let type_bits = shift_type_bits(shift.kind(), allow_ror)?;
    let amount = eval_const(shift.amount())?;
    let max = if is64 { 63 } else { 31 };
    if (0..=max).contains(&amount) {
        Ok((type_bits, u32::try_from(amount).unwrap_or(0)))
    } else {
        Err(Error::new(ErrorKind::InvalidShift))
    }
}

fn encode_logical(ops: &[Operand], opc: u32, invert: bool, allow_imm: bool) -> Result<u32> {
    let [rd_op, rn_op, third] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    if rd_reg.kind() == RegKind::Vec && !invert && opc != 0b11 {
        let (u_bit, size) = match opc {
            0b00 => (0, 0),
            0b01 => (0, 2),
            _ => (1, 0),
        };
        return encode_vec_logic(rd_reg, rn_op, third, u_bit, size);
    }
    let rn_reg = as_plain_reg(rn_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    match third {
        Operand::Register { .. } => {
            let (rm_reg, shift) = as_reg_with_shift(third)?;
            same_width(rn_reg, rm_reg)?;
            let rd = field_gpr_zr(rd_reg)?;
            let rn = field_gpr_zr(rn_reg)?;
            let rm = field_gpr_zr(rm_reg)?;
            let (shift_type, imm6) = resolve_reg_shift(shift, is64, true)?;
            Ok(logical_word(
                opc,
                sf_bit(is64),
                invert,
                rm,
                shift_type,
                imm6,
                rn,
                rd,
            ))
        }
        Operand::Immediate { expr, shift: None } if allow_imm => {
            let rd = if opc == 0b11 {
                field_gpr_zr(rd_reg)?
            } else {
                field_gpr_sp(rd_reg)?
            };
            let rn = field_gpr_zr(rn_reg)?;
            let value = eval_const(expr)?;
            let (n, immr, imms) = encode_bitmask_imm(value, is64).ok_or_else(out_of_range)?;
            Ok(logical_imm_word(opc, sf_bit(is64), n, immr, imms, rn, rd))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_tst(ops: &[Operand]) -> Result<u32> {
    let [rn_op, second] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rn_reg = as_plain_reg(rn_op)?;
    let rn = field_gpr_zr(rn_reg)?;
    let is64 = rn_reg.is64();
    match second {
        Operand::Register { .. } => {
            let (rm_reg, shift) = as_reg_with_shift(second)?;
            same_width(rn_reg, rm_reg)?;
            let rm = field_gpr_zr(rm_reg)?;
            let (shift_type, imm6) = resolve_reg_shift(shift, is64, true)?;
            Ok(logical_word(
                0b11,
                sf_bit(is64),
                false,
                rm,
                shift_type,
                imm6,
                rn,
                31,
            ))
        }
        Operand::Immediate { expr, shift: None } => {
            let value = eval_const(expr)?;
            let (n, immr, imms) = encode_bitmask_imm(value, is64).ok_or_else(out_of_range)?;
            Ok(logical_imm_word(0b11, sf_bit(is64), n, immr, imms, rn, 31))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_addsub(ops: &[Operand], sel: AddSub) -> Result<(u32, Vec<RelocReq>)> {
    let [rd_op, rn_op, third] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    if rd_reg.kind() == RegKind::Vec && sel.s == 0 {
        return Ok((
            encode_vec_addsub(rd_reg, rn_op, third, sel.op == 1)?,
            Vec::new(),
        ));
    }
    let rn_reg = as_plain_reg(rn_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    match third {
        Operand::Register { .. } => {
            let (rm_reg, shift) = as_reg_with_shift(third)?;
            let use_ext =
                shift.is_some_and(|s| s.kind().is_extend()) || rd_reg.is_sp() || rn_reg.is_sp();
            if use_ext {
                let word = encode_addsub_ext(sel, is64, rd_reg, rn_reg, rm_reg, shift)?;
                return Ok((word, Vec::new()));
            }
            same_width(rn_reg, rm_reg)?;
            let rd = field_gpr_zr(rd_reg)?;
            let rn = field_gpr_zr(rn_reg)?;
            let rm = field_gpr_zr(rm_reg)?;
            let (shift_type, imm6) = resolve_reg_shift(shift, is64, false)?;
            Ok((
                addsub_reg_word(sel, sf_bit(is64), shift_type, rm, imm6, rn, rd),
                Vec::new(),
            ))
        }
        _ => {
            let rd = if sel.s == 1 {
                field_gpr_zr(rd_reg)?
            } else {
                field_gpr_sp(rd_reg)?
            };
            let rn = field_gpr_sp(rn_reg)?;
            let (expr, shift) = as_imm(third)?;
            if let Some((mod_name, inner)) = reloc_modifier(expr) {
                return encode_addsub_reloc(sel, sf_bit(is64), rd, rn, mod_name, inner, shift);
            }
            let word = encode_addsub_imm(sel, sf_bit(is64), rd, rn, eval_const(expr)?, shift)?;
            Ok((word, Vec::new()))
        }
    }
}

fn encode_addsub_ext(
    sel: AddSub,
    is64: bool,
    rd_reg: Register,
    rn_reg: Register,
    rm_reg: Register,
    shift: Option<&Shift>,
) -> Result<u32> {
    let rd = if sel.s == 1 {
        field_gpr_zr(rd_reg)?
    } else {
        field_gpr_sp(rd_reg)?
    };
    let rn = field_gpr_sp(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    let (option, amount) = match shift {
        None => {
            if rm_reg.is64() != is64 {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (if is64 { 0b011 } else { 0b010 }, 0)
        }
        Some(s) if s.kind() == ShiftKind::Lsl => {
            if rm_reg.is64() != is64 {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (if is64 { 0b011 } else { 0b010 }, eval_const(s.amount())?)
        }
        Some(s) => {
            let opt = s
                .kind()
                .extend_option()
                .ok_or(Error::new(ErrorKind::InvalidShift))?;
            let expects_64 = matches!(s.kind(), ShiftKind::Uxtx | ShiftKind::Sxtx);
            if expects_64 && (!is64 || !rm_reg.is64()) {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            if !expects_64 && rm_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (opt, eval_const(s.amount())?)
        }
    };
    if !(0..=4).contains(&amount) {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let imm3 = u32::try_from(amount).unwrap_or(0);
    Ok(addsub_ext_word(sel, sf_bit(is64), rm, option, imm3, rn, rd))
}

fn encode_addsub_reloc(
    sel: AddSub,
    sf: u32,
    rd: u32,
    rn: u32,
    mod_name: &str,
    inner: &Expr,
    shift: Option<&Shift>,
) -> Result<(u32, Vec<RelocReq>)> {
    if sel.op != 0 || sel.s != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let (kind, default_sh) = match mod_name {
        "lo12" => (RelocKind::AddAbsLo12Nc, 0),
        "tprel_hi12" => (RelocKind::TlsleAddTprelHi12, 1),
        "tprel_lo12" => (RelocKind::TlsleAddTprelLo12, 0),
        "tprel_lo12_nc" => (RelocKind::TlsleAddTprelLo12Nc, 0),
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    let sh = match shift {
        None => default_sh,
        Some(s) if s.kind() == ShiftKind::Lsl => match eval_const(s.amount())? {
            0 => 0,
            12 => 1,
            _ => return Err(Error::new(ErrorKind::InvalidShift)),
        },
        Some(_) => return Err(Error::new(ErrorKind::InvalidShift)),
    };
    let relocs = make_reloc(kind, inner)?;
    Ok((addsub_imm_word(sel, sf, sh, 0, rn, rd), relocs))
}

fn encode_addsub_imm(
    sel: AddSub,
    sf: u32,
    rd: u32,
    rn: u32,
    value: i128,
    shift: Option<&Shift>,
) -> Result<u32> {
    let (sel, magnitude) = if value < 0 {
        (sel.flipped(), -value)
    } else {
        (sel, value)
    };
    let (sh, imm12) = addsub_imm_fields(magnitude, shift)?;
    Ok(addsub_imm_word(sel, sf, sh, imm12, rn, rd))
}

fn addsub_imm_fields(value: i128, shift: Option<&Shift>) -> Result<(u32, u32)> {
    if let Some(shift) = shift {
        if shift.kind() != ShiftKind::Lsl {
            return Err(Error::new(ErrorKind::InvalidShift));
        }
        let sh = match eval_const(shift.amount())? {
            0 => 0,
            12 => 1,
            _ => return Err(Error::new(ErrorKind::InvalidShift)),
        };
        let imm12 = u12(value)?;
        return Ok((sh, imm12));
    }
    if (0..=0xfff).contains(&value) {
        return Ok((0, u32::try_from(value).unwrap_or(0)));
    }
    if value % 4096 == 0 {
        let shifted = value / 4096;
        if (0..=0xfff).contains(&shifted) {
            return Ok((1, u32::try_from(shifted).unwrap_or(0)));
        }
        return Err(out_of_range());
    }
    Err(out_of_range())
}

fn u12(value: i128) -> Result<u32> {
    if (0..=0xfff).contains(&value) {
        Ok(u32::try_from(value).unwrap_or(0))
    } else {
        Err(out_of_range())
    }
}

fn encode_adc_sbc(ops: &[Operand], op: u32, s: u32) -> Result<u32> {
    let [rd_op, rn_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let rm_reg = as_plain_reg(rm_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    same_width(rn_reg, rm_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    Ok((sf_bit(is64) << 31)
        | (op << 30)
        | (s << 29)
        | (0b11010000 << 21)
        | (rm << 16)
        | (rn << 5)
        | rd)
}

fn encode_compare(ops: &[Operand], sel: AddSub) -> Result<u32> {
    let [rn_op, second] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rn_reg = as_plain_reg(rn_op)?;
    match second {
        Operand::Register { .. } => {
            let (rm_reg, shift) = as_reg_with_shift(second)?;
            if shift.is_some_and(|s| s.kind().is_extend()) || rn_reg.is_sp() {
                let zr = if rn_reg.is64() {
                    crate::reg::lookup("xzr")
                } else {
                    crate::reg::lookup("wzr")
                }
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                return encode_addsub_ext(sel, rn_reg.is64(), zr, rn_reg, rm_reg, shift);
            }
            let is64 = same_width(rn_reg, rm_reg)?;
            let rn = field_gpr_zr(rn_reg)?;
            let rm = field_gpr_zr(rm_reg)?;
            let (shift_type, imm6) = resolve_reg_shift(shift, is64, false)?;
            Ok(addsub_reg_word(
                sel,
                sf_bit(is64),
                shift_type,
                rm,
                imm6,
                rn,
                31,
            ))
        }
        _ => {
            let is64 = rn_reg.is64();
            let rn = field_gpr_sp(rn_reg)?;
            let (expr, shift) = as_imm(second)?;
            encode_addsub_imm(sel, sf_bit(is64), 31, rn, eval_const(expr)?, shift)
        }
    }
}

// ---- Shifts, bitfields, extends, mul/div, 1-src, csel ----------------------

#[derive(Clone, Copy)]
enum ShiftOp {
    Lsl,
    Lsr,
    Asr,
    Ror,
}

fn encode_shift_op(ops: &[Operand], op: ShiftOp) -> Result<u32> {
    let [rd_op, rn_op, third] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    if let Operand::Register { .. } = third {
        let rm_reg = as_plain_reg(third)?;
        same_width(rn_reg, rm_reg)?;
        let rm = field_gpr_zr(rm_reg)?;
        let op2 = match op {
            ShiftOp::Lsl => 0b001000,
            ShiftOp::Lsr => 0b001001,
            ShiftOp::Asr => 0b001010,
            ShiftOp::Ror => 0b001011,
        };
        return Ok((sf_bit(is64) << 31)
            | (0b00_11010110 << 21)
            | (rm << 16)
            | (op2 << 10)
            | (rn << 5)
            | rd);
    }
    let (expr, shift) = as_imm(third)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let amount = eval_const(expr)?;
    let width: i128 = if is64 { 64 } else { 32 };
    if !(0..width).contains(&amount) {
        return Err(out_of_range());
    }
    let sf = sf_bit(is64);
    let amt = u32::try_from(amount).unwrap_or(0);
    let last = u32::try_from(width - 1).unwrap_or(0);
    match op {
        ShiftOp::Lsl => {
            let immr = u32::try_from((width - amount) % width).unwrap_or(0);
            let imms = last - amt;
            Ok((sf << 31)
                | (0b10_100110 << 23)
                | (sf << 22)
                | (immr << 16)
                | (imms << 10)
                | (rn << 5)
                | rd)
        }
        ShiftOp::Lsr => Ok((sf << 31)
            | (0b10_100110 << 23)
            | (sf << 22)
            | (amt << 16)
            | (last << 10)
            | (rn << 5)
            | rd),
        ShiftOp::Asr => Ok((sf << 31)
            | (0b00_100110 << 23)
            | (sf << 22)
            | (amt << 16)
            | (last << 10)
            | (rn << 5)
            | rd),
        ShiftOp::Ror => Ok((sf << 31)
            | (0b00_100111 << 23)
            | (sf << 22)
            | (rn << 16)
            | (amt << 10)
            | (rn << 5)
            | rd),
    }
}

fn encode_extr(ops: &[Operand]) -> Result<u32> {
    let [rd_op, rn_op, rm_op, lsb_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let rm_reg = as_plain_reg(rm_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    same_width(rn_reg, rm_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    let (expr, shift) = as_imm(lsb_op)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let lsb = eval_const(expr)?;
    let max = if is64 { 63 } else { 31 };
    if !(0..=max).contains(&lsb) {
        return Err(out_of_range());
    }
    let sf = sf_bit(is64);
    let imms = u32::try_from(lsb).unwrap_or(0);
    Ok((sf << 31) | (0b00_100111 << 23) | (sf << 22) | (rm << 16) | (imms << 10) | (rn << 5) | rd)
}

fn encode_bitfield(ops: &[Operand], opc: u32) -> Result<u32> {
    let [rd_op, rn_op, r_op, s_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let max = if is64 { 63 } else { 31 };
    let (r_expr, r_sh) = as_imm(r_op)?;
    let (s_expr, s_sh) = as_imm(s_op)?;
    if r_sh.is_some() || s_sh.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let immr = eval_const(r_expr)?;
    let imms = eval_const(s_expr)?;
    if !(0..=max).contains(&immr) || !(0..=max).contains(&imms) {
        return Err(out_of_range());
    }
    let sf = sf_bit(is64);
    Ok((sf << 31)
        | (opc << 29)
        | (0b100110 << 23)
        | (sf << 22)
        | (u32::try_from(immr).unwrap_or(0) << 16)
        | (u32::try_from(imms).unwrap_or(0) << 10)
        | (rn << 5)
        | rd)
}

fn encode_bfx(ops: &[Operand], opc: u32) -> Result<u32> {
    let [rd_op, rn_op, lsb_op, width_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let bits = if is64 { 64i128 } else { 32i128 };
    let (lsb_expr, lsh) = as_imm(lsb_op)?;
    let (w_expr, wsh) = as_imm(width_op)?;
    if lsh.is_some() || wsh.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let lsb = eval_const(lsb_expr)?;
    let width = eval_const(w_expr)?;
    if lsb < 0 || width < 1 || lsb + width > bits {
        return Err(out_of_range());
    }
    let sf = sf_bit(is64);
    let immr = u32::try_from(lsb).unwrap_or(0);
    let imms = u32::try_from(lsb + width - 1).unwrap_or(0);
    Ok((sf << 31)
        | (opc << 29)
        | (0b100110 << 23)
        | (sf << 22)
        | (immr << 16)
        | (imms << 10)
        | (rn << 5)
        | rd)
}

fn encode_extend_alias(ops: &[Operand], signed: bool, imms: u32) -> Result<u32> {
    let [rd_op, rn_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    if rn_reg.is64() {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    if imms == 31 && !rd_reg.is64() {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    if !signed && rd_reg.is64() && imms != 31 {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let sf = sf_bit(rd_reg.is64());
    let opc = if signed { 0b00 } else { 0b10 };
    Ok((sf << 31) | (opc << 29) | (0b100110 << 23) | (sf << 22) | (imms << 10) | (rn << 5) | rd)
}

fn encode_mul(ops: &[Operand]) -> Result<u32> {
    let [rd_op, rn_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let rm_reg = as_plain_reg(rm_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    same_width(rn_reg, rm_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    Ok((sf_bit(is64) << 31) | (0b00_11011_000 << 21) | (rm << 16) | (31 << 10) | (rn << 5) | rd)
}

fn encode_madd_msub(ops: &[Operand], o0: u32) -> Result<u32> {
    let [rd_op, rn_op, rm_op, ra_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let rm_reg = as_plain_reg(rm_op)?;
    let ra_reg = as_plain_reg(ra_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    same_width(rn_reg, rm_reg)?;
    same_width(rm_reg, ra_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    let ra = field_gpr_zr(ra_reg)?;
    Ok((sf_bit(is64) << 31)
        | (0b00_11011_000 << 21)
        | (rm << 16)
        | (o0 << 15)
        | (ra << 10)
        | (rn << 5)
        | rd)
}

fn encode_mull(ops: &[Operand], unsigned: bool) -> Result<u32> {
    let [rd_op, rn_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let rm_reg = as_plain_reg(rm_op)?;
    if !rd_reg.is_int_reg()
        || !rd_reg.is64()
        || !rn_reg.is_int_reg()
        || rn_reg.is64()
        || !rm_reg.is_int_reg()
        || rm_reg.is64()
    {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    let base = if unsigned { 0x9ba0_7c00 } else { 0x9b20_7c00 };
    Ok(base | (rm << 16) | (rn << 5) | rd)
}

fn encode_div(ops: &[Operand], op2: u32) -> Result<u32> {
    let [rd_op, rn_op, rm_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let rm_reg = as_plain_reg(rm_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    same_width(rn_reg, rm_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    Ok((sf_bit(is64) << 31) | (0b00_11010110 << 21) | (rm << 16) | (op2 << 10) | (rn << 5) | rd)
}

#[derive(Clone, Copy)]
enum OneSrc {
    Clz,
    Rbit,
    Rev,
    Rev16,
    Rev32,
}

fn encode_1src(ops: &[Operand], op: OneSrc) -> Result<u32> {
    let [rd_op, rn_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let opcode = match op {
        OneSrc::Rbit => 0b000000,
        OneSrc::Rev16 => 0b000001,
        OneSrc::Rev32 => {
            if !is64 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            0b000010
        }
        OneSrc::Rev => {
            if is64 {
                0b000011
            } else {
                0b000010
            }
        }
        OneSrc::Clz => 0b000100,
    };
    Ok((sf_bit(is64) << 31) | (0b10_11010110 << 21) | (opcode << 10) | (rn << 5) | rd)
}

fn parse_cond_operand(op: &Operand) -> Result<u32> {
    let (expr, shift) = as_imm(op)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let name = expr_symbol_name(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    parse_cond(name).ok_or(Error::new(ErrorKind::UnsupportedForm))
}

fn encode_cond_select(ops: &[Operand], op: u32, op2: u32) -> Result<u32> {
    let [rd_op, rn_op, rm_op, cond_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let rm_reg = as_plain_reg(rm_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    same_width(rn_reg, rm_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let rm = field_gpr_zr(rm_reg)?;
    let cond = parse_cond_operand(cond_op)?;
    Ok((sf_bit(is64) << 31)
        | (op << 30)
        | (0b0_11010100 << 21)
        | (rm << 16)
        | (cond << 12)
        | (op2 << 10)
        | (rn << 5)
        | rd)
}

fn encode_cset(ops: &[Operand], op: u32, op2: u32) -> Result<u32> {
    let [rd_op, cond_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rd = field_gpr_zr(rd_reg)?;
    let cond = parse_cond_operand(cond_op)?;
    if cond >= 0b1110 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok((sf_bit(rd_reg.is64()) << 31)
        | (op << 30)
        | (0b0_11010100 << 21)
        | (31 << 16)
        | ((cond ^ 1) << 12)
        | (op2 << 10)
        | (31 << 5)
        | rd)
}

fn encode_cmod(ops: &[Operand], op: u32, op2: u32) -> Result<u32> {
    let [rd_op, rn_op, cond_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    let rn_reg = as_plain_reg(rn_op)?;
    let is64 = same_width(rd_reg, rn_reg)?;
    let rd = field_gpr_zr(rd_reg)?;
    let rn = field_gpr_zr(rn_reg)?;
    let cond = parse_cond_operand(cond_op)?;
    if cond >= 0b1110 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok((sf_bit(is64) << 31)
        | (op << 30)
        | (0b0_11010100 << 21)
        | (rn << 16)
        | ((cond ^ 1) << 12)
        | (op2 << 10)
        | (rn << 5)
        | rd)
}

// ---- Load/store ------------------------------------------------------------

#[derive(Clone, Copy)]
enum LdstOp {
    Ldr,
    Str,
    Ldrb,
    Strb,
    Ldrh,
    Strh,
    Ldrsb,
    Ldrsh,
    Ldrsw,
}

struct LdstParams {
    size: u32,
    v: u32,
    opc: u32,
    scale: u32,
    rt: u32,
    literal_opc: Option<u32>,
}

fn ldst_params(op: LdstOp, rt_reg: Register) -> Result<LdstParams> {
    if rt_reg.is_fp_scalar() {
        let is_load = match op {
            LdstOp::Ldr => true,
            LdstOp::Str => false,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let rt = u32::from(rt_reg.enc());
        let (size, opc, scale, lit) = match rt_reg.kind() {
            RegKind::FpB => (0b00, u32::from(is_load), 0, None),
            RegKind::FpH => (0b01, u32::from(is_load), 1, None),
            RegKind::FpS => (0b10, u32::from(is_load), 2, is_load.then_some(0b00)),
            RegKind::FpD => (0b11, u32::from(is_load), 3, is_load.then_some(0b01)),
            _ => (
                0b00,
                if is_load { 0b11 } else { 0b10 },
                4,
                is_load.then_some(0b10),
            ),
        };
        return Ok(LdstParams {
            size,
            v: 1,
            opc,
            scale,
            rt,
            literal_opc: lit,
        });
    }
    let rt = field_gpr_zr(rt_reg)?;
    let (size, opc, scale, literal_opc) = match op {
        LdstOp::Strb => {
            if rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (0b00, 0b00, 0, None)
        }
        LdstOp::Ldrb => {
            if rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (0b00, 0b01, 0, None)
        }
        LdstOp::Ldrsb => (0b00, if rt_reg.is64() { 0b10 } else { 0b11 }, 0, None),
        LdstOp::Strh => {
            if rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (0b01, 0b00, 1, None)
        }
        LdstOp::Ldrh => {
            if rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (0b01, 0b01, 1, None)
        }
        LdstOp::Ldrsh => (0b01, if rt_reg.is64() { 0b10 } else { 0b11 }, 1, None),
        LdstOp::Str => {
            if rt_reg.is64() {
                (0b11, 0b00, 3, None)
            } else {
                (0b10, 0b00, 2, None)
            }
        }
        LdstOp::Ldr => {
            if rt_reg.is64() {
                (0b11, 0b01, 3, Some(0b01))
            } else {
                (0b10, 0b01, 2, Some(0b00))
            }
        }
        LdstOp::Ldrsw => {
            if !rt_reg.is64() {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            (0b10, 0b10, 2, Some(0b10))
        }
    };
    Ok(LdstParams {
        size,
        v: 0,
        opc,
        scale,
        rt,
        literal_opc,
    })
}

fn encode_ldst(ops: &[Operand], op: LdstOp) -> Result<(u32, Vec<RelocReq>)> {
    let [rt_op, second] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rt_reg = as_plain_reg(rt_op)?;
    let p = ldst_params(op, rt_reg)?;

    // Literal load: `ldr xt/wt/st/dt/qt, label` or `ldrsw xt, label`.
    if let Operand::Immediate { expr, shift: None } = second {
        let lit_opc = p
            .literal_opc
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let (value, relocs) = resolve_branch_target(expr, RelocKind::LdPrelLo19)?;
        let imm19 = signed_scaled_imm(value, 4, 19)?;
        let word = (lit_opc << 30) | (0b011 << 27) | (p.v << 26) | (imm19 << 5) | p.rt;
        return Ok((word, relocs));
    }

    let mem = as_mem(second)?;
    let base = mem.base();
    if !base.is_int_reg() || !base.is64() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let rn = field_gpr_sp(base)?;

    match mem.mode() {
        IndexMode::Offset => {
            if let Some(idx) = mem.index() {
                let word = encode_ldst_reg_offset(&p, rn, idx, mem.index_extend())?;
                return Ok((word, Vec::new()));
            }
            if let Some(off) = mem.offset()
                && let Some((mod_name, inner)) = reloc_modifier(off)
            {
                let kind = ldst_reloc_kind(mod_name, p.scale)?;
                let relocs = make_reloc(kind, inner)?;
                let word = (p.size << 30)
                    | (0b111 << 27)
                    | (p.v << 26)
                    | (0b01 << 24)
                    | (p.opc << 22)
                    | (rn << 5)
                    | p.rt;
                return Ok((word, relocs));
            }
            if let Some(off) = mem.offset() {
                let bytes = eval_const(off)?;
                let step = 1i128 << p.scale;
                if bytes >= 0 && bytes % step == 0 && bytes / step <= 0xfff {
                    let imm12 = u32::try_from(bytes / step).unwrap_or(0);
                    let word = (p.size << 30)
                        | (0b111 << 27)
                        | (p.v << 26)
                        | (0b01 << 24)
                        | (p.opc << 22)
                        | (imm12 << 10)
                        | (rn << 5)
                        | p.rt;
                    return Ok((word, Vec::new()));
                }
                // GAS automatically selects the unscaled `ldur`/`stur` form for signed 9-bit offsets.
                let imm9 = signed_imm9(bytes)?;
                let word = (p.size << 30)
                    | (0b111 << 27)
                    | (p.v << 26)
                    | (p.opc << 22)
                    | (imm9 << 12)
                    | (rn << 5)
                    | p.rt;
                return Ok((word, Vec::new()));
            }
            let word = (p.size << 30)
                | (0b111 << 27)
                | (p.v << 26)
                | (0b01 << 24)
                | (p.opc << 22)
                | (rn << 5)
                | p.rt;
            Ok((word, Vec::new()))
        }
        IndexMode::PreIndex | IndexMode::PostIndex => {
            if mem.index().is_some() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            let off = mem.offset().ok_or(Error::new(ErrorKind::InvalidMemory))?;
            let imm9 = signed_imm9(eval_const(off)?)?;
            let mode2 = if mem.mode() == IndexMode::PreIndex {
                0b11
            } else {
                0b01
            };
            let word = (p.size << 30)
                | (0b111 << 27)
                | (p.v << 26)
                | (p.opc << 22)
                | (imm9 << 12)
                | (mode2 << 10)
                | (rn << 5)
                | p.rt;
            Ok((word, Vec::new()))
        }
    }
}

fn ldst_reloc_kind(mod_name: &str, scale: u32) -> Result<RelocKind> {
    match mod_name {
        "lo12" => match scale {
            0 => Ok(RelocKind::Ldst8AbsLo12Nc),
            1 => Ok(RelocKind::Ldst16AbsLo12Nc),
            2 => Ok(RelocKind::Ldst32AbsLo12Nc),
            3 => Ok(RelocKind::Ldst64AbsLo12Nc),
            _ => Ok(RelocKind::Ldst128AbsLo12Nc),
        },
        "got_lo12" if scale == 3 => Ok(RelocKind::Ld64GotLo12Nc),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_ldst_reg_offset(
    p: &LdstParams,
    rn: u32,
    idx: Register,
    ext: Option<&Shift>,
) -> Result<u32> {
    let rm = field_gpr_zr(idx)?;
    let (option, s_bit) = match ext {
        None => {
            if !idx.is64() {
                return Err(Error::new(ErrorKind::InvalidMemory));
            }
            (0b011, 0)
        }
        Some(shift) => {
            let opt = match shift.kind() {
                ShiftKind::Lsl if idx.is64() => 0b011,
                ShiftKind::Uxtw if !idx.is64() => 0b010,
                ShiftKind::Sxtw if !idx.is64() => 0b110,
                ShiftKind::Sxtx if idx.is64() => 0b111,
                _ => return Err(Error::new(ErrorKind::InvalidShift)),
            };
            let amt = eval_const(shift.amount())?;
            let s = if !shift.has_explicit_amount() {
                0
            } else if amt == 0 {
                u32::from(shift.kind() == ShiftKind::Lsl && p.scale == 0)
            } else if amt == i128::from(p.scale) {
                1
            } else {
                return Err(Error::new(ErrorKind::InvalidShift));
            };
            (opt, s)
        }
    };
    Ok((p.size << 30)
        | (0b111 << 27)
        | (p.v << 26)
        | (p.opc << 22)
        | (1 << 21)
        | (rm << 16)
        | (option << 13)
        | (s_bit << 12)
        | (0b10 << 10)
        | (rn << 5)
        | p.rt)
}

fn encode_ldur_stur(ops: &[Operand], is_load: bool) -> Result<u32> {
    let [rt_op, mem_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rt_reg = as_plain_reg(rt_op)?;
    let p = ldst_params(if is_load { LdstOp::Ldr } else { LdstOp::Str }, rt_reg)?;
    let mem = as_mem(mem_op)?;
    if mem.mode() != IndexMode::Offset || mem.index().is_some() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let base = mem.base();
    if !base.is_int_reg() || !base.is64() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let rn = field_gpr_sp(base)?;
    let bytes = match mem.offset() {
        Some(expr) => eval_const(expr)?,
        None => 0,
    };
    let imm9 = signed_imm9(bytes)?;
    Ok((p.size << 30)
        | (0b111 << 27)
        | (p.v << 26)
        | (p.opc << 22)
        | (imm9 << 12)
        | (rn << 5)
        | p.rt)
}

fn signed_imm9(bytes: i128) -> Result<u32> {
    if !(-256..=255).contains(&bytes) {
        return Err(out_of_range());
    }
    Ok(u32::try_from(bytes & 0x1ff).unwrap_or(0))
}

fn encode_ldstp(ops: &[Operand], load: bool) -> Result<u32> {
    let [rt_op, rt2_op, mem_op] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rt_reg = as_plain_reg(rt_op)?;
    let rt2_reg = as_plain_reg(rt2_op)?;
    let (opc, v, scale, rt, rt2) = if rt_reg.is_fp_scalar() {
        if rt_reg.kind() != rt2_reg.kind() {
            return Err(Error::new(ErrorKind::SizeMismatch));
        }
        let (opc, scale) = match rt_reg.kind() {
            RegKind::FpS => (0b00, 2),
            RegKind::FpD => (0b01, 3),
            RegKind::FpQ => (0b10, 4),
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        (
            opc,
            1,
            scale,
            u32::from(rt_reg.enc()),
            u32::from(rt2_reg.enc()),
        )
    } else {
        let is64 = same_width(rt_reg, rt2_reg)?;
        let rt = field_gpr_zr(rt_reg)?;
        let rt2 = field_gpr_zr(rt2_reg)?;
        (
            if is64 { 0b10 } else { 0b00 },
            0,
            if is64 { 3 } else { 2 },
            rt,
            rt2,
        )
    };
    let mem = as_mem(mem_op)?;
    if mem.index().is_some() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let base = mem.base();
    if !base.is_int_reg() || !base.is64() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let rn = field_gpr_sp(base)?;
    let mode_bits = match mem.mode() {
        IndexMode::PostIndex => 0b001,
        IndexMode::Offset => 0b010,
        IndexMode::PreIndex => 0b011,
    };
    let imm7 = signed_pair_offset(mem.offset(), scale)?;
    let l = u32::from(load);
    Ok((opc << 30)
        | (0b101 << 27)
        | (v << 26)
        | (mode_bits << 23)
        | (l << 22)
        | (imm7 << 15)
        | (rt2 << 10)
        | (rn << 5)
        | rt)
}

fn signed_pair_offset(offset: Option<&Expr>, scale: u32) -> Result<u32> {
    let bytes = match offset {
        Some(expr) => eval_const(expr)?,
        None => 0,
    };
    let step = 1i128 << scale;
    if bytes % step != 0 {
        return Err(out_of_range());
    }
    let scaled = bytes / step;
    if !(-64..=63).contains(&scaled) {
        return Err(out_of_range());
    }
    Ok(u32::try_from(scaled & 0x7f).unwrap_or(0))
}

fn encode_adr_adrp(ops: &[Operand], is_page: bool) -> Result<(u32, Vec<RelocReq>)> {
    let [rd_op, target] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let rd_reg = as_plain_reg(rd_op)?;
    if !rd_reg.is_gpr() || !rd_reg.is64() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rd = u32::from(rd_reg.enc());
    let (expr, shift) = as_imm(target)?;
    if shift.is_some() {
        return Err(Error::new(ErrorKind::InvalidShift));
    }
    let op_bit = u32::from(is_page) << 31;
    if let Some((mod_name, inner)) = reloc_modifier(expr) {
        if is_page && mod_name == "got" {
            let relocs = make_reloc(RelocKind::AdrGotPage, inner)?;
            return Ok((op_bit | (0b10000 << 24) | rd, relocs));
        }
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let reloc_kind = if is_page {
        RelocKind::AdrPrelPgHi21
    } else {
        RelocKind::AdrPrelLo21
    };
    let (value, relocs) = resolve_branch_target(expr, reloc_kind)?;
    if is_page {
        return Ok((op_bit | (0b10000 << 24) | rd, relocs));
    }
    if !(-(1 << 20)..=(1 << 20) - 1).contains(&value) {
        return Err(out_of_range());
    }
    let field = value & 0x001f_ffff;
    let immlo = u32::try_from(field & 0x3).unwrap_or(0);
    let immhi = u32::try_from((field >> 2) & 0x0007_ffff).unwrap_or(0);
    Ok((
        op_bit | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | rd,
        relocs,
    ))
}

fn target_constant(expr: &Expr) -> Result<Option<i128>> {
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

#[cfg(test)]
mod tests {
    use super::{Mnemonic, encode, encode_with_relocs};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reloc::RelocKind;

    const FIXTURES: &str = include_str!("../../../../fixtures/gas/aarch64/insn/core.txt");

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
        assert!(count > 80);
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands).unwrap_err().kind()
    }

    #[test]
    fn mnemonic_parsing() {
        assert_eq!(Mnemonic::from_name("add"), Some(Mnemonic::Add));
        assert!(Mnemonic::from_name("frobnicate").is_none());
        assert_eq!(err("frobnicate", ""), ErrorKind::UnknownMnemonic);
        assert_ne!(format!("{:?}", Mnemonic::Add), "");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive A64 edge-case and error-path test matrix"
    )]
    fn full_a64_instruction_coverage_and_relocations() {
        // Relocation modifiers & symbolic expressions
        let r = encode_with_relocs("adrp", "x0, foo").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::AdrPrelPgHi21
        );
        let r = encode_with_relocs("adrp", "x0, :got:foo").unwrap();
        assert_eq!(r.relocations.first().unwrap().kind, RelocKind::AdrGotPage);
        let r = encode_with_relocs("add", "x0, x1, :lo12:foo").unwrap();
        assert_eq!(r.relocations.first().unwrap().kind, RelocKind::AddAbsLo12Nc);
        let r = encode_with_relocs("add", "x0, x1, :lo12:foo, lsl #0").unwrap();
        assert_eq!(r.relocations.first().unwrap().kind, RelocKind::AddAbsLo12Nc);
        let r = encode_with_relocs("add", "x0, x1, :tprel_hi12:foo, lsl #12").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::TlsleAddTprelHi12
        );
        let r = encode_with_relocs("add", "x0, x1, :tprel_hi12:foo").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::TlsleAddTprelHi12
        );
        let r = encode_with_relocs("add", "x0, x1, :tprel_lo12:foo").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::TlsleAddTprelLo12
        );
        let r = encode_with_relocs("add", "x0, x1, :tprel_lo12_nc:foo").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::TlsleAddTprelLo12Nc
        );
        let r = encode_with_relocs("ldr", "x0, [x1, :lo12:foo]").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::Ldst64AbsLo12Nc
        );
        let r = encode_with_relocs("ldr", "w0, [x1, :lo12:foo]").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::Ldst32AbsLo12Nc
        );
        let r = encode_with_relocs("ldrh", "w0, [x1, :lo12:foo]").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::Ldst16AbsLo12Nc
        );
        let r = encode_with_relocs("ldrb", "w0, [x1, :lo12:foo]").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::Ldst8AbsLo12Nc
        );
        let r = encode_with_relocs("ldr", "q0, [x1, :lo12:foo]").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::Ldst128AbsLo12Nc
        );
        let r = encode_with_relocs("ldr", "x0, [x1, :got_lo12:foo]").unwrap();
        assert_eq!(
            r.relocations.first().unwrap().kind,
            RelocKind::Ld64GotLo12Nc
        );
        let r = encode_with_relocs("b.eq", "foo").unwrap();
        assert_eq!(r.relocations.first().unwrap().kind, RelocKind::CondBr19);
        let r = encode_with_relocs("cbz", "x0, foo").unwrap();
        assert_eq!(r.relocations.first().unwrap().kind, RelocKind::CondBr19);
        let r = encode_with_relocs("tbz", "x0, #5, foo").unwrap();
        assert_eq!(r.relocations.first().unwrap().kind, RelocKind::TstBr14);
        let r = encode_with_relocs("ldr", "x0, foo").unwrap();
        assert_eq!(r.relocations.first().unwrap().kind, RelocKind::LdPrelLo19);

        // Symbolic expression add/sub/reloc
        let r = encode_with_relocs("b", "foo+8").unwrap();
        assert_eq!(r.relocations.first().unwrap().addend, 8);
        let r = encode_with_relocs("b", "8+foo").unwrap();
        assert_eq!(r.relocations.first().unwrap().addend, 8);
        let r = encode_with_relocs("bl", "foo-4").unwrap();
        assert_eq!(r.relocations.first().unwrap().addend, -4);
        let r = encode_with_relocs("b", "foo@plt").unwrap();
        assert_eq!(r.relocations.first().unwrap().symbol, "foo");
        let r = encode_with_relocs("b", "4").unwrap();
        assert_eq!(r.relocations.len(), 0);

        // Additional valid encodings for full branch coverage
        for valid in [
            ("uxtw", "x0, w1"),
            ("add", "x0, x1, #1, lsl #0"),
            ("add", "x0, x1, #-1"),
            ("add", "x0, x1, #0x1000"),
            ("add", "w0, wsp, w1, lsl #1"),
            ("adds", "x0, sp, x1, uxtx #2"),
            ("cmp", "sp, x1"),
            ("cmp", "wsp, w1"),
            ("cmp", "x0, w1, sxtw #1"),
            ("cmn", "x0, x1, asr #2"),
            ("and", "x0, x1, #0xff"),
            ("str", "q0, [x1, #16]"),
            ("b.cs", ".+4"),
            ("b.cc", ".+4"),
            ("dmb", "#15"),
            ("dmb", "oshld"),
            ("dmb", "oshst"),
            ("dmb", "osh"),
            ("dmb", "nshst"),
            ("dmb", "nsh"),
            ("dmb", "ishld"),
            ("dmb", "ld"),
            ("dmb", "st"),
            ("mrs", "x0, midr_el1"),
            ("mrs", "x0, mpidr_el1"),
            ("mrs", "x0, sctlr_el1"),
            ("mrs", "x0, vbar_el1"),
            ("mrs", "x0, elr_el1"),
            ("mrs", "x0, spsr_el1"),
            ("mrs", "x0, sp_el0"),
            ("mrs", "x0, ctr_el0"),
            ("mrs", "x0, dczid_el0"),
            ("mrs", "x0, daif"),
            ("mrs", "x0, fpsr"),
            ("mrs", "x0, tpidrro_el0"),
            ("mrs", "x0, cntfrq_el0"),
            ("stlr", "w0, [x1]"),
            ("ldxr", "x0, [x1, #0]"),
            ("fcvt", "h0, s1"),
            ("fcvt", "s0, h1"),
            ("fadd", "h0, h1, h2"),
            ("ld1", "{v0.4s, v1.4s, v2.4s}, [x0]"),
            ("ld1", "{v0.8b}, [x0], #8"),
            ("ldp", "s0, s1, [x2]"),
            ("ldur", "x0, [x1]"),
            ("ldr", "x0, [x1, x2, sxtx #3]"),
            ("ldr", "x0, [x1, x2, sxtx #0]"),
            ("b.pl", ".+4"),
            ("b.vs", ".+4"),
            ("b.vc", ".+4"),
            ("b.ls", ".+4"),
            ("b.al", ".+4"),
            ("b.nv", ".+4"),
        ] {
            assert!(encode(valid.0, valid.1).is_ok(), "{valid:?}");
        }

        // Error paths across all encoders
        let bad_cases: &[(&str, &str)] = &[
            ("nop", "x0"),
            ("svc", ""),
            ("svc", "x0"),
            ("svc", "#1, lsl #1"),
            ("svc", "#0x10000"),
            ("br", ""),
            ("br", "d0"),
            ("br", "w0"),
            ("br", "sp"),
            ("ret", "x0, x1"),
            ("ret", "w0"),
            ("ret", "sp"),
            ("ret", "#1"),
            ("b", ""),
            ("b", "foo, lsl #1"),
            ("b", "2"),
            ("b", "0x8000000"),
            ("b", "foo+bar"),
            ("b", "1-."),
            ("b.eq", ""),
            ("b.eq", "foo, lsl #1"),
            ("b.eq", "2"),
            ("b.eq", "0x200000"),
            ("cbz", "x0"),
            ("cbz", "d0, foo"),
            ("cbz", "x0, foo, lsl #1"),
            ("tbz", "x0, #1"),
            ("tbz", "x0, #1, lsl #1, foo"),
            ("tbz", "w0, #32, foo"),
            ("tbz", "x0, #64, foo"),
            ("tbz", "x0, #1, foo, lsl #1"),
            ("mov", "x0"),
            ("mov", "x0, #1, lsl #1"),
            ("mov", "d0, #1"),
            ("mov", "sp, #0x123456"),
            ("mov", "x0, #0x123456"),
            ("mov", "x0, #-0x10000000000000000"),
            ("mov", "x0, #0x10000000000000000"),
            ("mov", "w0, #-0x100000000"),
            ("mov", "w0, #0x100000000"),
            ("mov", "x0, foo"),
            ("mov", "x0, x1, lsl #1"),
            ("mov", "x0, w1"),
            ("movz", "x0"),
            ("movz", "x0, #0x10000"),
            ("movz", "x0, #1, lsr #16"),
            ("movz", "w0, #1, lsl #32"),
            ("mvn", "x0"),
            ("mvn", "x0, #1"),
            ("neg", "x0"),
            ("add", "x0, x1"),
            ("add", "x0, x1, x2, ror #1"),
            ("add", "x0, x1, x2, lsl #64"),
            ("add", "x0, x1, w2"),
            ("add", "x0, x1, d2"),
            ("add", "d0, d1, d2"),
            ("adds", "v0.16b, v1.16b, v2.16b"),
            ("add", "sp, x1, w2"),
            ("add", "sp, x1, w2, lsl #1"),
            ("add", "w0, w1, x2, uxtx #1"),
            ("add", "x0, x1, w2, uxtx #1"),
            ("add", "x0, x1, x2, uxtw #1"),
            ("add", "x0, x1, w2, uxtw #5"),
            ("add", "x0, x1, #1, lsr #12"),
            ("add", "x0, x1, #1, lsl #4"),
            ("add", "x0, x1, #0x1001, lsl #12"),
            ("add", "x0, x1, #0x1000000"),
            ("add", "x0, x1, #0x1000001"),
            ("add", "x0, xzr, #1"),
            ("add", "sp, x1, x2, lsr #1"),
            ("sub", "x0, x1, :lo12:foo"),
            ("adds", "x0, x1, :lo12:foo"),
            ("add", "x0, x1, :got:foo"),
            ("add", "x0, x1, :lo12:foo, lsl #4"),
            ("add", "x0, x1, :lo12:foo, lsr #12"),
            ("adc", "x0, x1"),
            ("cmp", "x0"),
            ("cmp", "d0, #1"),
            ("and", "x0, x1"),
            ("and", "x0, x1, #0"),
            ("and", "x0, x1, #-1"),
            ("and", "x0, x1, #1, lsl #1"),
            ("and", "w0, w1, #-0x100000000"),
            ("and", "w0, w1, #0x100000000"),
            ("and", "x0, x1, #-0x10000000000000000"),
            ("and", "x0, x1, #0x10000000000000000"),
            ("and", "x0, x1, #0x123456"),
            ("and", "x0, x1, [x2]"),
            ("and", "sp, x1, x2"),
            ("bic", "v0.16b, v1.16b, v2.16b"),
            ("ands", "v0.16b, v1.16b, v2.16b"),
            ("orn", "x0, x1, #1"),
            ("tst", "x0"),
            ("tst", "x0, #0"),
            ("tst", "x0, [x1]"),
            ("lsl", "x0, x1"),
            ("lsl", "x0, x1, #1, lsl #1"),
            ("lsl", "x0, x1, #64"),
            ("extr", "x0, x1, x2"),
            ("extr", "x0, x1, x2, #1, lsl #1"),
            ("extr", "w0, w1, w2, #32"),
            ("ubfm", "x0, x1, #1"),
            ("ubfm", "x0, x1, #1, lsl #1, #2"),
            ("ubfm", "x0, x1, #1, #2, lsl #1"),
            ("ubfm", "w0, w1, #32, #1"),
            ("ubfm", "w0, w1, #1, #32"),
            ("ubfx", "x0, x1, #1"),
            ("ubfx", "x0, x1, #1, lsl #1, #2"),
            ("ubfx", "x0, x1, #1, #2, lsl #1"),
            ("ubfx", "w0, w1, #-1, #4"),
            ("ubfx", "w0, w1, #1, #0"),
            ("ubfx", "w0, w1, #30, #4"),
            ("uxtb", "w0"),
            ("uxtb", "w0, x1"),
            ("uxtb", "x0, w1"),
            ("uxtw", "w0, w1"),
            ("mul", "x0, x1"),
            ("madd", "x0, x1, x2"),
            ("umull", "w0, w1, w2"),
            ("umull", "d0, w1, w2"),
            ("umull", "x0, s1, w2"),
            ("umull", "x0, x1, w2"),
            ("umull", "x0, w1, s2"),
            ("umull", "x0, w1, x2"),
            ("umull", "x0, x1"),
            ("udiv", "x0, x1"),
            ("clz", "x0"),
            ("rev32", "w0, w1"),
            ("csel", "x0, x1, x2"),
            ("csel", "x0, x1, x2, eq, lsl #1"),
            ("csel", "x0, x1, x2, #1"),
            ("csel", "x0, x1, x2, bogus"),
            ("cset", "x0"),
            ("cset", "x0, al"),
            ("cinc", "x0, x1"),
            ("cinc", "x0, x1, al"),
            ("ldr", "x0"),
            ("ldr", "x0, [w1]"),
            ("ldr", "x0, [d1]"),
            ("ldr", "x0, [x1, :got:foo]"),
            ("ldr", "w0, [x1, :got_lo12:foo]"),
            ("ldr", "x0, [x1, #32768]"),
            ("ldr", "x0, [x1, #-260]"),
            ("ldr", "x0, [x1, #260]!"),
            ("ldr", "x0, [x1], x2"),
            ("ldr", "x0, [x1, w2]"),
            ("ldr", "x0, [x1, x2, uxtw #3]"),
            ("ldr", "x0, [x1, w2, lsl #3]"),
            ("ldr", "x0, [x1, x2, sxtw #3]"),
            ("ldr", "x0, [x1, w2, sxtx #3]"),
            ("ldr", "x0, [x1, x2, lsl #2]"),
            ("ldr", "x0, x1"),
            ("str", "x0, foo"),
            ("ldrb", "d0, [x1]"),
            ("ldrb", "x0, [x1]"),
            ("strb", "x0, [x1]"),
            ("ldrh", "x0, [x1]"),
            ("strh", "x0, [x1]"),
            ("ldrsw", "w0, [x1]"),
            ("ldur", "x0"),
            ("ldur", "x0, [x1, #8]!"),
            ("ldur", "x0, [x1, x2]"),
            ("ldur", "x0, [w1]"),
            ("ldur", "x0, [d1]"),
            ("ldp", "x0, x1"),
            ("ldp", "s0, d1, [x2]"),
            ("ldp", "b0, b1, [x2]"),
            ("ldp", "x0, x1, [x2, x3]"),
            ("ldp", "x0, x1, [w2]"),
            ("ldp", "x0, x1, [d2]"),
            ("ldp", "x0, x1, [x2, #4]"),
            ("ldp", "x0, x1, [x2, #512]"),
            ("adr", "x0"),
            ("adr", "w0, foo"),
            ("adr", "sp, foo"),
            ("adr", "x0, foo, lsl #1"),
            ("adr", "x0, :got:foo"),
            ("adr", "x0, 0x200000"),
            ("adrp", "x0, :lo12:foo"),
            // encode_extra error paths
            ("dmb", ""),
            ("dmb", "sy, lsl #1"),
            ("dmb", "bogus"),
            ("dmb", "#16"),
            ("mrs", "x0"),
            ("mrs", "w0, nzcv"),
            ("mrs", "d0, nzcv"),
            ("mrs", "x0, nzcv, lsl #1"),
            ("mrs", "x0, #1"),
            ("mrs", "x0, s9_0_c0_c0_0"),
            ("mrs", "x0, s3_0_c0_c0_0_1"),
            ("mrs", "x0, s3_8_c0_c0_0"),
            ("mrs", "x0, s3_0_c16_c0_0"),
            ("mrs", "x0, s3_0_c0_c16_0"),
            ("mrs", "x0, s3_0_c0_c0_8"),
            ("mrs", "x0, bogus_sysreg"),
            ("msr", "nzcv"),
            ("msr", "nzcv, lsl #1, x0"),
            ("msr", "nzcv, w0"),
            ("msr", "nzcv, d0"),
            ("ldxr", "x0"),
            ("ldxr", "d0, [x1]"),
            ("ldxrb", "x0, [x1]"),
            ("ldxr", "x0, [x1, #8]"),
            ("ldxr", "x0, [x1, #8]!"),
            ("ldxr", "x0, [x1, x2]"),
            ("ldxr", "x0, [w1]"),
            ("ldxr", "x0, [d1]"),
            ("stlr", "x0"),
            ("stlr", "d0, [x1]"),
            ("stlrb", "x0, [x1]"),
            ("stxr", "w0, x1"),
            ("stxr", "x0, x1, [x2]"),
            ("stxr", "s0, x1, [x2]"),
            ("stxr", "w0, d1, [x2]"),
            ("stxrb", "w0, x1, [x2]"),
            ("cas", "x0, x1"),
            ("casb", "x0, x1, [x2]"),
            ("casz", "x0, x1, [x2]"),
            ("fadd", "s0, s1"),
            ("fadd", "v0.4s, s1, s2"),
            ("fadd", "v0.4s, v1.4s, s2"),
            ("fadd", "v0.4s, v1.2s, v2.4s"),
            ("fadd", "v0.4s, v1.4s, v2.2s"),
            ("fadd", "v0.16b, v1.16b, v2.16b"),
            ("fadd", "s0, d1, s2"),
            ("fadd", "s0, s1, d2"),
            ("fadd", "b0, b1, b2"),
            ("fmadd", "s0, s1, s2"),
            ("fmadd", "s0, d1, s2, s3"),
            ("fmadd", "s0, s1, d2, s3"),
            ("fmadd", "s0, s1, s2, d3"),
            ("fcmp", "s0"),
            ("fcmp", "s0, d1"),
            ("fcmp", "s0, #1"),
            ("fcmp", "s0, [x0]"),
            ("fmov", "s0"),
            ("fmov", "s0, d1"),
            ("fmov", "s0, x1"),
            ("fmov", "d0, s1"),
            ("fmov", "x0, s1"),
            ("fmov", "d0, w1"),
            ("fmov", "w0, d1"),
            ("fcvt", "s0"),
            ("fcvt", "s0, s1"),
            ("fcvtzs", "x0"),
            ("fcvtzs", "d0, d1"),
            ("scvtf", "d0, d1"),
            ("add", "v0.16b, v1.16b"),
            ("add", "v0.16b, s1, s2"),
            ("add", "v0.16b, v1.16b, s2"),
            ("add", "v0.16b, v1.8b, v2.16b"),
            ("add", "v0.16b, v1.16b, v2.8b"),
            ("add", "v0.1d, v1.1d, v2.1d"),
            ("and", "v0.16b, v1.16b"),
            ("and", "v0.16b, s1, s2"),
            ("and", "v0.16b, v1.16b, s2"),
            ("and", "v0.16b, v1.8b, v2.16b"),
            ("and", "v0.16b, v1.16b, v2.8b"),
            ("and", "v0.4s, v1.4s, v2.4s"),
            ("ld1", "{v0.16b}"),
            ("ld1", "x0, [x1]"),
            ("ld1", "v0.16b, [x0]"),
            ("ld1", "{v0.16b}, [w0]"),
            ("ld1", "{v0.16b}, [d0]"),
            ("ld1", "{v0.16b}, [x0, #16]"),
            ("ld1", "{v0.16b}, [x0, x1]"),
            ("ld1", "{v0.16b}, [x0], w1"),
            ("ld1", "{v0.16b}, [x0], d1"),
            ("ld1", "{v0.16b}, [x0], sp"),
            ("ld1", "{v0.16b}, [x0], #8"),
            ("ld1", "{v0.16b}, [x0, #16]!"),
            ("b.bogus", "foo"),
        ];
        for &(m, o) in bad_cases {
            assert!(encode(m, o).is_err(), "expected err for {m} {o}");
        }
    }
}
