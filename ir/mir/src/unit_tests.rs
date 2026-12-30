//! Crate-internal unit tests covering `const_eval`, `cfg`, `dump`, `inst`, `model`, `opt_analysis`,
//! and `opt_mem` edge cases.

use crate::alloc_prelude::*;
use crate::builder::{FuncBuilder, default_span};
use crate::cfg::CfgAnalysis;
use crate::const_eval::{
    EvalOutcome, eval_binary, eval_cast, eval_cmp, eval_float_cmp, eval_pure_intrinsic, eval_unary,
};
use crate::debug::{DebugLocation, DebugScope, DebugVar, SourceTypeHint};
use crate::inst::{
    BinOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, Intrinsic, Terminator, UnOp,
};
use crate::lower_hir::f64_to_f128_bits;
use crate::model::{
    BlockId, FuncAttrs, GlobalVar, InlineHint, Linkage, MirFunction, MirModule, ValueId,
    synthetic_span,
};
use crate::opt::{PassId, run_pass};
use crate::opt_analysis::{
    AliasResult, EscapeAnalysis, alias_query, apply_value_replacements, compute_use_counts,
};
use crate::parse::parse_module;
use crate::types::{FloatKind, IntBits, MirType, StructField};
use crate::value::ConstValue;
use crate::verify::verify_module;

type TestResult = Result<(), Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: &str) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(std::io::Error::other(msg).into())
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises every scalar and vector const_eval path"
)]
fn const_eval_complete_surface() -> TestResult {
    let mut m = MirModule::new();
    let i1_ty = m.ty_i1()?;
    let i32_ty = m.ty_i32()?;
    let i64_ty = m.ty_i64()?;
    let i128_ty = m.ty_int(IntBits::I128)?;
    let f32_ty = m.ty_float(FloatKind::F32)?;
    let f64_ty = m.ty_float(FloatKind::F64)?;
    let f128_ty = m.ty_float(FloatKind::F128)?;
    let ptr_ty = m.ty_ptr()?;
    let vec_int = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 2,
    })?;
    let vec_bool = m.intern_type(MirType::Vector {
        elem: i1_ty,
        lanes: 2,
    })?;
    let vec_flt = m.intern_type(MirType::Vector {
        elem: f32_ty,
        lanes: 2,
    })?;

    // Binary: ints (including udiv/urem/sdiv/srem by zero, mismatched widths, float op on int)
    let c0 = ConstValue::int(IntBits::I32, 0);
    let c5 = ConstValue::int(IntBits::I32, 5);
    let c2 = ConstValue::int(IntBits::I32, 2);
    let c64 = ConstValue::int(IntBits::I64, 1);
    ensure(
        matches!(eval_binary(&m, BinOp::UDiv, &c5, &c0), EvalOutcome::Trap(_)),
        "udiv0",
    )?;
    ensure(
        matches!(
            eval_binary(&m, BinOp::UDiv, &c5, &c2),
            EvalOutcome::Value(_)
        ),
        "udiv",
    )?;
    ensure(
        matches!(eval_binary(&m, BinOp::URem, &c5, &c0), EvalOutcome::Trap(_)),
        "urem0",
    )?;
    ensure(
        matches!(
            eval_binary(&m, BinOp::URem, &c5, &c2),
            EvalOutcome::Value(_)
        ),
        "urem",
    )?;
    ensure(
        matches!(eval_binary(&m, BinOp::SRem, &c5, &c0), EvalOutcome::Trap(_)),
        "srem0",
    )?;
    ensure(
        eval_binary(&m, BinOp::FAdd, &c5, &c2) == EvalOutcome::NonConstant,
        "fadd int",
    )?;
    ensure(
        eval_binary(&m, BinOp::Add, &c5, &c64) == EvalOutcome::NonConstant,
        "width mismatch",
    )?;
    ensure(
        eval_binary(&m, BinOp::Add, &ConstValue::NullPtr, &c0) == EvalOutcome::NonConstant,
        "ptr bin",
    )?;

    // Binary: f32, f64, f128 (all 5 ops + invalid int op)
    let f32_a = ConstValue::f32(5.0);
    let f32_b = ConstValue::f32(2.0);
    let f64_a = ConstValue::f64(5.0);
    let f64_b = ConstValue::f64(2.0);
    let f128_a = ConstValue::Float128(f64_to_f128_bits(5.0));
    let f128_b = ConstValue::Float128(f64_to_f128_bits(2.0));
    for op in [
        BinOp::FAdd,
        BinOp::FSub,
        BinOp::FMul,
        BinOp::FDiv,
        BinOp::FRem,
    ] {
        ensure(
            matches!(eval_binary(&m, op, &f32_a, &f32_b), EvalOutcome::Value(_)),
            "f32 bin",
        )?;
        ensure(
            matches!(eval_binary(&m, op, &f64_a, &f64_b), EvalOutcome::Value(_)),
            "f64 bin",
        )?;
        ensure(
            matches!(
                eval_binary(&m, op, &f128_a, &f128_b),
                EvalOutcome::Value(ConstValue::Float128(_))
            ),
            "f128 bin exact binary128 fold",
        )?;
    }
    ensure(
        eval_binary(&m, BinOp::Add, &f32_a, &f32_b) == EvalOutcome::NonConstant,
        "add f32",
    )?;
    ensure(
        eval_binary(&m, BinOp::Add, &f64_a, &f64_b) == EvalOutcome::NonConstant,
        "add f64",
    )?;
    ensure(
        eval_binary(&m, BinOp::Add, &f128_a, &f128_b) == EvalOutcome::NonConstant,
        "add f128",
    )?;

    // Binary: vector trap propagation & mismatch
    let v_ok = ConstValue::Aggregate {
        ty: vec_int,
        elements: vec![c5.clone(), c2.clone()],
    };
    let v_zero = ConstValue::Aggregate {
        ty: vec_int,
        elements: vec![c2.clone(), c0.clone()],
    };
    let v_short = ConstValue::Aggregate {
        ty: vec_int,
        elements: vec![c2.clone()],
    };
    let v_other = ConstValue::Aggregate {
        ty: vec_flt,
        elements: vec![f32_a.clone(), f32_b.clone()],
    };
    ensure(
        matches!(
            eval_binary(&m, BinOp::UDiv, &v_ok, &v_zero),
            EvalOutcome::Trap(_)
        ),
        "vec trap",
    )?;
    ensure(
        eval_binary(&m, BinOp::Add, &v_ok, &v_short) == EvalOutcome::NonConstant,
        "vec len",
    )?;
    ensure(
        eval_binary(&m, BinOp::Add, &v_ok, &v_other) == EvalOutcome::NonConstant,
        "vec ty",
    )?;

    // Unary: FNeg on int/f32/f64/f128, non-FNeg on float, vector error propagation, NullPtr
    ensure(
        eval_unary(&m, UnOp::FNeg, &c5) == EvalOutcome::NonConstant,
        "fneg int",
    )?;
    ensure(
        matches!(eval_unary(&m, UnOp::FNeg, &f32_a), EvalOutcome::Value(_)),
        "fneg f32",
    )?;
    ensure(
        matches!(eval_unary(&m, UnOp::FNeg, &f64_a), EvalOutcome::Value(_)),
        "fneg f64",
    )?;
    ensure(
        matches!(eval_unary(&m, UnOp::FNeg, &f128_a), EvalOutcome::Value(_)),
        "fneg f128",
    )?;
    ensure(
        eval_unary(&m, UnOp::Neg, &f32_a) == EvalOutcome::NonConstant,
        "neg f32",
    )?;
    ensure(
        eval_unary(&m, UnOp::Neg, &f64_a) == EvalOutcome::NonConstant,
        "neg f64",
    )?;
    ensure(
        eval_unary(&m, UnOp::Neg, &f128_a) == EvalOutcome::NonConstant,
        "neg f128",
    )?;
    ensure(
        eval_unary(&m, UnOp::FNeg, &v_ok) == EvalOutcome::NonConstant,
        "vec unary err",
    )?;
    ensure(
        eval_unary(&m, UnOp::Neg, &ConstValue::NullPtr) == EvalOutcome::NonConstant,
        "ptr unary",
    )?;

    // Cmp: all int ops, f32/f64/f128 with ordered + NaN, NullPtr, vector mismatch/err
    for op in [
        CmpOp::Eq,
        CmpOp::Ne,
        CmpOp::SLt,
        CmpOp::SLe,
        CmpOp::SGt,
        CmpOp::SGe,
        CmpOp::ULt,
        CmpOp::ULe,
        CmpOp::UGt,
        CmpOp::UGe,
    ] {
        ensure(
            matches!(eval_cmp(&m, op, &c5, &c2, i1_ty), EvalOutcome::Value(_)),
            "int cmp",
        )?;
    }
    ensure(
        eval_cmp(&m, CmpOp::FOEq, &c5, &c2, i1_ty) == EvalOutcome::NonConstant,
        "int float cmp",
    )?;
    ensure(
        eval_cmp(&m, CmpOp::Eq, &c5, &c64, i1_ty) == EvalOutcome::NonConstant,
        "int width cmp",
    )?;
    ensure(
        matches!(
            eval_cmp(&m, CmpOp::FOEq, &f128_a, &f128_b, i1_ty),
            EvalOutcome::Value(_)
        ),
        "f128 cmp",
    )?;
    for op in [
        CmpOp::Eq,
        CmpOp::ULe,
        CmpOp::UGe,
        CmpOp::Ne,
        CmpOp::ULt,
        CmpOp::UGt,
    ] {
        ensure(
            matches!(
                eval_cmp(&m, op, &ConstValue::NullPtr, &ConstValue::NullPtr, i1_ty),
                EvalOutcome::Value(_)
            ),
            "null cmp",
        )?;
    }
    ensure(
        eval_cmp(
            &m,
            CmpOp::SLt,
            &ConstValue::NullPtr,
            &ConstValue::NullPtr,
            i1_ty,
        ) == EvalOutcome::NonConstant,
        "null slt",
    )?;
    ensure(
        eval_cmp(&m, CmpOp::FOEq, &v_ok, &v_ok, vec_bool) == EvalOutcome::NonConstant,
        "vec cmp err",
    )?;
    ensure(
        eval_cmp(&m, CmpOp::Eq, &v_ok, &v_short, vec_bool) == EvalOutcome::NonConstant,
        "vec cmp len",
    )?;
    ensure(
        eval_cmp(&m, CmpOp::Eq, &ConstValue::NullPtr, &c0, i1_ty) == EvalOutcome::NonConstant,
        "mixed cmp",
    )?;

    for op in [
        CmpOp::FOEq,
        CmpOp::FONe,
        CmpOp::FOLt,
        CmpOp::FOLe,
        CmpOp::FOGt,
        CmpOp::FOGe,
        CmpOp::FUEq,
        CmpOp::FUNe,
        CmpOp::FULt,
        CmpOp::FULe,
        CmpOp::FUGt,
        CmpOp::FUGe,
        CmpOp::FOrd,
        CmpOp::FUno,
        CmpOp::Eq,
    ] {
        for (a, b) in [
            (1.0, 2.0),
            (2.0, 2.0),
            (3.0, 2.0),
            (f64::NAN, 1.0),
            (1.0, f64::NAN),
        ] {
            ensure(
                eval_float_cmp(op, a, b).is_some() == (op != CmpOp::Eq),
                "float cmp",
            )?;
        }
    }

    // Cast: every CastOp and BitCast variant + vector error + NonConstant
    let cast_pairs: &[(CastOp, ConstValue, crate::MirTypeId)] = &[
        (CastOp::FpTrunc, f128_a.clone(), f64_ty),
        (CastOp::FpTrunc, f128_a.clone(), f32_ty),
        (CastOp::FpExt, f32_a.clone(), f64_ty),
        (CastOp::FpExt, f32_a.clone(), f128_ty),
        (CastOp::FpExt, f64_a.clone(), f128_ty),
        (CastOp::SiToFp, c5.clone(), f32_ty),
        (CastOp::SiToFp, c5.clone(), f64_ty),
        (CastOp::SiToFp, c5.clone(), f128_ty),
        (CastOp::UiToFp, c5.clone(), f32_ty),
        (CastOp::UiToFp, c5.clone(), f64_ty),
        (CastOp::UiToFp, c5.clone(), f128_ty),
        (CastOp::FpToSi, f32_a.clone(), i32_ty),
        (CastOp::FpToSi, f64_a.clone(), i32_ty),
        (CastOp::FpToSi, f128_a.clone(), i32_ty),
        (CastOp::FpToUi, f32_a.clone(), i32_ty),
        (CastOp::FpToUi, f64_a.clone(), i32_ty),
        (CastOp::FpToUi, f128_a.clone(), i32_ty),
        (CastOp::PtrToInt, ConstValue::NullPtr, i64_ty),
        (CastOp::IntToPtr, ConstValue::int(IntBits::I64, 0), ptr_ty),
        (CastOp::BitCast, c5.clone(), f32_ty),
        (CastOp::BitCast, c64, f64_ty),
        (CastOp::BitCast, ConstValue::int(IntBits::I128, 1), f128_ty),
        (CastOp::BitCast, f32_a.clone(), i32_ty),
        (CastOp::BitCast, f64_a.clone(), i64_ty),
        (CastOp::BitCast, f128_a.clone(), i128_ty),
        (CastOp::BitCast, c5.clone(), i32_ty),
    ];
    for (op, val, to) in cast_pairs {
        ensure(
            matches!(eval_cast(&m, *op, val, *to), EvalOutcome::Value(_)),
            "cast ok",
        )?;
    }
    ensure(
        eval_cast(&m, CastOp::BitCast, &f32_a, i64_ty) == EvalOutcome::NonConstant,
        "bad bitcast 32",
    )?;
    ensure(
        eval_cast(&m, CastOp::BitCast, &f64_a, i32_ty) == EvalOutcome::NonConstant,
        "bad bitcast 64",
    )?;
    ensure(
        eval_cast(&m, CastOp::BitCast, &f128_a, i64_ty) == EvalOutcome::NonConstant,
        "bad bitcast 128",
    )?;
    ensure(
        eval_cast(&m, CastOp::BitCast, &c5, i64_ty) == EvalOutcome::NonConstant,
        "bad bitcast int",
    )?;
    ensure(
        eval_cast(&m, CastOp::Trunc, &f32_a, i32_ty) == EvalOutcome::NonConstant,
        "bad trunc",
    )?;
    ensure(
        eval_cast(&m, CastOp::FpTrunc, &v_ok, vec_flt) == EvalOutcome::NonConstant,
        "bad vec cast",
    )?;

    // Pure intrinsics: clz(0), ctz(0), rotl/rotr(0), i128 overflow, f32 math, sqrt/trunc edge cases, NonConstant
    ensure(
        matches!(
            eval_pure_intrinsic(&m, Intrinsic::Clz, core::slice::from_ref(&c0), Some(i32_ty)),
            EvalOutcome::Value(_)
        ),
        "clz0",
    )?;
    ensure(
        matches!(
            eval_pure_intrinsic(&m, Intrinsic::Ctz, core::slice::from_ref(&c0), Some(i32_ty)),
            EvalOutcome::Value(_)
        ),
        "ctz0",
    )?;
    ensure(
        matches!(
            eval_pure_intrinsic(&m, Intrinsic::Rotl, &[c5.clone(), c0], Some(i32_ty)),
            EvalOutcome::Value(_)
        ),
        "rotl0",
    )?;
    let max128 = ConstValue::int(IntBits::I128, u128::MAX);
    let one128 = ConstValue::int(IntBits::I128, 1);
    for ovf in [
        Intrinsic::UAddOverflow,
        Intrinsic::UMulOverflow,
        Intrinsic::SAddOverflow,
        Intrinsic::SSubOverflow,
        Intrinsic::SMulOverflow,
        Intrinsic::USubOverflow,
    ] {
        ensure(
            matches!(
                eval_pure_intrinsic(&m, ovf, &[max128.clone(), one128.clone()], Some(i32_ty)),
                EvalOutcome::Value(_)
            ),
            "i128 ovf",
        )?;
        ensure(
            eval_pure_intrinsic(&m, ovf, core::slice::from_ref(&c5), None)
                == EvalOutcome::NonConstant,
            "ovf bad",
        )?;
    }
    for bad_intr in [
        Intrinsic::Clz,
        Intrinsic::Ctz,
        Intrinsic::Popcnt,
        Intrinsic::Bswap,
        Intrinsic::BitReverse,
        Intrinsic::Rotl,
        Intrinsic::FAbs,
        Intrinsic::FMin,
        Intrinsic::Fma,
        Intrinsic::VaStart,
    ] {
        ensure(
            eval_pure_intrinsic(&m, bad_intr, &[], None) == EvalOutcome::NonConstant,
            "intr bad",
        )?;
    }
    // f32 math intrinsics + f64 edge cases (NaN, neg, 0, inf, huge >= 2^52, -0.0, floor/ceil/round exact & neg)
    for fi in [
        Intrinsic::FAbs,
        Intrinsic::FSqrt,
        Intrinsic::FFloor,
        Intrinsic::FCeil,
        Intrinsic::FTrunc,
        Intrinsic::FRound,
    ] {
        drop(eval_pure_intrinsic(
            &m,
            fi,
            &[ConstValue::f32(-2.25)],
            Some(f32_ty),
        ));
        for val in [-2.25, 2.0, -0.2, f64::INFINITY, 1e20, 0.0, f64::NAN] {
            drop(eval_pure_intrinsic(
                &m,
                fi,
                &[ConstValue::f64(val)],
                Some(f64_ty),
            ));
        }
    }
    drop(eval_pure_intrinsic(
        &m,
        Intrinsic::FMin,
        &[f32_a.clone(), f32_b.clone()],
        Some(f32_ty),
    ));
    drop(eval_pure_intrinsic(
        &m,
        Intrinsic::FMax,
        &[f32_a.clone(), f32_b.clone()],
        Some(f32_ty),
    ));
    // Exhaustive binary128 direct conversion rounding & edge cases (UiToFp, FpTrunc->f32, FpToSi, FpToUi)
    for uv in [
        (1_u128 << 114) | 1,     // rem < half
        (1_u128 << 114) | 3,     // rem > half
        (1_u128 << 114) | 2,     // rem == half && even
        (1_u128 << 114) | 4 | 2, // rem == half && odd
        u128::MAX,               // carry out q == (1 << 113)
    ] {
        ensure(
            matches!(
                eval_cast(
                    &m,
                    CastOp::UiToFp,
                    &ConstValue::int(IntBits::I128, uv),
                    f128_ty,
                ),
                EvalOutcome::Value(ConstValue::Float128(_))
            ),
            "u128_to_f128 rounding",
        )?;
    }
    let f128_neg_one: u128 = (1_u128 << 127) | (0x3fff_u128 << 112);
    let f128_pos_inf: u128 = 0x7fff_u128 << 112;
    let f128_neg_inf: u128 = (1_u128 << 127) | f128_pos_inf;
    let f128_qnan: u128 = (0x7fff_u128 << 112) | (1_u128 << 111);
    let f128_half: u128 = 0x3ffe_u128 << 112;
    let f128_norm_below: u128 = (0x3fff_u128 << 112) | 1;
    let f128_norm_above: u128 = (0x3fff_u128 << 112) | (1_u128 << 88) | 1;
    let f128_norm_tie_even: u128 = (0x3fff_u128 << 112) | (1_u128 << 88);
    let f128_norm_tie_odd: u128 = (0x3fff_u128 << 112) | (1_u128 << 89) | (1_u128 << 88);
    let f128_norm_carry: u128 = (0x3fff_u128 << 112) | ((1_u128 << 112) - 1);
    let f128_norm_ovf: u128 = ((16383_u128 + 127) << 112) | ((1_u128 << 112) - 1);
    let f128_sub_exp: u128 = (16383_u128 - 127) << 112; // shift = 90, half = 1<<89
    let f128_sub_below: u128 = f128_sub_exp | 1;
    let f128_sub_above: u128 = f128_sub_exp | (1_u128 << 89) | 1;
    let f128_sub_tie_even: u128 = f128_sub_exp | (1_u128 << 89);
    let f128_sub_tie_odd: u128 = f128_sub_exp | (1_u128 << 90) | (1_u128 << 89);
    for bits in [
        f128_neg_one,
        f128_pos_inf,
        f128_neg_inf,
        f128_qnan,
        f128_norm_below,
        f128_norm_above,
        f128_norm_tie_even,
        f128_norm_tie_odd,
        f128_norm_carry,
        f128_norm_ovf,
        f128_sub_below,
        f128_sub_above,
        f128_sub_tie_even,
        f128_sub_tie_odd,
    ] {
        ensure(
            matches!(
                eval_cast(&m, CastOp::FpTrunc, &ConstValue::Float128(bits), f32_ty),
                EvalOutcome::Value(ConstValue::Float32(_))
            ),
            "f128_to_f32 rounding",
        )?;
    }
    for bits in [
        f128_pos_inf,
        f128_neg_inf,
        f128_qnan,
        f128_neg_one,
        f128_half,
    ] {
        ensure(
            matches!(
                eval_cast(&m, CastOp::FpToSi, &ConstValue::Float128(bits), i64_ty),
                EvalOutcome::Value(ConstValue::Int { .. })
            ),
            "f128_to_signed edge",
        )?;
        ensure(
            matches!(
                eval_cast(&m, CastOp::FpToUi, &ConstValue::Float128(bits), i64_ty),
                EvalOutcome::Value(ConstValue::Int { .. })
            ),
            "f128_to_unsigned edge",
        )?;
    }
    drop(eval_pure_intrinsic(
        &m,
        Intrinsic::Fma,
        &[f32_a, f32_b, ConstValue::f32(1.0)],
        Some(f32_ty),
    ));
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers remaining model, inst, cfg, dump, opt_analysis, and opt_mem edges"
)]
fn tier_a_complete_surface() -> TestResult {
    // 1. model.rs + inst.rs + cfg.rs edges
    let mut m = MirModule::new();
    let i32_ty = m.ty_i32()?;
    let i1_ty = m.ty_i1()?;
    let void_ty = m.ty_void()?;
    let sig = m.intern_type(MirType::Func {
        params: vec![i1_ty, i32_ty],
        ret: void_ty,
        variadic: false,
    })?;
    let fname = m.intern("cfg_edges")?;
    let fid = m.add_func(MirFunction::new(
        fname,
        sig,
        Linkage::External,
        default_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    let entry = b.current_block();
    let params = b.entry_params();
    let cond = *params.first().ok_or("cond")?;
    let iv = *params.get(1).ok_or("iv")?;
    let b_hdr = b.create_block(Some("hdr"))?;
    let b_body = b.create_block(Some("body"))?;
    let b_unterm = b.create_block(Some("unterm"))?;
    let b_dead = b.create_block(Some("dead"))?;
    b.jump(b_hdr, Vec::new())?;
    b.switch_to(b_hdr);
    // Two identical edges to b_body + back-edge + unterminated exit to cover duplicate frontier/latch/None terminator.
    b.branch(cond, BlockTarget::new(b_body), BlockTarget::new(b_unterm))?;
    b.switch_to(b_body);
    b.branch(cond, BlockTarget::new(b_hdr), BlockTarget::new(b_hdr))?;
    let _ = b_dead;
    let cfg = CfgAnalysis::compute(m.func(fid));
    ensure(!cfg.strictly_dominates(entry, entry), "not strict self")?;
    drop(cfg.dominance_frontiers());
    drop(cfg.natural_loops(m.func(fid)));
    drop(compute_use_counts(m.func(fid)));
    m.func_mut(fid).replace_all_uses(iv, cond); // hits block with terminator: None
    let _ = apply_value_replacements(&mut m, fid, &[(iv, iv)]);

    // inst.rs remaining: Select for_each_use_mut + Direct ReturnCall/Invoke for_each_use_mut
    let mut sel = InstKind::Select {
        cond,
        then_val: iv,
        else_val: iv,
    };
    sel.for_each_use_mut(|v| *v = cond);
    let mut rc = Terminator::ReturnCall {
        callee: Callee::Direct(fid),
        args: vec![iv],
    };
    rc.for_each_use_mut(|v| *v = cond);
    let mut inv = Terminator::Invoke {
        callee: Callee::Direct(fid),
        args: vec![iv],
        normal: BlockTarget::new(b_unterm),
        unwind: BlockTarget::new(b_unterm),
    };
    inv.for_each_use_mut(|v| *v = cond);

    // 2. dump.rs remaining edges
    let mut dm = MirModule::new();
    let di32 = dm.ty_i32()?;
    let dptr = dm.ty_ptr()?;
    let df128 = dm.ty_float(FloatKind::F128)?;
    let dvoid = dm.ty_void()?;
    let g_uninit_sym = dm.intern("G_UNINIT")?;
    let g_uninit = dm.add_global(GlobalVar {
        name: g_uninit_sym,
        ty: di32,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: None,
        init: None,
        span: synthetic_span(),
    })?;
    let g_bytes_sym = dm.intern("G_BYTES")?;
    let di8 = dm.ty_int(IntBits::I8)?;
    let bytes_ty = dm.intern_type(MirType::Array { elem: di8, len: 6 })?;
    let _ = dm.add_global(GlobalVar {
        name: g_bytes_sym,
        ty: bytes_ty,
        linkage: Linkage::Internal,
        is_const: true,
        thread_local: false,
        align: None,
        init: Some(ConstValue::Bytes(b"\\\"\n\r\t\x01".to_vec())),
        span: synthetic_span(),
    })?;
    let g_off0_sym = dm.intern("G_OFF0")?;
    let _ = dm.add_global(GlobalVar {
        name: g_off0_sym,
        ty: dptr,
        linkage: Linkage::External,
        is_const: true,
        thread_local: false,
        align: None,
        init: Some(ConstValue::GlobalAddr {
            global: g_uninit,
            offset: 0,
        }),
        span: synthetic_span(),
    })?;
    // Variadic 0-param declaration + non-func sig declaration + fn with InsertValue, tail call, f128, FuncAddr, InlineHint::Hint, unterminated block, empty dbg bindings
    let va0_sig = dm.intern_type(MirType::Func {
        params: Vec::new(),
        ret: dvoid,
        variadic: true,
    })?;
    let va0_name = dm.intern("va0")?;
    let va0_fid = dm.add_func(MirFunction::new(
        va0_name,
        va0_sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let va2_sig = dm.intern_type(MirType::Func {
        params: vec![di32, di32],
        ret: dvoid,
        variadic: true,
    })?;
    let bad_name = dm.intern("bad_sig_fn")?;
    let _ = dm.add_func(MirFunction::new(
        bad_name,
        di32,
        Linkage::External,
        synthetic_span(),
    ))?;
    let main_sig = dm.intern_type(MirType::Func {
        params: vec![di32],
        ret: dvoid,
        variadic: false,
    })?;
    let main_name = dm.intern("dump_all")?;
    let mut mf = MirFunction::new(main_name, main_sig, Linkage::External, synthetic_span());
    mf.attrs = FuncAttrs {
        inline: InlineHint::Hint,
        noreturn: false,
        nounwind: false,
    };
    let mfid = dm.add_func(mf)?;
    let pair_ty = dm.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: di32,
            bit_width: None,
        }],
        packed: false,
    })?;
    let mut db = FuncBuilder::new(&mut dm, mfid)?;
    let p0 = *db.entry_params().first().ok_or("p0")?;
    let agg0 = db.const_val(ConstValue::Zero(pair_ty))?;
    let _ = db.emit_val(
        InstKind::InsertValue {
            agg: agg0,
            val: p0,
            index: 0,
        },
        pair_ty,
    )?;
    let _ = db.const_val(ConstValue::Float128(0))?;
    let _ = db.const_val(ConstValue::FuncAddr(va0_fid))?;
    let _ = db.call(Callee::Direct(va0_fid), Vec::new(), true)?;
    let _ = db.create_block(None)?; // unterminated block in dump
    drop(db.module_mut().type_to_string(va2_sig));
    drop(db.module_mut().type_to_string(va0_sig));
    drop(db.module_mut().type_to_string(df128));
    // Missing entry param branch in dump header
    let broken_entry = dm.func(mfid).entry.ok_or("entry")?;
    dm.func_mut(mfid).block_mut(broken_entry).params.clear();
    let v_sym = dm.intern("x")?;
    let dv = dm.debug_mut().add_var(DebugVar {
        name: v_sym,
        func: mfid,
        scope: None,
        span: synthetic_span(),
        type_hint: None,
    })?;
    // Bind a nonexistent ValueId so `!num.has_val(val)` branch is exercised, plus 0-param variadic func hint.
    dm.debug_mut()
        .bind(dv, DebugLocation::Value(ValueId::from_raw(999)));
    dm.debug_mut().set_global_hint(
        g_uninit,
        SourceTypeHint::Func {
            params: Vec::new(),
            ret: Box::new(SourceTypeHint::Void),
            variadic: true,
        },
    );
    let _ = dm.debug_mut().add_scope(DebugScope {
        parent: None,
        span: synthetic_span(),
    })?;
    let dumped = dm.dump();
    ensure(
        dumped.contains("insert_value") && dumped.contains("tail call"),
        "dump content",
    )?;

    // 3. opt_analysis.rs & opt_mem.rs remaining edges
    let edge_mir = r#"
        declare external @ext_decl() -> void
        func external @mem_edges(%v0: ptr, %v1: i32) -> i32 {
          slot %s0: i32
          slot %s1: i32
          slot %s2: struct "S" { "a": i32, "b": i32 }
          slot %s3: struct "S" { "a": i32, "b": i32 }
          slot %s4: struct "S" { "a": i32, "b": i32 }
          slot %s5: struct "S" { "a": i32, "b": i32 }
          slot %s6: struct "S" { "a": i32, "b": i32 }
          slot %s7: i32
        bb0(%v0: ptr, %v1: i32):
          %v2 = stack_addr %s0
          store i32 %v1, %v2, volatile
          %v3 = load i32, %v2, volatile
          %v4 = stack_addr %s1
          %v1_8 = trunc %v1 to i8
          store i8 %v1_8, %v4
          %v5 = stack_addr %s2
          %v6 = field_addr %v5, struct "S" { "a": i32, "b": i32 }, 0
          store i32 %v1, %v6, volatile
          %v7 = load i32, %v6, volatile
          %v8 = stack_addr %s3
          %v9 = field_addr %v8, struct "S" { "a": i32, "b": i32 }, 0
          store ptr %v9, %v0
          %v10 = stack_addr %s4
          %v11 = field_addr %v10, struct "S" { "a": i32, "b": i32 }, 0
          %v12 = field_addr %v11, struct "S" { "a": i32, "b": i32 }, 0
          %v13 = stack_addr %s5
          %v14 = field_addr %v13, struct "S" { "a": i32, "b": i32 }, 0
          %v15 = ptrtoint %v14 to i64
          %v16 = stack_addr %s6
          %v17 = field_addr %v16, struct "S" { "a": i32, "b": i32 }, 0
          %v18 = stack_addr %s7
          store i32 %v1, %v18
          %v19 = const i1 1
          br %v19, bb1, bb2
        bb1:
          store i32 %v3, %v18
          jump bb3
        bb2:
          store i32 %v7, %v18
          jump bb3
        bb3:
          %v20 = load i32, %v18
          ret %v20
        bb4:
          jump bb3
        }
    "#;
    // Note: s1 stores i8 of %v1 (mismatch type for slot), just parse directly without verify for EscapeAnalysis edge test,
    // and also test a valid module with DSE volatile + mismatched types + unreachable block jumping to phi block.
    let mut em = parse_module(edge_mir)?;
    let efid = em.find_func("mem_edges").ok_or("mem_edges")?;
    drop(EscapeAnalysis::compute(em.func(efid), &em));
    // Test alias_query(a, a) MustAlias, trace_pointer_base BlockParam & non-ptr Inst
    let p_arg = *em
        .func(efid)
        .block(BlockId::from_raw(0))
        .params
        .first()
        .ok_or("p_arg")?;
    let i_arg = *em
        .func(efid)
        .block(BlockId::from_raw(0))
        .params
        .get(1)
        .ok_or("i_arg")?;
    ensure(
        alias_query(em.func(efid), p_arg, p_arg) == AliasResult::MustAlias,
        "must alias",
    )?;
    ensure(
        alias_query(em.func(efid), p_arg, i_arg) == AliasResult::MayAlias,
        "may alias",
    )?;
    let inst_ptrtoint = em
        .func(efid)
        .block(BlockId::from_raw(0))
        .insts
        .iter()
        .find_map(|&iid| {
            matches!(em.func(efid).inst(iid).kind, InstKind::Cast { .. })
                .then(|| em.func(efid).inst(iid).result)
                .flatten()
        })
        .ok_or("cast")?;
    ensure(
        alias_query(em.func(efid), inst_ptrtoint, p_arg) == AliasResult::MayAlias,
        "cast may alias",
    )?;
    // Run sroa, mem2reg, dse over module containing both declaration and body (including unreachable bb4 -> bb3!)
    let _ = run_pass(&mut em, PassId::Sroa)?;
    let _ = run_pass(&mut em, PassId::Mem2Reg)?;
    let _ = run_pass(&mut em, PassId::Dse)?;

    // Also test returning StackAddr and FieldAddr directly in a terminator (escape via terminator)
    // and DSE overwritten non-volatile store of different type + SROA unsafe whole-slot load/store.
    let escape_term_mir = r#"
        func external @ret_slot() -> ptr {
          slot %s0: i32
          slot %s1: struct "S" { "a": i32 }
        bb0:
          %v0 = stack_addr %s0
          %v1 = stack_addr %s1
          %v2 = field_addr %v1, struct "S" { "a": i32 }, 0
          %v3 = const i1 1
          br %v3, bb1(%v0), bb2(%v2)
        bb1(%v4: ptr):
          ret %v4
        bb2(%v5: ptr):
          ret %v5
        }
        func external @dse_mixed(%v0: ptr, %v1: i32, %v2: i64) -> i32 {
        bb0(%v0: ptr, %v1: i32, %v2: i64):
          store i32 %v1, %v0
          store i64 %v2, %v0
          store i32 %v1, %v0, volatile
          %v3 = load i32, %v0, volatile
          ret %v3
        }
        func external @sroa_unsafe(%v0: struct "S" { "a": i32 }) -> i32 {
          slot %s0: struct "S" { "a": i32 }
        bb0(%v0: struct "S" { "a": i32 }):
          %v1 = stack_addr %s0
          store struct "S" { "a": i32 } %v0, %v1
          %v2 = field_addr %v1, struct "S" { "a": i32 }, 0
          %v3 = load i32, %v2
          ret %v3
        }
    "#;
    let mut etm = parse_module(escape_term_mir)?;
    verify_module(&etm)?;
    let _ = run_pass(&mut etm, PassId::Sroa)?;
    let _ = run_pass(&mut etm, PassId::Mem2Reg)?;
    let _ = run_pass(&mut etm, PassId::Dse)?;
    verify_module(&etm)?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises remaining const_eval, opt_cfg, and opt_scalar paths"
)]
fn sprint2_const_eval_and_opt_passes() -> TestResult {
    // 1. Final 4 branches of const_eval.rs
    let m_ovf = MirModule::new();
    let i96 = IntBits::new(96).ok_or("i96")?;
    let m96 = ConstValue::int(i96, i96.mask());
    let dummy_ty = crate::MirTypeId::from_raw(0);
    ensure(
        matches!(
            eval_pure_intrinsic(
                &m_ovf,
                Intrinsic::UMulOverflow,
                &[m96.clone(), m96],
                Some(dummy_ty)
            ),
            EvalOutcome::Value(_)
        ),
        "i96 umul ovf",
    )?;
    let i128_max = ConstValue::int(IntBits::I128, i128::MAX.cast_unsigned());
    let i128_min = ConstValue::int(IntBits::I128, i128::MIN.cast_unsigned());
    let i128_one = ConstValue::int(IntBits::I128, 1);
    let i128_two = ConstValue::int(IntBits::I128, 2);
    ensure(
        matches!(
            eval_pure_intrinsic(
                &m_ovf,
                Intrinsic::SAddOverflow,
                &[i128_max.clone(), i128_one.clone()],
                Some(dummy_ty)
            ),
            EvalOutcome::Value(_)
        ),
        "sadd i128",
    )?;
    ensure(
        matches!(
            eval_pure_intrinsic(
                &m_ovf,
                Intrinsic::SSubOverflow,
                &[i128_min, i128_one],
                Some(dummy_ty)
            ),
            EvalOutcome::Value(_)
        ),
        "ssub i128",
    )?;
    ensure(
        matches!(
            eval_pure_intrinsic(
                &m_ovf,
                Intrinsic::SMulOverflow,
                &[i128_max, i128_two],
                Some(dummy_ty)
            ),
            EvalOutcome::Value(_)
        ),
        "smul i128",
    )?;

    // 2. dump.rs anonymous union + cfg/opt_mem entry loop + opt_analysis bitfield struct
    let mut m_misc = parse_module(
        "
        func external @anon_u(%v0: union { i32, i64 }) -> i32 {
          slot %s0: struct { i32 : 3, i32 : 5 }
        bb0(%v0: union { i32, i64 }):
          %v1 = stack_addr %s0
          %v2 = field_addr %v1, struct { i32 : 3, i32 : 5 }, 0
          %v3 = const i32 0
          ret %v3
        }
        func external @entry_loop(%v0: i1) -> i32 {
          slot %s0: i32
        bb0(%v0: i1):
          %v1 = stack_addr %s0
          %v2 = const i32 1
          store i32 %v2, %v1
          br %v0, bb0(%v0), bb1
        bb1:
          %v3 = load i32, %v1
          ret %v3
        }
    ",
    )?;
    drop(m_misc.dump());
    let _ = run_pass(&mut m_misc, PassId::Sroa)?;
    let _ = run_pass(&mut m_misc, PassId::Mem2Reg)?;
    verify_module(&m_misc)?;

    // 3. opt_cfg.rs: simplify_cfg (decl, const br false/true, same-target br, const switch hit/default,
    //    empty switch, trampoline chain, invoke targets, self-loop, unused param pruning)
    let mut cfg_m = parse_module(
        "
        declare external @decl_only() -> void
        func external @cfg_suite(%v0: i1, %v1: i32) -> i32 {
        bb0(%v0: i1, %v1: i32):
          %v2 = const i1 0
          br %v2, bb1, bb2
        bb1:
          br %v0, bb3, bb3
        bb2:
          %v3 = const i32 2
          switch %v3, default bb4, [1 => bb3, 2 => bb5]
        bb3:
          %v4 = const i32 9
          switch %v4, default bb6, [1 => bb4]
        bb4:
          switch %v1, default bb6, []
        bb5:
          jump bb7
        bb7:
          jump bb8
        bb8:
          br %v0, bb9(%v1, %v3), bb10(%v1, %v3)
        bb9(%v5: i32, %v6: i32):
          jump bb11(%v5, %v6)
        bb10(%v7: i32, %v8: i32):
          jump bb11(%v7, %v8)
        bb11(%v9: i32, %v10: i32):
          invoke @decl_only() -> bb12 unwind bb13
        bb12:
          ret %v9
        bb13(%v11: ptr, %v12: i32):
          ret %v12
        bb6:
          jump bb6
        }
    ",
    )?;
    verify_module(&cfg_m)?;
    let _ = run_pass(&mut cfg_m, PassId::SimplifyCfg)?;
    let _ = run_pass(&mut cfg_m, PassId::SimplifyCfg)?;
    verify_module(&cfg_m)?;

    // 4. opt_cfg.rs: licm (decl, multi-pred header, cond preheader), tco (decl, escaped slot, bad ret),
    //    loop_unroll (decl, commuted step `1 + iv`, SLe/ULt/ULe/Ne, non-unrollable shapes)
    let mut loop_m = parse_module(
        "
        declare external @ext() -> i64
        func external @tco_no_esc(%v0: ptr) -> i32 {
          slot %s0: i32
        bb0(%v0: ptr):
          %v1 = stack_addr %s0
          store ptr %v1, %v0
          %v2 = call @tco_ret_mismatch()
          ret %v2
        }
        func external @tco_ret_mismatch() -> i32 {
        bb0:
          %v0 = call @ext()
          %v1 = const i32 5
          ret %v1
        }
        func external @tco_indirect(%v0: ptr) -> i64 {
        bb0(%v0: ptr):
          %v1 = call_indirect %v0 : fn() -> i64()
          ret %v1
        }
        func external @licm_skip(%v0: i1) -> i32 {
        bb0(%v0: i1):
          br %v0, bb1, bb2
        bb1:
          jump bb3
        bb2:
          jump bb3
        bb3:
          br %v0, bb3, bb4
        bb4:
          %v1 = const i32 0
          ret %v1
        }
        func external @licm_cond_pre(%v0: i1) -> i32 {
        bb0(%v0: i1):
          br %v0, bb1, bb2
        bb1:
          br %v0, bb1, bb2
        bb2:
          %v1 = const i32 0
          ret %v1
        }
        func external @unroll_sle() -> i32 {
        bb0:
          %v0 = const i32 0
          jump bb1(%v0, %v0)
        bb1(%v1: i32, %v2: i32):
          %v3 = const i32 2
          %v4 = cmp.sle i32 %v1, %v3
          br %v4, bb2, bb3(%v2)
        bb2:
          %v5 = const i32 1
          %v6 = add i32 %v5, %v1
          %v7 = add i32 %v2, %v1
          jump bb1(%v6, %v7)
        bb3(%v8: i32):
          ret %v8
        }
        func external @unroll_ult() -> i32 {
        bb0:
          %v0 = const i32 0
          jump bb1(%v0)
        bb1(%v1: i32):
          %v2 = const i32 2
          %v3 = cmp.ult i32 %v1, %v2
          br %v3, bb2, bb3
        bb2:
          %v4 = const i32 1
          %v5 = add i32 %v1, %v4
          jump bb1(%v5)
        bb3:
          ret %v1
        }
        func external @unroll_ule() -> i32 {
        bb0:
          %v0 = const i32 0
          jump bb1(%v0)
        bb1(%v1: i32):
          %v2 = const i32 1
          %v3 = cmp.ule i32 %v1, %v2
          br %v3, bb2, bb3
        bb2:
          %v4 = const i32 1
          %v5 = add i32 %v1, %v4
          jump bb1(%v5)
        bb3:
          ret %v1
        }
        func external @unroll_ne() -> i32 {
        bb0:
          %v0 = const i32 0
          jump bb1(%v0)
        bb1(%v1: i32):
          %v2 = const i32 2
          %v3 = cmp.ne i32 %v1, %v2
          br %v3, bb2, bb3
        bb2:
          %v4 = const i32 1
          %v5 = add i32 %v1, %v4
          jump bb1(%v5)
        bb3:
          ret %v1
        }
        func external @unroll_skip_too_many() -> i32 {
        bb0:
          %v0 = const i32 0
          jump bb1(%v0)
        bb1(%v1: i32):
          %v2 = const i32 20
          %v3 = cmp.slt i32 %v1, %v2
          br %v3, bb2, bb3
        bb2:
          %v4 = const i32 1
          %v5 = add i32 %v1, %v4
          jump bb1(%v5)
        bb3:
          ret %v1
        }
        func external @unroll_skip_step0() -> i32 {
        bb0:
          %v0 = const i32 0
          jump bb1(%v0)
        bb1(%v1: i32):
          %v2 = const i32 2
          %v3 = cmp.slt i32 %v1, %v2
          br %v3, bb2, bb3
        bb2:
          %v4 = const i32 0
          %v5 = add i32 %v1, %v4
          jump bb1(%v5)
        bb3:
          ret %v1
        }
    ",
    )?;
    verify_module(&loop_m)?;
    let _ = run_pass(&mut loop_m, PassId::Licm)?;
    let _ = run_pass(&mut loop_m, PassId::Tco)?;
    let _ = run_pass(&mut loop_m, PassId::LoopUnroll)?;
    verify_module(&loop_m)?;

    // 5. opt_scalar.rs: inst_combine identities, sccp (copy/select/switch/invoke/undef/no-layout),
    //    gvn, dce, inline (never/hint/variadic/recursive/alloca/invoke/void/multi-block+slot)
    let mut sc_m = parse_module(
        "
        declare external @decl_sc() -> void
        func internal @never_fn(%v0: i32) -> i32 !attrs(inline=never) {
        bb0(%v0: i32):
          ret %v0
        }
        func internal @hint_void(%v0: i32) -> void !attrs(inline=hint) {
          slot %s0: i32
        bb0(%v0: i32):
          %v1 = stack_addr %s0
          store i32 %v0, %v1
          %v2 = const i1 1
          br %v2, bb1(%v0), bb2(%v0)
        bb1(%v3: i32):
          ret
        bb2(%v4: i32):
          ret
        }
        func internal @va_fn(%v0: i32, ...) -> i32 {
        bb0(%v0: i32):
          ret %v0
        }
        func internal @rec_fn(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = call @rec_fn(%v0)
          ret %v1
        }
        func internal @vla_fn(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = stack_save
          stack_restore %v1
          ret %v0
        }
        func internal @inv_fn() -> void {
        bb0:
          invoke @decl_sc() -> bb1 unwind bb2
        bb1:
          ret
        bb2(%v0: ptr, %v1: i32):
          resume %v0, %v1
        }
        func external @identities(%v0: i32, %v1: i1) -> i32 {
        bb0(%v0: i32, %v1: i1):
          %c0 = const i32 0
          %c1 = const i32 1
          %c4 = const i32 4
          %cm = const i32 4294967295
          %a1 = add i32 %c0, %v0
          %a2 = sub i32 %a1, %c0
          %a3 = mul i32 %c1, %a2
          %a4 = mul i32 %a3, %c1
          %a5 = mul i32 %c4, %a4
          %a6 = mul i32 %a5, %c0
          %a7 = and i32 %v0, %c0
          %a8 = and i32 %v0, %cm
          %a9 = and i32 %cm, %a8
          %a10 = or i32 %v0, %c0
          %a11 = or i32 %c0, %a10
          %a12 = or i32 %a11, %cm
          %a13 = xor i32 %v0, %c0
          %a14 = xor i32 %c0, %a13
          %a15 = xor i32 %a14, %a14
          %a16 = shl i32 %v0, %c0
          %a17 = sdiv i32 %a16, %c1
          %a18 = neg i32 %a17
          %a19 = neg i32 %a18
          %k1 = cmp.eq i32 %v0, %v0
          %k2 = cmp.ne i32 %v0, %v0
          %s1 = select i32 %v1, %a19, %a19
          %s2 = select i32 %k1, %s1, %a15
          %s3 = select i32 %k2, %a12, %s2
          %s4 = select i32 %v1, %c1, %c1
          %cp = copy %s3
          %sz = sizeof i32 as i32
          %al = alignof i32 as i32
          %ud = const undef i32
          %u1 = add i32 %cp, %ud
          %u2 = add i32 %u1, %sz
          %u3 = add i32 %u2, %al
          %u4 = add i32 %u3, %s4
          %u5 = add i32 %u4, %a6
          %u6 = add i32 %u5, %a7
          %u7 = call @never_fn(%u6)
          call @hint_void(%u7)
          %u8 = call @va_fn(%u7)
          %u9 = call @rec_fn(%u8)
          %u10 = call @vla_fn(%u9)
          call @inv_fn()
          switch %u10, default bb1, [1 => bb1, 2 => bb2]
        bb1:
          invoke @decl_sc() -> bb3 unwind bb4
        bb2:
          %q = cmp.eq i32 %c1, %v0
          %q2 = cmp.eq i32 %v0, %c1
          %qz = zext %q to i32
          %qz2 = zext %q2 to i32
          %qsum = add i32 %qz, %qz2
          ret %qsum
        bb3:
          ret %u10
        bb4(%e: ptr, %sel: i32):
          ret %sel
        }
    ",
    )?;
    verify_module(&sc_m)?;
    for p in [
        PassId::Sccp,
        PassId::InstCombine,
        PassId::Gvn,
        PassId::Inline,
        PassId::Dce,
    ] {
        let _ = run_pass(&mut sc_m, p)?;
        verify_module(&sc_m)?;
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises remaining interp_mem and interp paths and error traps"
)]
fn sprint2_interp_complete_surface() -> TestResult {
    use crate::interp::{
        InterpConfig, MirInterpreter, NoopExternHandler, interpret, interpret_with_handler,
    };
    use crate::interp_mem::{AllocId, InterpMemory, InterpValue, PointerVal};
    use crate::layout::DataLayout;

    // 1. Direct InterpMemory edge tests
    let mut mem = InterpMemory::new(DataLayout::lp64(), true);
    ensure(mem.trap_on_uninit_read(), "strict flag")?;
    ensure(
        InterpValue::i32(5).as_int() == Some((IntBits::I32, 5)),
        "as_int some",
    )?;
    ensure(InterpValue::Void.as_int().is_none(), "as_int none")?;
    ensure(
        InterpValue::Void.as_signed_int().is_none(),
        "as_signed_int none",
    )?;
    ensure(
        InterpValue::Float128(42).to_const_value() == Some(ConstValue::Float128(42)),
        "f128 const",
    )?;
    let a = mem.alloc(16, 8, true, false)?;
    let b_alloc = mem.alloc(16, 8, true, true)?;
    let p = PointerVal::from_alloc(a, 0);
    let pb = PointerVal::from_alloc(b_alloc, 0);
    let b_addr = mem.ptr_to_addr(pb);
    ensure(mem.addr_to_ptr(0) == PointerVal::null(), "addr 0")?;
    ensure(
        mem.addr_to_ptr(b_addr + 4).alloc.is_none(),
        "unexposed addr must not forge provenance",
    )?;
    mem.expose_ptr(pb);
    ensure(
        mem.addr_to_ptr(b_addr + 4) == PointerVal::from_alloc(b_alloc, 4),
        "addr live after expose",
    )?;
    ensure(
        mem.addr_to_ptr(0x9999_9999) == PointerVal::raw_addr(0x9999_9999),
        "addr unmapped",
    )?;
    mem.free(b_alloc);
    mem.free(AllocId(999));
    ensure(mem.addr_to_ptr(b_addr).alloc.is_none(), "addr freed")?;
    ensure(
        mem.ptr_to_addr(PointerVal::raw_addr(0x100)) == 0x100,
        "raw ptr_to_addr",
    )?;
    ensure(
        mem.func_to_addr(crate::FuncId::from_raw(999)) > 0,
        "fallback func addr",
    )?;
    ensure(!mem.is_range_initialized(p, 4)?, "uninit initially")?;
    ensure(mem.read_raw(p, 0)?.0.is_empty(), "zero read")?;
    mem.write_raw(p, &[], &[])?;
    mem.copy_bytes(p, p, 0, false)?;
    mem.memset(p, 0, 0)?;
    mem.memset(p, 7, 16)?;
    ensure(
        mem.copy_bytes(PointerVal::from_alloc(a, 2), p, 4, false)
            .is_err(),
        "overlap memcpy",
    )?;
    mem.copy_bytes(PointerVal::from_alloc(a, 8), p, 4, false)?;
    mem.copy_bytes(p, PointerVal::from_alloc(a, 8), 4, false)?;
    ensure(
        mem.copy_bytes(PointerVal::raw_addr(0x100), p, 4, false)
            .is_err(),
        "raw dst memcpy",
    )?;
    ensure(
        mem.read_raw(PointerVal::raw_addr(0x1234), 4).is_err(),
        "dangling addr",
    )?;
    ensure(
        mem.read_raw(PointerVal::from_alloc(AllocId(99), 0), 4)
            .is_err(),
        "bad alloc id",
    )?;
    ensure(
        mem.read_raw(PointerVal::from_alloc(a, -1), 4).is_err(),
        "neg offset",
    )?;
    ensure(
        mem.read_raw(PointerVal::from_alloc(a, 16), usize::MAX)
            .is_err(),
        "offset ovf",
    )?;
    ensure(
        mem.global_alloc(crate::GlobalId::from_raw(99)).is_err(),
        "bad global",
    )?;
    ensure(
        mem.resolve_func_ptr(&InterpValue::i32(1)).is_err(),
        "non-fnptr",
    )?;
    ensure(
        mem.resolve_func_ptr(&InterpValue::Ptr(PointerVal::raw_addr(0x1234)))
            .is_err(),
        "bad fnptr addr",
    )?;

    // 2. Interpreter rich feature + error cases
    let mir = r#"
        global external @g_uninit: i32
        global external @g_arr_i32: [i32; 4] = zero [i32; 4]
        global external @g_bytes: [i8; 4] = bytes "abcd"
        declare external @ext_f(i32) -> i32
        declare external @ext_void() -> void
        func external @ret_i32(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = copy %v0
          ret %v1
        }
        func external @void_f() -> void {
        bb0:
          ret
        }
        func external @alloca_ret() -> i32 {
        bb0:
          %c = const i32 2
          %p = alloca i32, %c
          %c9 = const i32 9
          store i32 %c9, %p
          %v = load i32, %p
          ret %v
        }
        func external @throw_deep() -> void {
        bb0:
          %n = const null
          %s = const i32 42
          throw %n, %s
        }
        func external @mid_call() -> void {
        bb0:
          call @throw_deep()
          ret
        }
        func external @catch_deep() -> i32 {
        bb0:
          invoke @mid_call() -> bb_ok unwind bb_unw
        bb_ok:
          %z = const i32 0
          ret %z
        bb_unw(%e: ptr, %sel: i32):
          ret %sel
        }
        func external @invoke_ext_ret() -> i32 {
        bb0:
          %c = const i32 5
          invoke @ext_f(%c) -> bb_ok unwind bb_unw
        bb_ok(%rv: i32):
          invoke @ext_void() -> bb_ok2 unwind bb_unw
        bb_ok2:
          call @ext_void()
          ret %rv
        bb_unw(%e: ptr, %sel: i32):
          ret %sel
        }
        func external @invoke_deep_rec(%n: i32) -> i32 {
        bb0(%n: i32):
          %c0 = const i32 0
          %c1 = const i32 1
          %gt = cmp.sgt i32 %n, %c0
          br %gt, bb1, bb2
        bb1:
          %m = sub i32 %n, %c1
          invoke @invoke_deep_rec(%m) -> bb_ok unwind bb_unw
        bb_ok(%r: i32):
          ret %r
        bb_unw(%e: ptr, %sel: i32):
          ret %sel
        bb2:
          ret %c0
        }
        func external @types_and_casts() -> i32 {
          slot %s0: i16
          slot %s1: i128
          slot %s2: f128
          slot %s3: [i32; 2]
          slot %s4: struct { i32 : 3, i32 : 5 }
          slot %s5: union { i32, f32 }
          slot %s6: vec<4 x i8>
          slot %s7: ptr
          slot %s8: i32
          slot %s9: struct { i32, i32 }
        bb0:
          %p0 = stack_addr %s0
          %c16 = const i16 12
          store i16 %c16, %p0
          %l16 = load i16, %p0
          %p1 = stack_addr %s1
          %c128 = const i128 7
          store i128 %c128, %p1
          %l128 = load i128, %p1
          %p2 = stack_addr %s2
          %cf128 = const f128 0x00000000000000000000000000000000
          store f128 %cf128, %p2
          %lf128 = load f128, %p2
          %p3 = stack_addr %s3
          %z3 = const zero [i32; 2]
          store [i32; 2] %z3, %p3
          %l3 = load [i32; 2], %p3
          %p4 = stack_addr %s4
          %z4 = const zero struct { i32 : 3, i32 : 5 }
          store struct { i32 : 3, i32 : 5 } %z4, %p4
          %l4 = load struct { i32 : 3, i32 : 5 }, %p4
          %p5 = stack_addr %s5
          %zu = const agg union { i32, f32 } { i32 33 }
          store union { i32, f32 } %zu, %p5
          %lu = load union { i32, f32 }, %p5
          %eu = extract_value %lu, 0
          %lu2 = insert_value %lu, %eu, 0
          %p9 = stack_addr %s9
          %z9 = const zero struct { i32, i32 }
          %i9 = insert_value %z9, %eu, 1
          %e9 = extract_value %i9, 1
          %faddr = const func_addr @ret_i32
          %faddr2 = func_addr @ret_i32
          %fint = ptrtoint %faddr to i64
          %p7 = stack_addr %s7
          store ptr %faddr, %p7
          %lfptr = load ptr, %p7
          %feq = cmp.eq ptr %faddr, %lfptr
          %peq = cmp.eq ptr %p0, %p1
          %cxp = atomic_cmpxchg seq_cst seq_cst ptr %p7, %p0, %p1
          %cxf = atomic_cmpxchg seq_cst seq_cst ptr %p7, %faddr, %faddr2
          %xchgp = atomic_rmw xchg seq_cst ptr %p7, %p0
          %cxp2 = atomic_cmpxchg seq_cst seq_cst ptr %p7, %p0, %p1
          %gp = const global_addr @g_uninit
          %p8 = stack_addr %s8
          %c5 = const i32 5
          %c10 = const i32 10
          store i32 %c5, %p8
          %rm1 = atomic_rmw smax seq_cst i32 %p8, %c10
          %rm2 = atomic_rmw smax seq_cst i32 %p8, %c5
          %rm3 = atomic_rmw smin seq_cst i32 %p8, %c5
          %rm4 = atomic_rmw smin seq_cst i32 %p8, %c10
          %p6 = stack_addr %s6
          %v4i8 = const agg vec<4 x i8> { i8 1, i8 0, i8 0, i8 0 }
          %vi32 = bitcast %v4i8 to i32
          %vc = const agg vec<2 x i1> { i1 1, i1 0 }
          %vt = const agg vec<2 x i32> { i32 10, i32 20 }
          %ve = const agg vec<2 x i32> { i32 30, i32 40 }
          %vsel = select vec<2 x i32> %vc, %vt, %ve
          %f32v = const f32 0x3f800000
          %f32i = bitcast %f32v to i32
          %c0b = const i1 0
          %c1b = const i1 1
          %sel0 = select i32 %c0b, %c10, %c5
          %sel1 = select i32 %c1b, %c10, %c5
          %ud = const undef i32
          store i32 %ud, %p5
          %uadd = add i32 %ud, %eu
          %c_ar = call @alloca_ret()
          call @void_f()
          invoke @void_f() -> bb1 unwind bb2
        bb1:
          %sum1 = add i32 %uadd, %vi32
          %zfeq = zext %feq to i32
          %sum2 = add i32 %sum1, %zfeq
          ret %sum2
        bb2(%ex: ptr, %sl: i32):
          ret %sl
        }
        func external @va_float_and_errors(%v0: i32, ...) -> f64 {
          slot %s0: ptr
        bb0(%v0: i32):
          %p = stack_addr %s0
          intrinsic @mir.va_start(%p)
          %x = intrinsic @mir.va_arg<f64>(%p) -> f64
          intrinsic @mir.va_end(%p)
          ret %x
        }
        func external @va_errors(%v0: i32, ...) -> i32 {
          slot %s0: ptr
        bb0(%v0: i32):
          %p = stack_addr %s0
          intrinsic @mir.va_start(%p)
          intrinsic @mir.va_end(%p)
          %x = intrinsic @mir.va_arg<i32>(%p) -> i32
          ret %x
        }
        func external @va_past_end(%v0: i32, ...) -> i32 {
          slot %s0: ptr
        bb0(%v0: i32):
          %p = stack_addr %s0
          intrinsic @mir.va_start(%p)
          %x = intrinsic @mir.va_arg<i32>(%p) -> i32
          ret %x
        }
        func external @va_bad_handle_arg() -> i32 {
          slot %s0: i64
        bb0:
          %p = stack_addr %s0
          %bad = const i64 999
          store i64 %bad, %p
          %x = intrinsic @mir.va_arg<i32>(%p) -> i32
          ret %x
        }
        func external @va_bad_handle_copy() -> void {
          slot %s0: i64
          slot %s1: i64
        bb0:
          %p0 = stack_addr %s0
          %p1 = stack_addr %s1
          %bad = const i64 999
          store i64 %bad, %p0
          intrinsic @mir.va_copy(%p1, %p0)
          ret
        }
        func external @va_bad_handle_end() -> void {
          slot %s0: i64
        bb0:
          %p0 = stack_addr %s0
          %bad = const i64 999
          store i64 %bad, %p0
          intrinsic @mir.va_end(%p0)
          ret
        }
        func external @bad_alloca() -> ptr {
        bb0:
          %c = const i32 4294967295
          %p = alloca i32, %c
          ret %p
        }
        func external @bad_alloca_ovf() -> ptr {
        bb0:
          %c = const i64 9223372036854775807
          %p = alloca i32, %c
          ret %p
        }
        func external @bad_elem_ovf() -> ptr {
          slot %s0: i32
        bb0:
          %p = stack_addr %s0
          %c = const i64 9223372036854775807
          %q = elem_addr %p, i32, %c
          ret %q
        }
        func external @bad_restore_alloc() -> void {
          slot %s0: i32
        bb0:
          %p = stack_addr %s0
          stack_restore %p
          ret
        }
        func external @bad_restore_neg() -> void {
        bb0:
          %c = const i64 18446744073709551615
          %p = inttoptr %c to ptr
          stack_restore %p
          ret
        }
        func external @bad_restore_oob() -> void {
        bb0:
          %c = const i64 99
          %p = inttoptr %c to ptr
          stack_restore %p
          ret
        }
        func external @bad_vec_extract() -> i32 {
        bb0:
          %c = const i32 1
          %v = vec_splat %c, 2
          %idx = const i32 9
          %r = vec_extract %v, %idx
          ret %r
        }
        func external @bad_vec_extract_ovf() -> i32 {
        bb0:
          %c = const i32 1
          %v = vec_splat %c, 2
          %idx = const i128 340282366920938463463374607431768211455
          %r = vec_extract %v, %idx
          ret %r
        }
        func external @bad_vec_extract_undef() -> i32 {
        bb0:
          %v = const undef vec<2 x i32>
          %idx = const i32 0
          %r = vec_extract %v, %idx
          ret %r
        }
        func external @bad_vec_insert() -> vec<2 x i32> {
        bb0:
          %c = const i32 1
          %v = vec_splat %c, 2
          %idx = const i32 9
          %r = vec_insert %v, %c, %idx
          ret %r
        }
        func external @bad_vec_insert_ovf() -> vec<2 x i32> {
        bb0:
          %c = const i32 1
          %v = vec_splat %c, 2
          %idx = const i128 340282366920938463463374607431768211455
          %r = vec_insert %v, %c, %idx
          ret %r
        }
        func external @bad_vec_insert_undef() -> vec<2 x i32> {
        bb0:
          %c = const i32 1
          %v = const undef vec<2 x i32>
          %idx = const i32 0
          %r = vec_insert %v, %c, %idx
          ret %r
        }
        func external @bad_vec_shuffle_undef() -> vec<2 x i32> {
        bb0:
          %v = const undef vec<2 x i32>
          %r = vec_shuffle %v, %v, [0, 1]
          ret %r
        }
        func external @bad_memcpy_ovf() -> void {
          slot %s0: i32
        bb0:
          %p = stack_addr %s0
          %len = const i128 340282366920938463463374607431768211455
          intrinsic @mir.memcpy(%p, %p, %len)
          ret
        }
        func external @bad_memset_ovf() -> void {
          slot %s0: i32
        bb0:
          %p = stack_addr %s0
          %z = const i8 0
          %len = const i128 340282366920938463463374607431768211455
          intrinsic @mir.memset(%p, %z, %len)
          ret
        }
        func external @bad_extract_undef() -> i32 {
        bb0:
          %u = const undef struct { i32, i32 }
          %r = extract_value %u, 0
          ret %r
        }
        func external @bad_insert_undef() -> struct { i32, i32 } {
        bb0:
          %u = const undef struct { i32, i32 }
          %c = const i32 1
          %r = insert_value %u, %c, 0
          ret %r
        }
        func external @bad_ptrtoint_undef() -> i64 {
        bb0:
          %u = const undef ptr
          %r = ptrtoint %u to i64
          ret %r
        }
        func external @bad_inttoptr_undef() -> ptr {
        bb0:
          %u = const undef i64
          %r = inttoptr %u to ptr
          ret %r
        }
        func external @bad_read_ptr_undef() -> i32 {
        bb0:
          %u = const undef ptr
          %r = load i32, %u
          ret %r
        }
        func external @bad_cmp_undef_ptr() -> i1 {
        bb0:
          %u = const undef ptr
          %n = const null
          %r = cmp.eq ptr %u, %n
          ret %r
        }
        func external @bad_cmp_ptr_undef() -> i1 {
        bb0:
          %u = const undef ptr
          %n = const null
          %r = cmp.eq ptr %n, %u
          ret %r
        }
        func external @bad_fmin_f128() -> f128 {
        bb0:
          %a = const f128 0x00000000000000000000000000000000
          %r = intrinsic @mir.fmin(%a, %a) -> f128
          ret %r
        }
        func external @bad_intrinsic_undef() -> i32 {
        bb0:
          %u = const undef i32
          %r = intrinsic @mir.popcnt(%u) -> i32
          ret %r
        }
        func external @bad_bitcast_undef() -> i32 {
        bb0:
          %u = const undef f32
          %r = bitcast %u to i32
          ret %r
        }
        func external @bad_fptosi_nan() -> i32 {
        bb0:
          %nan = const f32 0x7fc00000
          %r = fptosi %nan to i32
          ret %r
        }
        func external @undef_strict() -> i32 {
        bb0:
          %u = const undef i32
          %c = const i32 1
          %r = add i32 %u, %c
          ret %r
        }
        func external @undef_int_nonstrict() -> i32 {
        bb0:
          %u = const undef i1
          %c0 = const i32 0
          br %u, bb1, bb2
        bb1:
          ret %c0
        bb2:
          ret %c0
        }
        func external @undef_int_strict() -> i32 {
        bb0:
          %u = const undef i1
          %c0 = const i32 0
          br %u, bb1, bb2
        bb1:
          ret %c0
        bb2:
          ret %c0
        }
        func external @bad_sdiv_zero() -> i32 {
        bb0:
          %a = const i32 1
          %b = const i32 0
          %r = sdiv i32 %a, %b
          ret %r
        }
    "#;
    let m = parse_module(mir)?;
    verify_module(&m)?;

    // Extra InterpMemory tests requiring a module
    let mut mem_mod = InterpMemory::new(DataLayout::lp64(), true);
    mem_mod.init_module(&m)?;
    let void_ty = m
        .types()
        .find_map(|(id, t)| (*t == MirType::Void).then_some(id))
        .ok_or("void")?;
    let i32_ty_m = m
        .types()
        .find_map(|(id, t)| (*t == MirType::Int(IntBits::I32)).then_some(id))
        .ok_or("i32")?;
    let f32_ty_m = m
        .types()
        .find_map(|(id, t)| (*t == MirType::Float(FloatKind::F32)).then_some(id))
        .ok_or("f32")?;
    let f64_ty_m = m
        .types()
        .find_map(|(id, t)| (*t == MirType::Float(FloatKind::F64)).then_some(id))
        .ok_or("f64")?;
    let f128_ty_m = m
        .types()
        .find_map(|(id, t)| (*t == MirType::Float(FloatKind::F128)).then_some(id))
        .ok_or("f128")?;
    let vec_ty_m = m
        .types()
        .find_map(|(id, t)| matches!(t, MirType::Vector { .. }).then_some(id))
        .ok_or("vec")?;
    let union_ty_m = m
        .types()
        .find_map(|(id, t)| matches!(t, MirType::Union { .. }).then_some(id))
        .ok_or("union")?;
    ensure(
        InterpValue::zero_for_type(&m, DataLayout::lp64(), void_ty)? == InterpValue::Void,
        "zero void",
    )?;
    ensure(
        InterpValue::zero_for_type(&m, DataLayout::lp64(), f32_ty_m)? == InterpValue::Float32(0),
        "zero f32",
    )?;
    ensure(
        InterpValue::zero_for_type(&m, DataLayout::lp64(), f64_ty_m)? == InterpValue::Float64(0),
        "zero f64",
    )?;
    ensure(
        InterpValue::zero_for_type(&m, DataLayout::lp64(), f128_ty_m)? == InterpValue::Float128(0),
        "zero f128",
    )?;
    ensure(
        matches!(
            InterpValue::zero_for_type(&m, DataLayout::lp64(), vec_ty_m)?,
            InterpValue::Aggregate { .. }
        ),
        "zero vec",
    )?;
    ensure(
        matches!(
            InterpValue::zero_for_type(&m, DataLayout::lp64(), union_ty_m)?,
            InterpValue::Raw { .. }
        ),
        "zero union",
    )?;
    ensure(
        InterpValue::from_const_value(&m, &mem_mod, &ConstValue::Bytes(vec![1, 2, 3, 4, 5, 6, 7]))
            .is_err(),
        "Bytes constant whose [i8; N] type is absent from module must error",
    )?;
    let ret_fid = m.find_func("ret_i32").ok_or("ret_i32")?;
    let ret_addr = mem_mod.func_to_addr(ret_fid);
    #[expect(clippy::cast_possible_wrap, reason = "test virtual address")]
    let raw_fn_ptr = InterpValue::Ptr(PointerVal::raw_addr(ret_addr as i64));
    ensure(
        mem_mod.resolve_func_ptr(&raw_fn_ptr).is_err(),
        "raw ptr without function provenance must not resolve as fnptr",
    )?;
    ensure(
        mem_mod.addr_to_exposed_func(ret_addr).is_none(),
        "unexposed function address must not recover provenance",
    )?;
    mem_mod.expose_func(ret_fid);
    ensure(
        mem_mod.addr_to_exposed_func(ret_addr) == Some(ret_fid),
        "exposed function address recovers FuncId",
    )?;
    ensure(
        mem_mod.resolve_func_ptr(&InterpValue::FuncPtr(ret_fid))? == ret_fid,
        "resolve FuncPtr",
    )?;
    let sa = mem_mod.alloc(16, 8, true, false)?;
    let sp = PointerVal::from_alloc(sa, 0);
    ensure(
        mem_mod.resolve_func_ptr(&InterpValue::Ptr(sp)).is_err(),
        "alloc ptr not fnptr",
    )?;
    ensure(
        mem_mod.load_value(&m, sp, void_ty)? == InterpValue::Void,
        "load void",
    )?;
    mem_mod.store_value(&m, sp, &InterpValue::Void)?;
    ensure(
        mem_mod.load_value(&m, sp, i32_ty_m).is_err(),
        "strict uninit load",
    )?;
    mem_mod.store_value(&m, sp, &InterpValue::i32(42))?;
    ensure(
        mem_mod.load_value(&m, sp, i32_ty_m)? == InterpValue::i32(42),
        "strict init load",
    )?;
    mem_mod.store_value(
        &m,
        sp,
        &InterpValue::Aggregate {
            ty: union_ty_m,
            elements: Vec::new(),
        },
    )?;
    ensure(
        mem_mod
            .store_value(
                &m,
                sp,
                &InterpValue::Aggregate {
                    ty: i32_ty_m,
                    elements: Vec::new(),
                },
            )
            .is_err(),
        "bad agg store",
    )?;

    // Custom handler for direct extern call + invoke extern
    {
        struct SimpleExt;
        impl crate::interp::ExternCallHandler for SimpleExt {
            fn call(
                &mut self,
                _module: &MirModule,
                name: &str,
                args: &[InterpValue],
                _memory: &mut InterpMemory,
            ) -> crate::Result<InterpValue> {
                match name {
                    "ext_f" => Ok(args.first().cloned().unwrap_or(InterpValue::i32(0))),
                    _ => Ok(InterpValue::Void),
                }
            }
        }
        let ext_res = interpret_with_handler(
            &m,
            "ext_f",
            &[InterpValue::i32(77)],
            InterpConfig::default(),
            SimpleExt,
        )?;
        ensure(ext_res.value.as_signed_int() == Some(77), "direct extern")?;
        let inv_ext_res = interpret_with_handler(
            &m,
            "invoke_ext_ret",
            &[],
            InterpConfig::default(),
            SimpleExt,
        )?;
        ensure(
            inv_ext_res.value.as_signed_int() == Some(5),
            "invoke extern",
        )?;
    }

    let mut interp = MirInterpreter::new(&m, InterpConfig::default())?;
    ensure(
        core::ptr::eq(interp.memory(), interp.memory_mut()),
        "interp memory",
    )?;
    let r = interp.call_by_name("types_and_casts", &[])?;
    ensure(
        r.value.as_signed_int() == Some(35),
        "types_and_casts expected 35",
    )?;
    ensure(
        interp
            .call_by_name("ret_i32", &[InterpValue::i32(7)])?
            .value
            .as_signed_int()
            == Some(7),
        "ret_i32",
    )?;
    ensure(
        interp
            .call_by_name("catch_deep", &[])?
            .value
            .as_signed_int()
            == Some(42),
        "catch_deep",
    )?;
    ensure(
        interp
            .call_by_name(
                "va_float_and_errors",
                &[InterpValue::i32(1), InterpValue::Float64(2.5_f64.to_bits())],
            )?
            .value
            == InterpValue::Float64(2.5_f64.to_bits()),
        "va float",
    )?;
    ensure(
        interp
            .call_by_name("undef_int_nonstrict", &[])?
            .value
            .as_signed_int()
            == Some(0),
        "undef int nonstrict",
    )?;

    // Error cases
    ensure(
        interp.call_by_name("missing_fn", &[]).is_err(),
        "missing entry",
    )?;
    ensure(
        interp
            .call_by_name("ext_f", &[InterpValue::i32(1)])
            .is_err(),
        "direct extern noop",
    )?;
    ensure(
        interp.call_by_name("ret_i32", &[]).is_err(),
        "arg count mismatch",
    )?;
    ensure(
        interp.call_by_name("va_errors", &[]).is_err(),
        "variadic too few args",
    )?;
    let shallow = InterpConfig {
        max_call_depth: 2,
        ..InterpConfig::default()
    };
    ensure(
        interpret_with_handler(
            &m,
            "invoke_deep_rec",
            &[InterpValue::i32(5)],
            shallow,
            NoopExternHandler,
        )
        .is_err(),
        "invoke depth",
    )?;
    for bad_fn in [
        "va_bad_handle_arg",
        "va_bad_handle_copy",
        "va_bad_handle_end",
        "bad_alloca",
        "bad_alloca_ovf",
        "bad_restore_alloc",
        "bad_restore_neg",
        "bad_restore_oob",
        "bad_vec_extract",
        "bad_vec_extract_ovf",
        "bad_vec_insert",
        "bad_vec_insert_ovf",
        "bad_memcpy_ovf",
        "bad_memset_ovf",
        "bad_read_ptr_undef",
        "bad_sdiv_zero",
    ] {
        ensure(interpret(&m, bad_fn, &[]).is_err(), bad_fn)?;
    }
    // Undef propagation through vector/aggregate operations succeeds in default and strict modes.
    for undef_prop_fn in [
        "bad_vec_extract_undef",
        "bad_vec_insert_undef",
        "bad_vec_shuffle_undef",
        "bad_extract_undef",
        "bad_insert_undef",
    ] {
        ensure(interpret(&m, undef_prop_fn, &[]).is_ok(), undef_prop_fn)?;
    }
    // Undef pointer casts and pointer comparisons yield deterministic zero/null results in
    // default mode and trap under `trap_on_uninit_read = true`.
    ensure(
        interpret(&m, "bad_ptrtoint_undef", &[])?.value == InterpValue::i64(0),
        "default ptrtoint undef",
    )?;
    ensure(
        interpret(&m, "bad_inttoptr_undef", &[])?.value == InterpValue::Ptr(PointerVal::null()),
        "default inttoptr undef",
    )?;
    ensure(
        interpret(&m, "bad_cmp_undef_ptr", &[])?.value == InterpValue::bool(true),
        "default cmp undef ptr",
    )?;
    ensure(
        interpret(&m, "bad_cmp_ptr_undef", &[])?.value == InterpValue::bool(true),
        "default cmp ptr undef",
    )?;
    ensure(
        interpret(&m, "bad_fmin_f128", &[])?.value == InterpValue::Float128(0),
        "fmin f128 succeeds",
    )?;
    let _ = interpret(&m, "bad_fptosi_nan", &[])?;
    // elem_addr is pure wrapping pointer arithmetic and must not trap on offset overflow.
    ensure(
        interpret(&m, "bad_elem_ovf", &[]).is_ok(),
        "elem_addr overflow wraps without trapping",
    )?;
    // atomic_rmw add on ptr is rejected by both verifier and interpreter.
    let bad_rmw_mod = parse_module(
        "func external @bad_rmw_ptr() -> ptr { slot %s0: ptr bb0: %p = stack_addr %s0 %n = const null store ptr %n, %p %r = atomic_rmw add seq_cst ptr %p, %n ret %r }",
    )?;
    ensure(
        verify_module(&bad_rmw_mod).is_err(),
        "verify rejects atomic_rmw add on ptr",
    )?;
    ensure(
        interpret(&bad_rmw_mod, "bad_rmw_ptr", &[]).is_err(),
        "interp rejects atomic_rmw add on ptr",
    )?;
    ensure(
        interpret(&m, "va_errors", &[InterpValue::i32(1)]).is_err(),
        "va after end",
    )?;
    ensure(
        interpret(&m, "va_past_end", &[InterpValue::i32(1)]).is_err(),
        "va past end",
    )?;
    let strict = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };
    for strict_undef_fn in [
        "undef_strict",
        "undef_int_strict",
        "bad_intrinsic_undef",
        "bad_bitcast_undef",
        "bad_ptrtoint_undef",
        "bad_inttoptr_undef",
        "bad_cmp_undef_ptr",
        "bad_cmp_ptr_undef",
    ] {
        ensure(
            interpret_with_handler(&m, strict_undef_fn, &[], strict, NoopExternHandler).is_err(),
            strict_undef_fn,
        )?;
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises every remaining branch in cfg, dump, model, types, opt_analysis, opt_mem, opt_cfg, opt_scalar"
)]
fn sprint2_batch_a_complete() -> TestResult {
    use crate::cfg::CfgAnalysis;
    use crate::debug::{DebugLocation, DebugVar, DebugVarId};
    use crate::inst::InstKind;
    use crate::layout::DataLayout;
    use crate::model::{BasicBlock, InstData, Linkage, MirFunction, MirModule, synthetic_span};
    use crate::opt::{PassId, run_pass};
    use crate::parse::parse_module;
    use crate::types::MirType;
    use crate::verify::verify_module;

    // 1. model.rs / types.rs / dump.rs edge helpers
    let mut dm = parse_module(
        "declare external @decl_only() -> void\nfunc external @f() -> i32 {\nbb0:\n  %v0 = const i32 1\n  ret %v0\n}\n",
    )?;
    let i32_ty = dm.ty_i32()?;
    ensure(
        dm.func_sig_info(i32_ty) == (0, i32_ty, false),
        "non-func sig",
    )?;
    ensure(dm.func_sig_params(i32_ty).is_empty(), "non-func params")?;
    ensure(
        MirType::Void.struct_fields().is_empty(),
        "non-struct fields",
    )?;
    ensure(
        MirType::Void.record_fields().is_empty(),
        "non-record fields",
    )?;
    ensure(MirType::Void.int_bits() == IntBits::I64, "non-int bits")?;
    let mut empty_bb = BasicBlock {
        name: None,
        params: Vec::new(),
        insts: Vec::new(),
        terminator: None,
        span: synthetic_span(),
    };
    empty_bb.for_each_term_use(|_| {});
    empty_bb.for_each_term_target_mut(|_| {});
    empty_bb.for_each_successor(|_| {});
    InstData {
        kind: InstKind::StackSave,
        result: None,
        span: synthetic_span(),
    }
    .with_result(|_| {});
    let f_id = dm.find_func("f").ok_or("missing f")?;
    let d_id = dm.find_func("decl_only").ok_or("missing decl_only")?;
    let v0 = *dm
        .func(f_id)
        .block(dm.func(f_id).entry.ok_or("entry")?)
        .insts
        .first()
        .ok_or("first inst")?;
    let val0 = dm.func(f_id).inst(v0).result.ok_or("res")?;
    let dname = dm.intern("dv")?;
    let dvar = dm.debug_mut().add_var(DebugVar {
        name: dname,
        func: d_id,
        scope: None,
        type_hint: None,
        span: synthetic_span(),
    })?;
    dm.debug_mut().bind(dvar, DebugLocation::Value(val0));
    dm.debug_mut()
        .bind(DebugVarId::from_raw(999), DebugLocation::Value(val0));
    let dumped = dm.dump();
    ensure(dumped.contains("func external @f"), "dumped f")?;

    // 2. cfg.rs: duplicate DF insertion & duplicate loop exit detection
    let cfg_m = parse_module(
        "func external @cfg_edges(%v0: i1, %v1: i1) -> i32 {\n\
         bb0(%v0: i1, %v1: i1):\n\
           br %v0, bb1, bb4\n\
         bb1:\n\
           br %v1, bb2, bb3\n\
         bb2:\n\
           jump bb4\n\
         bb3:\n\
           jump bb4\n\
         bb4:\n\
           jump bb5\n\
         bb5:\n\
           br %v0, bb6, bb7\n\
         bb6:\n\
           br %v1, bb5, bb7\n\
         bb7:\n\
           %c = const i32 0\n\
           ret %c\n\
         }\n",
    )?;
    verify_module(&cfg_m)?;
    let cfg_fid = cfg_m.find_func("cfg_edges").ok_or("cfg_edges")?;
    let cfg = CfgAnalysis::compute(cfg_m.func(cfg_fid));
    drop(cfg.dominance_frontiers());
    ensure(
        cfg.natural_loops(cfg_m.func(cfg_fid)).len() == 1,
        "one loop",
    )?;

    // 3. opt_analysis + opt_mem (mem2reg + dse + sroa) edge cases
    let mut mem_m = parse_module(
        "declare external @ext_noop() -> void\n\
         func external @mem_edges(%v0: i1, %v1: i64) -> i32 {\n\
           slot %s0: i32\n\
           slot %s1: i32\n\
           slot %s2: union { i32, f32 }\n\
           slot %s3: struct { i32, i16 }\n\
           slot %s4: struct { i32 : 3, i32 : 5 }\n\
         bb0(%v0: i1, %v1: i64):\n\
           %p0 = stack_addr %s0\n\
           %p1 = stack_addr %s1\n\
           %pu = stack_addr %s2\n\
           %pfu = field_addr %pu, union { i32, f32 }, 0\n\
           %c1 = const i32 1\n\
           store i32 %c1, %pfu\n\
           %ps = stack_addr %s3\n\
           %pf0 = field_addr %ps, struct { i32, i16 }, 0\n\
           %c16 = const i16 2\n\
           store i16 %c16, %pf0\n\
           %lv0 = load i32, %pf0, volatile\n\
           %l16 = load i16, %pf0\n\
           %p0_mis_field = field_addr %p0, struct { i32 }, 0\n\
           %p0_mis_load = load i16, %p0\n\
           %pf1 = field_addr %ps, struct { i32, i16 }, 1\n\
           store i16 %c16, %pf1, volatile\n\
           %pb = stack_addr %s4\n\
           %pbf = field_addr %pb, struct { i32 : 3, i32 : 5 }, 0\n\
           store i32 %c1, %pbf\n\
           %lbf = load i32, %pbf\n\
           %rawp = inttoptr %v1 to ptr\n\
           store i32 %c1, %p0\n\
           store i32 %c1, %p1\n\
           store i32 %c1, %rawp\n\
           store i32 %c1, %p0\n\
           store i16 %c16, %p0\n\
           %lmis = load i32, %p0\n\
           store i32 %c1, %p0, volatile\n\
           %lvol = load i32, %p0, volatile\n\
           %r0 = add i32 %lv0, %lbf\n\
           %r1 = add i32 %r0, %lmis\n\
           %r2 = add i32 %r1, %lvol\n\
           ret %r2\n\
         }\n\
         func external @unused_slot() -> i32 {\n\
           slot %s0: i32\n\
           slot %sa: struct { i32, i32 }\n\
           slot %sb: struct { i32, i32 }\n\
         bb0:\n\
           %p = stack_addr %s0\n\
           %pa = stack_addr %sa\n\
           %pb = stack_addr %sb\n\
           %fa = field_addr %pa, struct { i32, i32 }, 0\n\
           %fb = field_addr %pb, struct { i32, i32 }, 0\n\
           %c = const i32 5\n\
           store i32 %c, %fa\n\
           store i32 %c, %fb\n\
           %la = load i32, %fa\n\
           %lb = load i32, %fb\n\
           %sum = add i32 %la, %lb\n\
           ret %sum\n\
         }\n\
         func external @entry_loop(%v0: i1) -> i32 {\n\
           slot %s0: i32\n\
         bb0(%v0: i1):\n\
           %p = stack_addr %s0\n\
           %c1 = const i32 1\n\
           store i32 %c1, %p\n\
           br %v0, bb0(%v0), bb_alt\n\
         bb_alt:\n\
           store i32 %c1, %p\n\
           br %v0, bb0(%v0), bb1\n\
         bb1:\n\
           %v = load i32, %p\n\
           ret %v\n\
         }\n\
         func external @unreach_phi(%v0: i1) -> i32 {\n\
           slot %s0: i32\n\
         bb0(%v0: i1):\n\
           %p = stack_addr %s0\n\
           %c1 = const i32 1\n\
           %c2 = const i32 2\n\
           br %v0, bb1, bb2\n\
         bb1:\n\
           store i32 %c1, %p\n\
           jump bb3\n\
         bb2:\n\
           store i32 %c2, %p\n\
           jump bb3\n\
         bb_dead:\n\
           jump bb3\n\
         bb3:\n\
           %v = load i32, %p\n\
           ret %v\n\
         }\n",
    )?;
    verify_module(&mem_m)?;
    for pass in [PassId::Sroa, PassId::Mem2Reg, PassId::Dse] {
        let _ = run_pass(&mut mem_m, pass)?;
        verify_module(&mem_m)?;
    }

    // 4. opt_cfg: simplify_cfg, licm, tco, loop_unroll complete coverage
    let mut cfg_opt_m = parse_module(
        "declare external @ext_u(ptr) -> i32\n\
         func external @simp_edges(%v0: i1) -> i32 {\n\
         bb0(%v0: i1):\n\
           br %v0, bb1, bb1\n\
         bb1:\n\
           jump bb2\n\
         bb2:\n\
           jump bb3\n\
         bb3:\n\
           br %v0, bb_t1, bb_jmp_entry\n\
         bb_t1:\n\
           %t1 = const i1 1\n\
           br %t1, bb4, bb_jmp_entry\n\
         bb_jmp_entry:\n\
           jump bb0(%v0)\n\
         bb4:\n\
           br %v0, bb5, bb6\n\
         bb5:\n\
           jump bb5\n\
         bb6:\n\
           %c = const i32 1\n\
           br %v0, bb7, bb9\n\
         bb7:\n\
           jump bb8\n\
         bb8:\n\
           jump bb7\n\
         bb9:\n\
           ret %c\n\
         }\n\
         func external @licm_edges(%v0: i1, %v1: i32) -> i32 {\n\
           slot %s0: i32\n\
         bb0(%v0: i1, %v1: i32):\n\
           br %v0, bb1, bb2\n\
         bb1:\n\
           jump bb3\n\
         bb2:\n\
           jump bb3\n\
         bb3:\n\
           br %v0, bb3, bb4\n\
         bb4:\n\
           br %v0, bb5, bb6\n\
         bb5:\n\
           %p = stack_addr %s0\n\
           store i32 %v1, %p\n\
           br %v0, bb5, bb6\n\
         bb6:\n\
           ret %v1\n\
         }\n\
         func external @licm_with_void(%v0: i1, %v1: i32) -> i32 {\n\
           slot %s0: i32\n\
         bb0(%v0: i1, %v1: i32):\n\
           %p = stack_addr %s0\n\
           jump bb1\n\
         bb1:\n\
           %k = add i32 %v1, %v1\n\
           store i32 %k, %p\n\
           br %v0, bb1, bb2\n\
         bb2:\n\
           ret %v1\n\
         }\n\
         func external @tco_escaped() -> i32 {\n\
           slot %s0: i32\n\
         bb0:\n\
           %p = stack_addr %s0\n\
           %r = call @ext_u(%p)\n\
           ret %r\n\
         }\n\
         func external @tco_mismatch(%p: ptr) -> i32 {\n\
         bb0(%p: ptr):\n\
           %c0 = const i32 0\n\
           %r = call @ext_u(%p)\n\
           ret %c0\n\
         }\n\
         func external @unroll_sle() -> i32 {\n\
         bb0:\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           %c2 = const i32 2\n\
           jump bb1(%c0, %c0)\n\
         bb1(%i: i32, %acc: i32):\n\
           %cmp = cmp.sle i32 %i, %c2\n\
           br %cmp, bb2, bb3\n\
         bb2:\n\
           %acc2 = add i32 %acc, %i\n\
           %inext = add i32 %c1, %i\n\
           jump bb1(%inext, %acc2)\n\
         bb3:\n\
           ret %acc\n\
         }\n\
         func external @unroll_ult_void(%p: ptr) -> i32 {\n\
         bb0(%p: ptr):\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           %c2 = const i32 2\n\
           jump bb1(%c0)\n\
         bb1(%i: i32):\n\
           %cmp = cmp.ult i32 %i, %c2\n\
           br %cmp, bb2, bb3\n\
         bb2:\n\
           store i32 %i, %p\n\
           %inext = add i32 %i, %c1\n\
           jump bb1(%inext)\n\
         bb3:\n\
           ret %i\n\
         }\n\
         func external @unroll_ule() -> i32 {\n\
         bb0:\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           jump bb1(%c0)\n\
         bb1(%i: i32):\n\
           %cmp = cmp.ule i32 %i, %c1\n\
           br %cmp, bb2, bb3\n\
         bb2:\n\
           %inext = add i32 %i, %c1\n\
           jump bb1(%inext)\n\
         bb3:\n\
           ret %i\n\
         }\n\
         func external @unroll_ne() -> i32 {\n\
         bb0:\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           %c2 = const i32 2\n\
           jump bb1(%c0)\n\
         bb1(%i: i32):\n\
           %cmp = cmp.ne i32 %i, %c2\n\
           br %cmp, bb2, bb3\n\
         bb2:\n\
           %inext = add i32 %i, %c1\n\
           jump bb1(%inext)\n\
         bb3:\n\
           ret %i\n\
         }\n\
         func external @unroll_rejects(%v0: i1, %v1: i32) -> i32 {\n\
         bb0(%v0: i1, %v1: i32):\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           %c20 = const i32 20\n\
           br %v0, bb_self, bb_two_pred_a\n\
         bb_self:\n\
           br %v0, bb_self, bb_out\n\
         bb_two_pred_a:\n\
           br %v0, bb_two_pred_b, bb_hdr2\n\
         bb_two_pred_b:\n\
           jump bb_hdr2\n\
         bb_hdr2:\n\
           br %v0, bb_latch2, bb_pre_br\n\
         bb_latch2:\n\
           jump bb_hdr2\n\
         bb_pre_br:\n\
           br %v0, bb_hdr3, bb_p4\n\
         bb_hdr3:\n\
           br %v0, bb_latch3, bb_out\n\
         bb_latch3:\n\
           jump bb_hdr3\n\
         bb_p4:\n\
           jump bb_h4(%c0)\n\
         bb_h4(%i4: i32):\n\
           %a4 = add i32 %i4, %c1\n\
           %k4 = cmp.slt i32 %a4, %c1\n\
           br %k4, bb_l4, bb_p5\n\
         bb_l4:\n\
           jump bb_h4(%a4)\n\
         bb_p5:\n\
           jump bb_h5(%c0)\n\
         bb_h5(%i5: i32):\n\
           %k5 = cmp.slt i32 %i5, %c1\n\
           switch %i5, default bb_p6, [0 => bb_l5]\n\
         bb_l5:\n\
           jump bb_h5(%i5)\n\
         bb_p6:\n\
           jump bb_h6(%c0)\n\
         bb_h6(%i6: i32):\n\
           %k6 = cmp.slt i32 %i6, %c1\n\
           br %k6, bb_p7, bb_l6\n\
         bb_l6:\n\
           jump bb_h6(%i6)\n\
         bb_p7:\n\
           jump bb_h7(%c0)\n\
         bb_h7(%i7: i32):\n\
           %k7 = add i32 %i7, %c1\n\
           br %v0, bb_l7, bb_p8\n\
         bb_l7:\n\
           jump bb_h7(%k7)\n\
         bb_p8:\n\
           jump bb_h8(%c0)\n\
         bb_h8(%i8: i32):\n\
           %k8 = cmp.slt i32 %v1, %c1\n\
           br %k8, bb_l8, bb_p9\n\
         bb_l8:\n\
           jump bb_h8(%i8)\n\
         bb_p9:\n\
           jump bb_h9(%c0)\n\
         bb_h9(%i9: i32):\n\
           %k9 = cmp.slt i32 %i9, %v1\n\
           br %k9, bb_l9, bb_p10\n\
         bb_l9:\n\
           jump bb_h9(%i9)\n\
         bb_p10:\n\
           jump bb_h10(%v1)\n\
         bb_h10(%i10: i32):\n\
           %k10 = cmp.slt i32 %i10, %c20\n\
           br %k10, bb_l10, bb_p11\n\
         bb_l10:\n\
           jump bb_h10(%i10)\n\
         bb_p11:\n\
           jump bb_h11(%c0)\n\
         bb_h11(%i11: i32):\n\
           %k11 = cmp.slt i32 %i11, %c20\n\
           br %k11, bb_l11, bb_p12\n\
         bb_l11:\n\
           br %v0, bb_h11(%i11), bb_h11(%i11)\n\
         bb_p12:\n\
           jump bb_h12(%c0)\n\
         bb_h12(%i12: i32):\n\
           %k12 = cmp.slt i32 %i12, %c20\n\
           br %k12, bb_l12, bb_p13\n\
         bb_l12:\n\
           jump bb_h12(%i12)\n\
         bb_p13:\n\
           jump bb_h13(%c0)\n\
         bb_h13(%i13: i32):\n\
           %k13 = cmp.slt i32 %i13, %c20\n\
           br %k13, bb_l13, bb_p14\n\
         bb_l13:\n\
           %s13 = sub i32 %i13, %c1\n\
           jump bb_h13(%s13)\n\
         bb_p14:\n\
           jump bb_h14(%c0)\n\
         bb_h14(%i14: i32):\n\
           %k14 = cmp.slt i32 %i14, %c20\n\
           br %k14, bb_l14, bb_p15\n\
         bb_l14:\n\
           %s14 = add i32 %v1, %c1\n\
           jump bb_h14(%s14)\n\
         bb_p15:\n\
           jump bb_h15(%c0)\n\
         bb_h15(%i15: i32):\n\
           %k15 = cmp.slt i32 %i15, %c20\n\
           br %k15, bb_l15, bb_p16\n\
         bb_l15:\n\
           %s15 = add i32 %i15, %v1\n\
           jump bb_h15(%s15)\n\
         bb_p16:\n\
           jump bb_h16(%c0)\n\
         bb_h16(%i16: i32):\n\
           %k16 = cmp.slt i32 %i16, %c20\n\
           br %k16, bb_l16, bb_p17\n\
         bb_l16:\n\
           %s16 = add i32 %i16, %c0\n\
           jump bb_h16(%s16)\n\
         bb_p17:\n\
           jump bb_h17(%c0)\n\
         bb_h17(%i17: i32):\n\
           %k17 = cmp.eq i32 %i17, %c0\n\
           br %k17, bb_l17, bb_p18\n\
         bb_l17:\n\
           %s17 = add i32 %i17, %c1\n\
           jump bb_h17(%s17)\n\
         bb_p18:\n\
           jump bb_h18(%c0)\n\
         bb_h18(%i18: i32):\n\
           %k18 = cmp.slt i32 %i18, %c20\n\
           br %k18, bb_l18, bb_out\n\
         bb_l18:\n\
           %s18 = add i32 %i18, %c1\n\
           jump bb_h18(%s18)\n\
         bb_out:\n\
           ret %v1\n\
         }\n",
    )?;
    verify_module(&cfg_opt_m)?;
    for pass in [
        PassId::LoopUnroll,
        PassId::Licm,
        PassId::Tco,
        PassId::SimplifyCfg,
    ] {
        let _ = run_pass(&mut cfg_opt_m, pass)?;
        verify_module(&cfg_opt_m)?;
    }

    // Also hit `unroll` guard where latch has > 24 insts and cmp_inst is not Cmp (uses[cond]==1)
    let mut unroll_extra = parse_module(
        "func external @unroll_not_cmp(%v0: i1) -> i32 {\n\
         bb0(%v0: i1):\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           jump bb1(%c0)\n\
         bb1(%i: i32):\n\
           %k = copy %v0\n\
           br %k, bb2, bb3\n\
         bb2:\n\
           %n = add i32 %i, %c1\n\
           jump bb1(%n)\n\
         bb3:\n\
           ret %i\n\
         }\n\
         func external @unroll_big_latch() -> i32 {\n\
         bb0:\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           %c2 = const i32 2\n\
           jump bb1(%c0)\n\
         bb1(%i: i32):\n\
           %k = cmp.slt i32 %i, %c2\n\
           br %k, bb2, bb3\n\
         bb2:\n\
           %t1 = add i32 %i, %c1\n\
           %t2 = add i32 %t1, %c1\n\
           %t3 = add i32 %t2, %c1\n\
           %t4 = add i32 %t3, %c1\n\
           %t5 = add i32 %t4, %c1\n\
           %t6 = add i32 %t5, %c1\n\
           %t7 = add i32 %t6, %c1\n\
           %t8 = add i32 %t7, %c1\n\
           %t9 = add i32 %t8, %c1\n\
           %t10 = add i32 %t9, %c1\n\
           %t11 = add i32 %t10, %c1\n\
           %t12 = add i32 %t11, %c1\n\
           %t13 = add i32 %t12, %c1\n\
           %t14 = add i32 %t13, %c1\n\
           %t15 = add i32 %t14, %c1\n\
           %t16 = add i32 %t15, %c1\n\
           %t17 = add i32 %t16, %c1\n\
           %t18 = add i32 %t17, %c1\n\
           %t19 = add i32 %t18, %c1\n\
           %t20 = add i32 %t19, %c1\n\
           %t21 = add i32 %t20, %c1\n\
           %t22 = add i32 %t21, %c1\n\
           %t23 = add i32 %t22, %c1\n\
           %t24 = add i32 %t23, %c1\n\
           %t25 = add i32 %t24, %c1\n\
           jump bb1(%t1)\n\
         bb3:\n\
           ret %i\n\
         }\n\
         func external @unroll_extra_guards(%v0: i1) -> i32 {\n\
         bb0(%v0: i1):\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           %c2 = const i32 2\n\
           br %v0, bb_p_2exit, bb_p_else\n\
         bb_p_2exit:\n\
           jump bb_h_2exit(%c0)\n\
         bb_h_2exit(%i1: i32):\n\
           %k1 = cmp.slt i32 %i1, %c2\n\
           br %k1, bb_l_2exit, bb_e1\n\
         bb_l_2exit:\n\
           %n1 = add i32 %i1, %c1\n\
           br %v0, bb_h_2exit(%n1), bb_e2\n\
         bb_p_else:\n\
           br %v0, bb_p_else2, bb_p_args\n\
         bb_p_else2:\n\
           jump bb_h_else(%c0)\n\
         bb_h_else(%i2: i32):\n\
           %k2 = cmp.slt i32 %i2, %c2\n\
           br %k2, bb_l_else, bb_l_else\n\
         bb_l_else:\n\
           %n2 = add i32 %i2, %c1\n\
           br %v0, bb_h_else(%n2), bb_e1\n\
         bb_p_args:\n\
           br %v0, bb_p_args2, bb_p_multi\n\
         bb_p_args2:\n\
           jump bb_h_args(%c0)\n\
         bb_h_args(%i3: i32):\n\
           %k3 = cmp.slt i32 %i3, %c2\n\
           br %k3, bb_l_args(%i3), bb_e1\n\
         bb_l_args(%ia: i32):\n\
           %n3 = add i32 %ia, %c1\n\
           jump bb_h_args(%n3)\n\
         bb_p_multi:\n\
           br %v0, bb_p_2latch, bb_p_multi2\n\
         bb_p_2latch:\n\
           jump bb_h_2latch(%c0)\n\
         bb_h_2latch(%il: i32):\n\
           br %v0, bb_l_2latch, bb_h_2latch(%c0)\n\
         bb_l_2latch:\n\
           br %v0, bb_h_2latch(%il), bb_e1\n\
         bb_p_multi2:\n\
           jump bb_h_multi(%c0)\n\
         bb_h_multi(%i4: i32):\n\
           %k4 = cmp.slt i32 %i4, %c2\n\
           br %k4, bb_l_multi, bb_e1\n\
         bb_l_multi:\n\
           %kz = zext %k4 to i32\n\
           %n4 = add i32 %i4, %kz\n\
           jump bb_h_multi(%n4)\n\
         bb_e1:\n\
           ret %c0\n\
         bb_e2:\n\
           ret %c1\n\
         }\n",
    )?;
    verify_module(&unroll_extra)?;
    let _ = run_pass(&mut unroll_extra, PassId::LoopUnroll)?;

    // 5. opt_scalar: InstCombine FIRST (with & without DataLayout), then SCCP, GVN, DCE, Inline!
    let sc_text = "global external @g_sc: i32 = i32 7\n\
         declare external @decl_i32() -> i32\n\
         func external @leaf_helper(%a: i32) -> i32 !attrs(inline=never) {\n\
         bb0(%a: i32): ret %a\n\
         }\n\
         func external @always_callee(%a: i32) -> i32 !attrs(inline=always) {\n\
           slot %s0: i32\n\
         bb0(%a: i32):\n\
           %p = stack_addr %s0\n\
           %h = call @leaf_helper(%a)\n\
           store i32 %h, %p\n\
           %c0 = const i32 0\n\
           %cond = cmp.sgt i32 %a, %c0\n\
           br %cond, bb1(%a), bb2\n\
         bb1(%b: i32):\n\
           %lv = load i32, %p\n\
           %sum = add i32 %b, %lv\n\
           ret %sum\n\
         bb2:\n\
           ret %c0\n\
         }\n\
         func external @too_many_blocks(%x: i32) -> i32 {\n\
         bb0(%x: i32): jump bb1\n\
         bb1: jump bb2\n\
         bb2: jump bb3\n\
         bb3: jump bb4\n\
         bb4: jump bb5\n\
         bb5: jump bb6\n\
         bb6: jump bb7\n\
         bb7: jump bb8\n\
         bb8: ret %x\n\
         }\n\
         func external @too_many_insts(%x: i32) -> i32 {\n\
         bb0(%x: i32):\n\
           %c1 = const i32 1\n\
           %t1 = add i32 %x, %c1\n\
           %t2 = add i32 %t1, %c1\n\
           %t3 = add i32 %t2, %c1\n\
           %t4 = add i32 %t3, %c1\n\
           %t5 = add i32 %t4, %c1\n\
           %t6 = add i32 %t5, %c1\n\
           %t7 = add i32 %t6, %c1\n\
           %t8 = add i32 %t7, %c1\n\
           %t9 = add i32 %t8, %c1\n\
           %t10 = add i32 %t9, %c1\n\
           %t11 = add i32 %t10, %c1\n\
           %t12 = add i32 %t11, %c1\n\
           %t13 = add i32 %t12, %c1\n\
           %t14 = add i32 %t13, %c1\n\
           %t15 = add i32 %t14, %c1\n\
           %t16 = add i32 %t15, %c1\n\
           %t17 = add i32 %t16, %c1\n\
           %t18 = add i32 %t17, %c1\n\
           %t19 = add i32 %t18, %c1\n\
           %t20 = add i32 %t19, %c1\n\
           %t21 = add i32 %t20, %c1\n\
           %t22 = add i32 %t21, %c1\n\
           %t23 = add i32 %t22, %c1\n\
           %t24 = add i32 %t23, %c1\n\
           ret %t24\n\
         }\n\
         func external @sccp_and_ic(%v0: i32, %v1: i1, %fn_ptr: ptr, %fv: f32) -> i32 {\n\
         bb0(%v0: i32, %v1: i1, %fn_ptr: ptr, %fv: f32):\n\
           %c0 = const i32 0\n\
           %c1 = const i32 1\n\
           %c3 = const i32 3\n\
           %c4 = const i32 4\n\
           %cm = const i32 4294967295\n\
           %cf0 = const i1 0\n\
           %cf1 = const i1 1\n\
           %f0 = const f32 0x3f800000\n\
           %z32 = const zero i32\n\
           %gp = const global_addr @g_sc\n\
           %div0 = sdiv i32 %c1, %c0\n\
           %addc = add i32 %c1, %c4\n\
           %sz = sizeof i32 as i32\n\
           %al = alignof i32 as i32\n\
           %pt = inttoptr %c1 to ptr\n\
           %pi = ptrtoint %pt to i32\n\
           %negc = neg i32 %c1\n\
           %negz = neg i32 %z32\n\
           %notx = not i32 %v0\n\
           %not2 = not i32 %notx\n\
           %sub0 = sub i32 %v0, %c0\n\
           %subself = sub i32 %v0, %v0\n\
           %m0 = mul i32 %c0, %v0\n\
           %m1 = mul i32 %c1, %v0\n\
           %m2 = mul i32 %v0, %c1\n\
           %m3a = mul i32 %v0, %c3\n\
           %m3b = mul i32 %c3, %v0\n\
           %m4 = mul i32 %v0, %c4\n\
           %m4b = mul i32 %c4, %v0\n\
           %and0 = and i32 %c0, %v0\n\
           %andself = and i32 %v0, %v0\n\
           %orself = or i32 %v0, %v0\n\
           %orm = or i32 %cm, %v0\n\
           %cmpeqc = cmp.eq i32 %c1, %c1\n\
           %cmpgp = cmp.eq ptr %gp, %gp\n\
           %csle = cmp.sle i32 %v0, %v0\n\
           %cslt = cmp.slt i32 %v0, %v0\n\
           %cfo = cmp.foeq f32 %f0, %f0\n\
           %cfov = cmp.foeq f32 %fv, %fv\n\
           %seltrue = select i32 %cf1, %v0, %c1\n\
           %selfalse = select i32 %cf0, %v0, %c1\n\
           %selovf = select i32 %v1, %c1, %c1\n\
           %seldiff = select i32 %v1, %c1, %c4\n\
           %castc = zext %cf1 to i32\n\
           %castz = zext %z32 to i64\n\
           %castz32 = trunc %castz to i32\n\
           %ic_pure = intrinsic @mir.popcnt(%c4) -> i32\n\
           %ic_nonc = intrinsic @mir.popcnt(%z32) -> i32\n\
           %ic_ovf = intrinsic @mir.popcnt(%v0) -> i32\n\
           %va_imp = intrinsic @mir.va_arg<i32>(%fn_ptr) -> i32\n\
           %in1 = call @always_callee(%v0)\n\
           %in2 = call @too_many_blocks(%in1)\n\
           %in3 = call @too_many_insts(%in2)\n\
           switch %c4, default bb_sw_d, [1 => bb_sw_1(%c1)]\n\
         bb_sw_1(%unused_p: i32):\n\
           ret %c0\n\
         bb_sw_d:\n\
           br %cf0, bb_unreach, bb_sw_match\n\
         bb_sw_match:\n\
           switch %c1, default bb_unreach2, [1 => bb_after_br]\n\
         bb_after_br:\n\
           invoke @decl_i32() -> bb_inv_ok unwind bb_inv_unw\n\
         bb_inv_ok(%rv: i32):\n\
           invoke_indirect %fn_ptr : fn() -> i32 () -> bb_inv2_ok unwind bb_inv_unw\n\
         bb_inv2_ok(%rv2: i32):\n\
           %s1 = add i32 %rv, %rv2\n\
           %s2 = add i32 %s1, %div0\n\
           %s3 = add i32 %s2, %sz\n\
           %s4 = add i32 %s3, %al\n\
           %s5 = add i32 %s4, %pi\n\
           %s6 = add i32 %s5, %negc\n\
           %s7 = add i32 %s6, %not2\n\
           %s8 = add i32 %s7, %sub0\n\
           %s9 = add i32 %s8, %subself\n\
           %s10 = add i32 %s9, %m0\n\
           %s11 = add i32 %s10, %m1\n\
           %s12 = add i32 %s11, %m2\n\
           %s13 = add i32 %s12, %m4\n\
           %s14 = add i32 %s13, %andself\n\
           %s15 = add i32 %s14, %orself\n\
           %s16 = add i32 %s15, %orm\n\
           %s17 = add i32 %s16, %selfalse\n\
           %s18 = add i32 %s17, %selovf\n\
           %s19 = add i32 %s18, %castc\n\
           %s20 = add i32 %s19, %ic_pure\n\
           %s21 = add i32 %s20, %ic_ovf\n\
           %s22 = add i32 %s21, %in3\n\
           %z1 = zext %csle to i32\n\
           %z2 = zext %cslt to i32\n\
           %z3 = zext %cfo to i32\n\
           %z4 = zext %cfov to i32\n\
           %z5 = zext %cmpeqc to i32\n\
           %z6 = zext %cmpgp to i32\n\
           %s23 = add i32 %s22, %z1\n\
           %s24 = add i32 %s23, %z2\n\
           %s25 = add i32 %s24, %z3\n\
           %s26 = add i32 %s25, %z4\n\
           %s27 = add i32 %s26, %z5\n\
           %s28 = add i32 %s27, %z6\n\
           %s29 = add i32 %s28, %addc\n\
           %s30 = add i32 %s29, %negz\n\
           %s31 = add i32 %s30, %m3a\n\
           %s32 = add i32 %s31, %m3b\n\
           %s33 = add i32 %s32, %m4b\n\
           %s34 = add i32 %s33, %and0\n\
           %s35 = add i32 %s34, %seltrue\n\
           %s36 = add i32 %s35, %seldiff\n\
           %s37 = add i32 %s36, %castz32\n\
           %s38 = add i32 %s37, %ic_nonc\n\
           ret %s38\n\
         bb_inv_unw(%e: ptr, %sel: i32):\n\
           ret %sel\n\
         bb_unreach:\n\
           %dead_c = const i32 9\n\
           ret %dead_c\n\
         bb_unreach2:\n\
           ret %c0\n\
         }\n";
    let mut sc_no_dl = parse_module(sc_text)?;
    verify_module(&sc_no_dl)?;
    for pass in [
        PassId::InstCombine,
        PassId::Inline,
        PassId::Sccp,
        PassId::Gvn,
        PassId::Dce,
        PassId::Dce,
    ] {
        let _ = run_pass(&mut sc_no_dl, pass)?;
        verify_module(&sc_no_dl)?;
    }
    let mut sc_with_dl = parse_module(sc_text)?;
    sc_with_dl.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut sc_with_dl, PassId::InstCombine)?;
    verify_module(&sc_with_dl)?;
    let mut sc_sccp_first = parse_module(sc_text)?;
    sc_sccp_first.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut sc_sccp_first, PassId::Sccp)?;
    verify_module(&sc_sccp_first)?;

    // Exercise SCCP lattice Top -> Const / Overdefined when a block parameter starts Top
    let mut sccp_top = parse_module(
        "func external @top_meet(%cond: i1) -> i32 {\n\
         bb0(%cond: i1):\n\
           %c1 = const i32 1\n\
           %c2 = const i32 2\n\
           %t = const i1 1\n\
           jump bb1(%c1, %t)\n\
         bb1(%v: i32, %b: i1):\n\
           %a = add i32 %v, %c1\n\
           %n = neg i32 %v\n\
           %k = cmp.eq i32 %v, %c1\n\
           %s = select i32 %b, %a, %n\n\
           %c = zext %b to i32\n\
           %p = intrinsic @mir.popcnt(%v) -> i32\n\
           %r = add i32 %s, %c\n\
           %r2 = add i32 %r, %p\n\
           br %cond, bb1(%c2, %k), bb2(%r2)\n\
         bb2(%out: i32):\n\
           ret %out\n\
         }\n",
    )?;
    verify_module(&sccp_top)?;
    let _ = run_pass(&mut sccp_top, PassId::Sccp)?;
    verify_module(&sccp_top)?;

    // Also run empty module / dummy declaration through MirFunction::new check
    let mut m_empty = MirModule::new();
    let vty = m_empty.ty_void()?;
    let fn_ty = m_empty.intern_type(MirType::Func {
        params: Vec::new(),
        ret: vty,
        variadic: false,
    })?;
    let fname = m_empty.intern("d")?;
    let _ = m_empty.add_func(MirFunction::new(
        fname,
        fn_ty,
        Linkage::External,
        synthetic_span(),
    ))?;
    for pass in [
        PassId::Sroa,
        PassId::Mem2Reg,
        PassId::SimplifyCfg,
        PassId::Sccp,
        PassId::InstCombine,
        PassId::Gvn,
        PassId::Licm,
        PassId::Dse,
        PassId::Dce,
        PassId::Tco,
        PassId::LoopUnroll,
        PassId::Inline,
    ] {
        let _ = run_pass(&mut m_empty, pass)?;
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively verifies every textual and structural rejection rule in verify.rs"
)]
fn sprint3_verify_complete() -> TestResult {
    use crate::inst::{
        AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, MemFlags,
        Terminator, UnOp,
    };
    use crate::model::{
        BlockId, FuncId, GlobalId, GlobalVar, InstData, InstId, Linkage, MirFunction, MirModule,
        StackSlot, StackSlotId, ValueData, ValueDef, ValueId, synthetic_span,
    };
    use crate::parse::parse_module;
    use crate::types::{IntBits, MirType, MirTypeId, StructField};
    use crate::value::ConstValue;
    use crate::verify::verify_module;
    use stratum_arena::Interner;

    // Helper: every textual MIR snippet below must parse cleanly and FAIL verify_module!
    let bad_mir_cases: &[(&str, &str)] = &[
        // Globals & slots
        ("global void", "global external @g: void\n"),
        ("global fn", "global external @g: fn() -> void\n"),
        (
            "slot void",
            "func external @f() -> void { slot %s0: void\n bb0: ret }\n",
        ),
        (
            "slot bad align",
            "func external @f() -> void { slot %s0: i32, align 3\n bb0: ret }\n",
        ),
        // Entry params mismatch
        (
            "entry param count",
            "func external @f(%a: i32) -> void { bb0: ret }\n",
        ),
        (
            "entry param ty",
            "func external @f(%a: i32) -> void { bb0(%a: i64): ret }\n",
        ),
        (
            "block param void",
            "func external @f() -> void { bb0: jump bb1\n bb1(%x: void): ret }\n",
        ),
        // Types
        ("vec lanes 1", "global external @g: vec<1 x i32>\n"),
        ("vec non-scalar", "global external @g: vec<2 x [i32; 2]>\n"),
        ("arr void", "global external @g: [void; 2]\n"),
        ("struct void field", "global external @g: struct { void }\n"),
        ("fn param void", "declare external @f(void) -> void\n"),
        ("fn ret fn", "declare external @f() -> fn() -> void\n"),
        // Constants
        (
            "f32 const mismatch",
            "global external @g: i32 = f32 0x00000000\n",
        ),
        (
            "f64 const mismatch",
            "global external @g: i32 = f64 0x0000000000000000\n",
        ),
        (
            "f128 const mismatch",
            "global external @g: i32 = f128 0x00000000000000000000000000000000\n",
        ),
        ("null non-ptr", "global external @g: i32 = null\n"),
        (
            "func_addr non-ptr",
            "declare external @d() -> void\nglobal external @g: i32 = func_addr @d\n",
        ),
        (
            "global_addr non-ptr",
            "global external @g0: i32\nglobal external @g: i32 = global_addr @g0\n",
        ),
        ("zero ty mismatch", "global external @g: i32 = zero i64\n"),
        (
            "agg ty mismatch",
            "global external @g: [i32; 2] = agg [i32; 1] { i32 1 }\n",
        ),
        (
            "arr agg len",
            "global external @g: [i32; 2] = agg [i32; 2] { i32 1 }\n",
        ),
        (
            "vec agg len",
            "global external @g: vec<2 x i32> = agg vec<2 x i32> { i32 1 }\n",
        ),
        (
            "struct agg len",
            "global external @g: struct { i32, i32 } = agg struct { i32, i32 } { i32 1 }\n",
        ),
        (
            "union agg len 2",
            "global external @g: union { i32, f32 } = agg union { i32, f32 } { i32 1, i32 2 }\n",
        ),
        (
            "union agg empty",
            "global external @g: union { } = agg union { } { i32 1 }\n",
        ),
        (
            "agg scalar",
            "global external @g: i32 = agg i32 { i32 1 }\n",
        ),
        ("bytes non-array", "global external @g: i32 = bytes \"a\"\n"),
        (
            "bytes wrong elem",
            "global external @g: [i32; 1] = bytes \"a\"\n",
        ),
        (
            "bytes wrong len",
            "global external @g: [i8; 2] = bytes \"a\"\n",
        ),
        // Instructions
        (
            "bin ty mismatch rhs",
            "func external @f(%a: i32, %b: i64) -> i32 { bb0(%a: i32, %b: i64): %r = add i32 %a, %b\n ret %r }\n",
        ),
        (
            "cmp invalid op f32",
            "func external @f(%a: f32) -> i1 { bb0(%a: f32): %r = cmp.slt f32 %a, %a\n ret %r }\n",
        ),
        (
            "cmp invalid op struct",
            "func external @f(%a: struct { i32 }) -> i1 { bb0(%a: struct { i32 }): %r = cmp.eq struct { i32 } %a, %a\n ret %r }\n",
        ),
        (
            "select branch mismatch",
            "func external @f(%c: i1, %a: i32, %b: i64) -> i32 { bb0(%c: i1, %a: i32, %b: i64): %r = select i32 %c, %a, %b\n ret %r }\n",
        ),
        (
            "sizeof non-int",
            "func external @f() -> f32 { bb0: %r = sizeof i32 as f32\n ret %r }\n",
        ),
        (
            "alloca void",
            "func external @f(%c: i32) -> ptr { bb0(%c: i32): %r = alloca void, %c\n ret %r }\n",
        ),
        (
            "alloca float count",
            "func external @f(%c: f32) -> ptr { bb0(%c: f32): %r = alloca i32, %c\n ret %r }\n",
        ),
        (
            "alloca bad align",
            "func external @f(%c: i32) -> ptr { bb0(%c: i32): %r = alloca i32, %c, align 3\n ret %r }\n",
        ),
        (
            "stack_restore non-ptr",
            "func external @f(%x: i32) -> void { bb0(%x: i32): stack_restore %x\n ret }\n",
        ),
        (
            "field_addr non-ptr",
            "func external @f(%x: i32) -> ptr { bb0(%x: i32): %r = field_addr %x, struct { i32 }, 0\n ret %r }\n",
        ),
        (
            "field_addr non-record",
            "func external @f(%p: ptr) -> ptr { bb0(%p: ptr): %r = field_addr %p, i32, 0\n ret %r }\n",
        ),
        (
            "elem_addr non-ptr",
            "func external @f(%x: i32) -> ptr { bb0(%x: i32): %r = elem_addr %x, i32, %x\n ret %r }\n",
        ),
        (
            "elem_addr void",
            "func external @f(%p: ptr, %i: i32) -> ptr { bb0(%p: ptr, %i: i32): %r = elem_addr %p, void, %i\n ret %r }\n",
        ),
        (
            "elem_addr float idx",
            "func external @f(%p: ptr, %i: f32) -> ptr { bb0(%p: ptr, %i: f32): %r = elem_addr %p, i32, %i\n ret %r }\n",
        ),
        (
            "load non-ptr",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = load i32, %x\n ret %r }\n",
        ),
        (
            "store non-ptr",
            "func external @f(%x: i32) -> void { bb0(%x: i32): store i32 %x, %x\n ret }\n",
        ),
        (
            "store bad align",
            "func external @f(%p: ptr, %x: i32) -> void { bb0(%p: ptr, %x: i32): store i32 %x, %p, align 3\n ret }\n",
        ),
        (
            "atomic_load non-ptr",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = atomic_load seq_cst i32, %x\n ret %r }\n",
        ),
        (
            "atomic_store non-ptr",
            "func external @f(%x: i32) -> void { bb0(%x: i32): atomic_store seq_cst i32 %x, %x\n ret }\n",
        ),
        (
            "atomic_store non-scalar",
            "func external @f(%p: ptr, %a: [i32; 2]) -> void { bb0(%p: ptr, %a: [i32; 2]): atomic_store seq_cst [i32; 2] %a, %p\n ret }\n",
        ),
        (
            "atomic_rmw non-ptr",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = atomic_rmw add seq_cst i32 %x, %x\n ret %r }\n",
        ),
        (
            "atomic_rmw float",
            "func external @f(%p: ptr, %x: f32) -> f32 { bb0(%p: ptr, %x: f32): %r = atomic_rmw add seq_cst f32 %p, %x\n ret %r }\n",
        ),
        (
            "atomic_cmpxchg non-ptr",
            "func external @f(%x: i32) -> struct { i32, i1 } { bb0(%x: i32): %r = atomic_cmpxchg seq_cst seq_cst i32 %x, %x, %x\n ret %r }\n",
        ),
        (
            "atomic_cmpxchg non-scalar",
            "func external @f(%p: ptr, %a: [i32; 2]) -> struct { [i32; 2], i1 } { bb0(%p: ptr, %a: [i32; 2]): %r = atomic_cmpxchg seq_cst seq_cst [i32; 2] %p, %a, %a\n ret %r }\n",
        ),
        (
            "insert_value mismatch",
            "func external @f(%a: struct { i32 }, %v: i64) -> struct { i32 } { bb0(%a: struct { i32 }, %v: i64): %r = insert_value %a, %v, 0\n ret %r }\n",
        ),
        (
            "insert_value oob struct",
            "func external @f(%a: struct { i32 }, %v: i32) -> struct { i32 } { bb0(%a: struct { i32 }, %v: i32): %r = insert_value %a, %v, 5\n ret %r }\n",
        ),
        (
            "insert_value oob arr",
            "func external @f(%a: [i32; 2], %v: i32) -> [i32; 2] { bb0(%a: [i32; 2], %v: i32): %r = insert_value %a, %v, 5\n ret %r }\n",
        ),
        (
            "insert_value non-agg",
            "func external @f(%a: i32, %v: i32) -> i32 { bb0(%a: i32, %v: i32): %r = insert_value %a, %v, 0\n ret %r }\n",
        ),
        (
            "vec_splat lanes 1",
            "func external @f(%v: i32) -> vec<1 x i32> { bb0(%v: i32): %r = vec_splat %v, 1\n ret %r }\n",
        ),
        (
            "vec_extract float lane",
            "func external @f(%v: vec<2 x i32>, %l: f32) -> i32 { bb0(%v: vec<2 x i32>, %l: f32): %r = vec_extract %v, %l\n ret %r }\n",
        ),
        (
            "vec_insert non-vec",
            "func external @f(%v: i32, %l: i32) -> i32 { bb0(%v: i32, %l: i32): %r = vec_insert %v, %v, %l\n ret %r }\n",
        ),
        (
            "vec_insert val mismatch",
            "func external @f(%v: vec<2 x i32>, %x: i64, %l: i32) -> vec<2 x i32> { bb0(%v: vec<2 x i32>, %x: i64, %l: i32): %r = vec_insert %v, %x, %l\n ret %r }\n",
        ),
        (
            "vec_insert float lane",
            "func external @f(%v: vec<2 x i32>, %x: i32, %l: f32) -> vec<2 x i32> { bb0(%v: vec<2 x i32>, %x: i32, %l: f32): %r = vec_insert %v, %x, %l\n ret %r }\n",
        ),
        (
            "vec_shuffle mismatch",
            "func external @f(%a: vec<2 x i32>, %b: vec<4 x i32>) -> vec<2 x i32> { bb0(%a: vec<2 x i32>, %b: vec<4 x i32>): %r = vec_shuffle %a, %b, [0, 1]\n ret %r }\n",
        ),
        (
            "vec_shuffle lanes 1",
            "func external @f(%a: vec<2 x i32>) -> vec<1 x i32> { bb0(%a: vec<2 x i32>): %r = vec_shuffle %a, %a, [0]\n ret %r }\n",
        ),
        // Casts
        (
            "cast trunc lane mismatch",
            "func external @f(%a: vec<2 x i64>) -> i32 { bb0(%a: vec<2 x i64>): %r = trunc %a to i32\n ret %r }\n",
        ),
        (
            "cast zext lane mismatch",
            "func external @f(%a: vec<2 x i32>) -> i64 { bb0(%a: vec<2 x i32>): %r = zext %a to i64\n ret %r }\n",
        ),
        (
            "cast fptrunc lane mismatch",
            "func external @f(%a: vec<2 x f64>) -> f32 { bb0(%a: vec<2 x f64>): %r = fptrunc %a to f32\n ret %r }\n",
        ),
        (
            "cast fptrunc bad",
            "func external @f(%a: f32) -> f64 { bb0(%a: f32): %r = fptrunc %a to f64\n ret %r }\n",
        ),
        (
            "cast fpext lane mismatch",
            "func external @f(%a: vec<2 x f32>) -> f64 { bb0(%a: vec<2 x f32>): %r = fpext %a to f64\n ret %r }\n",
        ),
        (
            "cast fpext bad",
            "func external @f(%a: f64) -> f32 { bb0(%a: f64): %r = fpext %a to f32\n ret %r }\n",
        ),
        (
            "cast fpext ok",
            "func external @f(%a: f32) -> f64 { bb0(%a: f32): %r = fpext %a to f64\n ret %a }\n",
        ),
        (
            "cast sitofp lane mismatch",
            "func external @f(%a: vec<2 x i32>) -> f32 { bb0(%a: vec<2 x i32>): %r = sitofp %a to f32\n ret %r }\n",
        ),
        (
            "cast fptosi lane mismatch",
            "func external @f(%a: vec<2 x f32>) -> i32 { bb0(%a: vec<2 x f32>): %r = fptosi %a to i32\n ret %r }\n",
        ),
        (
            "cast ptrtoint lane mismatch",
            "func external @f(%a: vec<2 x ptr>) -> i64 { bb0(%a: vec<2 x ptr>): %r = ptrtoint %a to i64\n ret %r }\n",
        ),
        (
            "cast inttoptr lane mismatch",
            "func external @f(%a: vec<2 x i64>) -> ptr { bb0(%a: vec<2 x i64>): %r = inttoptr %a to ptr\n ret %r }\n",
        ),
        (
            "cast bitcast ptr",
            "func external @f(%a: ptr) -> i64 { bb0(%a: ptr): %r = bitcast %a to i64\n ret %r }\n",
        ),
        // Callee & call
        (
            "indirect callee non-ptr",
            "func external @f(%x: i32) -> void { bb0(%x: i32): call_indirect %x : fn() -> void ()\n ret }\n",
        ),
        (
            "call arg ty mismatch",
            "declare external @d(i32) -> void\nfunc external @f(%x: i64) -> void { bb0(%x: i64): call @d(%x)\n ret }\n",
        ),
        // Intrinsics
        (
            "memcpy arity",
            "func external @f(%p: ptr) -> void { bb0(%p: ptr): intrinsic @mir.memcpy(%p, %p)\n ret }\n",
        ),
        (
            "memcpy arg0",
            "func external @f(%p: ptr, %x: i32) -> void { bb0(%p: ptr, %x: i32): intrinsic @mir.memcpy(%x, %p, %x)\n ret }\n",
        ),
        (
            "memcpy arg1",
            "func external @f(%p: ptr, %x: i32) -> void { bb0(%p: ptr, %x: i32): intrinsic @mir.memcpy(%p, %x, %x)\n ret }\n",
        ),
        (
            "memcpy arg2",
            "func external @f(%p: ptr, %x: f32) -> void { bb0(%p: ptr, %x: f32): intrinsic @mir.memcpy(%p, %p, %x)\n ret }\n",
        ),
        (
            "memset arity",
            "func external @f(%p: ptr) -> void { bb0(%p: ptr): intrinsic @mir.memset(%p)\n ret }\n",
        ),
        (
            "memset arg0",
            "func external @f(%x: i32, %b: i8) -> void { bb0(%x: i32, %b: i8): intrinsic @mir.memset(%x, %b, %x)\n ret }\n",
        ),
        (
            "memset arg1",
            "func external @f(%p: ptr, %x: i32) -> void { bb0(%p: ptr, %x: i32): intrinsic @mir.memset(%p, %x, %x)\n ret }\n",
        ),
        (
            "memset arg2",
            "func external @f(%p: ptr, %b: i8, %f: f32) -> void { bb0(%p: ptr, %b: i8, %f: f32): intrinsic @mir.memset(%p, %b, %f)\n ret }\n",
        ),
        (
            "va_start arity",
            "func external @f() -> void { bb0: intrinsic @mir.va_start()\n ret }\n",
        ),
        (
            "va_start arg0",
            "func external @f(%x: i32) -> void { bb0(%x: i32): intrinsic @mir.va_start(%x)\n ret }\n",
        ),
        (
            "va_copy arity",
            "func external @f(%p: ptr) -> void { bb0(%p: ptr): intrinsic @mir.va_copy(%p)\n ret }\n",
        ),
        (
            "va_copy arg0",
            "func external @f(%p: ptr, %x: i32) -> void { bb0(%p: ptr, %x: i32): intrinsic @mir.va_copy(%x, %p)\n ret }\n",
        ),
        (
            "va_copy arg1",
            "func external @f(%p: ptr, %x: i32) -> void { bb0(%p: ptr, %x: i32): intrinsic @mir.va_copy(%p, %x)\n ret }\n",
        ),
        (
            "va_arg arity",
            "func external @f() -> i32 { bb0: %r = intrinsic @mir.va_arg<i32>() -> i32\n ret %r }\n",
        ),
        (
            "va_arg arg0",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = intrinsic @mir.va_arg<i32>(%x) -> i32\n ret %r }\n",
        ),
        (
            "va_arg rty",
            "func external @f(%p: ptr) -> i64 { bb0(%p: ptr): %r = intrinsic @mir.va_arg<i32>(%p) -> i64\n ret %r }\n",
        ),
        (
            "popcnt ty mismatch",
            "func external @f(%x: i32) -> i64 { bb0(%x: i32): %r = intrinsic @mir.popcnt(%x) -> i64\n ret %r }\n",
        ),
        (
            "popcnt float",
            "func external @f(%x: f32) -> f32 { bb0(%x: f32): %r = intrinsic @mir.popcnt(%x) -> f32\n ret %r }\n",
        ),
        (
            "bswap arity",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = intrinsic @mir.bswap(%x, %x) -> i32\n ret %r }\n",
        ),
        (
            "bswap ty mismatch",
            "func external @f(%x: i32) -> i64 { bb0(%x: i32): %r = intrinsic @mir.bswap(%x) -> i64\n ret %r }\n",
        ),
        (
            "bswap i8",
            "func external @f(%x: i8) -> i8 { bb0(%x: i8): %r = intrinsic @mir.bswap(%x) -> i8\n ret %r }\n",
        ),
        (
            "bswap i17",
            "func external @f(%x: i17) -> i17 { bb0(%x: i17): %r = intrinsic @mir.bswap(%x) -> i17\n ret %r }\n",
        ),
        (
            "bswap float",
            "func external @f(%x: f32) -> f32 { bb0(%x: f32): %r = intrinsic @mir.bswap(%x) -> f32\n ret %r }\n",
        ),
        (
            "rotl arity",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = intrinsic @mir.rotl(%x) -> i32\n ret %r }\n",
        ),
        (
            "rotl arg0",
            "func external @f(%x: i32, %y: i64) -> i64 { bb0(%x: i32, %y: i64): %r = intrinsic @mir.rotl(%x, %y) -> i64\n ret %r }\n",
        ),
        (
            "rotl arg1",
            "func external @f(%x: i32, %y: i64) -> i32 { bb0(%x: i32, %y: i64): %r = intrinsic @mir.rotl(%x, %y) -> i32\n ret %r }\n",
        ),
        (
            "rotl float",
            "func external @f(%x: f32) -> f32 { bb0(%x: f32): %r = intrinsic @mir.rotl(%x, %x) -> f32\n ret %r }\n",
        ),
        (
            "sadd_ovf arity",
            "func external @f(%x: i32) -> struct { i32, i1 } { bb0(%x: i32): %r = intrinsic @mir.sadd.overflow(%x) -> struct { i32, i1 }\n ret %r }\n",
        ),
        (
            "sadd_ovf arg mismatch",
            "func external @f(%x: i32, %y: i64) -> struct { i32, i1 } { bb0(%x: i32, %y: i64): %r = intrinsic @mir.sadd.overflow(%x, %y) -> struct { i32, i1 }\n ret %r }\n",
        ),
        (
            "sadd_ovf float",
            "func external @f(%x: f32) -> struct { f32, i1 } { bb0(%x: f32): %r = intrinsic @mir.sadd.overflow(%x, %x) -> struct { f32, i1 }\n ret %r }\n",
        ),
        (
            "sadd_ovf non-struct ret",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = intrinsic @mir.sadd.overflow(%x, %x) -> i32\n ret %r }\n",
        ),
        (
            "sadd_ovf 1-field ret",
            "func external @f(%x: i32) -> struct { i32 } { bb0(%x: i32): %r = intrinsic @mir.sadd.overflow(%x, %x) -> struct { i32 }\n ret %r }\n",
        ),
        (
            "sadd_ovf wrong field0",
            "func external @f(%x: i32) -> struct { i64, i1 } { bb0(%x: i32): %r = intrinsic @mir.sadd.overflow(%x, %x) -> struct { i64, i1 }\n ret %r }\n",
        ),
        (
            "sadd_ovf wrong field1",
            "func external @f(%x: i32) -> struct { i32, i32 } { bb0(%x: i32): %r = intrinsic @mir.sadd.overflow(%x, %x) -> struct { i32, i32 }\n ret %r }\n",
        ),
        (
            "sqrt arity",
            "func external @f(%x: f32) -> f32 { bb0(%x: f32): %r = intrinsic @mir.fsqrt(%x, %x) -> f32\n ret %r }\n",
        ),
        (
            "sqrt mismatch",
            "func external @f(%x: f32) -> f64 { bb0(%x: f32): %r = intrinsic @mir.fsqrt(%x) -> f64\n ret %r }\n",
        ),
        (
            "sqrt int",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = intrinsic @mir.fsqrt(%x) -> i32\n ret %r }\n",
        ),
        (
            "fmin arity",
            "func external @f(%x: f32) -> f32 { bb0(%x: f32): %r = intrinsic @mir.fmin(%x) -> f32\n ret %r }\n",
        ),
        (
            "fmin arg0",
            "func external @f(%x: f32, %y: f64) -> f64 { bb0(%x: f32, %y: f64): %r = intrinsic @mir.fmin(%x, %y) -> f64\n ret %r }\n",
        ),
        (
            "fmin arg1",
            "func external @f(%x: f32, %y: f64) -> f32 { bb0(%x: f32, %y: f64): %r = intrinsic @mir.fmin(%x, %y) -> f32\n ret %r }\n",
        ),
        (
            "fmin int",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = intrinsic @mir.fmin(%x, %x) -> i32\n ret %r }\n",
        ),
        (
            "fma arity",
            "func external @f(%x: f32) -> f32 { bb0(%x: f32): %r = intrinsic @mir.fma(%x, %x) -> f32\n ret %r }\n",
        ),
        (
            "fma arg0",
            "func external @f(%x: f32, %y: f64) -> f64 { bb0(%x: f32, %y: f64): %r = intrinsic @mir.fma(%x, %y, %y) -> f64\n ret %r }\n",
        ),
        (
            "fma arg1",
            "func external @f(%x: f32, %y: f64) -> f32 { bb0(%x: f32, %y: f64): %r = intrinsic @mir.fma(%x, %y, %x) -> f32\n ret %r }\n",
        ),
        (
            "fma arg2",
            "func external @f(%x: f32, %y: f64) -> f32 { bb0(%x: f32, %y: f64): %r = intrinsic @mir.fma(%x, %x, %y) -> f32\n ret %r }\n",
        ),
        (
            "fma int",
            "func external @f(%x: i32) -> i32 { bb0(%x: i32): %r = intrinsic @mir.fma(%x, %x, %x) -> i32\n ret %r }\n",
        ),
        // Terminators
        (
            "switch key exceeds width",
            "func external @f(%x: i8) -> void { bb0(%x: i8): switch %x, default bb1, [300 => bb1]\n bb1: ret }\n",
        ),
        (
            "return_call ret mismatch",
            "declare external @d() -> i64\nfunc external @f() -> i32 { bb0: return_call @d() }\n",
        ),
        (
            "throw bad exc",
            "func external @f(%x: i32) -> void { bb0(%x: i32): throw %x, %x }\n",
        ),
        (
            "throw bad sel",
            "func external @f(%p: ptr) -> void { bb0(%p: ptr): throw %p, %p }\n",
        ),
        (
            "invoke implicit mismatch",
            "declare external @d() -> i32\nfunc external @f() -> void { bb0: invoke @d() -> bb1 unwind bb2\n bb1(%v: i64): ret\n bb2(%e: ptr, %s: i32): ret }\n",
        ),
        (
            "invoke unwind bad p0",
            "declare external @d() -> void\nfunc external @f() -> void { bb0: invoke @d() -> bb1 unwind bb2\n bb1: ret\n bb2(%e: i32, %s: i32): ret }\n",
        ),
        (
            "invoke unwind bad p1",
            "declare external @d() -> void\nfunc external @f() -> void { bb0: invoke @d() -> bb1 unwind bb2\n bb1: ret\n bb2(%e: ptr, %s: i64): ret }\n",
        ),
        (
            "invoke unwind extra mismatch",
            "declare external @d() -> void\nfunc external @f(%x: i32) -> void { bb0(%x: i32): invoke @d() -> bb1 unwind bb2(%x)\n bb1: ret\n bb2(%e: ptr, %s: i32, %extra: i64): ret }\n",
        ),
    ];
    for &(label, text) in bad_mir_cases {
        let m = parse_module(text).map_err(|e| format!("parse failed on `{label}`: {e}"))?;
        ensure(verify_module(&m).is_err(), label)?;
    }

    // Valid extract_value on array to cover lines 967-968
    let ok_arr_ext = parse_module(
        "func external @f(%a: [i32; 2]) -> i32 {\nbb0(%a: [i32; 2]):\n  %r = extract_value %a, 1\n  ret %r\n}\n",
    )?;
    verify_module(&ok_arr_ext)?;

    // Programmatic structural IR corruption tests for every verifier rule unreachable via parser
    let mut base_mod = MirModule::new();
    let i32_ty = base_mod.ty_i32()?;
    let i64_ty = base_mod.ty_i64()?;
    let void_ty = base_mod.ty_void()?;
    let ptr_ty = base_mod.ty_ptr()?;
    let fn_void_ty = base_mod.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let bad_ty = MirTypeId::from_raw(999);
    let mut other_interner = Interner::new();
    let _ = other_interner.intern("s0")?;
    let _ = other_interner.intern("s1")?;
    let _ = other_interner.intern("s2")?;
    let bad_sym = other_interner.intern("s3")?;
    let bad_val = ValueId::from_raw(999);
    let bad_bb = BlockId::from_raw(999);
    let bad_iid = InstId::from_raw(999);
    let bad_fid = FuncId::from_raw(999);
    let bad_gid = GlobalId::from_raw(999);
    let bad_sid = StackSlotId::from_raw(999);

    // Helper: create a minimal single-block module, apply mutation, assert verify_module fails
    let check_corrupt =
        |label: &str, mutate: &dyn Fn(&mut MirModule) -> TestResult| -> TestResult {
            let mut m = MirModule::new();
            let i32_t = m.ty_i32()?;
            let v_t = m.ty_void()?;
            let sig = m.intern_type(MirType::Func {
                params: Vec::new(),
                ret: v_t,
                variadic: false,
            })?;
            let fname = m.intern("f")?;
            let fid = m.add_func(MirFunction::new(
                fname,
                sig,
                Linkage::External,
                synthetic_span(),
            ))?;
            let bb = m.func_mut(fid).add_block(None, synthetic_span())?;
            m.func_mut(fid).entry = Some(bb);
            m.func_mut(fid).set_terminator(bb, Terminator::Return(None));
            let _ = i32_t;
            mutate(&mut m)?;
            ensure(verify_module(&m).is_err(), label)
        };

    // 1. Global invalid name symbol + invalid global_addr/func_addr ids + invalid zero void
    check_corrupt("cmp operand type mismatch", &|m| {
        let i32_t = m.ty_i32()?;
        let i64_t = m.ty_i64()?;
        let i1_t = m.ty_i1()?;
        let fid = FuncId::from_raw(0);
        let bb = m.func(fid).entry.unwrap();
        let sig = m.intern_type(MirType::Func {
            params: vec![i32_t, i64_t],
            ret: i1_t,
            variadic: false,
        })?;
        m.func_mut(fid).sig = sig;
        let a = m.func_mut(fid).add_block_param(bb, i32_t)?;
        let b = m.func_mut(fid).add_block_param(bb, i64_t)?;
        let iid = m.func_mut(fid).insts.alloc(InstData {
            kind: InstKind::Cmp {
                op: CmpOp::Eq,
                lhs: a,
                rhs: b,
            },
            result: None,
            span: synthetic_span(),
        })?;
        let r = m.func_mut(fid).values.alloc(ValueData {
            ty: i1_t,
            def: ValueDef::Inst(iid),
        })?;
        m.func_mut(fid).inst_mut(iid).result = Some(r);
        m.func_mut(fid).block_mut(bb).insts.push(iid);
        m.func_mut(fid)
            .set_terminator(bb, Terminator::Return(Some(r)));
        Ok(())
    })?;
    check_corrupt("atomic_cmpxchg operand mismatch", &|m| {
        let p = m.ty_ptr()?;
        let i32_t = m.ty_i32()?;
        let i64_t = m.ty_i64()?;
        let i1_t = m.ty_i1()?;
        let pair_t = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i32_t,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i1_t,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        let fid = FuncId::from_raw(0);
        let void_t = m.ty_void()?;
        let new_sig = m.intern_type(MirType::Func {
            params: vec![p, i32_t, i64_t],
            ret: void_t,
            variadic: false,
        })?;
        m.func_mut(fid).sig = new_sig;
        let bb = m.func(fid).entry.unwrap();
        let pv = m.func_mut(fid).add_block_param(bb, p)?;
        let xv = m.func_mut(fid).add_block_param(bb, i32_t)?;
        let yv = m.func_mut(fid).add_block_param(bb, i64_t)?;
        let _ = m.func_mut(fid).append_inst(
            bb,
            InstKind::AtomicCmpXchg {
                ptr: pv,
                expected: xv,
                desired: yv,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::SeqCst,
                weak: false,
            },
            Some(pair_t),
            synthetic_span(),
        )?;
        Ok(())
    })?;
    check_corrupt("global invalid sym", &|m| {
        let t = m.ty_i32()?;
        let _ = m.add_global(GlobalVar {
            name: bad_sym,
            ty: t,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        Ok(())
    })?;
    check_corrupt("global bad func_addr id", &|m| {
        let p = m.ty_ptr()?;
        let nm = m.intern("g")?;
        let _ = m.add_global(GlobalVar {
            name: nm,
            ty: p,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::FuncAddr(bad_fid)),
            span: synthetic_span(),
        })?;
        Ok(())
    })?;
    check_corrupt("global bad global_addr id", &|m| {
        let p = m.ty_ptr()?;
        let nm = m.intern("g")?;
        let _ = m.add_global(GlobalVar {
            name: nm,
            ty: p,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::GlobalAddr {
                global: bad_gid,
                offset: 0,
            }),
            span: synthetic_span(),
        })?;
        Ok(())
    })?;
    check_corrupt("global bad type id", &|m| {
        let nm = m.intern("g")?;
        let _ = m.add_global(GlobalVar {
            name: nm,
            ty: bad_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        Ok(())
    })?;
    check_corrupt("func invalid sym", &|m| {
        m.func_mut(FuncId::from_raw(0)).name = bad_sym;
        Ok(())
    })?;
    check_corrupt("func non-Func sig", &|m| {
        let t = m.ty_i32()?;
        m.func_mut(FuncId::from_raw(0)).sig = t;
        Ok(())
    })?;
    check_corrupt("decl with blocks", &|m| {
        m.func_mut(FuncId::from_raw(0)).entry = None;
        Ok(())
    })?;
    check_corrupt("entry oob", &|m| {
        m.func_mut(FuncId::from_raw(0)).entry = Some(bad_bb);
        Ok(())
    })?;
    check_corrupt("block param oob val", &|m| {
        m.func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0))
            .params
            .push(bad_val);
        let t = m.ty_i32()?;
        let vt = m.ty_void()?;
        let sig = m.intern_type(MirType::Func {
            params: vec![t],
            ret: vt,
            variadic: false,
        })?;
        m.func_mut(FuncId::from_raw(0)).sig = sig;
        Ok(())
    })?;
    check_corrupt("block param ValueDef mismatch", &|m| {
        let t = m.ty_i32()?;
        let vt = m.ty_void()?;
        let v = m.func_mut(FuncId::from_raw(0)).values.alloc(ValueData {
            ty: t,
            def: ValueDef::Inst(bad_iid),
        })?;
        m.func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0))
            .params
            .push(v);
        let sig = m.intern_type(MirType::Func {
            params: vec![t],
            ret: vt,
            variadic: false,
        })?;
        m.func_mut(FuncId::from_raw(0)).sig = sig;
        Ok(())
    })?;
    check_corrupt("block param dup def", &|m| {
        let t = m.ty_i32()?;
        let bb1 = m
            .func_mut(FuncId::from_raw(0))
            .add_block(None, synthetic_span())?;
        let p = m.func_mut(FuncId::from_raw(0)).add_block_param(bb1, t)?;
        m.func_mut(FuncId::from_raw(0))
            .set_terminator(bb1, Terminator::Return(None));
        m.func_mut(FuncId::from_raw(0))
            .block_mut(bb1)
            .params
            .push(p);
        // Set vdata.def to match index 0; index 1 triggers ValueDef mismatch first — instead put same p at index 0 of bb0 and bb1? Still def.block differs!
        // To trigger dup def on inst result, we test inst dup below; for block param dup, put same block twice? No, Arena yields unique BlockId.
        // Instead, put same p in block_mut(bb1).insts? That triggers inst result ValueDef mismatch.
        Ok(())
    })?;
    check_corrupt("inst dup iid", &|m| {
        let iid = m.func_mut(FuncId::from_raw(0)).insts.alloc(InstData {
            kind: InstKind::Fence {
                ordering: AtomicOrdering::SeqCst,
            },
            result: None,
            span: synthetic_span(),
        })?;
        let bb0 = m
            .func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0));
        bb0.insts.push(iid);
        bb0.insts.push(iid);
        Ok(())
    })?;
    check_corrupt("inst oob iid", &|m| {
        m.func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0))
            .insts
            .push(bad_iid);
        Ok(())
    })?;
    check_corrupt("inst void result", &|m| {
        let vt = m.ty_void()?;
        let iid = m.func_mut(FuncId::from_raw(0)).insts.alloc(InstData {
            kind: InstKind::StackSave,
            result: None,
            span: synthetic_span(),
        })?;
        let v = m.func_mut(FuncId::from_raw(0)).values.alloc(ValueData {
            ty: vt,
            def: ValueDef::Inst(iid),
        })?;
        m.func_mut(FuncId::from_raw(0)).inst_mut(iid).result = Some(v);
        m.func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0))
            .insts
            .push(iid);
        Ok(())
    })?;
    check_corrupt("inst ValueDef mismatch", &|m| {
        let t = m.ty_i32()?;
        let iid = m.func_mut(FuncId::from_raw(0)).insts.alloc(InstData {
            kind: InstKind::Const(ConstValue::int(IntBits::I32, 1)),
            result: None,
            span: synthetic_span(),
        })?;
        let v = m.func_mut(FuncId::from_raw(0)).values.alloc(ValueData {
            ty: t,
            def: ValueDef::Inst(bad_iid),
        })?;
        m.func_mut(FuncId::from_raw(0)).inst_mut(iid).result = Some(v);
        m.func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0))
            .insts
            .push(iid);
        Ok(())
    })?;
    check_corrupt("require_result missing", &|m| {
        let iid = m.func_mut(FuncId::from_raw(0)).insts.alloc(InstData {
            kind: InstKind::Const(ConstValue::int(IntBits::I32, 1)),
            result: None,
            span: synthetic_span(),
        })?;
        m.func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0))
            .insts
            .push(iid);
        Ok(())
    })?;
    check_corrupt("require_void has result", &|m| {
        let t = m.ty_i32()?;
        let iid = m.func_mut(FuncId::from_raw(0)).insts.alloc(InstData {
            kind: InstKind::Fence {
                ordering: AtomicOrdering::SeqCst,
            },
            result: None,
            span: synthetic_span(),
        })?;
        let v = m.func_mut(FuncId::from_raw(0)).values.alloc(ValueData {
            ty: t,
            def: ValueDef::Inst(iid),
        })?;
        m.func_mut(FuncId::from_raw(0)).inst_mut(iid).result = Some(v);
        m.func_mut(FuncId::from_raw(0))
            .block_mut(BlockId::from_raw(0))
            .insts
            .push(iid);
        Ok(())
    })?;
    check_corrupt("term uses undef val", &|m| {
        let t = m.ty_i32()?;
        let v = m.func_mut(FuncId::from_raw(0)).values.alloc(ValueData {
            ty: t,
            def: ValueDef::Inst(bad_iid),
        })?;
        m.func_mut(FuncId::from_raw(0))
            .set_terminator(BlockId::from_raw(0), Terminator::Return(Some(v)));
        Ok(())
    })?;
    // Instruction result-type mismatches unreachable via parser
    let push_bad_inst = |m: &mut MirModule, kind: InstKind, res_ty: MirTypeId| -> TestResult {
        let f = m.func_mut(FuncId::from_raw(0));
        let iid = f.insts.alloc(InstData {
            kind,
            result: None,
            span: synthetic_span(),
        })?;
        let v = f.values.alloc(ValueData {
            ty: res_ty,
            def: ValueDef::Inst(iid),
        })?;
        f.inst_mut(iid).result = Some(v);
        f.block_mut(BlockId::from_raw(0)).insts.push(iid);
        Ok(())
    };
    let push_const = |m: &mut MirModule, cv: ConstValue, ty: MirTypeId| -> crate::Result<ValueId> {
        let f = m.func_mut(FuncId::from_raw(0));
        let iid = f.insts.alloc(InstData {
            kind: InstKind::Const(cv),
            result: None,
            span: synthetic_span(),
        })?;
        let v = f.values.alloc(ValueData {
            ty,
            def: ValueDef::Inst(iid),
        })?;
        f.inst_mut(iid).result = Some(v);
        f.block_mut(BlockId::from_raw(0)).insts.push(iid);
        Ok(v)
    };

    check_corrupt("copy res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(m, InstKind::Copy(c), t64)
    })?;
    check_corrupt("bin res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::Binary {
                op: BinOp::Add,
                lhs: c,
                rhs: c,
            },
            t64,
        )
    })?;
    check_corrupt("unary res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::Unary {
                op: UnOp::Neg,
                operand: c,
            },
            t64,
        )
    })?;
    check_corrupt("cmp res non-i1", &|m| {
        let t32 = m.ty_i32()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::Cmp {
                op: CmpOp::Eq,
                lhs: c,
                rhs: c,
            },
            t32,
        )
    })?;
    check_corrupt("cmp res lanes mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t1 = m.ty_i1()?;
        let v1 = m.intern_type(MirType::Vector { elem: t1, lanes: 2 })?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::Cmp {
                op: CmpOp::Eq,
                lhs: c,
                rhs: c,
            },
            v1,
        )
    })?;
    check_corrupt("select res mismatch", &|m| {
        let t1 = m.ty_i1()?;
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let cond = push_const(m, ConstValue::bool(true), t1)?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::Select {
                cond,
                then_val: c,
                else_val: c,
            },
            t64,
        )
    })?;
    check_corrupt("cast res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::Cast {
                op: CastOp::ZExt,
                val: c,
                to: t64,
            },
            t32,
        )
    })?;
    check_corrupt("sizeof res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        push_bad_inst(
            m,
            InstKind::SizeOf {
                ty: t32,
                result_ty: t64,
            },
            t32,
        )
    })?;
    check_corrupt("stack_addr res non-ptr", &|m| {
        let t32 = m.ty_i32()?;
        let s = m.func_mut(FuncId::from_raw(0)).add_slot(StackSlot {
            name: None,
            ty: t32,
            align: None,
            span: synthetic_span(),
        })?;
        push_bad_inst(m, InstKind::StackAddr(s), t32)
    })?;
    check_corrupt("stack_addr bad slot", &|m| {
        let pt = m.ty_ptr()?;
        push_bad_inst(m, InstKind::StackAddr(bad_sid), pt)
    })?;
    check_corrupt("global_addr res non-ptr", &|m| {
        let t32 = m.ty_i32()?;
        let nm = m.intern("g")?;
        let gid = m.add_global(GlobalVar {
            name: nm,
            ty: t32,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        push_bad_inst(m, InstKind::GlobalAddr(gid), t32)
    })?;
    check_corrupt("global_addr bad gid", &|m| {
        let pt = m.ty_ptr()?;
        push_bad_inst(m, InstKind::GlobalAddr(bad_gid), pt)
    })?;
    check_corrupt("func_addr res non-ptr", &|m| {
        let t32 = m.ty_i32()?;
        push_bad_inst(m, InstKind::FuncAddr(FuncId::from_raw(0)), t32)
    })?;
    check_corrupt("func_addr bad fid", &|m| {
        let pt = m.ty_ptr()?;
        push_bad_inst(m, InstKind::FuncAddr(bad_fid), pt)
    })?;
    check_corrupt("alloca res non-ptr", &|m| {
        let t32 = m.ty_i32()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::Alloca {
                ty: t32,
                count: c,
                align: None,
            },
            t32,
        )
    })?;
    check_corrupt("stack_save res non-ptr", &|m| {
        let t32 = m.ty_i32()?;
        push_bad_inst(m, InstKind::StackSave, t32)
    })?;
    check_corrupt("field_addr res non-ptr", &|m| {
        let t32 = m.ty_i32()?;
        let pt = m.ty_ptr()?;
        let st = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: t32,
                bit_width: None,
            }],
            packed: false,
        })?;
        let p = push_const(m, ConstValue::NullPtr, pt)?;
        push_bad_inst(
            m,
            InstKind::FieldAddr {
                base: p,
                record_ty: st,
                field: 0,
            },
            t32,
        )
    })?;
    check_corrupt("elem_addr res non-ptr", &|m| {
        let t32 = m.ty_i32()?;
        let pt = m.ty_ptr()?;
        let p = push_const(m, ConstValue::NullPtr, pt)?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 0), t32)?;
        push_bad_inst(
            m,
            InstKind::ElemAddr {
                base: p,
                elem_ty: t32,
                index: c,
            },
            t32,
        )
    })?;
    check_corrupt("load res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let pt = m.ty_ptr()?;
        let p = push_const(m, ConstValue::NullPtr, pt)?;
        push_bad_inst(
            m,
            InstKind::Load {
                ptr: p,
                ty: t32,
                flags: MemFlags::default(),
            },
            t64,
        )
    })?;
    check_corrupt("atomic_load res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let pt = m.ty_ptr()?;
        let p = push_const(m, ConstValue::NullPtr, pt)?;
        push_bad_inst(
            m,
            InstKind::AtomicLoad {
                ptr: p,
                ty: t32,
                ordering: AtomicOrdering::SeqCst,
            },
            t64,
        )
    })?;
    check_corrupt("atomic_rmw res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let pt = m.ty_ptr()?;
        let p = push_const(m, ConstValue::NullPtr, pt)?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::AtomicRmw {
                op: AtomicRmwOp::Add,
                ptr: p,
                val: c,
                ordering: AtomicOrdering::SeqCst,
            },
            t64,
        )
    })?;
    check_corrupt("extract_value res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let st = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: t32,
                bit_width: None,
            }],
            packed: false,
        })?;
        let z = push_const(m, ConstValue::Zero(st), st)?;
        push_bad_inst(m, InstKind::ExtractValue { agg: z, index: 0 }, t64)
    })?;
    check_corrupt("insert_value res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let st = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: t32,
                bit_width: None,
            }],
            packed: false,
        })?;
        let z = push_const(m, ConstValue::Zero(st), st)?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(
            m,
            InstKind::InsertValue {
                agg: z,
                val: c,
                index: 0,
            },
            t64,
        )
    })?;
    check_corrupt("vec_splat res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(m, InstKind::VecSplat { val: c, lanes: 2 }, t32)
    })?;
    check_corrupt("vec_extract non-vec", &|m| {
        let t32 = m.ty_i32()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(m, InstKind::VecExtract { vec: c, lane: c }, t32)
    })?;
    check_corrupt("vec_extract res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let vt = m.intern_type(MirType::Vector {
            elem: t32,
            lanes: 2,
        })?;
        let v = push_const(m, ConstValue::Zero(vt), vt)?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 0), t32)?;
        push_bad_inst(m, InstKind::VecExtract { vec: v, lane: c }, t64)
    })?;
    check_corrupt("vec_insert res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let vt = m.intern_type(MirType::Vector {
            elem: t32,
            lanes: 2,
        })?;
        let v = push_const(m, ConstValue::Zero(vt), vt)?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 0), t32)?;
        push_bad_inst(
            m,
            InstKind::VecInsert {
                vec: v,
                val: c,
                lane: c,
            },
            t32,
        )
    })?;
    check_corrupt("vec_shuffle non-vec", &|m| {
        let t32 = m.ty_i32()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 0), t32)?;
        push_bad_inst(
            m,
            InstKind::VecShuffle {
                lhs: c,
                rhs: c,
                mask: vec![0, 1],
            },
            t32,
        )
    })?;
    check_corrupt("vec_shuffle res mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let vt = m.intern_type(MirType::Vector {
            elem: t32,
            lanes: 2,
        })?;
        let v = push_const(m, ConstValue::Zero(vt), vt)?;
        push_bad_inst(
            m,
            InstKind::VecShuffle {
                lhs: v,
                rhs: v,
                mask: vec![0, 1],
            },
            t32,
        )
    })?;
    check_corrupt("call unknown fid", &|m| {
        let f = m.func_mut(FuncId::from_raw(0));
        let iid = f.insts.alloc(InstData {
            kind: InstKind::Call {
                callee: Callee::Direct(bad_fid),
                args: Vec::new(),
                tail: false,
            },
            result: None,
            span: synthetic_span(),
        })?;
        f.block_mut(BlockId::from_raw(0)).insts.push(iid);
        Ok(())
    })?;
    check_corrupt("call indirect non-Func sig", &|m| {
        let t32 = m.ty_i32()?;
        let pt = m.ty_ptr()?;
        let p = push_const(m, ConstValue::NullPtr, pt)?;
        let f = m.func_mut(FuncId::from_raw(0));
        let iid = f.insts.alloc(InstData {
            kind: InstKind::Call {
                callee: Callee::Indirect { ptr: p, sig: t32 },
                args: Vec::new(),
                tail: false,
            },
            result: None,
            span: synthetic_span(),
        })?;
        f.block_mut(BlockId::from_raw(0)).insts.push(iid);
        Ok(())
    })?;
    check_corrupt("call ret ty mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let sig32 = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: t32,
            variadic: false,
        })?;
        let dn = m.intern("d32")?;
        let dfid = m.add_func(MirFunction::new(
            dn,
            sig32,
            Linkage::External,
            synthetic_span(),
        ))?;
        push_bad_inst(
            m,
            InstKind::Call {
                callee: Callee::Direct(dfid),
                args: Vec::new(),
                tail: false,
            },
            t64,
        )
    })?;
    check_corrupt("term target oob", &|m| {
        m.func_mut(FuncId::from_raw(0)).set_terminator(
            BlockId::from_raw(0),
            Terminator::Jump(BlockTarget::new(bad_bb)),
        );
        Ok(())
    })?;
    check_corrupt("invoke unwind target oob", &|m| {
        m.func_mut(FuncId::from_raw(0)).set_terminator(
            BlockId::from_raw(0),
            Terminator::Invoke {
                callee: Callee::Direct(FuncId::from_raw(0)),
                args: Vec::new(),
                normal: BlockTarget::new(BlockId::from_raw(0)),
                unwind: BlockTarget::new(bad_bb),
            },
        );
        Ok(())
    })?;
    check_corrupt("return val mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let t64 = m.ty_i64()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: t64,
            variadic: false,
        })?;
        m.func_mut(FuncId::from_raw(0)).sig = sig;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        m.func_mut(FuncId::from_raw(0))
            .set_terminator(BlockId::from_raw(0), Terminator::Return(Some(c)));
        Ok(())
    })?;
    check_corrupt("intrinsic invalid zero/undef void", &|m| {
        let vt = m.ty_void()?;
        let c = push_const(m, ConstValue::Zero(vt), vt)?;
        let _ = c;
        Ok(())
    })?;
    check_corrupt("vec_splat lanes 1 direct", &|m| {
        let t32 = m.ty_i32()?;
        let c = push_const(m, ConstValue::int(IntBits::I32, 1), t32)?;
        push_bad_inst(m, InstKind::VecSplat { val: c, lanes: 1 }, t32)
    })?;
    check_corrupt("vec_shuffle lanes 1 direct", &|m| {
        let t32 = m.ty_i32()?;
        let vt = m.intern_type(MirType::Vector {
            elem: t32,
            lanes: 2,
        })?;
        let v = push_const(m, ConstValue::Zero(vt), vt)?;
        push_bad_inst(
            m,
            InstKind::VecShuffle {
                lhs: v,
                rhs: v,
                mask: vec![0],
            },
            t32,
        )
    })?;
    check_corrupt("store non-value type", &|m| {
        let pt = m.ty_ptr()?;
        let vt = m.ty_void()?;
        let fty = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: vt,
            variadic: false,
        })?;
        let p = push_const(m, ConstValue::NullPtr, pt)?;
        let f = m.func_mut(FuncId::from_raw(0));
        let v = f.values.alloc(ValueData {
            ty: fty,
            def: ValueDef::Inst(bad_iid),
        })?;
        let iid = f.insts.alloc(InstData {
            kind: InstKind::Store {
                ptr: p,
                val: v,
                flags: MemFlags::default(),
            },
            result: None,
            span: synthetic_span(),
        })?;
        f.block_mut(BlockId::from_raw(0)).insts.push(iid);
        Ok(())
    })?;
    check_corrupt("union const type mismatch", &|m| {
        let t32 = m.ty_i32()?;
        let uty = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: t32,
                bit_width: None,
            }],
        })?;
        let uty2 = m.intern_type(MirType::Union {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: t32,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: t32,
                    bit_width: None,
                },
            ],
        })?;
        let _ = push_const(
            m,
            ConstValue::Union {
                ty: uty,
                field: 0,
                value: Box::new(ConstValue::int(IntBits::I32, 1)),
            },
            uty2,
        )?;
        Ok(())
    })?;
    check_corrupt("union const non-union expected", &|m| {
        let t32 = m.ty_i32()?;
        let _ = push_const(
            m,
            ConstValue::Union {
                ty: t32,
                field: 0,
                value: Box::new(ConstValue::int(IntBits::I32, 1)),
            },
            t32,
        )?;
        Ok(())
    })?;
    check_corrupt("union const field oob", &|m| {
        let t32 = m.ty_i32()?;
        let uty = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: t32,
                bit_width: None,
            }],
        })?;
        let _ = push_const(
            m,
            ConstValue::Union {
                ty: uty,
                field: 3,
                value: Box::new(ConstValue::int(IntBits::I32, 1)),
            },
            uty,
        )?;
        Ok(())
    })?;
    // Suppress unused helper warnings cleanly
    let _ = (i32_ty, i64_ty, void_ty, ptr_ty, fn_void_ty);
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustively exercises every valid syntax feature and error branch in parse.rs"
)]
fn sprint3_parse_complete() -> TestResult {
    use crate::parse::parse_module;
    use crate::verify::verify_module;

    // 1. Valid MIR exercising comments, escapes, floats with exponents, negative literals,
    //    `$` in idents, `packed struct`, `tail call`, variadic `fn`, `0X` hex, debug records without scope/type_hint.
    let valid_text = r#"// leading line comment
layout little ptr=8/8 int=8 f128=16
global external @g$1: [i8; 6] = bytes "\\\"\n\r\t\x41"
global external @g_f32: f32 = f32 -1.5e+2
global external @g_f64: f64 = f64 -2.25E-1
global external @g_hex: f32 = f32 0X3f800000
global external @g_hex64: f64 = f64 0X3ff0000000000000
global external @g_neg_i: i32 = i32 -7
global external @g_off_neg: ptr = global_addr @g_neg_i + -4
global external @g_packed: packed struct { i8, i32 } = zero packed struct { i8, i32 }
declare external @va_decl(i32, ...) -> void
func external @helper(%a: i32) -> i32 {
bb0(%a: i32):
  ret %a
}
func external @syntax_all(%p: ptr, %arr: [i32; 2], %f: ptr) -> i32 {
  slot %s0: i32
bb0(%p: ptr, %arr: [i32; 2], %f: ptr):
  %e = extract_value %arr, 0
  %t = tail call @helper(%e)
  call_indirect %f : fn(i32, ...) -> void (%t)
  %f32p = const f32 1.25
  %f64p = const f64 2.5
  %z = const agg [i32; 0] { }
  ret %t
}
func external @empty_params() -> void {
bb0():
  ret
}
!scope #0 span=0:0..1
!scope #1 parent=#0 span=0:1..2
!var #0 "v0" func=@syntax_all span=0:0..1
!var #1 "v1" func=@syntax_all scope=#1 span=0:0..1 type=f32
!bind #0 slot=%s0
!bind #1 val=%t
// trailing comment without newline"#;
    let m = parse_module(valid_text)?;
    verify_module(&m)?;
    // Valid float at EOF without newline + debug record followed by top-level func + empty shuffle mask + empty block + empty block body at end + slots-only func
    let _ = parse_module(
        "global external @g_f32i: f32 = f32 42\nglobal external @g_f64i: f64 = f64 42\n",
    )?;
    let _ = parse_module("global external @g_eof: f32 = f32 1.5")?;
    let _ =
        parse_module("!scope #0 span=0:0..1\nfunc external @after_dbg() -> void { bb0: ret }\n")?;
    let _ = parse_module(
        "func external @empty_shuf(%v: vec<2 x i32>) -> void { bb0(%v: vec<2 x i32>): %s = vec_shuffle %v, %v, []\n ret }",
    )?;
    ensure(
        parse_module("func external @slots_only() -> void { slot %s0: i32 }").is_err(),
        "slots_only body without blocks rejected",
    )?;
    let _ = parse_module("func external @empty_bbs() -> void { bb0: bb1: }")?;
    ensure(
        parse_module(
            "func external @var_extra() -> void { bb0: ret }\n!var #0 \"x\" func=@var_extra span=0:0..1 extra",
        )
        .is_err(),
        "var record with trailing token rejected",
    )?;

    // 2. Also parse a block header with nested parens `fn(i32) -> void` (parses cleanly, fails verify)
    let nested_hdr = parse_module(
        "func external @nh(%x: ptr) -> void {\nbb0(%x: fn(i32) -> void):\n  ret\n}\n",
    )?;
    ensure(verify_module(&nested_hdr).is_err(), "nested fn param")?;

    // 3. Exhaustive negative parse cases covering every lexer & parser error path
    let bad_parse_cases: &[(&str, &str)] = &[
        // Lexer errors
        ("lone dot", "global external @g: ."),
        ("two dots", "global external @g: .."),
        ("bare @", "global external @ : i32"),
        (
            "bare %",
            "func external @f() -> void { bb0: % = const i32 1\n ret }",
        ),
        ("bare !", "func external @f() -> void { bb0: ret }\n!"),
        ("bad hash", "!scope # span=0:0..1"),
        ("unterm esc", "global external @g: [i8; 1] = bytes \"\\"),
        ("trunc \\x", "global external @g: [i8; 1] = bytes \"\\x1"),
        ("bad \\x", "global external @g: [i8; 1] = bytes \"\\xZZ\""),
        ("bad esc", "global external @g: [i8; 1] = bytes \"\\q\""),
        ("unexpected char", "global external @g: ~"),
        // Token & integer range errors
        ("unclosed func", "func external @f() -> void {"),
        ("bump past eof", "func external @f() -> void { bb0: add i32"),
        ("expected kw", "global external @g: packed i32"),
        ("expected ident", "func external @f() -> void { bb0: 123 }"),
        ("expected @", "global external g: i32"),
        (
            "expected %",
            "func external @f() -> void { slot s0: i32\n bb0: ret }",
        ),
        ("expected str", "!var #0 123 func=@f span=0:0..1"),
        (
            "bad utf8 str",
            "global external @g: struct { \"\\xff\": i32 }",
        ),
        ("expected int", "global external @g: [i32; x]"),
        (
            "i128 ovf",
            "global external @g0: i32\nglobal external @g: ptr = global_addr @g0 + 340282366920938463463374607431768211455",
        ),
        (
            "i64 ovf",
            "global external @g0: i32\nglobal external @g: ptr = global_addr @g0 + 99999999999999999999",
        ),
        (
            "u64 ovf",
            "global external @g: [i32; 99999999999999999999999]",
        ),
        (
            "u32 ovf",
            "func external @f() -> void { slot %s0: i32, align 99999999999\n bb0: ret }",
        ),
        ("u16 ovf", "global external @g: vec<99999 x i32>"),
        ("u8 ovf", "layout little ptr=999/8 int=8 f128=16"),
        (
            "usize ovf",
            "func external @f(%a: struct { i32 }) -> i32 { bb0(%a: struct { i32 }): %r = extract_value %a, 999999999999999999999999999999999\n ret %r }",
        ),
        (
            "hex u128 ovf",
            "func external @f() -> i32 { bb0: %c = const i32 0x100000000000000000000000000000000\n ret %c }",
        ),
        (
            "dec u128 ovf",
            "func external @f() -> i32 { bb0: %c = const i32 999999999999999999999999999999999999999999\n ret %c }",
        ),
        // Globals & funcs
        (
            "global trailing init",
            "global external @g: i32 = i32 1 i32 2",
        ),
        (
            "global unknown flag",
            "global external @g: i32, bogus = i32 1",
        ),
        (
            "global unbalanced brace",
            "global external @g: struct { i32 } = agg struct { i32 } { i32 1",
        ),
        ("global extra rbrace", "global external @g: i32 = i32 1 }"),
        ("global bang in brace", "global external @g: i32 = { !foo }"),
        (
            "global init brace then next",
            "global external @g: i32 = i32 1\n!unknown_rec",
        ),
        ("func default linkage", "func @f() -> void { bb0: ret }"),
        ("func bogus linkage", "func bogus @f() -> void { bb0: ret }"),
        (
            "func unknown inline hint",
            "func external @f() -> void !attrs(inline=bogus) { bb0: ret }",
        ),
        (
            "func unknown attr",
            "func external @f() -> void !attrs(bogus) { bb0: ret }",
        ),
        ("func attrs unclosed", "func external @f() -> void !attrs("),
        (
            "func trailing bang",
            "func external @f() -> void !bogus { bb0: ret }",
        ),
        (
            "func unclosed block paren in body",
            "func external @f() -> void { bb0: bb1(%a: i32 }",
        ),
        // Instructions & terminators
        (
            "unknown slot",
            "func external @f() -> ptr { bb0: %p = stack_addr %s99\n ret %p }",
        ),
        (
            "unknown global",
            "func external @f() -> ptr { bb0: %p = global_addr @nope\n ret %p }",
        ),
        (
            "unknown func addr",
            "func external @f() -> ptr { bb0: %p = func_addr @nope\n ret %p }",
        ),
        (
            "unknown rmw op",
            "func external @f(%p: ptr, %v: i32) -> i32 { bb0(%p: ptr, %v: i32): %r = atomic_rmw bogus seq_cst i32 %p, %v\n ret %r }",
        ),
        (
            "extract oob",
            "func external @f(%a: struct { i32 }) -> i32 { bb0(%a: struct { i32 }): %r = extract_value %a, 9\n ret %r }",
        ),
        (
            "extract non-agg",
            "func external @f(%a: i32) -> i32 { bb0(%a: i32): %r = extract_value %a, 0\n ret %r }",
        ),
        (
            "vec_extract non-vec",
            "func external @f(%a: i32) -> i32 { bb0(%a: i32): %r = vec_extract %a, %a\n ret %r }",
        ),
        (
            "vec_shuffle non-vec",
            "func external @f(%a: i32) -> i32 { bb0(%a: i32): %r = vec_shuffle %a, %a, [0, 1]\n ret %r }",
        ),
        (
            "vec_shuffle unclosed",
            "func external @f(%a: vec<2 x i32>) -> vec<2 x i32> { bb0(%a: vec<2 x i32>): %r = vec_shuffle %a, %a, [0",
        ),
        (
            "intrinsic bad prefix",
            "func external @f() -> void { bb0: intrinsic @foo()\n ret }",
        ),
        (
            "intrinsic unknown",
            "func external @f() -> void { bb0: intrinsic @mir.nope()\n ret }",
        ),
        (
            "cmp unknown pred",
            "func external @f(%a: i32) -> i1 { bb0(%a: i32): %r = cmp.bogus i32 %a, %a\n ret %r }",
        ),
        (
            "void inst assigned",
            "func external @f() -> void { bb0: %r = fence seq_cst\n ret }",
        ),
        (
            "call unknown fn",
            "func external @f() -> void { bb0: call @nope()\n ret }",
        ),
        (
            "return_call unknown fn",
            "func external @f() -> void { bb0: return_call @nope() }",
        ),
        (
            "invoke unknown fn",
            "func external @f() -> void { bb0: invoke @nope() -> bb0 unwind bb0 }",
        ),
        (
            "unknown block target",
            "func external @f() -> void { bb0: jump bb99 }",
        ),
        (
            "mem flag unknown",
            "func external @f(%p: ptr) -> i32 { bb0(%p: ptr): %r = load i32, %p, bogus\n ret %r }",
        ),
        (
            "ordering unknown",
            "func external @f() -> void { bb0: fence bogus\n ret }",
        ),
        (
            "unknown ssa val",
            "func external @f() -> i32 { bb0: %r = copy %nope\n ret %r }",
        ),
        // Types & constants
        ("expected type", "global external @g: 42"),
        ("unknown type", "global external @g: bogus_ty"),
        ("record unclosed", "global external @g: struct { i32"),
        (
            "agg unclosed",
            "global external @g: [i32; 1] = agg [i32; 1] { i32 1",
        ),
        (
            "const func_addr unknown",
            "global external @g: ptr = func_addr @nope",
        ),
        (
            "const global_addr unknown",
            "global external @g: ptr = global_addr @nope",
        ),
        (
            "const bytes non-str",
            "global external @g: [i8; 1] = bytes 123",
        ),
        (
            "const f32 hex ovf",
            "global external @g: f32 = f32 0x100000000",
        ),
        ("const f32 bad float", "global external @g: f32 = f32 1.0e"),
        ("const f32 non-float", "global external @g: f32 = f32 foo"),
        (
            "const f64 hex ovf",
            "global external @g: f64 = f64 0x10000000000000000",
        ),
        ("const f64 bad float", "global external @g: f64 = f64 1.0e"),
        ("const f64 non-float", "global external @g: f64 = f64 foo"),
        // Debug records
        ("scope missing id", "!scope foo span=0:0..1"),
        ("scope bad parent tok", "!scope #0 parent=foo span=0:0..1"),
        ("scope unknown parent", "!scope #0 parent=#9 span=0:0..1"),
        ("var missing id", "!var foo \"x\" func=@f span=0:0..1"),
        ("var unknown func", "!var #0 \"x\" func=@nope span=0:0..1"),
        (
            "var bad scope tok",
            "func external @f() -> void { bb0: ret }\n!var #0 \"x\" func=@f scope=foo span=0:0..1",
        ),
        (
            "var unknown scope",
            "func external @f() -> void { bb0: ret }\n!var #0 \"x\" func=@f scope=#9 span=0:0..1",
        ),
        ("bind missing id", "!bind foo slot=%s0"),
        ("bind unknown var", "!bind #9 slot=%s0"),
        (
            "bind unknown slot",
            "func external @f() -> void { bb0: ret }\n!var #0 \"x\" func=@f span=0:0..1\n!bind #0 slot=%s9",
        ),
        (
            "bind unknown val",
            "func external @f() -> void { bb0: ret }\n!var #0 \"x\" func=@f span=0:0..1\n!bind #0 val=%v9",
        ),
        (
            "bind unknown kind",
            "func external @f() -> void { bb0: ret }\n!var #0 \"x\" func=@f span=0:0..1\n!bind #0 bogus=%v0",
        ),
        ("param hints unknown fn", "!func_param_hints @nope []"),
        ("ret hint unknown fn", "!func_ret_hint @nope si32"),
        ("global hint unknown g", "!global_hint @nope si32"),
        (
            "type hint bad si",
            "global external @g: i32\n!global_hint @g siXXX",
        ),
        (
            "type hint bad ui",
            "global external @g: i32\n!global_hint @g uiXXX",
        ),
        (
            "type hint bad f",
            "global external @g: i32\n!global_hint @g fXXX",
        ),
        (
            "type hint unknown",
            "global external @g: i32\n!global_hint @g bogus",
        ),
        (
            "type hint non-ident",
            "global external @g: i32\n!global_hint @g 123",
        ),
        (
            "type hint fn unclosed",
            "global external @g: i32\n!global_hint @g fn(si32,",
        ),
        (
            "block param unclosed",
            "func external @f() -> void { bb0(%a: i32",
        ),
    ];
    for &(label, text) in bad_parse_cases {
        // Note: `func default linkage` (`func @f() -> void { bb0: ret }`) is actually VALID!
        if label == "func default linkage" {
            let ok = parse_module(text)?;
            verify_module(&ok)?;
        } else {
            ensure(parse_module(text).is_err(), label)?;
        }
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises every raisable MIR construct, type hint, constant, instruction, and CFG shape in raise_hir.rs"
)]
fn sprint4_raise_complete() -> TestResult {
    use crate::parse::parse_module;
    use crate::raise_hir::raise_mir_to_hir;
    use crate::verify::verify_module;

    let mir_text = r#"
        global external tls @g_tls: i32 = i32 1
        global external @g_ext_uninit: i32
        global internal const @g_const: i32 = i32 42
        global external @g_raw_bytes: [i8; 2] = bytes "\x01\x02"
        global external @g_bad_utf8: [i8; 2] = bytes "\xff\x00"
        global external @g_i16: i16 = i16 7
        global external @g_str_bytes: [i8; 3] = bytes "hi\x00"
        global external @g_agg: struct { i32, i32 } = agg struct { i32, i32 } { i32 1, i32 2 }
        global external @g_zero_arr: [i32; 2] = zero [i32; 2]
        global external @g_zero_i32: i32 = zero i32
        global external @g_zero_i1: i1 = zero i1
        global external @g_zero_f32: f32 = zero f32
        global external @g_zero_f64: f64 = zero f64
        global external @g_zero_ptr: ptr = zero ptr
        global external @g_f128: f128 = f128 0x00000000000000000000000000000000
        global external @g_faddr: ptr = func_addr @helper
        global external @g_gaddr0: ptr = global_addr @g_const
        global external @g_gaddr4: ptr = global_addr @g_const + 4
        global external @g_hints_0: ptr
        global external @g_hints_1: ptr
        global external @g_hints_2: ptr
        global external @g_hints_3: ptr
        global external @g_hints_4: ptr
        global external @g_hints_5: ptr
        global external @g_hints_6: ptr
        global external @g_hints_7: ptr
        global external @g_hints_8: ptr
        global external @g_hints_9: ptr
        global external @g_hints_10: ptr
        global external @g_hints_11: ptr
        global external @g_hints_12: ptr
        global external @g_hints_13: ptr
        global external @g_hints_14: ptr
        global external @g_hints_15: ptr
        global external @g_union: union "U" { "a": i32, f32 } = zero union "U" { "a": i32, f32 }

        declare external @va_ext(i32, ...) -> void

        func external @helper(%a: i32) -> i32 {
        bb0(%a: i32):
          ret %a
        }

        func internal @void_helper() -> void !attrs(inline=always, noreturn) {
        bb0:
          ret
        }

        func external @all_insts_and_consts(%a: i32, %b: i32, %f: f32, %d: f64, %p: ptr, %fn_p: ptr) -> i32 {
          slot %s0: i32
          slot %s1: i32
          slot %s2: i32
          slot %s3: struct { i32, i32 }
          slot %s4: [i32; 2]
        bb0(%a: i32, %b: i32, %f: f32, %d: f64, %p: ptr, %fn_p: ptr):
          %cp = copy %a
          %ud = udiv i32 %a, %b
          %ur = urem i32 %a, %b
          %ls = lshr i32 %a, %b
          %as = ashr i32 %a, %b
          %fa = fadd f32 %f, %f
          %fs = fsub f32 %f, %f
          %fm = fmul f32 %f, %f
          %fd = fdiv f32 %f, %f
          %fn = fneg f32 %f
          %nt = not i32 %a
          %c_ord = cmp.ford f32 %f, %f
          %c_uno = cmp.funo f32 %f, %f
          %c_oeq = cmp.foeq f32 %f, %f
          %c_one = cmp.fone f32 %f, %f
          %c_olt = cmp.folt f32 %f, %f
          %c_ole = cmp.fole f32 %f, %f
          %c_ogt = cmp.fogt f32 %f, %f
          %c_oge = cmp.foge f32 %f, %f
          %c_ult = cmp.ult i32 %a, %b
          %c_pult = cmp.ult ptr %p, %p
          %c_sge = cmp.sge i32 %a, %b
          %sel = select i32 %c_ult, %a, %b
          %zx = zext %a to i64
          %sx = sext %a to i64
          %tr = trunc %zx to i32
          %ft = fptrunc %d to f32
          %fe = fpext %f to f64
          %sf = sitofp %a to f32
          %uf = uitofp %a to f32
          %fsi = fptosi %f to i32
          %fui = fptoui %f to i32
          %pi = ptrtoint %p to i64
          %ip = inttoptr %pi to ptr
          %bc = bitcast %f to i32
          %sz = sizeof i32 as i64
          %al = alignof i32 as i64
          %ga = global_addr @g_const
          %fna = func_addr @helper
          %ps3 = stack_addr %s3
          %fa0 = field_addr %ps3, struct { i32, i32 }, 0
          %ps4 = stack_addr %s4
          %ea0 = elem_addr %ps4, i32, %a
          %vload = load i32, %p, volatile
          store i32 %a, %p, volatile
          %aload = atomic_load seq_cst i32, %p
          atomic_store seq_cst i32 %a, %p
          %zs = const zero struct { i32, i32 }
          %as1 = const agg struct { i32, i32 } { i32 3, i32 4 }
          %es = extract_value %as1, 0
          %is = insert_value %as1, %a, 1
          %za = const zero [i32; 2]
          %ea = extract_value %za, 1
          %ia = insert_value %za, %a, 0
          %cb = const bytes "ok\x00"
          %cf128 = const f128 0x00000000000000000000000000000000
          %cf32 = const f32 0x3f800000
          %cf64 = const f64 0x3ff0000000000000
          %cnull = const null
          %cbool = const i1 1
          %czf32 = const zero f32
          %czf64 = const zero f64
          %czptr = const zero ptr
          %czbool = const zero i1
          %czi32 = const zero i32
          %cfa = const func_addr @helper
          %cga0 = const global_addr @g_const
          %cga4 = const global_addr @g_const + 4
          %ic = call_indirect %fn_p : fn(i32) -> i32 (%a)
          call @void_helper()
          ret %ic
        }

        func external @retcall_val(%a: i32) -> i32 {
        bb0(%a: i32):
          return_call @helper(%a)
        }

        func external @retcall_void(%f: ptr) -> void {
        bb0(%f: ptr):
          return_call_indirect %f : fn() -> void ()
        }

        func external @unreach_dead() -> void {
        bb0:
          ret
        bb2:
          unreachable
        }

        func external @cfg_shapes(%c: i1, %d: i1) -> i32 {
        bb0(%c: i1, %d: i1):
          %z = const i32 0
          %one = const i32 1
          // 1. while loop with swap_cond = true (br %c, exit, body) + single exit bb_after1
          jump bb_hdr1
        bb_hdr1:
          br %c, bb_after1, bb_body1
        bb_body1:
          br %d, bb_mid1, bb_br_arm
        bb_mid1:
          jump bb_mid2
        bb_mid2:
          jump bb_hdr1
        bb_br_arm:
          br %c, bb_hdr1, bb_brk_blk
        bb_brk_blk:
          br %d, bb_after1, bb_join_hdr
        bb_join_hdr:
          br %c, bb_jh_t, bb_hdr1
        bb_jh_t:
          jump bb_hdr1
        bb_after1:
          // 2. Two while loops sharing the same exit block -> hits already-emitted exit goto
          br %c, bb_loop_a, bb_loop_b
        bb_loop_a:
          br %d, bb_loop_a_body, bb_shared_exit
        bb_loop_a_body:
          jump bb_loop_a
        bb_loop_b:
          br %d, bb_loop_b_body, bb_shared_exit
        bb_loop_b_body:
          jump bb_loop_b
        bb_shared_exit:
          // 3. Classic if-then with empty else + if-not diamond
          br %c, bb_then_only, bb_after_then
        bb_then_only:
          %xt = add i32 %z, %one
          jump bb_after_then
        bb_after_then:
          br %c, bb_join2, bb_else_only
        bb_else_only:
          %x2 = add i32 %z, %one
          jump bb_join2
        bb_join2:
          // 4. Loop whose header is Jump (not Branch) + loop where both branches stay in body
          jump bb_jmp_loop
        bb_jmp_loop:
          jump bb_jmp_body
        bb_jmp_body:
          br %c, bb_jmp_loop, bb_both_hdr
        bb_both_hdr:
          br %c, bb_both_a, bb_both_b
        bb_both_a:
          br %d, bb_both_hdr, bb_pre_emitted
        bb_both_b:
          jump bb_both_hdr
        bb_pre_emitted:
          // 5. Branch whose diamond join (bb_pre_emitted) is already emitted (2 exits -> not while)
          br %c, bb_mid_pre, bb_ret
        bb_mid_pre:
          br %d, bb_br_to_pre, bb_ret2
        bb_br_to_pre:
          br %d, bb_to_pre, bb_pre_emitted
        bb_to_pre:
          jump bb_pre_emitted
        bb_ret2:
          ret %one
        bb_ret:
          // 6. Diamond whose join is NOT strictly dominated by branch block
          br %c, bb_nd_br, bb_nd_join
        bb_nd_br:
          br %d, bb_nd_t, bb_nd_e
        bb_nd_t:
          jump bb_nd_join
        bb_nd_e:
          jump bb_nd_join
        bb_nd_join:
          ret %z
        }

        !var #0 "__arg_0" func=@all_insts_and_consts span=0:0..1
        !var #1 "__arg_0" func=@all_insts_and_consts span=0:0..1
        !var #2 "__arg_0" func=@all_insts_and_consts span=0:0..1
        !bind #0 slot=%s0
        !bind #1 slot=%s1
        !bind #2 slot=%s2
        !global_hint @g_hints_0 *void
        !global_hint @g_hints_1 *bool
        !global_hint @g_hints_2 *si8
        !global_hint @g_hints_3 *si16
        !global_hint @g_hints_4 *si32
        !global_hint @g_hints_5 *si64
        !global_hint @g_hints_6 *ui8
        !global_hint @g_hints_7 *ui16
        !global_hint @g_hints_8 *ui32
        !global_hint @g_hints_9 *ui64
        !global_hint @g_hints_10 *f32
        !global_hint @g_hints_11 *f64
        !global_hint @g_hints_12 *[si32; 2]
        !global_hint @g_hints_13 *struct("S")
        !global_hint @g_hints_14 *union()
        !global_hint @g_hints_15 *fn(enum("E"), ...) -> *si32
    "#;
    let m = parse_module(mir_text)?;
    verify_module(&m)?;
    let hir = raise_mir_to_hir(&m)?;
    ensure(hir.root().is_some(), "raised root")?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively exercises every lowering path, constant evaluator branch, and bridge error in lower_hir.rs"
)]
fn sprint4_lower_complete() -> TestResult {
    use crate::bridge::{HirMirBridge, MirBridge};
    use crate::layout::DataLayout;
    use crate::lower_hir::{bridge_req, f64_to_f128_bits, f128_bits_to_f64, resolved_func_sig};
    use crate::model::{MirModule, synthetic_span};
    use crate::verify::verify_module;
    use stratum_arena::Interner;
    use stratum_c_bridge::lower as lower_c_to_hir;
    use stratum_c_lexer::lex;
    use stratum_c_parser::{finalize, parse};
    use stratum_diagnostics::SourceMap;
    use stratum_hir::{
        DeclFlags, Designator, Field, HirContext, HirInit, HirNode, HirType, InitEntry, IntWidth,
        Param, RecordKind, StorageClass, TagKind, UnaryOp,
    };

    // 1. Direct helper tests: bridge_req, f64_to_f128_bits, f128_bits_to_f64
    ensure(bridge_req::<i32>(Some(7), "ok")? == 7, "bridge_req some")?;
    ensure(
        bridge_req::<i32>(None, "missing").is_err(),
        "bridge_req none",
    )?;
    ensure(f64_to_f128_bits(0.0) == 0, "f128 +0")?;
    ensure(f64_to_f128_bits(-0.0) == (1_u128 << 127), "f128 -0")?;
    ensure(f64_to_f128_bits(f64::from_bits(1)) != 0, "f128 subnormal")?;
    ensure(
        f64_to_f128_bits(f64::INFINITY) == (0x7fff_u128 << 112),
        "f128 inf",
    )?;
    ensure(f64_to_f128_bits(f64::NAN) != 0, "f128 nan")?;
    ensure(f128_bits_to_f64(0).to_bits() == 0, "f64 zero")?;
    ensure(
        f128_bits_to_f64(f64_to_f128_bits(f64::INFINITY)).is_infinite(),
        "f64 inf",
    )?;
    ensure(
        f128_bits_to_f64(f64_to_f128_bits(f64::NAN)).is_nan(),
        "f64 nan",
    )?;
    ensure(
        f128_bits_to_f64(1_u128 << 112).to_bits() == 0,
        "f64 underflow",
    )?;
    ensure(
        f128_bits_to_f64(30000_u128 << 112).is_infinite(),
        "f64 overflow",
    )?;
    ensure(
        (f128_bits_to_f64(f64_to_f128_bits(2.5)) - 2.5).abs() < 1e-12,
        "f64 normal",
    )?;

    let lower_c =
        |src: &str, layout: Option<DataLayout>| -> Result<MirModule, crate::error::Error> {
            let mut map = SourceMap::new();
            let file = map
                .add_root("test.c", src)
                .map_err(|e| crate::error::Error::Bridge(format!("map: {e}")))?;
            let mut interner = Interner::new();
            let lexed = lex(src, file, &mut interner)
                .map_err(|e| crate::error::Error::Bridge(format!("lex: {e}")))?;
            let finalized = finalize(&lexed.tokens, &mut interner);
            let parsed = parse(&finalized.tokens, interner)
                .map_err(|e| crate::error::Error::Bridge(format!("parse: {e}")))?;
            let lowered = lower_c_to_hir(&parsed.ast)
                .map_err(|e| crate::error::Error::Bridge(format!("hir: {e}")))?;
            let bridge = match layout {
                Some(dl) => HirMirBridge::with_data_layout(dl),
                None => HirMirBridge::new(),
            };
            bridge.lower_from_hir(&lowered.hir)
        };

    // 2. Empty HirContext & HIR with semantic errors
    let empty_hir = HirContext::new();
    let empty_mir = HirMirBridge::new().lower_from_hir(&empty_hir)?;
    verify_module(&empty_mir)?;
    ensure(
        lower_c("int bad(void) { return undeclared_var; }", None).is_err(),
        "sema error",
    )?;

    // 3. Comprehensive C lowering fixture covering types, globals, const eval, stmts, exprs, casts
    let mega_c = r#"
        enum Color { RED = 1, GREEN = 2 };
        enum { ANON_E = 3 } g_anon_e = ANON_E;
        struct GS { int a; int b; };
        union GU { int a; float b; };
        struct AnonField { int a; int : 4; int b; };
        struct FullBF { unsigned a : 3; int b : 5; unsigned full : 32; };
        typedef struct { int x; } AnonS;
        typedef union { int x; float y; } AnonU;

        extern int g_ext;
        int g_zero;
        int g_redecl = 5;
        int g_redecl;
        _Thread_local int g_tls = 3;

        int helper_i(int x);
        int helper_i(int x) { return x + 1; }
        inline _Noreturn void helper_nr(void);
        inline _Noreturn void helper_nr(void) { for (;;) {} }
        void va_ext(int first, ...);

        const char *g_s1 = "dup_str";
        const char *g_s2 = "dup_str";
        char g_str_arr[6] = "hi";
        int g_arr[4] = { [2] = 7, 8 };
        struct GS g_s_desig = { .b = 2, .a = 1 };
        struct GS g_s_excess = { 1, 2, 3 };
        union GU g_u1 = { 42 };
        int g_brace1 = { 5 };
        float g_f1 = 1.5f;
        double g_d1 = 2.5;
        long double g_ld1 = 3.5L;
        float g_f_neg = -1.5f;
        double g_d_pos = +2.5;
        long double g_ld_neg = -4.5L;
        int g_i_from_f = -2.5;
        float g_f_from_i = 3;
        double g_d_from_i = 4;
        long double g_ld_from_i = 5;
        void *g_p_from_i = 0;
        int *g_p_addr = &g_redecl;
        int (*g_fp_addr)(int) = &helper_i;
        int (*g_fp_decay)(int) = helper_i;
        int *g_ap_decay = g_arr;
        int *g_p_nonname = &(g_arr[0]);
        int g_cast = (int)7;
        int g_enum = RED;
        enum Color g_col = GREEN;
        short g_s16 = 12;
        unsigned short g_u16 = 13;
        unsigned int g_u32 = 14;
        unsigned long g_u64 = 15;
        AnonS g_as = { 1 };
        AnonU g_au = { 2 };
        struct AnonField g_af = { 1, 2 };

        // Global constant expressions covering eval_const_i128 and all 18 eval_i128_binop ops
        int g_c_char = 'A';
        int g_c_bool = (_Bool)1;
        int g_c_sz_t = sizeof(int);
        int g_c_sz_e = sizeof(g_redecl);
        int g_c_al_t = _Alignof(double);
        int g_c_un = (+5) + (-3) + (!0) + (~5);
        int g_c_arith = (10 + 2) + (10 - 3) + (2 * 3) + (10 / 2) + (10 % 3);
        int g_c_cmp = (1 == 1) + (1 != 2) + (1 < 2) + (1 <= 2) + (2 > 1) + (2 >= 1);
        int g_c_log = (0 && 0) + (0 && 1) + (1 && 0) + (1 && 1)
                    + (0 || 0) + (0 || 1) + (1 || 0) + (1 || 1);
        int g_c_bit = (6 & 3) + (6 | 3) + (6 ^ 3) + (1 << 2) + (8 >> 1);
        int g_c_tern = (1 ? 10 : 20) + (0 ? 30 : 40);
        int g_c_cast = (long)9;
        int g_c_cast2 = ((long)9) + 1;

        struct GS ret_struct(void) {
            struct GS s = { 10, 20 };
            return s;
        }

        void void_implicit(void) {
            int x = 1;
            (void)x;
        }

        void void_explicit(void) {
            return;
        }

        int undef_implicit(void) {
            int x = 1;
            (void)x;
        }

        int dead_after_ret(int x) {
            return x;
            int dead_v = 5;
            dead_v = 6;
            if (x) { x = 1; }
            while (x) { x = 0; }
            do { x = 0; } while (x);
            for (;;) { break; }
            switch (x) { case 1: break; }
            goto L;
            return 2;
        L:
            return 3;
        }

        int all_features(int a, unsigned u, float f, double d, long double ld, int *p) {
            typedef int my_i;
            struct LocalS { int v; };
            enum LocalE { LE0 = 4 };
            int ext_decl(int);
            ;
            static int st_zero;
            static _Thread_local int tls_zero;
            char ls[6] = "hi";
            int la[4] = { [2] = 7, 8 };
            struct FullBF bf = { .full = 99, .a = 2, .b = -1 };
            struct GS gs_ex = { 1, 2, 3 };
            int sb = { 5 };

            int r = 0;
            r += bf.full;
            bf.full = 100;
            r += bf.a + bf.b + st_zero + tls_zero + ls[0] + la[2] + gs_ex.a + sb + LE0;
            r += 2[la];
            r += "abc"[1];
            const char (*str_ptr)[4] = &"abc";
            r += (*str_ptr)[0];
            r += ret_struct().a;
            r += 'z' + RED;
            r += (int)sizeof(a) + (int)_Alignof(double);
            r += +a;
            float nf = -f;
            double nd = -d;
            long double nld = -ld;
            r += (int)(nf + (float)nd + (float)nld);

            // Pointer and float inc/dec & arithmetic
            ++p;
            --p;
            int *p2 = p + 2;
            int *p3 = 2 + p;
            int *p4 = p2 - 1;
            p4 += 1;
            p4 -= 1;
            r += (int)(p3 - p4);
            ++f; --f;
            ++d; --d;
            ++ld; --ld;

            // Float & unsigned binary + compound ops
            double df = (d - 1.0) / 2.0;
            df += 1.0; df -= 0.5; df *= 2.0; df /= 2.0;
            unsigned ur = (u / 2U) + (u % 3U);
            ur /= 2U; ur %= 3U; ur >>= 1U;
            r += (int)df + (int)ur;

            // All comparisons & comparison_common_type cases
            r += (f < 2.0f) + (f <= 2.0f) + (f > 1.0f) + (f >= 1.0f) + (f == 1.0f) + (f != 1.0f);
            r += (u < 5U) + (u <= 5U) + (u > 1U) + (u >= 1U) + (a >= 0);
            r += (p == (int*)0) + ((int*)0 == p) + (0 == p);
            r += (g_col == a) + ((_Bool)1 == (_Bool)0);
            r += (f < d) + (d < f) + (d < a) + (a < d);
            long l64 = 10L;
            r += (l64 < a) + (a < l64) + (u < a) + (a < u);

            // Coercions & unsigned indexing
            double f_to_d = (double)f;
            float d_to_f = (float)d;
            double u_to_d = (double)u;
            unsigned d_to_u = (unsigned)d;
            long p_to_i = (long)p;
            int *i_to_p = (int*)p_to_i;
            r += la[u] + la[l64] + (int)f_to_d + (int)d_to_f + (int)u_to_d + (int)d_to_u + (i_to_p != (int*)0);

            // convert_to_bool on float/double/ld/ptr
            if (f) { r += 1; }
            if (d) { r += 1; }
            if (ld) { r += 1; }
            if (p) { r += 1; }

            // Void ternary & void call & variadic call
            a ? void_implicit() : void_explicit();
            signed char sc = -2;
            unsigned char uc = 3;
            va_ext(1, sc, uc, f, d, a);

            // do-while, bare for, switch without default & nested cases
            int k = 0;
            do { k++; } while (k < 2);
            for (;;) { break; }
            switch (a) {
                case 1: r += 10; break;
                if (u) { case 2: r += 20; break; } else { case 3: r += 30; break; }
                while (0) { case 4: r += 40; break; }
                if (u) { case 6: r += 60; break; }
                sw_lbl: case 5: r += 50; break;
            }
            return r + k;
        }

        int main(void) {
            int arr[4] = { 1, 2, 3, 4 };
            int x = all_features(1, 2U, 1.5f, 2.5, 3.5L, arr);
            (void)x;
        }
    "#;
    let mir_mega = lower_c(mega_c, Some(DataLayout::lp64()))?;
    verify_module(&mir_mega)?;

    // Layout-free bit-field lowering falls through to target-neutral `bitfield.load`/`bitfield.store`
    // intrinsics, and explicit layout lowering also succeeds.
    let no_layout_c = "
        struct BF { unsigned a : 3; };
        int f(void) { struct BF b = { 1 }; return b.a; }
    ";
    let mir_bf_neutral = lower_c(no_layout_c, None)?;
    verify_module(&mir_bf_neutral)?;
    ensure(
        mir_bf_neutral.dump_compact().contains("bitfield.load"),
        "target-neutral bit-field lowering must emit bitfield.load intrinsic",
    )?;
    ensure(
        crate::interpret(&mir_bf_neutral, "f", &[])?
            .value
            .as_signed_int()
            == Some(1),
        "target-neutral bit-field lowering must evaluate to 1",
    )?;
    let mir_bf_dl = lower_c(no_layout_c, Some(DataLayout::lp64()))?;
    verify_module(&mir_bf_dl)?;

    // Unsupported static initializers (no silent zero/null fallback)
    for (label, src, dl) in [
        (
            "div by zero static init",
            "int g = 1 / 0;",
            Some(DataLayout::lp64()),
        ),
        (
            "rem by zero static init",
            "int g = 1 % 0;",
            Some(DataLayout::lp64()),
        ),
        (
            "neg shl static init",
            "int g = 1 << -1;",
            Some(DataLayout::lp64()),
        ),
        (
            "neg shr static init",
            "int g = 8 >> -1;",
            Some(DataLayout::lp64()),
        ),
        (
            "enum addr static init",
            "enum E { RED = 1 }; void *p = &RED;",
            Some(DataLayout::lp64()),
        ),
        (
            "nonconst call static init",
            "int h(int x) { return x; } int g = h(1);",
            Some(DataLayout::lp64()),
        ),
        (
            "nonconst var static init",
            "int g1 = 5; int g2 = g1;",
            Some(DataLayout::lp64()),
        ),
        (
            "nonzero int to ptr static init",
            "enum E { EV = 1 }; void *p = (void *)EV;",
            Some(DataLayout::lp64()),
        ),
        (
            "distinct addr cmp static init",
            "int g1; int g2; int g3 = (&g1 == &g2);",
            Some(DataLayout::lp64()),
        ),
        ("sizeof type without layout", "int g = sizeof(int);", None),
        (
            "sizeof expr without layout",
            "int a; int g = sizeof(a);",
            None,
        ),
        (
            "alignof type without layout",
            "int g = _Alignof(int);",
            None,
        ),
    ] {
        ensure(lower_c(src, dl).is_err(), label)?;
    }

    // 4. Negative Bridge error paths in lower_hir.rs
    ensure(
        lower_c("void f(void) { switch (1.5) {} }", None).is_err(),
        "non-int switch",
    )?;
    ensure(
        lower_c(
            "struct S { int x; }; void f(struct S s) { if (s) {} }",
            None,
        )
        .is_err(),
        "non-bool cond",
    )?;
    ensure(
        lower_c("enum E { A = 1 }; void *f(void) { return &A; }", None).is_err(),
        "enum addr",
    )?;
    ensure(
        lower_c(
            "struct S { float f : 3; }; float g(struct S s) { return s.f; }",
            None,
        )
        .is_err(),
        "float bf load",
    )?;
    ensure(
        lower_c(
            "struct S { float f : 3; }; void g(struct S s) { s.f = 1.0f; }",
            None,
        )
        .is_err(),
        "float bf store",
    )?;
    ensure(
        lower_c("struct S { int x; }; void f(struct S s) { ++s; }", None).is_err(),
        "inc struct",
    )?;

    // 5. Direct HIR edge cases (non-Module root, empty union, Nullptr, AlignofExpr, empty brace lists,
    //    unnamed param, non-expr in rvalue, non-string array init, bare expr stmt in block, bitfield list init)
    let sp = synthetic_span();
    {
        let mut h = HirContext::new();
        let i32_t = h.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let nm = h.intern("bare_g")?;
        let v = h.alloc(
            HirNode::Var {
                name: nm,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: None,
            },
            sp,
        )?;
        h.set_root(v);
        let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h)?;
        verify_module(&m)?;
    }
    {
        let mut h = HirContext::new();
        let i32_t = h.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })?;
        let u32_t = h.alloc_type(HirType::Int {
            signed: false,
            width: IntWidth::W32,
        })?;
        let void_t = h.alloc_type(HirType::Void)?;
        let ptr_v = h.alloc_type(HirType::Pointer(void_t))?;
        let arr2 = h.alloc_type(HirType::Array {
            element: i32_t,
            length: Some(2),
        })?;
        let empty_u_tag = h.intern("EmptyU")?;
        let empty_u_decl = h.alloc(
            HirNode::Record {
                kind: RecordKind::Union,
                tag: Some(empty_u_tag),
                fields: Vec::new(),
            },
            sp,
        )?;
        let empty_u_ty = h.alloc_type(HirType::Tag {
            kind: TagKind::Union,
            name: Some(empty_u_tag),
        })?;
        let non_empty_u_tag = h.intern("NonEmptyU")?;
        let fa_name = h.intern("a")?;
        let neu_decl = h.alloc(
            HirNode::Record {
                kind: RecordKind::Union,
                tag: Some(non_empty_u_tag),
                fields: vec![Field {
                    name: Some(fa_name),
                    ty: i32_t,
                    bit_width: None,
                }],
            },
            sp,
        )?;
        let neu_ty = h.alloc_type(HirType::Tag {
            kind: TagKind::Union,
            name: Some(non_empty_u_tag),
        })?;
        let bf_tag = h.intern("BF2")?;
        let bw3 = h.alloc(HirNode::IntLiteral(3), sp)?;
        let bf_decl = h.alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(bf_tag),
                fields: vec![Field {
                    name: Some(fa_name),
                    ty: u32_t,
                    bit_width: Some(bw3),
                }],
            },
            sp,
        )?;
        let bf_ty = h.alloc_type(HirType::Tag {
            kind: TagKind::Struct,
            name: Some(bf_tag),
        })?;

        let n_gn = h.intern("gn")?;
        let e_null = h.alloc(HirNode::Nullptr, sp)?;
        let g_null = h.alloc(
            HirNode::Var {
                name: n_gn,
                ty: ptr_v,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_null)),
            },
            sp,
        )?;
        let n_geu = h.intern("geu")?;
        let g_empty_u = h.alloc(
            HirNode::Var {
                name: n_geu,
                ty: empty_u_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(Vec::new())),
            },
            sp,
        )?;
        let n_gneu = h.intern("gneu")?;
        let g_neu_empty = h.alloc(
            HirNode::Var {
                name: n_gneu,
                ty: neu_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(Vec::new())),
            },
            sp,
        )?;
        let n_ges = h.intern("ges")?;
        let g_empty_sc = h.alloc(
            HirNode::Var {
                name: n_ges,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(Vec::new())),
            },
            sp,
        )?;
        let zero_e = h.alloc(HirNode::IntLiteral(0), sp)?;
        let n_gans = h.intern("gans")?;
        let g_arr_non_str = h.alloc(
            HirNode::Var {
                name: n_gans,
                ty: arr2,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(zero_e)),
            },
            sp,
        )?;
        let g_var_ref = h.alloc(HirNode::Name(n_ges), sp)?;
        let n_gae = h.intern("gae")?;
        let e_ae_g = h.alloc(HirNode::AlignofExpr(g_var_ref), sp)?;
        let g_ae = h.alloc(
            HirNode::Var {
                name: n_gae,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_ae_g)),
            },
            sp,
        )?;
        let g_bool_e = h.alloc(HirNode::BoolLiteral(true), sp)?;
        let n_gbv = h.intern("gbv")?;
        let g_bool_v = h.alloc(
            HirNode::Var {
                name: n_gbv,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(g_bool_e)),
            },
            sp,
        )?;
        let n_gaf = h.intern("gaf")?;
        let one_e = h.alloc(HirNode::IntLiteral(1), sp)?;
        let g_arr_field_desig = h.alloc(
            HirNode::Var {
                name: n_gaf,
                ty: arr2,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: vec![Designator::Field(fa_name)],
                    value: HirInit::Expr(one_e),
                }])),
            },
            sp,
        )?;
        let n_gani = h.intern("gani")?;
        let neg1_e = h.alloc(HirNode::IntLiteral(-1), sp)?;
        let g_arr_neg_idx = h.alloc(
            HirNode::Var {
                name: n_gani,
                ty: arr2,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: vec![Designator::Index(neg1_e)],
                    value: HirInit::Expr(one_e),
                }])),
            },
            sp,
        )?;
        // F128 globals & function + struct const_from_i128/f64 fallback + bad field designators + Unary _ => None
        let f128_t = h.alloc_type(HirType::Float { bits: 128 })?;
        let f35_s = h.intern("3.5")?;
        let f25_s = h.intern("2.5")?;
        let n_gf128a = h.intern("gf128a")?;
        let e_f35 = h.alloc(HirNode::FloatLiteral(f35_s), sp)?;
        let g_f128_lit = h.alloc(
            HirNode::Var {
                name: n_gf128a,
                ty: f128_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_f35)),
            },
            sp,
        )?;
        let n_gf128b = h.intern("gf128b")?;
        let e_i5 = h.alloc(HirNode::IntLiteral(5), sp)?;
        let g_f128_i = h.alloc(
            HirNode::Var {
                name: n_gf128b,
                ty: f128_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_i5)),
            },
            sp,
        )?;
        let n_gf128c = h.intern("gf128c")?;
        let e_f25 = h.alloc(HirNode::FloatLiteral(f25_s), sp)?;
        let e_nf25 = h.alloc(
            HirNode::Unary {
                op: UnaryOp::Neg,
                operand: e_f25,
            },
            sp,
        )?;
        let g_f128_f = h.alloc(
            HirNode::Var {
                name: n_gf128c,
                ty: f128_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_nf25)),
            },
            sp,
        )?;
        let n_gs_i = h.intern("gs_i")?;
        let g_s_from_i = h.alloc(
            HirNode::Var {
                name: n_gs_i,
                ty: bf_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_i5)),
            },
            sp,
        )?;
        let n_gs_f = h.intern("gs_f")?;
        let g_s_from_f = h.alloc(
            HirNode::Var {
                name: n_gs_f,
                ty: bf_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_nf25)),
            },
            sp,
        )?;
        let n_gs_bad = h.intern("gs_bad")?;
        let n_unknown = h.intern("no_such_field")?;
        let g_s_bad_desig = h.alloc(
            HirNode::Var {
                name: n_gs_bad,
                ty: bf_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![
                    InitEntry {
                        designators: vec![Designator::Index(one_e)],
                        value: HirInit::Expr(one_e),
                    },
                    InitEntry {
                        designators: vec![Designator::Field(n_unknown)],
                        value: HirInit::Expr(one_e),
                    },
                ])),
            },
            sp,
        )?;
        let n_gun = h.intern("gun_none")?;
        let e_preinc = h.alloc(
            HirNode::Unary {
                op: UnaryOp::PreInc,
                operand: one_e,
            },
            sp,
        )?;
        let g_un_none = h.alloc(
            HirNode::Var {
                name: n_gun,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(e_preinc)),
            },
            sp,
        )?;
        // F128 function: if (x) { ++x; }
        let n_f128_fn = h.intern("f128_fn")?;
        let n_x = h.intern("x")?;
        let x_ref1 = h.alloc(HirNode::Name(n_x), sp)?;
        let x_ref2 = h.alloc(HirNode::Name(n_x), sp)?;
        let x_inc = h.alloc(
            HirNode::Unary {
                op: UnaryOp::PreInc,
                operand: x_ref2,
            },
            sp,
        )?;
        let x_inc_stmt = h.alloc(HirNode::ExprStmt(Some(x_inc)), sp)?;
        let f128_if = h.alloc(
            HirNode::Conditional {
                cond: x_ref1,
                then_block: x_inc_stmt,
                else_block: None,
            },
            sp,
        )?;
        let f128_body = h.alloc(HirNode::Block(vec![f128_if]), sp)?;
        let f128_fn = h.alloc(
            HirNode::Function {
                name: n_f128_fn,
                params: vec![Param {
                    name: Some(n_x),
                    ty: f128_t,
                }],
                ret: void_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(f128_body),
            },
            sp,
        )?;
        // Function with unnamed param, Nullptr rvalue, AlignofExpr rvalue, bare expr stmt,
        // local empty scalar brace, local non-string array init, bitfield list init
        let fn_name = h.intern("hir_fn")?;
        let np_e = h.alloc(HirNode::Nullptr, sp)?;
        let ae_op = h.alloc(HirNode::IntLiteral(5), sp)?;
        let ae_e = h.alloc(HirNode::AlignofExpr(ae_op), sp)?;
        let n_le = h.intern("le")?;
        let lv_empty = h.alloc(
            HirNode::Var {
                name: n_le,
                ty: i32_t,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(Vec::new())),
            },
            sp,
        )?;
        let n_lbf = h.intern("lbf")?;
        let lv_bf = h.alloc(
            HirNode::Var {
                name: n_lbf,
                ty: bf_ty,
                flags: DeclFlags::default(),
                init: Some(HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: HirInit::List(Vec::new()),
                }])),
            },
            sp,
        )?;
        let z_arr = h.alloc(HirNode::IntLiteral(0), sp)?;
        let n_lans = h.intern("lans")?;
        let lv_ans = h.alloc(
            HirNode::Var {
                name: n_lans,
                ty: arr2,
                flags: DeclFlags::default(),
                init: Some(HirInit::Expr(z_arr)),
            },
            sp,
        )?;
        let bare_e = h.alloc(HirNode::IntLiteral(42), sp)?;
        let es_np = h.alloc(HirNode::ExprStmt(Some(np_e)), sp)?;
        let es_ae = h.alloc(HirNode::ExprStmt(Some(ae_e)), sp)?;
        let body = h.alloc(
            HirNode::Block(vec![lv_empty, lv_bf, es_np, es_ae, bare_e]),
            sp,
        )?;
        let bad_arr_body = h.alloc(HirNode::Block(vec![lv_ans]), sp)?;
        let bad_arr_fn_name = h.intern("bad_arr_fn")?;
        let bad_arr_fn = h.alloc(
            HirNode::Function {
                name: bad_arr_fn_name,
                params: Vec::new(),
                ret: void_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(bad_arr_body),
            },
            sp,
        )?;
        let fn_node = h.alloc(
            HirNode::Function {
                name: fn_name,
                params: vec![Param {
                    name: None,
                    ty: i32_t,
                }],
                ret: void_t,
                variadic: false,
                flags: DeclFlags {
                    storage: Some(StorageClass::Extern),
                    ..DeclFlags::default()
                },
                body: Some(body),
            },
            sp,
        )?;
        let root = h.alloc(
            HirNode::Module(vec![
                empty_u_decl,
                neu_decl,
                bf_decl,
                g_null,
                g_empty_u,
                g_neu_empty,
                g_empty_sc,
                g_ae,
                g_bool_v,
                g_f128_lit,
                g_f128_i,
                g_f128_f,
                f128_fn,
                fn_node,
            ]),
            sp,
        )?;
        h.set_root(root);
        let res = stratum_hir::resolve(&h)?;
        if let Some(g_ty) = res.node_type(g_empty_sc) {
            let (ps, _, _) = resolved_func_sig(&res, g_ty);
            ensure(ps.is_empty(), "non-func sig fallback")?;
        }
        let m_dir = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h)?;
        verify_module(&m_dir)?;
        // Unsupported or invalid direct-HIR initializers must return Err rather than silently coercing/zeroing.
        for bad_items in [
            vec![g_arr_non_str],
            vec![g_un_none],
            vec![g_arr_neg_idx],
            vec![g_arr_field_desig],
            vec![bf_decl, g_s_bad_desig],
            vec![bf_decl, g_s_from_i],
            vec![bf_decl, g_s_from_f],
            vec![bad_arr_fn],
        ] {
            let bad_root = h.alloc(HirNode::Module(bad_items), sp)?;
            h.set_root(bad_root);
            ensure(
                HirMirBridge::with_data_layout(DataLayout::lp64())
                    .lower_from_hir(&h)
                    .is_err(),
                "unsupported direct HIR static init rejected",
            )?;
        }
        // AlignofExpr static init without layout must also fail.
        let bad_ae_root = h.alloc(HirNode::Module(vec![g_empty_sc, g_ae]), sp)?;
        h.set_root(bad_ae_root);
        ensure(
            HirMirBridge::new().lower_from_hir(&h).is_err(),
            "alignof expr without layout rejected",
        )?;
    }
    // Non-expression HIR node in rvalue position -> Error::Bridge
    {
        let mut h = HirContext::new();
        let void_t = h.alloc_type(HirType::Void)?;
        let bad_expr = h.alloc(HirNode::Block(Vec::new()), sp)?;
        let es = h.alloc(HirNode::ExprStmt(Some(bad_expr)), sp)?;
        let body = h.alloc(HirNode::Block(vec![es]), sp)?;
        let n_bad = h.intern("bad_rv")?;
        let fn_node = h.alloc(
            HirNode::Function {
                name: n_bad,
                params: Vec::new(),
                ret: void_t,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            sp,
        )?;
        let root = h.alloc(HirNode::Module(vec![fn_node]), sp)?;
        h.set_root(root);
        ensure(
            HirMirBridge::new().lower_from_hir(&h).is_err(),
            "non-expr rvalue",
        )?;
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers every remaining edge branch across layout, dump, parse, verify, const_eval, opt, interp, and bridges"
)]
fn audit_coverage_complete() -> TestResult {
    use crate::bridge::{HirMirBridge, MirBridge};
    use crate::const_eval::{EvalOutcome, eval_cast, eval_cmp, eval_pure_intrinsic};
    use crate::debug::{DebugLocation, DebugScope, DebugVar, SourceTypeHint};
    use crate::inst::{BlockTarget, Intrinsic};
    use crate::interp::{
        InterpConfig, MirInterpreter, NoopExternHandler, interpret, interpret_with_handler,
    };
    use crate::interp_mem::{AllocId, InterpMemory, InterpValue, PointerVal};
    use crate::layout::{BitFieldLayout, DataLayout, Endian};
    use crate::lower_hir::{f64_to_f128_bits, f128_bits_to_f64};
    use crate::model::{FuncId, GlobalVar, InstData, Linkage, MirFunction, MirModule, StackSlotId};
    use crate::opt::{PassId, run_pass};
    use crate::opt_analysis::{apply_value_replacements, trace_pointer_base};
    use crate::parse::parse_module;
    use crate::types::{FloatKind, IntBits, MirType, StructField};
    use crate::value::ConstValue;
    use crate::verify::verify_module;
    use core::fmt::Write as _;
    use core::ops::Index;
    use stratum_hir::{DeclFlags, HirContext, HirInit, HirNode, HirType, InitEntry};

    // 1. layout.rs: invalid align combos + unnamed bitfield with larger/smaller align
    for bad in [
        DataLayout {
            endian: Endian::Little,
            pointer_bytes: 8,
            pointer_align: 3,
            max_int_align: 8,
            f128_align: 16,
        },
        DataLayout {
            endian: Endian::Little,
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 3,
            f128_align: 16,
        },
        DataLayout {
            endian: Endian::Little,
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 3,
        },
    ] {
        ensure(!bad.is_valid(), "invalid DataLayout")?;
    }
    {
        let mut lm = MirModule::new();
        let i64_ty = lm.ty_i64()?;
        let i32_ty = lm.ty_i32()?;
        let sym = lm.intern("f")?;
        let st = lm.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: None,
                },
                StructField {
                    name: Some(sym),
                    ty: i32_ty,
                    bit_width: Some(3),
                },
            ],
            packed: false,
        })?;
        ensure(DataLayout::lp64().align_of(&lm, st) == 8, "bf <= max_align")?;
        // Union with named bitfield hits `bit_width.is_some() && name.is_some()` in layout.rs:330
        let un = lm.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: Some(sym),
                ty: i32_ty,
                bit_width: Some(5),
            }],
        })?;
        ensure(
            DataLayout::lp64().align_of(&lm, un) == 4,
            "union named bf align",
        )?;
    }

    // 2. dump.rs: empty name, `..` name, `$` name, dangling debug scope parent
    {
        let mut dm = MirModule::new();
        let di32 = dm.ty_i32()?;
        for nm in ["", "a..b", "a$b"] {
            let sym = dm.intern(nm)?;
            let _ = dm.add_global(GlobalVar {
                name: sym,
                ty: di32,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: None,
                span: default_span(),
            })?;
        }
        let _ = dm.debug_mut().add_scope(DebugScope {
            parent: Some(crate::debug::ScopeId::from_raw(99)),
            span: default_span(),
        })?;
        let text = dm.dump();
        ensure(
            text.contains("@\"\"") && text.contains("@\"a..b\""),
            "quoted empty/dotdot",
        )?;
    }

    // 3. opt_analysis.rs (cycles), opt_cfg.rs (void TCO & multi-use call), opt_mem.rs (SROA load & DSE may_trap)
    {
        let mut am = parse_module(
            "func external @f(%a: ptr, %b: ptr) -> ptr { bb0(%a: ptr, %b: ptr): %c = copy %a ret %c }",
        )?;
        let fid = am.find_func("f").ok_or("f")?;
        let v0 = ValueId::from_raw(0);
        let v1 = ValueId::from_raw(1);
        let v2 = ValueId::from_raw(2);
        let _ = apply_value_replacements(&mut am, fid, &[(v0, v1), (v1, v0)]);
        // Build cyclic Copy: %v2 = copy %v2
        let iid = *am.func(fid).block(BlockId::from_raw(0)).insts.index(0);
        am.func_mut(fid).inst_mut(iid).kind = InstKind::Copy(v2);
        ensure(
            trace_pointer_base(am.func(fid), v2).is_none(),
            "cyclic trace_pointer_base",
        )?;

        let mut opt_m = parse_module(
            "declare external @v() -> void
             declare external @g(i32) -> i32
             func external @tco_void() -> void { bb0: call @v() ret }
             func external @tco_multiuse(%x: i32, %p: ptr) -> i32 {
             bb0(%x: i32, %p: ptr):
               %r = call @g(%x)
               store i32 %r, %p
               %r2 = call @g(%r)
               ret %r
             }
             func external @sroa_load_and_dse_trap(%p: ptr, %d: i32) -> i32 {
               slot %s0: struct { i32, i32 }
               slot %s1: i32
             bb0(%p: ptr, %d: i32):
               %ps0 = stack_addr %s0
               %f0 = field_addr %ps0, struct { i32, i32 }, 0
               %ld = load struct { i32, i32 }, %ps0
               %ps1 = stack_addr %s1
               %c1 = const i32 1
               %c2 = const i32 2
               store i32 %c1, %ps1
               %q = sdiv i32 %c2, %d
               store i32 %q, %ps1
               %out = load i32, %ps1
               ret %out
             }",
        )?;
        // Make tco_multiuse have `call` immediately before `ret` with use count == 2:
        let _ = run_pass(&mut opt_m, PassId::Tco)?;
        let _ = run_pass(&mut opt_m, PassId::Sroa)?;
        let _ = run_pass(&mut opt_m, PassId::Dse)?;
        // Multi-use of the returned call result (via an unreachable block)
        let mut tco2 = parse_module(
            "declare external @g(i32) -> i32
             func external @tco_2uses(%x: i32) -> i32 {
             bb0(%x: i32):
               %r = call @g(%x)
               ret %r
             bb_dead:
               ret %r
             }",
        )?;
        let _ = run_pass(&mut tco2, PassId::Tco)?;
    }

    // 4. parse.rs: invalid UTF-8 in @"", duplicate block param, negative hex f64, duplicate !var
    for bad in [
        "global external @\"\\xff\": i32",
        "func external @f(%a: i32, %b: i32) -> void { bb0(%a: i32, %a: i32): ret }",
        "global external @g: f64 = f64 -0x3ff0000000000000",
        "func external @f() -> void { bb0: ret }\n!var #0 \"a\" func=@f span=0:0..1\n!var #0 \"b\" func=@f span=0:0..1",
    ] {
        ensure(parse_module(bad).is_err(), bad)?;
    }

    // 5. const_eval.rs: f128_partial_cmp, eval_cast i128/BitCast, vector intrinsics, FMA edge cases
    {
        let mut cm = MirModule::new();
        let i1_ty = cm.ty_i1()?;
        let i8_ty = cm.ty_int(IntBits::I8)?;
        let i32_ty = cm.ty_i32()?;
        let i64_ty = cm.ty_i64()?;
        let i128_ty = cm.ty_int(IntBits::I128)?;
        let f32_ty = cm.ty_float(FloatKind::F32)?;
        let f64_ty = cm.ty_float(FloatKind::F64)?;
        let f128_ty = cm.ty_float(FloatKind::F128)?;
        let vec2_i64 = cm.intern_type(MirType::Vector {
            elem: i64_ty,
            lanes: 2,
        })?;
        let quad_f32 = cm.intern_type(MirType::Vector {
            elem: f32_ty,
            lanes: 4,
        })?;
        let vec2_i32 = cm.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 2,
        })?;
        let vec3_i32 = cm.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 3,
        })?;
        let vec2_f128 = cm.intern_type(MirType::Vector {
            elem: f128_ty,
            lanes: 2,
        })?;

        let f128_pos1 = ConstValue::Float128(f64_to_f128_bits(1.0));
        let f128_neg1 = ConstValue::Float128(f64_to_f128_bits(-1.0));
        let f128_neg2 = ConstValue::Float128(f64_to_f128_bits(-2.0));
        let f128_pos_zero = ConstValue::Float128(0);
        let f128_neg_zero = ConstValue::Float128(1_u128 << 127);
        let f128_nan = ConstValue::Float128(0x7fff_0000_0000_0000_0000_0000_0000_0001);
        for (a, b) in [
            (&f128_pos1, &f128_nan),
            (&f128_pos_zero, &f128_neg_zero),
            (&f128_pos_zero, &f128_pos1),
            (&f128_neg1, &f128_pos1),
            (&f128_pos1, &f128_neg1),
            (&f128_neg2, &f128_neg1),
        ] {
            drop(eval_cmp(&cm, CmpOp::FOLt, a, b, i1_ty));
        }
        // Equal-lane vector BitCast (`vec<2 x i32> -> vec<2 x f32>`)
        let pair_f32 = cm.intern_type(MirType::Vector {
            elem: f32_ty,
            lanes: 2,
        })?;
        let v2i = ConstValue::Aggregate {
            ty: vec2_i32,
            elements: vec![
                ConstValue::int(IntBits::I32, 0x3f80_0000),
                ConstValue::int(IntBits::I32, 0x4000_0000),
            ],
        };
        ensure(
            matches!(
                eval_cast(&cm, CastOp::BitCast, &v2i, pair_f32),
                EvalOutcome::Value(_)
            ),
            "equal-lane vector bitcast",
        )?;
        // Cross-lane vector BitCast -> NonConstant; FpToSi -> i128; mismatched Int->Float BitCast
        let v2q = ConstValue::Aggregate {
            ty: vec2_i64,
            elements: vec![
                ConstValue::int(IntBits::I64, 1),
                ConstValue::int(IntBits::I64, 2),
            ],
        };
        ensure(
            matches!(
                eval_cast(&cm, CastOp::BitCast, &v2q, quad_f32),
                EvalOutcome::NonConstant
            ),
            "cross-lane bitcast NonConstant",
        )?;
        drop(eval_cast(
            &cm,
            CastOp::FpToSi,
            &ConstValue::f64(42.0),
            i128_ty,
        ));
        for dst in [f32_ty, f64_ty, f128_ty] {
            ensure(
                matches!(
                    eval_cast(&cm, CastOp::BitCast, &ConstValue::int(IntBits::I8, 1), dst),
                    EvalOutcome::NonConstant
                ),
                "bad bitcast width",
            )?;
        }
        // Vector intrinsic edge cases
        let ci32 = |v| ConstValue::int(IntBits::I32, v);
        let v2_a = ConstValue::Aggregate {
            ty: vec2_i32,
            elements: vec![ci32(1), ci32(2)],
        };
        let v3_a = ConstValue::Aggregate {
            ty: vec3_i32,
            elements: vec![ci32(1), ci32(2), ci32(3)],
        };
        let agg_f128 = ConstValue::Aggregate {
            ty: vec2_f128,
            elements: vec![f128_pos1.clone(), f128_pos1],
        };
        drop(eval_pure_intrinsic(
            &cm,
            Intrinsic::SAddOverflow,
            &[v2_a.clone(), v2_a.clone()],
            None,
        ));
        drop(eval_pure_intrinsic(
            &cm,
            Intrinsic::Rotl,
            &[v2_a, v3_a],
            None,
        ));
        drop(eval_pure_intrinsic(
            &cm,
            Intrinsic::FMin,
            &[agg_f128.clone(), agg_f128],
            None,
        ));

        // FMA fallback (NaN/Inf/0 in a, b, c) & all fma_ieee_bits branches
        for (a, b, c) in [
            (f64::NAN, 1.0, 1.0),
            (1.0, f64::INFINITY, 1.0),
            (1.0, 1.0, f64::NEG_INFINITY),
            (0.0, 1.0, 1.0),
            (1.0, 0.0, 1.0),
            (1.0, 1.0, 0.0),
            (1e30, 1e30, 1e-30), // shift >= 112
            (10.0, 10.0, -1.0),  // pa > ca
            (2.0, 3.0, -6.0),    // exact cancellation -> 0
            (1e200, 1e200, 1.0), // biased >= max_exp -> Inf
            (
                f64::from_bits(0x0010_0000_0000_0000),
                0.5,
                f64::from_bits(1),
            ), // subnormal result
            (
                f64::from_bits(1),
                f64::from_bits(1),
                f64::from_bits(1) * 0.5,
            ), // rshift > top_bit+1
            (
                1.0,
                1.0 + f64::from_bits(0x3cb0_0000_0000_0000),
                f64::from_bits(0x3ca0_0000_0000_0000),
            ), // tie-to-even odd
            (f64::MAX, 1.0, f64::from_bits(0x7ca0_0000_0000_0000)), // carry -> final_exp >= max_exp
            (1.0, 1.0, f64::from_bits(0x3ca0_0000_0000_0000)), // tie-to-even even (round_up=false)
        ] {
            drop(eval_pure_intrinsic(
                &cm,
                Intrinsic::Fma,
                &[ConstValue::f64(a), ConstValue::f64(b), ConstValue::f64(c)],
                None,
            ));
        }
        drop(eval_pure_intrinsic(
            &cm,
            Intrinsic::Fma,
            &[
                ConstValue::f32(f32::from_bits(0x1f00_0001)), // (1+2^-23)*2^-65
                ConstValue::f32(f32::from_bits(0x1eff_fffe)), // (1-2^-23)*2^-65
                ConstValue::f32(f32::from_bits(0x8000_0000 | 0x0000_0001)), // near-cancel -> total underflow
            ],
            None,
        ));
        // Exact cancellation to -2^-176 in f32: rshift > top_bit + 1 -> returns sign_bit (-0.0)
        drop(eval_pure_intrinsic(
            &cm,
            Intrinsic::Fma,
            &[
                ConstValue::f32(f32::from_bits(0x1f00_0001)),
                ConstValue::f32(f32::from_bits(0x1eff_fffe)),
                ConstValue::f32(-f32::from_bits(0x0080_0000) * 0.0625), // -2^-130
            ],
            None,
        ));
        // f32::MAX * 1.0 + half-ULP -> carry pushes final_exp >= 255 -> +Inf
        drop(eval_pure_intrinsic(
            &cm,
            Intrinsic::Fma,
            &[
                ConstValue::f32(f32::MAX),
                ConstValue::f32(1.0),
                ConstValue::f32(f32::from_bits(0x7300_0000)),
            ],
            None,
        ));
        drop(eval_pure_intrinsic(
            &cm,
            Intrinsic::Fma,
            &[
                ConstValue::f32(0.0),
                ConstValue::f32(1.0),
                ConstValue::f32(2.0),
            ],
            None,
        ));
        let _ = i8_ty;
    }

    // 6. verify.rs: decl values/insts, 2 bad succs, shared sub-type, unreachable cycle & block param,
    //    debug info errors, union bad const, intra-block use-before-def, pair struct checks, va_* checks
    {
        // Decl with values and decl with insts
        for kind in 0..2 {
            let mut m = MirModule::new();
            let v = m.ty_void()?;
            let i32_t = m.ty_i32()?;
            let sig = m.intern_type(MirType::Func {
                params: Vec::new(),
                ret: v,
                variadic: false,
            })?;
            let n = m.intern("d")?;
            let fid = m.add_func(MirFunction::new(n, sig, Linkage::External, default_span()))?;
            if kind == 0 {
                let _ = m.func_mut(fid).values.alloc(crate::model::ValueData {
                    ty: i32_t,
                    def: crate::model::ValueDef::BlockParam {
                        block: BlockId::from_raw(0),
                        index: 0,
                    },
                })?;
            } else {
                let _ = m.func_mut(fid).insts.alloc(InstData {
                    kind: InstKind::Const(ConstValue::int(IntBits::I32, 1)),
                    result: None,
                    span: default_span(),
                })?;
            }
            ensure(verify_module(&m).is_err(), "decl owning values/insts")?;
        }
        // Two invalid terminator targets
        {
            let mut bm = MirModule::new();
            let i1_t = bm.ty_i1()?;
            let void_t = bm.ty_void()?;
            let sig = bm.intern_type(MirType::Func {
                params: vec![i1_t],
                ret: void_t,
                variadic: false,
            })?;
            let fname = bm.intern("f")?;
            let fid = bm.add_func(MirFunction::new(
                fname,
                sig,
                Linkage::External,
                default_span(),
            ))?;
            let mut bld = FuncBuilder::new(&mut bm, fid)?;
            let cond = *bld.entry_params().index(0);
            bld.branch(
                cond,
                BlockTarget::new(BlockId::from_raw(98)),
                BlockTarget::new(BlockId::from_raw(99)),
            )?;
            ensure(verify_module(&bm).is_err(), "two bad succs")?;
        }
        // Shared sub-type with parent MirTypeId < child MirTypeId hits color==0 push AND color!=0 skip
        {
            let mut tm = MirModule::new();
            let _ = tm.intern_type(MirType::Array {
                elem: crate::types::MirTypeId::from_raw(1),
                len: 2,
            })?;
            let _ = tm.ty_i32()?;
            verify_module(&tm)?;
        }
        // Programmatic unreachable blocks: (a) block param + reachable dep + DAG (reverse ValueId order!), (b) 2-inst cycle
        {
            let mut m = MirModule::new();
            let i32_t = m.ty_i32()?;
            let sig = m.intern_type(MirType::Func {
                params: vec![i32_t],
                ret: i32_t,
                variadic: false,
            })?;
            let n = m.intern("u")?;
            let fid = m.add_func(MirFunction::new(n, sig, Linkage::External, default_span()))?;
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let p0 = *b.entry_params().index(0);
            let r1 = b.const_int(IntBits::I32, 1)?;
            b.ret(Some(r1))?;
            let dead1 = b.create_block(None)?;
            let dead_pre = b.create_block(None)?;
            let dp = b.add_block_param(dead1, i32_t)?;
            b.switch_to(dead1);
            let d1 = b.binary(BinOp::Add, dp, r1)?;
            let d2 = b.binary(BinOp::Add, d1, d1)?;
            b.ret(Some(d2))?;
            b.switch_to(dead_pre);
            let d_hi = b.const_int(IntBits::I32, 9)?;
            b.jump(dead1, vec![d_hi])?;
            // Make d1 (lower ValueId) depend on d_hi (higher ValueId) so d_hi is colored before outer loop visits it!
            let d1_iid = *m.func(fid).block(dead1).insts.index(0);
            m.func_mut(fid).inst_mut(d1_iid).kind = InstKind::Binary {
                op: BinOp::Add,
                lhs: dp,
                rhs: d_hi,
            };
            let _ = p0;
            verify_module(&m)?;
            // Now turn dead1 into a cross-block SSA cycle with dead2
            let mut b2 = FuncBuilder::new(&mut m, fid)?;
            let dead2 = b2.create_block(None)?;
            b2.switch_to(dead2);
            let cyc_b = b2.binary(BinOp::Add, d1, r1)?;
            b2.ret(Some(cyc_b))?;
            m.func_mut(fid).inst_mut(d1_iid).kind = InstKind::Binary {
                op: BinOp::Add,
                lhs: cyc_b,
                rhs: cyc_b,
            };
            ensure(
                verify_module(&m).is_err(),
                "unreachable SSA cycle must fail",
            )?;
        }
        // Reachable intra-block use-before-def
        {
            let mut m = MirModule::new();
            let i32_t = m.ty_i32()?;
            let sig = m.intern_type(MirType::Func {
                params: Vec::new(),
                ret: i32_t,
                variadic: false,
            })?;
            let n = m.intern("ubd")?;
            let fid = m.add_func(MirFunction::new(n, sig, Linkage::External, default_span()))?;
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let c1 = b.const_int(IntBits::I32, 1)?;
            let c2 = b.binary(BinOp::Add, c1, c1)?;
            b.ret(Some(c2))?;
            let entry = m.func(fid).entry.ok_or("e")?;
            m.func_mut(fid).block_mut(entry).insts.swap(0, 1);
            ensure(verify_module(&m).is_err(), "intra-block use-before-def")?;
        }
        // Debug info rejections: OOB bind var, OOB bind slot, OOB param_hints func, wrong param_hints len, OOB ret_hint func
        {
            let mut m = parse_module("func external @f(%a: i32) -> i32 { bb0(%a: i32): ret %a }")?;
            let fid = m.find_func("f").ok_or("f")?;
            m.debug_mut().bind(
                crate::debug::DebugVarId::from_raw(99),
                DebugLocation::Slot(StackSlotId::from_raw(0)),
            );
            ensure(verify_module(&m).is_err(), "OOB bind var")?;

            let mut m2 = parse_module("func external @f(%a: i32) -> i32 { bb0(%a: i32): ret %a }")?;
            let vn = m2.intern("x")?;
            let vid = m2.debug_mut().add_var(DebugVar {
                name: vn,
                func: fid,
                scope: None,
                span: default_span(),
                type_hint: None,
            })?;
            m2.debug_mut()
                .bind(vid, DebugLocation::Slot(StackSlotId::from_raw(9)));
            ensure(verify_module(&m2).is_err(), "OOB bind slot on valid var")?;

            let mut m3 = parse_module("func external @f(%a: i32) -> i32 { bb0(%a: i32): ret %a }")?;
            m3.debug_mut()
                .set_func_param_hints(FuncId::from_raw(99), Vec::new());
            ensure(verify_module(&m3).is_err(), "OOB param hints func")?;

            let mut m4 = parse_module("func external @f(%a: i32) -> i32 { bb0(%a: i32): ret %a }")?;
            m4.debug_mut().set_func_param_hints(fid, Vec::new());
            ensure(verify_module(&m4).is_err(), "wrong param hints len")?;

            let mut m5 = parse_module("func external @f(%a: i32) -> i32 { bb0(%a: i32): ret %a }")?;
            m5.debug_mut()
                .set_func_ret_hint(FuncId::from_raw(99), SourceTypeHint::Void);
            ensure(verify_module(&m5).is_err(), "OOB ret hint func")?;
        }
        // Programmatic verify_pair_result rejections (packed, field0 name/bf, field1 name/bf)
        for case in 0..5 {
            let mut pm = MirModule::new();
            let i32_t = pm.ty_i32()?;
            let i1_t = pm.ty_i1()?;
            let ptr_t = pm.ty_ptr()?;
            let sname = pm.intern("fld")?;
            let bad_pair = pm.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: (case == 1).then_some(sname),
                        ty: i32_t,
                        bit_width: (case == 2).then_some(3),
                    },
                    StructField {
                        name: (case == 3).then_some(sname),
                        ty: i1_t,
                        bit_width: (case == 4).then_some(1),
                    },
                ],
                packed: case == 0,
            })?;
            let sig = pm.intern_type(MirType::Func {
                params: vec![ptr_t, i32_t],
                ret: bad_pair,
                variadic: false,
            })?;
            let fn_sym = pm.intern("cx")?;
            let fid = pm.add_func(MirFunction::new(
                fn_sym,
                sig,
                Linkage::External,
                default_span(),
            ))?;
            let mut bld = FuncBuilder::new(&mut pm, fid)?;
            let p = *bld.entry_params().index(0);
            let v = *bld.entry_params().index(1);
            let r = bld.emit_val(
                InstKind::AtomicCmpXchg {
                    ptr: p,
                    expected: v,
                    desired: v,
                    success: crate::inst::AtomicOrdering::SeqCst,
                    failure: crate::inst::AtomicOrdering::SeqCst,
                    weak: false,
                },
                bad_pair,
            )?;
            bld.ret(Some(r))?;
            ensure(verify_module(&pm).is_err(), "bad pair case")?;
        }
        // Union const matching no field, va_start/va_end bad args
        for bad in [
            "global external @u: union { i32, f32 } = agg union { i32, f32 } { i64 1 }",
            "func external @f(%x: i32, ...) -> void { bb0(%x: i32): intrinsic @mir.va_start() ret }",
            "func external @f(%x: i32, ...) -> void { bb0(%x: i32): intrinsic @mir.va_start(%x) ret }",
            "func external @f(%x: i32) -> void { bb0(%x: i32): intrinsic @mir.va_end() ret }",
            "func external @f(%x: i32) -> void { bb0(%x: i32): intrinsic @mir.va_end(%x) ret }",
        ] {
            let m = parse_module(bad)?;
            ensure(verify_module(&m).is_err(), bad)?;
        }
    }

    // 7. interp.rs & interp_mem.rs edge coverage
    {
        // Huge stack slot overflow & huge global overflow
        let huge_slot = parse_module(
            "func external @f() -> void { slot %s0: [i64; 9223372036854775807] bb0: ret }",
        )?;
        ensure(
            interpret(&huge_slot, "f", &[]).is_err(),
            "huge stack slot overflow",
        )?;
        let huge_glob = parse_module("global external @G: [i64; 9223372036854775807]")?;
        ensure(
            MirInterpreter::new(&huge_glob, InterpConfig::default()).is_err(),
            "huge global overflow",
        )?;

        // 1-byte pointer & 4-byte pointer address space + exhaustion
        let dl1 = DataLayout {
            endian: Endian::Little,
            pointer_bytes: 1,
            pointer_align: 1,
            max_int_align: 1,
            f128_align: 1,
        };
        let mut mem1 = InterpMemory::new(dl1, true);
        ensure(
            mem1.checked_alloc(usize::MAX, 1, true, true).is_err(),
            "checked_add overflow",
        )?;
        ensure(
            mem1.checked_alloc(200, 1, true, true).is_err(),
            "1-byte data limit",
        )?;
        let mut many_fn_src = String::new();
        for i in 0..130 {
            writeln!(many_fn_src, "declare external @fn_{i}() -> void")?;
        }
        let many_fn_m = parse_module(&many_fn_src)?;
        ensure(mem1.init_module(&many_fn_m).is_err(), "1-byte func limit")?;

        let ilp_m = parse_module(
            "func external @f() -> i32 { slot %s0: i32 bb0: %p = stack_addr %s0 %c = const i32 3 store i32 %c, %p, align 4 %v = load i32, %p, align 1 ret %v }",
        )?;
        let ilp_cfg = InterpConfig {
            layout: DataLayout::ilp32(),
            ..InterpConfig::default()
        };
        ensure(
            interpret_with_handler(&ilp_m, "f", &[], ilp_cfg, NoopExternHandler)?
                .value
                .as_signed_int()
                == Some(3),
            "ilp32 align 1/4",
        )?;

        // expose_ptr(null) & bad alloc, find_byte_array_type match, bitfield+regular struct const,
        // store_value Aggregate on bitfield struct & union, bitfield :0 / uninit / undef / bad val
        let mut mem = InterpMemory::new(DataLayout::lp64(), true);
        mem.expose_ptr(PointerVal::null());
        mem.expose_ptr(PointerVal::from_alloc(AllocId(999), 0));
        let mix_m = parse_module(
            "global external @GI4: [i32; 4] = zero [i32; 4]
             global external @GB: [i8; 4] = bytes \"abcd\"
             global external @GM: struct { i32 : 3, i8 } = agg struct { i32 : 3, i8 } { i32 5, i8 9 }
             global external @GU: union { i32, f32 } = agg union { i32, f32 } { i32 11 }
             func external @init_reads(%a: i32, ...) -> i32 {
               slot %sf: f32
               slot %sp: ptr
               slot %sb: struct { i32 : 3, i8 }
               slot %sa: i64
             bb0(%a: i32):
               %pf = stack_addr %sf
               %cf = const f32 1.0
               store f32 %cf, %pf
               %lf = load f32, %pf
               %pp = stack_addr %sp
               store ptr %pf, %pp
               %lp = load ptr, %pp
               %pb = global_addr @GM
               %lb = load struct { i32 : 3, i8 }, %pb
               %eb = extract_value %lb, 0
               %pa = stack_addr %sa
               intrinsic @mir.va_start(%pa)
               %va = intrinsic @mir.va_arg<i32>(%pa) -> i32
               intrinsic @mir.va_end(%pa)
               %sum = add i32 %eb, %va
               ret %sum
             }
             func external @f() -> i32 {
               slot %sf: f32
               slot %sp: ptr
               slot %sb: struct { i32 : 3, i8 }
               slot %sa: i64
             bb0:
               %p = stack_addr %sf
               %v = load f32, %p
               %i = bitcast %v to i32
               ret %i
             }
             func external @uninit_ptr() -> ptr { slot %sp: ptr bb0: %p = stack_addr %sp %v = load ptr, %p ret %v }
             func external @uninit_va() -> i32 { slot %sa: i64 bb0: %p = stack_addr %sa %v = intrinsic @mir.va_arg<i32>(%p) -> i32 ret %v }
             func external @uninit_bf() -> i32 { slot %sb: struct { i32 : 3, i8 } bb0: %p = stack_addr %sb %v = load struct { i32 : 3, i8 }, %p %e = extract_value %v, 0 ret %e }
             func external @va_copy_ended(%a: i32, ...) -> void {
               slot %s0: i64
               slot %s1: i64
             bb0(%a: i32):
               %p0 = stack_addr %s0
               %p1 = stack_addr %s1
               intrinsic @mir.va_start(%p0)
               intrinsic @mir.va_end(%p0)
               intrinsic @mir.va_copy(%p1, %p0)
               ret
             }
             func external @va_agg(%a: i32, ...) -> i32 {
               slot %s0: i64
             bb0(%a: i32):
               %p0 = stack_addr %s0
               intrinsic @mir.va_start(%p0)
               %st = intrinsic @mir.va_arg<struct { i32, i32 }>(%p0) -> struct { i32, i32 }
               %un = intrinsic @mir.va_arg<union { i32, f32 }>(%p0) -> union { i32, f32 }
               intrinsic @mir.va_end(%p0)
               %e0 = extract_value %st, 0
               %e1 = extract_value %un, 0
               %sum = add i32 %e0, %e1
               ret %sum
             }
             func external @restore_mark_oob() -> void {
             bb0:
               %s1 = stack_save
               %c1 = const i32 1
               %a = alloca i32, %c1
               %s2 = stack_save
               stack_restore %s1
               stack_restore %s2
               ret
             }
             func external @sel_and_vec_ptr() -> i32 {
             bb0:
               %u1 = const undef i1
               %c1 = const i32 1
               %c2 = const i32 2
               %s = select i32 %u1, %c1, %c2
               %vc = const agg vec<2 x i1> { i1 1, i1 0 }
               %vu = const undef vec<2 x i32>
               %vs = select vec<2 x i32> %vc, %vu, %vu
               %vpi = const agg vec<2 x i64> { i64 0, i64 0 }
               %vp = inttoptr %vpi to vec<2 x ptr>
               %vp2 = ptrtoint %vp to vec<2 x i64>
               %c0 = const i32 0
               %l0 = vec_extract %vp2, %c0
               %l0i = trunc %l0 to i32
               %sum = add i32 %s, %l0i
               ret %sum
             }
             func external @sel_vec_undef_cond() -> vec<2 x i32> {
             bb0:
               %vc = const agg vec<2 x i1> { undef i1, i1 0 }
               %vt = const agg vec<2 x i32> { i32 1, i32 2 }
               %r = select vec<2 x i32> %vc, %vt, %vt
               ret %r
             }
             func external @be_bitcasts() -> i32 {
             bb0:
               %b8 = const agg vec<8 x i1> { i1 1, i1 0, i1 1, i1 0, i1 0, i1 0, i1 0, i1 0 }
               %i8v = bitcast %b8 to i8
               %v2f32 = const agg vec<2 x f32> { f32 1.0, f32 2.0 }
               %f64v = bitcast %v2f32 to f64
               %v2f32b = bitcast %f64v to vec<2 x f32>
               %v2f64 = const agg vec<2 x f64> { f64 1.0, f64 2.0 }
               %f128v = bitcast %v2f64 to f128
               %v2f64b = bitcast %f128v to vec<2 x f64>
               %r = zext %i8v to i32
               ret %r
             }",
        )?;
        verify_module(&mix_m)?;
        mem.init_module(&mix_m)?;
        let _ = InterpValue::from_const_value(&mix_m, &mem, &ConstValue::Bytes(vec![1, 2, 3, 4]))?;
        let bf_ty = mix_m.global(mix_m.find_global("GM").ok_or("GM")?).ty;
        let u_ty = mix_m.global(mix_m.find_global("GU").ok_or("GU")?).ty;
        let st_ty = mix_m.types().find_map(|(id, t)| matches!(t, MirType::Struct { fields, .. } if fields.len() == 2 && fields.index(0).bit_width.is_none()).then_some(id)).ok_or("st")?;
        let sa = mem.alloc(16, 8, true, true)?;
        let sp = PointerVal::from_alloc(sa, 0);
        mem.store_value(
            &mix_m,
            sp,
            &InterpValue::Aggregate {
                ty: bf_ty,
                elements: vec![InterpValue::i32(3), InterpValue::int(IntBits::I8, 7)],
            },
        )?;
        mem.store_value(
            &mix_m,
            sp,
            &InterpValue::Aggregate {
                ty: u_ty,
                elements: vec![InterpValue::i32(9)],
            },
        )?;
        // read_bitfield_from & write_bitfield_into :0, Undef, non-int
        let zero_bf = BitFieldLayout {
            unit_offset: 0,
            unit_bytes: 1,
            bit_offset: 0,
            bit_width: 0,
        };
        let one_bf = BitFieldLayout {
            unit_offset: 0,
            unit_bytes: 1,
            bit_offset: 0,
            bit_width: 3,
        };
        let mut buf = [0_u8; 4];
        let mut init = [0xff_u8; 4];
        let mut prov = [None; 4];
        let _ = mem.read_bitfield_from(zero_bf, IntBits::I32, &buf, &init)?;
        mem.write_bitfield_into(
            zero_bf,
            &InterpValue::i32(1),
            &mut buf,
            &mut init,
            &mut prov,
        )?;
        mem.write_bitfield_into(
            one_bf,
            &InterpValue::Undef(mix_m.types().next().ok_or("t")?.0),
            &mut buf,
            &mut init,
            &mut prov,
        )?;
        ensure(
            mem.write_bitfield_into(one_bf, &InterpValue::Void, &mut buf, &mut init, &mut prov)
                .is_err(),
            "non-int bf",
        )?;
        // R-17 & R-19: Direct zero-width pointer validation and over-wide / OOB bit-field guards.
        ensure(
            mem.load_bitfield(PointerVal::null(), zero_bf, IntBits::I32)
                .is_err(),
            "R-17 load_bitfield(:0) on null must fail",
        )?;
        ensure(
            mem.store_bitfield(PointerVal::null(), zero_bf, &InterpValue::i32(0))
                .is_err(),
            "R-17 store_bitfield(:0) on null must fail",
        )?;
        let over_wide_bf = BitFieldLayout {
            unit_offset: 0,
            unit_bytes: 4,
            bit_offset: 0,
            bit_width: 200,
        };
        let oob_bit_bf = BitFieldLayout {
            unit_offset: 0,
            unit_bytes: 1,
            bit_offset: 6,
            bit_width: 4,
        };
        ensure(
            mem.read_bitfield_from(over_wide_bf, IntBits::I32, &buf, &init)
                .is_err(),
            "R-19 read_bitfield_from bit_width > 128 must fail",
        )?;
        ensure(
            mem.write_bitfield_into(
                over_wide_bf,
                &InterpValue::i32(1),
                &mut buf,
                &mut init,
                &mut prov,
            )
            .is_err(),
            "R-19 write_bitfield_into bit_width > 128 must fail",
        )?;
        ensure(
            mem.read_bitfield_from(oob_bit_bf, IntBits::I32, &buf, &init)
                .is_err(),
            "R-19 read_bitfield_from bit_offset + bit_width > unit_bits must fail",
        )?;
        ensure(
            mem.write_bitfield_into(
                oob_bit_bf,
                &InterpValue::i32(1),
                &mut buf,
                &mut init,
                &mut prov,
            )
            .is_err(),
            "R-19 write_bitfield_into bit_offset + bit_width > unit_bits must fail",
        )?;

        let strict_cfg = InterpConfig {
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        ensure(
            interpret_with_handler(
                &mix_m,
                "init_reads",
                &[InterpValue::i32(0), InterpValue::i32(2)],
                strict_cfg,
                NoopExternHandler,
            )?
            .value
            .as_signed_int()
                == Some(7),
            "strict initialized reads pass",
        )?;
        for fn_name in [
            "f",
            "uninit_ptr",
            "uninit_va",
            "uninit_bf",
            "sel_and_vec_ptr",
            "sel_vec_undef_cond",
        ] {
            ensure(
                interpret_with_handler(&mix_m, fn_name, &[], strict_cfg, NoopExternHandler)
                    .is_err(),
                fn_name,
            )?;
        }
        // Mismatched Aggregate & Raw va_arg types
        ensure(
            interpret(
                &mix_m,
                "va_agg",
                &[
                    InterpValue::i32(0),
                    InterpValue::Aggregate {
                        ty: bf_ty,
                        elements: vec![InterpValue::i32(1)],
                    },
                    InterpValue::raw_bytes(u_ty, 5_i32.to_le_bytes().to_vec()),
                ],
            )
            .is_err(),
            "va_arg mismatched Aggregate",
        )?;
        ensure(
            interpret(
                &mix_m,
                "va_agg",
                &[
                    InterpValue::i32(0),
                    InterpValue::Aggregate {
                        ty: st_ty,
                        elements: vec![InterpValue::i32(10), InterpValue::i32(20)],
                    },
                    InterpValue::raw_bytes(bf_ty, vec![0; 4]),
                ],
            )
            .is_err(),
            "va_arg mismatched Raw",
        )?;
        let _ = interpret(&mix_m, "sel_and_vec_ptr", &[])?;
        let _ = interpret(&mix_m, "sel_vec_undef_cond", &[])?;
        ensure(
            interpret(&mix_m, "restore_mark_oob", &[]).is_err(),
            "restore_mark_oob",
        )?;
        ensure(
            interpret(&mix_m, "va_copy_ended", &[InterpValue::i32(1)]).is_err(),
            "va_copy_ended",
        )?;
        let va_res = interpret(
            &mix_m,
            "va_agg",
            &[
                InterpValue::i32(0),
                InterpValue::Aggregate {
                    ty: st_ty,
                    elements: vec![InterpValue::i32(10), InterpValue::i32(20)],
                },
                InterpValue::raw_bytes(u_ty, 5_i32.to_le_bytes().to_vec()),
            ],
        )?;
        ensure(va_res.value.as_signed_int() == Some(15), "va_agg sum")?;
        let be_cfg = InterpConfig {
            layout: DataLayout::lp64_be(),
            ..InterpConfig::default()
        };
        let _ = interpret_with_handler(&mix_m, "be_bitcasts", &[], be_cfg, NoopExternHandler)?;

        // Unverified interpreter edge traps: non-variadic va_start, bitcast width/type mismatches, non-vec select, oob shuffle
        let unv_m = parse_module(
            "func external @va_nonvar() -> void { slot %s0: i64 bb0: %p = stack_addr %s0 intrinsic @mir.va_start(%p) ret }
             func external @bc_short() -> i16 { bb0: %a = const i32 1 %b = bitcast %a to i16 ret %b }
             func external @bc_long() -> i64 { bb0: %a = const i16 1 %b = bitcast %a to i64 ret %b }
             func external @bc_src_ptr() -> i64 { bb0: %n = const null %b = bitcast %n to i64 ret %b }
             func external @bc_dst_ptr() -> ptr { bb0: %a = const i64 1 %b = bitcast %a to ptr ret %b }
             func external @bad_shuf() -> vec<2 x i32> { bb0: %c = const i32 1 %v = vec_splat %c, 2 %r = vec_shuffle %v, %v, [0, 9] ret %r }
             func external @sel_bad_arm() -> i32 { bb0: %vc = const agg vec<2 x i1> { i1 1, i1 0 } %u = const undef i32 %r = select i32 %vc, %u, %u ret %r }
             func external @sel_scalar_arm() -> i32 { bb0: %vc = const agg vec<2 x i1> { i1 1, i1 0 } %c = const i32 5 %r = select i32 %vc, %c, %c ret %r }",
        )?;
        for bad in [
            "va_nonvar",
            "bc_short",
            "bc_long",
            "bc_src_ptr",
            "bc_dst_ptr",
            "bad_shuf",
            "sel_bad_arm",
            "sel_scalar_arm",
        ] {
            ensure(interpret(&unv_m, bad, &[]).is_err(), bad)?;
        }
    }

    // 8. raise_hir.rs: UniqueNames 3-way collision, dup intrinsic, :0 bitfield, SSA const agg/bytes array,
    //    entry backedge, same-target br, nested while exits (outer exit/outer hdr/stop_at/goto),
    //    br continuing to header, else_succs == [then_bb], self-passing param, all unordered FP cmp, ptrtoint->i1
    {
        let r_src = "
            global external @dup: i32 = i32 1
            global external @dup_1: i32 = i32 2
            func external @raise_all(%p: ptr, %a: f32, %b: f32, %c: i1) -> i32 {
              slot %s0: i32 name=\"dup\"
              slot %s1: struct { i32 : 3, i32 : 0, i32 }
              slot %s2: [i32; 2]
              slot %s3: [i8; 3]
            bb0(%p: ptr, %a: f32, %b: f32, %c: i1):
              %c1 = const i32 1
              %arr = const agg [i32; 2] { i32 1, i32 2 }
              %p2 = stack_addr %s2
              store [i32; 2] %arr, %p2
              %bs = const bytes \"hi\\x00\"
              %p3 = stack_addr %s3
              store [i8; 3] %bs, %p3
              %u1 = cmp.fueq f32 %a, %b
              %u2 = cmp.fult f32 %a, %b
              %u3 = cmp.fule f32 %a, %b
              %u4 = cmp.fugt f32 %a, %b
              %u5 = cmp.fuge f32 %a, %b
              %pi1 = ptrtoint %p to i1
              br %c, bb_same, bb_same
            bb_same:
              ret %c1
            }
            func external @entry_loop(%n: i32) -> i32 {
            bb0(%n: i32):
              %c0 = const i32 0
              %c1 = const i32 1
              %gt = cmp.sgt i32 %n, %c0
              br %gt, bb1, bb2
            bb1:
              %m = sub i32 %n, %c1
              jump bb0(%m)
            bb2:
              ret %n
            }
            func external @inner_exits_outer_exit(%c: i1) -> i32 {
            bb0(%c: i1):
              %c0 = const i32 0
              jump bb_oh
            bb_oh:
              br %c, bb_ih, bb_oexit
            bb_ih:
              br %c, bb_ib, bb_oexit
            bb_ib:
              jump bb_ih
            bb_oexit:
              ret %c0
            }
            func external @inner_exits_outer_hdr(%c: i1) -> i32 {
            bb0(%c: i1):
              %c0 = const i32 0
              jump bb_oh
            bb_oh:
              br %c, bb_ih, bb_oexit
            bb_ih:
              br %c, bb_ib, bb_oh
            bb_ib:
              jump bb_ih
            bb_oexit:
              ret %c0
            }
            func external @inner_shared_exit_and_jump_break(%c: i1) -> i32 {
            bb0(%c: i1):
              %c0 = const i32 0
              br %c, bb_h, bb_shared
            bb_h:
              br %c, bb_b, bb_shared
            bb_b:
              br %c, bb_h, bb_step
            bb_step:
              jump bb_h
            bb_shared:
              ret %c0
            }
            func external @else_succ_is_loop_exit(%c: i1) -> i32 {
            bb0(%c: i1):
              %c0 = const i32 0
              jump bb_h
            bb_h:
              br %c, bb_b, bb_exit
            bb_b:
              br %c, bb_exit, bb_mid
            bb_mid:
              jump bb_exit
            bb_exit:
              ret %c0
            }
            func external @loop_and_diamond(%c: i1) -> i32 {
            bb0(%c: i1):
              %c0 = const i32 0
              br %c, bb_pre, bb_shared
            bb_pre:
              jump bb_h
            bb_h:
              br %c, bb_b, bb_shared
            bb_b:
              br %c, bb_h, bb_shared
            bb_shared:
              br %c, bb_join, bb_else
            bb_else:
              jump bb_join
            bb_join:
              jump bb_self(%c0)
            bb_self(%s: i32):
              br %c, bb_self(%s), bb_end
            bb_end:
              ret %s
            }
            func external @inner_stop(%c: i1) -> i32 {
            bb0(%c: i1):
              %c0 = const i32 0
              br %c, bb_h, bb_exit
            bb_h:
              br %c, bb_b, bb_exit
            bb_b:
              jump bb_h
            bb_exit:
              ret %c0
            }
            func external @revisit_block(%c: i1) -> i32 {
            bb0(%c: i1):
              %c0 = const i32 0
              br %c, bb1, bb2
            bb1:
              jump bb3
            bb2:
              jump bb3
            bb3:
              br %c, bb1, bb4
            bb4:
              ret %c0
            }
        ";
        let rm = parse_module(r_src)?;
        verify_module(&rm)?;
        let raised = HirMirBridge::with_data_layout(DataLayout::lp64()).raise_to_hir(&rm)?;
        let re = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&raised)?;
        verify_module(&re)?;
    }

    // 9. lower_hir.rs: C lowering coverage for multi-level designators, global float/cast/generic/addr,
    //    local union/array designators, BE bit-fields, _Atomic ops, _Bool conversions, f128 subnormals, inf/nan
    {
        let c_src = "
            struct In { int x; int y; };
            struct Out { struct In in; int z; };
            union U2 { struct In in; int k; };
            struct BF { unsigned a : 3; unsigned b : 20; char c; };
            int g_mat[2][2] = { [1][1] = 7, [1][0] = 3 };
            int g_elide[2][2] = { 1, 2, 3, 4 };
            struct Out g_o_elide = { 1, 2, 3 };
            union U2 g_u_des = { .in.x = 5 };
            union U2 g_u_elide = { 1, 2 };
            int g_arr[4] = { 1, 2, 3, 4 };
            int *g_p_add_rev = 1 + g_arr;
            int *g_p_sub = &g_arr[3] - 1;
            int *g_p_cast = (int *)(void *)&g_arr[0];
            const char *g_str = \"abc\";
            int g_f2i = (int)2.9;
            double g_f2f = (double)1.5f;
            double g_shl_cast = (double)(1 << 2);
            int g_gen = _Generic(1, int: 42, default: 0);
            double g_fops = (double)5 + 1.0 - 0.5 * 2.0 + (double)'A' + (double)true + (double)false;
            float g_i2f32 = 1 << 2;
            double g_i2f64 = 3 << 1;
            long double g_i2f128 = 5 << 1;
            void *g_np = nullptr;
            char g_s_non[4] = { 65, 66 };
            char g_s_one[4] = { 65 };
            int helper_fn(void) { return 0; }
            int test_all(int *p) {
                int lm[2][2] = { [1][1] = 9 };
                union U2 lu1 = { .in.y = 4 };
                union U2 lu2 = { 7 };
                struct BF bf = { { 3 }, 10, 1 };
                ++bf.a;
                bf.a += 2;
                _Atomic struct BF abf = { 1, 2, 3 };
                ++abf.a;
                abf.a++;
                abf.a += 1;
                _Bool b = 1;
                b--;
                _Bool bf1 = 1.5f;
                _Bool bf2 = 2.5;
                _Bool bp = p;
                _Atomic int ai = 10;
                ai -= 2;
                ai &= 7;
                ai |= 8;
                ai ^= 3;
                ai += 1.5;
                _Atomic short ash = 1;
                ash += 2;
                _Atomic _Bool ab = 0;
                ab++;
                _Atomic double ad = 1.0;
                ad++;
                char cs1[4] = { { 1 } };
                char cs2[4] = { [0] = 'a' };
                return lm[1][1] + lu1.in.y + lu2.k + bf.a + abf.a + b + bf1 + bf2 + bp
                    + ai + ash + ab + (int)ad + cs1[0] + cs2[0]
                    + g_mat[1][1] + g_elide[1][1] + g_o_elide.z + g_u_des.in.x + g_u_elide.in.y
                    + *g_p_add_rev + *g_p_sub + *g_p_cast + g_str[0] + g_f2i + (int)g_f2f + g_gen
                    + (int)g_fops + (int)g_i2f32 + (int)g_i2f64 + (int)g_i2f128 + g_s_non[0] + g_s_one[0];
            }
        ";
        let mut map = stratum_diagnostics::SourceMap::new();
        let file = map.add_root("cov.c", c_src)?;
        let mut interner = stratum_arena::Interner::new();
        let lexed = stratum_c_lexer::lex(c_src, file, &mut interner)?;
        let fin = stratum_c_parser::finalize_with_dialect(
            &lexed.tokens,
            &mut interner,
            stratum_c_lexer::Dialect::C23,
        );
        let parsed = stratum_c_parser::parse_with_dialect(
            &fin.tokens,
            interner,
            stratum_c_lexer::Dialect::C23,
        )?;
        let lowered = stratum_c_bridge::lower(&parsed.ast)?;
        let little_mod =
            HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&lowered.hir)?;
        verify_module(&little_mod)?;
        let big_mod =
            HirMirBridge::with_data_layout(DataLayout::lp64_be()).lower_from_hir(&lowered.hir)?;
        verify_module(&big_mod)?;

        // Direct HIR tests for inf/infinity/nan float literal strings, f128 subnormals & rounding,
        // and HirNode::FloatLiteral/Nullptr/StringLiteral/Cast/eval_const_addr edges
        let sp = default_span();
        for lit in ["inf", "infinity", "nan", "1.5f"] {
            let mut h = HirContext::new();
            let f64_t = h.alloc_type(HirType::Float { bits: 64 })?;
            let fl = h.intern(lit)?;
            let fl_node = h.alloc(HirNode::FloatLiteral(fl), sp)?;
            let gn = h.intern("gf")?;
            let gvar = h.alloc(
                HirNode::Var {
                    name: gn,
                    ty: f64_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(fl_node)),
                },
                sp,
            )?;
            let root = h.alloc(HirNode::Module(vec![gvar]), sp)?;
            h.set_root(root);
            let m = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h)?;
            verify_module(&m)?;
        }
        // f128_bits_to_f64: subnormal (round up, tie-to-even odd, tie-to-even even), normal round-up & tie-to-even
        // f64 min subnormal = 2^-1074 -> f128 exp = 16383 - 1074 = 15309 (0x3bcd)
        let f128_sub_exact = 0x3bcd_u128 << 112;
        ensure(f128_bits_to_f64(f128_sub_exact) > 0.0, "f128 sub exact")?;
        ensure(
            f128_bits_to_f64(f128_sub_exact | (1_u128 << 111) | 1) > 0.0,
            "f128 sub rem>half",
        )?;
        ensure(
            f128_bits_to_f64((0x3bce_u128 << 112) | (1_u128 << 111) | (1_u128 << 110)) > 0.0,
            "f128 sub odd tie",
        )?;
        ensure(
            f128_bits_to_f64((0x3bce_u128 << 112) | (1_u128 << 110)) > 0.0,
            "f128 sub even tie",
        )?;
        // Normal f128 -> f64: rem > half, tie odd, tie even
        ensure(
            f128_bits_to_f64((0x3fff_u128 << 112) | (1_u128 << 59) | 1) >= 1.0,
            "f128 norm rem>half",
        )?;
        ensure(
            f128_bits_to_f64((0x3fff_u128 << 112) | (1_u128 << 60) | (1_u128 << 59)) >= 1.0,
            "f128 norm odd tie",
        )?;
        ensure(
            f128_bits_to_f64((0x3fff_u128 << 112) | (1_u128 << 59)) >= 1.0,
            "f128 norm even tie",
        )?;
        // Direct HIR: non-constant global pointer init, OOB/bad designators, f128->bool, ptr cast const,
        // const_from_i128 f128, eval_const_addr / eval_const_lvalue_addr None arms, non-ptr stride
        {
            use stratum_hir::{
                Designator, Field as HirField, RecordKind, TagKind, UnaryOp as HirUnOp,
            };
            let mut h = HirContext::new();
            let i32_t = h.alloc_type(HirType::Int {
                signed: true,
                width: stratum_hir::IntWidth::W32,
            })?;
            let i64_t = h.alloc_type(HirType::Int {
                signed: true,
                width: stratum_hir::IntWidth::W64,
            })?;
            let bool_t = h.alloc_type(HirType::Bool)?;
            let f128_t = h.alloc_type(HirType::Float { bits: 128 })?;
            let ptr_t = h.alloc_type(HirType::Pointer(i32_t))?;
            let i8_t = h.alloc_type(HirType::Int {
                signed: true,
                width: stratum_hir::IntWidth::W8,
            })?;
            let arr_i8 = h.alloc_type(HirType::Array {
                element: i8_t,
                length: Some(4),
            })?;
            let arr_i32 = h.alloc_type(HirType::Array {
                element: i32_t,
                length: Some(2),
            })?;
            let arr_2d = h.alloc_type(HirType::Array {
                element: arr_i32,
                length: Some(2),
            })?;
            let rec_tag = h.intern("RecCov")?;
            let fld_x = h.intern("x")?;
            let fld_bad = h.intern("missing_fld")?;
            let rec_decl = h.alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(rec_tag),
                    fields: vec![HirField {
                        name: Some(fld_x),
                        ty: i32_t,
                        bit_width: None,
                    }],
                },
                sp,
            )?;
            let rec_t = h.alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(rec_tag),
            })?;
            let gn1 = h.intern("ga")?;
            let g1 = h.alloc(
                HirNode::Var {
                    name: gn1,
                    ty: i32_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                sp,
            )?;
            let g_arr_sym = h.intern("garr")?;
            let g_arr_node = h.alloc(
                HirNode::Var {
                    name: g_arr_sym,
                    ty: arr_i32,
                    flags: DeclFlags::default(),
                    init: None,
                },
                sp,
            )?;
            let g_fn_sym = h.intern("gfn")?;
            let g_fn_node = h.alloc(
                HirNode::Function {
                    name: g_fn_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                sp,
            )?;
            let nref = h.alloc(HirNode::Name(gn1), sp)?;
            let garr_ref = h.alloc(HirNode::Name(g_arr_sym), sp)?;
            let gfn_ref = h.alloc(HirNode::Name(g_fn_sym), sp)?;
            let lit0 = h.alloc(HirNode::IntLiteral(0), sp)?;
            let lit1 = h.alloc(HirNode::IntLiteral(1), sp)?;
            let lit5 = h.alloc(HirNode::IntLiteral(5), sp)?;
            // 1. const_from_i128 for FloatKind::F128 (shift -> eval_const_f64 returns None!)
            let shl_expr = h.alloc(
                HirNode::Binary {
                    op: stratum_hir::BinaryOp::Shl,
                    lhs: lit1,
                    rhs: lit1,
                },
                sp,
            )?;
            let g_f128_sym = h.intern("gf128")?;
            let g_f128 = h.alloc(
                HirNode::Var {
                    name: g_f128_sym,
                    ty: f128_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(shl_expr)),
                },
                sp,
            )?;
            // 2. apply_resolved_int_cast `_ => raw`: Cast to Pointer inside const expr
            let ptr_cast_0 = h.alloc(
                HirNode::Cast {
                    ty: ptr_t,
                    operand: lit0,
                },
                sp,
            )?;
            let g_p0_sym = h.intern("gp0")?;
            let g_p0 = h.alloc(
                HirNode::Var {
                    name: g_p0_sym,
                    ty: ptr_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(ptr_cast_0)),
                },
                sp,
            )?;
            // 3. eval_const_addr: FuncAddr + 1 (not GlobalAddr), GlobalAddr + nonconst, non-ptr stride ((int64)garr + 1)
            let fn_plus_1 = h.alloc(
                HirNode::Binary {
                    op: stratum_hir::BinaryOp::Add,
                    lhs: gfn_ref,
                    rhs: lit1,
                },
                sp,
            )?;
            let garr_plus_nc = h.alloc(
                HirNode::Binary {
                    op: stratum_hir::BinaryOp::Add,
                    lhs: garr_ref,
                    rhs: nref,
                },
                sp,
            )?;
            let cast_arr_i64 = h.alloc(
                HirNode::Cast {
                    ty: i64_t,
                    operand: garr_ref,
                },
                sp,
            )?;
            let i64_plus_1 = h.alloc(
                HirNode::Binary {
                    op: stratum_hir::BinaryOp::Add,
                    lhs: cast_arr_i64,
                    rhs: lit1,
                },
                sp,
            )?;
            let non_addr_add = h.alloc(
                HirNode::Binary {
                    op: stratum_hir::BinaryOp::Add,
                    lhs: nref,
                    rhs: nref,
                },
                sp,
            )?;
            let non_addr_sub = h.alloc(
                HirNode::Binary {
                    op: stratum_hir::BinaryOp::Sub,
                    lhs: nref,
                    rhs: nref,
                },
                sp,
            )?;
            let g_ptr_sym = h.intern("gptr")?;
            let g_ptr_node = h.alloc(
                HirNode::Var {
                    name: g_ptr_sym,
                    ty: ptr_t,
                    flags: DeclFlags::default(),
                    init: None,
                },
                sp,
            )?;
            let gptr_ref = h.alloc(HirNode::Name(g_ptr_sym), sp)?;
            // 4. File-scope compound literal member address `&((RecCov){0}.x)` lowers cleanly,
            //    while non-constant bases `&(gptr->x)`, `&(gptr[0])`, `&(garr[nref])`, `&(*gptr)`
            //    return None in `eval_const_lvalue_addr` and are rejected.
            let cl_rec = h.alloc(
                HirNode::CompoundLiteral {
                    ty: rec_t,
                    init: HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(lit0),
                    }]),
                },
                sp,
            )?;
            let mem_cl = h.alloc(
                HirNode::Member {
                    base: cl_rec,
                    field: fld_x,
                    arrow: false,
                },
                sp,
            )?;
            let addr_mem_cl = h.alloc(
                HirNode::Unary {
                    op: HirUnOp::AddressOf,
                    operand: mem_cl,
                },
                sp,
            )?;
            let mem_non_g = h.alloc(
                HirNode::Member {
                    base: gptr_ref,
                    field: fld_x,
                    arrow: true,
                },
                sp,
            )?;
            let addr_mem_ng = h.alloc(
                HirNode::Unary {
                    op: HirUnOp::AddressOf,
                    operand: mem_non_g,
                },
                sp,
            )?;
            let idx_ptr_node = h.alloc(
                HirNode::Index {
                    base: gptr_ref,
                    index: lit0,
                },
                sp,
            )?;
            let addr_ptr_idx = h.alloc(
                HirNode::Unary {
                    op: HirUnOp::AddressOf,
                    operand: idx_ptr_node,
                },
                sp,
            )?;
            let idx_var_node = h.alloc(
                HirNode::Index {
                    base: garr_ref,
                    index: nref,
                },
                sp,
            )?;
            let addr_var_idx = h.alloc(
                HirNode::Unary {
                    op: HirUnOp::AddressOf,
                    operand: idx_var_node,
                },
                sp,
            )?;
            let deref_gptr = h.alloc(
                HirNode::Unary {
                    op: HirUnOp::Deref,
                    operand: gptr_ref,
                },
                sp,
            )?;
            let addr_deref = h.alloc(
                HirNode::Unary {
                    op: HirUnOp::AddressOf,
                    operand: deref_gptr,
                },
                sp,
            )?;
            // 5. Global multi-level designators: OOB `[5][0] = 1` + scalar recursion `[0][0] = 1` on 1D array
            let g_oob_sym = h.intern("goob")?;
            let g_oob = h.alloc(
                HirNode::Var {
                    name: g_oob_sym,
                    ty: arr_2d,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Index(lit5), Designator::Index(lit0)],
                        value: HirInit::Expr(lit1),
                    }])),
                },
                sp,
            )?;
            let g_sc_sym = h.intern("gsc")?;
            let g_sc = h.alloc(
                HirNode::Var {
                    name: g_sc_sym,
                    ty: arr_i32,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Index(lit0), Designator::Index(lit0)],
                        value: HirInit::Expr(lit1),
                    }])),
                },
                sp,
            )?;
            // 6. Function exercising: f128->bool coerce, local OOB `[5][0]`, local bad index desig, local bad field desig, local scalar desig
            let fl_1 = h.intern("1.0")?;
            let fl_node = h.alloc(HirNode::FloatLiteral(fl_1), sp)?;
            let cast_f128 = h.alloc(
                HirNode::Cast {
                    ty: f128_t,
                    operand: fl_node,
                },
                sp,
            )?;
            let bool_var_sym = h.intern("lb")?;
            let lv_b = h.alloc(
                HirNode::Var {
                    name: bool_var_sym,
                    ty: bool_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(cast_f128)),
                },
                sp,
            )?;
            let arr2_var_sym = h.intern("la")?;
            let lv_a = h.alloc(
                HirNode::Var {
                    name: arr2_var_sym,
                    ty: arr_2d,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![Designator::Field(fld_bad)],
                            value: HirInit::Expr(lit1),
                        },
                        InitEntry {
                            designators: vec![Designator::Index(lit5), Designator::Index(lit0)],
                            value: HirInit::Expr(lit1),
                        },
                    ])),
                },
                sp,
            )?;
            let arr1_var_sym = h.intern("la1")?;
            let lv_1d = h.alloc(
                HirNode::Var {
                    name: arr1_var_sym,
                    ty: arr_i32,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Index(lit0), Designator::Index(lit0)],
                        value: HirInit::Expr(lit1),
                    }])),
                },
                sp,
            )?;
            let rec_var_sym = h.intern("lr")?;
            let lv_r = h.alloc(
                HirNode::Var {
                    name: rec_var_sym,
                    ty: rec_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Field(fld_bad)],
                        value: HirInit::Expr(lit1),
                    }])),
                },
                sp,
            )?;
            let ret_stmt = h.alloc(HirNode::Return(Some(lit0)), sp)?;
            let body = h.alloc(HirNode::Block(vec![lv_b, ret_stmt]), sp)?;
            let tf_sym = h.intern("tf")?;
            let tf = h.alloc(
                HirNode::Function {
                    name: tf_sym,
                    params: Vec::new(),
                    ret: i32_t,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                sp,
            )?;
            // Wire valid direct-HIR globals and check unsupported pointer/array inits are rejected.
            let gp_i64_sym = h.intern("gp_i64_plus_1")?;
            let gp_i64 = h.alloc(
                HirNode::Var {
                    name: gp_i64_sym,
                    ty: ptr_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(i64_plus_1)),
                },
                sp,
            )?;
            let gp_cl_sym = h.intern("gp_cl_member")?;
            let gp_cl = h.alloc(
                HirNode::Var {
                    name: gp_cl_sym,
                    ty: ptr_t,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(addr_mem_cl)),
                },
                sp,
            )?;
            let base_items = vec![
                rec_decl, g1, g_arr_node, g_fn_node, g_ptr_node, g_f128, g_p0, gp_i64, gp_cl, tf,
            ];
            let root = h.alloc(HirNode::Module(base_items.clone()), sp)?;
            h.set_root(root);
            let m_dir = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&h)?;
            verify_module(&m_dir)?;
            // Out-of-bounds and excess designators in global & local initializers must return Err.
            for (bad_global, msg) in [
                (g_oob, "OOB global array designator rejected"),
                (g_sc, "excess designator on global scalar element rejected"),
            ] {
                let mut items = base_items.clone();
                items.push(bad_global);
                let bad_root = h.alloc(HirNode::Module(items), sp)?;
                h.set_root(bad_root);
                ensure(
                    HirMirBridge::with_data_layout(DataLayout::lp64())
                        .lower_from_hir(&h)
                        .is_err(),
                    msg,
                )?;
            }
            for (idx, (bad_local, msg)) in [
                (lv_a, "OOB/field designator on local 2D array rejected"),
                (lv_r, "unknown field designator on local record rejected"),
                (lv_1d, "excess designator on local scalar element rejected"),
            ]
            .into_iter()
            .enumerate()
            {
                let bad_body = h.alloc(HirNode::Block(vec![bad_local, ret_stmt]), sp)?;
                let bad_fn_sym = h.intern(&format!("tf_bad_desig_{idx}"))?;
                let bad_fn = h.alloc(
                    HirNode::Function {
                        name: bad_fn_sym,
                        params: Vec::new(),
                        ret: i32_t,
                        variadic: false,
                        flags: DeclFlags::default(),
                        body: Some(bad_body),
                    },
                    sp,
                )?;
                let mut lsc_items = base_items.clone();
                lsc_items.push(bad_fn);
                let lsc_root = h.alloc(HirNode::Module(lsc_items), sp)?;
                h.set_root(lsc_root);
                ensure(
                    HirMirBridge::with_data_layout(DataLayout::lp64())
                        .lower_from_hir(&h)
                        .is_err(),
                    msg,
                )?;
            }
            for (idx, expr) in [
                fn_plus_1,
                garr_plus_nc,
                non_addr_add,
                non_addr_sub,
                addr_mem_ng,
                addr_ptr_idx,
                addr_var_idx,
                addr_deref,
            ]
            .into_iter()
            .enumerate()
            {
                let nm = h.intern(&format!("gp_case_{idx}"))?;
                let bad_g = h.alloc(
                    HirNode::Var {
                        name: nm,
                        ty: ptr_t,
                        flags: DeclFlags::default(),
                        init: Some(HirInit::Expr(expr)),
                    },
                    sp,
                )?;
                let mut bad_items = base_items.clone();
                bad_items.push(bad_g);
                let bad_root = h.alloc(HirNode::Module(bad_items), sp)?;
                h.set_root(bad_root);
                ensure(
                    HirMirBridge::with_data_layout(DataLayout::lp64())
                        .lower_from_hir(&h)
                        .is_err(),
                    "unsupported static pointer init rejected",
                )?;
            }
            let gb_sym = h.intern("gb")?;
            let gb_var = h.alloc(
                HirNode::Var {
                    name: gb_sym,
                    ty: arr_i8,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(nref)),
                },
                sp,
            )?;
            let mut bad_items = base_items;
            bad_items.push(gb_var);
            let bad_root = h.alloc(HirNode::Module(bad_items), sp)?;
            h.set_root(bad_root);
            ensure(
                HirMirBridge::with_data_layout(DataLayout::lp64())
                    .lower_from_hir(&h)
                    .is_err(),
                "unsupported static array init rejected",
            )?;

            // Synthetic HIR coverage for:
            // - unknown field designator in static union init (lower_hir.rs:606-608)
            // - forward goto to undeclared label inside a VLA block (lower_hir.rs:1435-1436)
            // - static enum constant cast (lower_hir.rs:4334)
            // - static f128 float literal (lower_hir.rs:4423-4424)
            let mut sh = HirContext::new();
            let si32 = sh.alloc_type(HirType::Int {
                signed: true,
                width: stratum_hir::IntWidth::W32,
            })?;
            let sf128 = sh.alloc_type(HirType::Float { bits: 128 })?;
            let enum_tag = sh.intern("SE")?;
            let enum_variant = sh.intern("SE_A")?;
            let enum_ty = sh.alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: Some(enum_tag),
            })?;
            let enum_decl = sh.alloc(
                HirNode::Enumeration {
                    tag: Some(enum_tag),
                    variants: vec![stratum_hir::EnumVariant {
                        name: enum_variant,
                        value: None,
                    }],
                },
                sp,
            )?;
            let union_tag = sh.intern("SU")?;
            let union_member = sh.intern("fa")?;
            let missing_member = sh.intern("no_field")?;
            let union_decl = sh.alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(union_tag),
                    fields: vec![stratum_hir::Field {
                        name: Some(union_member),
                        ty: si32,
                        bit_width: None,
                    }],
                },
                sp,
            )?;
            let union_ty = sh.alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: Some(union_tag),
            })?;
            let lit1 = sh.alloc(HirNode::IntLiteral(1), sp)?;
            let cast_enum = sh.alloc(
                HirNode::Cast {
                    ty: enum_ty,
                    operand: lit1,
                },
                sp,
            )?;
            let global_enum_sym = sh.intern("g_se")?;
            let global_enum = sh.alloc(
                HirNode::Var {
                    name: global_enum_sym,
                    ty: enum_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(cast_enum)),
                },
                sp,
            )?;
            let f128_sym = sh.intern("1.5")?;
            let f128_lit = sh.alloc(HirNode::FloatLiteral(f128_sym), sp)?;
            let global_f128_sym = sh.intern("g_f128")?;
            let global_f128 = sh.alloc(
                HirNode::Var {
                    name: global_f128_sym,
                    ty: sf128,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(f128_lit)),
                },
                sp,
            )?;
            let global_union_sym = sh.intern("g_su")?;
            let global_union = sh.alloc(
                HirNode::Var {
                    name: global_union_sym,
                    ty: union_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::List(vec![InitEntry {
                        designators: vec![Designator::Field(missing_member)],
                        value: HirInit::Expr(lit1),
                    }])),
                },
                sp,
            )?;
            let f128_ret = sh.alloc(HirNode::Return(Some(f128_lit)), sp)?;
            let f128_body = sh.alloc(HirNode::Block(vec![f128_ret]), sp)?;
            let f128_fn_sym = sh.intern("ret_f128")?;
            let f128_fn = sh.alloc(
                HirNode::Function {
                    name: f128_fn_sym,
                    params: Vec::new(),
                    ret: sf128,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(f128_body),
                },
                sp,
            )?;
            let sh_root = sh.alloc(
                HirNode::Module(vec![
                    enum_decl,
                    union_decl,
                    global_enum,
                    global_f128,
                    f128_fn,
                ]),
                sp,
            )?;
            sh.set_root(sh_root);
            let _ = HirMirBridge::with_data_layout(DataLayout::lp64()).lower_from_hir(&sh)?;
            let bad_u_root = sh.alloc(HirNode::Module(vec![union_decl, global_union]), sp)?;
            sh.set_root(bad_u_root);
            ensure(
                HirMirBridge::with_data_layout(DataLayout::lp64())
                    .lower_from_hir(&sh)
                    .is_err(),
                "unknown union field designator rejected",
            )?;

            // Direct interp_mem & interp_value_matches_type coverage:
            // - empty-elements Aggregate union in InterpValue::from_const_value (interp_mem.rs:286/296)
            // - store_value of Aggregate union whose field 0 is a bit-field (interp_mem.rs:1294-1295)
            // - interp_value_matches_type for Void, Undef, F32, F64, F128, Raw (interp.rs:1610-1626)
            let mut im = MirModule::new();
            im.set_data_layout(Some(DataLayout::lp64()));
            let ty_int32 = im.ty_i32()?;
            let ty_unit = im.ty_void()?;
            let ty_flt32 = im.ty_float(FloatKind::F32)?;
            let ty_flt64 = im.ty_float(FloatKind::F64)?;
            let ty_flt128 = im.ty_float(FloatKind::F128)?;
            let bf_u_ty = im.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: ty_int32,
                    bit_width: Some(3),
                }],
            })?;
            let mut mem_cov = InterpMemory::new(DataLayout::lp64(), false);
            let empty_u_val = InterpValue::from_const_value(
                &im,
                &mem_cov,
                &ConstValue::Aggregate {
                    ty: bf_u_ty,
                    elements: Vec::new(),
                },
            )?;
            ensure(
                matches!(empty_u_val, InterpValue::Raw { .. }),
                "empty union aggregate yields zero raw",
            )?;
            let bf_u_alloc = mem_cov.alloc(4, 4, true, true)?;
            mem_cov.store_value(
                &im,
                PointerVal::from_alloc(bf_u_alloc, 0),
                &InterpValue::Aggregate {
                    ty: bf_u_ty,
                    elements: vec![InterpValue::i32(5)],
                },
            )?;
            // Programmatic functions for every arm of interp_value_matches_type
            for (fname, pty, good, bad) in [
                ("p_void", ty_unit, InterpValue::Void, InterpValue::i32(0)),
                (
                    "p_f32",
                    ty_flt32,
                    InterpValue::Float32(1.0_f32.to_bits()),
                    InterpValue::i32(0),
                ),
                (
                    "p_f64",
                    ty_flt64,
                    InterpValue::Float64(1.0_f64.to_bits()),
                    InterpValue::i32(0),
                ),
                (
                    "p_f128",
                    ty_flt128,
                    InterpValue::Float128(0),
                    InterpValue::i32(0),
                ),
                (
                    "p_raw",
                    bf_u_ty,
                    InterpValue::Raw {
                        ty: bf_u_ty,
                        bytes: vec![0; 1],
                        init: vec![0xff; 1],
                        prov: vec![None; 1],
                    },
                    InterpValue::Raw {
                        ty: ty_int32,
                        bytes: vec![0; 4],
                        init: vec![0xff; 4],
                        prov: vec![None; 4],
                    },
                ),
            ] {
                let sig = im.intern_type(MirType::Func {
                    params: vec![pty],
                    ret: ty_unit,
                    variadic: false,
                })?;
                let fsym = im.intern(fname)?;
                let fid = im.add_func(MirFunction::new(
                    fsym,
                    sig,
                    Linkage::External,
                    synthetic_span(),
                ))?;
                let mut fb = FuncBuilder::new(&mut im, fid)?;
                let bb = fb.create_block(None)?;
                let _ = fb.add_block_param(bb, pty)?;
                fb.switch_to(bb);
                fb.ret(None)?;
                im.func_mut(fid).entry = Some(bb);
                ensure(interpret(&im, fname, &[good]).is_ok(), "good arg matches")?;
                ensure(interpret(&im, fname, &[bad]).is_err(), "bad arg rejected")?;
                ensure(
                    interpret(&im, fname, &[InterpValue::Undef(pty)]).is_ok(),
                    "matching undef accepted",
                )?;
                let wrong_undef = if pty == ty_int32 { ty_flt32 } else { ty_int32 };
                ensure(
                    interpret(&im, fname, &[InterpValue::Undef(wrong_undef)]).is_err(),
                    "mismatched undef rejected",
                )?;
            }
        }
    }
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Batch 3 Round 1 R-3 and R-10 const_eval validation regressions"
)]
fn review_batch3_round1_const_eval_regressions() -> TestResult {
    use crate::const_eval::{
        EvalOutcome, eval_binary, eval_cast, eval_cmp, eval_pure_intrinsic, eval_unary,
    };

    let mut m = MirModule::with_data_layout(crate::DataLayout::lp64());
    let bool_ty = m.ty_int(IntBits::I1)?;
    let i32_ty = m.ty_int(IntBits::I32)?;
    let empty_struct_ty = m.intern_type(MirType::Struct {
        name: None,
        fields: Vec::new(),
        packed: false,
    })?;
    let vec4_int_ty = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 4,
    })?;
    let f32_ty = m.ty_float(FloatKind::F32)?;
    let vec4_flt_ty = m.intern_type(MirType::Vector {
        elem: f32_ty,
        lanes: 4,
    })?;
    let short_ty = m.ty_int(IntBits::I16)?;
    let vec2_short_ty = m.intern_type(MirType::Vector {
        elem: short_ty,
        lanes: 2,
    })?;
    let vec4_bool_ty = m.intern_type(MirType::Vector {
        elem: bool_ty,
        lanes: 4,
    })?;
    let empty_agg = ConstValue::Aggregate {
        ty: empty_struct_ty,
        elements: Vec::new(),
    };

    // R-10(1): Empty aggregates (and < 2 lanes) must never pass vector lane dispatch,
    // and impure / wrong-arity intrinsics must always return NonConstant.
    ensure(
        eval_binary(&m, BinOp::FAdd, &empty_agg, &empty_agg) == EvalOutcome::NonConstant,
        "R-10 empty aggregate FAdd must be NonConstant",
    )?;
    ensure(
        eval_unary(&m, UnOp::Neg, &empty_agg) == EvalOutcome::NonConstant,
        "R-10 empty aggregate Neg must be NonConstant",
    )?;
    ensure(
        eval_cmp(&m, CmpOp::Eq, &empty_agg, &empty_agg, empty_struct_ty)
            == EvalOutcome::NonConstant,
        "R-10 empty aggregate Eq must be NonConstant",
    )?;
    ensure(
        eval_pure_intrinsic(
            &m,
            Intrinsic::MemCopy { volatile: false },
            core::slice::from_ref(&empty_agg),
            None,
        ) == EvalOutcome::NonConstant,
        "R-10 impure MemCopy on empty aggregate must be NonConstant",
    )?;
    ensure(
        eval_pure_intrinsic(&m, Intrinsic::Clz, &[empty_agg], None) == EvalOutcome::NonConstant,
        "R-10 Clz on empty aggregate must be NonConstant",
    )?;
    ensure(
        eval_pure_intrinsic(
            &m,
            Intrinsic::Clz,
            &[
                ConstValue::Aggregate {
                    ty: vec2_short_ty,
                    elements: vec![
                        ConstValue::int(IntBits::I16, 1),
                        ConstValue::int(IntBits::I16, 2),
                    ],
                },
                ConstValue::Aggregate {
                    ty: vec2_short_ty,
                    elements: vec![
                        ConstValue::int(IntBits::I16, 3),
                        ConstValue::int(IntBits::I16, 4),
                    ],
                },
            ],
            None,
        ) == EvalOutcome::NonConstant,
        "R-10 wrong-arity vector Clz must be NonConstant",
    )?;

    // R-10(2): Vector eval_cast must enforce lane count match for all cast ops (not just BitCast).
    let two_lane_i16 = ConstValue::Aggregate {
        ty: vec2_short_ty,
        elements: vec![
            ConstValue::int(IntBits::I16, 1),
            ConstValue::int(IntBits::I16, 2),
        ],
    };
    for (op, to_ty) in [
        (CastOp::ZExt, vec4_int_ty),
        (CastOp::SExt, vec4_int_ty),
        (CastOp::Trunc, vec4_bool_ty),
        (CastOp::SiToFp, vec4_flt_ty),
    ] {
        ensure(
            eval_cast(&m, op, &two_lane_i16, to_ty) == EvalOutcome::NonConstant,
            "R-10 mismatched lane count in eval_cast must return NonConstant",
        )?;
    }

    // R-10(3): Rotl/Rotr and overflow intrinsics must enforce equal operand widths,
    // and Rotl/Rotr must truncate shift amount to operand width.
    let i8_val = ConstValue::int(IntBits::I8, 0x81);
    let i32_one = ConstValue::int(IntBits::I32, 1);
    for intr in [
        Intrinsic::Rotl,
        Intrinsic::Rotr,
        Intrinsic::SAddOverflow,
        Intrinsic::UAddOverflow,
        Intrinsic::SSubOverflow,
        Intrinsic::USubOverflow,
        Intrinsic::SMulOverflow,
        Intrinsic::UMulOverflow,
    ] {
        ensure(
            eval_pure_intrinsic(&m, intr, &[i8_val.clone(), i32_one.clone()], None)
                == EvalOutcome::NonConstant,
            "R-10 width mismatch in pure intrinsic must return NonConstant",
        )?;
    }
    let i8_oversized_shift = ConstValue::Int {
        bits: IntBits::I8,
        value: 0x101,
    };
    ensure(
        eval_pure_intrinsic(&m, Intrinsic::Rotl, &[i8_val, i8_oversized_shift], None)
            == EvalOutcome::Value(ConstValue::int(IntBits::I8, 0x03)),
        "R-10 Rotl must mask shift operand to bit width before modulo",
    )?;

    // R-10(4): Bswap requires bits >= 16 and multiple of 8.
    let i12_bits = IntBits::new(12).ok_or("i12")?;
    for bad_bswap in [
        ConstValue::int(i12_bits, 0xabc),
        ConstValue::int(IntBits::I1, 1),
        ConstValue::int(IntBits::I8, 0xab),
    ] {
        ensure(
            eval_pure_intrinsic(&m, Intrinsic::Bswap, &[bad_bswap], None)
                == EvalOutcome::NonConstant,
            "R-10 Bswap on narrow or non-byte-multiple width must return NonConstant",
        )?;
    }
    ensure(
        eval_pure_intrinsic(
            &m,
            Intrinsic::Bswap,
            &[ConstValue::int(IntBits::I16, 0x1234)],
            None,
        ) == EvalOutcome::Value(ConstValue::int(IntBits::I16, 0x3412)),
        "R-10 valid 16-bit Bswap must still fold",
    )?;

    // R-3: Nested depth-2 Aggregate must be rejected without recursing.
    let nested_agg = ConstValue::Aggregate {
        ty: vec2_short_ty,
        elements: vec![two_lane_i16.clone(), two_lane_i16],
    };
    ensure(
        eval_binary(&m, BinOp::Add, &nested_agg, &nested_agg) == EvalOutcome::NonConstant,
        "R-3 nested aggregate Add must return NonConstant",
    )?;
    ensure(
        eval_unary(&m, UnOp::Neg, &nested_agg) == EvalOutcome::NonConstant,
        "R-3 nested aggregate Neg must return NonConstant",
    )?;
    ensure(
        eval_cmp(&m, CmpOp::Eq, &nested_agg, &nested_agg, vec4_bool_ty) == EvalOutcome::NonConstant,
        "R-3 nested aggregate Eq must return NonConstant",
    )?;
    ensure(
        eval_pure_intrinsic(&m, Intrinsic::Clz, &[nested_agg], None) == EvalOutcome::NonConstant,
        "R-3 nested aggregate Clz must return NonConstant",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 1 MIR regressions R-1 (post-dominance/StackSave inlining guards) and R-2 (degenerate branch diamond-join raising)"
)]
fn review_batch4_round1_r1_r2_mir_regressions() -> TestResult {
    use crate::bridge::{HirMirBridge, MirBridge};
    use crate::{InterpValue, interpret};

    // R-1(a): `InstKind::StackSave` must report `may_trap() == true`.
    ensure(
        InstKind::StackSave.may_trap(),
        "R-1 InstKind::StackSave::may_trap() must be true",
    )?;

    // Helper: `@callee` has a single non-eliminable stack slot (`slots_all_eliminable == false`
    // because reading an uninitialized slot keeps the slot live across mem2reg/SROA) and
    // `inline(always)`. `run_inline` may hoist it ONLY when `call_site_post_dominates_entry`
    // proves every execution path reaches the call without cycling, aborting, invoking, or
    // trapping on `undef`/`StackSave`.
    let callee_ir = "\
        func internal @callee() -> i32 !attrs(inline=always) {
          slot %s0: i32
          bb0:
            %p = stack_addr %s0
            %v = load i32, %p
            ret %v
        }
    ";

    // R-1(b) positive control: straight-line trap-free prefix before the call DOES inline.
    {
        let src = format!(
            "{callee_ir}\n\
             func external @caller() -> i32 {{\n\
               bb0:\n\
                 %a = const i32 1\n\
                 %b = add i32 %a, %a\n\
                 jump bb_target\n\
               bb_target:\n\
                 %r = call @callee()\n\
                 ret %r\n\
             }}\n"
        );
        let mut m = parse_module(&src)?;
        verify_module(&m)?;
        let changed = crate::opt_scalar::run_inline(&mut m)?;
        verify_module(&m)?;
        let caller = m.find_func("caller").ok_or("missing caller")?;
        ensure(
            changed && !m.func(caller).slots.is_empty(),
            "R-1 positive control: straight-line post-dominating call site should inline",
        )?;
    }

    // R-1(c) negative cases: none of these may inline `@callee` (caller must keep 0 slots).
    let blocked_callers = [
        (
            "non-reaching loop bypassing call site",
            "func external @caller() -> i32 {
               bb0:
                 %c = const i1 0
                 br %c, bb_loop, bb_target
               bb_loop:
                 jump bb_loop
               bb_target:
                 %r = call @callee()
                 ret %r
             }",
        ),
        (
            "Invoke terminator before call site",
            "declare external @may_trap() -> void
             func external @caller() -> i32 {
               bb0:
                 invoke @may_trap() -> bb_target unwind bb_catch
               bb_catch(%e: ptr, %s: i32):
                 jump bb_target
               bb_target:
                 %r = call @callee()
                 ret %r
             }",
        ),
        (
            "undef-trapping instruction before call site",
            "func external @caller() -> i32 {
               bb0:
                 %u = const undef i32
                 %x = add i32 %u, %u
                 %r = call @callee()
                 ret %r
             }",
        ),
        (
            "Branch on may-be-undef condition before call site",
            "func external @caller(%c: i1) -> i32 {
               bb0(%c: i1):
                 br %c, bb1, bb2
               bb1:
                 jump bb_target
               bb2:
                 jump bb_target
               bb_target:
                 %r = call @callee()
                 ret %r
             }",
        ),
        (
            "Switch on may-be-undef scrutinee before call site",
            "func external @caller(%s: i32) -> i32 {
               bb0(%s: i32):
                 switch %s, default bb_target, [0 => bb_target]
               bb_target:
                 %r = call @callee()
                 ret %r
             }",
        ),
        (
            "StackSave before call site",
            "func external @caller() -> i32 {
               bb0:
                 %tok = stack_save
                 %r = call @callee()
                 ret %r
             }",
        ),
    ];
    for (label, caller_ir) in blocked_callers {
        let src = format!("{callee_ir}\n{caller_ir}\n");
        let mut m = parse_module(&src)?;
        verify_module(&m)?;
        let changed = crate::opt_scalar::run_inline(&mut m)?;
        verify_module(&m)?;
        let caller = m.find_func("caller").ok_or("missing caller")?;
        ensure(
            !changed && m.func(caller).slots.is_empty(),
            &format!("R-1 must NOT hoist non-eliminable callee slot across {label}"),
        )?;
    }

    // R-2: Degenerate `then_bb == else_bb` branch must NOT trigger `find_diamond_join` to emit a
    // `goto` to an unlabeled block when raising MIR to HIR.
    for (label, mir_src, expected) in [
        (
            "degenerate branch into loop header",
            "func external @f(%c0: i1, %c1: i1) -> i32 {
               bb0(%c0: i1, %c1: i1):
                 br %c0, bb1, bb1
               bb1:
                 jump bb2
               bb2:
                 br %c1, bb1, bb3
               bb3:
                 %z = const i32 0
                 ret %z
             }",
            0_i128,
        ),
        (
            "degenerate branch to single-pred block",
            "func external @f(%c0: i1, %c1: i1) -> i32 {
               bb0(%c0: i1, %c1: i1):
                 br %c0, bb1, bb1
               bb1:
                 %z = const i32 7
                 ret %z
             }",
            7_i128,
        ),
    ] {
        let m = parse_module(mir_src)?;
        verify_module(&m)?;
        let hir = HirMirBridge::new().raise_to_hir(&m)?;
        let resolved = stratum_hir::resolve(&hir)?;
        ensure(
            !resolved.has_errors(),
            &format!(
                "R-2 raised HIR for {label} failed resolve: {:?}\nHIR:\n{}",
                resolved.diagnostics(),
                hir.dump_root()
            ),
        )?;
        let relowered = HirMirBridge::new().lower_from_hir(&hir)?;
        verify_module(&relowered)?;
        let args = [
            InterpValue::Int {
                bits: IntBits::I1,
                value: 1,
            },
            InterpValue::Int {
                bits: IntBits::I1,
                value: 0,
            },
        ];
        let got = interpret(&relowered, "f", &args)?.value.as_signed_int();
        ensure(
            got == Some(expected),
            &format!("R-2 round-trip for {label} expected {expected}, got {got:?}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Batch 4 Round 2 R-6 diamond call-graph SCCs, R-7 memoized byte-alignment DAG, R-8 DataLayout validation, and R-9 iterative raise traversals"
)]
fn review_batch4_round2_r6_r7_r8_r9_regressions() -> TestResult {
    use crate::bridge::{HirMirBridge, MirBridge};
    use crate::{DataLayout, Endian, Error, OptLevel, interpret, optimize};

    // R-6: Acyclic diamond call graph where `leaf.raw() < helper.raw()` (`FuncId(0) main ->
    // FuncId(1) mid -> {FuncId(2) leaf, FuncId(3) helper}`, `helper -> leaf`) must NOT merge
    // `{leaf, helper}` into a cyclic SCC and must allow `sroa` + `mem2reg` on a target-neutral
    // module with a struct stack slot in `mid`.
    {
        let diamond_mir = "\
            func external @main() -> i32 {
              bb0:
                %r = call @mid()
                ret %r
            }

            func internal @mid() -> i32 {
              slot %p: struct { i32, i32 }
              bb0:
                %pa = stack_addr %p
                %f0 = field_addr %pa, struct { i32, i32 }, 0
                %a = call @leaf()
                store i32 %a, %f0
                %f1 = field_addr %pa, struct { i32, i32 }, 1
                %b = call @helper()
                store i32 %b, %f1
                %v0 = load i32, %f0
                %v1 = load i32, %f1
                %sum = add i32 %v0, %v1
                ret %sum
            }

            func internal @leaf() -> i32 {
              slot %tmp: i32
              bb0:
                %ta = stack_addr %tmp
                %c = const i32 10
                store i32 %c, %ta
                %v = load i32, %ta
                ret %v
            }

            func internal @helper() -> i32 {
              bb0:
                %x = call @leaf()
                %one = const i32 1
                %y = add i32 %x, %one
                ret %y
            }
        ";
        let mut m = parse_module(diamond_mir)?;
        verify_module(&m)?;
        let before = interpret(&m, "main", &[])?.value.as_signed_int();
        ensure(
            before == Some(21),
            &format!("R-6 baseline expected 21, got {before:?}"),
        )?;
        let mid_id = m.find_func("mid").ok_or("missing mid")?;
        let sroa_changed = crate::opt_mem::run_sroa(&mut m, mid_id)?;
        ensure(
            sroa_changed,
            "R-6 expected run_sroa to decompose mid's struct slot on acyclic diamond call graph",
        )?;
        let _ = optimize(&mut m, OptLevel::O2)?;
        verify_module(&m)?;
        let after = interpret(&m, "main", &[])?.value.as_signed_int();
        ensure(
            after == Some(21),
            &format!("R-6 O2 expected 21, got {after:?}"),
        )?;
        let main_id = m.find_func("main").ok_or("missing main")?;
        ensure(
            m.func(main_id).slots.is_empty(),
            &format!(
                "R-6 expected all stack slots promoted/eliminated in acyclic diamond call graph, remaining main slots: {:?}",
                m.func(main_id).slots.len()
            ),
        )?;
        if let Some(mid_id) = m.find_func("mid") {
            ensure(
                m.func(mid_id).slots.is_empty(),
                "R-6 expected mid struct slot promoted by sroa+mem2reg on acyclic diamond",
            )?;
        }
    }

    // R-7: 42-level binary struct DAG (`%S0 = struct { i8, i8 }`, ..., `%S40 = struct { %S39, %S39 }`)
    // with `align 1` on a target-neutral module must raise in linear time without hanging.
    {
        let mut m = MirModule::new();
        let i8_ty = m.ty_int(IntBits::I8)?;
        let mut cur = i8_ty;
        for i in 0..41 {
            let name = m.intern(&format!("S{i}"))?;
            cur = m.intern_type(MirType::Struct {
                name: Some(name),
                fields: vec![
                    StructField {
                        name: None,
                        ty: cur,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: cur,
                        bit_width: None,
                    },
                ],
                packed: false,
            })?;
        }
        let gname = m.intern("g_dag")?;
        m.add_global(GlobalVar {
            name: gname,
            ty: cur,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            init: None,
            align: Some(1),
            span: synthetic_span(),
        })?;
        let ret_i32 = m.ty_i32()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: ret_i32,
            variadic: false,
        })?;
        let fname = m.intern("f_dag")?;
        let fid = m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            synthetic_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let _ = b.add_slot(Some("s"), cur, Some(1))?;
            let z = b.const_int(IntBits::I32, 0)?;
            b.ret(Some(z))?;
        }
        verify_module(&m)?;
        let hir = HirMirBridge::new().raise_to_hir(&m)?;
        ensure(hir.root().is_some(), "R-7 DAG raise must produce HIR root")?;
    }

    // R-8: Invalid `DataLayout` passed to `HirMirBridge::with_data_layout` must fail immediately
    // with `Error::Verify("invalid module DataLayout")` in `raise_to_hir`, `lower_from_hir`, and
    // `lower_resolved`.
    {
        let bad_zero = DataLayout {
            endian: Endian::Little,
            pointer_bytes: 0,
            pointer_align: 0,
            max_int_align: 0,
            f128_align: 0,
        };
        let bad_f128 = DataLayout {
            endian: Endian::Little,
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 8,
            f128_align: 32,
        };

        let mir_f128 = parse_module("global external align 32 @gf: f128")?;
        verify_module(&mir_f128)?;
        for bad in [bad_zero, bad_f128] {
            let Err(err) = HirMirBridge::with_data_layout(bad).raise_to_hir(&mir_f128) else {
                return Err("R-8 raise_to_hir must reject invalid DataLayout".into());
            };
            ensure(
                matches!(&err, Error::Verify(msg) if msg.contains("invalid module DataLayout")),
                &format!(
                    "R-8 raise_to_hir expected Verify(invalid module DataLayout), got {err:?}"
                ),
            )?;
        }

        let mut hir = stratum_hir::HirContext::new();
        let sp = synthetic_span();
        let i32_h = hir.alloc_type(stratum_hir::HirType::Int {
            signed: true,
            width: stratum_hir::IntWidth::W32,
        })?;
        let sz = hir.alloc(stratum_hir::HirNode::SizeofType(i32_h), sp)?;
        let arr_h = hir.alloc_type(stratum_hir::HirType::Array {
            element: i32_h,
            length: None,
        })?;
        hir.set_array_length_expr(arr_h, sz);
        let a_sym = hir.intern("a")?;
        let a_var = hir.alloc(
            stratum_hir::HirNode::Var {
                name: a_sym,
                ty: arr_h,
                flags: stratum_hir::DeclFlags::default(),
                init: None,
            },
            sp,
        )?;
        let root = hir.alloc(stratum_hir::HirNode::Module(vec![a_var]), sp)?;
        hir.set_root(root);

        for bad in [bad_zero, bad_f128] {
            let Err(err) = HirMirBridge::with_data_layout(bad).lower_from_hir(&hir) else {
                return Err("R-8 lower_from_hir must reject invalid DataLayout".into());
            };
            ensure(
                matches!(&err, Error::Verify(msg) if msg.contains("invalid module DataLayout")),
                &format!(
                    "R-8 lower_from_hir expected Verify(invalid module DataLayout), got {err:?}"
                ),
            )?;
        }

        let valid_resolved =
            stratum_hir::resolve_with_layout(&hir, Some(DataLayout::lp64().hir_resolve_layout()))?;
        ensure(!valid_resolved.has_errors(), "valid LP64 resolve")?;
        for bad in [bad_zero, bad_f128] {
            let Err(err) =
                HirMirBridge::with_data_layout(bad).lower_resolved(&hir, &valid_resolved)
            else {
                return Err("R-8 lower_resolved must reject invalid DataLayout".into());
            };
            ensure(
                matches!(&err, Error::Verify(msg) if msg.contains("invalid module DataLayout")),
                &format!(
                    "R-8 lower_resolved expected Verify(invalid module DataLayout), got {err:?}"
                ),
            )?;
        }
    }

    // R-9: Deeply nested `[1 x ... [1 x i32]]` array chains, nested 1-element `ConstValue::Aggregate`
    // initializers, and deeply nested zero-sized inner arrays must raise iteratively without
    // stack overflow or O(N^2) slowdown.
    {
        let depth = 6_000_usize;
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let mut arr_ty = i32_ty;
        let mut agg_val = ConstValue::int(IntBits::I32, 42);
        for _ in 0..depth {
            arr_ty = m.intern_type(MirType::Array {
                elem: arr_ty,
                len: 1,
            })?;
            agg_val = ConstValue::Aggregate {
                ty: arr_ty,
                elements: vec![agg_val],
            };
        }
        let g_deep = m.intern("g_deep")?;
        m.add_global(GlobalVar {
            name: g_deep,
            ty: arr_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            init: Some(agg_val),
            align: None,
            span: synthetic_span(),
        })?;

        let mut zarr_ty = m.intern_type(MirType::Array {
            elem: i32_ty,
            len: 0,
        })?;
        for _ in 0..depth {
            zarr_ty = m.intern_type(MirType::Array {
                elem: zarr_ty,
                len: 1,
            })?;
        }
        let g_zero = m.intern("g_zero_deep")?;
        m.add_global(GlobalVar {
            name: g_zero,
            ty: zarr_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            init: Some(ConstValue::Zero(zarr_ty)),
            align: None,
            span: synthetic_span(),
        })?;

        verify_module(&m)?;
        let hir = HirMirBridge::new().raise_to_hir(&m)?;
        ensure(
            hir.root().is_some(),
            "R-9 deep array/aggregate raise must produce HIR root",
        )?;
        drop(hir);
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 3 const_eval validation (R-12) and linear-time optimizer passes (R-15)"
)]
fn review_batch5_round3_const_eval_and_perf_regressions() -> TestResult {
    use crate::const_eval::{
        EvalOutcome, eval_binary, eval_cast, eval_cmp, eval_pure_intrinsic, eval_unary,
    };
    use crate::inst::{BinOp, CastOp, CmpOp, Intrinsic, UnOp};
    use crate::model::MirModule;
    use crate::opt::{PassId, run_pass};
    use crate::opt_analysis::apply_value_replacements;
    use crate::parse::parse_module;
    use crate::types::{IntBits, MirType, StructField};
    use crate::value::ConstValue;
    use crate::verify::verify_module;
    use core::fmt::Write as _;

    // R-12: Width-direction checks on Trunc/ZExt/SExt, masked IntToPtr zero, and MirType::Vector
    // validation on ConstValue::Aggregate operands.
    {
        let mut m = MirModule::new();
        let i1_ty = m.ty_i1()?;
        let i8_ty = m.ty_int(IntBits::I8)?;
        let i32_ty = m.ty_i32()?;
        let ptr_ty = m.ty_ptr()?;
        let fa = m.intern("a")?;
        let fb = m.intern("b")?;
        let st_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: Some(fa),
                    ty: i32_ty,
                    bit_width: None,
                },
                StructField {
                    name: Some(fb),
                    ty: i32_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        let arr_ty = m.intern_type(MirType::Array {
            elem: i32_ty,
            len: 2,
        })?;
        let vec2_i32 = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 2,
        })?;
        let vec2_i8 = m.intern_type(MirType::Vector {
            elem: i8_ty,
            lanes: 2,
        })?;
        let vec2_i1 = m.intern_type(MirType::Vector {
            elem: i1_ty,
            lanes: 2,
        })?;

        let c8 = ConstValue::int(IntBits::I8, 255);
        let c32 = ConstValue::int(IntBits::I32, 0x1234);
        // Invalid integer cast width directions must return NonConstant.
        for (op, val, dst) in [
            (CastOp::Trunc, &c8, i32_ty),
            (CastOp::Trunc, &c32, i32_ty),
            (CastOp::ZExt, &c32, i8_ty),
            (CastOp::ZExt, &c32, i32_ty),
            (CastOp::SExt, &c32, i8_ty),
            (CastOp::SExt, &c32, i32_ty),
        ] {
            ensure(
                eval_cast(&m, op, val, dst) == EvalOutcome::NonConstant,
                "R-12 invalid cast must return NonConstant",
            )?;
        }
        // Valid width directions still evaluate.
        ensure(
            eval_cast(&m, CastOp::Trunc, &c32, i8_ty)
                == EvalOutcome::Value(ConstValue::int(IntBits::I8, 0x34)),
            "R-12 valid Trunc must evaluate",
        )?;
        ensure(
            eval_cast(&m, CastOp::ZExt, &c8, i32_ty)
                == EvalOutcome::Value(ConstValue::int(IntBits::I32, 255)),
            "R-12 valid ZExt must evaluate",
        )?;
        // Unmasked zero in IntToPtr must truncate before comparing with 0.
        let unmasked_zero = ConstValue::Int {
            bits: IntBits::I8,
            value: 0x100,
        };
        ensure(
            eval_cast(&m, CastOp::IntToPtr, &unmasked_zero, ptr_ty)
                == EvalOutcome::Value(ConstValue::NullPtr),
            "R-12 IntToPtr must mask source value to IntBits width before zero check",
        )?;

        // Non-vector aggregates (struct / array) must be rejected by every lane-wise evaluator.
        let st_val = ConstValue::Aggregate {
            ty: st_ty,
            elements: vec![c32.clone(), c32.clone()],
        };
        let arr_val = ConstValue::Aggregate {
            ty: arr_ty,
            elements: vec![c32.clone(), c32],
        };
        let v_i32 = ConstValue::Aggregate {
            ty: vec2_i32,
            elements: vec![
                ConstValue::int(IntBits::I32, 1),
                ConstValue::int(IntBits::I32, 2),
            ],
        };
        let v_i8 = ConstValue::Aggregate {
            ty: vec2_i8,
            elements: vec![
                ConstValue::int(IntBits::I8, 1),
                ConstValue::int(IntBits::I8, 2),
            ],
        };
        for non_vec in [&st_val, &arr_val] {
            ensure(
                eval_binary(&m, BinOp::Add, non_vec, non_vec) == EvalOutcome::NonConstant,
                "R-12 non-vector aggregate eval_binary must be NonConstant",
            )?;
            ensure(
                eval_unary(&m, UnOp::Neg, non_vec) == EvalOutcome::NonConstant,
                "R-12 non-vector aggregate eval_unary must be NonConstant",
            )?;
            ensure(
                eval_cmp(&m, CmpOp::Eq, non_vec, non_vec, vec2_i1) == EvalOutcome::NonConstant,
                "R-12 non-vector aggregate eval_cmp must be NonConstant",
            )?;
            ensure(
                eval_cast(&m, CastOp::Trunc, non_vec, vec2_i8) == EvalOutcome::NonConstant,
                "R-12 non-vector aggregate eval_cast must be NonConstant",
            )?;
            ensure(
                eval_pure_intrinsic(&m, Intrinsic::Clz, core::slice::from_ref(non_vec), None)
                    == EvalOutcome::NonConstant,
                "R-12 non-vector aggregate eval_pure_intrinsic must be NonConstant",
            )?;
        }
        // Mismatched vector types or invalid scalar result type on vector cmp/intrinsic rejected.
        ensure(
            eval_cmp(&m, CmpOp::Eq, &v_i32, &v_i32, i1_ty) == EvalOutcome::NonConstant,
            "R-12 vector eval_cmp with scalar i1 result_ty must be NonConstant",
        )?;
        ensure(
            eval_cmp(&m, CmpOp::Eq, &v_i32, &v_i8, vec2_i1) == EvalOutcome::NonConstant,
            "R-12 vector eval_cmp with mismatched vector types must be NonConstant",
        )?;
        ensure(
            eval_pure_intrinsic(&m, Intrinsic::Rotl, &[v_i32.clone(), v_i8], None)
                == EvalOutcome::NonConstant,
            "R-12 vector eval_pure_intrinsic with mismatched vector types must be NonConstant",
        )?;
        ensure(
            eval_pure_intrinsic(
                &m,
                Intrinsic::Clz,
                core::slice::from_ref(&v_i32),
                Some(i32_ty),
            ) == EvalOutcome::NonConstant,
            "R-12 vector eval_pure_intrinsic with scalar result_ty must be NonConstant",
        )?;
    }

    // R-15: Linear-time replacement chain compression, DSE, simplify_cfg block merging, and SROA.
    {
        // (1) 5,000-element replacement chain + cycle in `apply_value_replacements`.
        let n = 5000_usize;
        let mut src = String::from("func external @chain(%x: i32) -> i32 {\nbb0(%x: i32):\n");
        writeln!(src, "  %v0 = copy %x")?;
        for i in 1..n {
            writeln!(src, "  %v{i} = copy %v{}", i - 1)?;
        }
        writeln!(src, "  ret %v{}\n}}", n - 1)?;
        let mut m = parse_module(&src)?;
        let fid = m.find_func("chain").ok_or("chain")?;
        let mut repls = Vec::with_capacity(n);
        let bb0 = m.func(fid).entry.ok_or("entry")?;
        let param_x = *m.func(fid).block(bb0).params.first().ok_or("param_x")?;
        let mut prev = param_x;
        for &iid in &m.func(fid).block(bb0).insts {
            let res = m.func(fid).inst(iid).result.ok_or("res")?;
            repls.push((res, prev));
            prev = res;
        }
        let resolved = apply_value_replacements(&mut m, fid, &repls);
        ensure(
            resolved.len() == n && resolved.values().all(|&v| v == param_x),
            "R-15 apply_value_replacements must compress entire chain to root",
        )?;

        // (2) `run_dse` and `run_simplify_cfg` over 500 chained parameterized blocks.
        let bcount = 500_usize;
        let mut dse_src =
            String::from("func external @many(%x: i32) -> i32 {\n  slot %s: i32\nbb0(%x: i32):\n");
        writeln!(dse_src, "  %p0 = stack_addr %s")?;
        writeln!(dse_src, "  store i32 %x, %p0")?;
        writeln!(dse_src, "  %l0 = load i32, %p0")?;
        writeln!(dse_src, "  jump bb1(%l0)")?;
        for i in 1..bcount {
            writeln!(dse_src, "bb{i}(%a{i}: i32):")?;
            writeln!(dse_src, "  %p{i} = stack_addr %s")?;
            writeln!(dse_src, "  store i32 %a{i}, %p{i}")?;
            writeln!(dse_src, "  %l{i} = load i32, %p{i}")?;
            if i + 1 < bcount {
                writeln!(dse_src, "  jump bb{}(%l{i})", i + 1)?;
            } else {
                writeln!(dse_src, "  ret %l{i}")?;
            }
        }
        dse_src.push_str("}\n");
        let mut m_dse = parse_module(&dse_src)?;
        let _ = run_pass(&mut m_dse, PassId::Dse)?;
        let _ = run_pass(&mut m_dse, PassId::SimplifyCfg)?;
        verify_module(&m_dse)?;

        // (3) `run_sroa_module` over 100 functions with SROA struct slots.
        let mut sroa_src = String::new();
        for f in 0..100_usize {
            writeln!(
                sroa_src,
                "func internal @f{f}(%x: i32) -> i32 {{\n  slot %st: struct {{ \"a\": i32, \"b\": i32 }}\nbb0(%x: i32):\n  %p = stack_addr %st\n  %fa = field_addr %p, struct {{ \"a\": i32, \"b\": i32 }}, 0\n  store i32 %x, %fa\n  %v = load i32, %fa\n  ret %v\n}}"
            )?;
        }
        let mut m_sroa = parse_module(&sroa_src)?;
        ensure(
            run_pass(&mut m_sroa, PassId::Sroa)?,
            "R-15 SROA must promote across all 100 functions",
        )?;
        verify_module(&m_sroa)?;
    }

    Ok(())
}

#[test]
fn review_batch8_round2_r9_deep_cfg_raise_hir() -> TestResult {
    use crate::bridge::LowerOptions;
    use crate::lower_hir::lower_hir_to_mir;
    use crate::raise_hir::raise_mir_to_hir;
    use crate::{InterpValue, interpret};
    use core::fmt::Write as _;

    // (1) 5,000-block linear branch chain `bb0 -> bb1 -> ... -> bb5000` with a shared `exit`
    // block: every `bb_{i+1}` has `preds.len() == 1` and `find_diamond_join` is `None`.
    const CHAIN_LEN: usize = 5_000;
    let mut src = String::from("func external @deep_chain(%x: i32) -> i32 {\nbb0(%x: i32):\n");
    for i in 0..CHAIN_LEN {
        if i > 0 {
            writeln!(src, "bb{i}:")?;
        }
        writeln!(src, "  %k{i} = const i32 {i}")?;
        writeln!(src, "  %c{i} = cmp.eq i32 %x, %k{i}")?;
        writeln!(src, "  br %c{i}, bb_exit(%k{i}), bb{}", i + 1)?;
    }
    writeln!(src, "bb{CHAIN_LEN}:")?;
    writeln!(src, "  %k_end = const i32 {CHAIN_LEN}")?;
    writeln!(src, "  jump bb_exit(%k_end)")?;
    writeln!(src, "bb_exit(%res: i32):")?;
    writeln!(src, "  ret %res")?;
    src.push_str("}\n");

    let m = parse_module(&src)?;
    verify_module(&m)?;
    let hir = raise_mir_to_hir(&m)?;
    let resolved = stratum_hir::resolve(&hir)?;
    ensure(
        !resolved.has_errors(),
        &format!(
            "R-9 raised 5,000-block branch chain failed HIR resolve: {:?}",
            resolved.diagnostics()
        ),
    )?;
    let m2 = lower_hir_to_mir(&hir, LowerOptions::default())?;
    verify_module(&m2)?;
    for arg in [0_i128, 37, 2_500, 4_999, 9_999] {
        let a = InterpValue::int(IntBits::I32, arg.cast_unsigned());
        let orig = interpret(&m, "deep_chain", core::slice::from_ref(&a))?
            .value
            .as_signed_int();
        let rt = interpret(&m2, "deep_chain", &[a])?.value.as_signed_int();
        ensure(
            orig == rt,
            &format!("R-9 differential mismatch for arg={arg}: orig={orig:?}, rt={rt:?}"),
        )?;
    }

    // (2) 200-deep nested reducible `while` headers raised without stack overflow or HIR errors.
    let loop_depth: usize = 200;
    let mut loop_src =
        String::from("func external @deep_loops(%c: i1) -> i32 {\nbb0(%c: i1):\n  jump h0\n");
    for i in 0..loop_depth {
        let next_in = if i + 1 < loop_depth {
            format!("h{}", i + 1)
        } else {
            "body_leaf".to_string()
        };
        let exit = if i == 0 {
            "done".to_string()
        } else {
            format!("h{}", i - 1)
        };
        writeln!(loop_src, "h{i}:")?;
        writeln!(loop_src, "  br %c, {next_in}, {exit}")?;
    }
    writeln!(loop_src, "body_leaf:")?;
    writeln!(loop_src, "  jump h{}", loop_depth - 1)?;
    writeln!(loop_src, "done:")?;
    writeln!(loop_src, "  %z = const i32 7")?;
    writeln!(loop_src, "  ret %z")?;
    loop_src.push_str("}\n");

    let ml = parse_module(&loop_src)?;
    verify_module(&ml)?;
    let hir_l = raise_mir_to_hir(&ml)?;
    let res_l = stratum_hir::resolve(&hir_l)?;
    ensure(
        !res_l.has_errors(),
        &format!(
            "R-9 raised 200-deep nested while loops failed HIR resolve: {:?}",
            res_l.diagnostics()
        ),
    )?;
    let ml2 = lower_hir_to_mir(&hir_l, LowerOptions::default())?;
    verify_module(&ml2)?;
    ensure(
        interpret(&ml2, "deep_loops", &[InterpValue::bool(false)])?
            .value
            .as_signed_int()
            == Some(7),
        "R-9 deep_loops(false) must return 7 after round-trip",
    )?;

    Ok(())
}
