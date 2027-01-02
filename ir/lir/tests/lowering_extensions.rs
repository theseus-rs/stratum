//! Differential MIR-vs-LIR tests for extended MIR lowering:
//! - 64-bit `SMulOverflow` / `UMulOverflow`
//! - Bit-field struct constant relocations
//! - `frem`, `fma`, `ffloor`, `fceil`, `ftrunc`, `fround` (`f32` and `f64`)
//! - `i128` and sub-128 wide integers (`i70`): arithmetic, div/rem, shifts, comparisons, casts,
//!   bit intrinsics, 128-bit overflow intrinsics, switch, atomics
//! - `f128` constants, arithmetic, rem, sqrt, rounding, fma, comparisons, conversions
//! - SIMD vectors (`VecSplat`, `VecExtract`, `VecInsert`, `VecShuffle`, lane-wise ops, casts,
//!   select, intrinsics, out-of-bounds trap)
//! - `va_list` (`VaStart`, `VaArg`, `VaCopy`, `VaEnd`)
//! - Exception unwinding (`Invoke`, `Throw`, `Resume`, transitive propagation, uncaught trap)

#![expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::suboptimal_flops,
    reason = "comprehensive differential test suite for extended MIR->LIR lowering"
)]

use stratum_diagnostics::{FileId, Span};
use stratum_lir::{
    LirBridge as _, LirInterpResult, LirTarget, LirVal, MirLirBridge, compile_lir, interpret,
    verify_module,
};
use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, ConstValue, DataLayout,
    FloatKind, FuncBuilder, GlobalVar, InstKind, IntBits, InterpConfig, InterpValue, Intrinsic,
    Linkage, MemFlags, MirFunction, MirInterpreter, MirModule, MirType, StructField, Terminator,
    UnOp,
};

fn sp() -> Span {
    Span::new(FileId::from_raw(0), 0, 0)
}

fn check_diff_i64(mir: &MirModule, entry: &str, mir_args: &[InterpValue], lir_args: &[LirVal]) {
    stratum_mir::verify_module(mir).unwrap();
    let cfg = InterpConfig {
        layout: mir.data_layout().unwrap_or_else(DataLayout::lp64),
        ..InterpConfig::default()
    };
    let fid = mir.find_func(entry).unwrap();
    let mut minterp = MirInterpreter::new(mir, cfg).unwrap();
    let mir_val = match minterp.call(fid, mir_args).unwrap().value {
        InterpValue::Int { value, .. } => value as u64,
        other => panic!("unexpected MIR return: {other:?}"),
    };

    for target in [LirTarget::X86_64SysV, LirTarget::Aarch64Darwin] {
        let mut lir = MirLirBridge::new(target).lower_from_mir(mir).unwrap();
        verify_module(&lir).unwrap();
        let virt = match interpret(&lir, entry, lir_args).unwrap() {
            LirInterpResult::Return(vals) => match vals[0] {
                LirVal::I8(v) => u64::from(v),
                LirVal::I16(v) => u64::from(v),
                LirVal::I32(v) => u64::from(v),
                LirVal::I64(v) => v,
                other => panic!("unexpected LIR virtual return: {other:?}"),
            },
            other => panic!("unexpected LIR virtual result on {target:?}: {other:?}"),
        };
        assert_eq!(
            virt, mir_val,
            "virtual LIR mismatch for {entry} on {target:?}: lir={virt:#x} mir={mir_val:#x}"
        );

        compile_lir(&mut lir).unwrap();
        verify_module(&lir).unwrap();
        let fr = match interpret(&lir, entry, lir_args).unwrap() {
            LirInterpResult::Return(vals) => match vals[0] {
                LirVal::I8(v) => u64::from(v),
                LirVal::I16(v) => u64::from(v),
                LirVal::I32(v) => u64::from(v),
                LirVal::I64(v) => v,
                other => panic!("unexpected LIR framed return: {other:?}"),
            },
            other => panic!("unexpected LIR framed result on {target:?}: {other:?}"),
        };
        assert_eq!(
            fr, mir_val,
            "framed LIR mismatch for {entry} on {target:?}: lir={fr:#x} mir={mir_val:#x}"
        );
    }
}

#[test]
fn mul_with_overflow_i64_matches_mir_interpreter() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i64_ty = m.ty_i64().unwrap();
    let i1_ty = m.ty_i1().unwrap();
    let pair_ty = m
        .intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i1_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })
        .unwrap();
    let sig = m
        .intern_type(MirType::Func {
            params: vec![i64_ty, i64_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();

    for (name, intr) in [
        ("smul64", Intrinsic::SMulOverflow),
        ("umul64", Intrinsic::UMulOverflow),
    ] {
        let nm = m.intern(name).unwrap();
        let fid = m
            .add_func(MirFunction::new(nm, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let pair = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: intr,
                    args: vec![ps[0], ps[1]],
                },
                pair_ty,
            )
            .unwrap();
        let prod = b
            .emit_val(
                InstKind::ExtractValue {
                    agg: pair,
                    index: 0,
                },
                i64_ty,
            )
            .unwrap();
        let ovf = b
            .emit_val(
                InstKind::ExtractValue {
                    agg: pair,
                    index: 1,
                },
                i1_ty,
            )
            .unwrap();
        let ovf64 = b.cast(CastOp::ZExt, ovf, i64_ty).unwrap();
        let c1 = b.const_int(IntBits::I64, 1).unwrap();
        let sh = b.binary(BinOp::Shl, prod, c1).unwrap();
        let packed = b.binary(BinOp::Or, sh, ovf64).unwrap();
        b.terminate(Terminator::Return(Some(packed))).unwrap();
    }

    let cases: &[(u64, u64)] = &[
        (0, 0),
        (7, 9),
        (i64::MAX as u64, 1),
        (i64::MAX as u64, 2),
        (i64::MIN as u64, 1),
        (i64::MIN as u64, u64::MAX),
        (u64::MAX, u64::MAX),
        (1_u64 << 32, 1_u64 << 32),
        ((1_u64 << 32) - 1, (1_u64 << 32) + 1),
        (0x8000_0000_0000_0001, 2),
    ];
    for &(a, b) in cases {
        let ma = [
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(a),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(b),
            },
        ];
        let la = [LirVal::I64(a), LirVal::I64(b)];
        check_diff_i64(&m, "smul64", &ma, &la);
        check_diff_i64(&m, "umul64", &ma, &la);
    }
}

#[test]
fn bitfield_struct_constant_relocation_resolves_at_runtime() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i8_ty = m.ty_int(IntBits::I8).unwrap();
    let i64_ty = m.ty_i64().unwrap();
    let ptr_ty = m.ty_ptr().unwrap();
    let gtarget_n = m.intern("target_val").unwrap();
    let gtarget = m
        .add_global(GlobalVar {
            name: gtarget_n,
            ty: i64_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::int(IntBits::I64, 0x1234_5678)),
            span: sp(),
        })
        .unwrap();
    let bf_ty = m
        .intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: Some(3),
                },
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: Some(4),
                },
                StructField {
                    name: None,
                    ty: ptr_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })
        .unwrap();
    let gbf_n = m.intern("bf_with_reloc").unwrap();
    let gbf = m
        .add_global(GlobalVar {
            name: gbf_n,
            ty: bf_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::Aggregate {
                ty: bf_ty,
                elements: vec![
                    ConstValue::int(IntBits::I8, 5),
                    ConstValue::int(IntBits::I8, 9),
                    ConstValue::GlobalAddr {
                        global: gtarget,
                        offset: 0,
                    },
                ],
            }),
            span: sp(),
        })
        .unwrap();
    let sig = m
        .intern_type(MirType::Func {
            params: vec![],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let nm = m.intern("read_bf").unwrap();
    let fid = m
        .add_func(MirFunction::new(nm, sig, Linkage::External, sp()))
        .unwrap();
    let mut b = FuncBuilder::new(&mut m, fid).unwrap();
    let base = b.emit_val(InstKind::GlobalAddr(gbf), ptr_ty).unwrap();
    let first_byte = b.load(base, i8_ty, MemFlags::default()).unwrap();
    let first64 = b.cast(CastOp::ZExt, first_byte, i64_ty).unwrap();
    let ptr_addr = b
        .emit_val(
            InstKind::FieldAddr {
                base,
                record_ty: bf_ty,
                field: 2,
            },
            ptr_ty,
        )
        .unwrap();
    let loaded_ptr = b.load(ptr_addr, ptr_ty, MemFlags::default()).unwrap();
    let val = b.load(loaded_ptr, i64_ty, MemFlags::default()).unwrap();
    let res = b.binary(BinOp::Add, val, first64).unwrap();
    b.terminate(Terminator::Return(Some(res))).unwrap();

    check_diff_i64(&m, "read_bf", &[], &[]);
}

#[test]
fn frem_rounding_and_fma_match_mir_interpreter_f32_and_f64() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let f32_ty = m.ty_float(FloatKind::F32).unwrap();
    let f64_ty = m.ty_float(FloatKind::F64).unwrap();
    let i32_ty = m.ty_i32().unwrap();
    let i64_ty = m.ty_i64().unwrap();

    let sig_u64 = m
        .intern_type(MirType::Func {
            params: vec![i64_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    for (name, intr) in [
        ("ftrunc64", Intrinsic::FTrunc),
        ("ffloor64", Intrinsic::FFloor),
        ("fceil64", Intrinsic::FCeil),
        ("fround64", Intrinsic::FRound),
    ] {
        let nm = m.intern(name).unwrap();
        let fid = m
            .add_func(MirFunction::new(nm, sig_u64, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let x = b
            .cast(CastOp::BitCast, b.entry_params()[0], f64_ty)
            .unwrap();
        let r = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: intr,
                    args: vec![x],
                },
                f64_ty,
            )
            .unwrap();
        let bits = b.cast(CastOp::BitCast, r, i64_ty).unwrap();
        b.terminate(Terminator::Return(Some(bits))).unwrap();
    }

    let sig_u32 = m
        .intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    for (name, intr) in [
        ("ftrunc32", Intrinsic::FTrunc),
        ("ffloor32", Intrinsic::FFloor),
        ("fceil32", Intrinsic::FCeil),
        ("fround32", Intrinsic::FRound),
    ] {
        let nm = m.intern(name).unwrap();
        let fid = m
            .add_func(MirFunction::new(nm, sig_u32, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let x = b
            .cast(CastOp::BitCast, b.entry_params()[0], f32_ty)
            .unwrap();
        let r = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: intr,
                    args: vec![x],
                },
                f32_ty,
            )
            .unwrap();
        let bits32 = b.cast(CastOp::BitCast, r, i32_ty).unwrap();
        let bits64 = b.cast(CastOp::ZExt, bits32, i64_ty).unwrap();
        b.terminate(Terminator::Return(Some(bits64))).unwrap();
    }

    let sig_b64 = m
        .intern_type(MirType::Func {
            params: vec![i64_ty, i64_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    {
        let nm = m.intern("frem64").unwrap();
        let fid = m
            .add_func(MirFunction::new(nm, sig_b64, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let x = b.cast(CastOp::BitCast, ps[0], f64_ty).unwrap();
        let y = b.cast(CastOp::BitCast, ps[1], f64_ty).unwrap();
        let r = b.binary(BinOp::FRem, x, y).unwrap();
        let bits = b.cast(CastOp::BitCast, r, i64_ty).unwrap();
        b.terminate(Terminator::Return(Some(bits))).unwrap();
    }
    let sig_b32 = m
        .intern_type(MirType::Func {
            params: vec![i32_ty, i32_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    {
        let nm = m.intern("frem32").unwrap();
        let fid = m
            .add_func(MirFunction::new(nm, sig_b32, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let x = b.cast(CastOp::BitCast, ps[0], f32_ty).unwrap();
        let y = b.cast(CastOp::BitCast, ps[1], f32_ty).unwrap();
        let r = b.binary(BinOp::FRem, x, y).unwrap();
        let bits32 = b.cast(CastOp::BitCast, r, i32_ty).unwrap();
        let bits64 = b.cast(CastOp::ZExt, bits32, i64_ty).unwrap();
        b.terminate(Terminator::Return(Some(bits64))).unwrap();
    }

    let sig_t64 = m
        .intern_type(MirType::Func {
            params: vec![i64_ty, i64_ty, i64_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    {
        let nm = m.intern("fma64").unwrap();
        let fid = m
            .add_func(MirFunction::new(nm, sig_t64, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let x = b.cast(CastOp::BitCast, ps[0], f64_ty).unwrap();
        let y = b.cast(CastOp::BitCast, ps[1], f64_ty).unwrap();
        let z = b.cast(CastOp::BitCast, ps[2], f64_ty).unwrap();
        let r = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Fma,
                    args: vec![x, y, z],
                },
                f64_ty,
            )
            .unwrap();
        let bits = b.cast(CastOp::BitCast, r, i64_ty).unwrap();
        b.terminate(Terminator::Return(Some(bits))).unwrap();
    }
    let sig_t32 = m
        .intern_type(MirType::Func {
            params: vec![i32_ty, i32_ty, i32_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    {
        let nm = m.intern("fma32").unwrap();
        let fid = m
            .add_func(MirFunction::new(nm, sig_t32, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let x = b.cast(CastOp::BitCast, ps[0], f32_ty).unwrap();
        let y = b.cast(CastOp::BitCast, ps[1], f32_ty).unwrap();
        let z = b.cast(CastOp::BitCast, ps[2], f32_ty).unwrap();
        let r = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Fma,
                    args: vec![x, y, z],
                },
                f32_ty,
            )
            .unwrap();
        let bits32 = b.cast(CastOp::BitCast, r, i32_ty).unwrap();
        let bits64 = b.cast(CastOp::ZExt, bits32, i64_ty).unwrap();
        b.terminate(Terminator::Return(Some(bits64))).unwrap();
    }

    let f64_vals = [
        0.0_f64,
        -0.0_f64,
        0.5,
        -0.5,
        0.499_999_999_999_999_94,
        -0.499_999_999_999_999_94,
        1.5,
        -1.5,
        2.5,
        -2.5,
        3.75,
        -3.75,
        4_503_599_627_370_495.5,
        4_503_599_627_370_496.0,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ];
    for x in f64_vals {
        let bits = x.to_bits();
        let ma = [InterpValue::Int {
            bits: IntBits::I64,
            value: u128::from(bits),
        }];
        let la = [LirVal::I64(bits)];
        for f in ["ftrunc64", "ffloor64", "fceil64", "fround64"] {
            check_diff_i64(&m, f, &ma, &la);
        }
    }

    let f32_vals = [
        0.0_f32,
        -0.0_f32,
        0.5,
        -0.5,
        1.5,
        -1.5,
        2.25,
        -2.25,
        8_388_607.5,
        8_388_608.0,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ];
    for x in f32_vals {
        let bits = x.to_bits();
        let ma = [InterpValue::Int {
            bits: IntBits::I32,
            value: u128::from(bits),
        }];
        let la = [LirVal::I32(bits)];
        for f in ["ftrunc32", "ffloor32", "fceil32", "fround32"] {
            check_diff_i64(&m, f, &ma, &la);
        }
    }

    for (x, y) in [
        (5.5_f64, 2.0_f64),
        (-5.5, 2.0),
        (5.5, -2.0),
        (1e30, 0.3),
        (1.0, 3.0),
        (0.0, 5.0),
        (-0.0, 5.0),
        (3.5, f64::INFINITY),
        (f64::from_bits(1), f64::from_bits(2)),
    ] {
        let ma = [
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(x.to_bits()),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(y.to_bits()),
            },
        ];
        let la = [LirVal::I64(x.to_bits()), LirVal::I64(y.to_bits())];
        check_diff_i64(&m, "frem64", &ma, &la);
    }

    for (x, y) in [(5.5_f32, 2.0_f32), (-5.5, 2.0), (1e20, 0.3), (0.0, 3.0)] {
        let ma = [
            InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(x.to_bits()),
            },
            InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(y.to_bits()),
            },
        ];
        let la = [LirVal::I32(x.to_bits()), LirVal::I32(y.to_bits())];
        check_diff_i64(&m, "frem32", &ma, &la);
    }

    let fma64_cases = [
        (
            1.0_f64 + f64::EPSILON,
            1.0_f64 + f64::EPSILON,
            -1.0 - 2.0 * f64::EPSILON,
        ),
        (1.5, 2.5, -3.75),
        (-0.0, 1.0, -0.0),
        (-0.0, 1.0, 0.0),
        (1e200, 1e200, -1e308),
        (1e-200, 1e-200, 1e-300),
    ];
    for (x, y, z) in fma64_cases {
        let ma = [
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(x.to_bits()),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(y.to_bits()),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(z.to_bits()),
            },
        ];
        let la = [
            LirVal::I64(x.to_bits()),
            LirVal::I64(y.to_bits()),
            LirVal::I64(z.to_bits()),
        ];
        check_diff_i64(&m, "fma64", &ma, &la);
    }

    let fma32_cases = [
        (
            1.0_f32 + f32::EPSILON,
            1.0_f32 + f32::EPSILON,
            -1.0 - 2.0 * f32::EPSILON,
        ),
        (1.5, 2.5, -3.75),
        (-0.0, 1.0, -0.0),
    ];
    for (x, y, z) in fma32_cases {
        let ma = [
            InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(x.to_bits()),
            },
            InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(y.to_bits()),
            },
            InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(z.to_bits()),
            },
        ];
        let la = [
            LirVal::I32(x.to_bits()),
            LirVal::I32(y.to_bits()),
            LirVal::I32(z.to_bits()),
        ];
        check_diff_i64(&m, "fma32", &ma, &la);
    }
}

#[test]
fn i128_and_sub128_ops_intrinsics_switch_and_atomics_match_mir_interpreter() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i128_ty = m.ty_int(IntBits::I128).unwrap();
    let i70_bits = IntBits::new(70).unwrap();
    let i70_ty = m.ty_int(i70_bits).unwrap();
    let i64_ty = m.ty_i64().unwrap();
    let i1_ty = m.ty_i1().unwrap();
    let f64_ty = m.ty_float(FloatKind::F64).unwrap();
    let ptr_ty = m.ty_ptr().unwrap();
    let ovf_pair_ty = m
        .intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i128_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i1_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })
        .unwrap();

    let sig = m
        .intern_type(MirType::Func {
            params: vec![i64_ty, i64_ty, i64_ty, i64_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let nm = m.intern("test_i128").unwrap();
    let fid = m
        .add_func(MirFunction::new(nm, sig, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let c64 = b.const_int(IntBits::I128, 64).unwrap();
        let alo = b.cast(CastOp::ZExt, ps[0], i128_ty).unwrap();
        let ahi = b.cast(CastOp::ZExt, ps[1], i128_ty).unwrap();
        let ahi_sh = b.binary(BinOp::Shl, ahi, c64).unwrap();
        let a = b.binary(BinOp::Or, alo, ahi_sh).unwrap();

        let blo = b.cast(CastOp::ZExt, ps[2], i128_ty).unwrap();
        let bhi = b.cast(CastOp::ZExt, ps[3], i128_ty).unwrap();
        let bhi_sh = b.binary(BinOp::Shl, bhi, c64).unwrap();
        let bv = b.binary(BinOp::Or, blo, bhi_sh).unwrap();

        let mut acc = b.binary(BinOp::Add, a, bv).unwrap();
        for op in [
            BinOp::Sub,
            BinOp::Mul,
            BinOp::SDiv,
            BinOp::UDiv,
            BinOp::SRem,
            BinOp::URem,
            BinOp::And,
            BinOp::Or,
            BinOp::Xor,
        ] {
            let r = b.binary(op, a, bv).unwrap();
            acc = b.binary(BinOp::Xor, acc, r).unwrap();
        }
        let sh = b.const_int(IntBits::I128, 71).unwrap();
        for op in [BinOp::Shl, BinOp::LShr, BinOp::AShr] {
            let r = b.binary(op, a, sh).unwrap();
            acc = b.binary(BinOp::Add, acc, r).unwrap();
        }
        for op in [UnOp::Neg, UnOp::Not] {
            let r = b.unary(op, a).unwrap();
            acc = b.binary(BinOp::Xor, acc, r).unwrap();
        }
        for pred in [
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
            let c = b.cmp(pred, a, bv).unwrap();
            let cz = b.cast(CastOp::ZExt, c, i128_ty).unwrap();
            let c1 = b.const_int(IntBits::I128, 1).unwrap();
            acc = b.binary(BinOp::Shl, acc, c1).unwrap();
            acc = b.binary(BinOp::Xor, acc, cz).unwrap();
        }
        for intr in [
            Intrinsic::Clz,
            Intrinsic::Ctz,
            Intrinsic::Popcnt,
            Intrinsic::Bswap,
            Intrinsic::BitReverse,
        ] {
            let r = b
                .emit_val(
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![a],
                    },
                    i128_ty,
                )
                .unwrap();
            acc = b.binary(BinOp::Xor, acc, r).unwrap();
        }
        let rot_amt = b.const_int(IntBits::I128, 37).unwrap();
        for intr in [Intrinsic::Rotl, Intrinsic::Rotr] {
            let r = b
                .emit_val(
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![a, rot_amt],
                    },
                    i128_ty,
                )
                .unwrap();
            acc = b.binary(BinOp::Xor, acc, r).unwrap();
        }
        for intr in [
            Intrinsic::SAddOverflow,
            Intrinsic::UAddOverflow,
            Intrinsic::SSubOverflow,
            Intrinsic::USubOverflow,
            Intrinsic::SMulOverflow,
            Intrinsic::UMulOverflow,
        ] {
            let p = b
                .emit_val(
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![a, bv],
                    },
                    ovf_pair_ty,
                )
                .unwrap();
            let v0 = b
                .emit_val(InstKind::ExtractValue { agg: p, index: 0 }, i128_ty)
                .unwrap();
            let v1 = b
                .emit_val(InstKind::ExtractValue { agg: p, index: 1 }, i1_ty)
                .unwrap();
            let v1w = b.cast(CastOp::ZExt, v1, i128_ty).unwrap();
            acc = b.binary(BinOp::Xor, acc, v0).unwrap();
            acc = b.binary(BinOp::Add, acc, v1w).unwrap();
        }

        let a70 = b.cast(CastOp::Trunc, a, i70_ty).unwrap();
        let b70 = b.cast(CastOp::Trunc, bv, i70_ty).unwrap();
        let p70 = b.binary(BinOp::Mul, a70, b70).unwrap();
        let p128 = b.cast(CastOp::SExt, p70, i128_ty).unwrap();
        acc = b.binary(BinOp::Xor, acc, p128).unwrap();

        let af = b.cast(CastOp::SiToFp, a, f64_ty).unwrap();
        let af_back = b.cast(CastOp::FpToSi, af, i128_ty).unwrap();
        let bf = b.cast(CastOp::UiToFp, bv, f64_ty).unwrap();
        let bf_back = b.cast(CastOp::FpToUi, bf, i128_ty).unwrap();
        acc = b.binary(BinOp::Xor, acc, af_back).unwrap();
        acc = b.binary(BinOp::Xor, acc, bf_back).unwrap();

        let slot = b.add_slot(None, i128_ty, Some(16)).unwrap();
        let addr = b.emit_val(InstKind::StackAddr(slot), ptr_ty).unwrap();
        b.emit_void(InstKind::AtomicStore {
            ptr: addr,
            val: a,
            ordering: AtomicOrdering::SeqCst,
        })
        .unwrap();
        let prev = b
            .emit_val(
                InstKind::AtomicRmw {
                    op: AtomicRmwOp::Add,
                    ptr: addr,
                    val: bv,
                    ordering: AtomicOrdering::SeqCst,
                },
                i128_ty,
            )
            .unwrap();
        let after = b
            .emit_val(
                InstKind::AtomicLoad {
                    ptr: addr,
                    ty: i128_ty,
                    ordering: AtomicOrdering::SeqCst,
                },
                i128_ty,
            )
            .unwrap();
        let cmpx = b
            .emit_val(
                InstKind::AtomicCmpXchg {
                    ptr: addr,
                    expected: after,
                    desired: a,
                    success: AtomicOrdering::SeqCst,
                    failure: AtomicOrdering::SeqCst,
                    weak: false,
                },
                ovf_pair_ty,
            )
            .unwrap();
        let cx_old = b
            .emit_val(
                InstKind::ExtractValue {
                    agg: cmpx,
                    index: 0,
                },
                i128_ty,
            )
            .unwrap();
        acc = b.binary(BinOp::Xor, acc, prev).unwrap();
        acc = b.binary(BinOp::Xor, acc, cx_old).unwrap();

        let bb_c1 = b.create_block(None).unwrap();
        let bb_def = b.create_block(None).unwrap();
        let bb_merge = b.create_block(None).unwrap();
        let p_res = b.add_block_param(bb_merge, i64_ty).unwrap();

        let lo = b.cast(CastOp::Trunc, acc, i64_ty).unwrap();
        let hi_w = b.binary(BinOp::LShr, acc, c64).unwrap();
        let hi = b.cast(CastOp::Trunc, hi_w, i64_ty).unwrap();
        let folded = b.binary(BinOp::Xor, lo, hi).unwrap();
        b.terminate(Terminator::Switch {
            scrutinee: a,
            cases: vec![(
                0x0000_0001_0000_0000_0000_0000_0000_0005,
                BlockTarget::new(bb_c1),
            )],
            default: BlockTarget::new(bb_def),
        })
        .unwrap();

        b.switch_to(bb_c1);
        let k1 = b.const_int(IntBits::I64, 77).unwrap();
        let r1 = b.binary(BinOp::Add, folded, k1).unwrap();
        b.terminate(Terminator::Jump(BlockTarget::with_args(bb_merge, vec![r1])))
            .unwrap();

        b.switch_to(bb_def);
        b.terminate(Terminator::Jump(BlockTarget::with_args(
            bb_merge,
            vec![folded],
        )))
        .unwrap();

        b.switch_to(bb_merge);
        b.terminate(Terminator::Return(Some(p_res))).unwrap();
    }

    let cases: &[(u128, u128)] = &[
        (0x0000_0001_0000_0000_0000_0000_0000_0005, 7),
        (
            0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0,
            0x0000_0000_0000_0003_0000_0000_0000_0011,
        ),
        (
            0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFD,
            0x0000_0000_0000_0000_0000_0000_0000_0005,
        ),
        (
            0x8000_0000_0000_0000_0000_0000_0000_0000,
            0x0000_0000_0000_0000_FFFF_FFFF_FFFF_FFFF,
        ),
    ];
    for &(a, b) in cases {
        let alo = a as u64;
        let ahi = (a >> 64) as u64;
        let blo = b as u64;
        let bhi = (b >> 64) as u64;
        let ma = [
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(alo),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(ahi),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(blo),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(bhi),
            },
        ];
        let la = [
            LirVal::I64(alo),
            LirVal::I64(ahi),
            LirVal::I64(blo),
            LirVal::I64(bhi),
        ];
        check_diff_i64(&m, "test_i128", &ma, &la);
    }
}

#[test]
fn f128_ops_conversions_and_intrinsics_match_mir_interpreter() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let f128_ty = m.ty_float(FloatKind::F128).unwrap();
    let f64_ty = m.ty_float(FloatKind::F64).unwrap();
    let i128_ty = m.ty_int(IntBits::I128).unwrap();
    let i64_ty = m.ty_i64().unwrap();

    let sig = m
        .intern_type(MirType::Func {
            params: vec![i64_ty, i64_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let nm = m.intern("test_f128").unwrap();
    let fid = m
        .add_func(MirFunction::new(nm, sig, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let fa64 = b.cast(CastOp::BitCast, ps[0], f64_ty).unwrap();
        let fb64 = b.cast(CastOp::BitCast, ps[1], f64_ty).unwrap();
        let a = b.cast(CastOp::FpExt, fa64, f128_ty).unwrap();
        let bv = b.cast(CastOp::FpExt, fb64, f128_ty).unwrap();

        let sum = b.binary(BinOp::FAdd, a, bv).unwrap();
        let diff = b.binary(BinOp::FSub, sum, bv).unwrap();
        let prod = b.binary(BinOp::FMul, a, bv).unwrap();
        let quot = b.binary(BinOp::FDiv, prod, bv).unwrap();
        let rem = b.binary(BinOp::FRem, a, bv).unwrap();
        let neg = b.unary(UnOp::FNeg, a).unwrap();
        let abs = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FAbs,
                    args: vec![neg],
                },
                f128_ty,
            )
            .unwrap();
        let sq = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FSqrt,
                    args: vec![abs],
                },
                f128_ty,
            )
            .unwrap();
        let fl = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FFloor,
                    args: vec![a],
                },
                f128_ty,
            )
            .unwrap();
        let ce = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FCeil,
                    args: vec![a],
                },
                f128_ty,
            )
            .unwrap();
        let tr = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FTrunc,
                    args: vec![a],
                },
                f128_ty,
            )
            .unwrap();
        let rd = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FRound,
                    args: vec![a],
                },
                f128_ty,
            )
            .unwrap();
        let fma = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Fma,
                    args: vec![a, bv, neg],
                },
                f128_ty,
            )
            .unwrap();
        let mn = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FMin,
                    args: vec![a, bv],
                },
                f128_ty,
            )
            .unwrap();
        let mx = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FMax,
                    args: vec![a, bv],
                },
                f128_ty,
            )
            .unwrap();

        let mut acc = b.const_int(IntBits::I64, 0).unwrap();
        let c64 = b.const_int(IntBits::I128, 64).unwrap();
        for v in [diff, quot, rem, sq, fl, ce, tr, rd, fma, mn, mx] {
            let bits = b.cast(CastOp::BitCast, v, i128_ty).unwrap();
            let lo = b.cast(CastOp::Trunc, bits, i64_ty).unwrap();
            let hi_w = b.binary(BinOp::LShr, bits, c64).unwrap();
            let hi = b.cast(CastOp::Trunc, hi_w, i64_ty).unwrap();
            acc = b.binary(BinOp::Xor, acc, lo).unwrap();
            acc = b.binary(BinOp::Xor, acc, hi).unwrap();
        }
        let cmp = b.cmp(CmpOp::FOLt, a, bv).unwrap();
        let cmp64 = b.cast(CastOp::ZExt, cmp, i64_ty).unwrap();
        let back64 = b.cast(CastOp::FpTrunc, fma, f64_ty).unwrap();
        let back_bits = b.cast(CastOp::BitCast, back64, i64_ty).unwrap();
        acc = b.binary(BinOp::Xor, acc, cmp64).unwrap();
        acc = b.binary(BinOp::Xor, acc, back_bits).unwrap();
        b.terminate(Terminator::Return(Some(acc))).unwrap();
    }

    for (a, b) in [(5.5_f64, 2.0_f64), (-3.75, 1.25), (100.25, -7.5)] {
        let ma = [
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(a.to_bits()),
            },
            InterpValue::Int {
                bits: IntBits::I64,
                value: u128::from(b.to_bits()),
            },
        ];
        let la = [LirVal::I64(a.to_bits()), LirVal::I64(b.to_bits())];
        check_diff_i64(&m, "test_f128", &ma, &la);
    }
}

#[test]
fn simd_vectors_match_mir_interpreter_and_oob_extract_traps() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i32_ty = m.ty_i32().unwrap();
    let i64_ty = m.ty_i64().unwrap();
    let v4i32 = m
        .intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 4,
        })
        .unwrap();
    let v4i64 = m
        .intern_type(MirType::Vector {
            elem: i64_ty,
            lanes: 4,
        })
        .unwrap();

    let sig = m
        .intern_type(MirType::Func {
            params: vec![i32_ty, i32_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let nm = m.intern("test_simd").unwrap();
    let fid = m
        .add_func(MirFunction::new(nm, sig, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let va = b
            .emit_val(
                InstKind::VecSplat {
                    val: ps[0],
                    lanes: 4,
                },
                v4i32,
            )
            .unwrap();
        let vb = b
            .emit_val(
                InstKind::VecSplat {
                    val: ps[1],
                    lanes: 4,
                },
                v4i32,
            )
            .unwrap();
        let idx0 = b.const_int(IntBits::I32, 0).unwrap();
        let idx1 = b.const_int(IntBits::I32, 1).unwrap();
        let idx2 = b.const_int(IntBits::I32, 2).unwrap();
        let idx3 = b.const_int(IntBits::I32, 3).unwrap();
        let k99 = b.const_int(IntBits::I32, 99).unwrap();
        let va2 = b
            .emit_val(
                InstKind::VecInsert {
                    vec: va,
                    val: k99,
                    lane: idx1,
                },
                v4i32,
            )
            .unwrap();
        let shuf = b
            .emit_val(
                InstKind::VecShuffle {
                    lhs: va2,
                    rhs: vb,
                    mask: vec![1, 4, 0, 5],
                },
                v4i32,
            )
            .unwrap();
        let sum = b.binary(BinOp::Add, shuf, va2).unwrap();
        let mask = b.cmp(CmpOp::SGt, sum, vb).unwrap();
        let sel = b
            .emit_val(
                InstKind::Select {
                    cond: mask,
                    then_val: sum,
                    else_val: vb,
                },
                v4i32,
            )
            .unwrap();
        let wide = b.cast(CastOp::SExt, sel, v4i64).unwrap();
        let l0 = b
            .emit_val(
                InstKind::VecExtract {
                    vec: wide,
                    lane: idx0,
                },
                i64_ty,
            )
            .unwrap();
        let l1 = b
            .emit_val(
                InstKind::VecExtract {
                    vec: wide,
                    lane: idx1,
                },
                i64_ty,
            )
            .unwrap();
        let l2 = b
            .emit_val(
                InstKind::VecExtract {
                    vec: wide,
                    lane: idx2,
                },
                i64_ty,
            )
            .unwrap();
        let l3 = b
            .emit_val(
                InstKind::VecExtract {
                    vec: wide,
                    lane: idx3,
                },
                i64_ty,
            )
            .unwrap();
        let s01 = b.binary(BinOp::Add, l0, l1).unwrap();
        let s23 = b.binary(BinOp::Add, l2, l3).unwrap();
        let res = b.binary(BinOp::Add, s01, s23).unwrap();
        b.terminate(Terminator::Return(Some(res))).unwrap();
    }

    for (a, b) in [(10_i32, 3_i32), (-5, 20), (0, -100)] {
        let ma = [
            InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(a as u32),
            },
            InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(b as u32),
            },
        ];
        let la = [LirVal::I32(a as u32), LirVal::I32(b as u32)];
        check_diff_i64(&m, "test_simd", &ma, &la);
    }

    let mut m_oob = MirModule::with_data_layout(DataLayout::lp64());
    let i32_t = m_oob.ty_i32().unwrap();
    let v4 = m_oob
        .intern_type(MirType::Vector {
            elem: i32_t,
            lanes: 4,
        })
        .unwrap();
    let sig_oob = m_oob
        .intern_type(MirType::Func {
            params: vec![i32_t],
            ret: i32_t,
            variadic: false,
        })
        .unwrap();
    let nm_oob = m_oob.intern("oob").unwrap();
    let f_oob = m_oob
        .add_func(MirFunction::new(nm_oob, sig_oob, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m_oob, f_oob).unwrap();
        let idx = b.entry_params()[0];
        let v = b
            .emit_val(InstKind::VecSplat { val: idx, lanes: 4 }, v4)
            .unwrap();
        let x = b
            .emit_val(InstKind::VecExtract { vec: v, lane: idx }, i32_t)
            .unwrap();
        b.terminate(Terminator::Return(Some(x))).unwrap();
    }
    let lir_oob = MirLirBridge::new(LirTarget::X86_64SysV)
        .lower_from_mir(&m_oob)
        .unwrap();
    assert!(matches!(
        interpret(&lir_oob, "oob", &[LirVal::I32(4)]).unwrap(),
        LirInterpResult::Trap(_)
    ));
}

#[test]
fn va_list_intrinsics_match_mir_interpreter() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i32_ty = m.ty_i32().unwrap();
    let i64_ty = m.ty_i64().unwrap();
    let ptr_ty = m.ty_ptr().unwrap();
    let va_sig = m
        .intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: i64_ty,
            variadic: true,
        })
        .unwrap();
    let sum_n = m.intern("sum_va").unwrap();
    let sum_fid = m
        .add_func(MirFunction::new(sum_n, va_sig, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, sum_fid).unwrap();
        let ap_slot = b.add_slot(None, ptr_ty, Some(8)).unwrap();
        let cp_slot = b.add_slot(None, ptr_ty, Some(8)).unwrap();
        let ap = b.emit_val(InstKind::StackAddr(ap_slot), ptr_ty).unwrap();
        let cp = b.emit_val(InstKind::StackAddr(cp_slot), ptr_ty).unwrap();
        b.emit_void(InstKind::CallIntrinsic {
            intrinsic: Intrinsic::VaStart,
            args: vec![ap],
        })
        .unwrap();
        b.emit_void(InstKind::CallIntrinsic {
            intrinsic: Intrinsic::VaCopy,
            args: vec![cp, ap],
        })
        .unwrap();
        let a0 = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaArg { ty: i64_ty },
                    args: vec![ap],
                },
                i64_ty,
            )
            .unwrap();
        let a1 = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaArg { ty: i32_ty },
                    args: vec![ap],
                },
                i32_ty,
            )
            .unwrap();
        let c0 = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::VaArg { ty: i64_ty },
                    args: vec![cp],
                },
                i64_ty,
            )
            .unwrap();
        b.emit_void(InstKind::CallIntrinsic {
            intrinsic: Intrinsic::VaEnd,
            args: vec![ap],
        })
        .unwrap();
        b.emit_void(InstKind::CallIntrinsic {
            intrinsic: Intrinsic::VaEnd,
            args: vec![cp],
        })
        .unwrap();
        let a1_64 = b.cast(CastOp::SExt, a1, i64_ty).unwrap();
        let n_64 = b.cast(CastOp::SExt, b.entry_params()[0], i64_ty).unwrap();
        let s1 = b.binary(BinOp::Add, a0, a1_64).unwrap();
        let s2 = b.binary(BinOp::Add, s1, c0).unwrap();
        let s3 = b.binary(BinOp::Add, s2, n_64).unwrap();
        b.terminate(Terminator::Return(Some(s3))).unwrap();
    }

    let entry_sig = m
        .intern_type(MirType::Func {
            params: vec![],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let entry_n = m.intern("call_va").unwrap();
    let entry_fid = m
        .add_func(MirFunction::new(
            entry_n,
            entry_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, entry_fid).unwrap();
        let n = b.const_int(IntBits::I32, 3).unwrap();
        let v0 = b.const_int(IntBits::I64, 100).unwrap();
        let v1 = b.const_int(IntBits::I32, 23).unwrap();
        let r = b
            .emit_val(
                InstKind::Call {
                    callee: Callee::Direct(sum_fid),
                    args: vec![n, v0, v1],
                    tail: false,
                },
                i64_ty,
            )
            .unwrap();
        b.terminate(Terminator::Return(Some(r))).unwrap();
    }

    check_diff_i64(&m, "call_va", &[], &[]);
}

#[test]
fn invoke_throw_and_resume_unwinding_matches_mir_interpreter() {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i32_ty = m.ty_i32().unwrap();
    let i64_ty = m.ty_i64().unwrap();
    let ptr_ty = m.ty_ptr().unwrap();

    let leaf_sig = m
        .intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let leaf_n = m.intern("leaf").unwrap();
    let leaf_fid = m
        .add_func(MirFunction::new(leaf_n, leaf_sig, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, leaf_fid).unwrap();
        let mode = b.entry_params()[0];
        let zero = b.const_int(IntBits::I32, 0).unwrap();
        let is_z = b.cmp(CmpOp::Eq, mode, zero).unwrap();
        let bb_ok = b.create_block(None).unwrap();
        let bb_th = b.create_block(None).unwrap();
        b.terminate(Terminator::Branch {
            cond: is_z,
            then_target: BlockTarget::new(bb_ok),
            else_target: BlockTarget::new(bb_th),
        })
        .unwrap();

        b.switch_to(bb_ok);
        let r = b.const_int(IntBits::I64, 42).unwrap();
        b.terminate(Terminator::Return(Some(r))).unwrap();

        b.switch_to(bb_th);
        let ten = b.const_int(IntBits::I32, 10).unwrap();
        let sel = b.binary(BinOp::Mul, mode, ten).unwrap();
        let exc = b.cast(CastOp::IntToPtr, mode, ptr_ty).unwrap();
        b.terminate(Terminator::Throw {
            exception: exc,
            selector: sel,
        })
        .unwrap();
    }

    let mid_n = m.intern("middle").unwrap();
    let mid_fid = m
        .add_func(MirFunction::new(mid_n, leaf_sig, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, mid_fid).unwrap();
        let mode = b.entry_params()[0];
        let bb_norm = b.create_block(None).unwrap();
        let norm_val = b.add_block_param(bb_norm, i64_ty).unwrap();
        let bb_unw = b.create_block(None).unwrap();
        let unw_exc = b.add_block_param(bb_unw, ptr_ty).unwrap();
        let unw_sel = b.add_block_param(bb_unw, i32_ty).unwrap();
        let bb_catch = b.create_block(None).unwrap();
        let bb_res = b.create_block(None).unwrap();

        b.terminate(Terminator::Invoke {
            callee: Callee::Direct(leaf_fid),
            args: vec![mode],
            normal: BlockTarget::new(bb_norm),
            unwind: BlockTarget::new(bb_unw),
        })
        .unwrap();

        b.switch_to(bb_norm);
        let c1 = b.const_int(IntBits::I64, 1).unwrap();
        let out = b.binary(BinOp::Add, norm_val, c1).unwrap();
        b.terminate(Terminator::Return(Some(out))).unwrap();

        b.switch_to(bb_unw);
        let k10 = b.const_int(IntBits::I32, 10).unwrap();
        let is10 = b.cmp(CmpOp::Eq, unw_sel, k10).unwrap();
        b.terminate(Terminator::Branch {
            cond: is10,
            then_target: BlockTarget::new(bb_catch),
            else_target: BlockTarget::new(bb_res),
        })
        .unwrap();

        b.switch_to(bb_catch);
        let k100 = b.const_int(IntBits::I64, 100).unwrap();
        b.terminate(Terminator::Return(Some(k100))).unwrap();

        b.switch_to(bb_res);
        b.terminate(Terminator::Resume {
            exception: unw_exc,
            selector: unw_sel,
        })
        .unwrap();
    }

    let outer_n = m.intern("outer").unwrap();
    let outer_fid = m
        .add_func(MirFunction::new(outer_n, leaf_sig, Linkage::External, sp()))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, outer_fid).unwrap();
        let mode = b.entry_params()[0];
        let bb_norm = b.create_block(None).unwrap();
        let norm_val = b.add_block_param(bb_norm, i64_ty).unwrap();
        let bb_unw = b.create_block(None).unwrap();
        let unw_exc = b.add_block_param(bb_unw, ptr_ty).unwrap();
        let unw_sel = b.add_block_param(bb_unw, i32_ty).unwrap();

        b.terminate(Terminator::Invoke {
            callee: Callee::Direct(mid_fid),
            args: vec![mode],
            normal: BlockTarget::new(bb_norm),
            unwind: BlockTarget::new(bb_unw),
        })
        .unwrap();

        b.switch_to(bb_norm);
        b.terminate(Terminator::Return(Some(norm_val))).unwrap();

        b.switch_to(bb_unw);
        let ei = b.cast(CastOp::PtrToInt, unw_exc, i64_ty).unwrap();
        let si = b.cast(CastOp::SExt, unw_sel, i64_ty).unwrap();
        let sum = b.binary(BinOp::Add, ei, si).unwrap();
        b.terminate(Terminator::Return(Some(sum))).unwrap();
    }

    for mode in [0_u32, 1, 2] {
        check_diff_i64(
            &m,
            "outer",
            &[InterpValue::Int {
                bits: IntBits::I32,
                value: u128::from(mode),
            }],
            &[LirVal::I32(mode)],
        );
    }

    let lir = MirLirBridge::new(LirTarget::X86_64SysV)
        .lower_from_mir(&m)
        .unwrap();
    assert!(matches!(
        interpret(&lir, "leaf", &[LirVal::I32(3)]).unwrap(),
        LirInterpResult::Trap(_)
    ));
}
