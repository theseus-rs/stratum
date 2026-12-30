//! Coverage-focused integration tests for MIR core data structures, dumping/parsing, layout,
//! verifier, debug info, constant values, optimization analyses, scalar/CFG/memory optimizations,
//! constant evaluation, and MIR -> HIR raising.

use core::hash::Hasher as _;
use std::collections::hash_map::DefaultHasher;
use stratum_diagnostics::{FileId, Span};
use stratum_mir::{
    BinOp, BlockTarget, CastOp, CmpOp, ConstValue, DataLayout, DebugLocation, DebugScope, DebugVar,
    Endian, EscapeAnalysis, FloatKind, FuncBuilder, GlobalVar, HirMirBridge, InstKind, IntBits,
    Intrinsic, Linkage, MemFlags, MirBridge, MirDebugInfo, MirFunction, MirModule, MirType,
    MirTypeId, PassId, SourceTypeHint, StackSlot, StructField, Terminator, parse_module, run_pass,
    synthetic_span, verify_function,
};
use stratum_utils::HashMap;

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(std::io::Error::other(msg.into()).into())
    }
}

fn hash_of<T: core::hash::Hash>(val: &T) -> u64 {
    let mut h = DefaultHasher::new();
    val.hash(&mut h);
    h.finish()
}

#[test]
fn model_replace_uses_map_edge_cases() -> TestResult {
    let mut m = MirModule::new();
    let i32_ty = m.ty_i32()?;
    let sig = m.intern_type(MirType::Func {
        params: vec![i32_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let name = m.intern("id_replace")?;
    let fid = m.add_func(MirFunction::new(
        name,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    let p0 = *b.entry_params().first().ok_or("p0")?;
    let sum = b.binary(BinOp::Add, p0, p0)?;
    b.ret(Some(sum))?;

    // Empty map early return.
    let empty: HashMap<_, _> = HashMap::default();
    m.func_mut(fid).replace_uses_map(&empty);

    // Self-mapping identity for both instruction operand (`p0`) and terminator operand (`sum`).
    let mut self_map = HashMap::default();
    self_map.insert(p0, p0);
    self_map.insert(sum, sum);
    m.func_mut(fid).replace_uses_map(&self_map);

    ensure(
        verify_function(&m, fid, m.func(fid)).is_ok(),
        "function stays valid",
    )?;
    Ok(())
}

#[test]
fn dump_unreachable_ordering_and_invalid_type() -> TestResult {
    let mut m = MirModule::new();
    let i32_ty = m.ty_i32()?;
    let sig = m.intern_type(MirType::Func {
        params: vec![i32_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let fname = m.intern("unreach_dump")?;
    let fid = m.add_func(MirFunction::new(
        fname,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    let p0 = *b.entry_params().first().ok_or("p0")?;
    b.ret(Some(p0))?;

    // Multiple unreachable blocks with block params, reachable->unreachable uses,
    // cross-unreachable terminator uses (duplicate edge to same def block), self-loop, and
    // duplicate CFG successor edges.
    let u1 = b.create_block(None)?;
    let u2 = b.create_block(None)?;
    let u3 = b.create_block(None)?;

    let u1_param = b.add_block_param(u1, i32_ty)?;
    b.switch_to(u1);
    let u1_sum = b.binary(BinOp::Add, p0, u1_param)?;
    let u1_cond = b.const_val(ConstValue::bool(true))?;
    // Duplicate CFG edge to `u2`, and terminator using value `u1_sum` defined in same block.
    b.branch(
        u1_cond,
        BlockTarget::with_args(u2, vec![u1_sum]),
        BlockTarget::with_args(u2, vec![u1_sum]),
    )?;

    let u2_param = b.add_block_param(u2, i32_ty)?;
    b.switch_to(u2);
    // Terminator uses value `u1_sum` (from `u1`, distinct from `u2`) twice to hit both insert
    // outcomes on `ssa_edge_seen`, and self-jumps to `u2` to hit `s_idx == u_idx`.
    b.branch(
        u1_cond,
        BlockTarget::with_args(u3, vec![u1_sum, u1_sum]),
        BlockTarget::with_args(u2, vec![u2_param]),
    )?;

    let _ = b.add_block_param(u3, i32_ty)?;
    let _ = b.add_block_param(u3, i32_ty)?;
    b.switch_to(u3);
    b.terminate(Terminator::Unreachable)?;

    let text = m.dump();
    ensure(text.contains("@unreach_dump"), "dumped function")?;

    // Out-of-bounds MirTypeId rendered as `<invalid type #...>`.
    let mut other = MirModule::new();
    let _ = other.ty_void()?;
    let _ = other.ty_i1()?;
    let _ = other.ty_i32()?;
    let _ = other.ty_i64()?;
    let _ = other.ty_ptr()?;
    let _ = other.ty_float(FloatKind::F32)?;
    let oob_tid = other.ty_float(FloatKind::F64)?;

    let mut small = MirModule::new();
    let gname = small.intern("bad_ty_global")?;
    let _ = small.add_global(GlobalVar {
        name: gname,
        ty: oob_tid,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: None,
        init: None,
        span: synthetic_span(),
    })?;
    let bad_dump = small.dump();
    ensure(
        bad_dump.contains("<invalid type #"),
        format!("expected invalid type marker, got: {bad_dump}"),
    )?;
    Ok(())
}

#[test]
fn layout_oob_type_and_overflowing_union() -> TestResult {
    let mut other = MirModule::new();
    let _ = other.ty_void()?;
    let _ = other.ty_i32()?;
    let oob_tid = other.ty_i64()?;

    let mut m = MirModule::new();
    let i8_ty = m.ty_int(IntBits::I8)?;
    let dl = DataLayout::lp64();
    // Out-of-bounds type id hits `module.get_ty(ty) => None` inside memo computation.
    ensure(dl.size_of(&m, oob_tid) == 0, "oob size_of")?;
    ensure(dl.align_of(&m, oob_tid) == 1, "oob align_of")?;

    // Union containing an array whose byte size overflows u128 hits `_ => None` in Union arm.
    let huge_inner = m.intern_type(MirType::Array {
        elem: i8_ty,
        len: u64::MAX,
    })?;
    let huge_mid = m.intern_type(MirType::Array {
        elem: huge_inner,
        len: u64::MAX,
    })?;
    let huge_outer = m.intern_type(MirType::Array {
        elem: huge_mid,
        len: 4,
    })?;
    let u_ty = m.intern_type(MirType::Union {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i8_ty,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: huge_outer,
                bit_width: None,
            },
        ],
    })?;
    ensure(dl.checked_size_of(&m, u_ty).is_none(), "union overflow")?;
    ensure(dl.size_of(&m, u_ty) == u64::MAX, "union saturating size")?;

    // Exercise `bitfield_layout` across Struct, Union, and scalar types.
    let i32_ty = m.ty_i32()?;
    let s_bf = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: Some(5),
        }],
        packed: false,
    })?;
    let u_bf = m.intern_type(MirType::Union {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: Some(5),
        }],
    })?;
    ensure(dl.bitfield_layout(&m, s_bf, 0).is_some(), "struct bf")?;
    ensure(dl.bitfield_layout(&m, u_bf, 0).is_some(), "union bf")?;
    ensure(dl.bitfield_layout(&m, i32_ty, 0).is_none(), "scalar bf")?;
    Ok(())
}

#[test]
fn opt_analysis_ptr_roundtrip_and_escape_edge_cases() -> TestResult {
    let mut m = MirModule::new();
    let ptr_ty = m.ty_ptr()?;
    let i1_ty = m.ty_i1()?;
    let void_ty = m.ty_void()?;
    let sig = m.intern_type(MirType::Func {
        params: vec![ptr_ty, i1_ty],
        ret: void_ty,
        variadic: false,
    })?;

    // 1. Function with `entry: None` yet a block storing a ptr into a ptr slot triggers
    //    `compute_ptr_roundtrip_safe` returning empty on missing entry.
    let decl_name = m.intern("no_entry_ptr")?;
    let decl_fid = m.add_func(MirFunction::new(
        decl_name,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let slot_d = m.func_mut(decl_fid).add_slot(StackSlot {
        name: None,
        ty: ptr_ty,
        align: None,
        span: synthetic_span(),
    })?;
    let bb_d = m.func_mut(decl_fid).add_block(None, synthetic_span())?;
    let (_, addr_opt) = m.func_mut(decl_fid).append_inst(
        bb_d,
        InstKind::StackAddr(slot_d),
        Some(ptr_ty),
        synthetic_span(),
    )?;
    let (_, null_opt) = m.func_mut(decl_fid).append_inst(
        bb_d,
        InstKind::Const(ConstValue::NullPtr),
        Some(ptr_ty),
        synthetic_span(),
    )?;
    let addr_d = addr_opt.ok_or("addr_d")?;
    let null_d = null_opt.ok_or("null_d")?;
    let _ = m.func_mut(decl_fid).append_inst(
        bb_d,
        InstKind::Store {
            ptr: addr_d,
            val: null_d,
            flags: MemFlags::default(),
        },
        None,
        synthetic_span(),
    )?;
    let esc_d = EscapeAnalysis::compute(m.func(decl_fid), &m);
    ensure(
        !esc_d.promotable.contains(&slot_d),
        "no-entry ptr slot not promotable",
    )?;

    // 2. Function with Copy(ptr), Select(cond, safe_ptr, unsafe_ptr), Select(cond, safe, safe),
    //    entry-block backedge (`target.block == entry`), Copy of unreachable ptr
    //    (`!all.contains(&v)`), and a reachable block without a terminator (`terminator == None`).
    let f_name = m.intern("ptr_roundtrip_edges")?;
    let fid = m.add_func(MirFunction::new(
        f_name,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    let entry = b.current_block();
    let params = b.entry_params();
    let p_in = *params.first().ok_or("p_in")?;
    let c_in = *params.get(1).ok_or("c_in")?;
    let bb_loop = b.create_block(None)?;
    let bb_noterm = b.create_block(None)?;
    let bb_unreach = b.create_block(None)?;

    // Unreachable block defining a ptr value so reachable Copy referencing it hits `!all.contains`.
    b.switch_to(bb_unreach);
    let unreach_ptr = b.const_val(ConstValue::NullPtr)?;
    b.terminate(Terminator::Unreachable)?;

    let slot_s = b.add_slot(None, ptr_ty, None)?;
    let slot_u = b.add_slot(None, ptr_ty, None)?;
    b.switch_to(entry);
    let null_p = b.const_val(ConstValue::NullPtr)?;
    let copy_safe = b.emit_val(InstKind::Copy(null_p), ptr_ty)?;
    let copy_unsafe = b.emit_val(InstKind::Copy(p_in), ptr_ty)?;
    let copy_unreach = b.emit_val(InstKind::Copy(unreach_ptr), ptr_ty)?;
    let sel_safe = b.select(c_in, copy_safe, null_p)?;
    let sel_else_unsafe = b.select(c_in, copy_safe, copy_unsafe)?;
    let addr_s = b.stack_addr(slot_s)?;
    let addr_u = b.stack_addr(slot_u)?;
    b.store(addr_s, sel_safe, MemFlags::default())?;
    b.store(addr_u, sel_else_unsafe, MemFlags::default())?;
    b.store(addr_u, copy_unreach, MemFlags::default())?;
    b.branch(c_in, BlockTarget::new(bb_loop), BlockTarget::new(bb_noterm))?;

    // Backedge targeting `entry` hits `target.block == entry`.
    b.switch_to(bb_loop);
    b.jump(entry, vec![p_in, c_in])?;

    // Leave `bb_noterm` without a terminator so `if let Some(term) = &bb.terminator` hits None.
    let esc = EscapeAnalysis::compute(m.func(fid), &m);
    ensure(esc.promotable.contains(&slot_s), "safe ptr slot promotable")?;
    ensure(
        !esc.promotable.contains(&slot_u),
        "unsafe ptr slot not promotable",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustively verifies every negative BitFieldLoad and BitFieldStore check"
)]
fn verify_bitfield_intrinsic_negative_cases() -> TestResult {
    let mut m = MirModule::new();
    let i32_ty = m.ty_i32()?;
    let i64_ty = m.ty_i64()?;
    let ptr_ty = m.ty_ptr()?;
    let void_ty = m.ty_void()?;
    let sig = m.intern_type(MirType::Func {
        params: vec![ptr_ty, i32_ty, i64_ty],
        ret: void_ty,
        variadic: false,
    })?;
    let good_bf_struct = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: Some(4),
        }],
        packed: false,
    })?;

    let mut check_bad = |tag: &str,
                         intrinsic: Intrinsic,
                         arg_indices: &[usize],
                         res_ty: Option<MirTypeId>|
     -> TestResult {
        let fname = m.intern(tag)?;
        let fid = m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            synthetic_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let params = b.entry_params();
        let mut args = Vec::with_capacity(arg_indices.len());
        for &idx in arg_indices {
            args.push(*params.get(idx).ok_or("param idx")?);
        }
        let _ = b.call_intrinsic(intrinsic, args, res_ty)?;
        b.ret(None)?;
        let err = verify_function(&m, fid, m.func(fid))
            .err()
            .ok_or_else(|| format!("expected verify error for {tag}"))?;
        let msg = err.to_string();
        ensure(
            msg.contains("bitfield.load") || msg.contains("bitfield.store"),
            format!("expected bitfield intrinsic verify error for {tag}, got: {msg}"),
        )
    };

    // BitFieldLoad negative cases:
    check_bad(
        "bf_load_bad_field",
        Intrinsic::BitFieldLoad {
            record_ty: good_bf_struct,
            field: 5,
            volatile: false,
        },
        &[0],
        Some(i32_ty),
    )?;
    check_bad(
        "bf_load_bad_arity",
        Intrinsic::BitFieldLoad {
            record_ty: good_bf_struct,
            field: 0,
            volatile: false,
        },
        &[0, 1],
        Some(i32_ty),
    )?;
    check_bad(
        "bf_load_non_ptr",
        Intrinsic::BitFieldLoad {
            record_ty: good_bf_struct,
            field: 0,
            volatile: false,
        },
        &[1],
        Some(i32_ty),
    )?;
    check_bad(
        "bf_load_bad_rty",
        Intrinsic::BitFieldLoad {
            record_ty: good_bf_struct,
            field: 0,
            volatile: false,
        },
        &[0],
        Some(i64_ty),
    )?;

    // BitFieldStore negative cases:
    check_bad(
        "bf_store_bad_field",
        Intrinsic::BitFieldStore {
            record_ty: good_bf_struct,
            field: 5,
            volatile: false,
        },
        &[0, 1],
        None,
    )?;
    check_bad(
        "bf_store_bad_arity",
        Intrinsic::BitFieldStore {
            record_ty: good_bf_struct,
            field: 0,
            volatile: false,
        },
        &[0],
        None,
    )?;
    check_bad(
        "bf_store_non_ptr",
        Intrinsic::BitFieldStore {
            record_ty: good_bf_struct,
            field: 0,
            volatile: false,
        },
        &[1, 1],
        None,
    )?;
    check_bad(
        "bf_store_bad_vty",
        Intrinsic::BitFieldStore {
            record_ty: good_bf_struct,
            field: 0,
            volatile: false,
        },
        &[0, 2],
        None,
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively tests SourceTypeHint Clone, PartialEq, Debug, and MirDebugInfo value replacement"
)]
fn debug_source_type_hint_and_replace_values_coverage() -> TestResult {
    let mut m = MirModule::new();
    let s_a = m.intern("A")?;
    let s_b = m.intern("B")?;

    let h_void = SourceTypeHint::Void;
    let h_bool = SourceTypeHint::Bool;
    let h_si32 = SourceTypeHint::SignedInt(32);
    let h_si64 = SourceTypeHint::SignedInt(64);
    let h_ui32 = SourceTypeHint::UnsignedInt(32);
    let h_ui64 = SourceTypeHint::UnsignedInt(64);
    let h_f32 = SourceTypeHint::Float(32);
    let h_f64 = SourceTypeHint::Float(64);
    let h_struct_a = SourceTypeHint::Struct(Some(s_a));
    let h_struct_b = SourceTypeHint::Struct(Some(s_b));
    let h_union_a = SourceTypeHint::Union(Some(s_a));
    let h_union_b = SourceTypeHint::Union(Some(s_b));
    let h_enum_a = SourceTypeHint::Enum(Some(s_a));
    let h_enum_b = SourceTypeHint::Enum(Some(s_b));
    let h_ptr = SourceTypeHint::Pointer(Box::new(h_si32.clone()));
    let h_arr_3 = SourceTypeHint::Array {
        element: Box::new(h_ui32.clone()),
        length: Some(3),
    };
    let h_arr_4 = SourceTypeHint::Array {
        element: Box::new(h_ui32.clone()),
        length: Some(4),
    };
    let h_fn0 = SourceTypeHint::Func {
        params: Vec::new(),
        ret: Box::new(h_void.clone()),
        variadic: false,
    };
    let h_fn2 = SourceTypeHint::Func {
        params: vec![h_si32.clone(), h_bool.clone()],
        ret: Box::new(h_f64.clone()),
        variadic: false,
    };
    let h_fn2_var = SourceTypeHint::Func {
        params: vec![h_si32.clone(), h_bool.clone()],
        ret: Box::new(h_f64.clone()),
        variadic: true,
    };
    let h_fn1 = SourceTypeHint::Func {
        params: vec![h_si32.clone()],
        ret: Box::new(h_f64.clone()),
        variadic: false,
    };

    ensure(h_void == h_void.clone(), "void eq")?;
    ensure(h_bool == h_bool.clone(), "bool eq")?;
    ensure(h_si32 == h_si32.clone() && h_si32 != h_si64, "si eq/neq")?;
    ensure(h_ui32 == h_ui32.clone() && h_ui32 != h_ui64, "ui eq/neq")?;
    ensure(h_f32 == h_f32.clone() && h_f32 != h_f64, "float eq/neq")?;
    ensure(
        h_struct_a == h_struct_a.clone() && h_struct_a != h_struct_b,
        "struct eq/neq",
    )?;
    ensure(
        h_union_a == h_union_a.clone() && h_union_a != h_union_b,
        "union eq/neq",
    )?;
    ensure(
        h_enum_a == h_enum_a.clone() && h_enum_a != h_enum_b,
        "enum eq/neq",
    )?;
    ensure(
        h_arr_3 == h_arr_3.clone() && h_arr_3 != h_arr_4,
        "arr eq/neq",
    )?;
    ensure(
        h_fn2 == h_fn2.clone() && h_fn2 != h_fn2_var && h_fn2 != h_fn1,
        "fn eq/neq",
    )?;
    ensure(h_void != h_bool, "cross-variant neq")?;

    for h in [
        &h_void,
        &h_bool,
        &h_si32,
        &h_ui32,
        &h_f32,
        &h_struct_a,
        &h_union_a,
        &h_enum_a,
        &h_ptr,
        &h_arr_3,
        &h_fn0,
        &h_fn2,
    ] {
        ensure(!format!("{h:?}").is_empty(), "debug format")?;
    }

    let i32_ty = m.ty_i32()?;
    let sig = m.intern_type(MirType::Func {
        params: vec![i32_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let fn_sym = m.intern("dbg_fn")?;
    let fid = m.add_func(MirFunction::new(
        fn_sym,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    let p0 = *b.entry_params().first().ok_or("p0")?;
    b.ret(Some(p0))?;

    let vname = m.intern("x")?;
    let mut dbg = MirDebugInfo::new();
    let scope = dbg.add_scope(DebugScope {
        parent: None,
        span: Span::point(FileId::from_raw(0), 0),
    })?;
    let dv = dbg.add_var(DebugVar {
        name: vname,
        func: fid,
        scope: Some(scope),
        span: synthetic_span(),
        type_hint: Some(h_si32),
    })?;
    dbg.bind(dv, DebugLocation::Value(p0));
    let empty: HashMap<_, _> = HashMap::default();
    dbg.replace_values_map(fid, &empty);
    dbg.replace_value(fid, p0, p0);
    ensure(
        dbg.bindings().first().map(|b| b.location) == Some(DebugLocation::Value(p0)),
        "binding preserved",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively exercises ConstValue Clone, PartialEq, Hash, and Debug"
)]
fn const_value_clone_eq_hash_debug_exhaustive() -> TestResult {
    let mut m = MirModule::new();
    let i32_ty = m.ty_i32()?;
    let i64_ty = m.ty_i64()?;
    let void_ty = m.ty_void()?;
    let sig = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let fa_sym = m.intern("fa")?;
    let fb_sym = m.intern("fb")?;
    let fa = m.add_func(MirFunction::new(
        fa_sym,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let fb = m.add_func(MirFunction::new(
        fb_sym,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let ga_sym = m.intern("ga")?;
    let gb_sym = m.intern("gb")?;
    let ga = m.add_global(GlobalVar {
        name: ga_sym,
        ty: i32_ty,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: None,
        init: None,
        span: synthetic_span(),
    })?;
    let gb = m.add_global(GlobalVar {
        name: gb_sym,
        ty: i32_ty,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: None,
        init: None,
        span: synthetic_span(),
    })?;
    let u1_ty = m.intern_type(MirType::Union {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: i64_ty,
                bit_width: None,
            },
        ],
    })?;
    let u2_ty = m.intern_type(MirType::Union {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: None,
        }],
    })?;
    let arr0_ty = m.intern_type(MirType::Array {
        elem: i32_ty,
        len: 0,
    })?;
    let arr2_ty = m.intern_type(MirType::Array {
        elem: i32_ty,
        len: 2,
    })?;

    // Nested aggregate containing every leaf variant + an empty inner aggregate so the iterative
    // `'outer` loop inside `ConstValue::clone` visits every arm.
    let nested = ConstValue::Aggregate {
        ty: arr2_ty,
        elements: vec![
            ConstValue::f32(1.5),
            ConstValue::f64(2.5),
            ConstValue::Float128(0x3fff_0000_0000_0000_0000_0000_0000_0000),
            ConstValue::NullPtr,
            ConstValue::Zero(i32_ty),
            ConstValue::Undef(i32_ty),
            ConstValue::FuncAddr(fa),
            ConstValue::GlobalAddr {
                global: ga,
                offset: 4,
            },
            ConstValue::Bytes(b"abc".to_vec()),
            ConstValue::Aggregate {
                ty: arr0_ty,
                elements: Vec::new(),
            },
            ConstValue::Union {
                ty: u1_ty,
                field: 0,
                value: Box::new(ConstValue::int(IntBits::I32, 7)),
            },
        ],
    };
    let cloned = nested.clone();
    ensure(nested == cloned, "nested clone eq")?;
    ensure(!format!("{nested:?}").is_empty(), "nested debug")?;

    ensure(
        ConstValue::f32(1.0) == ConstValue::f32(1.0)
            && ConstValue::f32(1.0) != ConstValue::f32(2.0),
        "f32 eq/neq",
    )?;
    ensure(
        ConstValue::Zero(i32_ty) == ConstValue::Zero(i32_ty)
            && ConstValue::Zero(i32_ty) != ConstValue::Zero(i64_ty),
        "zero eq/neq",
    )?;
    ensure(
        ConstValue::Undef(i32_ty) == ConstValue::Undef(i32_ty)
            && ConstValue::Undef(i32_ty) != ConstValue::Undef(i64_ty),
        "undef eq/neq",
    )?;
    ensure(
        ConstValue::FuncAddr(fa) == ConstValue::FuncAddr(fa)
            && ConstValue::FuncAddr(fa) != ConstValue::FuncAddr(fb),
        "func_addr eq/neq",
    )?;
    ensure(
        ConstValue::GlobalAddr {
            global: ga,
            offset: 0,
        } == ConstValue::GlobalAddr {
            global: ga,
            offset: 0,
        } && ConstValue::GlobalAddr {
            global: ga,
            offset: 0,
        } != ConstValue::GlobalAddr {
            global: gb,
            offset: 0,
        } && ConstValue::GlobalAddr {
            global: ga,
            offset: 0,
        } != ConstValue::GlobalAddr {
            global: ga,
            offset: 4,
        },
        "global_addr eq/neq",
    )?;
    ensure(
        ConstValue::Bytes(b"hi".to_vec()) == ConstValue::Bytes(b"hi".to_vec())
            && ConstValue::Bytes(b"hi".to_vec()) != ConstValue::Bytes(b"lo".to_vec()),
        "bytes eq/neq",
    )?;
    let agg_a = ConstValue::Aggregate {
        ty: arr2_ty,
        elements: vec![ConstValue::int(IntBits::I32, 1)],
    };
    let agg_diff_ty = ConstValue::Aggregate {
        ty: arr0_ty,
        elements: vec![ConstValue::int(IntBits::I32, 1)],
    };
    let agg_diff_len = ConstValue::Aggregate {
        ty: arr2_ty,
        elements: Vec::new(),
    };
    ensure(
        agg_a != agg_diff_ty && agg_a != agg_diff_len,
        "aggregate eq/neq",
    )?;

    let un_0 = ConstValue::Union {
        ty: u1_ty,
        field: 0,
        value: Box::new(ConstValue::int(IntBits::I32, 1)),
    };
    let un_diff_field = ConstValue::Union {
        ty: u1_ty,
        field: 1,
        value: Box::new(ConstValue::int(IntBits::I64, 1)),
    };
    let un_diff_ty = ConstValue::Union {
        ty: u2_ty,
        field: 0,
        value: Box::new(ConstValue::int(IntBits::I32, 1)),
    };
    ensure(
        un_0 == un_0.clone() && un_0 != un_diff_field && un_0 != un_diff_ty,
        "union eq/neq",
    )?;

    let _ = hash_of(&ConstValue::Undef(i32_ty));
    let _ = hash_of(&ConstValue::FuncAddr(fa));
    let _ = hash_of(&un_0);
    let _ = hash_of(&ConstValue::Bytes(b"xyz".to_vec()));
    let _ = hash_of(&nested);
    Ok(())
}

#[test]
fn parse_edge_cases_and_errors() -> TestResult {
    // 1. Float exponent hitting EOF (`i < bytes.len()` becomes false).
    let m_eof = parse_module("global @g: f64 = f64 1e5")?;
    ensure(m_eof.find_global("g").is_some(), "parsed float eof")?;

    // 2. `expect_local` error (non-% token for block parameter).
    ensure(
        parse_module("func @f() -> void {\nbb0(x: i32):\n  ret\n}\n").is_err(),
        "expected %name error",
    )?;

    // 3. Instruction extending past block boundary (`load` comma + next block label `volatile:`).
    let boundary_err = parse_module(
        "func @f(%p: ptr) -> void {\n\
         bb0(%p: ptr):\n\
           %0 = load i32, %p,\n\
         volatile:\n\
           ret\n\
         }\n",
    )
    .err()
    .map_or_default(|e| format!("{e}"));
    ensure(
        boundary_err.contains("instruction extended past block boundary"),
        format!("unexpected error: {boundary_err}"),
    )?;

    // 4. Variadic zero-param `fn(...) -> i32`, trailing commas in struct/fn/agg, uppercase `0X`
    //    in f128, and `fn(...) -> void` in debug type hint.
    let src = "\
        type %t0 = struct { i32, }\n\
        type %t_v0 = fn(...) -> i32\n\
        type %t_v1 = fn(i32,) -> void\n\
        global @g_fn: ptr = null\n\
        global @g_agg: [i32; 1] = agg [i32; 1] { i32 7, }\n\
        global @g_f128: f128 = f128 0X3fff0000000000000000000000000000\n\
        !global_hint @g_fn fn(...) -> void\n\
    ";
    let m_ok = parse_module(src)?;
    ensure(m_ok.find_global("g_f128").is_some(), "parsed 0X f128")?;

    // 5. Invalid non-literal token for `f128`.
    ensure(
        parse_module("global @bad: f128 = f128 \"nope\"\n").is_err(),
        "expected f128 literal error",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises all scalar optimizer identities, budget guards, and inlining branches"
)]
fn opt_scalar_identities_budget_and_inlining_coverage() -> TestResult {
    // 1. `sccp` and `inst_combine` hitting `const_may_trap_budget == true` on vector constants.
    let vec_src = "\
        func @vec_fold() -> void {\n\
        bb0:\n\
          %v1 = const agg vec<2 x i32> { i32 1, i32 2 }\n\
          %v2 = const agg vec<2 x i32> { i32 3, i32 4 }\n\
          %add = add vec<2 x i32> %v1, %v2\n\
          %neg = neg vec<2 x i32> %v1\n\
          %cmp = cmp.eq vec<2 x i32> %v1, %v2\n\
          %cast = bitcast %v1 to vec<2 x f32>\n\
          jump bb1(%v1)\n\
        bb1(%p: vec<2 x i32>):\n\
          %use = add vec<2 x i32> %p, %add\n\
          %use2 = add vec<2 x i32> %use, %neg\n\
          %use3 = bitcast %cast to vec<2 x i32>\n\
          %sel = select vec<2 x i32> %cmp, %use2, %use3\n\
          ret\n\
        }\n";
    let mut m_vec = parse_module(vec_src)?;
    let _ = run_pass(&mut m_vec, PassId::Sccp)?;
    let _ = run_pass(&mut m_vec, PassId::InstCombine)?;

    // 2. Algebraic identities in `inst_combine` (both defined and undef operands) + identical select.
    let id_src = "\
        func @ids() -> i32 {\n\
          slot %s0: i32\n\
        bb0:\n\
          %addr = stack_addr %s0\n\
          %x = ptrtoint %addr to i32\n\
          %z = const i32 0\n\
          %c = cmp.eq i32 %x, %z\n\
          %one = const i32 1\n\
          %all1 = const i32 -1\n\
          %u = const undef i32\n\
          %a1 = and i32 %x, %z\n\
          %a2 = and i32 %z, %x\n\
          %a3 = and i32 %x, %all1\n\
          %a4 = and i32 %all1, %u\n\
          %o1 = or i32 %x, %z\n\
          %o2 = or i32 %z, %u\n\
          %o3 = or i32 %u, %all1\n\
          %o4 = or i32 %all1, %x\n\
          %x1 = xor i32 %x, %z\n\
          %x2 = xor i32 %z, %u\n\
          %sh = shl i32 %x, %z\n\
          %dv = udiv i32 %u, %one\n\
          %sel = select i32 %c, %x, %x\n\
          %s1 = add i32 %a1, %a2\n\
          %s2 = add i32 %a3, %a4\n\
          %s3 = add i32 %o1, %o2\n\
          %s4 = add i32 %o3, %o4\n\
          %s5 = add i32 %x1, %x2\n\
          %s6 = add i32 %sh, %dv\n\
          %s7 = add i32 %s1, %s2\n\
          %s8 = add i32 %s3, %s4\n\
          %s9 = add i32 %s5, %s6\n\
          %s10 = add i32 %s7, %s8\n\
          %s11 = add i32 %s9, %s10\n\
          %out = add i32 %s11, %sel\n\
          ret %out\n\
        }\n";
    let mut m_id = parse_module(id_src)?;
    ensure(
        run_pass(&mut m_id, PassId::InstCombine)?,
        "inst_combine folded algebraic identities",
    )?;

    // 3. `ExtractValue` on a huge overflowing aggregate hits `checked_size_of(...).is_none()` in
    //    `inst_may_trap_layout_or_budget` via `dce`.
    let mut m_huge = MirModule::with_data_layout(DataLayout::lp64());
    let i8_ty = m_huge.ty_int(IntBits::I8)?;
    let void_ty = m_huge.ty_void()?;
    let inner_arr = m_huge.intern_type(MirType::Array {
        elem: i8_ty,
        len: u64::MAX,
    })?;
    let huge_struct = m_huge.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: inner_arr,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: inner_arr,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let huge_sig = m_huge.intern_type(MirType::Func {
        params: vec![huge_struct],
        ret: void_ty,
        variadic: false,
    })?;
    let huge_name = m_huge.intern("huge_extract")?;
    let huge_fid = m_huge.add_func(MirFunction::new(
        huge_name,
        huge_sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut hb = FuncBuilder::new(&mut m_huge, huge_fid)?;
    let hp0 = *hb.entry_params().first().ok_or("hp0")?;
    let _ = hb.emit_val(InstKind::ExtractValue { agg: hp0, index: 0 }, inner_arr)?;
    hb.ret(None)?;
    let _ = run_pass(&mut m_huge, PassId::Dce)?;

    // 4. Void-returning inline + diamond post-dominance (`VisitColor::Black`) + explicit slot
    //    alignment `<= max_align`.
    let void_inline_src = "\
        func @callee_void(%x: i32) -> void {\n\
          slot %s0: i32, align 4\n\
        bb0(%x: i32):\n\
          %p = stack_addr %s0\n\
          store i32 %x, %p\n\
          %v = load i32, %p\n\
          ret\n\
        }\n\
        func @caller_diamond(%x: i32) -> void {\n\
          slot %sc: i32\n\
        bb0(%x: i32):\n\
          %a = stack_addr %sc\n\
          %ai = ptrtoint %a to i32\n\
          %z = const i32 0\n\
          %c = cmp.eq i32 %ai, %z\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          jump bb3\n\
        bb2:\n\
          jump bb3\n\
        bb3:\n\
          call @callee_void(%x)\n\
          ret\n\
        }\n";
    let mut m_vi = parse_module(void_inline_src)?;
    m_vi.set_data_layout(Some(DataLayout::lp64()));
    ensure(
        run_pass(&mut m_vi, PassId::Inline)?,
        "inlined void callee after diamond",
    )?;

    // 5. Cold-branch SROA inline: safe case (succeeds) and target-neutral 1-byte pointer case
    //    where pre-SROA combined frame fits `<= 0x6f` but post-SROA split fields exceed `0x6f`.
    let cold_sroa_safe_src = "\
        type %pair = struct { i8, i8, i8, i8, i8, i8 }\n\
        func @sroa_callee() -> i8 {\n\
          slot %s0: %pair\n\
        bb0:\n\
          %k = const i8 7\n\
          %base = stack_addr %s0\n\
          %f0 = field_addr %base, %pair, 0\n\
          %f1 = field_addr %base, %pair, 1\n\
          %f2 = field_addr %base, %pair, 2\n\
          %f3 = field_addr %base, %pair, 3\n\
          %f4 = field_addr %base, %pair, 4\n\
          %f5 = field_addr %base, %pair, 5\n\
          store i8 %k, %f0\n\
          store i8 %k, %f1\n\
          store i8 %k, %f2\n\
          store i8 %k, %f3\n\
          store i8 %k, %f4\n\
          store i8 %k, %f5\n\
          %v0 = load i8, %f0\n\
          ret %v0\n\
        }\n\
        func @caller_cold_safe(%c: i1, %x: i8) -> i8 {\n\
          slot %pad: [i8; 10]\n\
        bb0(%c: i1, %x: i8):\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          %r = call @sroa_callee()\n\
          ret %r\n\
        bb2:\n\
          ret %x\n\
        }\n";
    let mut m_cold_ok = parse_module(cold_sroa_safe_src)?;
    m_cold_ok.set_data_layout(Some(DataLayout::lp64()));
    ensure(
        run_pass(&mut m_cold_ok, PassId::Inline)?,
        "inlined cold SROA callee safely",
    )?;

    let cold_sroa_reject_src = "\
        type %pair = struct { i8, i8, i8, i8, i8, i8 }\n\
        func @sroa_callee() -> i8 {\n\
          slot %s0: %pair\n\
        bb0:\n\
          %k = const i8 7\n\
          %base = stack_addr %s0\n\
          %f0 = field_addr %base, %pair, 0\n\
          %f1 = field_addr %base, %pair, 1\n\
          %f2 = field_addr %base, %pair, 2\n\
          %f3 = field_addr %base, %pair, 3\n\
          %f4 = field_addr %base, %pair, 4\n\
          %f5 = field_addr %base, %pair, 5\n\
          store i8 %k, %f0\n\
          store i8 %k, %f1\n\
          store i8 %k, %f2\n\
          store i8 %k, %f3\n\
          store i8 %k, %f4\n\
          store i8 %k, %f5\n\
          %v0 = load i8, %f0\n\
          ret %v0\n\
        }\n\
        func @caller_cold_tight(%c: i1, %x: i8) -> i8 {\n\
          slot %pad: [i8; 78]\n\
        bb0(%c: i1, %x: i8):\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          %r = call @sroa_callee()\n\
          ret %r\n\
        bb2:\n\
          ret %x\n\
        }\n";
    let mut m_cold_no = parse_module(cold_sroa_reject_src)?;
    ensure(
        !run_pass(&mut m_cold_no, PassId::Inline)?,
        "rejected cold SROA inline when post-SROA overflows 1-byte address space",
    )?;

    // SCCP block param receiving a constant `Aggregate` from `sadd_overflow` (`const_may_trap_budget` true),
    // plus `sdiv %param, 1` (`lhs_def == false` in InstCombine),
    // plus pre-target diamond in `call_site_post_dominates_entry` (`VisitColor::Black`).
    let sccp_agg_src = "\
        type %ov = struct { i32, i1 }\n\
        func @sccp_agg_param(%p: i32) -> i32 {\n\
        bb0(%p: i32):\n\
          %c1 = const i32 1\n\
          %c2 = const i32 2\n\
          %ov = intrinsic @mir.sadd.overflow(%c1, %c2) -> %ov\n\
          %d = sdiv i32 %p, %c1\n\
          jump bb1(%ov, %d)\n\
        bb1(%bov: %ov, %bd: i32):\n\
          %v = extract_value %bov, 0\n\
          %s = add i32 %v, %bd\n\
          ret %s\n\
        }\n";
    let mut m_sccp_agg = parse_module(sccp_agg_src)?;
    let _ = run_pass(&mut m_sccp_agg, PassId::Sccp)?;
    let _ = run_pass(&mut m_sccp_agg, PassId::InstCombine)?;

    // Pre-target diamond hitting `VisitColor::Black` in `call_site_post_dominates_entry`.
    let black_diamond_src = "\
        func @unelim_callee() -> i32 {\n\
          slot %s: i32\n\
        bb0:\n\
          %p = stack_addr %s\n\
          %v = load i32, %p\n\
          ret %v\n\
        }\n\
        func @black_diamond() -> i32 {\n\
          slot %loc: i32\n\
        bb0:\n\
          %p = stack_addr %loc\n\
          %pi = ptrtoint %p to i64\n\
          %z = const i64 0\n\
          %c = cmp.ne i64 %pi, %z\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          jump bb_mid\n\
        bb2:\n\
          jump bb_mid\n\
        bb_mid:\n\
          jump bb_target\n\
        bb_target:\n\
          %r = call @unelim_callee()\n\
          ret %r\n\
        }\n";
    let mut m_diamond = parse_module(black_diamond_src)?;
    m_diamond.set_data_layout(Some(DataLayout::lp64()));
    ensure(
        run_pass(&mut m_diamond, PassId::Inline)?,
        "inlined post-dominating call after pre-target diamond",
    )?;

    // Unverified module with overflowing aggregate in unused `ExtractValue` hitting
    // `dl.checked_size_of(module, func.value_ty(*agg)).is_none()` in `inst_may_trap_layout_or_budget`.
    let mut m_ev_ovf = MirModule::with_data_layout(DataLayout::lp64());
    let i8_ev = m_ev_ovf.ty_int(IntBits::I8)?;
    let void_ev = m_ev_ovf.ty_void()?;
    let big_arr_ev = m_ev_ovf.intern_type(MirType::Array {
        elem: i8_ev,
        len: u64::MAX,
    })?;
    let ovf_agg_ev = m_ev_ovf.intern_type(MirType::Array {
        elem: big_arr_ev,
        len: 4,
    })?;
    let ev_sig = m_ev_ovf.intern_type(MirType::Func {
        params: vec![ovf_agg_ev],
        ret: void_ev,
        variadic: false,
    })?;
    let ev_sym = m_ev_ovf.intern("ev_ovf")?;
    let ev_fid = m_ev_ovf.add_func(MirFunction::new(
        ev_sym,
        ev_sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut evb = FuncBuilder::new(&mut m_ev_ovf, ev_fid)?;
    let ev_arg = *evb.entry_params().first().ok_or("ev_arg")?;
    let ev_zero = evb.const_val(ConstValue::Zero(ovf_agg_ev))?;
    let _ = evb.emit_val(
        InstKind::ExtractValue {
            agg: ev_arg,
            index: 0,
        },
        big_arr_ev,
    )?;
    let _ = evb.emit_val(
        InstKind::ExtractValue {
            agg: ev_zero,
            index: 0,
        },
        big_arr_ev,
    )?;
    evb.ret(None)?;
    let _ = run_pass(&mut m_ev_ovf, PassId::Gvn)?;
    let _ = run_pass(&mut m_ev_ovf, PassId::Dce)?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exhaustively tests software f128 arithmetic, rounding, FMA, min/max, bitcast, and malformed const-eval guards"
)]
fn const_eval_f128_and_edge_cases() -> TestResult {
    const SIGN: u128 = 1_u128 << 127;
    const INF: u128 = 0x7fff_u128 << 112;
    const NEG_INF: u128 = SIGN | INF;
    const SNAN: u128 = INF | 1;
    const POS_ZERO: u128 = 0;
    const NEG_ZERO: u128 = SIGN;
    const ONE: u128 = 0x3fff_u128 << 112;
    const NEG_ONE: u128 = SIGN | ONE;
    const HALF: u128 = 0x3ffe_u128 << 112;
    const TWO: u128 = 0x4000_u128 << 112;
    const THREE: u128 = (0x4000_u128 << 112) | (1_u128 << 111);
    const FOUR: u128 = 0x4001_u128 << 112;
    const FIVE: u128 = (0x4001_u128 << 112) | (1_u128 << 110);
    const ONE_HALF: u128 = ONE | (1_u128 << 111);
    const ONE_QUARTER: u128 = 0x3ffd_u128 << 112;
    const ONE_POINT_25: u128 = ONE | (1_u128 << 110);
    const ONE_POINT_75: u128 = ONE | (3_u128 << 110);
    const THREE_QUARTERS: u128 = HALF | (1_u128 << 111);
    const SEVEN_EIGHTHS: u128 = HALF | (3_u128 << 110);
    const THREE_POINT_75: u128 = (0x4000_u128 << 112) | (7_u128 << 109);
    const MIN_SUB: u128 = 1;
    const MIN_NORM: u128 = 1_u128 << 112;
    const MAX_FINITE: u128 = (0x7ffe_u128 << 112) | ((1_u128 << 112) - 1);
    const NEAR_TWO: u128 = ONE | ((1_u128 << 112) - 1);
    const TINY_EXP: u128 = 0x3f70_u128 << 112; // 2^-143 (diff >= 117 from 1.0)
    const BIG_INT_F128: u128 = (16383_u128 + 115) << 112;
    const ONE_PLUS_ULP: u128 = ONE | 1;
    const ONE_MINUS_HALF_ULP: u128 = HALF | ((1_u128 << 112) - 1);
    const TWO_POW_150: u128 = (16383_u128 + 150) << 112;

    let mut m = MirModule::new();
    let f128_ty = m.ty_float(FloatKind::F128)?;
    let f64_ty = m.ty_float(FloatKind::F64)?;
    let f32_ty = m.ty_float(FloatKind::F32)?;
    let i32_ty = m.ty_i32()?;
    let i1_ty = m.ty_i1()?;
    let i20_bits = IntBits::new(20).ok_or("i20")?;
    let i20_ty = m.ty_int(i20_bits)?;
    let void_ty = m.ty_void()?;
    let vec1_i32 = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 1,
    })?;
    let vec2_i32 = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 2,
    })?;
    let pair_ty = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: i1_ty,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let sig = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let fname = m.intern("fold_all_f128")?;
    let fid = m.add_func(MirFunction::new(
        fname,
        sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;

    let emit_bin = |b: &mut FuncBuilder<'_>, op: BinOp, a: u128, c: u128| -> TestResult {
        let va = b.const_val(ConstValue::Float128(a))?;
        let vc = b.const_val(ConstValue::Float128(c))?;
        let _ = b.binary(op, va, vc)?;
        Ok(())
    };

    // f128_add: NaNs, infs, zeros, subnormals, huge diff, cancellation, normal/overflow carry.
    for (a, c) in [
        (SNAN, ONE),
        (ONE, SNAN),
        (INF, INF),
        (INF, NEG_INF),
        (INF, ONE),
        (ONE, INF),
        (NEG_ZERO, NEG_ZERO),
        (NEG_ZERO, POS_ZERO),
        (POS_ZERO, NEG_ZERO),
        (POS_ZERO, ONE),
        (ONE, POS_ZERO),
        (MIN_SUB, MIN_SUB),
        (ONE, TINY_EXP),
        (ONE, NEG_ONE),
        (ONE_POINT_75, SIGN | HALF),
        (ONE, SIGN | SEVEN_EIGHTHS),
        (ONE, SIGN | THREE_QUARTERS),
        (ONE, SIGN | HALF),
        (MAX_FINITE, MAX_FINITE),
        (MAX_FINITE, (0x7ffe_u128 - 113) << 112),
        (NEAR_TWO, (0x3fff_u128 - 113) << 112),
        (ONE_PLUS_ULP, (0x3fff_u128 - 113) << 112),
        (MIN_NORM, SIGN | MIN_SUB),
    ] {
        emit_bin(&mut b, BinOp::FAdd, a, c)?;
    }

    // f128_mul: NaNs, signs, inf*0, 0*inf, inf*finite, finite*inf, 0*finite, finite*0,
    // subnormal inputs and outputs covering every `pack_f128` subnormal branch (`rshift > 113`,
    // `rshift == 1`, `rshift > 1`, `(sig & low_mask) != 0`, `round`, `sticky`, `r`, `st`, `inc`).
    let half_plus_sub_tie = (0x3ffe_u128 << 112) | 1; // 0.5 + 2^-113
    let sub_rshift2_odd = MIN_NORM | (3_u128 << 1); // bits at 2,1
    let sub_rshift2_even = MIN_NORM | (1_u128 << 1); // bit at 1 only
    let sub_rshift2_sticky = MIN_NORM | (3_u128); // bits at 1,0
    let sub_rshift1_round = ONE | 3; // when multiplied by 0.5 -> biased=0, rshift=1, round/sticky
    for (a, c) in [
        (SNAN, ONE),
        (ONE, SNAN),
        (NEG_ONE, TWO),
        (INF, POS_ZERO),
        (POS_ZERO, INF),
        (INF, TWO),
        (TWO, INF),
        (POS_ZERO, TWO),
        (TWO, POS_ZERO),
        (MIN_SUB, TWO),
        (TWO, MIN_SUB),
        (MIN_SUB, MIN_SUB),                        // rshift > 113
        (MIN_NORM, HALF),                          // rshift == 1, exact
        (MIN_NORM | 1, HALF),                      // rshift == 1, r=1, st=0, even -> no inc
        (MIN_NORM | 3, HALF),                      // rshift == 1, r=1, st=0, odd -> inc
        (MIN_NORM, half_plus_sub_tie),             // rshift == 1, r=0, round/sticky
        (MIN_NORM | 1, half_plus_sub_tie),         // rshift == 1, r=1, round=1 -> st=1
        (MIN_NORM | 1, ONE_PLUS_ULP ^ ONE | HALF), // rshift == 1, sticky=1
        (sub_rshift2_even, ONE_QUARTER),           // rshift == 2, r=1, st=0, even -> no inc
        (sub_rshift2_odd, ONE_QUARTER),            // rshift == 2, r=1, st=0, odd -> inc
        (sub_rshift2_sticky, ONE_QUARTER),         // rshift == 2, (sig & low_mask) != 0 -> st=1
        (MIN_NORM, ONE_QUARTER),                   // rshift == 2, r=0
        (sub_rshift1_round, MIN_NORM),             // subnormal with sticky from product low bits
        (MIN_NORM, (0x3ffe_u128 << 112) | 3),      // rshift == 1 with low sticky
        ((8191_u128 << 112) | 1, (8192_u128 << 112) | (1_u128 << 111)), // biased=0, rshift=1, round=true
    ] {
        emit_bin(&mut b, BinOp::FMul, a, c)?;
    }

    // f128_div: NaNs, signs, inf/inf, 0/0, inf/finite, finite/0, 0/finite, finite/inf, ma<mb, subnormal.
    for (a, c) in [
        (SNAN, ONE),
        (ONE, SNAN),
        (NEG_ONE, TWO),
        (INF, INF),
        (POS_ZERO, POS_ZERO),
        (INF, TWO),
        (TWO, POS_ZERO),
        (POS_ZERO, TWO),
        (TWO, INF),
        (ONE, ONE_HALF),
        (MIN_SUB, TWO),
        (TWO, MIN_SUB),
        (MIN_NORM, THREE), // rshift == 1, round=1/sticky=1 in subnormal pack
    ] {
        emit_bin(&mut b, BinOp::FDiv, a, c)?;
    }

    // f128_rem: NaNs, inf%x, x%0, 0%x, x%inf, ea<eb, ea==eb & ma<mb, ea==eb & ma>=mb, loop no-sub, rem==0 (+/-).
    for (a, c) in [
        (SNAN, ONE),
        (ONE, SNAN),
        (INF, TWO),
        (TWO, POS_ZERO),
        (POS_ZERO, TWO),
        (TWO, INF),
        (ONE, FOUR),
        (ONE, ONE_HALF),
        (ONE_HALF, ONE),
        (FIVE, THREE),
        (FOUR, TWO),
        (SIGN | FOUR, TWO),
        (MIN_SUB, ONE),
        (ONE, MIN_SUB),
    ] {
        emit_bin(&mut b, BinOp::FRem, a, c)?;
    }

    // Unary float math intrinsics on f128 (FAbs, FSqrt, FTrunc, FFloor, FCeil, FRound).
    for &x in &[
        SNAN,
        POS_ZERO,
        NEG_ZERO,
        NEG_ONE,
        INF,
        NEG_INF,
        TWO,
        FOUR,
        HALF,
        SIGN | HALF,
        BIG_INT_F128,
        THREE_POINT_75,
        SIGN | THREE_POINT_75,
        ONE_POINT_25,
        ONE_HALF,
        SIGN | ONE_HALF,
        MIN_SUB,
    ] {
        let vx = b.const_val(ConstValue::Float128(x))?;
        for intr in [
            Intrinsic::FAbs,
            Intrinsic::FSqrt,
            Intrinsic::FTrunc,
            Intrinsic::FFloor,
            Intrinsic::FCeil,
            Intrinsic::FRound,
        ] {
            let _ = b.call_intrinsic(intr, vec![vx], Some(f128_ty))?;
        }
    }

    // f128_min_max (FMin / FMax) + f32 / f64 FMin / FMax with NaNs and +/-0.0 vs non-zero.
    for (a, c) in [
        (SNAN, ONE),
        (ONE, SNAN),
        (POS_ZERO, ONE),
        (POS_ZERO, NEG_ZERO),
        (ONE, TWO),
        (TWO, ONE),
    ] {
        let va = b.const_val(ConstValue::Float128(a))?;
        let vc = b.const_val(ConstValue::Float128(c))?;
        let _ = b.call_intrinsic(Intrinsic::FMin, vec![va, vc], Some(f128_ty))?;
        let _ = b.call_intrinsic(Intrinsic::FMax, vec![va, vc], Some(f128_ty))?;
    }
    for (a, c) in [(f32::NAN, 1.0_f32), (1.0_f32, f32::NAN), (0.0_f32, 1.0_f32)] {
        let va = b.const_val(ConstValue::f32(a))?;
        let vc = b.const_val(ConstValue::f32(c))?;
        let _ = b.call_intrinsic(Intrinsic::FMin, vec![va, vc], Some(f32_ty))?;
        let _ = b.call_intrinsic(Intrinsic::FMax, vec![va, vc], Some(f32_ty))?;
    }
    for (a, c) in [(f64::NAN, 1.0_f64), (1.0_f64, f64::NAN), (0.0_f64, 1.0_f64)] {
        let va = b.const_val(ConstValue::f64(a))?;
        let vc = b.const_val(ConstValue::f64(c))?;
        let _ = b.call_intrinsic(Intrinsic::FMin, vec![va, vc], Some(f64_ty))?;
        let _ = b.call_intrinsic(Intrinsic::FMax, vec![va, vc], Some(f64_ty))?;
    }

    // f128_fma edge cases: NaNs, inf*0, 0*inf, inf+same-sign-inf, b_zero, prod_sign=false & c=0,
    // pa > ca with opposite signs, exact top_bit == 113 (count == 0 in low_bits_nonzero_256),
    // and count >= 128 with v.1 != 0.
    for (a, x, c) in [
        (SNAN, ONE, ONE),
        (ONE, SNAN, ONE),
        (ONE, ONE, SNAN),
        (POS_ZERO, INF, ONE),
        (ONE, INF, TWO),
        (INF, ONE, INF),
        (ONE, POS_ZERO, TWO),
        (ONE, POS_ZERO, POS_ZERO),
        (TWO, THREE, NEG_ONE),
        (ONE, ONE, SIGN | ONE_MINUS_HALF_ULP),
        (ONE_PLUS_ULP, ONE_PLUS_ULP, TWO_POW_150),
    ] {
        let va = b.const_val(ConstValue::Float128(a))?;
        let vx = b.const_val(ConstValue::Float128(x))?;
        let vc = b.const_val(ConstValue::Float128(c))?;
        let _ = b.call_intrinsic(Intrinsic::Fma, vec![va, vx, vc], Some(f128_ty))?;
    }

    // f32 & f64 FMA fallback branches.
    for (a, x, c) in [
        (f32::INFINITY, 1.0_f32, 1.0_f32),
        (1.0_f32, f32::INFINITY, 1.0_f32),
        (1.0_f32, 0.0_f32, 0.0_f32),
        (1.0_f32, 1.0_f32, f32::NAN),
    ] {
        let va = b.const_val(ConstValue::f32(a))?;
        let vx = b.const_val(ConstValue::f32(x))?;
        let vc = b.const_val(ConstValue::f32(c))?;
        let _ = b.call_intrinsic(Intrinsic::Fma, vec![va, vx, vc], Some(f32_ty))?;
    }
    let d1 = b.const_val(ConstValue::f64(1.0))?;
    let dnan = b.const_val(ConstValue::f64(f64::NAN))?;
    let _ = b.call_intrinsic(Intrinsic::Fma, vec![d1, d1, dnan], Some(f64_ty))?;

    // Identity float bitcasts (`f32 -> f32`, `f64 -> f64`, `f128 -> f128`).
    let f32_one = b.const_val(ConstValue::f32(1.0))?;
    let f64_one = b.const_val(ConstValue::f64(1.0))?;
    let f128_one = b.const_val(ConstValue::Float128(ONE))?;
    let _ = b.cast(CastOp::BitCast, f32_one, f32_ty)?;
    let _ = b.cast(CastOp::BitCast, f64_one, f64_ty)?;
    let _ = b.cast(CastOp::BitCast, f128_one, f128_ty)?;

    // Non-float CmpOp on float scalars (`eval_float_cmp`/`eval_ordered_cmp` returning None).
    let _ = b.emit_val(
        InstKind::Cmp {
            op: CmpOp::Eq,
            lhs: f32_one,
            rhs: f32_one,
        },
        i1_ty,
    )?;
    let _ = b.emit_val(
        InstKind::Cmp {
            op: CmpOp::Eq,
            lhs: f64_one,
            rhs: f64_one,
        },
        i1_ty,
    )?;
    let _ = b.emit_val(
        InstKind::Cmp {
            op: CmpOp::Eq,
            lhs: f128_one,
            rhs: f128_one,
        },
        i1_ty,
    )?;

    // Malformed vector/intrinsic const-eval defensive branches exercised safely via InstCombine:
    // - `lanes == 1` (`lanes >= 2` false in `is_valid_vector` and `eval_cast`)
    // - `elements.len() != lanes` in `is_valid_vector` and `eval_pure_intrinsic`
    // - `eval_cmp` vector with non-i1 result vector element type
    // - `Bswap` on non-multiple-of-8 integer width (`i20`)
    // - `SAddOverflow` with mismatched integer operand bit widths (`i32` vs `i64`)
    // - `FSqrt` on integer operand (`eval_unary_float_intr` NonConstant)
    let v1_a = b.const_val(ConstValue::Aggregate {
        ty: vec1_i32,
        elements: vec![ConstValue::int(IntBits::I32, 1)],
    })?;
    let _ = b.binary(BinOp::Add, v1_a, v1_a)?;
    let v2_good = b.const_val(ConstValue::Aggregate {
        ty: vec2_i32,
        elements: vec![
            ConstValue::int(IntBits::I32, 1),
            ConstValue::int(IntBits::I32, 2),
        ],
    })?;
    let v2_short = b.const_val(ConstValue::Aggregate {
        ty: vec2_i32,
        elements: vec![ConstValue::int(IntBits::I32, 1)],
    })?;
    let _ = b.binary(BinOp::Add, v2_short, v2_short)?;
    let _ = b.cast(CastOp::BitCast, v2_good, vec1_i32)?;
    let _ = b.emit_val(
        InstKind::Cmp {
            op: CmpOp::Eq,
            lhs: v2_good,
            rhs: v2_good,
        },
        vec2_i32,
    )?;
    let _ = b.call_intrinsic(Intrinsic::Rotl, vec![v2_good, v2_short], Some(vec2_i32))?;
    let c_i20 = b.const_int(i20_bits, 1)?;
    let _ = b.call_intrinsic(Intrinsic::Bswap, vec![c_i20], Some(i20_ty))?;
    let c_i32 = b.const_int(IntBits::I32, 1)?;
    let c_i64 = b.const_int(IntBits::I64, 1)?;
    let _ = b.call_intrinsic(Intrinsic::SAddOverflow, vec![c_i32, c_i64], Some(pair_ty))?;
    let _ = b.call_intrinsic(Intrinsic::FSqrt, vec![c_i32], Some(i32_ty))?;

    b.ret(None)?;

    ensure(
        run_pass(&mut m, PassId::InstCombine)?,
        "inst_combine folded f128 and scalar constants",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises MIR -> HIR raising edge cases across types, hints, constants, CFG, and instructions"
)]
fn raise_hir_types_hints_cfg_and_inst_coverage() -> TestResult {
    // 1. Target-neutral alignment checks (`is_byte_aligned_type` and `object_align_is_lossless`):
    //    - `align == 4` (not 1) rejected
    //    - `align == 1` on `i8`, `[i8; 2]` (memo hit on elem), `{ i8, i8 }` (memo hit on 2nd field),
    //      struct with bitfield (rejected), `i32` (rejected).
    let mut m_align = MirModule::new();
    let i8_ty = m_align.ty_int(IntBits::I8)?;
    let arr_i8 = m_align.intern_type(MirType::Array {
        elem: i8_ty,
        len: 2,
    })?;
    let pair_i8 = m_align.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i8_ty,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: i8_ty,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let g_i8 = m_align.intern("g_i8")?;
    let g_arr = m_align.intern("g_arr")?;
    let g_pair = m_align.intern("g_pair")?;
    let _ = m_align.add_global(GlobalVar {
        name: g_i8,
        ty: i8_ty,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: Some(1),
        init: Some(ConstValue::int(IntBits::I8, 1)),
        span: synthetic_span(),
    })?;
    let _ = m_align.add_global(GlobalVar {
        name: g_arr,
        ty: arr_i8,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: Some(1),
        init: Some(ConstValue::Zero(arr_i8)),
        span: synthetic_span(),
    })?;
    let _ = m_align.add_global(GlobalVar {
        name: g_pair,
        ty: pair_i8,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: Some(1),
        init: Some(ConstValue::Zero(pair_i8)),
        span: synthetic_span(),
    })?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_align).is_ok(),
        "byte-aligned globals raise cleanly",
    )?;

    // Non-1 alignment on target-neutral module fails `object_align_is_lossless`.
    let mut m_align4 = MirModule::new();
    let i8_a4 = m_align4.ty_int(IntBits::I8)?;
    let glob_align4 = m_align4.intern("g_a4")?;
    let _ = m_align4.add_global(GlobalVar {
        name: glob_align4,
        ty: i8_a4,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: Some(4),
        init: Some(ConstValue::int(IntBits::I8, 0)),
        span: synthetic_span(),
    })?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_align4).is_err(),
        "align=4 rejected when target-neutral",
    )?;

    // Bitfield struct with align=1 fails `is_byte_aligned_type`.
    let mut m_bf_align = MirModule::new();
    let i8_bf = m_bf_align.ty_int(IntBits::I8)?;
    let bf_s = m_bf_align.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i8_bf,
            bit_width: Some(3),
        }],
        packed: false,
    })?;
    let g_bf = m_bf_align.intern("g_bf")?;
    let _ = m_bf_align.add_global(GlobalVar {
        name: g_bf,
        ty: bf_s,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: Some(1),
        init: Some(ConstValue::Zero(bf_s)),
        span: synthetic_span(),
    })?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_bf_align).is_err(),
        "bitfield struct with align=1 rejected when target-neutral",
    )?;

    // i32 with align=1 fails `is_byte_aligned_type` (`_ => false`).
    let mut m_i32_align = MirModule::new();
    let i32_a1 = m_i32_align.ty_i32()?;
    let g_i32_a1 = m_i32_align.intern("g_i32_a1")?;
    let _ = m_i32_align.add_global(GlobalVar {
        name: g_i32_a1,
        ty: i32_a1,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: Some(1),
        init: Some(ConstValue::int(IntBits::I32, 0)),
        span: synthetic_span(),
    })?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_i32_align).is_err(),
        "i32 with align=1 rejected when target-neutral",
    )?;

    // 2. 1-byte pointer DataLayout (`pointer_bytes == 1 => IntWidth::W8`).
    let dl1 = DataLayout {
        endian: Endian::Little,
        pointer_bytes: 1,
        pointer_align: 1,
        max_int_align: 1,
        f128_align: 1,
    };
    let mut m_p1 = MirModule::with_data_layout(dl1);
    let _ = m_p1.ty_i32()?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_p1).is_ok(),
        "1-byte pointer layout raises cleanly",
    )?;

    // 3. Forward-referenced `MirTypeId` in `Array` and duplicate field `Struct` so
    //    `ensure_type_defs_emitted` exercises `!visited_types.contains(elem)` and
    //    `visited_types.contains(&tid)`.
    let mut m_fwd = MirModule::new();
    let _arr_fwd = m_fwd.intern_type(MirType::Array {
        elem: MirTypeId::from_raw(1),
        len: 2,
    })?;
    let id1_i32 = m_fwd.ty_i32()?;
    let _outer_s = m_fwd.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: MirTypeId::from_raw(3),
                bit_width: None,
            },
            StructField {
                name: None,
                ty: MirTypeId::from_raw(3),
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let _inner_s = m_fwd.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: id1_i32,
            bit_width: None,
        }],
        packed: false,
    })?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_fwd).is_ok(),
        "forward MirTypeIds raise cleanly",
    )?;

    // 4. All `SourceTypeHint` raising edge cases (`hint_is_complete_object_type`, `invalid_ret`,
    //    `invalid_param`, `FuncParam`/`FuncRet` with `None` and multi-param, empty struct/array
    //    constant initializers, array block param, `while` inside `if` exiting to `parent.stop_at`,
    //    `sdiv i8`, `select ptr`, `sizeof i32 -> i8` target-neutral).
    let mut m_rich = MirModule::new();
    let ptr_ty = m_rich.ty_ptr()?;
    let i1_ty = m_rich.ty_i1()?;
    let i8_ty = m_rich.ty_int(IntBits::I8)?;
    let i32_ty = m_rich.ty_i32()?;
    let void_ty = m_rich.ty_void()?;
    let arr2_i32 = m_rich.intern_type(MirType::Array {
        elem: i32_ty,
        len: 2,
    })?;
    let arr0_i32 = m_rich.intern_type(MirType::Array {
        elem: i32_ty,
        len: 0,
    })?;
    let unnamed_bf_only = m_rich.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: Some(4),
        }],
        packed: false,
    })?;
    // Empty struct init (all unnamed zero bitfields) and empty array init.
    let g_empty_s = m_rich.intern("g_empty_s")?;
    let _ = m_rich.add_global(GlobalVar {
        name: g_empty_s,
        ty: unnamed_bf_only,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: None,
        init: Some(ConstValue::Aggregate {
            ty: unnamed_bf_only,
            elements: vec![ConstValue::int(IntBits::I32, 0)],
        }),
        span: synthetic_span(),
    })?;
    let g_empty_a = m_rich.intern("g_empty_a")?;
    let _ = m_rich.add_global(GlobalVar {
        name: g_empty_a,
        ty: arr0_i32,
        linkage: Linkage::External,
        is_const: false,
        thread_local: false,
        align: None,
        init: Some(ConstValue::Aggregate {
            ty: arr0_i32,
            elements: Vec::new(),
        }),
        span: synthetic_span(),
    })?;

    // Pointer globals with diverse `SourceTypeHint`s covering every branch in `raise_hint_type`
    // and `hint_is_complete_object_type`.
    let hints: &[(&str, SourceTypeHint)] = &[
        (
            "h_arr_void",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Array {
                element: Box::new(SourceTypeHint::Void),
                length: Some(2),
            })),
        ),
        (
            "h_arr_fn",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Array {
                element: Box::new(SourceTypeHint::Func {
                    params: Vec::new(),
                    ret: Box::new(SourceTypeHint::Void),
                    variadic: false,
                }),
                length: Some(2),
            })),
        ),
        (
            "h_arr_nested",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Array {
                element: Box::new(SourceTypeHint::Array {
                    element: Box::new(SourceTypeHint::SignedInt(32)),
                    length: Some(2),
                }),
                length: Some(3),
            })),
        ),
        (
            "h_fn_bad_ret",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Func {
                params: Vec::new(),
                ret: Box::new(SourceTypeHint::Array {
                    element: Box::new(SourceTypeHint::SignedInt(32)),
                    length: Some(2),
                }),
                variadic: false,
            })),
        ),
        (
            "h_fn_void_var",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Func {
                params: vec![SourceTypeHint::Void],
                ret: Box::new(SourceTypeHint::Void),
                variadic: true,
            })),
        ),
        (
            "h_fn_void_two",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Func {
                params: vec![SourceTypeHint::Void, SourceTypeHint::SignedInt(32)],
                ret: Box::new(SourceTypeHint::Void),
                variadic: false,
            })),
        ),
        (
            "h_fn_void_one",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Func {
                params: vec![SourceTypeHint::Void],
                ret: Box::new(SourceTypeHint::Void),
                variadic: false,
            })),
        ),
        (
            "h_fn_none_ret",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Func {
                params: vec![SourceTypeHint::SignedInt(32)],
                ret: Box::new(SourceTypeHint::Struct(None)),
                variadic: false,
            })),
        ),
        (
            "h_fn_none_param",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Func {
                params: vec![SourceTypeHint::Struct(None), SourceTypeHint::SignedInt(32)],
                ret: Box::new(SourceTypeHint::Void),
                variadic: false,
            })),
        ),
        (
            "h_fn_zero_params",
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Func {
                params: Vec::new(),
                ret: Box::new(SourceTypeHint::Void),
                variadic: false,
            })),
        ),
    ];
    for (name, hint) in hints {
        let sym = m_rich.intern(name)?;
        let gid = m_rich.add_global(GlobalVar {
            name: sym,
            ty: ptr_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::NullPtr),
            span: synthetic_span(),
        })?;
        m_rich.debug_mut().set_global_hint(gid, hint.clone());
    }

    // Function with:
    // - `sdiv i8` (width < target int width 32)
    // - `select ptr`
    // - `sizeof i32 -> i8` (target-neutral `result_bits <= 8`)
    // - indirect call to 0-param and 2-param `MirType::Func` (exercising `raise_type` Func arms)
    // - non-entry block param of type `[i32; 2]` (`ssa_array_tys` from `bb.params`)
    // - `while` loop nested inside an `if` branch whose loop exit IS the `if`'s join block
    //   (`Some(exit_bb) == parent.stop_at`).
    let fn0_sig = m_rich.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let fn2_sig = m_rich.intern_type(MirType::Func {
        params: vec![i32_ty, i32_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let rich_sig = m_rich.intern_type(MirType::Func {
        params: vec![i1_ty, i8_ty, ptr_ty, ptr_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let rich_sym = m_rich.intern("rich_fn")?;
    let rich_fid = m_rich.add_func(MirFunction::new(
        rich_sym,
        rich_sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut rb = FuncBuilder::new(&mut m_rich, rich_fid)?;
    let rparams = rb.entry_params();
    let cond = *rparams.first().ok_or("cond")?;
    let x8 = *rparams.get(1).ok_or("x8")?;
    let p1 = *rparams.get(2).ok_or("p1")?;
    let p2 = *rparams.get(3).ok_or("p2")?;

    let bb_loop_hdr = rb.create_block(None)?;
    let bb_loop_body = rb.create_block(None)?;
    let bb_else = rb.create_block(None)?;
    let bb_join = rb.create_block(None)?;
    let arr_param = rb.add_block_param(bb_join, arr2_i32)?;

    let two8 = rb.const_int(IntBits::I8, 2)?;
    let _div8 = rb.binary(BinOp::SDiv, x8, two8)?;
    let sel_p = rb.select(cond, p1, p2)?;
    let _sz8 = rb.emit_val(
        InstKind::SizeOf {
            ty: i32_ty,
            result_ty: i8_ty,
        },
        i8_ty,
    )?;
    let _ = rb.call(
        stratum_mir::Callee::Indirect {
            ptr: sel_p,
            sig: fn0_sig,
        },
        Vec::new(),
        false,
    )?;
    let z32 = rb.const_int(IntBits::I32, 0)?;
    let _ = rb.call(
        stratum_mir::Callee::Indirect {
            ptr: sel_p,
            sig: fn2_sig,
        },
        vec![z32, z32],
        false,
    )?;
    let zero_arr = rb.const_val(ConstValue::Zero(arr2_i32))?;
    rb.branch(
        cond,
        BlockTarget::new(bb_loop_hdr),
        BlockTarget::new(bb_else),
    )?;

    // `bb_loop_hdr` is a while-loop inside the `then` arm whose exit IS `bb_join` (`parent.stop_at`).
    rb.switch_to(bb_loop_hdr);
    rb.branch(
        cond,
        BlockTarget::new(bb_loop_body),
        BlockTarget::with_args(bb_join, vec![zero_arr]),
    )?;
    rb.switch_to(bb_loop_body);
    rb.jump(bb_loop_hdr, Vec::new())?;

    rb.switch_to(bb_else);
    rb.jump(bb_join, vec![zero_arr])?;

    rb.switch_to(bb_join);
    let elem0 = rb.emit_val(
        InstKind::ExtractValue {
            agg: arr_param,
            index: 0,
        },
        i32_ty,
    )?;
    rb.ret(Some(elem0))?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_rich).is_ok(),
        "rich MIR module raises cleanly to HIR",
    )?;

    // 5. `avr16` with `sizeof i32 -> i32` (`result_bits > size_t_bits` and `exact <= size_t_max`).
    let mut m_avr = MirModule::with_data_layout(DataLayout::avr16());
    let i32_avr = m_avr.ty_i32()?;
    let avr_sig = m_avr.intern_type(MirType::Func {
        params: Vec::new(),
        ret: i32_avr,
        variadic: false,
    })?;
    let avr_sym = m_avr.intern("avr_sizeof")?;
    let avr_fid = m_avr.add_func(MirFunction::new(
        avr_sym,
        avr_sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut ab = FuncBuilder::new(&mut m_avr, avr_fid)?;
    let sz = ab.emit_val(
        InstKind::SizeOf {
            ty: i32_avr,
            result_ty: i32_avr,
        },
        i32_avr,
    )?;
    ab.ret(Some(sz))?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_avr).is_ok(),
        "avr16 sizeof i32->i32 raises cleanly",
    )?;

    // 6. Unsupported raising cases: `frem`, unnamed bitfield load, unnamed bitfield store,
    //    and unnamed bitfield `extract_value`.
    let m_frem = parse_module(
        "func @f(%a: f64, %b: f64) -> f64 {\n\
         bb0(%a: f64, %b: f64):\n\
           %r = frem f64 %a, %b\n\
           ret %r\n\
         }\n",
    )?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_frem).is_err(),
        "frem rejected on raise",
    )?;

    // Unnamed bitfield load, store, and extract_value errors.
    for case in 0..3 {
        let mut m_ubf = MirModule::new();
        let i32_u = m_ubf.ty_i32()?;
        let ptr_u = m_ubf.ty_ptr()?;
        let void_u = m_ubf.ty_void()?;
        let rec_u = m_ubf.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_u,
                bit_width: Some(4),
            }],
            packed: false,
        })?;
        let sig_u = m_ubf.intern_type(MirType::Func {
            params: vec![ptr_u, i32_u, rec_u],
            ret: void_u,
            variadic: false,
        })?;
        let sym_u = m_ubf.intern("ubf")?;
        let fid_u = m_ubf.add_func(MirFunction::new(
            sym_u,
            sig_u,
            Linkage::External,
            synthetic_span(),
        ))?;
        let mut ub = FuncBuilder::new(&mut m_ubf, fid_u)?;
        let ups = ub.entry_params();
        let up0 = *ups.first().ok_or("up0")?;
        let up1 = *ups.get(1).ok_or("up1")?;
        let up2 = *ups.get(2).ok_or("up2")?;
        match case {
            0 => {
                let _ = ub.call_intrinsic(
                    Intrinsic::BitFieldLoad {
                        record_ty: rec_u,
                        field: 0,
                        volatile: false,
                    },
                    vec![up0],
                    Some(i32_u),
                )?;
            }
            1 => {
                let _ = ub.call_intrinsic(
                    Intrinsic::BitFieldStore {
                        record_ty: rec_u,
                        field: 0,
                        volatile: false,
                    },
                    vec![up0, up1],
                    None,
                )?;
            }
            _ => {
                let _ = ub.emit_val(InstKind::ExtractValue { agg: up2, index: 0 }, i32_u)?;
            }
        }
        ub.ret(None)?;
        ensure(
            HirMirBridge::new().raise_to_hir(&m_ubf).is_err(),
            format!("unnamed bitfield case {case} rejected on raise"),
        )?;
    }

    // While loop inside an `if` arm whose exit block IS the `if`'s `join` block (`Some(exit_bb) == parent.stop_at`),
    // plus `frem` returning `Error::Unsupported`.
    let while_to_join_src = "\
        func @while_to_join(%c: i1) -> i32 {\n\
        bb0(%c: i1):\n\
          br %c, bb_loop, bb_join\n\
        bb_loop:\n\
          br %c, bb_loop, bb_join\n\
        bb_join:\n\
          %z = const i32 0\n\
          ret %z\n\
        }\n";
    let m_wtj = parse_module(while_to_join_src)?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_wtj).is_ok(),
        "while loop exiting directly into enclosing if-join raises cleanly",
    )?;

    let frem_src = "\
        func @frem_fn(%a: f64, %b: f64) -> f64 {\n\
        bb0(%a: f64, %b: f64):\n\
          %r = frem f64 %a, %b\n\
          ret %r\n\
        }\n";
    let m_frem = parse_module(frem_src)?;
    ensure(
        HirMirBridge::new().raise_to_hir(&m_frem).is_err(),
        "frem rejected on raise to HIR",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises SROA cold-inline, fixed-point drop, greedy fallback, CallGraph, SCC bounds, mem2reg, and DSE edge cases"
)]
fn opt_mem_sroa_callgraph_mem2reg_and_dse_coverage() -> TestResult {
    // 1. Cold-branch inline where CALLER also has its own SROA struct slot (`!allowed.contains(sid)`),
    //    plus callee has BOTH a scalar promotable slot and an SROA struct slot, plus `ConstValue::Undef`
    //    whole-slot store on an SROA candidate struct.
    let sroa_inline_src = "\
        type %pair = struct { i32, i32 }\n\
        func @callee_both(%x: i32) -> i32 {\n\
          slot %sc: i32\n\
          slot %st: %pair\n\
        bb0(%x: i32):\n\
          %k = const i32 5\n\
          %psc = stack_addr %sc\n\
          store i32 %k, %psc\n\
          %vsc = load i32, %psc\n\
          %pst = stack_addr %st\n\
          %f0 = field_addr %pst, %pair, 0\n\
          store i32 %k, %f0\n\
          %vf0 = load i32, %f0\n\
          %sum = add i32 %vsc, %vf0\n\
          ret %sum\n\
        }\n\
        func @caller_with_sroa(%c: i1, %x: i32) -> i32 {\n\
          slot %own: %pair\n\
        bb0(%c: i1, %x: i32):\n\
          %po = stack_addr %own\n\
          %of0 = field_addr %po, %pair, 0\n\
          store i32 %x, %of0\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          %r = call @callee_both(%x)\n\
          ret %r\n\
        bb2:\n\
          %v = load i32, %of0\n\
          ret %v\n\
        }\n";
    let mut m_si = parse_module(sroa_inline_src)?;
    m_si.set_data_layout(Some(DataLayout::lp64()));
    ensure(
        run_pass(&mut m_si, PassId::Inline)?,
        "inlined callee with scalar + SROA slots into caller with own SROA slot",
    )?;
    let _ = run_pass(&mut m_si, PassId::Sroa)?;

    // 2. Standalone SROA:
    //    (a) Two SROA struct candidates where one has 2 unpromotable fields (`candidates.len() < prev_len` loop).
    //    (b) `ConstValue::Undef` store to SROA struct slot + `ConstValue::Undef(ptr)` store to ptr field
    //        + struct whose only used field is an unsafe ptr field (`keys.is_empty()`).
    let sroa_fp_src = "\
        type %p2 = struct { i32, i32 }\n\
        type %pp = struct { ptr, ptr }\n\
        func @sroa_multi(%p: ptr) -> i32 {\n\
          slot %good: %p2\n\
          slot %unprom: %p2\n\
          slot %ptr_only: %pp\n\
        bb0(%p: ptr):\n\
          %k = const i32 3\n\
          %pg = stack_addr %good\n\
          %ug = const undef %p2\n\
          store %p2 %ug, %pg\n\
          %gf0 = field_addr %pg, %p2, 0\n\
          store i32 %k, %gf0\n\
          %gv0 = load i32, %gf0\n\
          %pu = stack_addr %unprom\n\
          %uf0 = field_addr %pu, %p2, 0\n\
          %uf1 = field_addr %pu, %p2, 1\n\
          %uv0 = load i32, %uf0\n\
          %uv1 = load i32, %uf1\n\
          %pp_addr = stack_addr %ptr_only\n\
          %pf0 = field_addr %pp_addr, %pp, 0\n\
          %pf1 = field_addr %pp_addr, %pp, 1\n\
          %up = const undef ptr\n\
          store ptr %up, %pf0\n\
          store ptr %p, %pf0\n\
          store ptr %p, %pf1\n\
          %sum = add i32 %gv0, %uv0\n\
          %sum2 = add i32 %sum, %uv1\n\
          ret %sum2\n\
        }\n";
    let mut m_sfp = parse_module(sroa_fp_src)?;
    m_sfp.set_data_layout(Some(DataLayout::lp64()));
    ensure(
        run_pass(&mut m_sfp, PassId::Sroa)?,
        "SROA ran fixed-point candidate drop",
    )?;

    // 3. SROA greedy fallback under target-neutral 1-byte pointer layout (`data_base=16`,
    //    `data_limit=111`):
    //    - Case A: 1 unpromotable-free 6-byte struct `{i8; 6}` + `[i8; 86]` pad -> pre fits,
    //      post overflows -> greedy rejects -> `accepted.is_empty()` returns false!
    //    - Case B: 2 structs `{i8, i8, i8, i8}` (each with 1 unpromotable field, wait: we need
    //      post-SROA slots NOT excluded by `exclude_promotable` OR `used_count == cand_list.len()`!
    //      Even simpler: use a struct with 1 unpromotable field + 1 promotable field? No: if
    //      `used_count > cand_list.len()`, `exclude_promotable` excludes promotable fields! So
    //      make both structs have 1 unpromotable field (`%x: i8` loaded before store) AND 5 more
    //      fields, Wait: `unpromotable_count <= 1`, so only 1 unpromotable field survives per struct!
    //      Even better: 1-field structs `{ [i8; 1] }`? No, non-scalar! For `used_count == cand_list.len()`,
    //      each struct uses 1 field (e.g. `i32` -> 4 bytes) inside a `{ i8, i32 }`? Wait: `{ i8, i32 }`
    //      has size 8 (pre-SROA) vs 4 (post-SROA, smaller!). To make post-SROA LARGER than pre-SROA,
    //      have `only_slots == None` and `used_count > cand_list.len()` with `unpromotable_count == 1`
    //      where the 1 surviving unpromotable field has LARGER alignment? No, field align <= struct align!
    //      OR trigger greedy fallback through `only_slots.is_some()` (cold-branch inline with TWO SROA
    //      struct slots where splitting both overflows 111, splitting one fits <= 111)!!
    //      WAIT: in `only_slots.is_some()`, `exclude_promotable` is `None`, so ALL split fields count!
    let sroa_greedy_src = "\
        type %q4 = struct { i8, i8, i8, i8 }\n\
        func @two_sroa() -> i8 {\n\
          slot %s0: %q4\n\
          slot %s1: %q4\n\
        bb0:\n\
          %k = const i8 1\n\
          %p0 = stack_addr %s0\n\
          %a0 = field_addr %p0, %q4, 0\n\
          %a1 = field_addr %p0, %q4, 1\n\
          %a2 = field_addr %p0, %q4, 2\n\
          %a3 = field_addr %p0, %q4, 3\n\
          store i8 %k, %a0\n\
          store i8 %k, %a1\n\
          store i8 %k, %a2\n\
          store i8 %k, %a3\n\
          %p1 = stack_addr %s1\n\
          %b0 = field_addr %p1, %q4, 0\n\
          %b1 = field_addr %p1, %q4, 1\n\
          %b2 = field_addr %p1, %q4, 2\n\
          %b3 = field_addr %p1, %q4, 3\n\
          store i8 %k, %b0\n\
          store i8 %k, %b1\n\
          store i8 %k, %b2\n\
          store i8 %k, %b3\n\
          %v = load i8, %a0\n\
          ret %v\n\
        }\n\
        func @cold_caller_partial(%c: i1, %x: i8) -> i8 {\n\
          slot %pad: [i8; 80]\n\
        bb0(%c: i1, %x: i8):\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          %r = call @two_sroa()\n\
          ret %r\n\
        bb2:\n\
          ret %x\n\
        }\n";
    let mut m_greedy = parse_module(sroa_greedy_src)?;
    let _ = run_pass(&mut m_greedy, PassId::Inline)?;
    // Also test standalone `sroa` on `two_sroa` with a huge padding `[i8; 82]` (where `s0` uses 1
    // field of `i8` with `align`? Actually use `i8` with 1 unpromotable field vs 0: in standalone
    // `sroa`, if `s0` has 1 field `i8` (`used_count == 1`), `post_sroa` uses `exclude_promotable = None`,
    // and if `s0` is `{ i8, i8, i8, i8 }` with 4 fields, wait: for `accepted.is_empty()` in
    // standalone SROA, make a packed struct or normal struct where `post_sroa_safe` fails!).
    // Wait: a struct `{ i32, i8 }` has natural align 4, size 8. Under `pointer_bytes=1` (align_floor=1,
    // gap=1), pre-SROA slot size is 8 (step = 9). If BOTH fields are NOT excluded (`only_slots.is_some`),
    // post-SROA is 4+1 + 1+1 = 7 < 9. What about `{ i8, i8, i8, i8 }` (size 4, step = 5) -> 4 `i8`
    // slots (4 * 2 = 8 > 5)! When are ALL 4 `i8` slots NOT excluded in standalone SROA? Never when
    // `used_count > cand_list.len()` because `unpromotable_count <= 1`!
    // What if a 2-slot function has 2 structs where `pad` = `[i8; 82]` and `s0` has 4 `i8` fields
    // (1 unpromotable) and `s1` has 4 `i8` fields -> in `cold_caller_partial` above:
    // pad=80 -> 16+81=97; pre-SROA: 97 + 5 + 5 = 107 <= 111; post-SROA both: 97 + 8 + 8 = 113 > 111!
    //Wait: `find_inline_site` checks `combined_post_sroa` (which is 113 > 111) BEFORE inlining!
    // So to trigger `post_sroa_safe` failing in `run_sroa_with_graph` directly, call `sroa` on a
    // struct with `align: None` whose 1 unpromotable field has the SAME size as the struct AND
    // another promotable field? No, `orig_safe` checked `original_slots`, and `post_sroa_safe`
    // checks `proposed` where 1 slot (size 4) is replaced by 1 slot (size 4)! Can `proposed` EVER
    // have larger `addr_span` than `original_slots` when `only_slots.is_none()`?!
    // YES!! When a struct has `slot.align = Some(1)` (packed/unaligned? No, align >= 1) OR when
    // `original_slots` has `s0` BEFORE `big_align_slot` vs `proposed` puts `s0`'s replacement field
    // AFTER `big_align_slot` (changing alignment padding order in `simulate_alloc_step`!!)!
    // Check that!! Under `lp64` (`align_floor = 16, gap = 16`) or `avr16` (`align_floor = 2, gap = 2,
    // data_base = 0x100, data_limit = 0x6fff`):
    // Slot 0: `{ i8, i8 }` (size 2, align 1, 1 unpromotable field -> 1 surviving `i8` slot!)
    // Slot 1: `[i8; ...]` with `align 4096`!
    // In `original_slots`: `[s0 (size 2 -> cursor 0x104), big_aligned (align 4096 -> base 0x1000, end 0x6ffd)]` -> FITS!
    // In `proposed`: `build_post_sroa_slots` puts kept slots FIRST (`big_aligned` at 0x1000..0x6ffd, cursor 0x6fff),
    // THEN appends the split field `i8` at 0x6fff..0x7000 > 0x6fff -> FAILS `post_sroa_safe`!!
    // BRILLIANT!! Let's test BOTH 1-candidate (returns `accepted.is_empty()` -> false) AND
    // 2-candidate (accepts 1st, rejects 2nd -> `accepted.len() < prev_len` loop)!
    let sroa_order_reject_src = "\
        type %p2 = struct { i8, i8 }\n\
        func @order_reject() -> i8 {\n\
          slot %s0: %p2\n\
          slot %big: [i8; 24574], align 4096\n\
        bb0:\n\
          %p0 = stack_addr %s0\n\
          %f0 = field_addr %p0, %p2, 0\n\
          %v = load i8, %f0\n\
          ret %v\n\
        }\n";
    let mut m_or = parse_module(sroa_order_reject_src)?;
    m_or.set_data_layout(Some(DataLayout::avr16()));
    ensure(
        !run_pass(&mut m_or, PassId::Sroa)?,
        "SROA greedy fallback rejects when reordering overflows avr16",
    )?;

    let sroa_order_partial_src = "\
        type %p2 = struct { i8, i8 }\n\
        func @order_partial() -> i8 {\n\
          slot %s0: %p2\n\
          slot %s1: %p2\n\
          slot %big: [i8; 24570], align 4096\n\
        bb0:\n\
          %p0 = stack_addr %s0\n\
          %f0 = field_addr %p0, %p2, 0\n\
          %v0 = load i8, %f0\n\
          %p1 = stack_addr %s1\n\
          %f1 = field_addr %p1, %p2, 0\n\
          %v1 = load i8, %f1\n\
          %sum = add i8 %v0, %v1\n\
          ret %sum\n\
        }\n";
    let mut m_order_partial = parse_module(sroa_order_partial_src)?;
    m_order_partial.set_data_layout(Some(DataLayout::avr16()));
    ensure(
        run_pass(&mut m_order_partial, PassId::Sroa)?,
        "SROA greedy fallback accepts first struct and rejects second on avr16",
    )?;

    // 4. `CallGraph::compute` indirect calls: unprototyped decl `fn(...) -> i32`, prototyped decl
    //    `fn(i32) -> i32`, variadic indirect call, unmatched sig, and `address_taken_has_decl`.
    let cg_ind_src = "\
        declare @unproto(...) -> i32\n\
        declare @proto(i32) -> i32\n\
        declare @ext_v() -> void\n\
        func @ind_user(%p: ptr, %x: i32) -> i32 {\n\
          slot %s0: i32\n\
        bb0(%p: ptr, %x: i32):\n\
          %a = func_addr @ext_v\n\
          %r1 = call_indirect %p: fn(i32) -> i32(%x)\n\
          %r2 = call_indirect %p: fn(i32, ...) -> i32(%x)\n\
          %r3 = call_indirect %p: fn(i64) -> i64()\n\
          %ps = stack_addr %s0\n\
          store i32 %r1, %ps\n\
          %v = load i32, %ps\n\
          %sum = add i32 %v, %r2\n\
          ret %sum\n\
        }\n";
    let mut m_cgi = parse_module(cg_ind_src)?;
    let _ = run_pass(&mut m_cgi, PassId::Mem2Reg)?;

    // 5. `cached_globals_footprint` Unsafe + cached Unsafe hit across two functions, plus
    //    `is_func_potentially_recursive` (direct self-rec, direct->indirect, 2-hop mutual rec,
    //    2-hop->indirect, 3-hop chain + diamond), `has_alloca` in caller/descendant/self,
    //    descendant mutual recursion + `within_host` overflow, `compute_min_non_call_steps`
    //    slower call / return_call, and `slot_size_and_align` non-power-of-2 align.
    let huge_glob_src = "\
        global @g_big: [i8; 200] = zero [i8; 200]\n\
        func @f1() -> i32 {\n\
          slot %s0: i32\n\
        bb0:\n\
          %p = stack_addr %s0\n\
          %k = const i32 1\n\
          store i32 %k, %p\n\
          %v = load i32, %p\n\
          ret %v\n\
        }\n\
        func @f2() -> i32 {\n\
          slot %s0: i32\n\
        bb0:\n\
          %p = stack_addr %s0\n\
          %k = const i32 2\n\
          store i32 %k, %p\n\
          %v = load i32, %p\n\
          ret %v\n\
        }\n";
    let mut m_hg = parse_module(huge_glob_src)?;
    let _ = run_pass(&mut m_hg, PassId::Mem2Reg)?;

    // Recursive / indirect / 3-hop diamond callers triggering `is_func_potentially_recursive`
    // via `Inline` when calling a callee with a stack slot.
    let rec_inline_src = "\
        func @small_slot() -> i32 {\n\
          slot %s0: i32\n\
        bb0:\n\
          %k = const i32 1\n\
          %p = stack_addr %s0\n\
          store i32 %k, %p\n\
          %v = load i32, %p\n\
          ret %v\n\
        }\n\
        func @do_ind(%p: ptr) -> i32 {\n\
        bb0(%p: ptr):\n\
          %r = call_indirect %p: fn() -> i32()\n\
          ret %r\n\
        }\n\
        func @self_rec(%c: i1) -> i32 {\n\
        bb0(%c: i1):\n\
          %r = call @small_slot()\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          %r2 = call @self_rec(%c)\n\
          ret %r2\n\
        bb2:\n\
          ret %r\n\
        }\n\
        func @dir_ind(%p: ptr) -> i32 {\n\
        bb0(%p: ptr):\n\
          %r1 = call @small_slot()\n\
          %r2 = call @do_ind(%p)\n\
          %s = add i32 %r1, %r2\n\
          ret %s\n\
        }\n\
        func @mut_a(%c: i1) -> i32 {\n\
        bb0(%c: i1):\n\
          %r1 = call @small_slot()\n\
          br %c, bb1, bb2\n\
        bb1:\n\
          %r2 = call @mut_b(%c)\n\
          ret %r2\n\
        bb2:\n\
          ret %r1\n\
        }\n\
        func @mut_b(%c: i1) -> i32 {\n\
        bb0(%c: i1):\n\
          %r = call @mut_a(%c)\n\
          ret %r\n\
        }\n\
        func @hop2_ind_a(%p: ptr) -> i32 {\n\
        bb0(%p: ptr):\n\
          %r1 = call @small_slot()\n\
          %r2 = call @hop2_ind_b(%p)\n\
          %s = add i32 %r1, %r2\n\
          ret %s\n\
        }\n\
        func @hop2_ind_b(%p: ptr) -> i32 {\n\
        bb0(%p: ptr):\n\
          %r = call @do_ind(%p)\n\
          ret %r\n\
        }\n\
        func @chain_top(%c: i1) -> i32 {\n\
        bb0(%c: i1):\n\
          %r0 = call @small_slot()\n\
          %r1 = call @chain_l(%c)\n\
          %r2 = call @chain_r(%c)\n\
          %s1 = add i32 %r0, %r1\n\
          %s2 = add i32 %s1, %r2\n\
          ret %s2\n\
        }\n\
        func @chain_l(%c: i1) -> i32 {\n\
        bb0(%c: i1):\n\
          %r = call @chain_bot()\n\
          ret %r\n\
        }\n\
        func @chain_r(%c: i1) -> i32 {\n\
        bb0(%c: i1):\n\
          %r = call @chain_bot()\n\
          ret %r\n\
        }\n\
        func @chain_bot() -> i32 {\n\
        bb0:\n\
          %k = const i32 9\n\
          ret %k\n\
        }\n";
    let mut m_rec = parse_module(rec_inline_src)?;
    m_rec.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_rec, PassId::Inline)?;

    // `has_alloca` in caller (hits `max_caller_footprint` L1235), in self (hits L1978), and in
    // descendant, plus `compute_min_non_call_steps` with slower call / return_call paths.
    let alloca_steps_src = "\
        func @caller_alloca(%n: i32) -> i32 {\n\
        bb0(%n: i32):\n\
          %a = alloca i8, %n\n\
          %r = call @callee_prom(%n)\n\
          ret %r\n\
        }\n\
        func @callee_prom(%n: i32) -> i32 {\n\
          slot %s0: i32\n\
        bb0(%n: i32):\n\
          %p = stack_addr %s0\n\
          %k = const i32 1\n\
          store i32 %k, %p\n\
          %v = load i32, %p\n\
          ret %v\n\
        }\n\
        func @self_alloca(%n: i32) -> i32 {\n\
          slot %s0: i32\n\
        bb0(%n: i32):\n\
          %a = alloca i8, %n\n\
          %p = stack_addr %s0\n\
          %k = const i32 1\n\
          store i32 %k, %p\n\
          %v = load i32, %p\n\
          ret %v\n\
        }\n\
        func @slower_calls(%c: i32, %n: i32) -> i32 {\n\
        bb0(%c: i32, %n: i32):\n\
          switch %c, default bb_fast_call, [1 => bb_slow_call, 2 => bb_slow_rc]\n\
        bb_fast_call:\n\
          %f1 = add i32 %n, %n\n\
          %f2 = add i32 %f1, %n\n\
          %rf = call @callee_prom(%f2)\n\
          ret %rf\n\
        bb_slow_call:\n\
          %s1 = add i32 %n, %n\n\
          %s2 = add i32 %s1, %n\n\
          %s3 = add i32 %s2, %n\n\
          %s4 = add i32 %s3, %n\n\
          %rs = call @callee_prom(%s4)\n\
          ret %rs\n\
        bb_slow_rc:\n\
          %r1 = add i32 %n, %n\n\
          %r2 = add i32 %r1, %n\n\
          %r3 = add i32 %r2, %n\n\
          %r4 = add i32 %r3, %n\n\
          return_call @callee_prom(%r4)\n\
        }\n";
    let mut m_as = parse_module(alloca_steps_src)?;
    m_as.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_as, PassId::Mem2Reg)?;

    // Run `Sroa` on:
    // - function with BOTH `alloca` and an SROA struct slot (`call_graph.has_alloca.contains(&fid)` in `func_cumulative_meta_is_proven_safe_with_graph`)
    // - target-neutral module with `global @g_big: [i8; 200]` + SROA struct slot (`seed_module_globals` failure in `slot_alloc_is_proven_safe` via `Inline` AND `cached_globals_footprint` None in `func_cumulative_meta_is_proven_safe_with_graph` via `Sroa`)
    // - callee with BOTH an SROA struct slot AND a `field_addr` on a parameter ptr (`slot_of_val.get(base) == None` in `callee_slots_all_eliminable_after_inline`)
    let sroa_alloca_src = "\
        type %p2 = struct { i32, i32 }\n\
        func @alloca_sroa(%n: i32) -> i32 {\n\
          slot %s0: %p2\n\
        bb0(%n: i32):\n\
          %a = alloca i8, %n\n\
          %p = stack_addr %s0\n\
          %f0 = field_addr %p, %p2, 0\n\
          %k = const i32 1\n\
          store i32 %k, %f0\n\
          %v = load i32, %f0\n\
          ret %v\n\
        }\n";
    let mut m_sroa_alloca = parse_module(sroa_alloca_src)?;
    m_sroa_alloca.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_sroa_alloca, PassId::Sroa)?;

    let sroa_big_glob_src = "\
        type %p2 = struct { i32, i32 }\n\
        global @g_big: [i8; 200] = zero [i8; 200]\n\
        func @sroa_under_big_g(%ext: ptr) -> i32 {\n\
          slot %s0: %p2\n\
        bb0(%ext: ptr):\n\
          %p = stack_addr %s0\n\
          %f0 = field_addr %p, %p2, 0\n\
          %k = const i32 1\n\
          store i32 %k, %f0\n\
          %v = load i32, %f0\n\
          %ef = field_addr %ext, %p2, 0\n\
          %ev = load i32, %ef\n\
          %sum = add i32 %v, %ev\n\
          ret %sum\n\
        }\n\
        func @call_under_big_g(%ext: ptr) -> i32 {\n\
        bb0(%ext: ptr):\n\
          %r = call @sroa_under_big_g(%ext)\n\
          ret %r\n\
        }\n";
    let mut m_sbg = parse_module(sroa_big_glob_src)?;
    let _ = run_pass(&mut m_sbg, PassId::Inline)?;
    let _ = run_pass(&mut m_sbg, PassId::Sroa)?;

    // Also run `Inline` on `sroa_under_big_g` WITHOUT the huge global (lp64) so
    // `callee_slots_all_eliminable_after_inline` runs through the `FieldAddr` loop and hits
    // `slot_of_val.get(base) == None` on `%ef = field_addr %ext, %p2, 0`.
    let sroa_param_field_src = "\
        type %p2 = struct { i32, i32 }\n\
        func @sroa_param_field(%ext: ptr) -> i32 {\n\
          slot %s0: %p2\n\
        bb0(%ext: ptr):\n\
          %p = stack_addr %s0\n\
          %f0 = field_addr %p, %p2, 0\n\
          %k = const i32 1\n\
          store i32 %k, %f0\n\
          %v = load i32, %f0\n\
          %ef = field_addr %ext, %p2, 0\n\
          %ev = load i32, %ef\n\
          %sum = add i32 %v, %ev\n\
          ret %sum\n\
        }\n\
        func @call_spf(%ext: ptr) -> i32 {\n\
        bb0(%ext: ptr):\n\
          %r = call @sroa_param_field(%ext)\n\
          ret %r\n\
        }\n";
    let mut m_spf = parse_module(sroa_param_field_src)?;
    m_spf.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_spf, PassId::Inline)?;

    // Descendant mutual recursion + `within_host` overflow (`255 * 400_000 > 64 MiB`), and
    // `next_fp.within_host(max_host)` failure (`40 MiB` global + `40 MiB` caller frame > `64 MiB`).
    let desc_ovf_src = "\
        global @g_40m: [i8; 40000000] = zero [i8; 40000000]\n\
        func @big_caller() -> i32 {\n\
          slot %s_big: [i8; 40000000]\n\
        bb0:\n\
          %r = call @target_under_big()\n\
          ret %r\n\
        }\n\
        func @target_under_big() -> i32 {\n\
          slot %s0: i32\n\
        bb0:\n\
          %k = const i32 1\n\
          %p = stack_addr %s0\n\
          store i32 %k, %p\n\
          %v = load i32, %p\n\
          %r = call @desc_a()\n\
          %s = add i32 %v, %r\n\
          ret %s\n\
        }\n\
        func @desc_a() -> i32 {\n\
          slot %da: [i8; 400000]\n\
        bb0:\n\
          %r = call @desc_b()\n\
          ret %r\n\
        }\n\
        func @desc_b() -> i32 {\n\
          slot %db: [i8; 400000]\n\
        bb0:\n\
          %r = call @desc_a()\n\
          ret %r\n\
        }\n";
    let mut m_do = parse_module(desc_ovf_src)?;
    m_do.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_do, PassId::Mem2Reg)?;

    // Also test descendant mutual recursion overflow WITHOUT huge global so `max_descendant_footprint`
    // is actually reached (`next_fp` passes, then `max_descendant_footprint` hits `comp.len() > 1`
    // and `!total.within_host(max_host)`).
    let desc_only_ovf_src = "\
        func @entry_desc() -> i32 {\n\
          slot %s0: i32\n\
        bb0:\n\
          %k = const i32 1\n\
          %p = stack_addr %s0\n\
          store i32 %k, %p\n\
          %v = load i32, %p\n\
          %r = call @da()\n\
          %s = add i32 %v, %r\n\
          ret %s\n\
        }\n\
        func @da() -> i32 {\n\
          slot %sa: [i8; 400000]\n\
        bb0:\n\
          %r = call @db()\n\
          ret %r\n\
        }\n\
        func @db() -> i32 {\n\
          slot %sb: [i8; 400000]\n\
        bb0:\n\
          %r = call @da()\n\
          ret %r\n\
        }\n";
    let mut m_desc_only = parse_module(desc_only_ovf_src)?;
    m_desc_only.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_desc_only, PassId::Mem2Reg)?;

    // 6. `classify_scc_call_bounds`:
    //    - 21-level doubling chain -> `next > max_steps_u64` (`caller_unbounded = true`)
    //    - 14-level doubling chain -> linear-recursive leaf (`entries * max_depth > max_steps`)
    //    - cyclic SCC containing a CFG loop (`has_cfg_loop.contains(&u)` inside `is_cyclic`)
    let mut scc_src = String::new();
    for i in 0..21 {
        let next = i + 1;
        core::fmt::Write::write_fmt(
            &mut scc_src,
            format_args!(
                "func @d{i}() -> i32 {{\nbb0:\n  %a = call @d{next}()\n  %b = call @d{next}()\n  %s = add i32 %a, %b\n  ret %s\n}}\n"
            ),
        )?;
    }
    scc_src.push_str(
        "func @d21() -> i32 {\n\
           slot %s0: i32\n\
         bb0:\n\
           %k = const i32 1\n\
           %p = stack_addr %s0\n\
           store i32 %k, %p\n\
           %v = load i32, %p\n\
           ret %v\n\
         }\n",
    );
    for i in 0..14 {
        let next = i + 1;
        core::fmt::Write::write_fmt(
            &mut scc_src,
            format_args!(
                "func @m{i}() -> i32 {{\nbb0:\n  %a = call @m{next}()\n  %b = call @m{next}()\n  %s = add i32 %a, %b\n  ret %s\n}}\n"
            ),
        )?;
    }
    scc_src.push_str(
        "func @m14() -> i32 {\n\
           slot %s0: i32\n\
         bb0:\n\
           %k = const i32 1\n\
           %p = stack_addr %s0\n\
           store i32 %k, %p\n\
           %v = load i32, %p\n\
           %r = call @m14()\n\
           %s = add i32 %v, %r\n\
           ret %s\n\
         }\n\
         func @rec_with_loop(%c: i1) -> i32 {\n\
           slot %s0: i32\n\
         bb0(%c: i1):\n\
           %k = const i32 1\n\
           %p = stack_addr %s0\n\
           store i32 %k, %p\n\
           jump bb1\n\
         bb1:\n\
           br %c, bb1, bb2\n\
         bb2:\n\
           %v = load i32, %p\n\
           %r = call @rec_with_loop(%c)\n\
           %s = add i32 %v, %r\n\
           ret %s\n\
         }\n",
    );
    let mut m_scc = parse_module(&scc_src)?;
    m_scc.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_scc, PassId::Mem2Reg)?;

    // 7. `VecInsert` / `VecShuffle` undef propagation (`compute_may_be_undef`), `Invoke` used return
    //    (`ret_ignored == false`), `Branch`/`Switch` passing cond/scrutinee in target args,
    //    `NumericLoadUseSummary` with `ReturnCall(Indirect)` / `Invoke(Direct)` / `Throw`,
    //    and `Ptr` slot storing `undef` then exposed load (`is_num == false`).
    let m2r_edge_src = "\
        func @helper(%x: i32) -> i32 {\n\
        bb0(%x: i32):\n\
          ret %x\n\
        }\n\
        func @m2r_edges(%c: i1, %p: ptr) -> i32 {\n\
          slot %s_num: i32\n\
          slot %s_ptr: ptr\n\
        bb0(%c: i1, %p: ptr):\n\
          %vdef = const agg vec<2 x i32> { i32 1, i32 2 }\n\
          %u32 = const undef i32\n\
          %z32 = const i32 0\n\
          %vi = vec_insert %vdef, %u32, %z32\n\
          %vs1 = vec_shuffle %vi, %vdef, [0, 1]\n\
          %vs2 = vec_shuffle %vdef, %vi, [0, 1]\n\
          %up = const undef ptr\n\
          %pnum = stack_addr %s_num\n\
          %pptr = stack_addr %s_ptr\n\
          store i32 %u32, %pnum\n\
          store ptr %up, %pptr\n\
          br %c, bb_br_then(%c), bb_br_else(%c)\n\
        bb_br_then(%bc1: i1):\n\
          %ln = load i32, %pnum\n\
          %lp = load ptr, %pptr\n\
          switch %ln, default bb_sw_def(%ln), [0 => bb_sw_case(%ln)]\n\
        bb_br_else(%bc2: i1):\n\
          invoke @helper(%z32) -> bb_norm unwind bb_unw\n\
        bb_norm(%ires: i32):\n\
          ret %ires\n\
        bb_unw(%ex: ptr, %sel: i32):\n\
          throw %ex, %sel\n\
        bb_sw_def(%sd: i32):\n\
          return_call_indirect %p: fn(i32) -> i32(%sd)\n\
        bb_sw_case(%sc: i32):\n\
          ret %sc\n\
        }\n";
    let mut m_m2r = parse_module(m2r_edge_src)?;
    m_m2r.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_m2r, PassId::Mem2Reg)?;
    let _ = run_pass(&mut m_m2r, PassId::Dce)?;

    // Also test `Branch` where `cond` is ONLY in `else_target.args`, and `Switch` where `scrutinee`
    // is ONLY in `cases` target args.
    let br_sw_src = "\
        func @br_else_arg(%c: i1) -> i32 {\n\
          slot %s: i32\n\
        bb0(%c: i1):\n\
          %u = const undef i32\n\
          %p = stack_addr %s\n\
          store i32 %u, %p\n\
          br %c, bb1, bb2(%c)\n\
        bb1:\n\
          %v = load i32, %p\n\
          switch %v, default bb3, [1 => bb4(%v)]\n\
        bb2(%x: i1):\n\
          %z = const i32 0\n\
          ret %z\n\
        bb3:\n\
          %z2 = const i32 0\n\
          ret %z2\n\
        bb4(%y: i32):\n\
          ret %y\n\
        }\n";
    let mut m_br_sw = parse_module(br_sw_src)?;
    m_br_sw.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_br_sw, PassId::Mem2Reg)?;

    // 8. `callee_slots_all_eliminable_after_inline`:
    //    - target-neutral callee with SROA struct of 100 bytes (`<= 256` in `inlinable_entry`,
    //      but fails `slot_alloc_is_proven_safe` since `data_limit = 111`!)
    //    - callee with SROA struct whose field is unpromotable (`!used_fields.iter().all(...)`)
    let mut big_fields = String::new();
    for i in 0..100 {
        if i > 0 {
            big_fields.push_str(", ");
        }
        big_fields.push_str("i8");
    }
    let callee_elim_src = format!(
        "type %s100 = struct {{ {big_fields} }}\n\
         type %p2 = struct {{ i32, i32 }}\n\
         func @s100_callee() -> i8 {{\n\
           slot %s0: %s100\n\
         bb0:\n\
           %k = const i8 1\n\
           %p = stack_addr %s0\n\
           %f0 = field_addr %p, %s100, 0\n\
           store i8 %k, %f0\n\
           %v = load i8, %f0\n\
           ret %v\n\
         }}\n\
         func @unprom_sroa_callee() -> i32 {{\n\
           slot %s0: %p2\n\
         bb0:\n\
           %p = stack_addr %s0\n\
           %f0 = field_addr %p, %p2, 0\n\
           %v = load i32, %f0\n\
           ret %v\n\
         }}\n\
         func @use_both(%c: i1) -> i32 {{\n\
         bb0(%c: i1):\n\
           br %c, bb1, bb2\n\
         bb1:\n\
           %a = call @s100_callee()\n\
           %b = call @unprom_sroa_callee()\n\
           ret %b\n\
         bb2:\n\
           %z = const i32 0\n\
           ret %z\n\
         }}\n"
    );
    let mut m_ce = parse_module(&callee_elim_src)?;
    let _ = run_pass(&mut m_ce, PassId::Inline)?;

    // 9. `DSE` & `type_has_no_padding` & `store_is_proven_trap_free`:
    //    - global decl (`init: None`) and mismatched type store to global (`g.ty != val_ty`)
    //    - padded struct `{ i8, i32 }`: store `undef` then non-undef (kept!) vs store `undef` then `undef` (eliminated!)
    //    - nested padded struct `{ { i8, i32 }, i32 }` under lp64 (`!memo[field.ty]`)
    //    - empty struct `{}`
    //    - target-neutral vectors: `vec<2 x i32>`, `vec<3 x i32>`, `vec<2 x f32>`, `vec<2 x ptr>`, `vec<2 x i24>`
    //    - unverified module with: non-pow2 slot align (3), block with `terminator: None`,
    //      cyclic type, overflowing struct in `type_has_no_padding`, `Void` store, and `vec<2 x void>`.
    let dse_src = "\
        type %pad = struct { i8, i32 }\n\
        type %nest_pad = struct { %pad, i32 }\n\
        type %empty = struct {}\n\
        global @g_decl: i32\n\
        global @g_def: i32 = i32 0\n\
        func @dse_cases(%p: ptr, %v_pad: %pad, %v_np: %nest_pad, %v_emp: %empty) -> void {\n\
          slot %sp: %pad\n\
        bb0(%p: ptr, %v_pad: %pad, %v_np: %nest_pad, %v_emp: %empty):\n\
          %gd = global_addr @g_decl\n\
          %gdef = global_addr @g_def\n\
          %k32 = const i32 1\n\
          %k16 = const i16 1\n\
          store i32 %k32, %gd\n\
          store i16 %k16, %gdef\n\
          %u_pad = const undef %pad\n\
          %psp = stack_addr %sp\n\
          store %pad %u_pad, %psp\n\
          store %pad %v_pad, %psp\n\
          store %pad %u_pad, %psp\n\
          store %pad %u_pad, %psp\n\
          store %nest_pad %v_np, %p\n\
          store %empty %v_emp, %p\n\
          ret\n\
        }\n";
    let mut m_dse = parse_module(dse_src)?;
    m_dse.set_data_layout(Some(DataLayout::lp64()));
    let _ = run_pass(&mut m_dse, PassId::Dse)?;

    // Target-neutral vector stores in `type_has_no_padding` (`data_layout == None`).
    let dse_vec_src = "\
        func @dse_vecs(%p: ptr, %v2i: vec<2 x i32>, %v3i: vec<3 x i32>, %v2f: vec<2 x f32>, %v2p: vec<2 x ptr>, %v2i24: vec<2 x i24>) -> void {\n\
        bb0(%p: ptr, %v2i: vec<2 x i32>, %v3i: vec<3 x i32>, %v2f: vec<2 x f32>, %v2p: vec<2 x ptr>, %v2i24: vec<2 x i24>):\n\
          store vec<2 x i32> %v2i, %p\n\
          store vec<3 x i32> %v3i, %p\n\
          store vec<2 x f32> %v2f, %p\n\
          store vec<2 x ptr> %v2p, %p\n\
          store vec<2 x i24> %v2i24, %p\n\
          ret\n\
        }\n";
    let mut m_dse_vec = parse_module(dse_vec_src)?;
    let _ = run_pass(&mut m_dse_vec, PassId::Dse)?;

    // Unverified module exercising:
    // - cyclic struct type (`!visiting.insert(ty)`)
    // - overflowing struct fields (`checked_size_of_with_memo` None and `cursor.checked_add` None)
    // - `Void` and `vec<2 x void>` in `type_has_no_padding`
    // - non-power-of-two slot align (`!eff_align.is_power_of_two()`)
    // - block with `terminator: None` in `CallGraph::compute`, `compute_may_be_undef`,
    //   `record_ignored_return_callees`, and `NumericLoadUseSummary`
    let mut m_unv = MirModule::with_data_layout(DataLayout::lp64());
    let void_ty = m_unv.ty_void()?;
    let i8_ty = m_unv.ty_int(IntBits::I8)?;
    let i32_ty = m_unv.ty_i32()?;
    let ptr_ty = m_unv.ty_ptr()?;
    // Self-cyclic struct: id 4 references itself (id 4)!
    let cyc_id = MirTypeId::from_raw(4);
    let cyc_ty = m_unv.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: cyc_id,
            bit_width: None,
        }],
        packed: false,
    })?;
    let huge_arr = m_unv.intern_type(MirType::Array {
        elem: i8_ty,
        len: u64::MAX,
    })?;
    let ovf_arr = m_unv.intern_type(MirType::Array {
        elem: huge_arr,
        len: 4,
    })?;
    let s_ovf_fsize = m_unv.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: ovf_arr,
            bit_width: None,
        }],
        packed: false,
    })?;
    let s_ovf_cursor = m_unv.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: huge_arr,
                bit_width: None,
            },
            StructField {
                name: None,
                ty: huge_arr,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    let vec_void = m_unv.intern_type(MirType::Vector {
        elem: void_ty,
        lanes: 2,
    })?;
    let unv_sig = m_unv.intern_type(MirType::Func {
        params: vec![ptr_ty, cyc_ty, s_ovf_fsize, s_ovf_cursor, void_ty, vec_void],
        ret: void_ty,
        variadic: false,
    })?;
    let unv_sym = m_unv.intern("unv_dse")?;
    let unv_fid = m_unv.add_func(MirFunction::new(
        unv_sym,
        unv_sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut ub = FuncBuilder::new(&mut m_unv, unv_fid)?;
    let _bad_slot = ub.add_slot(None, i32_ty, Some(3))?;
    let s_exp = ub.add_slot(None, i32_ty, None)?;
    let ups = ub.entry_params();
    let p_arg = *ups.first().ok_or("p")?;
    for &v_arg in ups.iter().skip(1) {
        ub.store(p_arg, v_arg, MemFlags::default())?;
    }
    let ps_exp = ub.stack_addr(s_exp)?;
    let _ = ub.load(ps_exp, i32_ty, MemFlags::default())?;
    // Leave entry block without a terminator (`terminator: None`)!
    let _ = run_pass(&mut m_unv, PassId::Dse)?;
    m_unv.set_data_layout(None);
    let _ = run_pass(&mut m_unv, PassId::Dse)?;
    let _ = run_pass(&mut m_unv, PassId::Mem2Reg)?;

    // Clean lp64 module with an unterminated block (`terminator: None`) and an exposed uninit load
    // so `mem2reg` enters BOTH `record_ignored_return_callees_in_func` and `NumericLoadUseSummary::compute`.
    let mut m_noterm = MirModule::with_data_layout(DataLayout::lp64());
    let i32_nt = m_noterm.ty_i32()?;
    let void_nt = m_noterm.ty_void()?;
    let nt_sig = m_noterm.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_nt,
        variadic: false,
    })?;
    let nt_sym = m_noterm.intern("nt_exposed")?;
    let nt_fid = m_noterm.add_func(MirFunction::new(
        nt_sym,
        nt_sig,
        Linkage::External,
        synthetic_span(),
    ))?;
    let mut ntb = FuncBuilder::new(&mut m_noterm, nt_fid)?;
    let nt_slot = ntb.add_slot(None, i32_nt, None)?;
    let nt_addr = ntb.stack_addr(nt_slot)?;
    let nt_undef = ntb.const_val(ConstValue::Undef(i32_nt))?;
    ntb.store(nt_addr, nt_undef, MemFlags::default())?;
    let nt_val = ntb.load(nt_addr, i32_nt, MemFlags::default())?;
    let _ = ntb.binary(BinOp::Add, nt_val, nt_val)?;
    // Leave entry block without terminator (`terminator: None`).
    let _ = run_pass(&mut m_noterm, PassId::Mem2Reg)?;
    Ok(())
}
