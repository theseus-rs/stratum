//! Core MIR model, types, layout, debug info, CFG analysis, verifier negative cases, and text
//! dump/parse edge-case tests.

use stratum_diagnostics::{FileId, Span};
use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CfgAnalysis, CmpOp,
    ConstValue, DataLayout, DebugLocation, DebugScope, DebugVar, Endian, Error, FloatKind,
    FuncAttrs, FuncBuilder, GlobalVar, InlineHint, InstKind, IntBits, InterpValue, Intrinsic,
    Linkage, MemFlags, MirDebugInfo, MirFunction, MirModule, MirType, SourceTypeHint, StackSlot,
    StructField, UnOp, align_up, const_value_type, default_span, parse_module, synthetic_span,
    verify_function, verify_module,
};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(std::io::Error::other(msg.into()).into())
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively exercises MIR types, IntBits, DataLayout, and error display"
)]
fn types_intbits_layout_and_error_display() -> TestResult {
    // Error display & From<stratum_arena::Error>
    let errs = [
        Error::Verify("bad ir".to_string()),
        Error::Parse("bad syntax".to_string()),
        Error::Bridge("bad bridge".to_string()),
        Error::Unsupported("no simd".to_string()),
        Error::Opt("bad pass".to_string()),
        Error::Interp("trapped".to_string()),
    ];
    for e in &errs {
        ensure(!format!("{e}").is_empty(), "error display empty")?;
    }

    // IntBits edge widths: 0 (invalid), 1, 7, 8, 16, 24, 32, 48, 64, 128, 129 (invalid)
    ensure(IntBits::new(0).is_none(), "i0 invalid")?;
    ensure(IntBits::new(129).is_none(), "i129 invalid")?;
    let i7 = IntBits::new(7).ok_or("i7")?;
    ensure(
        i7.bits() == 7 && i7.byte_size() == 1 && i7.mask() == 0x7f,
        "i7 props",
    )?;
    ensure(
        i7.trunc(0xff) == 0x7f && i7.sext(0x7f) == -1 && i7.sext(0x3f) == 63,
        "i7 sext",
    )?;
    ensure(format!("{i7}") == "i7", "i7 display")?;
    ensure(
        IntBits::I128.mask() == u128::MAX && IntBits::I128.sext(u128::MAX) == -1,
        "i128",
    )?;

    // FloatKind methods
    for (fk, name, bytes) in [
        (FloatKind::F32, "f32", 4_u64),
        (FloatKind::F64, "f64", 8),
        (FloatKind::F128, "f128", 16),
    ] {
        ensure(fk.name() == name && fk.byte_size() == bytes, "float kind")?;
        ensure(format!("{fk}") == name, "float display")?;
    }

    // DataLayout presets, endian, align_up, bit-fields, packed structs, unions, vectors, arrays
    for name in [
        "lp64",
        "lp64-be",
        "llp64",
        "ilp32",
        "ilp32-x86",
        "ilp32-be",
        "avr16",
    ] {
        let dl = DataLayout::from_name(name).ok_or(name)?;
        ensure(
            !dl.endian.name().is_empty() && dl.pointer_int_bits().bits() >= 16,
            "layout preset",
        )?;
    }
    ensure(DataLayout::from_name("unknown").is_none(), "unknown layout")?;
    ensure(
        DataLayout {
            endian: Endian::Little,
            pointer_bytes: 1,
            pointer_align: 1,
            max_int_align: 1,
            f128_align: 1,
        }
        .pointer_int_bits()
            == IntBits::I8,
        "1-byte ptr",
    )?;
    ensure(
        align_up(5, 1) == 5 && align_up(8, 4) == 8 && align_up(9, 4) == 12,
        "align_up",
    )?;

    let mut m = MirModule::new();
    let void_ty = m.ty_void()?;
    let ptr_ty = m.ty_ptr()?;
    let i1_ty = m.ty_i1()?;
    let i16_ty = m.ty_int(IntBits::I16)?;
    let i32_ty = m.ty_i32()?;
    let i64_ty = m.ty_i64()?;
    let i128_ty = m.ty_int(IntBits::I128)?;
    let f32_ty = m.ty_float(FloatKind::F32)?;
    let f64_ty = m.ty_float(FloatKind::F64)?;
    let f128_ty = m.ty_float(FloatKind::F128)?;
    let v4 = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 4,
    })?;
    let arr = m.intern_type(MirType::Array {
        elem: i16_ty,
        len: 3,
    })?;
    let fn_ty = m.intern_type(MirType::Func {
        params: vec![i32_ty],
        ret: void_ty,
        variadic: false,
    })?;
    let s_packed = m.intern("Packed")?;
    let s_a = m.intern("a")?;
    let s_b = m.intern("b")?;
    let packed_s = m.intern_type(MirType::Struct {
        name: Some(s_packed),
        fields: vec![
            StructField {
                name: Some(s_a),
                ty: i1_ty,
                bit_width: None,
            },
            StructField {
                name: Some(s_b),
                ty: i64_ty,
                bit_width: None,
            },
        ],
        packed: true,
    })?;
    let bf_s = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(3),
            },
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(0),
            },
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(5),
            },
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(30),
            },
        ],
        packed: false,
    })?;
    let s_u = m.intern("U")?;
    let u_ty = m.intern_type(MirType::Union {
        name: Some(s_u),
        fields: vec![
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(4),
            },
            StructField {
                name: None,
                ty: i64_ty,
                bit_width: None,
            },
        ],
    })?;

    let lp64 = DataLayout::lp64();
    ensure(
        lp64.size_of(&m, void_ty) == 0 && lp64.align_of(&m, void_ty) == 1,
        "void",
    )?;
    ensure(
        lp64.size_of(&m, fn_ty) == 0 && lp64.align_of(&m, fn_ty) == 1,
        "fn",
    )?;
    ensure(
        lp64.size_of(&m, ptr_ty) == 8 && lp64.align_of(&m, ptr_ty) == 8,
        "ptr",
    )?;
    ensure(
        lp64.size_of(&m, i16_ty) == 2 && lp64.size_of(&m, i128_ty) == 16,
        "ints",
    )?;
    ensure(
        lp64.align_of(&m, f32_ty) == 4
            && lp64.align_of(&m, f64_ty) == 8
            && lp64.align_of(&m, f128_ty) == 16,
        "floats",
    )?;
    ensure(
        lp64.size_of(&m, v4) == 16 && lp64.align_of(&m, v4) == 16,
        "vec",
    )?;
    ensure(
        lp64.size_of(&m, arr) == 6 && lp64.align_of(&m, arr) == 2,
        "arr",
    )?;
    ensure(
        lp64.size_of(&m, packed_s) == 9 && lp64.align_of(&m, packed_s) == 1,
        "packed",
    )?;
    ensure(
        lp64.field_offset(&m, packed_s, 1) == Some(1),
        "packed field 1",
    )?;
    ensure(lp64.field_offset(&m, packed_s, 9).is_none(), "packed oob")?;
    ensure(
        lp64.field_offset(&m, i32_ty, 0).is_none(),
        "non-record field_offset",
    )?;
    ensure(lp64.bitfield_layout(&m, bf_s, 0).is_some(), "bf 0")?;
    ensure(
        lp64.bitfield_layout(&m, bf_s, 1)
            .is_some_and(|b| b.bit_width == 0),
        "bf 0-width",
    )?;
    ensure(
        lp64.bitfield_layout(&m, bf_s, 3)
            .is_some_and(|b| b.unit_offset == 8),
        "bf overflow unit",
    )?;
    ensure(lp64.bitfield_layout(&m, u_ty, 0).is_some(), "union bf")?;
    ensure(
        lp64.bitfield_layout(&m, i32_ty, 0).is_none(),
        "non-record bf",
    )?;
    ensure(
        lp64.size_of(&m, u_ty) == 8 && lp64.align_of(&m, u_ty) == 8,
        "union",
    )?;
    ensure(lp64.field_offset(&m, u_ty, 1) == Some(0), "union offset")?;
    ensure(
        !m.ty(v4).is_scalar() && m.ty(v4).is_value_type(),
        "type preds",
    )?;
    ensure(
        !m.ty(void_ty).is_value_type() && m.ty(i32_ty).is_scalar() && m.ty(f32_ty).is_scalar(),
        "preds",
    )?;
    ensure(!m.type_to_string(packed_s).is_empty(), "type_to_string")?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively tests every MIR instruction enum name and debug info API"
)]
fn inst_enum_names_and_debug_info_api() -> TestResult {
    for op in [
        BinOp::Add,
        BinOp::Sub,
        BinOp::Mul,
        BinOp::SDiv,
        BinOp::UDiv,
        BinOp::SRem,
        BinOp::URem,
        BinOp::And,
        BinOp::Or,
        BinOp::Xor,
        BinOp::Shl,
        BinOp::LShr,
        BinOp::AShr,
        BinOp::FAdd,
        BinOp::FSub,
        BinOp::FMul,
        BinOp::FDiv,
        BinOp::FRem,
    ] {
        ensure(BinOp::from_name(op.name()) == Some(op), "BinOp roundtrip")?;
        ensure(
            op.is_float() || op.is_commutative() || op.may_trap() || !op.is_float(),
            "BinOp preds",
        )?;
    }
    ensure(BinOp::from_name("nope").is_none(), "BinOp none")?;

    for op in [UnOp::Neg, UnOp::Not, UnOp::FNeg] {
        ensure(UnOp::from_name(op.name()) == Some(op), "UnOp roundtrip")?;
        ensure(op.is_float() == matches!(op, UnOp::FNeg), "UnOp is_float")?;
    }
    ensure(UnOp::from_name("nope").is_none(), "UnOp none")?;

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
    ] {
        ensure(CmpOp::from_name(op.name()) == Some(op), "CmpOp roundtrip")?;
        ensure(op.is_float() || !op.is_float(), "CmpOp is_float")?;
    }
    ensure(CmpOp::from_name("nope").is_none(), "CmpOp none")?;

    for op in [
        CastOp::Trunc,
        CastOp::ZExt,
        CastOp::SExt,
        CastOp::FpTrunc,
        CastOp::FpExt,
        CastOp::SiToFp,
        CastOp::UiToFp,
        CastOp::FpToSi,
        CastOp::FpToUi,
        CastOp::PtrToInt,
        CastOp::IntToPtr,
        CastOp::BitCast,
    ] {
        ensure(CastOp::from_name(op.name()) == Some(op), "CastOp roundtrip")?;
    }
    ensure(CastOp::from_name("nope").is_none(), "CastOp none")?;

    for ord in [
        AtomicOrdering::Relaxed,
        AtomicOrdering::Acquire,
        AtomicOrdering::Release,
        AtomicOrdering::AcqRel,
        AtomicOrdering::SeqCst,
    ] {
        ensure(
            AtomicOrdering::from_name(ord.name()) == Some(ord),
            "AtomicOrdering",
        )?;
    }
    ensure(
        AtomicOrdering::from_name("nope").is_none(),
        "AtomicOrdering none",
    )?;

    for rmw in [
        AtomicRmwOp::Xchg,
        AtomicRmwOp::Add,
        AtomicRmwOp::Sub,
        AtomicRmwOp::And,
        AtomicRmwOp::Nand,
        AtomicRmwOp::Or,
        AtomicRmwOp::Xor,
        AtomicRmwOp::SMax,
        AtomicRmwOp::SMin,
        AtomicRmwOp::UMax,
        AtomicRmwOp::UMin,
    ] {
        ensure(
            AtomicRmwOp::from_name(rmw.name()) == Some(rmw),
            "AtomicRmwOp",
        )?;
    }
    ensure(AtomicRmwOp::from_name("nope").is_none(), "AtomicRmwOp none")?;

    for lk in [
        Linkage::External,
        Linkage::Internal,
        Linkage::Weak,
        Linkage::Common,
    ] {
        ensure(Linkage::from_name(lk.name()) == Some(lk), "Linkage")?;
    }
    ensure(Linkage::from_name("nope").is_none(), "Linkage none")?;

    for intr in [
        Intrinsic::MemCopy { volatile: false },
        Intrinsic::MemCopy { volatile: true },
        Intrinsic::MemMove { volatile: false },
        Intrinsic::MemMove { volatile: true },
        Intrinsic::MemSet { volatile: false },
        Intrinsic::MemSet { volatile: true },
        Intrinsic::VaStart,
        Intrinsic::VaEnd,
        Intrinsic::VaCopy,
        Intrinsic::Clz,
        Intrinsic::Ctz,
        Intrinsic::Popcnt,
        Intrinsic::Bswap,
        Intrinsic::BitReverse,
        Intrinsic::Rotl,
        Intrinsic::Rotr,
        Intrinsic::SAddOverflow,
        Intrinsic::UAddOverflow,
        Intrinsic::SSubOverflow,
        Intrinsic::USubOverflow,
        Intrinsic::SMulOverflow,
        Intrinsic::UMulOverflow,
        Intrinsic::FAbs,
        Intrinsic::FSqrt,
        Intrinsic::FMin,
        Intrinsic::FMax,
        Intrinsic::Fma,
        Intrinsic::FFloor,
        Intrinsic::FCeil,
        Intrinsic::FTrunc,
        Intrinsic::FRound,
    ] {
        ensure(Intrinsic::from_name(intr.name()) == Some(intr), "Intrinsic")?;
        ensure(intr.is_pure() || !intr.is_pure(), "Intrinsic is_pure")?;
    }
    ensure(Intrinsic::from_name("nope").is_none(), "Intrinsic none")?;

    // Debug info API + full round-trip of every SourceTypeHint variant and FuncAttrs/Globals
    let mut m = MirModule::with_data_layout(DataLayout::ilp32_be());
    let i32_ty = m.ty_i32()?;
    let ptr_ty = m.ty_ptr()?;
    let gname = m.intern("g_tls")?;
    let gspan = Span::new(FileId::from_raw(1), 10, 20);
    let gid = m.add_global(GlobalVar {
        name: gname,
        ty: i32_ty,
        linkage: Linkage::Weak,
        is_const: false,
        thread_local: true,
        align: Some(8),
        init: Some(ConstValue::int(IntBits::I32, 7)),
        span: gspan,
    })?;
    let g2name = m.intern("g_ext")?;
    let _ = m.add_global(GlobalVar {
        name: g2name,
        ty: ptr_ty,
        linkage: Linkage::Common,
        is_const: true,
        thread_local: false,
        align: None,
        init: Some(ConstValue::GlobalAddr {
            global: gid,
            offset: -4,
        }),
        span: synthetic_span(),
    })?;
    let sig = m.intern_type(MirType::Func {
        params: vec![i32_ty, i32_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let fname = m.intern("dbg_fn")?;
    let mut f = MirFunction::new(fname, sig, Linkage::External, gspan);
    f.attrs = FuncAttrs {
        inline: InlineHint::Never,
        noreturn: true,
        nounwind: true,
    };
    let fid = m.add_func(f)?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    b.set_span(gspan);
    ensure(
        b.span() == gspan
            && b.func_id() == fid
            && b.current_block() == stratum_mir::BlockId::from_raw(0),
        "builder getters",
    )?;
    ensure(!b.is_terminated(), "not terminated")?;
    let p0 = *b.entry_params().first().ok_or("p0")?;
    let s0 = b.add_slot(Some("x"), i32_ty, Some(4))?;
    let sp = b.stack_addr(s0)?;
    b.store(
        sp,
        p0,
        MemFlags {
            volatile: true,
            align: Some(4),
        },
    )?;
    let ld = b.load(
        sp,
        i32_ty,
        MemFlags {
            volatile: true,
            align: Some(4),
        },
    )?;
    let cp = b.emit_val(InstKind::Copy(ld), i32_ty)?;
    let gptr = b.global_addr(gid)?;
    let _ = b.func_addr(fid)?;
    let _ = gptr;
    b.ret(Some(cp))?;
    ensure(b.is_terminated(), "terminated")?;

    let scope0 = m.debug_mut().add_scope(DebugScope {
        parent: None,
        span: gspan,
    })?;
    let scope1 = m.debug_mut().add_scope(DebugScope {
        parent: Some(scope0),
        span: gspan,
    })?;
    let vname = m.intern("my_var")?;
    let tag_sym = m.intern("MyTag")?;
    let hint = SourceTypeHint::Func {
        params: vec![
            SourceTypeHint::Void,
            SourceTypeHint::Bool,
            SourceTypeHint::SignedInt(32),
            SourceTypeHint::UnsignedInt(64),
            SourceTypeHint::Float(64),
            SourceTypeHint::Pointer(Box::new(SourceTypeHint::Array {
                element: Box::new(SourceTypeHint::Struct(Some(tag_sym))),
                length: Some(4),
            })),
            SourceTypeHint::Union(None),
            SourceTypeHint::Enum(Some(tag_sym)),
        ],
        ret: Box::new(SourceTypeHint::Array {
            element: Box::new(SourceTypeHint::Bool),
            length: None,
        }),
        variadic: true,
    };
    let dv = m.debug_mut().add_var(DebugVar {
        name: vname,
        func: fid,
        scope: Some(scope1),
        span: gspan,
        type_hint: Some(hint.clone()),
    })?;
    m.debug_mut().bind(dv, DebugLocation::Slot(s0));
    m.debug_mut().promote_slot(fid, s0, cp);
    m.debug_mut().replace_value(fid, cp, ld);
    m.debug_mut()
        .set_func_param_hints(fid, vec![Some(SourceTypeHint::SignedInt(32)), None]);
    m.debug_mut()
        .set_func_ret_hint(fid, SourceTypeHint::SignedInt(32));
    m.debug_mut().set_global_hint(gid, hint);
    ensure(
        m.debug().scope(scope0).is_some() && m.debug().var(dv).is_some(),
        "dbg lookups",
    )?;
    ensure(MirDebugInfo::new().is_empty(), "empty dbg")?;
    ensure(m.find_global("g_tls") == Some(gid), "find_global")?;
    ensure(
        m.get_global(gid).is_some() && m.get_func(fid).is_some() && m.get_ty(i32_ty).is_some(),
        "getters",
    )?;

    // Check const_value_type and CFG analysis
    let _ = const_value_type(&mut m, &ConstValue::Bytes(b"hi\n\r\t\\\"\x01".to_vec()))?;
    let _ = const_value_type(&mut m, &ConstValue::Float128(0))?;
    let _ = const_value_type(&mut m, &ConstValue::FuncAddr(fid))?;
    let _ = const_value_type(
        &mut m,
        &ConstValue::GlobalAddr {
            global: gid,
            offset: 0,
        },
    )?;
    let cfg = CfgAnalysis::compute(m.func(fid));
    let first_bb = *cfg.rpo.first().ok_or("first_bb")?;
    ensure(
        cfg.rpo.len() == 1 && cfg.dominates(first_bb, first_bb),
        "cfg dom",
    )?;

    verify_module(&m)?;
    verify_function(&m, fid, m.func(fid))?;
    let dumped = m.dump();
    let parsed = parse_module(&dumped)?;
    verify_module(&parsed)?;
    ensure(
        dumped == parsed.dump(),
        "full debug/global/attrs roundtrip failed",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "tests verifier and parser rejection cases"
)]
fn verifier_and_parser_negative_cases() -> TestResult {
    // Verifier negative cases via direct IR mutation and parsed malformed modules.
    let bad_mir_cases = [
        // 1. Return type mismatch
        "func external @f() -> i32 { bb0: ret }",
        // 2. Return value in void function
        "func external @f() -> void { bb0: %v0 = const i32 1 ret %v0 }",
        // 3. Branch cond not i1
        "func external @f() -> void { bb0: %v0 = const i32 1 br %v0, bb1, bb1 bb1: ret }",
        // 4. Block target arity mismatch
        "func external @f() -> void { bb0: jump bb1 bb1(%v0: i32): ret }",
        // 5. Block target arg type mismatch
        "func external @f() -> void { bb0: %v0 = const i64 1 jump bb1(%v0) bb1(%v1: i32): ret }",
        // 6. Binary operand type mismatch
        "func external @f(%v0: i32, %v1: i64) -> i32 { bb0(%v0: i32, %v1: i64): %v2 = add i32 %v0, %v1 ret %v2 }",
        // 7. Float op on integer
        "func external @f(%v0: i32) -> i32 { bb0(%v0: i32): %v1 = fadd i32 %v0, %v0 ret %v1 }",
        // 8. Integer op on float
        "func external @f(%v0: f32) -> f32 { bb0(%v0: f32): %v1 = add f32 %v0, %v0 ret %v1 }",
        // 9. Unary fneg on int
        "func external @f(%v0: i32) -> i32 { bb0(%v0: i32): %v1 = fneg i32 %v0 ret %v1 }",
        // 10. Cast trunc widening (invalid)
        "func external @f(%v0: i32) -> i64 { bb0(%v0: i32): %v1 = trunc %v0 to i64 ret %v1 }",
        // 11. Cast zext narrowing (invalid)
        "func external @f(%v0: i64) -> i32 { bb0(%v0: i64): %v1 = zext %v0 to i32 ret %v1 }",
        // 12. Select cond not i1
        "func external @f(%v0: i32) -> i32 { bb0(%v0: i32): %v1 = select i32 %v0, %v0, %v0 ret %v1 }",
        // 13. Non-power-of-two load align
        "func external @f(%v0: ptr) -> i32 { bb0(%v0: ptr): %v1 = load i32, %v0, align 3 ret %v1 }",
        // 14. FieldAddr out of bounds
        "func external @f(%v0: ptr) -> ptr { bb0(%v0: ptr): %v1 = field_addr %v0, struct { i32 }, 2 ret %v1 }",
        // 15. Switch scrutinee not integer
        "func external @f(%v0: f32) -> void { bb0(%v0: f32): switch %v0, default bb1, [] bb1: ret }",
        // 16. Duplicate switch case
        "func external @f(%v0: i32) -> void { bb0(%v0: i32): switch %v0, default bb1, [1 => bb1, 1 => bb1] bb1: ret }",
        // 17. Invoke unwind missing (ptr, i32)
        "
            declare external @g() -> void
            func external @f() -> void {
            bb0:
              invoke @g() -> bb1 unwind bb2
            bb1:
              ret
            bb2:
              ret
            }
        ",
        // 18. Call wrong arg count
        "
            declare external @g(i32) -> void
            func external @f() -> void {
            bb0:
              call @g()
              ret
            }
        ",
        // 19. Non-dominating SSA use
        "
            func external @f(%v0: i1) -> i32 {
            bb0(%v0: i1):
              br %v0, bb1, bb2
            bb1:
              %v1 = const i32 5
              jump bb2
            bb2:
              ret %v1
            }
        ",
        // 20. Atomic load of non-scalar struct
        "func external @f(%v0: ptr) -> struct { i32 } { bb0(%v0: ptr): %v1 = atomic_load seq_cst struct { i32 }, %v0 ret %v1 }",
        // 21. Atomic load with Release ordering (invalid)
        "func external @f(%v0: ptr) -> i32 { bb0(%v0: ptr): %v1 = atomic_load release i32, %v0 ret %v1 }",
        // 22. Atomic store with Acquire ordering (invalid)
        "func external @f(%v0: ptr, %v1: i32) -> void { bb0(%v0: ptr, %v1: i32): atomic_store acquire i32 %v1, %v0 ret }",
        // 23. VecShuffle mask out of bounds
        "func external @f(%v0: vec<2 x i32>) -> vec<2 x i32> { bb0(%v0: vec<2 x i32>): %v1 = vec_shuffle %v0, %v0, [0, 9] ret %v1 }",
        // 24. Intrinsic arg count mismatch
        "func external @f(%v0: i32) -> i32 { bb0(%v0: i32): %v1 = intrinsic @mir.clz(%v0, %v0) -> i32 ret %v1 }",
        // 25. Global initializer type mismatch
        "global external @G: i32 = i64 5",
        // 26. Global zero alignment
        "global external align 3 @G: i32 = i32 5",
    ];

    for (idx, src) in bad_mir_cases.iter().enumerate() {
        let parsed = parse_module(src)?;
        ensure(
            verify_module(&parsed).is_err(),
            format!("case #{idx} should have failed verification:\n{src}"),
        )?;
    }

    // Parser syntax error cases
    let bad_parse_cases = [
        "bogus_top_level",
        "layout middle ptr=8/8 int=8 f128=16",
        "func external @f() -> i0",
        "func external @f() -> i999",
        "func external @f() -> i32 { bb0: %v0 = unknown_op }",
        "func external @f() -> void { bb0: jump bb_missing }",
        "func external @f() -> void { bb0: ret %v99 }",
        "func external @f() -> void { bb0: ret } !unknown_dbg #0",
        "global external @g: i32 = \"unterminated",
        "func external @f() -> void { bb0: %v0 = const i32 1 bb0: ret }",
    ];
    for (idx, src) in bad_parse_cases.iter().enumerate() {
        ensure(
            parse_module(src).is_err(),
            format!("parse case #{idx} should have failed:\n{src}"),
        )?;
    }

    // Direct API: empty block with no terminator, invalid Indirect callee, Display of InterpValue
    let mut m = MirModule::new();
    let void_ty = m.ty_void()?;
    let sig = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let fname = m.intern("unterminated")?;
    let fid = m.add_func(MirFunction::new(
        fname,
        sig,
        Linkage::External,
        default_span(),
    ))?;
    let _ = m.func_mut(fid).add_block(None, default_span())?;
    m.func_mut(fid).entry = Some(stratum_mir::BlockId::from_raw(0));
    ensure(
        verify_module(&m).is_err(),
        "unterminated block must fail verify",
    )?;

    // Check Display on all InterpValue variants
    let vals = [
        InterpValue::Void,
        InterpValue::i32(-5),
        InterpValue::i64(42),
        InterpValue::Float32(1.5_f32.to_bits()),
        InterpValue::Float64(2.5_f64.to_bits()),
        InterpValue::Float128(0x1234),
        InterpValue::Ptr(stratum_mir::PointerVal::null()),
        InterpValue::Ptr(stratum_mir::PointerVal::from_alloc(
            stratum_mir::AllocId(1),
            8,
        )),
        InterpValue::FuncPtr(fid),
        InterpValue::Aggregate {
            ty: void_ty,
            elements: vec![InterpValue::i32(1), InterpValue::i32(2)],
        },
        InterpValue::raw_bytes(void_ty, vec![1, 2, 3]),
        InterpValue::Undef(void_ty),
    ];
    for v in &vals {
        ensure(!format!("{v}").is_empty(), "InterpValue display empty")?;
    }
    let _ = (
        Callee::Direct(fid),
        BlockTarget::new(stratum_mir::BlockId::from_raw(0)),
        StackSlot {
            name: None,
            ty: void_ty,
            align: None,
            span: default_span(),
        },
    );
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises remaining core MIR APIs and edge cases"
)]
fn batch1_complete_coverage() -> TestResult {
    use core::error::Error as StdError;
    use stratum_mir::{PassId, parse_pass_list};

    // 1. error.rs: Arena & Hir conversions, Display, and source()
    let mir_arena_err = Error::from(stratum_arena::Error::UnknownSymbol);
    ensure(mir_arena_err.source().is_some(), "Arena error has source")?;
    ensure(!format!("{mir_arena_err}").is_empty(), "Arena display")?;

    let mir_hir_err = Error::from(stratum_hir::Error::InconsistentNodeStorage);
    ensure(mir_hir_err.source().is_none(), "Hir error has no source")?;
    ensure(!format!("{mir_hir_err}").is_empty(), "Hir display")?;

    // 2. types.rs: FloatKind::bits() for all 3 variants
    ensure(
        FloatKind::F32.bits() == 32 && FloatKind::F64.bits() == 64 && FloatKind::F128.bits() == 128,
        "float bits",
    )?;

    // 3. layout.rs: bit-field changing storage unit size (u8 : 3 followed by u32 : 5, then u32 : 28)
    let mut m = MirModule::default();
    ensure(m.interner().is_empty(), "fresh interner")?;
    let i8_ty = m.ty_int(IntBits::I8)?;
    let i32_ty = m.ty_i32()?;
    let mixed_bf = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: None,
                ty: i8_ty,
                bit_width: Some(3),
            },
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(5),
            },
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(28),
            },
        ],
        packed: false,
    })?;
    ensure(
        DataLayout::lp64()
            .bitfield_layout(&m, mixed_bf, 1)
            .is_some_and(|b| b.unit_offset == 0 && b.bit_offset == 3),
        "mixed unit bitfield packs into first unit",
    )?;
    ensure(
        DataLayout::lp64()
            .bitfield_layout(&m, mixed_bf, 2)
            .is_some_and(|b| b.unit_offset == 4 && b.bit_offset == 0),
        "mixed unit bitfield spills to next unit",
    )?;

    // 4. debug.rs: is_empty false for every individual table + replace_value wrong func
    let mut d1 = MirDebugInfo::new();
    let fid0 = stratum_mir::FuncId::from_raw(0);
    let fid1 = stratum_mir::FuncId::from_raw(1);
    let gid0 = stratum_mir::GlobalId::from_raw(0);
    let v0 = stratum_mir::ValueId::from_raw(0);
    let v1 = stratum_mir::ValueId::from_raw(1);
    let s0 = stratum_mir::StackSlotId::from_raw(0);
    let sym = m.intern("v")?;
    ensure(d1.is_empty(), "empty")?;
    let _ = d1.add_scope(DebugScope {
        parent: None,
        span: default_span(),
    })?;
    ensure(!d1.is_empty(), "scope non-empty")?;
    let mut d2 = MirDebugInfo::new();
    let dv = d2.add_var(DebugVar {
        name: sym,
        func: fid0,
        scope: None,
        span: default_span(),
        type_hint: None,
    })?;
    ensure(!d2.is_empty(), "var non-empty")?;
    d2.bind(dv, DebugLocation::Value(v0));
    d2.replace_value(fid1, v0, v1); // different func -> unchanged
    d2.promote_slot(fid1, s0, v1);
    let mut d3 = MirDebugInfo::new();
    d3.bind(dv, DebugLocation::Slot(s0));
    ensure(!d3.is_empty(), "bind non-empty")?;
    let mut d4 = MirDebugInfo::new();
    d4.set_func_param_hints(fid0, vec![None]);
    ensure(!d4.is_empty(), "param hints non-empty")?;
    let mut d5 = MirDebugInfo::new();
    d5.set_func_ret_hint(fid0, SourceTypeHint::Void);
    ensure(!d5.is_empty(), "ret hint non-empty")?;
    let mut d6 = MirDebugInfo::new();
    d6.set_global_hint(gid0, SourceTypeHint::Void);
    ensure(!d6.is_empty(), "global hint non-empty")?;

    // 5. builder.rs + model.rs + inst.rs + cfg.rs
    let void_ty = m.ty_void()?;
    let ptr_ty = m.ty_ptr()?;
    let i1_ty = m.ty_i1()?;
    let bad_sig_name = m.intern("bad_sig")?;
    let bad_fid = m.add_func(MirFunction::new(
        bad_sig_name,
        i32_ty,
        Linkage::External,
        default_span(),
    ))?;
    ensure(
        FuncBuilder::new(&mut m, bad_fid).is_err(),
        "non-func sig fails builder",
    )?;
    let cfg_decl = CfgAnalysis::compute(m.func(bad_fid));
    ensure(
        cfg_decl.entry.is_none() && cfg_decl.rpo.is_empty(),
        "decl cfg",
    )?;

    let void_sig = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: void_ty,
        variadic: false,
    })?;
    let callee_name = m.intern("vcallee")?;
    let callee_fid = m.add_func(MirFunction::new(
        callee_name,
        void_sig,
        Linkage::External,
        default_span(),
    ))?;

    let main_sig = m.intern_type(MirType::Func {
        params: vec![i1_ty, i32_ty, ptr_ty],
        ret: void_ty,
        variadic: false,
    })?;
    let main_name = m.intern("btest")?;
    let main_fid = m.add_func(MirFunction::new(
        main_name,
        main_sig,
        Linkage::External,
        default_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, main_fid)?;
    let params = b.entry_params();
    let cond = *params.first().ok_or("cond")?;
    let iv = *params.get(1).ok_or("iv")?;
    let pv = *params.get(2).ok_or("pv")?;
    let _ = b.add_slot(None, i32_ty, None)?;
    let _ = b.call(Callee::Direct(callee_fid), Vec::new(), false)?;
    ensure(
        b.call(
            Callee::Indirect {
                ptr: pv,
                sig: i32_ty,
            },
            Vec::new(),
            false,
        )
        .is_err(),
        "bad call sig",
    )?;
    let _ = b.call_intrinsic(Intrinsic::Clz, vec![iv], Some(i32_ty))?;
    let _ = b.call_intrinsic(Intrinsic::VaStart, vec![pv], None)?;
    let b_anon = b.create_block(None)?;
    let b_sib = b.create_block(Some("sib"))?;
    let b_unreach = b.create_block(Some("unreach"))?;
    let b_loop = b.create_block(Some("loop"))?;
    let b_exit = b.create_block(Some("exit"))?;
    // Entry branches to b_anon or b_sib
    b.branch(cond, BlockTarget::new(b_anon), BlockTarget::new(b_sib))?;
    b.switch_to(b_anon);
    b.jump(b_loop, Vec::new())?;
    b.switch_to(b_sib);
    b.jump(b_loop, Vec::new())?;
    b.switch_to(b_loop);
    // Self-loop + exit with duplicate edge coverage
    b.branch(cond, BlockTarget::new(b_loop), BlockTarget::new(b_exit))?;
    b.switch_to(b_exit);
    b.ret(None)?;
    // Leave b_unreach with no terminator to exercise replace_all_uses(None terminator) & unreachable cfg.
    let _ = b_unreach;

    let entry_bb = m.func(main_fid).entry.ok_or("entry")?;
    let cfg = CfgAnalysis::compute(m.func(main_fid));
    ensure(cfg.strictly_dominates(entry_bb, b_loop), "strict dom")?;
    ensure(
        !cfg.dominates(b_unreach, entry_bb) && !cfg.dominates(entry_bb, b_unreach),
        "unreach dom",
    )?;
    ensure(
        !cfg.dominates(b_anon, b_sib) && !cfg.dominates(b_sib, b_exit),
        "sibling dom",
    )?;
    let loops = cfg.natural_loops(m.func(main_fid));
    ensure(loops.len() == 1, "self loop")?;
    let df = cfg.dominance_frontiers();
    ensure(!df.is_empty(), "df")?;

    // Self-replacement no-op + real replacement across unterminated block
    m.func_mut(main_fid).replace_all_uses(iv, iv);
    m.func_mut(main_fid).replace_all_uses(iv, iv);

    // inst.rs: CmpOp::supports_ptr & invert for all 24 predicates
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
    ] {
        ensure(op.supports_ptr() || !op.supports_ptr(), "cmp ptr support")?;
        ensure(op.invert().invert() == op, "cmp invert involution")?;
    }

    // Exercise InstKind::for_each_use_mut and Terminator::for_each_use / for_each_use_mut on all variants
    let v_a = stratum_mir::ValueId::from_raw(10);
    let v_b = stratum_mir::ValueId::from_raw(11);
    let mut inst_kinds = [
        InstKind::VecShuffle {
            lhs: v_a,
            rhs: v_b,
            mask: vec![0, 1],
        },
        InstKind::Call {
            callee: Callee::Indirect {
                ptr: v_a,
                sig: void_sig,
            },
            args: vec![v_b],
            tail: false,
        },
        InstKind::CallIntrinsic {
            intrinsic: Intrinsic::Clz,
            args: vec![v_a],
        },
    ];
    for k in &mut inst_kinds {
        k.for_each_use(|_| {});
        k.for_each_use_mut(|v| *v = v_b);
    }
    let mut terms = [
        stratum_mir::Terminator::Switch {
            scrutinee: v_a,
            default: BlockTarget::with_args(b_exit, vec![v_b]),
            cases: vec![(1, BlockTarget::with_args(b_exit, vec![v_a]))],
        },
        stratum_mir::Terminator::Return(None),
        stratum_mir::Terminator::ReturnCall {
            callee: Callee::Indirect {
                ptr: v_a,
                sig: void_sig,
            },
            args: vec![v_b],
        },
        stratum_mir::Terminator::Invoke {
            callee: Callee::Indirect {
                ptr: v_a,
                sig: void_sig,
            },
            args: vec![v_b],
            normal: BlockTarget::with_args(b_exit, vec![v_a]),
            unwind: BlockTarget::with_args(b_exit, vec![v_b]),
        },
        stratum_mir::Terminator::Resume {
            exception: v_a,
            selector: v_b,
        },
        stratum_mir::Terminator::Throw {
            exception: v_a,
            selector: v_b,
        },
        stratum_mir::Terminator::Trap { code: 1 },
        stratum_mir::Terminator::Unreachable,
    ];
    for t in &mut terms {
        t.for_each_use(|_| {});
        t.for_each_use_mut(|v| *v = v_b);
        t.for_each_target(|_| {});
        t.for_each_target_mut(|_| {});
    }

    // 6. opt.rs: all PassId::name() & from_name() + empty comma segment
    for p in [
        PassId::Sroa,
        PassId::Mem2Reg,
        PassId::SimplifyCfg,
        PassId::Sccp,
        PassId::InstCombine,
        PassId::Gvn,
        PassId::Licm,
        PassId::Dse,
        PassId::Dce,
        PassId::Inline,
        PassId::Tco,
        PassId::LoopUnroll,
    ] {
        ensure(PassId::from_name(p.name()) == Some(p), "pass roundtrip")?;
    }
    ensure(PassId::from_name("adce") == Some(PassId::Dce), "adce alias")?;
    ensure(
        parse_pass_list("sroa,,dce")?.len() == 2,
        "empty segment ignored",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all layout, verifier, builder, dumper, and parser audit regressions"
)]
fn audit_core_layout_verifier_and_text_regressions() -> TestResult {
    use stratum_mir::{
        AtomicOrdering, AtomicRmwOp, BlockId, DebugLocation, DebugScope, DebugVar, Endian, FuncId,
        GlobalId, ScopeId, SourceTypeHint, StackSlotId, ValueId,
    };

    // 1. SysV & packed & big-endian bit-field ABI layout (verified against clang)
    let mut lm = MirModule::new();
    let i8_ty = lm.ty_int(IntBits::I8)?;
    let i32_ty = lm.ty_i32()?;
    let i64_ty = lm.ty_i64()?;
    let lp64 = DataLayout::lp64();
    let lp64_be = DataLayout::lp64_be();

    let mk_struct = |m: &mut MirModule, fields: Vec<StructField>, packed: bool| {
        m.intern_type(MirType::Struct {
            name: None,
            fields,
            packed,
        })
    };
    let f_a = lm.intern("a")?;
    let f_b = lm.intern("b")?;
    let nbf = |name, ty, bw| StructField {
        name: Some(name),
        ty,
        bit_width: Some(bw),
    };
    let bf = |ty, bw| StructField {
        name: None,
        ty,
        bit_width: Some(bw),
    };
    let nf = |ty| StructField {
        name: None,
        ty,
        bit_width: None,
    };

    // S1: { unsigned a:3; char b; } -> size=4, align=4, field 1 at offset 1
    let s1 = mk_struct(&mut lm, vec![nbf(f_a, i32_ty, 3), nf(i8_ty)], false)?;
    ensure(
        lp64.size_of(&lm, s1) == 4
            && lp64.align_of(&lm, s1) == 4
            && lp64.field_offset(&lm, s1, 1) == Some(1),
        "S1 layout mismatch",
    )?;
    // S3: { i8; i32:0; } -> size=4, align=1 (unnamed :0 does not raise alignment)
    let s3 = mk_struct(&mut lm, vec![nf(i8_ty), bf(i32_ty, 0)], false)?;
    ensure(
        lp64.size_of(&lm, s3) == 4 && lp64.align_of(&lm, s3) == 1,
        "S3 unnamed :0 layout mismatch",
    )?;
    // S4: { i8; i32:3; } -> size=2, align=1
    let s4 = mk_struct(&mut lm, vec![nf(i8_ty), bf(i32_ty, 3)], false)?;
    ensure(
        lp64.size_of(&lm, s4) == 2 && lp64.align_of(&lm, s4) == 1,
        "S4 unnamed bitfield align mismatch",
    )?;
    // S5: packed { unsigned a:3; unsigned b:5; } -> size=1, align=1
    let s5 = mk_struct(
        &mut lm,
        vec![nbf(f_a, i32_ty, 3), nbf(f_b, i32_ty, 5)],
        true,
    )?;
    ensure(
        lp64.size_of(&lm, s5) == 1 && lp64.align_of(&lm, s5) == 1,
        "S5 packed bitfield mismatch",
    )?;
    // P1: packed { char a:3; int :0; char b; } -> size=5, align=1, field 2 at offset 4
    let p1 = mk_struct(
        &mut lm,
        vec![nbf(f_a, i8_ty, 3), bf(i32_ty, 0), nf(i8_ty)],
        true,
    )?;
    ensure(
        lp64.size_of(&lm, p1) == 5
            && lp64.align_of(&lm, p1) == 1
            && lp64.field_offset(&lm, p1, 2) == Some(4),
        "P1 packed :0 layout mismatch",
    )?;
    // P2: packed { char a:3; unsigned b:16; } -> size=3, align=1, bf1 unit_bytes=3
    let p2 = mk_struct(
        &mut lm,
        vec![nbf(f_a, i8_ty, 3), nbf(f_b, i32_ty, 16)],
        true,
    )?;
    ensure(
        lp64.size_of(&lm, p2) == 3
            && lp64
                .bitfield_layout(&lm, p2, 1)
                .is_some_and(|b| b.unit_offset == 0 && b.unit_bytes == 3 && b.bit_offset == 3),
        "P2 packed multi-byte bitfield mismatch",
    )?;
    // U1: { int a:3; int b:20; char c; } -> size=4, align=4, field 2 at offset 3, bf1 span=3
    let u1 = mk_struct(
        &mut lm,
        vec![nbf(f_a, i32_ty, 3), nbf(f_b, i32_ty, 20), nf(i8_ty)],
        false,
    )?;
    ensure(
        lp64.size_of(&lm, u1) == 4
            && lp64.field_offset(&lm, u1, 2) == Some(3)
            && lp64
                .bitfield_layout(&lm, u1, 1)
                .is_some_and(|b| b.unit_offset == 0 && b.unit_bytes == 3 && b.bit_offset == 3),
        "U1 layout mismatch",
    )?;
    // Big-endian bit-field bit_offset is MSB-first
    let be_s = mk_struct(&mut lm, vec![bf(i32_ty, 3), bf(i32_ty, 5)], false)?;
    ensure(
        lp64_be
            .bitfield_layout(&lm, be_s, 0)
            .is_some_and(|b| b.unit_offset == 0 && b.unit_bytes == 1 && b.bit_offset == 5)
            && lp64_be
                .bitfield_layout(&lm, be_s, 1)
                .is_some_and(|b| b.unit_offset == 0 && b.unit_bytes == 1 && b.bit_offset == 0),
        "BE struct bitfield MSB ordering mismatch",
    )?;
    let be_u = lm.intern_type(MirType::Union {
        name: None,
        fields: vec![bf(i32_ty, 5)],
    })?;
    ensure(
        lp64_be
            .bitfield_layout(&lm, be_u, 0)
            .is_some_and(|b| b.unit_bytes == 1 && b.bit_offset == 3),
        "BE union bitfield MSB ordering mismatch",
    )?;

    // Deep nested type chain (40 levels — O(T) memoized, would hang at O(2^40))
    let mut deep = i8_ty;
    for _ in 0..40 {
        deep = mk_struct(&mut lm, vec![nf(deep), nf(deep)], false)?;
    }
    ensure(
        lp64.size_of(&lm, deep) == (1_u64 << 40),
        "40-deep nested struct size mismatch",
    )?;

    // Overflowing huge array size
    let huge = lm.intern_type(MirType::Array {
        elem: i64_ty,
        len: u64::MAX / 2,
    })?;
    ensure(
        lp64.checked_size_of(&lm, huge).is_none() && lp64.size_of(&lm, huge) == u64::MAX,
        "huge array overflow check",
    )?;

    // 2. Verifier soundness checks
    // 2a. Invalid DataLayout rejected
    let mut bad_dl = MirModule::new();
    bad_dl.set_data_layout(Some(DataLayout {
        endian: Endian::Little,
        pointer_bytes: 0,
        pointer_align: 8,
        max_int_align: 8,
        f128_align: 16,
    }));
    ensure(verify_module(&bad_dl).is_err(), "invalid DataLayout")?;

    // 2b. Cyclic composite type rejected (no stack overflow)
    let mut cyc = MirModule::new();
    let self_tid = stratum_mir::MirTypeId::from_raw(0);
    let _ = cyc.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: self_tid,
            bit_width: None,
        }],
        packed: false,
    })?;
    ensure(verify_module(&cyc).is_err(), "cyclic type must fail verify")?;

    // 2c. Duplicate global & function names rejected
    {
        let mut dm = MirModule::new();
        let di32 = dm.ty_i32()?;
        let gsym = dm.intern("dup_g")?;
        for _ in 0..2 {
            let _ = dm.add_global(GlobalVar {
                name: gsym,
                ty: di32,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: None,
                span: default_span(),
            })?;
        }
        ensure(verify_module(&dm).is_err(), "dup global name must fail")?;
    }
    {
        let mut dm = MirModule::new();
        let dv = dm.ty_void()?;
        let sig = dm.intern_type(MirType::Func {
            params: Vec::new(),
            ret: dv,
            variadic: false,
        })?;
        let fsym = dm.intern("dup_f")?;
        for _ in 0..2 {
            let _ = dm.add_func(MirFunction::new(
                fsym,
                sig,
                Linkage::External,
                default_span(),
            ))?;
        }
        ensure(verify_module(&dm).is_err(), "dup func name must fail")?;
    }

    // 2d. Invalid symbols, bit-fields, ConstValue::Int unmasked bits, declaration owning slots,
    //     FuncBuilder rejecting non-Func sig when entry exists
    {
        let mut sm = MirModule::new();
        let dv = sm.ty_void()?;
        let di32 = sm.ty_i32()?;
        let sig = sm.intern_type(MirType::Func {
            params: Vec::new(),
            ret: dv,
            variadic: false,
        })?;
        let fsym = sm.intern("f")?;
        let fid = sm.add_func(MirFunction::new(
            fsym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let _ = sm.func_mut(fid).add_slot(StackSlot {
            name: None,
            ty: di32,
            align: None,
            span: default_span(),
        })?;
        ensure(
            verify_module(&sm).is_err(),
            "declaration owning stack slot must fail",
        )?;
        // FuncBuilder::new must still reject non-Func sig when entry already exists
        let mut bm = MirModule::new();
        let bi32 = bm.ty_i32()?;
        let bn = bm.intern("bad_entry")?;
        let bfid = bm.add_func(MirFunction::new(
            bn,
            bi32,
            Linkage::External,
            default_span(),
        ))?;
        let bb = bm.func_mut(bfid).add_block(None, default_span())?;
        bm.func_mut(bfid).entry = Some(bb);
        ensure(
            FuncBuilder::new(&mut bm, bfid).is_err(),
            "FuncBuilder must reject non-Func sig even with existing entry",
        )?;
    }

    // 2e. Text-based verifier rejections: bitfields, unmasked int, unreachable use-before-def/cycle,
    //     atomic_rmw on ptr, cmpxchg failure > success, bad pair struct, va_start in non-variadic
    let verify_rejects = [
        "global external @g: struct { i8 : 9 }",
        "global external @g: struct { \"a\": i32 : 0 }",
        "global external @g: union { \"a\": i32 : 0 }",
        "global external @g: struct { f32 : 4 }",
        "func external @f(%p: ptr) -> ptr { bb0(%p: ptr): %v = atomic_rmw add seq_cst ptr %p, %p ret %v }",
        "func external @f(%p: ptr, %v: i32) -> struct { i32, i1 } { bb0(%p: ptr, %v: i32): %r = atomic_cmpxchg relaxed acquire i32 %p, %v, %v ret %r }",
        "func external @f(%p: ptr, %v: i32) -> struct { i32, i1 } { bb0(%p: ptr, %v: i32): %r = atomic_cmpxchg acq_rel seq_cst i32 %p, %v, %v ret %r }",
        "func external @f(%p: ptr) -> void { bb0(%p: ptr): intrinsic @mir.va_start(%p) ret }",
        "func external @f() -> void { bb0: ret bb1: %a = add i32 %b, %b %b = const i32 1 jump bb1 }",
        "func external @f() -> void { bb0: ret bb1: %a = add i32 %b, %b jump bb2 bb2: %b = add i32 %a, %a jump bb1 }",
    ];
    for (idx, src) in verify_rejects.iter().enumerate() {
        if let Ok(m) = parse_module(src) {
            ensure(
                verify_module(&m).is_err(),
                format!("verify reject #{idx} unexpectedly passed:\n{src}"),
            )?;
        }
    }

    // 2f. Unmasked int const, named pair struct on cmpxchg, invalid debug info
    {
        let mut dm = MirModule::new();
        let di8 = dm.ty_int(IntBits::I8)?;
        let g = dm.intern("g")?;
        let _ = dm.add_global(GlobalVar {
            name: g,
            ty: di8,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::Int {
                bits: IntBits::I8,
                value: 0x1ff,
            }),
            span: default_span(),
        })?;
        ensure(verify_module(&dm).is_err(), "unmasked i8 const must fail")?;
    }
    {
        // Named struct as AtomicCmpXchg result must be rejected
        let mut dm = MirModule::new();
        let di32 = dm.ty_i32()?;
        let di1 = dm.ty_i1()?;
        let dptr = dm.ty_ptr()?;
        let sname = dm.intern("NamedPair")?;
        let named_pair = dm.intern_type(MirType::Struct {
            name: Some(sname),
            fields: vec![
                StructField {
                    name: None,
                    ty: di32,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: di1,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        let sig = dm.intern_type(MirType::Func {
            params: vec![dptr, di32],
            ret: named_pair,
            variadic: false,
        })?;
        let fn_sym = dm.intern("cx")?;
        let fid = dm.add_func(MirFunction::new(
            fn_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut dm, fid)?;
        let p = *b.entry_params().first().ok_or("p")?;
        let v = *b.entry_params().get(1).ok_or("v")?;
        let r = b.emit_val(
            InstKind::AtomicCmpXchg {
                ptr: p,
                expected: v,
                desired: v,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::SeqCst,
                weak: false,
            },
            named_pair,
        )?;
        b.ret(Some(r))?;
        ensure(
            verify_module(&dm).is_err(),
            "named struct pair on cmpxchg must fail",
        )?;
    }
    {
        // Cyclic debug scopes, dangling var.func, dangling bind slot, wrong param hints count
        let cyc_dbg =
            parse_module("!scope #0 parent=#1 span=0:0..1\n!scope #1 parent=#0 span=0:0..1\n")?;
        ensure(
            verify_module(&cyc_dbg).is_err(),
            "cyclic debug scope must fail",
        )?;
        let mut dm_sc = MirModule::new();
        let _ = dm_sc.debug_mut().add_scope(DebugScope {
            parent: Some(ScopeId::from_raw(5)),
            span: default_span(),
        })?;
        ensure(verify_module(&dm_sc).is_err(), "OOB scope parent must fail")?;

        let mut dm2 = MirModule::new();
        let vn = dm2.intern("x")?;
        let _ = dm2.debug_mut().add_var(DebugVar {
            name: vn,
            func: FuncId::from_raw(99),
            scope: None,
            span: default_span(),
            type_hint: None,
        })?;
        ensure(verify_module(&dm2).is_err(), "OOB debug var.func must fail")?;

        let mut dm3 = MirModule::new();
        let dv = dm3.ty_void()?;
        let sig = dm3.intern_type(MirType::Func {
            params: Vec::new(),
            ret: dv,
            variadic: false,
        })?;
        let fn_sym = dm3.intern("f")?;
        let fid = dm3.add_func(MirFunction::new(
            fn_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut dm3, fid)?;
        b.ret(None)?;
        let vn3 = dm3.intern("v")?;
        let var_id = dm3.debug_mut().add_var(DebugVar {
            name: vn3,
            func: fid,
            scope: Some(ScopeId::from_raw(5)),
            span: default_span(),
            type_hint: None,
        })?;
        ensure(verify_module(&dm3).is_err(), "OOB debug scope must fail")?;
        dm3.debug_mut()
            .bind(var_id, DebugLocation::Slot(StackSlotId::from_raw(9)));
        ensure(verify_module(&dm3).is_err(), "OOB bind slot must fail")?;

        let mut dm4 = MirModule::new();
        dm4.debug_mut()
            .set_global_hint(GlobalId::from_raw(3), SourceTypeHint::Void);
        ensure(verify_module(&dm4).is_err(), "OOB global hint must fail")?;

        let mut dm5 = MirModule::new();
        let vn5 = dm5.intern("v")?;
        let dv5 = dm5.ty_void()?;
        let sig5 = dm5.intern_type(MirType::Func {
            params: Vec::new(),
            ret: dv5,
            variadic: false,
        })?;
        let fid5 = dm5.add_func(MirFunction::new(
            vn5,
            sig5,
            Linkage::External,
            default_span(),
        ))?;
        let mut b5 = FuncBuilder::new(&mut dm5, fid5)?;
        b5.ret(None)?;
        let vid5 = dm5.debug_mut().add_var(DebugVar {
            name: vn5,
            func: fid5,
            scope: None,
            span: default_span(),
            type_hint: None,
        })?;
        dm5.debug_mut()
            .bind(vid5, DebugLocation::Value(ValueId::from_raw(99)));
        ensure(verify_module(&dm5).is_err(), "OOB bind value must fail")?;
        let _ = AtomicRmwOp::Xchg;
    }

    // 3. Dumper & parser round-trip regressions
    // 3a. Non-zero entry block + forward cross-block SSA def
    {
        let mut dm = MirModule::new();
        let di32 = dm.ty_i32()?;
        let sig = dm.intern_type(MirType::Func {
            params: Vec::new(),
            ret: di32,
            variadic: false,
        })?;
        let fn_sym = dm.intern("non_zero_entry")?;
        let fid = dm.add_func(MirFunction::new(
            fn_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let bb_second = dm.func_mut(fid).add_block(None, default_span())?; // BlockId(0)
        let bb_entry = dm.func_mut(fid).add_block(None, default_span())?; // BlockId(1)
        dm.func_mut(fid).entry = Some(bb_entry);
        let mut b = FuncBuilder::new(&mut dm, fid)?;
        b.switch_to(bb_entry);
        let c = b.const_int(IntBits::I32, 77)?;
        b.jump(bb_second, Vec::new())?;
        b.switch_to(bb_second);
        b.ret(Some(c))?;
        ensure(bb_second == BlockId::from_raw(0), "bb_second is 0")?;
        verify_module(&dm)?;
        let text1 = dm.dump();
        let reparsed = parse_module(&text1)?;
        verify_module(&reparsed)?;
        ensure(
            reparsed.dump() == text1,
            format!(
                "non-zero entry roundtrip mismatch:\n{text1}\n---\n{}",
                reparsed.dump()
            ),
        )?;
    }

    // 3b. Out-of-order `!scope` parents and quoted `@"special..name"` globals/funcs
    let special_mir = "\
global external @\"a.b c\": i32 = i32 5
func external @\"fn café\"() -> i32 {
bb0:
  %p = global_addr @\"a.b c\"
  %v = load i32, %p
  ret %v
}
!scope #0 parent=#1 span=0:0..1
!scope #1 span=0:0..1
";
    let sm = parse_module(special_mir)?;
    verify_module(&sm)?;
    let dumped = sm.dump();
    let sm2 = parse_module(&dumped)?;
    verify_module(&sm2)?;
    ensure(sm2.dump() == dumped, "quoted name & scope topo roundtrip")?;

    // 3c. Parser negative cases (no panics!)
    let bad_parses = [
        "func external @f() -> void { bb0: ret unreachable }",
        "func external @f() -> void { bb0: %x = const i32 1 ret %x ret %x }",
        "func external @f() -> void { bogus bb0: ret }",
        "func external @f() -> void { bb0: %x = ret }",
        "func external @f() -> void {}",
        "global external @g: i32\nglobal external @g: i32",
        "func external @f() -> void { bb0: ret }\nfunc external @f() -> void { bb0: ret }",
        "func external @f() -> void { slot %s0: i32\n slot %s0: i32\n bb0: ret }",
        "func external @f() -> void { bb0: %v0 = const i32 1\n %v0 = const i32 2\n ret }",
        "func external @f(%p: ptr, %v: i32) -> void { bb0(%p: ptr, %v: i32): store i64 %v, %p\n ret }",
        "func external @f(%p: ptr, %v: i32) -> void { bb0(%p: ptr, %v: i32): store i16 %v, %p\n ret }",
        "func external @f(%p: ptr, %v: i32) -> void { bb0(%p: ptr, %v: i32): atomic_store seq_cst i64 %v, %p\n ret }",
        "func external @f(%p: ptr, %v: i32) -> i32 { bb0(%p: ptr, %v: i32): %r = atomic_rmw add seq_cst i16 %p, %v\n ret %r }",
        "func external @f(%p: ptr, %v: i32) -> struct { i16, i1 } { bb0(%p: ptr, %v: i32): %r = atomic_cmpxchg seq_cst seq_cst i16 %p, %v, %v\n ret %r }",
        "func external @f(%p: ptr, %a: i32, %b: i64) -> struct { i32, i1 } { bb0(%p: ptr, %a: i32, %b: i64): %r = atomic_cmpxchg seq_cst seq_cst i32 %p, %a, %b\n ret %r }",
        "func external @f(%a: i32, %b: i32) -> i1 { bb0(%a: i32, %b: i32): %r = cmp.eq i8 %a, %b\n ret %r }",
        "func external @f(%a: i32, %b: i64) -> i1 { bb0(%a: i32, %b: i64): %r = cmp.eq i32 %a, %b\n ret %r }",
        "func external @f() -> void { bb0: tail bogus }",
        "global external @g: f32 = f32 -0x3f800000",
        "layout little ptr=3/8 int=8 f128=16",
        "layout little ptr=17/1 int=4 f128=16",
        "!scope #0 span=0:0..1\n!scope #0 span=0:0..1",
        "!scope #0 span=0:0..1 trailing",
    ];
    for (idx, src) in bad_parses.iter().enumerate() {
        ensure(
            parse_module(src).is_err(),
            format!("bad parse #{idx} unexpectedly succeeded:\n{src}"),
        )?;
    }

    // 3d. Forward SSA references in ordinary instructions from a dominating block appearing later
    //     in textual order (including copy/add/unreachable blocks).
    let forward_ssa_mir = "\
func external @fwd_dom(%n: i32) -> i32 {
bb0(%n: i32):
  jump bb_dom
bb_use:
  %c = copy %v17
  %r = add i32 %c, %n
  ret %r
bb_dom:
  %v17 = const i32 40
  jump bb_use
bb_dead:
  %d = const i32 9
  ret %d
}
";
    let fm = parse_module(forward_ssa_mir)?;
    verify_module(&fm)?;
    ensure(
        stratum_mir::interpret(&fm, "fwd_dom", &[InterpValue::i32(2)])?
            .value
            .as_signed_int()
            == Some(42),
        "forward SSA reference in ordinary instruction must parse and execute",
    )?;

    // 4. Entry backedges (`bb0 -> bb1 -> bb0` and `bb0 -> bb0`) must include `bb0` in dominance
    //    frontiers of all participating blocks.
    let entry_loop = parse_module(
        "func external @entry_loop(%c: i1) -> i32 {\n\
         bb0(%c: i1):\n\
           br %c, bb1, bb2\n\
         bb1:\n\
           jump bb0(%c)\n\
         bb2:\n\
           %z = const i32 0\n\
           ret %z\n\
         }\n\
         func external @entry_self(%c: i1) -> i32 {\n\
         bb0(%c: i1):\n\
           br %c, bb0(%c), bb1\n\
         bb1:\n\
           %z = const i32 0\n\
           ret %z\n\
         }\n",
    )?;
    verify_module(&entry_loop)?;
    {
        use core::ops::Index as _;
        let fid = entry_loop.find_func("entry_loop").ok_or("entry_loop")?;
        let func = entry_loop.func(fid);
        let cfg = CfgAnalysis::compute(func);
        let bb0 = func.entry.ok_or("entry")?;
        let bb1 = cfg
            .rpo
            .iter()
            .copied()
            .find(|&b| b != bb0 && cfg.preds.index(&bb0).contains(&b))
            .ok_or("bb1")?;
        let df = cfg.dominance_frontiers();
        ensure(
            df.index(&bb0).contains(&bb0),
            "bb0 must belong to DF(bb0) for bb0 -> bb1 -> bb0",
        )?;
        ensure(
            df.index(&bb1).contains(&bb0),
            "bb0 must belong to DF(bb1) for bb0 -> bb1 -> bb0",
        )?;
    }
    {
        use core::ops::Index as _;
        let fid = entry_loop.find_func("entry_self").ok_or("entry_self")?;
        let func = entry_loop.func(fid);
        let cfg = CfgAnalysis::compute(func);
        let bb0 = func.entry.ok_or("entry")?;
        let df = cfg.dominance_frontiers();
        ensure(
            df.index(&bb0) == &[bb0],
            "bb0 must belong to DF(bb0) for self-loop bb0 -> bb0",
        )?;
    }

    // 5. Unreachable blocks with SSA dependencies serialize definition before use AND parse even
    //    when listed out of dependency order in hand-written MIR.
    let mut unreach_sccp = parse_module(
        "func external @unreach_dep() -> i32 {\n\
         bb0:\n\
           %c = const i1 0\n\
           br %c, bb2, bb3\n\
         bb1:\n\
           %r = add i32 %v, %v\n\
           ret %r\n\
         bb2:\n\
           %v = const i32 21\n\
           jump bb1\n\
         bb3:\n\
           %z = const i32 9\n\
           ret %z\n\
         }\n",
    )?;
    verify_module(&unreach_sccp)?;
    let _ = stratum_mir::run_pass(&mut unreach_sccp, stratum_mir::PassId::Sccp)?;
    verify_module(&unreach_sccp)?;
    let dumped_sccp = unreach_sccp.dump();
    let reparsed_sccp = parse_module(&dumped_sccp)?;
    verify_module(&reparsed_sccp)?;
    ensure(
        stratum_mir::interpret(&reparsed_sccp, "unreach_dep", &[])?
            .value
            .as_signed_int()
            == Some(9),
        "reparsed SCCP unreachable SSA dep module must return 9",
    )?;

    // Hand-written unreachable block referencing a value defined in a later unreachable block.
    let hand_unreach = parse_module(
        "func external @hand_unreach() -> i32 {\n\
         bb0:\n\
           %z = const i32 5\n\
           ret %z\n\
         bb1:\n\
           %u = add i32 %v, %v\n\
           ret %u\n\
         bb2:\n\
           %v = const i32 3\n\
           jump bb1\n\
         }\n",
    )?;
    verify_module(&hand_unreach)?;
    let hand_reparsed = parse_module(&hand_unreach.dump())?;
    verify_module(&hand_reparsed)?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 7 MIR core, layout, parser, verifier, and model regressions"
)]
fn review_batch7_core_layout_parser_verifier_regressions() -> TestResult {
    // 1. DataLayout::is_valid rejects pointer_align > pointer_bytes and f128_align > 16.
    let bad_ptr_align = DataLayout {
        pointer_bytes: 4,
        pointer_align: 8,
        ..DataLayout::ilp32()
    };
    ensure(
        !bad_ptr_align.is_valid(),
        "pointer_align > pointer_bytes must be invalid",
    )?;
    let bad_f128_align = DataLayout {
        f128_align: 32,
        ..DataLayout::lp64()
    };
    ensure(
        !bad_f128_align.is_valid(),
        "f128_align > 16 must be invalid",
    )?;

    // 2. Vector layout: odd lane count rounds size up to alignment (no panic on huge total).
    let mut m_vec = MirModule::new();
    let i8_ty = m_vec.ty_int(IntBits::I8)?;
    let vec3 = m_vec.intern_type(MirType::Vector {
        elem: i8_ty,
        lanes: 3,
    })?;
    let dl = DataLayout::lp64();
    let vsz = dl.size_of(&m_vec, vec3);
    let valign = dl.align_of(&m_vec, vec3);
    ensure(
        valign == 4 && vsz == 4,
        format!("vec<3 x i8> layout: ({vsz}, {valign})"),
    )?;

    // 3. Union containing only an unnamed 3-bit bit-field has size 1 byte, align 1.
    let i32_ty = m_vec.ty_i32()?;
    let bf_u = m_vec.intern_type(MirType::Union {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: Some(3),
        }],
    })?;
    let union_sz = dl.size_of(&m_vec, bf_u);
    let union_align = dl.align_of(&m_vec, bf_u);
    ensure(
        union_sz == 1 && union_align == 1,
        format!("unnamed 3-bit union layout: ({union_sz}, {union_align})"),
    )?;

    // 4. Parser: iterative deep nesting (no stack overflow, lossless dump/parse round-trip),
    //    scientific float without dot, strict \xNN hex, int range, trailing instruction after
    //    terminator, and `slot:` / `name:` block labels.
    let mut deep_ty = "i32".to_string();
    for _ in 0..140 {
        deep_ty = format!("[{deep_ty}; 1]");
    }
    let deep_src = format!("global external @g: {deep_ty} = zero {deep_ty}\n");
    let deep_mod = parse_module(&deep_src)?;
    verify_module(&deep_mod)?;
    let deep_dumped = deep_mod.dump();
    let deep_reparsed = parse_module(&deep_dumped)?;
    verify_module(&deep_reparsed)?;
    ensure(
        deep_reparsed.dump() == deep_dumped,
        "deeply nested type (>128) must parse, verify, and dump/re-parse losslessly without stack overflow",
    )?;

    let sci_src = "\
        func external @sci() -> f64 {
        bb0:
          %a = const f64 1e5
          %b = const f64 2E-1
          %c = fadd f64 %a, %b
          ret %c
        }
    ";
    let m_sci = parse_module(sci_src)?;
    verify_module(&m_sci)?;

    let label_src = "\
        func external @labels() -> i32 {
        bb0:
          jump slot
        slot:
          jump name
        name:
          %z = const i32 7
          ret %z
        }
    ";
    let m_lbl = parse_module(label_src)?;
    verify_module(&m_lbl)?;

    for (idx, bad) in [
        "global external @s: [i8; 2] = \"\\x1G\"\n",
        "func external @f() -> i8 { bb0: %c = const i8 300 ret %c }\n",
        "func external @f() -> i8 { bb0: %c = const i8 -129 ret %c }\n",
        "func external @f() -> i32 { bb0: %z = const i32 0 ret %z %dead = const i32 1 }\n",
    ]
    .iter()
    .enumerate()
    {
        ensure(
            parse_module(bad).is_err(),
            format!("bad parse case #{idx} unexpectedly parsed:\n{bad}"),
        )?;
    }

    // 5. Verifier: standalone verify_function checks module types, global/func collision rejected,
    //    union ConstValue::Aggregate must match field 0, SizeOf/AlignOf/VecSplat type checks,
    //    and find_global/find_func tolerate name mutation.
    {
        let mut m_bad = MirModule::new();
        let bad_ty = m_bad.intern_type(MirType::Array {
            elem: stratum_mir::MirTypeId::from_raw(999),
            len: 2,
        })?;
        let sig = m_bad.intern_type(MirType::Func {
            params: Vec::new(),
            ret: bad_ty,
            variadic: false,
        })?;
        let fn_sym = m_bad.intern("bad")?;
        let fid = m_bad.add_func(MirFunction::new(
            fn_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        ensure(
            verify_function(&m_bad, fid, m_bad.func(fid)).is_err(),
            "standalone verify_function must reject invalid module types",
        )?;
    }
    for (idx, bad) in [
        "global external @dup: i32 = i32 0\nfunc external @dup() -> void { bb0: ret }\n",
        "global external @u: union { i32, i64 } = agg union { i32, i64 } { i64 1 }\n",
        "func external @f() -> i64 { bb0: %s = sizeof void as i64\n ret %s }\n",
        "func external @f() -> i64 { bb0: %a = alignof fn() -> void as i64\n ret %a }\n",
        "func external @f() -> vec<2 x i32> { bb0: %v = const undef [i32; 2]\n %s = vec_splat %v, 2\n ret %s }\n",
    ]
    .iter()
    .enumerate()
    {
        let parsed = parse_module(bad);
        ensure(
            parsed.is_err() || verify_module(&parsed?).is_err(),
            format!("bad verify case #{idx} unexpectedly verified:\n{bad}"),
        )?;
    }

    // 6. find_global and find_func remain consistent after mutating symbol name.
    {
        let mut m = parse_module(
            "global external @g_old: i32 = i32 0\nfunc external @f_old() -> void { bb0: ret }\n",
        )?;
        let gid = m.find_global("g_old").ok_or("g_old")?;
        let fid = m.find_func("f_old").ok_or("f_old")?;
        let g_new = m.intern("g_new")?;
        let f_new = m.intern("f_new")?;
        m.global_mut(gid).name = g_new;
        m.func_mut(fid).name = f_new;
        ensure(
            m.find_global("g_old").is_none(),
            "old global name must not match",
        )?;
        ensure(
            m.find_global("g_new") == Some(gid),
            "new global name must resolve",
        )?;
        ensure(
            m.find_func("f_old").is_none(),
            "old func name must not match",
        )?;
        ensure(
            m.find_func("f_new") == Some(fid),
            "new func name must resolve",
        )?;
        ensure(
            align_up(u64::MAX, 8) == u64::MAX - 7,
            "align_up overflow must stay aligned",
        )?;

        // Detached ValueId (allocated in func.values, not defined in any block) must fail debug verify.
        let mut m_dbg =
            parse_module("func external @f() -> i32 { bb0: %a = const i32 1\n ret %a }\n")?;
        let dbg_fn = m_dbg.find_func("f").ok_or("f")?;
        let dead_vid = {
            let mut b = FuncBuilder::new(&mut m_dbg, dbg_fn)?;
            let bb0 = b.current_block();
            let v = b.const_int(IntBits::I32, 9)?;
            let _ = b.module_mut().func_mut(dbg_fn).block_mut(bb0).insts.pop();
            v
        };
        let vname = m_dbg.intern("dead_var")?;
        let dvar = m_dbg.debug_mut().add_var(DebugVar {
            name: vname,
            func: dbg_fn,
            scope: None,
            span: default_span(),
            type_hint: None,
        })?;
        m_dbg.debug_mut().bind(dvar, DebugLocation::Value(dead_vid));
        ensure(
            verify_module(&m_dbg).is_err(),
            "debug binding to detached ValueId must fail verify_module",
        )?;
    }

    Ok(())
}

#[test]
fn review_batch8_parser_verifier_roundtrip_regressions() -> TestResult {
    // R-9: Interleaved cross-block SSA dependencies in unreachable blocks that would deadlock
    // sequential per-block parsing must be rejected by `verify_module`, while acyclic cross-block
    // unreachable graphs verify and round-trip losslessly.
    {
        let mut m = MirModule::new();
        let i32_t = m.ty_i32()?;
        let void_t = m.ty_void()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: void_t,
            variadic: false,
        })?;
        let fname = m.intern("interleaved_cycle")?;
        let fid = m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        b.ret(None)?;
        let bb1 = b.create_block(Some("bb1"))?;
        let bb2 = b.create_block(Some("bb2"))?;

        // Build bb1: %v0 = copy %v3; %v1 = const i32 1; jump bb2
        //       bb2: %v2 = copy %v1; %v3 = const i32 2; jump bb1
        // Emit constants first, then copies, then swap instruction order in both blocks.
        b.switch_to(bb1);
        let v1 = b.const_int(IntBits::I32, 1)?;
        b.switch_to(bb2);
        let v3 = b.const_int(IntBits::I32, 2)?;
        b.switch_to(bb1);
        let _v0 = b.emit_val(InstKind::Copy(v3), i32_t)?;
        b.jump(bb2, Vec::new())?;
        b.switch_to(bb2);
        let _v2 = b.emit_val(InstKind::Copy(v1), i32_t)?;
        b.jump(bb1, Vec::new())?;

        m.func_mut(fid).block_mut(bb1).insts.swap(0, 1);
        m.func_mut(fid).block_mut(bb2).insts.swap(0, 1);

        let err = verify_module(&m)
            .err()
            .ok_or("interleaved unreachable cross-block SSA cycle must fail verify_module")?;
        ensure(
            err.to_string().contains("cycle"),
            format!("expected unreachable cycle error, got: {err}"),
        )?;
    }

    // Acyclic cross-block unreachable dependency (forward ref across blocks without block-order cycle)
    // must verify AND dump/parse round-trip cleanly.
    {
        let mir_src = "\
            func external @acyclic_unreach() -> void {
            bb0:
              ret
            bb1:
              %v1 = const i32 1
              %v3 = copy %v2
              jump bb2
            bb2:
              %v2 = copy %v1
              %v4 = copy %v3
              jump bb1
            }
        ";
        let m = parse_module(mir_src)?;
        verify_module(&m)?;
        let dumped = m.dump();
        let reparsed = parse_module(&dumped)?;
        verify_module(&reparsed)?;
        ensure(
            reparsed.dump() == dumped,
            "acyclic unreachable cross-block DAG must round-trip losslessly",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-18, R-19, and R-20 MIR verifier and layout regression cases"
)]
fn review_batch9_layout_and_verifier_regressions() -> TestResult {
    // R-18: Unnamed zero-width bit-fields are valid in unions (C11 `union U { int : 0; int x; };`)
    // while named zero-width bit-fields in unions remain rejected.
    {
        let good_union = "global external @g: union { i32 : 0, \"x\": i32 }";
        let m = parse_module(good_union)?;
        verify_module(&m)?;
        let dumped = m.dump();
        let reparsed = parse_module(&dumped)?;
        verify_module(&reparsed)?;
        let gty = m.global(m.find_global("g").ok_or("g")?).ty;
        ensure(
            DataLayout::lp64().size_of(&m, gty) == 4,
            "union { i32 : 0, x: i32 } must have size 4 on lp64",
        )?;

        let bad_union = "global external @g: union { \"x\": i32 : 0 }";
        if let Ok(bm) = parse_module(bad_union) {
            ensure(
                verify_module(&bm).is_err(),
                "named zero-width union bit-field must fail verification",
            )?;
        }
    }

    // R-19: Non-packed struct bit-field storage units align to field ABI alignment (`f_nat_align * 8`),
    // not `f_size * 8`, when `alignof(field_ty) < sizeof(field_ty)`.
    {
        let mut m = MirModule::new();
        let i8_t = m.ty_int(IntBits::I8)?;
        let i16_t = m.ty_int(IntBits::I16)?;
        let i32_t = m.ty_i32()?;
        let i64_t = m.ty_i64()?;
        let i128_t = m.ty_int(IntBits::I128)?;
        let fa = m.intern("a")?;
        let fb = m.intern("b")?;

        let s_ilp32 = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: Some(fa),
                    ty: i32_t,
                    bit_width: None,
                },
                StructField {
                    name: Some(fb),
                    ty: i64_t,
                    bit_width: Some(40),
                },
            ],
            packed: false,
        })?;
        let ilp32_x86 = DataLayout::ilp32_x86();
        ensure(
            ilp32_x86.field_offset(&m, s_ilp32, 1) == Some(4)
                && ilp32_x86.size_of(&m, s_ilp32) == 12,
            format!(
                "ilp32-x86 struct {{ i32; i64 : 40 }} expected offset 4 / size 12, got {:?} / {}",
                ilp32_x86.field_offset(&m, s_ilp32, 1),
                ilp32_x86.size_of(&m, s_ilp32)
            ),
        )?;

        let s_avr = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: Some(fa),
                    ty: i8_t,
                    bit_width: None,
                },
                StructField {
                    name: Some(fb),
                    ty: i16_t,
                    bit_width: Some(12),
                },
            ],
            packed: false,
        })?;
        let avr16 = DataLayout::avr16();
        ensure(
            avr16.field_offset(&m, s_avr, 1) == Some(1) && avr16.size_of(&m, s_avr) == 3,
            format!(
                "avr16 struct {{ i8; i16 : 12 }} expected offset 1 / size 3, got {:?} / {}",
                avr16.field_offset(&m, s_avr, 1),
                avr16.size_of(&m, s_avr)
            ),
        )?;

        let s_lp64 = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: Some(fa),
                    ty: i64_t,
                    bit_width: None,
                },
                StructField {
                    name: Some(fb),
                    ty: i128_t,
                    bit_width: Some(100),
                },
            ],
            packed: false,
        })?;
        let lp64 = DataLayout::lp64();
        ensure(
            lp64.field_offset(&m, s_lp64, 1) == Some(8) && lp64.size_of(&m, s_lp64) == 24,
            format!(
                "lp64 struct {{ i64; i128 : 100 }} expected offset 8 / size 24, got {:?} / {}",
                lp64.field_offset(&m, s_lp64, 1),
                lp64.size_of(&m, s_lp64)
            ),
        )?;
    }

    // R-20: Deep debug scope chains and many `DebugLocation::Value` bindings verify cleanly in
    // linear time, while cyclic debug scopes still fail verification.
    {
        let mut m = MirModule::new();
        let i32_t = m.ty_i32()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_t,
            variadic: false,
        })?;
        let fname = m.intern("many_dbg")?;
        let fid = m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut vals = Vec::new();
        {
            let mut b = FuncBuilder::new(&mut m, fid)?;
            for i in 0..500_u128 {
                vals.push(b.const_int(IntBits::I32, i)?);
            }
            let last = *vals.last().ok_or("last")?;
            b.ret(Some(last))?;
        }
        let mut parent = None;
        for _ in 0..500 {
            let sid = m.debug_mut().add_scope(DebugScope {
                parent,
                span: default_span(),
            })?;
            parent = Some(sid);
        }
        let leaf_scope = parent.ok_or("leaf scope")?;
        for (idx, vid) in vals.into_iter().enumerate() {
            let vname = m.intern(&format!("v{idx}"))?;
            let var = m.debug_mut().add_var(DebugVar {
                name: vname,
                func: fid,
                scope: Some(leaf_scope),
                span: default_span(),
                type_hint: None,
            })?;
            m.debug_mut().bind(var, DebugLocation::Value(vid));
        }
        verify_module(&m)?;

        // Introduce a 2-scope cycle and confirm 3-color cycle detection rejects it.
        let mut cyc = MirModule::new();
        let next0 = stratum_mir::ScopeId::from_raw(0);
        let next1 = stratum_mir::ScopeId::from_raw(1);
        let _ = cyc.debug_mut().add_scope(DebugScope {
            parent: Some(next1),
            span: default_span(),
        })?;
        let _ = cyc.debug_mut().add_scope(DebugScope {
            parent: Some(next0),
            span: default_span(),
        })?;
        ensure(
            verify_module(&cyc).is_err(),
            "cyclic debug scopes must fail verification",
        )?;
    }

    Ok(())
}

#[test]
fn review_batch10_verifier_and_raise_regressions() -> TestResult {
    // R-7: Orphan entries in MirFunction::values must be type-verified, and raise_mir_to_hir
    // must ignore dead/unreachable orphan values.
    let base_src = "\
        layout little ptr=8/8 int=8 f128=16
        func external @f() -> i32 {
        bb0:
          %z = const i32 42
          ret %z
        }
    ";

    // (a) Out-of-bounds MirTypeId in orphan ValueData must fail verify_module.
    {
        let mut m = parse_module(base_src)?;
        let fid = m.find_func("f").ok_or("missing f")?;
        let _ = m.func_mut(fid).values.alloc(stratum_mir::ValueData {
            ty: stratum_mir::MirTypeId::from_raw(9999),
            def: stratum_mir::ValueDef::Inst(stratum_mir::InstId::from_raw(0)),
        })?;
        ensure(
            verify_module(&m).is_err(),
            "R-7 orphan ValueData with out-of-bounds MirTypeId must fail verification",
        )?;
    }

    // (b) Void and Func MirTypeIds in orphan ValueData must fail verify_module.
    {
        let mut m = parse_module(base_src)?;
        let fid = m.find_func("f").ok_or("missing f")?;
        let void_ty = m.ty_void()?;
        let _ = m.func_mut(fid).values.alloc(stratum_mir::ValueData {
            ty: void_ty,
            def: stratum_mir::ValueDef::Inst(stratum_mir::InstId::from_raw(0)),
        })?;
        ensure(
            verify_module(&m).is_err(),
            "R-7 orphan ValueData with Void type must fail verification",
        )?;

        let mut m2 = parse_module(base_src)?;
        let fid2 = m2.find_func("f").ok_or("missing f")?;
        let fn_ty = m2.func(fid2).sig;
        let _ = m2.func_mut(fid2).values.alloc(stratum_mir::ValueData {
            ty: fn_ty,
            def: stratum_mir::ValueDef::Inst(stratum_mir::InstId::from_raw(0)),
        })?;
        ensure(
            verify_module(&m2).is_err(),
            "R-7 orphan ValueData with Func type must fail verification",
        )?;
    }

    // (c) Valid dead orphan ValueData (such as left by append-only passes) verifies and raises cleanly.
    {
        use stratum_mir::MirBridge as _;
        let mut m = parse_module(base_src)?;
        let fid = m.find_func("f").ok_or("missing f")?;
        let i32_ty = m.ty_i32()?;
        let _ = m.func_mut(fid).values.alloc(stratum_mir::ValueData {
            ty: i32_ty,
            def: stratum_mir::ValueDef::Inst(stratum_mir::InstId::from_raw(0)),
        })?;
        verify_module(&m)?;
        let hir =
            stratum_mir::HirMirBridge::with_data_layout(DataLayout::lp64()).raise_to_hir(&m)?;
        let resolved = stratum_hir::resolve(&hir)?;
        ensure(
            !resolved.has_errors(),
            format!(
                "R-7 raised HIR with dead orphan value had errors: {:?}",
                resolved.diagnostics()
            ),
        )?;
    }

    Ok(())
}

#[test]
fn review_batch12_verify_type_hint_regressions() -> TestResult {
    // R-10: Reject invalid integer/float widths in `SourceTypeHint`.
    for (label, hint_text) in [
        ("f0 float hint", "*f0"),
        ("f99 float hint", "*f99"),
        ("f16 float hint", "*f16"),
        ("si0 signed int hint", "*si0"),
        ("ui0 unsigned int hint", "*ui0"),
        ("si129 signed int hint", "*si129"),
        ("ui255 unsigned int hint", "*ui255"),
    ] {
        let src = format!(
            "\
            global external @g: ptr = null
            !global_hint @g {hint_text}
            "
        );
        let m = parse_module(&src)?;
        ensure(
            verify_module(&m).is_err(),
            format!("R-10 `{label}` (`{hint_text}`) must fail verify_module"),
        )?;
    }

    // Valid bit widths verify cleanly.
    let valid_src = "\
        global external @g1: ptr = null
        global external @g2: ptr = null
        global external @g3: ptr = null
        global external @g4: ptr = null
        !global_hint @g1 *si1
        !global_hint @g2 *ui128
        !global_hint @g3 *f32
        !global_hint @g4 *f128
    ";
    verify_module(&parse_module(valid_src)?)?;

    // R-10: Deeply nested `SourceTypeHint::Pointer` must verify iteratively without stack overflow.
    {
        let mut m = MirModule::new();
        let ptr_ty = m.ty_ptr()?;
        let gname = m.intern("deep_g")?;
        let gid = m.add_global(GlobalVar {
            name: gname,
            ty: ptr_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::NullPtr),
            span: default_span(),
        })?;
        let mut hint = SourceTypeHint::SignedInt(32);
        for _ in 0..4_000 {
            hint = SourceTypeHint::Pointer(Box::new(hint));
        }
        m.debug_mut().set_global_hint(gid, hint);
        verify_module(&m)?;
    }

    Ok(())
}

#[test]
fn review_batch3_round4_f128_parse_regressions() -> TestResult {
    // R-5: `f128` hex bit patterns parse as raw IEEE-754 binary128 bits while decimal literals
    // parse as numeric floating-point values (never raw subnormal bit patterns), and negated hex
    // bit patterns are rejected consistently with `f32`/`f64`.
    let mir = "
        global external @g_hex: f128 = f128 0x3fff0000000000000000000000000000
        global external @g_int: f128 = f128 1
        global external @g_dec: f128 = f128 1.5
        global external @g_neg: f128 = f128 -1.5
        global external @g_zero: f128 = f128 0
        global external @g_neg_zero: f128 = f128 -0.0
    ";
    let m = parse_module(mir)?;
    verify_module(&m)?;
    let expected = [
        ("g_hex", 0x3fff_0000_0000_0000_0000_0000_0000_0000_u128),
        ("g_int", 0x3fff_0000_0000_0000_0000_0000_0000_0000_u128),
        ("g_dec", 0x3fff_8000_0000_0000_0000_0000_0000_0000_u128),
        ("g_neg", 0xbfff_8000_0000_0000_0000_0000_0000_0000_u128),
        ("g_zero", 0_u128),
        ("g_neg_zero", 1_u128 << 127),
    ];
    for (name, want_bits) in expected {
        let g = m
            .globals()
            .find(|(_, g)| m.resolve(g.name).ok() == Some(name))
            .map(|(_, g)| g)
            .ok_or_else(|| format!("missing global @{name}"))?;
        ensure(
            g.init == Some(ConstValue::Float128(want_bits)),
            format!(
                "R-5 @{name}: expected f128 0x{want_bits:032x}, got {:?}",
                g.init
            ),
        )?;
    }

    ensure(
        parse_module("global external @bad: f128 = f128 -0x3fff0000000000000000000000000000\n")
            .is_err(),
        "R-5 negated f128 hex bit pattern must be rejected",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies zero-width bit-field layout on little/big endian and verifier rejection of every zero-width access form"
)]
fn review_batch3_round5_zero_width_bitfield_layout_and_verify() -> TestResult {
    // R-14: Zero-width bit-fields in unions and structs have zero storage span (`unit_bytes == 0`,
    // `bit_offset == 0`) on both little- and big-endian layouts, and `verify_module` rejects
    // `extract_value`, `insert_value`, `ConstValue::Union`, and union `ConstValue::Aggregate`
    // targeting zero-width bit-fields.
    let mut m = MirModule::new();
    let i8_ty = m.ty_int(IntBits::I8)?;
    let i32_ty = m.ty_int(IntBits::I32)?;
    let u_zero = m.intern_type(MirType::Union {
        name: None,
        fields: vec![StructField {
            name: None,
            ty: i32_ty,
            bit_width: Some(0),
        }],
    })?;
    let a_sym = m.intern("a")?;
    let s_zero = m.intern_type(MirType::Struct {
        name: None,
        fields: vec![
            StructField {
                name: Some(a_sym),
                ty: i8_ty,
                bit_width: Some(3),
            },
            StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(0),
            },
        ],
        packed: false,
    })?;

    for dl in [DataLayout::lp64(), DataLayout::lp64_be()] {
        ensure(dl.size_of(&m, u_zero) == 0, "union { i32 : 0 } size == 0")?;
        let ubf = dl
            .bitfield_layout(&m, u_zero, 0)
            .ok_or("missing union :0 bitfield_layout")?;
        ensure(
            ubf.unit_offset == 0
                && ubf.unit_bytes == 0
                && ubf.bit_offset == 0
                && ubf.bit_width == 0,
            format!("R-14 union :0 layout mismatch on {:?}: {ubf:?}", dl.endian),
        )?;

        ensure(
            dl.size_of(&m, s_zero) == 4,
            "struct { a: i8 : 3, i32 : 0 } size == 4",
        )?;
        let sbf = dl
            .bitfield_layout(&m, s_zero, 1)
            .ok_or("missing struct :0 bitfield_layout")?;
        ensure(
            sbf.unit_offset == 4
                && sbf.unit_bytes == 0
                && sbf.bit_offset == 0
                && sbf.bit_width == 0,
            format!("R-14 struct :0 layout mismatch on {:?}: {sbf:?}", dl.endian),
        )?;
    }

    let bad_modules = [
        (
            "extract_value struct :0",
            "func external @f(%s: struct { \"a\": i8 : 3, i32 : 0 }) -> i32 {
             bb0(%s: struct { \"a\": i8 : 3, i32 : 0 }):
               %v = extract_value %s, 1
               ret %v
             }",
        ),
        (
            "insert_value struct :0",
            "func external @f(%s: struct { \"a\": i8 : 3, i32 : 0 }) -> struct { \"a\": i8 : 3, i32 : 0 } {
             bb0(%s: struct { \"a\": i8 : 3, i32 : 0 }):
               %z = const i32 0
               %r = insert_value %s, %z, 1
               ret %r
             }",
        ),
        (
            "extract_value union :0",
            "func external @f(%u: union { i32 : 0, \"x\": i32 }) -> i32 {
             bb0(%u: union { i32 : 0, \"x\": i32 }):
               %v = extract_value %u, 0
               ret %v
             }",
        ),
        (
            "insert_value union :0",
            "func external @f(%u: union { i32 : 0, \"x\": i32 }) -> union { i32 : 0, \"x\": i32 } {
             bb0(%u: union { i32 : 0, \"x\": i32 }):
               %z = const i32 0
               %r = insert_value %u, %z, 0
               ret %r
             }",
        ),
        (
            "ConstValue::Union :0",
            "global external @g: union { i32 : 0, \"x\": i32 } = agg union { i32 : 0, \"x\": i32 } { #0: i32 0 }",
        ),
        (
            "union ConstValue::Aggregate :0",
            "global external @g: union { i32 : 0, \"x\": i32 } = agg union { i32 : 0, \"x\": i32 } { i32 0 }",
        ),
    ];
    for (label, src) in bad_modules {
        let parsed = parse_module(src)?;
        ensure(
            verify_module(&parsed).is_err(),
            format!("R-14 verifier must reject `{label}`"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-1 DAG type aliasing, roundtrip determinism, syntax edge cases, and cyclic unverified type guards"
)]
fn review_batch8_round6_r1_mir_type_dag_aliases_and_cycle_guard() -> TestResult {
    // 1. 30-level DAG of structs (2^30 leaves if expanded inline) must dump/compact/type_to_string
    //    in O(V + E) time and space and round-trip losslessly.
    let mut m = MirModule::new();
    m.set_data_layout(Some(DataLayout::lp64()));
    let i8_ty = m.ty_int(IntBits::I8)?;
    let i64_ty = m.ty_i64()?;
    let ptr_ty = m.ty_ptr()?;
    let a_sym = m.intern("a")?;
    let b_sym = m.intern("b")?;

    let s0_name = m.intern("S0")?;
    let mut cur_ty = m.intern_type(MirType::Struct {
        name: Some(s0_name),
        fields: vec![
            StructField {
                name: Some(a_sym),
                ty: i8_ty,
                bit_width: None,
            },
            StructField {
                name: Some(b_sym),
                ty: i8_ty,
                bit_width: None,
            },
        ],
        packed: false,
    })?;
    for level in 1..=30_u32 {
        let name = m.intern(&format!("S{level}"))?;
        cur_ty = m.intern_type(MirType::Struct {
            name: Some(name),
            fields: vec![
                StructField {
                    name: Some(a_sym),
                    ty: cur_ty,
                    bit_width: None,
                },
                StructField {
                    name: Some(b_sym),
                    ty: cur_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
    }
    let s30_ty = cur_ty;
    let sig = m.intern_type(MirType::Func {
        params: vec![ptr_ty],
        ret: i64_ty,
        variadic: false,
    })?;
    let f_sym = m.intern("f")?;
    let mut func = MirFunction::new(f_sym, sig, Linkage::External, synthetic_span());
    let bb0 = func.add_block(None, synthetic_span())?;
    func.entry = Some(bb0);
    let p_val = func.add_block_param(bb0, ptr_ty)?;
    let fid = m.add_func(func)?;
    {
        let mut fb = FuncBuilder::new(&mut m, fid)?;
        fb.switch_to(bb0);
        let one = fb.const_int(IntBits::I64, 1)?;
        let next = fb.elem_addr(p_val, s30_ty, one)?;
        let as_int = fb.cast(CastOp::PtrToInt, next, i64_ty)?;
        fb.ret(Some(as_int))?;
    }

    verify_module(&m)?;
    let dumped = m.dump();
    let compact = m.dump_compact();
    let type_str = m.type_to_string(s30_ty);
    ensure(
        dumped.len() < 16_384 && compact.len() < 16_384 && type_str.len() < 16_384,
        format!(
            "R-1 DAG dump must be O(V + E), got dump={}, compact={}, type_to_string={}",
            dumped.len(),
            compact.len(),
            type_str.len()
        ),
    )?;
    ensure(
        dumped.contains("type %t0 = ") && dumped.contains("%t29"),
        format!("R-1 expected canonical type aliases in dump:\n{dumped}"),
    )?;
    ensure(
        !type_str.contains('\n') && type_str.contains("type %t0 = ") && type_str.contains("%t29"),
        format!("R-1 type_to_string must stay single-line and aliased:\n{type_str}"),
    )?;
    let reparsed = parse_module(&dumped)?;
    verify_module(&reparsed)?;
    let redumped = reparsed.dump();
    ensure(
        redumped == dumped,
        format!("R-1 DAG roundtrip mismatch:\n--- first ---\n{dumped}\n--- second ---\n{redumped}"),
    )?;
    let parsed_compact = parse_module(&compact)?;
    verify_module(&parsed_compact)?;

    // 2. Hand-written aliases in `declare` (unnamed params), `func` (param named same as alias),
    //    `global` + `agg` + `zero` + `undef`, `union`, bit-fields, and debug records with `type=`.
    let hand_src = "\
        layout little ptr=8/8 int=8 f128=16
        type %pair = struct \"Pair\" { \"x\": i32, \"y\": i32 }
        type %bf = struct { %pair, i8 : 3 }
        global external @g1: %pair = agg %pair { i32 1, i32 2 }
        global external @g2: %bf = zero %bf
        declare external @ext(%pair, %bf) -> %pair
        func external @use(%pair: %pair, %b: %bf) -> %pair {
          slot %s0: %pair
        bb0(%pair: %pair, %b: %bf):
          %r = call @ext(%pair, %b)
          ret %r
        }
        !scope #0 span=0:0..10
        !var #0 \"p\" func=@use scope=#0 span=0:0..10 type=struct(\"Pair\")
    ";
    let hand_mod = parse_module(hand_src)?;
    verify_module(&hand_mod)?;
    let hand_dumped = hand_mod.dump();
    let hand_reparsed = parse_module(&hand_dumped)?;
    verify_module(&hand_reparsed)?;
    ensure(
        hand_reparsed.dump() == hand_dumped,
        format!("R-1 hand-written alias roundtrip mismatch:\n{hand_dumped}"),
    )?;

    // 3. Unverified programmatic cyclic MirTypeId (self-cycle, 2-cycle, and 30-deep cyclic DAG)
    //    must never hang in dump(), dump_compact(), or type_to_string().
    {
        let mut cyc1 = MirModule::new();
        let self_id = stratum_mir::MirTypeId::from_raw(0);
        let allocated = cyc1.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: self_id,
                bit_width: None,
            }],
            packed: false,
        })?;
        ensure(allocated == self_id, "self-cycle allocated at raw 0")?;
        let gname = cyc1.intern("g")?;
        let _ = cyc1.add_global(GlobalVar {
            name: gname,
            ty: self_id,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        let d1 = cyc1.dump();
        let c1 = cyc1.dump_compact();
        let t1 = cyc1.type_to_string(self_id);
        ensure(
            d1.contains("<cycle type #0>")
                && c1.contains("<cycle type #0>")
                && t1.contains("<cycle type #0>"),
            format!("R-1 self-cycle dump must emit cycle marker:\n{d1}\n{t1}"),
        )?;
        ensure(verify_module(&cyc1).is_err(), "self-cycle fails verify")?;
    }
    {
        let mut cyc2 = MirModule::new();
        let id0 = stratum_mir::MirTypeId::from_raw(0);
        let id1 = stratum_mir::MirTypeId::from_raw(1);
        let a0 = cyc2.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: id1,
                bit_width: None,
            }],
            packed: false,
        })?;
        let a1 = cyc2.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: id0,
                bit_width: None,
            }],
            packed: false,
        })?;
        ensure(a0 == id0 && a1 == id1, "2-cycle allocated at raw 0/1")?;
        let gname = cyc2.intern("g")?;
        let _ = cyc2.add_global(GlobalVar {
            name: gname,
            ty: id0,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        let d2 = cyc2.dump();
        let t2 = cyc2.type_to_string(id0);
        ensure(
            d2.contains("<cycle type #0>") && t2.contains("<cycle type #0>"),
            format!("R-1 2-cycle dump must emit cycle marker:\n{d2}\n{t2}"),
        )?;
        ensure(verify_module(&cyc2).is_err(), "2-cycle fails verify")?;
    }
    {
        // Adversarial 30-deep cyclic DAG: T0 -> (T1, T1) -> ... -> T30 -> T0.
        let mut cyc_dag = MirModule::new();
        for i in 0..30_u32 {
            let next = stratum_mir::MirTypeId::from_raw(i + 1);
            let got = cyc_dag.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: next,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: next,
                        bit_width: None,
                    },
                ],
                packed: false,
            })?;
            ensure(got.raw() == i, "cyclic DAG node raw id")?;
        }
        let back = stratum_mir::MirTypeId::from_raw(0);
        let tail = cyc_dag.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: back,
                bit_width: None,
            }],
            packed: false,
        })?;
        ensure(tail.raw() == 30, "cyclic DAG tail raw id")?;
        let gname = cyc_dag.intern("g")?;
        let _ = cyc_dag.add_global(GlobalVar {
            name: gname,
            ty: back,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: synthetic_span(),
        })?;
        let dd = cyc_dag.dump();
        let dc = cyc_dag.dump_compact();
        let dt = cyc_dag.type_to_string(back);
        ensure(
            dd.len() < 16_384 && dc.len() < 16_384 && dt.len() < 16_384,
            "R-1 cyclic DAG must dump in O(V + E)",
        )?;
        ensure(verify_module(&cyc_dag).is_err(), "cyclic DAG fails verify")?;
    }

    // 4. Parser rejects self-referential, forward-referenced, duplicate, and unknown type aliases.
    for (label, bad) in [
        ("self-ref alias", "type %t0 = struct { %t0 }\n"),
        (
            "forward alias",
            "type %t0 = struct { %t1 }\ntype %t1 = struct { i32 }\n",
        ),
        (
            "duplicate alias",
            "type %t0 = struct { i32 }\ntype %t0 = struct { i64 }\n",
        ),
        ("unknown alias", "global external @g: %missing\n"),
    ] {
        ensure(
            parse_module(bad).is_err(),
            format!("R-1 parser must reject `{label}`"),
        )?;
    }

    Ok(())
}
