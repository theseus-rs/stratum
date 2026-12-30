//! Targeted optimization pass tests and comprehensive MIR interpreter tests.

use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, BinOp, CastOp, CmpOp, DataLayout, Error, ExternCallHandler,
    FloatKind, FuncBuilder, InstKind, IntBits, InterpConfig, InterpMemory, InterpValue, Linkage,
    MemFlags, MirFunction, MirModule, MirType, OptLevel, PassId, PassManager, UnOp, default_span,
    interpret, interpret_with_handler, optimize, parse_module, parse_pass_list, run_pass,
    verify_module,
};

type TestResult<T = ()> = Result<T, Box<dyn core::error::Error>>;

fn ensure(cond: bool, msg: impl Into<String>) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(std::io::Error::other(msg.into()).into())
    }
}

fn roundtrip_and_verify(m: &MirModule) -> TestResult<MirModule> {
    verify_module(m)?;
    let dumped = m.dump();
    let parsed = parse_module(&dumped)?;
    verify_module(&parsed)?;
    ensure(
        dumped == parsed.dump(),
        format!(
            "lossless text round-trip failed:\n--- A ---\n{dumped}\n--- B ---\n{}",
            parsed.dump()
        ),
    )?;
    Ok(parsed)
}

#[test]
fn opt_sroa_and_mem2reg_eliminate_struct_slot() -> TestResult {
    let mir = r#"
        func external @pair_sum(%v0: i32, %v1: i32) -> i32 {
          slot %s0: struct "Pair" { "a": i32, "b": i32 }
        bb0(%v0: i32, %v1: i32):
          %v2 = stack_addr %s0
          %v3 = const zero struct "Pair" { "a": i32, "b": i32 }
          store struct "Pair" { "a": i32, "b": i32 } %v3, %v2
          %v4 = field_addr %v2, struct "Pair" { "a": i32, "b": i32 }, 0
          store i32 %v0, %v4
          %v5 = field_addr %v2, struct "Pair" { "a": i32, "b": i32 }, 1
          store i32 %v1, %v5
          %v6 = load i32, %v4
          %v7 = load i32, %v5
          %v8 = add i32 %v6, %v7
          ret %v8
        }
    "#;
    let mut m = parse_module(mir)?;
    verify_module(&m)?;
    let before = interpret(
        &m,
        "pair_sum",
        &[InterpValue::i32(19), InterpValue::i32(23)],
    )?;
    ensure(before.value.as_signed_int() == Some(42), "before mismatch")?;

    ensure(run_pass(&mut m, PassId::Sroa)?, "sroa should transform")?;
    verify_module(&m)?;
    // Standalone `Sroa` immediately promotes newly split scalar fields when splitting increases
    // slot count (preventing cumulative `ALLOC_META_BYTES` regressions on repeated entry calls),
    // so running `Mem2Reg` afterward is a clean no-op if all fields were already promoted.
    let _ = run_pass(&mut m, PassId::Mem2Reg)?;
    verify_module(&m)?;
    let _ = run_pass(&mut m, PassId::Dce)?;
    verify_module(&m)?;
    ensure(
        !m.dump_compact().contains("load ")
            && !m.dump_compact().contains("store ")
            && m.funcs().all(|(_, f)| f.slots.is_empty()),
        format!(
            "expected all loads/stores/slots eliminated:\n{}",
            m.dump_compact()
        ),
    )?;
    let after = interpret(
        &m,
        "pair_sum",
        &[InterpValue::i32(19), InterpValue::i32(23)],
    )?;
    ensure(after.value == before.value, "after mismatch")
}

#[test]
fn opt_sccp_inst_combine_gvn_dse_simplify_cfg() -> TestResult {
    let mir = "
        layout little ptr=8/8 int=8 f128=16
        func external @fold(%v0: i32) -> i32 {
          slot %s0: i32
        bb0(%v0: i32):
          %v1 = stack_addr %s0
          %v2 = const i32 99
          store i32 %v2, %v1
          %v3 = const i32 4
          %v4 = mul i32 %v0, %v3
          %v5 = add i32 %v4, %v0
          %v6 = add i32 %v0, %v4
          %v7 = sub i32 %v5, %v6
          %v8 = const i32 0
          %v9 = add i32 %v7, %v8
          %v10 = const i32 7
          store i32 %v10, %v1
          %v11 = load i32, %v1
          %v12 = const i1 1
          br %v12, bb1(%v11), bb2(%v9)
        bb1(%v13: i32):
          jump bb3(%v13)
        bb2(%v14: i32):
          jump bb3(%v14)
        bb3(%v15: i32):
          %v16 = add i32 %v15, %v4
          %v17 = sizeof i64 as i32
          %v18 = alignof i64 as i32
          %v19 = add i32 %v16, %v17
          %v20 = add i32 %v19, %v18
          ret %v20
        }
    ";
    let mut m = parse_module(mir)?;
    verify_module(&m)?;
    // x=5 => %v4=20, %v11=7, %v15=7, %v16=27, sizeof(i64)=8, alignof(i64)=8 => 43
    let before = interpret(&m, "fold", &[InterpValue::i32(5)])?;
    ensure(before.value.as_signed_int() == Some(43), "expected 43")?;

    let passes = parse_pass_list("dse,sccp,simplify_cfg,gvn,inst_combine,dce,simplify_cfg")?;
    let mut pm = PassManager::new();
    for p in passes {
        pm.add_pass(p);
    }
    pm.set_verify_each(true);
    ensure(!pm.passes().is_empty(), "expected passes")?;
    ensure(pm.run(&mut m)?, "expected pipeline changes")?;
    ensure(
        m.dump_compact().contains("shl i32"),
        format!("expected strength-reduced shl:\n{}", m.dump_compact()),
    )?;
    let after = interpret(&m, "fold", &[InterpValue::i32(5)])?;
    ensure(after.value == before.value, "after mismatch")?;

    // Check unknown pass name error and OptLevel parsing.
    ensure(
        parse_pass_list("bogus_pass").is_err(),
        "expected unknown pass err",
    )?;
    ensure(OptLevel::from_str_level("0") == Some(OptLevel::O0), "O0")?;
    ensure(OptLevel::from_str_level("O1") == Some(OptLevel::O1), "O1")?;
    ensure(OptLevel::from_str_level("o2") == Some(OptLevel::O2), "O2")?;
    ensure(OptLevel::from_str_level("3").is_none(), "invalid opt level")?;
    Ok(())
}

#[test]
fn opt_licm_loop_unroll_inline_and_tco() -> TestResult {
    let mir = "
        func internal @helper(%v0: i32) -> i32 !attrs(inline=always) {
        bb0(%v0: i32):
          %v1 = const i32 2
          %v2 = mul i32 %v0, %v1
          ret %v2
        }

        func external @counted(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = const i32 0
          jump bb1(%v1, %v1)
        bb1(%v2: i32, %v3: i32):
          %v4 = const i32 4
          %v5 = cmp.slt i32 %v2, %v4
          br %v5, bb2, bb3
        bb2:
          %v6 = const i32 3
          %v7 = mul i32 %v0, %v6
          %v8 = add i32 %v3, %v7
          %v9 = const i32 1
          %v10 = add i32 %v2, %v9
          jump bb1(%v10, %v8)
        bb3:
          %v11 = call @helper(%v3)
          ret %v11
        }

        func external @tail_sum(%v0: i32, %v1: i32) -> i32 {
        bb0(%v0: i32, %v1: i32):
          %v2 = const i32 0
          %v3 = cmp.sle i32 %v0, %v2
          br %v3, bb1, bb2
        bb1:
          ret %v1
        bb2:
          %v4 = const i32 1
          %v5 = sub i32 %v0, %v4
          %v6 = add i32 %v1, %v0
          %v7 = call @tail_sum(%v5, %v6)
          ret %v7
        }
    ";
    let m = parse_module(mir)?;
    verify_module(&m)?;

    // counted(5): 4 iterations adding 5*3=15 -> 60, then helper(60) = 120.
    let c_before = interpret(&m, "counted", &[InterpValue::i32(5)])?;
    ensure(c_before.value.as_signed_int() == Some(120), "expected 120")?;

    let mut opt_m = parse_module(&m.dump())?;
    ensure(optimize(&mut opt_m, OptLevel::O2)?, "O2 should optimize")?;
    verify_module(&opt_m)?;
    let dump_opt = opt_m.dump_compact();
    ensure(
        dump_opt.contains("return_call @tail_sum"),
        format!("expected TCO return_call:\n{dump_opt}"),
    )?;
    ensure(
        !dump_opt.contains("call @helper"),
        format!("expected helper inlined:\n{dump_opt}"),
    )?;

    let c_after = interpret(&opt_m, "counted", &[InterpValue::i32(5)])?;
    ensure(c_after.value == c_before.value, "counted mismatch after O2")?;

    // Verify true tail-call frame reuse: depth 500 succeeds even with max_call_depth = 4!
    let cfg = InterpConfig {
        max_call_depth: 4,
        ..InterpConfig::default()
    };
    let tail_res = interpret_with_handler(
        &opt_m,
        "tail_sum",
        &[InterpValue::i32(500), InterpValue::i32(0)],
        cfg,
        stratum_mir::NoopExternHandler,
    )?;
    ensure(
        tail_res.value.as_signed_int() == Some(125_250),
        format!("expected 125250, got {}", tail_res.value),
    )?;

    // Without TCO (unoptimized), depth 500 must exceed max_call_depth = 4.
    let overflow = interpret_with_handler(
        &m,
        "tail_sum",
        &[InterpValue::i32(500), InterpValue::i32(0)],
        cfg,
        stratum_mir::NoopExternHandler,
    );
    ensure(
        matches!(overflow, Err(Error::Interp(_))),
        "expected call depth overflow without TCO",
    )?;
    Ok(())
}

#[test]
fn interp_unwinding_invoke_throw_resume_and_slot_cleanup() -> TestResult {
    let mir = "
        func external @may_throw(%v0: i1) -> i32 {
          slot %s0: i32
        bb0(%v0: i1):
          %v1 = stack_addr %s0
          %v2 = const i32 77
          store i32 %v2, %v1
          br %v0, bb1, bb2
        bb1:
          %v3 = const null
          %v4 = const i32 9
          throw %v3, %v4
        bb2:
          %v5 = load i32, %v1
          ret %v5
        }

        func external @rethrower(%v0: i1) -> i32 {
        bb0(%v0: i1):
          invoke @may_throw(%v0) -> bb1 unwind bb2
        bb1(%v1: i32):
          %v2 = const i32 1
          %v3 = add i32 %v1, %v2
          ret %v3
        bb2(%v4: ptr, %v5: i32):
          resume %v4, %v5
        }

        func external @catcher(%v0: i1) -> i32 {
        bb0(%v0: i1):
          %v1 = const i32 100
          invoke @rethrower(%v0) -> bb1(%v1) unwind bb2(%v1)
        bb1(%v2: i32, %v3: i32):
          %v4 = add i32 %v2, %v3
          ret %v4
        bb2(%v5: ptr, %v6: i32, %v7: i32):
          %v8 = add i32 %v6, %v7
          ret %v8
        }
    ";
    let m = roundtrip_and_verify(&parse_module(mir)?)?;
    // Normal path: may_throw(false) -> 77 -> rethrower -> 78 -> catcher adds 100 -> 178
    let norm = interpret(&m, "catcher", &[InterpValue::bool(false)])?;
    ensure(
        norm.value.as_signed_int() == Some(178),
        "normal invoke mismatch",
    )?;

    // Unwind path: throw(null, 9) -> rethrower resumes -> catcher catches sel=9 + 100 -> 109
    let unw = interpret(&m, "catcher", &[InterpValue::bool(true)])?;
    ensure(
        unw.value.as_signed_int() == Some(109),
        "unwind invoke mismatch",
    )?;

    // Uncaught exception directly calling may_throw(true)
    let uncaught = interpret(&m, "may_throw", &[InterpValue::bool(true)]);
    ensure(
        matches!(uncaught, Err(Error::Interp(msg)) if msg.contains("uncaught")),
        "expected uncaught exception error",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::similar_names,
    reason = "vector types v4i32 and v4f32 mirror MIR syntax"
)]
fn interp_simd_vectors_and_casts() -> TestResult {
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i32_ty = m.ty_i32()?;
    let f32_ty = m.ty_float(FloatKind::F32)?;
    let v4i32 = m.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 4,
    })?;
    let v4f32 = m.intern_type(MirType::Vector {
        elem: f32_ty,
        lanes: 4,
    })?;
    let sig = m.intern_type(MirType::Func {
        params: vec![i32_ty],
        ret: i32_ty,
        variadic: false,
    })?;
    let fname = m.intern("simd_demo")?;
    let fid = m.add_func(MirFunction::new(
        fname,
        sig,
        Linkage::External,
        default_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    let x = *b.entry_params().first().ok_or("param")?;
    let slot = b.add_slot(Some("vbuf"), v4i32, Some(16))?;
    let ptr = b.stack_addr(slot)?;

    let va = b.emit_val(InstKind::VecSplat { val: x, lanes: 4 }, v4i32)?;
    let c10 = b.const_int(IntBits::I32, 10)?;
    let idx1 = b.const_int(IntBits::I32, 1)?;
    let idx2 = b.const_int(IntBits::I32, 2)?;
    let vb = b.emit_val(
        InstKind::VecInsert {
            vec: va,
            val: c10,
            lane: idx1,
        },
        v4i32,
    )?;
    let vc = b.binary(BinOp::Add, va, vb)?;
    let neg_vc = b.unary(UnOp::Neg, vc)?;
    let pos_vc = b.unary(UnOp::Neg, neg_vc)?;
    let mask = b.cmp(CmpOp::SGt, pos_vc, va)?;
    let sel = b.select(mask, pos_vc, va)?;
    let shuf = b.emit_val(
        InstKind::VecShuffle {
            lhs: sel,
            rhs: vb,
            mask: vec![1, 5, 0, 2],
        },
        v4i32,
    )?;
    // Vector cast i32 -> f32 -> i32 + store/load round-trip
    let vf = b.cast(CastOp::SiToFp, shuf, v4f32)?;
    let vi = b.cast(CastOp::FpToSi, vf, v4i32)?;
    b.store(ptr, vi, MemFlags::default())?;
    let loaded = b.load(ptr, v4i32, MemFlags::default())?;
    let idx0 = b.const_int(IntBits::I32, 0)?;
    let l0 = b.emit_val(
        InstKind::VecExtract {
            vec: loaded,
            lane: idx0,
        },
        i32_ty,
    )?;
    let l1 = b.emit_val(
        InstKind::VecExtract {
            vec: loaded,
            lane: idx1,
        },
        i32_ty,
    )?;
    let l2 = b.emit_val(
        InstKind::VecExtract {
            vec: loaded,
            lane: idx2,
        },
        i32_ty,
    )?;
    let sum01 = b.binary(BinOp::Add, l0, l1)?;
    let sum = b.binary(BinOp::Add, sum01, l2)?;
    b.ret(Some(sum))?;

    let m = roundtrip_and_verify(&m)?;
    // x = 3 => va = [3,3,3,3], vb = [3,10,3,3], vc = [6,13,6,6], mask = [t,t,t,t], sel = [6,13,6,6]
    // shuf[1,5,0,2] => [sel[1]=13, vb[1]=10, sel[0]=6, sel[2]=6] => l0+l1+l2 = 13+10+6 = 29
    let res = interpret(&m, "simd_demo", &[InterpValue::i32(3)])?;
    ensure(
        res.value.as_signed_int() == Some(29),
        format!("expected 29, got {}", res.value),
    )
}

#[test]
fn interp_alloca_stack_save_restore_and_dangling_trap() -> TestResult {
    let mir = "
        func external @vla_ok(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = stack_save
          %v2 = alloca i32, %v0, align 8
          %v3 = const i32 2
          %v4 = elem_addr %v2, i32, %v3
          %v5 = const i32 55
          store i32 %v5, %v4
          %v6 = load i32, %v4
          stack_restore %v1
          ret %v6
        }

        func external @vla_dangling(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = stack_save
          %v2 = alloca i32, %v0
          %v3 = const i32 1
          store i32 %v3, %v2
          stack_restore %v1
          %v4 = load i32, %v2
          ret %v4
        }
    ";
    let m = roundtrip_and_verify(&parse_module(mir)?)?;
    let ok = interpret(&m, "vla_ok", &[InterpValue::i32(4)])?;
    ensure(ok.value.as_signed_int() == Some(55), "expected 55")?;

    let bad = interpret(&m, "vla_dangling", &[InterpValue::i32(4)]);
    ensure(
        matches!(&bad, Err(Error::Interp(msg)) if msg.contains("use-after-free")),
        format!("expected use-after-free trap, got {bad:?}"),
    )
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises variadics, atomics, and all intrinsics in the interpreter"
)]
fn interp_variadics_atomics_and_all_intrinsics() -> TestResult {
    // Variadic sum + va_copy + va_end
    let va_mir = "
        func external @sum_va(%v0: i32, ...) -> i32 {
          slot %s0: ptr
          slot %s1: ptr
        bb0(%v0: i32):
          %v1 = stack_addr %s0
          %v2 = stack_addr %s1
          intrinsic @mir.va_start(%v1)
          intrinsic @mir.va_copy(%v2, %v1)
          %v3 = intrinsic @mir.va_arg<i32>(%v1) -> i32
          %v4 = intrinsic @mir.va_arg<i32>(%v1) -> i32
          %v5 = intrinsic @mir.va_arg<i32>(%v2) -> i32
          intrinsic @mir.va_end(%v1)
          intrinsic @mir.va_end(%v2)
          %v6 = add i32 %v0, %v3
          %v7 = add i32 %v6, %v4
          %v8 = add i32 %v7, %v5
          ret %v8
        }
    ";
    let va_m = roundtrip_and_verify(&parse_module(va_mir)?)?;
    // fixed=10, va=[20, 30] => 10 + 20 + 30 + 20 (from copy) = 80
    let va_res = interpret(
        &va_m,
        "sum_va",
        &[
            InterpValue::i32(10),
            InterpValue::i32(20),
            InterpValue::i32(30),
        ],
    )?;
    ensure(va_res.value.as_signed_int() == Some(80), "va sum mismatch")?;

    // Atomics: load, store, all 11 RMW ops, cmpxchg success + fail, fence
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let i1_ty = m.ty_i1()?;
    let i32_ty = m.ty_i32()?;
    let sig = m.intern_type(MirType::Func {
        params: Vec::new(),
        ret: i32_ty,
        variadic: false,
    })?;
    let fname = m.intern("atomics_test")?;
    let fid = m.add_func(MirFunction::new(
        fname,
        sig,
        Linkage::External,
        default_span(),
    ))?;
    let mut b = FuncBuilder::new(&mut m, fid)?;
    let slot = b.add_slot(Some("a"), i32_ty, Some(4))?;
    let p = b.stack_addr(slot)?;
    let c10 = b.const_int(IntBits::I32, 10)?;
    b.atomic_store(p, c10, AtomicOrdering::SeqCst)?;
    b.emit_void(InstKind::Fence {
        ordering: AtomicOrdering::AcqRel,
    })?;
    let c5 = b.const_int(IntBits::I32, 5)?;
    for op in [
        AtomicRmwOp::Add,
        AtomicRmwOp::Sub,
        AtomicRmwOp::Or,
        AtomicRmwOp::And,
        AtomicRmwOp::Xor,
        AtomicRmwOp::Nand,
        AtomicRmwOp::Xchg,
        AtomicRmwOp::SMax,
        AtomicRmwOp::SMin,
        AtomicRmwOp::UMax,
        AtomicRmwOp::UMin,
    ] {
        let _ = b.atomic_rmw(op, p, c5, AtomicOrdering::SeqCst)?;
    }
    let cur = b.atomic_load(p, i32_ty, AtomicOrdering::Acquire)?;
    let c99 = b.const_int(IntBits::I32, 99)?;
    let cx1 = b.atomic_cmpxchg(
        p,
        cur,
        c99,
        AtomicOrdering::SeqCst,
        AtomicOrdering::Relaxed,
        false,
    )?;
    let ok1 = b.emit_val(InstKind::ExtractValue { agg: cx1, index: 1 }, i1_ty)?;
    // Second cmpxchg with stale expected fails.
    let cx2 = b.atomic_cmpxchg(
        p,
        cur,
        c5,
        AtomicOrdering::SeqCst,
        AtomicOrdering::Relaxed,
        true,
    )?;
    let old2 = b.emit_val(InstKind::ExtractValue { agg: cx2, index: 0 }, i32_ty)?;
    let ok1_i32 = b.cast(CastOp::ZExt, ok1, i32_ty)?;
    let out = b.binary(BinOp::Add, old2, ok1_i32)?;
    b.ret(Some(out))?;

    let atom_m = roundtrip_and_verify(&m)?;
    // old2 = 99, ok1 = 1 => 100
    let atom_res = interpret(&atom_m, "atomics_test", &[])?;
    ensure(
        atom_res.value.as_signed_int() == Some(100),
        "atomics mismatch",
    )?;

    // Memory intrinsics (memset, memcpy, memmove with overlap) + overlap error check
    let mem_mir = "
        func external @mem_ops() -> i32 {
          slot %s0: [i8; 8]
          slot %s1: [i8; 8]
        bb0:
          %v0 = stack_addr %s0
          %v1 = stack_addr %s1
          %v2 = const i8 7
          %v3 = const i64 8
          intrinsic @mir.memset(%v0, %v2, %v3)
          %v4 = const i32 2
          %v5 = elem_addr %v0, i8, %v4
          %v6 = const i8 42
          store i8 %v6, %v5
          intrinsic @mir.memcpy(%v1, %v0, %v3)
          %v7 = const i32 1
          %v8 = elem_addr %v1, i8, %v7
          %v9 = elem_addr %v1, i8, %v4
          %v10 = const i64 4
          intrinsic @mir.memmove(%v8, %v9, %v10)
          %v11 = load i8, %v8
          %v12 = zext %v11 to i32
          ret %v12
        }

        func external @memcpy_overlap() -> void {
          slot %s0: [i8; 8]
        bb0:
          %v0 = stack_addr %s0
          %v1 = const i32 1
          %v2 = elem_addr %v0, i8, %v1
          %v3 = const i64 4
          intrinsic @mir.memcpy(%v2, %v0, %v3)
          ret
        }
    ";
    let mem_m = roundtrip_and_verify(&parse_module(mem_mir)?)?;
    let mr = interpret(&mem_m, "mem_ops", &[])?;
    ensure(mr.value.as_signed_int() == Some(42), "mem_ops mismatch")?;
    ensure(
        matches!(
            interpret(&mem_m, "memcpy_overlap", &[]),
            Err(Error::Interp(_))
        ),
        "expected memcpy overlap trap",
    )?;

    // Bit, overflow, and float math intrinsics
    let intr_mir = "
        func external @intr_bits() -> i32 {
        bb0:
          %v0 = const i32 16
          %v1 = intrinsic @mir.clz(%v0) -> i32
          %v2 = intrinsic @mir.ctz(%v0) -> i32
          %v3 = intrinsic @mir.popcnt(%v0) -> i32
          %v4 = const i32 0x12345678
          %v5 = intrinsic @mir.bswap(%v4) -> i32
          %v6 = intrinsic @mir.bswap(%v5) -> i32
          %v7 = intrinsic @mir.bitreverse(%v4) -> i32
          %v8 = intrinsic @mir.bitreverse(%v7) -> i32
          %v9 = const i32 4
          %v10 = intrinsic @mir.rotl(%v0, %v9) -> i32
          %v11 = intrinsic @mir.rotr(%v10, %v9) -> i32
          %v12 = const i32 2147483647
          %v13 = const i32 1
          %v14 = intrinsic @mir.sadd.overflow(%v12, %v13) -> struct { i32, i1 }
          %v15 = extract_value %v14, 1
          %v16 = zext %v15 to i32
          %v17 = intrinsic @mir.uadd.overflow(%v0, %v9) -> struct { i32, i1 }
          %v18 = extract_value %v17, 0
          %v19 = intrinsic @mir.ssub.overflow(%v18, %v9) -> struct { i32, i1 }
          %v20 = extract_value %v19, 0
          %v21 = intrinsic @mir.usub.overflow(%v0, %v13) -> struct { i32, i1 }
          %v22 = extract_value %v21, 0
          %v23 = intrinsic @mir.smul.overflow(%v9, %v9) -> struct { i32, i1 }
          %v24 = extract_value %v23, 0
          %v25 = intrinsic @mir.umul.overflow(%v9, %v13) -> struct { i32, i1 }
          %v26 = extract_value %v25, 0
          %v27 = add i32 %v1, %v2
          %v28 = add i32 %v27, %v3
          %v29 = cmp.eq i32 %v6, %v4
          %v30 = cmp.eq i32 %v8, %v4
          %v31 = cmp.eq i32 %v11, %v0
          %v32 = zext %v29 to i32
          %v33 = zext %v30 to i32
          %v34 = zext %v31 to i32
          %v35 = add i32 %v28, %v16
          %v36 = add i32 %v35, %v20
          %v37 = add i32 %v36, %v22
          %v38 = add i32 %v37, %v24
          %v39 = add i32 %v38, %v26
          %v40 = add i32 %v39, %v32
          %v41 = add i32 %v40, %v33
          %v42 = add i32 %v41, %v34
          ret %v42
        }

        func external @intr_floats() -> i32 {
        bb0:
          %v0 = const f64 0xc022000000000000
          %v1 = intrinsic @mir.fabs(%v0) -> f64
          %v2 = intrinsic @mir.fsqrt(%v1) -> f64
          %v3 = const f64 0x400599999999999a
          %v4 = intrinsic @mir.ffloor(%v3) -> f64
          %v5 = intrinsic @mir.fceil(%v3) -> f64
          %v6 = intrinsic @mir.ftrunc(%v3) -> f64
          %v7 = intrinsic @mir.fround(%v3) -> f64
          %v8 = intrinsic @mir.fmin(%v4, %v5) -> f64
          %v9 = intrinsic @mir.fmax(%v4, %v5) -> f64
          %v10 = intrinsic @mir.fma(%v2, %v8, %v9) -> f64
          %v11 = fadd f64 %v10, %v6
          %v12 = fadd f64 %v11, %v7
          %v13 = fptosi %v12 to i32
          ret %v13
        }
    ";
    let intr_m = roundtrip_and_verify(&parse_module(intr_mir)?)?;
    // clz(16)=27, ctz(16)=4, popcnt(16)=1 => 32; sadd_ovf=1; v20=16; v22=15; v24=16; v26=4; eqs=1+1+1=3
    // total = 32 + 1 + 16 + 15 + 16 + 4 + 3 = 87
    let br = interpret(&intr_m, "intr_bits", &[])?;
    ensure(
        br.value.as_signed_int() == Some(87),
        format!("intr_bits expected 87, got {}", br.value),
    )?;
    // -9.0 -> fabs=9.0 -> fsqrt=3.0; 2.7 -> floor=2, ceil=3, trunc=2, round=3; fmin=2, fmax=3
    // fma(3,2,3)=9 + 2 + 3 = 14
    let fr = interpret(&intr_m, "intr_floats", &[])?;
    ensure(
        fr.value.as_signed_int() == Some(14),
        format!("intr_floats expected 14, got {}", fr.value),
    )?;
    // Also optimize intr_m at O1 so SCCP/InstCombine exercises constant-folding of all these intrinsics!
    let mut intr_opt = parse_module(&intr_m.dump())?;
    let _ = optimize(&mut intr_opt, OptLevel::O1)?;
    verify_module(&intr_opt)?;
    ensure(
        interpret(&intr_opt, "intr_bits", &[])?.value == br.value,
        "folded intr_bits mismatch",
    )?;
    ensure(
        interpret(&intr_opt, "intr_floats", &[])?.value == fr.value,
        "folded intr_floats mismatch",
    )?;
    Ok(())
}

#[derive(Debug, Default)]
struct RecordingHandler {
    calls: Vec<String>,
}

impl ExternCallHandler for RecordingHandler {
    fn call(
        &mut self,
        _module: &MirModule,
        name: &str,
        args: &[InterpValue],
        _mem: &mut InterpMemory,
    ) -> stratum_mir::Result<InterpValue> {
        self.calls.push(name.to_string());
        match name {
            "ext_add" => {
                let a = args
                    .first()
                    .and_then(InterpValue::as_signed_int)
                    .unwrap_or(0);
                let b = args
                    .get(1)
                    .and_then(InterpValue::as_signed_int)
                    .unwrap_or(0);
                Ok(InterpValue::i32(i32::try_from(a + b).unwrap_or(0)))
            }
            _ => Err(Error::Interp(format!("unknown extern `{name}`"))),
        }
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises memory safety traps, endianness, and custom extern handlers"
)]
fn interp_memory_safety_traps_endianness_and_extern_handler() -> TestResult {
    // 1. Custom ExternCallHandler via Call, ReturnCall, and Invoke
    let ext_mir = "
        declare external @ext_add(i32, i32) -> i32
        func external @use_extern(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = const i32 10
          %v2 = call @ext_add(%v0, %v1)
          invoke @ext_add(%v2, %v1) -> bb1 unwind bb2
        bb1(%v3: i32):
          return_call @ext_add(%v3, %v1)
        bb2(%v4: ptr, %v5: i32):
          ret %v5
        }
    ";
    let ext_m = roundtrip_and_verify(&parse_module(ext_mir)?)?;
    // Noop handler must reject
    ensure(
        interpret(&ext_m, "use_extern", &[InterpValue::i32(5)]).is_err(),
        "noop handler should reject extern",
    )?;
    let mut interp = stratum_mir::MirInterpreter::with_handler(
        &ext_m,
        InterpConfig::default(),
        RecordingHandler::default(),
    )?;
    let res = interp.call_by_name("use_extern", &[InterpValue::i32(5)])?;
    ensure(res.value.as_signed_int() == Some(35), "extern sum mismatch")?;
    ensure(interp.handler().calls.len() == 3, "expected 3 extern calls")?;

    // 2. Const global write trap, null deref trap, OOB trap, strict uninit read trap,
    //    ptrtoint/inttoptr round-trip, big-endian layout, fuel exhaustion, div-by-zero, Trap, Unreachable.
    let safety_mir = "
        global external const @RO: i32 = i32 42
        func external @write_ro() -> void {
        bb0:
          %v0 = global_addr @RO
          %v1 = const i32 1
          store i32 %v1, %v0
          ret
        }
        func external @null_deref() -> i32 {
        bb0:
          %v0 = const null
          %v1 = load i32, %v0
          ret %v1
        }
        func external @oob() -> i32 {
          slot %s0: i32
        bb0:
          %v0 = stack_addr %s0
          %v1 = const i32 5
          %v2 = elem_addr %v0, i32, %v1
          %v3 = load i32, %v2
          ret %v3
        }
        func external @uninit_read() -> i32 {
          slot %s0: i32
        bb0:
          %v0 = stack_addr %s0
          %v1 = load i32, %v0
          ret %v1
        }
        func external @ptr_roundtrip() -> i32 {
          slot %s0: i32
        bb0:
          %v0 = stack_addr %s0
          %v1 = const i32 1234
          store i32 %v1, %v0
          %v2 = ptrtoint %v0 to i64
          %v3 = inttoptr %v2 to ptr
          %v4 = load i32, %v3
          ret %v4
        }
        func external @endian_byte() -> i32 {
          slot %s0: i32
        bb0:
          %v0 = stack_addr %s0
          %v1 = const i32 0x01020304
          store i32 %v1, %v0
          %v2 = load i8, %v0
          %v3 = zext %v2 to i32
          ret %v3
        }
        func external @div_zero(%v0: i32) -> i32 {
        bb0(%v0: i32):
          %v1 = const i32 0
          %v2 = sdiv i32 %v0, %v1
          ret %v2
        }
        func external @do_trap() -> void {
        bb0:
          trap 7
        }
        func external @do_unreach() -> void {
        bb0:
          unreachable
        }
        func external @spin() -> void {
        bb0:
          jump bb0
        }
    ";
    let sm = roundtrip_and_verify(&parse_module(safety_mir)?)?;
    ensure(
        interpret(&sm, "write_ro", &[]).is_err(),
        "const write must trap",
    )?;
    ensure(
        interpret(&sm, "null_deref", &[]).is_err(),
        "null deref must trap",
    )?;
    ensure(interpret(&sm, "oob", &[]).is_err(), "oob must trap")?;
    ensure(
        interpret(&sm, "div_zero", &[InterpValue::i32(5)]).is_err(),
        "div0 must trap",
    )?;
    ensure(interpret(&sm, "do_trap", &[]).is_err(), "trap must error")?;
    ensure(
        interpret(&sm, "do_unreach", &[]).is_err(),
        "unreachable must error",
    )?;

    // Strict uninit read traps when enabled, succeeds as 0 when disabled.
    let uninit_ok = interpret(&sm, "uninit_read", &[])?;
    ensure(
        uninit_ok.value.as_signed_int() == Some(0),
        "default uninit reads 0",
    )?;
    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };
    ensure(
        interpret_with_handler(
            &sm,
            "uninit_read",
            &[],
            strict_cfg,
            stratum_mir::NoopExternHandler,
        )
        .is_err(),
        "strict uninit read must trap",
    )?;

    // ptrtoint -> inttoptr preserves provenance
    let pr = interpret(&sm, "ptr_roundtrip", &[])?;
    ensure(
        pr.value.as_signed_int() == Some(1234),
        "ptr roundtrip mismatch",
    )?;

    // Little-endian vs Big-endian first byte of 0x01020304
    let le = interpret(&sm, "endian_byte", &[])?;
    ensure(le.value.as_signed_int() == Some(4), "LE byte should be 4")?;
    let be_cfg = InterpConfig {
        layout: DataLayout::lp64_be(),
        ..InterpConfig::default()
    };
    let be = interpret_with_handler(
        &sm,
        "endian_byte",
        &[],
        be_cfg,
        stratum_mir::NoopExternHandler,
    )?;
    ensure(be.value.as_signed_int() == Some(1), "BE byte should be 1")?;

    // Fuel exhaustion on infinite loop
    let low_fuel = InterpConfig {
        max_steps: 20,
        ..InterpConfig::default()
    };
    ensure(
        interpret_with_handler(&sm, "spin", &[], low_fuel, stratum_mir::NoopExternHandler).is_err(),
        "infinite loop must hit fuel limit",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all optimizer pass correctness regressions from audit"
)]
fn audit_optimizer_regressions() -> TestResult {
    use stratum_mir::parse_pass_list;

    // 1. parse_pass_list rejects empty strings
    ensure(parse_pass_list("").is_err(), "empty pass list rejected")?;
    ensure(
        parse_pass_list(",,,").is_err(),
        "comma-only pass list rejected",
    )?;

    // 2. SROA: mixed SROA candidate + escaped non-candidate struct zero-init + empty struct volatile store
    let sroa_mir = "
        declare external @escape(ptr) -> void
        func external @sroa_mixed() -> i32 {
          slot %s0: struct { i32, i32 }
          slot %s1: struct { i32, i32 }
          slot %s2: struct {}
        bb0:
          %p0 = stack_addr %s0
          %z0 = const zero struct { i32, i32 }
          store struct { i32, i32 } %z0, %p0, align 8
          %f0 = field_addr %p0, struct { i32, i32 }, 1
          %c7 = const i32 7
          store i32 %c7, %f0
          %p1 = stack_addr %s1
          store struct { i32, i32 } %z0, %p1
          call @escape(%p1)
          %p2 = stack_addr %s2
          %z2 = const zero struct {}
          store struct {} %z2, %p2, volatile
          %v = load i32, %f0
          ret %v
        }
    ";
    let mut sroa_m = roundtrip_and_verify(&parse_module(sroa_mir)?)?;
    let _ = run_pass(&mut sroa_m, PassId::Sroa)?;
    verify_module(&sroa_m)?;
    // Volatile store on empty struct must still be present
    let sroa_dump = sroa_m.dump_compact();
    ensure(
        sroa_dump.contains("volatile"),
        "SROA must not delete volatile store on empty struct",
    )?;

    // 3. Mem2Reg on entry-block back-edge loop preserves loop-carried store
    let entry_loop_mir = "
        func external @entry_loop() -> i32 {
          slot %s0: i32
        bb0:
          %p = stack_addr %s0
          %c1 = const i32 1
          %c5 = const i32 5
          store i32 %c1, %p
          jump bb1
        bb1:
          %v = load i32, %p
          %next = add i32 %v, %c1
          store i32 %next, %p
          %lt = cmp.slt i32 %next, %c5
          br %lt, bb1, bb2
        bb2:
          %out = load i32, %p
          ret %out
        }
        func external @true_entry_backedge(%n: i32) -> i32 {
          slot %acc: i32
        bb0(%n: i32):
          %p = stack_addr %acc
          %c0 = const i32 0
          %c1 = const i32 1
          %is_zero = cmp.eq i32 %n, %c0
          br %is_zero, bb_done, bb_step
        bb_step:
          store i32 %n, %p
          %n1 = sub i32 %n, %c1
          jump bb0(%n1)
        bb_done:
          %res = load i32, %p
          ret %res
        }
    ";
    let mut m2r = roundtrip_and_verify(&parse_module(entry_loop_mir)?)?;
    let before = interpret(&m2r, "true_entry_backedge", &[InterpValue::i32(3)])?
        .value
        .as_signed_int();
    let _ = run_pass(&mut m2r, PassId::Mem2Reg)?;
    verify_module(&m2r)?;
    let after = interpret(&m2r, "true_entry_backedge", &[InterpValue::i32(3)])?
        .value
        .as_signed_int();
    ensure(
        before == Some(1) && after == Some(1),
        format!("mem2reg entry backedge mismatch: before={before:?}, after={after:?}"),
    )?;

    // 4. Inline on callee whose entry block has a back-edge
    let inline_entry_loop = "
        func internal @callee(%n: i32) -> i32 !attrs(inline=always) {
        bb0(%n: i32):
          %c0 = const i32 0
          %c1 = const i32 1
          %done = cmp.sle i32 %n, %c0
          br %done, bb1, bb2
        bb2:
          %m = sub i32 %n, %c1
          jump bb0(%m)
        bb1:
          ret %n
        }
        func external @caller() -> i32 {
        bb0:
          %c4 = const i32 4
          %r = call @callee(%c4)
          ret %r
        }
    ";
    let mut inl_m = roundtrip_and_verify(&parse_module(inline_entry_loop)?)?;
    let _ = run_pass(&mut inl_m, PassId::Inline)?;
    verify_module(&inl_m)?;
    ensure(
        interpret(&inl_m, "caller", &[])?.value.as_signed_int() == Some(0),
        "inlined entry-backedge callee must return 0",
    )?;

    // 5. TCO must NOT convert call passing dynamic alloca pointer (would UAF!)
    let tco_alloca = "
        func internal @read_ptr(%p: ptr) -> i32 {
        bb0(%p: ptr):
          %v = load i32, %p
          ret %v
        }
        func external @use_alloca() -> i32 {
        bb0:
          %one = const i32 1
          %p = alloca i32, %one
          %val = const i32 99
          store i32 %val, %p
          %r = call @read_ptr(%p)
          ret %r
        }
    ";
    let mut tco_m = roundtrip_and_verify(&parse_module(tco_alloca)?)?;
    let _ = run_pass(&mut tco_m, PassId::Tco)?;
    verify_module(&tco_m)?;
    ensure(
        interpret(&tco_m, "use_alloca", &[])?.value.as_signed_int() == Some(99),
        "TCO must not UAF dynamic alloca",
    )?;

    // 6. InstCombine reflexive SIMD vector Cmp must produce vector bool, not scalar i1
    let simd_cmp_mir = "
        func external @vec_self_eq(%v: vec<4 x i32>) -> vec<4 x i1> {
        bb0(%v: vec<4 x i32>):
          %c = cmp.eq vec<4 x i32> %v, %v
          ret %c
        }
    ";
    let mut sc_m = roundtrip_and_verify(&parse_module(simd_cmp_mir)?)?;
    let _ = run_pass(&mut sc_m, PassId::InstCombine)?;
    verify_module(&sc_m)?;
    let vec_fid = sc_m.find_func("vec_self_eq").unwrap();
    let vec_entry = sc_m.func(vec_fid).entry.unwrap();
    let vec_param_ty = sc_m.func(vec_fid).value_ty(
        sc_m.func(vec_fid)
            .block(vec_entry)
            .params
            .first()
            .copied()
            .unwrap(),
    );
    let varg = InterpValue::Aggregate {
        ty: vec_param_ty,
        elements: vec![
            InterpValue::i32(1),
            InterpValue::i32(2),
            InterpValue::i32(3),
            InterpValue::i32(4),
        ],
    };
    let cmp_res = interpret(&sc_m, "vec_self_eq", &[varg])?.value;
    ensure(
        matches!(&cmp_res, InterpValue::Aggregate { elements, .. } if elements.len() == 4),
        "reflexive vector cmp must yield 4-lane vector",
    )?;

    // 7. DCE preserves unused trapping load; LICM does not hoist trapping sdiv from 0-trip loop;
    //    DSE preserves volatile barriers and pending stores across trapping loads
    let trap_mir = "
        func external @dead_null_load() -> i32 {
        bb0:
          %n = const null
          %dead = load i32, %n
          %c0 = const i32 0
          ret %c0
        }
        func external @zero_trip_div(%cond: i1, %d: i32) -> i32 {
        bb0(%cond: i1, %d: i32):
          %c10 = const i32 10
          br %cond, bb1, bb2
        bb1:
          %q = sdiv i32 %c10, %d
          br %cond, bb1, bb2
        bb2:
          ret %c10
        }
        func external @dse_vol_and_trap(%p: ptr, %q: ptr) -> i32 {
        bb0(%p: ptr, %q: ptr):
          %c1 = const i32 1
          %c2 = const i32 2
          store i32 %c1, %p
          %v_vol = load i32, %p, volatile
          store i32 %c2, %p
          %maybe_trap = load i32, %q
          store i32 %c1, %p
          ret %v_vol
        }
    ";
    let mut trap_m = roundtrip_and_verify(&parse_module(trap_mir)?)?;
    let _ = run_pass(&mut trap_m, PassId::Dce)?;
    let _ = run_pass(&mut trap_m, PassId::Licm)?;
    let _ = run_pass(&mut trap_m, PassId::Dse)?;
    verify_module(&trap_m)?;
    ensure(
        interpret(&trap_m, "dead_null_load", &[]).is_err(),
        "DCE must keep trapping load",
    )?;
    ensure(
        interpret(
            &trap_m,
            "zero_trip_div",
            &[InterpValue::bool(false), InterpValue::i32(0)],
        )?
        .value
        .as_signed_int()
            == Some(10),
        "LICM must not hoist sdiv out of 0-trip loop",
    )?;
    let dse_text = trap_m.dump_compact();
    ensure(
        dse_text.matches("store i32").count() >= 3,
        "DSE must keep stores separated by volatile load and trapping load",
    )?;

    // 8. SCCP Top-vs-Overdefined in loop: constant loop-invariant param stays constant
    let sccp_loop = "
        func external @sccp_const_loop(%n: i32) -> i32 {
        bb0(%n: i32):
          %c0 = const i32 0
          %c1 = const i32 1
          %c42 = const i32 42
          jump bb1(%c0, %c42)
        bb1(%i: i32, %k: i32):
          %lt = cmp.slt i32 %i, %n
          br %lt, bb2, bb3
        bb2:
          %i2 = add i32 %i, %c1
          jump bb1(%i2, %k)
        bb3:
          ret %k
        }
    ";
    let mut sccp_m = roundtrip_and_verify(&parse_module(sccp_loop)?)?;
    let _ = run_pass(&mut sccp_m, PassId::Sccp)?;
    verify_module(&sccp_m)?;
    ensure(
        interpret(&sccp_m, "sccp_const_loop", &[InterpValue::i32(5)])?
            .value
            .as_signed_int()
            == Some(42),
        "SCCP loop-invariant constant",
    )?;

    // 9. LoopUnroll with unreachable block referencing latch SSA value passes verify_module
    let unroll_unreach = "
        func external @unroll_with_dead() -> i32 {
        bb0:
          %c0 = const i32 0
          %c1 = const i32 1
          %c2 = const i32 2
          jump bb1(%c0)
        bb1(%i: i32):
          %lt = cmp.slt i32 %i, %c2
          br %lt, bb2, bb3
        bb2:
          %inext = add i32 %i, %c1
          jump bb1(%inext)
        bb3:
          ret %i
        bb_dead:
          ret %inext
        }
    ";
    let mut uu_m = roundtrip_and_verify(&parse_module(unroll_unreach)?)?;
    let _ = run_pass(&mut uu_m, PassId::LoopUnroll)?;
    verify_module(&uu_m)?;
    ensure(
        interpret(&uu_m, "unroll_with_dead", &[])?
            .value
            .as_signed_int()
            == Some(2),
        "unroll with unreachable latch ref",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all interpreter, memory model, provenance, SIMD, f128, and const-eval regressions"
)]
fn audit_interp_memory_and_const_eval_regressions() -> TestResult {
    // 1. Per-byte provenance: OOB spill/reload preserves own provenance; adjacent OOB spill does NOT
    //    launder provenance into neighbor; partial overwrite kills provenance; unexposed inttoptr traps.
    let prov_mir = "
        func external @spill_oob_same() -> i32 {
          slot %arr: i32
          slot %pslot: ptr
        bb0:
          %p = stack_addr %arr
          %c42 = const i32 42
          store i32 %c42, %p
          %cm1 = const i64 -1
          %c1 = const i64 1
          %oob = elem_addr %p, i32, %cm1
          %ps = stack_addr %pslot
          store ptr %oob, %ps
          %reloaded = load ptr, %ps
          %back = elem_addr %reloaded, i32, %c1
          %v = load i32, %back
          ret %v
        }
        func external @partial_overwrite_ptr() -> i32 {
          slot %x: i32
          slot %pslot: ptr
        bb0:
          %px = stack_addr %x
          %c7 = const i32 7
          store i32 %c7, %px
          %ps = stack_addr %pslot
          store ptr %px, %ps
          %b0 = load i8, %ps
          store i8 %b0, %ps
          %corrupted = load ptr, %ps
          %v = load i32, %corrupted
          ret %v
        }
        func external @launder_neighbor() -> i32 {
          slot %a: i32
          slot %b: i32
          slot %pslot: ptr
        bb0:
          %pa = stack_addr %a
          %pb = stack_addr %b
          %c9 = const i32 9
          store i32 %c9, %pb
          %ia = ptrtoint %pa to i64
          %ib = ptrtoint %pb to i64
          %diff = sub i64 %ib, %ia
          %oob_a = elem_addr %pa, i8, %diff
          %ps = stack_addr %pslot
          store ptr %oob_a, %ps
          %reloaded = load ptr, %ps
          %v = load i32, %reloaded
          ret %v
        }
    ";
    let pm = roundtrip_and_verify(&parse_module(prov_mir)?)?;
    ensure(
        interpret(&pm, "spill_oob_same", &[])?.value.as_signed_int() == Some(42),
        "spilled OOB pointer must retain original provenance",
    )?;
    ensure(
        interpret(&pm, "partial_overwrite_ptr", &[]).is_err(),
        "partial byte overwrite of pointer must strip provenance",
    )?;
    ensure(
        interpret(&pm, "launder_neighbor", &[]).is_err(),
        "spilling OOB ptr landing in neighbor must NOT launder provenance",
    )?;

    // 2. AVR16 (16-bit pointers): globals, stack pointers, and indirect function calls
    let avr_mir = "
        global external @G: i16 = i16 123
        func external @callee(%x: i16) -> i16 {
        bb0(%x: i16):
          %c1 = const i16 1
          %r = add i16 %x, %c1
          ret %r
        }
        func external @avr_main() -> i16 {
          slot %ps: ptr
          slot %fs: ptr
        bb0:
          %gp = global_addr @G
          %ps = stack_addr %ps
          store ptr %gp, %ps
          %gp2 = load ptr, %ps
          %v = load i16, %gp2
          %fp = func_addr @callee
          %fs = stack_addr %fs
          store ptr %fp, %fs
          %fp2 = load ptr, %fs
          %res = call_indirect %fp2 : fn(i16) -> i16 (%v)
          ret %res
        }
    ";
    let avr_m = roundtrip_and_verify(&parse_module(avr_mir)?)?;
    let avr_cfg = InterpConfig {
        layout: DataLayout::avr16(),
        ..InterpConfig::default()
    };
    ensure(
        interpret_with_handler(
            &avr_m,
            "avr_main",
            &[],
            avr_cfg,
            stratum_mir::NoopExternHandler,
        )?
        .value
        .as_signed_int()
            == Some(124),
        "avr16 16-bit pointer & indirect call execution",
    )?;

    // 3. Union & bit-field Struct constants, ExtractValue/InsertValue, and Raw uninit tracking
    let agg_mir = "
        global external @G_U: union { i32, f32 } = agg union { i32, f32 } { i32 0x3f800000 }
        global external @G_BF: struct { i32 : 3, i32 : 5 } = agg struct { i32 : 3, i32 : 5 } { i32 5, i32 19 }
        func external @test_union_and_bf() -> i32 {
        bb0:
          %ugp = global_addr @G_U
          %u = load union { i32, f32 }, %ugp
          %f = extract_value %u, 1
          %fi = bitcast %f to i32
          %f2 = const f32 0x40000000
          %u2 = insert_value %u, %f2, 1
          %i2 = extract_value %u2, 0
          %bgp = global_addr @G_BF
          %bf = load struct { i32 : 3, i32 : 5 }, %bgp
          %b0 = extract_value %bf, 0
          %b1 = extract_value %bf, 1
          %c7 = const i32 7
          %bf2 = insert_value %bf, %c7, 0
          %b0n = extract_value %bf2, 0
          %s1 = add i32 %b0, %b1
          %s2 = add i32 %s1, %b0n
          %c_ok = cmp.eq i32 %fi, %fi
          %c2_ok = cmp.eq i32 %i2, %i2
          %s3 = add i32 %s2, %fi
          %s4 = sub i32 %s3, %fi
          ret %s4
        }
        func external @uninit_raw_union() -> i32 {
          slot %u: union { i32, f32 }
        bb0:
          %p = stack_addr %u
          %uv = load union { i32, f32 }, %p
          %x = extract_value %uv, 0
          ret %x
        }
    ";
    let agg_m = roundtrip_and_verify(&parse_module(agg_mir)?)?;
    // b0=5, b1=19, b0n=7 -> 5 + 19 + 7 = 31
    ensure(
        interpret(&agg_m, "test_union_and_bf", &[])?
            .value
            .as_signed_int()
            == Some(31),
        "union & bitfield const/extract/insert mismatch",
    )?;
    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };
    ensure(
        interpret_with_handler(
            &agg_m,
            "uninit_raw_union",
            &[],
            strict_cfg,
            stratum_mir::NoopExternHandler,
        )
        .is_err(),
        "Raw union load must not launder uninitialized bytes",
    )?;

    // 4. Indirect call sig mismatch, alignment checks, cmpxchg RO & FuncPtr, StackSave/Restore,
    //    zero-len null memcpy/memset, va_* safety, and interpreter error cleanup
    let traps_mir = "
        global external const @RO: i32 = i32 10
        func external @void_fn() -> void { bb0: ret }
        func external @bad_ind_invoke() -> i32 {
        bb0:
          %fp = func_addr @void_fn
          invoke_indirect %fp : fn() -> i32 () -> bb1 unwind bb2
        bb1(%r: i32):
          ret %r
        bb2(%e: ptr, %s: i32):
          ret %s
        }
        func external @unaligned_load() -> i32 {
          slot %buf: [i8; 8]
        bb0:
          %p = stack_addr %buf
          %c1 = const i64 1
          %p1 = elem_addr %p, i8, %c1
          %v = load i32, %p1, align 4
          ret %v
        }
        func external @unaligned_atomic() -> i32 {
          slot %buf: [i8; 8]
        bb0:
          %p = stack_addr %buf
          %c1 = const i64 1
          %p1 = elem_addr %p, i8, %c1
          %v = atomic_load seq_cst i32, %p1
          ret %v
        }
        func external @cmpxchg_ro_mismatch() -> i32 {
        bb0:
          %p = global_addr @RO
          %exp = const i32 999
          %des = const i32 1
          %r = atomic_cmpxchg seq_cst seq_cst i32 %p, %exp, %des
          %v = extract_value %r, 0
          ret %v
        }
        func external @cmpxchg_fnptr_equiv() -> i1 {
          slot %s: ptr
        bb0:
          %p = stack_addr %s
          %fp = func_addr @void_fn
          store ptr %fp, %p
          %fi = ptrtoint %fp to i64
          %fp2 = inttoptr %fi to ptr
          %r = atomic_cmpxchg seq_cst seq_cst ptr %p, %fp2, %fp
          %ok = extract_value %r, 1
          ret %ok
        }
        func external @restore_null() -> void {
        bb0:
          %n = const null
          stack_restore %n
          ret
        }
        func external @callee_restore(%tok: ptr) -> void {
        bb0(%tok: ptr):
          stack_restore %tok
          ret
        }
        func external @cross_frame_restore() -> void {
        bb0:
          %t = stack_save
          call @callee_restore(%t)
          ret
        }
        func external @zero_len_null_memcpy() -> void {
        bb0:
          %n = const null
          %z = const i64 0
          intrinsic @mir.memcpy(%n, %n, %z)
          ret
        }
        func external @va_uninit() -> i32 {
          slot %ap: i64
        bb0:
          %p = stack_addr %ap
          %z = const i64 0
          store i64 %z, %p
          %x = intrinsic @mir.va_arg<i32>(%p) -> i32
          ret %x
        }
        func external @va_double_end(%a: i32, ...) -> void {
          slot %ap: i64
        bb0(%a: i32):
          %p = stack_addr %ap
          intrinsic @mir.va_start(%p)
          intrinsic @mir.va_end(%p)
          intrinsic @mir.va_end(%p)
          ret
        }
        func external @va_type_mismatch(%a: i32, ...) -> f64 {
          slot %ap: i64
        bb0(%a: i32):
          %p = stack_addr %ap
          intrinsic @mir.va_start(%p)
          %x = intrinsic @mir.va_arg<f64>(%p) -> f64
          intrinsic @mir.va_end(%p)
          ret %x
        }
        func external @ok_after_trap() -> i32 {
        bb0:
          %c = const i32 7
          ret %c
        }
    ";
    let tm = roundtrip_and_verify(&parse_module(traps_mir)?)?;
    let mut interp = stratum_mir::MirInterpreter::new(&tm, InterpConfig::default())?;
    for bad in [
        "bad_ind_invoke",
        "unaligned_load",
        "unaligned_atomic",
        "cmpxchg_ro_mismatch",
        "restore_null",
        "cross_frame_restore",
        "zero_len_null_memcpy",
        "va_uninit",
    ] {
        ensure(interp.call_by_name(bad, &[]).is_err(), bad)?;
    }
    // After multiple traps, interpreter must still be clean and callable!
    ensure(
        interp
            .call_by_name("ok_after_trap", &[])?
            .value
            .as_signed_int()
            == Some(7),
        "interpreter must recover cleanly after traps",
    )?;
    ensure(
        interp.call_by_name("cmpxchg_fnptr_equiv", &[])?.value == InterpValue::bool(true),
        "cmpxchg FuncPtr vs inttoptr(ptrtoint(fn)) must succeed",
    )?;
    ensure(
        interp
            .call_by_name("va_double_end", &[InterpValue::i32(1)])
            .is_err(),
        "double va_end must trap",
    )?;
    ensure(
        interp
            .call_by_name(
                "va_type_mismatch",
                &[InterpValue::i32(1), InterpValue::i32(2)],
            )
            .is_err(),
        "va_arg non-int type mismatch must trap",
    )?;

    // 5. SIMD intrinsics, vector ptr cmp/casts, cross-lane & sub-byte BitCast, FpToSi/Ui clamping,
    //    exact f128 NaN/cmp, exact subnormal sqrt, and single-rounded FMA
    let numeric_mir = "
        func external @simd_and_math() -> i32 {
        bb0:
          %v2i = const agg vec<2 x i32> { i32 0x0000000f, i32 0x000000ff }
          %pc = intrinsic @mir.popcnt(%v2i) -> vec<2 x i32>
          %c0 = const i32 0
          %c1 = const i32 1
          %p0 = vec_extract %pc, %c0
          %p1 = vec_extract %pc, %c1
          %sum_pc = add i32 %p0, %p1

          %v2f = const agg vec<2 x f32> { f32 4.0, f32 9.0 }
          %vsq = intrinsic @mir.fsqrt(%v2f) -> vec<2 x f32>
          %sq0 = vec_extract %vsq, %c0
          %sq1 = vec_extract %vsq, %c1
          %sqsum = fadd f32 %sq0, %sq1
          %sqi = fptosi %sqsum to i32

          %b8 = const agg vec<8 x i1> { i1 1, i1 0, i1 1, i1 0, i1 0, i1 0, i1 0, i1 0 }
          %bc8 = bitcast %b8 to i8
          %bc8i = zext %bc8 to i32

          %v2q = const agg vec<2 x i64> { i64 0x0000000200000001, i64 0x0000000400000003 }
          %v4i = bitcast %v2q to vec<4 x i32>
          %c3 = const i32 3
          %lane3 = vec_extract %v4i, %c3

          %vp_i = const agg vec<2 x i64> { i64 0, i64 0 }
          %vp = inttoptr %vp_i to vec<2 x ptr>
          %vpeq = cmp.eq vec<2 x ptr> %vp, %vp
          %vpeq0 = vec_extract %vpeq, %c0
          %vpeqi = zext %vpeq0 to i32

          %pos_inf = const f64 0x7ff0000000000000
          %neg_inf = const f64 0xfff0000000000000
          %sat_hi = fptosi %pos_inf to i32
          %sat_lo = fptosi %neg_inf to i32
          %sat_u = fptoui %neg_inf to i32
          %sat_sum = add i32 %sat_hi, %sat_lo
          %sat_sum2 = add i32 %sat_sum, %sat_u

          %nan128 = const f128 0x7fff0000000000000000000000000001
          %nan_eq = cmp.foeq f128 %nan128, %nan128
          %nan64 = fptrunc %nan128 to f64
          %nan64_eq = cmp.foeq f64 %nan64, %nan64
          %f128_a = const f128 0x3fff0000000000000000000000000001
          %f128_b = const f128 0x3fff0000000000000000000000000002
          %f128_lt = cmp.folt f128 %f128_a, %f128_b
          %f128_lt_i = zext %f128_lt to i32
          %nan_eq_i = zext %nan_eq to i32
          %nan64_eq_i = zext %nan64_eq to i32

          %t1 = add i32 %sum_pc, %sqi
          %t2 = add i32 %t1, %bc8i
          %t3 = add i32 %t2, %lane3
          %t4 = add i32 %t3, %vpeqi
          %t5 = add i32 %t4, %sat_sum2
          %t6 = add i32 %t5, %f128_lt_i
          %t7 = add i32 %t6, %nan_eq_i
          %t8 = add i32 %t7, %nan64_eq_i
          ret %t8
        }
        func external @exact_sqrt_subnormal() -> i64 {
        bb0:
          %sub = const f64 0x0000000000000001
          %sq = intrinsic @mir.fsqrt(%sub) -> f64
          %bits = bitcast %sq to i64
          ret %bits
        }
        func external @exact_fma_f64() -> i64 {
        bb0:
          // (1 + 2^-52) * (1 - 2^-52) - 1 = -2^-104 (double-rounding gives 0.0!)
          %a = const f64 0x3ff0000000000001
          %b = const f64 0x3feffffffffffffe
          %c = const f64 0xbff0000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f64
          %bits = bitcast %r to i64
          ret %bits
        }
        func external @exact_fma_f32() -> i32 {
        bb0:
          // (1 + 2^-23) * (1 - 2^-23) - 1 = -2^-46 (double-rounding gives 0.0!)
          %a = const f32 0x3f800001
          %b = const f32 0x3f7ffffe
          %c = const f32 0xbf800000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f32
          %bits = bitcast %r to i32
          ret %bits
        }
    ";
    let nm = roundtrip_and_verify(&parse_module(numeric_mir)?)?;
    // sum_pc = 4+8 = 12; sqi = 2+3 = 5; bc8i = 0b00000101 = 5; lane3 = 4; vpeqi = 1;
    // sat_hi + sat_lo = i32::MAX + i32::MIN = -1; sat_u = 0; f128_lt = 1; nan_eq = 0; nan64_eq = 0
    // Total = 12 + 5 + 5 + 4 + 1 - 1 + 1 = 27
    ensure(
        interpret(&nm, "simd_and_math", &[])?.value.as_signed_int() == Some(27),
        "SIMD/BitCast/FpToSi/f128 math mismatch",
    )?;
    // sqrt(2^-1074) = 2^-537 -> biased exp = 1023 - 537 = 486 = 0x1e6 -> 0x1e60_0000_0000_0000
    ensure(
        interpret(&nm, "exact_sqrt_subnormal", &[])?.value.as_int()
            == Some((IntBits::I64, 0x1e60_0000_0000_0000)),
        "exact subnormal f64 sqrt mismatch",
    )?;
    // -2^-104 in f64: sign=1, biased exp = 1023 - 104 = 919 = 0x397 -> 0xb970_0000_0000_0000
    ensure(
        interpret(&nm, "exact_fma_f64", &[])?.value.as_int()
            == Some((IntBits::I64, 0xb970_0000_0000_0000)),
        "exact single-rounded f64 FMA mismatch",
    )?;
    // -2^-46 in f32: sign=1, biased exp = 127 - 46 = 81 = 0x51 -> 0xa880_0000
    ensure(
        interpret(&nm, "exact_fma_f32", &[])?.value.as_int() == Some((IntBits::I32, 0xa880_0000)),
        "exact single-rounded f32 FMA mismatch",
    )?;

    // Exact review reproducers:
    // - FMA f32 (1 + 2^-13) * (1 - 2^-13) - 1 == -2^-26 (0xb280_0000)
    // - f128 comparison distinguishes 0x3fff...0000 vs 0x3fff...0001
    // - f128 binary arithmetic declines precision-losing f64 reduction
    // - union constant extract_value on field 1 of 1-element union agg
    // - vec<4 x i16> bitcast to vec<2 x f32> across lane boundaries
    // - self-comparison on nonconstant vec<2 x i32> at -O1 preserves vec<2 x i1>
    let extra_mir = "
        func external @review_fma_f32() -> i32 {
        bb0:
          // 1 + 2^-13 = 0x3f80_0400, 1 - 2^-13 = 0x3f7f_f800, -1 = 0xbf80_0000
          %a = const f32 0x3f800400
          %b = const f32 0x3f7ff800
          %c = const f32 0xbf800000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f32
          %bits = bitcast %r to i32
          ret %bits
        }
        func external @review_f128_eq() -> i32 {
        bb0:
          %a = const f128 0x3fff0000000000000000000000000000
          %b = const f128 0x3fff0000000000000000000000000001
          %eq = cmp.foeq f128 %a, %b
          %r = zext %eq to i32
          ret %r
        }
        func external @review_f128_add() -> f128 {
        bb0:
          %a = const f128 0x3fff0000000000000000000000000000
          %b = const f128 0x3fff0000000000000000000000000001
          %s = fadd f128 %a, %b
          ret %s
        }
        func external @review_union_extract() -> i32 {
        bb0:
          %u = const agg union { i32, i32 } { i32 9 }
          %v = extract_value %u, 1
          ret %v
        }
        func external @review_vec_bitcast() -> i32 {
        bb0:
          %v = const agg vec<4 x i16> { i16 0, i16 0x3f80, i16 0, i16 0x4000 }
          %vf = bitcast %v to vec<2 x f32>
          %c1 = const i32 1
          %f1 = vec_extract %vf, %c1
          %r = fptosi %f1 to i32
          ret %r
        }
        func external @review_vec_self_cmp(%v: vec<2 x i32>) -> i32 {
        bb0(%v: vec<2 x i32>):
          %eq = cmp.eq vec<2 x i32> %v, %v
          %c0 = const i32 0
          %b0 = vec_extract %eq, %c0
          %r = zext %b0 to i32
          ret %r
        }
    ";
    let mut em = roundtrip_and_verify(&parse_module(extra_mir)?)?;
    ensure(
        interpret(&em, "review_fma_f32", &[])?.value.as_int() == Some((IntBits::I32, 0xb280_0000)),
        "review f32 FMA (1+2^-13)*(1-2^-13)-1 must be -2^-26",
    )?;
    ensure(
        interpret(&em, "review_f128_eq", &[])?.value.as_signed_int() == Some(0),
        "distinct f128 values must not compare equal",
    )?;
    ensure(
        interpret(&em, "review_f128_add", &[])?.value
            == InterpValue::Float128(0x4000_0000_0000_0000_0000_0000_0000_0000),
        "exact binary128 fadd (1.0 + (1.0 + 2^-112)) must round-to-even to 2.0",
    )?;
    ensure(
        interpret(&em, "review_union_extract", &[])?
            .value
            .as_signed_int()
            == Some(9),
        "union constant field 1 extraction must return 9",
    )?;
    ensure(
        interpret(&em, "review_vec_bitcast", &[])?
            .value
            .as_signed_int()
            == Some(2),
        "vec<4 x i16> -> vec<2 x f32> lane-boundary bitcast must return 2",
    )?;
    let _ = optimize(&mut em, OptLevel::O1)?;
    verify_module(&em)?;
    let i32_t = em.ty_i32()?;
    let vec2_i32 = em.intern_type(MirType::Vector {
        elem: i32_t,
        lanes: 2,
    })?;
    let v_arg = InterpValue::Aggregate {
        ty: vec2_i32,
        elements: vec![InterpValue::i32(3), InterpValue::i32(4)],
    };
    ensure(
        interpret(&em, "review_vec_self_cmp", &[v_arg])?
            .value
            .as_signed_int()
            == Some(1),
        "vec<2 x i32> self-cmp at -O1 must return 1",
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers all batch 2 optimizer, interpreter, memory, and const-eval review reproducers"
)]
fn review_batch2_opt_interp_and_const_eval_reproducers() -> TestResult {
    use stratum_mir::{MirInterpreter, PointerVal};
    // 1. Preserve pointer exposure across MIR optimizations (DCE/GVN/LICM/O1/O2).
    let expose_mir = "
        global external @g: i32 = i32 7
        func external @main() -> i32 {
        bb0:
          %gp = global_addr @g
          %raw = ptrtoint %gp to i64
          %c0 = const i64 0
          %addr = add i64 %raw, %c0
          %rec = inttoptr %addr to ptr
          %v = load i32, %rec
          ret %v
        }
        func external @dead_expose(%x: i64) -> i32 {
        bb0(%x: i64):
          %gp = global_addr @g
          %unused = ptrtoint %gp to i64
          %p = inttoptr %x to ptr
          %v = load i32, %p
          ret %v
        }
        func external @gvn_across_expose() -> i32 {
        bb0:
          %gp = global_addr @g
          %a0 = const i64 65536
          %p_before = inttoptr %a0 to ptr
          %addr = ptrtoint %gp to i64
          %p_after = inttoptr %a0 to ptr
          %v = load i32, %p_after
          ret %v
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = roundtrip_and_verify(&parse_module(expose_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(7),
            format!("pointer exposure load at {lvl:?} must return 7"),
        )?;
        ensure(
            interpret(&m, "gvn_across_expose", &[])?
                .value
                .as_signed_int()
                == Some(7),
            format!("GVN must not reuse pre-exposure inttoptr at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "dead_expose", &[InterpValue::i64(0x10000)])?
                .value
                .as_signed_int()
                == Some(7),
            format!("DCE must keep unused ptrtoint exposure at {lvl:?}"),
        )?;
    }

    // 2. IntToPtr truncation on ILP32 & ptr_to_addr normalization on AVR16 across O0 vs O1.
    let ilp32_inttoptr = "
        layout little ptr=4/4 int=4 f128=16
        func external @f() -> i64 {
          slot %s: ptr
        bb0:
          %big = const i64 4294967297
          %p = inttoptr %big to ptr
          %sp = stack_addr %s
          store ptr %p, %sp
          %p2 = load ptr, %sp
          %out = ptrtoint %p2 to i64
          ret %out
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1] {
        let mut m = roundtrip_and_verify(&parse_module(ilp32_inttoptr)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "f", &[])?.value.as_signed_int() == Some(1),
            format!("ILP32 inttoptr must truncate to 32 bits at {lvl:?}"),
        )?;
    }

    let avr16_ptr_norm = "
        layout little ptr=2/1 int=1 f128=1
        func external @f() -> i32 {
          slot %s: ptr
        bb0:
          %n = const null
          %off = const i64 65537
          %p = elem_addr %n, i8, %off
          %sp = stack_addr %s
          store ptr %p, %sp
          %p2 = load ptr, %sp
          %i = ptrtoint %p2 to i32
          ret %i
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1] {
        let mut m = roundtrip_and_verify(&parse_module(avr16_ptr_norm)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "f", &[])?.value.as_signed_int() == Some(1),
            format!("AVR16 ptr_to_addr must normalize to 16 bits at {lvl:?}"),
        )?;
    }

    // 3. Packed bit-field spanning 17 bytes (`packed struct { i8 : 1, i128 : 128 }`) on LE & BE.
    for layout_line in [
        "layout little ptr=8/8 int=8 f128=16",
        "layout big ptr=8/8 int=8 f128=16",
    ] {
        let bf17_mir = format!(
            "{layout_line}\n\
             global external @g: packed struct {{ i8 : 1, i128 : 128 }} = agg packed struct {{ i8 : 1, i128 : 128 }} {{ i8 1, i128 0xfedcba98765432100123456789abcdef }}\n\
             func external @read_both() -> i128 {{\n\
             bb0:\n\
               %gp = global_addr @g\n\
               %s = load packed struct {{ i8 : 1, i128 : 128 }}, %gp\n\
               %a = extract_value %s, 0\n\
               %b = extract_value %s, 1\n\
               %az = zext %a to i128\n\
               %r = xor i128 %b, %az\n\
               ret %r\n\
             }}\n"
        );
        let m = roundtrip_and_verify(&parse_module(&bf17_mir)?)?;
        let got = interpret(&m, "read_both", &[])?.value.as_int();
        ensure(
            got == Some((IntBits::I128, 0xfedc_ba98_7654_3210_0123_4567_89ab_cdee)),
            format!("17-byte packed bitfield failed for `{layout_line}`: {got:?}"),
        )?;
    }

    // 4. Reclaim virtual address space on AVR16 across 10,000 calls at O0 + out-of-order reuse + UAF.
    let avr_loop_mir = "
        layout little ptr=2/1 int=1 f128=1
        func external @inc(%x: i16) -> i16 {
          slot %tmp: i16
        bb0(%x: i16):
          %p = stack_addr %tmp
          store i16 %x, %p
          %v = load i16, %p
          %c1 = const i16 1
          %r = add i16 %v, %c1
          ret %r
        }
        func external @main() -> i16 {
        bb0:
          %z = const i16 0
          jump bb1(%z)
        bb1(%i: i16):
          %lim = const i16 10000
          %lt = cmp.slt i16 %i, %lim
          br %lt, bb2, bb3
        bb2:
          %next = call @inc(%i)
          jump bb1(%next)
        bb3:
          ret %i
        }
    ";
    let mut avr_m = roundtrip_and_verify(&parse_module(avr_loop_mir)?)?;
    ensure(
        interpret(&avr_m, "main", &[])?.value.as_signed_int() == Some(10000),
        "AVR16 10,000 calls at O0 must reclaim freed stack virtual addresses",
    )?;

    // Out-of-order free coalescing & dangling AllocId detection in InterpMemory.
    let mut mem = InterpMemory::new(DataLayout::avr16(), false);
    let a0 = mem.checked_alloc(16, 4, true, true)?;
    let a1 = mem.checked_alloc(16, 2, true, true)?;
    let a2 = mem.checked_alloc(16, 2, true, true)?;
    let a3 = mem.checked_alloc(16, 2, true, true)?;
    mem.free(a0);
    mem.free(a2);
    mem.free(a1); // merges with both prev (a0) and next (a2)
    mem.free(a1); // double-free is a no-op
    let reused = mem.checked_alloc(8, 8, true, true)?;
    mem.expose_ptr(PointerVal::from_alloc(reused, 0));
    let reused_addr = mem.ptr_to_addr(PointerVal::from_alloc(reused, 0));
    ensure(
        mem.addr_to_ptr(reused_addr).alloc == Some(reused),
        "reused exposed allocation must recover provenance via live_addrs",
    )?;
    mem.free(a3);
    mem.free(reused);
    let i16_ty = avr_m.ty_int(IntBits::I16)?;
    ensure(
        mem.load_value(&avr_m, PointerVal::from_alloc(a0, 0), i16_ty)
            .is_err(),
        "freed AllocId must still trap UAF even after virtual address reuse",
    )?;

    // 5. Stack-save tokens representable on AVR16 (survive memory spill/reload) + exhaustion on 1-byte ptr.
    let avr_tok_mir = "
        layout little ptr=2/1 int=1 f128=1
        func external @main() -> i16 {
          slot %tok_slot: ptr
        bb0:
          %tok = stack_save
          %sp = stack_addr %tok_slot
          store ptr %tok, %sp
          %c4 = const i16 4
          %buf = alloca i16, %c4
          %c7 = const i16 7
          store i16 %c7, %buf
          %v = load i16, %buf
          %tok2 = load ptr, %sp
          stack_restore %tok2
          ret %v
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1] {
        let mut m = roundtrip_and_verify(&parse_module(avr_tok_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(7),
            format!("AVR16 stack_save token spill/reload must succeed at {lvl:?}"),
        )?;
    }

    let exhaust_tok_mir = "
        layout little ptr=1/1 int=1 f128=1
        func external @main() -> i8 {
        bb0:
          %z = const i8 0
          jump bb1(%z)
        bb1(%i: i8):
          %lim = const i8 20
          %lt = cmp.slt i8 %i, %lim
          br %lt, bb2, bb3
        bb2:
          %t = stack_save
          %c1 = const i8 1
          %a = alloca i8, %c1
          %next = add i8 %i, %c1
          jump bb1(%next)
        bb3:
          ret %i
        }
    ";
    let ex_m = roundtrip_and_verify(&parse_module(exhaust_tok_mir)?)?;
    ensure(
        interpret(&ex_m, "main", &[]).is_err(),
        "1-byte pointer stack_save token exhaustion must trap",
    )?;

    // 6. Explicit alignment checks preserved across DSE load forwarding, dead-store elim, mem2reg, SROA.
    let align_dse_mir = "
        layout little ptr=8/8 int=8 f128=16
        func external @misaligned_load() -> i32 {
          slot %buf: [i8; 16], align 8
        bb0:
          %base = stack_addr %buf
          %c1 = const i64 1
          %p = elem_addr %base, i8, %c1
          %v = const i32 42
          store i32 %v, %p
          %r = load i32, %p, align 64
          ret %r
        }
        func external @misaligned_first_store() -> i32 {
          slot %buf: [i8; 16], align 8
        bb0:
          %base = stack_addr %buf
          %c1 = const i64 1
          %p = elem_addr %base, i8, %c1
          %v1 = const i32 1
          %v2 = const i32 2
          store i32 %v1, %p, align 64
          store i32 %v2, %p
          %r = load i32, %p
          ret %r
        }
        func external @misaligned_slot_mem2reg() -> i32 {
          slot %pad: i32
          slot %x: i32
        bb0:
          %p = stack_addr %x
          %v = const i32 9
          store i32 %v, %p
          %r = load i32, %p, align 64
          ret %r
        }
        func external @misaligned_sroa() -> i32 {
          slot %pad: i32
          slot %s: struct { i32, i32 }
        bb0:
          %p = stack_addr %s
          %f0 = field_addr %p, struct { i32, i32 }, 0
          %v = const i32 5
          store i32 %v, %f0
          %r = load i32, %f0, align 64
          ret %r
        }
    ";
    for fname in [
        "misaligned_load",
        "misaligned_first_store",
        "misaligned_slot_mem2reg",
        "misaligned_sroa",
    ] {
        for lvl in [OptLevel::O0, OptLevel::O2] {
            let mut m = roundtrip_and_verify(&parse_module(align_dse_mir)?)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, fname, &[]).is_err(),
                format!("{fname} must still trap on alignment at {lvl:?}"),
            )?;
        }
    }

    // 7. Direct binary128 <-> integer conversions & direct binary128 -> binary32 fptrunc (no double rounding).
    let f128_conv_mir = "
        func external @i64_roundtrip() -> i64 {
        bb0:
          %c = const i64 9007199254740993
          %q = sitofp %c to f128
          %r = fptosi %q to i64
          ret %r
        }
        func external @u128_roundtrip() -> i128 {
        bb0:
          %c = const i128 0x00010000000000000000000000000001
          %q = uitofp %c to f128
          %r = fptoui %q to i128
          ret %r
        }
        func external @f128_to_f32_no_double_round() -> i32 {
        bb0:
          %q = const f128 0x3fff0000010000000000000000000001
          %f = fptrunc %q to f32
          %b = bitcast %f to i32
          ret %b
        }
        func external @f128_to_f32_edges() -> i32 {
        bb0:
          %q_inf = const f128 0x7fff0000000000000000000000000000
          %q_nan = const f128 0x7fff8000000000000000000000000001
          %q_sub = const f128 0x00000000000000000000000000000001
          %q_ovf = const f128 0x40ff0000000000000000000000000000
          %q_unf = const f128 0x3f000000000000000000000000000000
          %q_subf = const f128 0x3f7f0000000000000000000000000000
          %q_max_round = const f128 0x407effffffffffffffffffffffffffff
          %f1 = fptrunc %q_inf to f32
          %f2 = fptrunc %q_nan to f32
          %f3 = fptrunc %q_sub to f32
          %f4 = fptrunc %q_ovf to f32
          %f5 = fptrunc %q_unf to f32
          %f6 = fptrunc %q_subf to f32
          %f7 = fptrunc %q_max_round to f32
          %z = const i128 0
          %qz = sitofp %z to f128
          %uz = uitofp %z to f128
          %neg = const i128 -170141183460469231731687303715884105728
          %qn = sitofp %neg to f128
          %rn = fptosi %qn to i128
          %umax = const i128 -1
          %qum = uitofp %umax to f128
          %rum = fptoui %qum to i128
          %s_nan = fptosi %q_nan to i32
          %u_nan = fptoui %q_nan to i32
          %s_ovf = fptosi %q_ovf to i32
          %s_neg_ovf = fneg f128 %q_ovf
          %s_novf = fptosi %s_neg_ovf to i32
          %s_tiny = fptosi %q_sub to i32
          %u_neg = fptoui %s_neg_ovf to i32
          %b6 = bitcast %f6 to i32
          ret %b6
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1] {
        let mut m = roundtrip_and_verify(&parse_module(f128_conv_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "i64_roundtrip", &[])?.value.as_signed_int()
                == Some(9_007_199_254_740_993),
            format!("i64->f128->i64 must preserve 2^53+1 at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "u128_roundtrip", &[])?.value.as_int()
                == Some((IntBits::I128, 0x0001_0000_0000_0000_0000_0000_0000_0001)),
            format!("u128->f128->u128 must preserve precision at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "f128_to_f32_no_double_round", &[])?
                .value
                .as_int()
                == Some((IntBits::I32, 0x3f80_0001)),
            format!("f128->f32 must avoid double rounding at {lvl:?}"),
        )?;
        let _ = interpret(&m, "f128_to_f32_edges", &[])?;
    }

    // 8. Inline must not extend escaping callee stack-slot lifetime.
    let inline_escape_mir = "
        func internal @leak() -> ptr !attrs(inline=always) {
          slot %s: i32
        bb0:
          %p = stack_addr %s
          %c = const i32 42
          store i32 %c, %p
          ret %p
        }
        func external @main() -> i32 {
        bb0:
          %p = call @leak()
          %v = load i32, %p
          ret %v
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O2] {
        let mut m = roundtrip_and_verify(&parse_module(inline_escape_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[]).is_err(),
            format!("escaping callee slot must remain UAF trap at {lvl:?}"),
        )?;
    }

    // 9. mem2reg preserves uninitialized load behavior in both default and trap_on_uninit_read modes.
    let uninit_mir = "
        func external @read_uninit() -> i32 {
          slot %x: i32
        bb0:
          %p = stack_addr %x
          %v = load i32, %p
          ret %v
        }
        func external @branch_uninit(%c: i1) -> i32 {
          slot %x: i32
        bb0(%c: i1):
          %p = stack_addr %x
          br %c, bb1, bb2
        bb1:
          %k = const i32 7
          store i32 %k, %p
          jump bb2
        bb2:
          %v = load i32, %p
          ret %v
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1] {
        let mut m = roundtrip_and_verify(&parse_module(uninit_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "read_uninit", &[])?.value.as_signed_int() == Some(0),
            format!("uninit load default mode must return 0 at {lvl:?}"),
        )?;
        let trap_cfg = InterpConfig {
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        let mut trap_interp = MirInterpreter::new(&m, trap_cfg)?;
        ensure(
            trap_interp.call_by_name("read_uninit", &[]).is_err(),
            format!("uninit load must trap under trap_on_uninit_read at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "branch_uninit", &[InterpValue::bool(false)])?
                .value
                .as_signed_int()
                == Some(0),
            format!("partially-initialized load default mode must return 0 at {lvl:?}"),
        )?;
    }

    // 10. Roll back partially allocated interpreter frames on error + validate argument types.
    let rollback_mir = "
        layout little ptr=2/1 int=1 f128=1
        func external @two_big() -> i16 {
          slot %a: [i8; 16000]
          slot %b: [i8; 16000]
        bb0:
          %z = const i16 0
          ret %z
        }
        func external @one_big() -> i16 {
          slot %a: [i8; 16000]
        bb0:
          %c = const i16 77
          ret %c
        }
        func external @id32(%x: i32) -> i32 {
        bb0(%x: i32):
          ret %x
        }
    ";
    let rb_m = roundtrip_and_verify(&parse_module(rollback_mir)?)?;
    let mut rb_interp = MirInterpreter::new(
        &rb_m,
        InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        },
    )?;
    ensure(
        rb_interp.call_by_name("two_big", &[]).is_err(),
        "two 16000-byte slots must exceed AVR16 data space",
    )?;
    ensure(
        rb_interp
            .call_by_name("one_big", &[])?
            .value
            .as_signed_int()
            == Some(77),
        "failed frame allocation must roll back first slot so subsequent call succeeds",
    )?;
    ensure(
        rb_interp
            .call_by_name("id32", &[InterpValue::i64(5)])
            .is_err(),
        "calling i32 function with i64 argument must return Error::Interp",
    )?;

    // 11. Reclaim ended va_list handles within the reserved low handle range
    // (`1..=(data_base - 1)`, i.e. 1..=0x0f = 15 handles on 1-byte pointers so handles never
    // collide with data, stack_save tokens, or function virtual addresses).
    let va_reclaim_mir = "
        layout little ptr=1/1 int=1 f128=1
        func external @sum1(%n: i32, ...) -> i32 {
          slot %ap: ptr
        bb0(%n: i32):
          %p = stack_addr %ap
          intrinsic @mir.va_start(%p)
          %v = intrinsic @mir.va_arg<i32>(%p) -> i32
          intrinsic @mir.va_end(%p)
          ret %v
        }
        func external @loop_va() -> i32 {
        bb0:
          %z = const i32 0
          jump bb1(%z)
        bb1(%i: i32):
          %lim = const i32 300
          %lt = cmp.slt i32 %i, %lim
          br %lt, bb2, bb3
        bb2:
          %one = const i32 1
          %got = call @sum1(%one, %one)
          %next = add i32 %i, %got
          jump bb1(%next)
        bb3:
          ret %i
        }
    ";
    let va_m = roundtrip_and_verify(&parse_module(va_reclaim_mir)?)?;
    ensure(
        interpret(&va_m, "loop_va", &[])?.value.as_signed_int() == Some(300),
        "300 sequential va_start/va_end calls on 1-byte pointer layout must reclaim handles",
    )?;
    // Exhausting simultaneous active handles on 1-byte pointer layout must trap cleanly.
    let mut va_mem = InterpMemory::new(
        DataLayout {
            endian: stratum_mir::Endian::Little,
            pointer_bytes: 1,
            pointer_align: 1,
            max_int_align: 1,
            f128_align: 1,
        },
        false,
    );
    let ap_alloc = va_mem.checked_alloc(1, 1, true, true)?;
    let ap_ptr = PointerVal::from_alloc(ap_alloc, 0);
    for _ in 0..15 {
        let _ = va_mem.va_start(&va_m, ap_ptr, Vec::new())?;
    }
    ensure(
        va_mem.va_start(&va_m, ap_ptr, Vec::new()).is_err(),
        "16th simultaneous active va_list handle on 1-byte pointer must fail",
    )?;
    // Rollback on invalid store target in va_start/va_copy.
    let ro_alloc = va_mem.checked_alloc(1, 1, false, true)?;
    let ro_ptr = PointerVal::from_alloc(ro_alloc, 0);
    va_mem.va_end(&va_m, ap_ptr)?;
    ensure(
        va_mem.va_start(&va_m, ro_ptr, Vec::new()).is_err(),
        "va_start to read-only ptr fails and rolls back slot",
    )?;
    // Use a fresh InterpMemory with plenty of free va slots so va_copy reaches store_value rollback.
    let mut copy_mem = InterpMemory::new(DataLayout::lp64(), false);
    let src_slot = copy_mem.checked_alloc(8, 8, true, true)?;
    let src_va_ptr = PointerVal::from_alloc(src_slot, 0);
    let readonly_slot = copy_mem.checked_alloc(8, 8, false, true)?;
    let readonly_dst_ptr = PointerVal::from_alloc(readonly_slot, 0);
    let _ = copy_mem.va_start(&va_m, src_va_ptr, Vec::new())?;
    ensure(
        copy_mem
            .va_copy(&va_m, readonly_dst_ptr, src_va_ptr)
            .is_err(),
        "va_copy to read-only ptr fails and rolls back slot",
    )?;

    // 12. Coverage for ILP32 stack tokens, stack token reuse across calls, InterpMemory free-range
    //     splitting/merging/alignment-gap/unchecked reuse, SROA aligned FieldAddr, and mem2reg edges.
    let ilp32_tok_mir = "
        layout little ptr=4/4 int=4 f128=16
        func external @use_tok() -> i32 {
        bb0:
          %t1 = stack_save
          %t2 = stack_save
          %n = const i64 2
          %a = alloca i32, %n
          %v = const i32 9
          store i32 %v, %a
          %r = load i32, %a
          stack_restore %t2
          stack_restore %t1
          ret %r
        }
        func external @main() -> i32 {
        bb0:
          %a = call @use_tok()
          %b = call @use_tok()
          %s = add i32 %a, %b
          ret %s
        }
    ";
    let ilp32_tok_m = roundtrip_and_verify(&parse_module(ilp32_tok_mir)?)?;
    ensure(
        interpret(&ilp32_tok_m, "main", &[])?.value.as_signed_int() == Some(18),
        "ILP32 stack_save token reuse across calls and same depth",
    )?;

    // InterpMemory free-range splitting (r_start < cand_base && cand_end < r_end), merge_next
    // (false, true), alignment gap release (next_addr < base_addr), too-small free range skip,
    // unchecked alloc reusing a free range, and checked_alloc skipping free range > data_limit.
    let mut mem_rng = InterpMemory::new(DataLayout::lp64(), false);
    let _a0 = mem_rng.checked_alloc(16, 16, true, true)?; // keep 0x10000..0x10020 live
    let a1 = mem_rng.checked_alloc(16, 16, true, true)?; // 0x10020..0x10040 (not 64B-aligned)
    let a2 = mem_rng.checked_alloc(16, 16, true, true)?; // 0x10040..0x10060
    let a3 = mem_rng.checked_alloc(32, 16, true, true)?; // 0x10060..0x10090
    let _a4 = mem_rng.checked_alloc(16, 64, true, true)?; // high align leaves gap [next_addr, base_addr)
    let _a5 = mem_rng.checked_alloc(16, 16, true, true)?; // keep tail anchored
    // Free a2 then a1 -> a1 merges into front of a2's free range: (false, true); then a3 extends it
    mem_rng.free(a2);
    mem_rng.free(a1);
    mem_rng.free(a3);
    // Request larger than first free range so loop skips a range, then allocate smaller with 64B
    // alignment inside [0x10020, 0x10090) so r_start (0x10020) < cand_base (0x10040) AND
    // cand_end (0x10060) < r_end (0x10090) both fire!
    let _big = mem_rng.checked_alloc(1024, 16, true, true)?;
    let _mid = mem_rng.checked_alloc(8, 64, true, true)?;
    let _unchk = mem_rng.alloc(8, 16, true, true)?; // reuse from free_ranges
    // 1-byte pointer layout: both `alloc` and `checked_alloc` must enforce `data_limit` (0x6f)
    // rather than colliding with `stack_token_range` (0x70..=0x7f) or `func_base` (0x80).
    let mut mem_1b = InterpMemory::new(
        DataLayout {
            endian: stratum_mir::Endian::Little,
            pointer_bytes: 1,
            pointer_align: 1,
            max_int_align: 1,
            f128_align: 1,
        },
        false,
    );
    ensure(
        mem_1b.alloc(0x60, 1, true, true).is_err(),
        "alloc must enforce data_limit on 1-byte pointers (0x10 + 0x60 > 0x6f)",
    )?;
    let fit = mem_1b.alloc(0x50, 1, true, true)?;
    ensure(
        mem_1b.alloc(0x20, 1, true, true).is_err(),
        "second alloc exceeding 1-byte data_limit must fail cleanly",
    )?;
    mem_1b.free(fit);
    let _reused = mem_1b.checked_alloc(0x50, 1, true, true)?;

    // SROA FieldAddr with explicit align > 1 must be marked escaped and not scalarized; align 1 ok.
    let sroa_align_mir = "
        layout little ptr=8/8 int=8 f128=16
        func external @f() -> i32 {
          slot %pad: i32
          slot %s_hi: struct { i32, i32 }
          slot %s_ok: struct { i32, i32 }
        bb0:
          %p0 = stack_addr %s_hi
          %f0 = field_addr %p0, struct { i32, i32 }, 0
          %c1 = const i32 7
          store i32 %c1, %f0, align 64
          %v0 = load i32, %f0, align 64
          %p1 = stack_addr %s_ok
          %f1 = field_addr %p1, struct { i32, i32 }, 0
          store i32 %c1, %f1, align 1
          %v1 = load i32, %f1, align 1
          %r = add i32 %v0, %v1
          ret %r
        }
    ";
    let mut sroa_m = roundtrip_and_verify(&parse_module(sroa_align_mir)?)?;
    let _ = run_pass(&mut sroa_m, PassId::Sroa)?;
    verify_module(&sroa_m)?;

    // mem2reg with both an escaping/volatile non-candidate slot AND an unreachable predecessor block.
    let mem2reg_edge_mir = "
        func external @f(%c: i1) -> i32 {
          slot %vol: i32
          slot %ok: i32
        bb0(%c: i1):
          %v1 = const i32 10
          %pv = stack_addr %vol
          store i32 %v1, %pv, volatile
          %lv = load i32, %pv, volatile
          %po = stack_addr %ok
          store i32 %lv, %po
          jump bb_join
        bb_dead:
          jump bb_join
        bb_join:
          %lo = load i32, %po
          ret %lo
        }
    ";
    let mut m2r_edge = roundtrip_and_verify(&parse_module(mem2reg_edge_mir)?)?;
    let _ = run_pass(&mut m2r_edge, PassId::Mem2Reg)?;
    verify_module(&m2r_edge)?;
    ensure(
        interpret(&m2r_edge, "f", &[InterpValue::bool(true)])?
            .value
            .as_signed_int()
            == Some(10),
        "mem2reg with non-candidate slot and dead predecessor",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies TCO variadic handles, undef store promotion/DSE, inlined slot reset, and infinite FMA addends"
)]
fn review_batch3_opt_interp_and_fma_reproducers() -> TestResult {
    // 6. TCO must not transform tail calls in functions with frame-owned va_start / va_copy handles.
    let va_start_tco_mir = "
        func external @read(%ap: ptr) -> i32 {
        bb0(%ap: ptr):
          %v = intrinsic @mir.va_arg<i32>(%ap) -> i32
          ret %v
        }
        func external @forward(%ap: ptr, ...) -> i32 {
        bb0(%ap: ptr):
          intrinsic @mir.va_start(%ap)
          %r = call @read(%ap)
          ret %r
        }
        func external @main() -> i32 {
          slot %ap_slot: ptr
        bb0:
          %ap = stack_addr %ap_slot
          %c42 = const i32 42
          %r = call @forward(%ap, %c42)
          ret %r
        }
    ";
    let va_copy_tco_mir = "
        func external @read(%ap: ptr) -> i32 {
        bb0(%ap: ptr):
          %v = intrinsic @mir.va_arg<i32>(%ap) -> i32
          ret %v
        }
        func external @copy_and_tail(%dst: ptr, %src: ptr) -> i32 {
        bb0(%dst: ptr, %src: ptr):
          intrinsic @mir.va_copy(%dst, %src)
          %r = call @read(%dst)
          ret %r
        }
        func external @caller(%src: ptr, %dst: ptr, ...) -> i32 {
        bb0(%src: ptr, %dst: ptr):
          intrinsic @mir.va_start(%src)
          %r = call @copy_and_tail(%dst, %src)
          intrinsic @mir.va_end(%src)
          ret %r
        }
        func external @main() -> i32 {
          slot %s0: ptr
          slot %s1: ptr
        bb0:
          %p0 = stack_addr %s0
          %p1 = stack_addr %s1
          %c99 = const i32 99
          %r = call @caller(%p0, %p1, %c99)
          ret %r
        }
    ";
    for (label, mir_src, expected) in [
        ("va_start_tco", va_start_tco_mir, 42_i128),
        ("va_copy_tco", va_copy_tco_mir, 99_i128),
    ] {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = roundtrip_and_verify(&parse_module(mir_src)?)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(expected),
                format!("{label} failed at {lvl:?}"),
            )?;
        }
    }

    // 7. Storing const undef clears init flags: mem2reg and DSE must preserve i32 0 (default)
    // and uninitialized-read traps (strict) rather than forwarding undef.
    let undef_store_mir = "
        func external @store_undef() -> i32 {
          slot %x: i32
        bb0:
          %p = stack_addr %x
          %u = const undef i32
          store i32 %u, %p
          %v = load i32, %p
          ret %v
        }
        func external @overwrite_with_undef() -> i32 {
          slot %x: i32
        bb0:
          %p = stack_addr %x
          %k = const i32 7
          store i32 %k, %p
          %u = const undef i32
          store i32 %u, %p
          %v = load i32, %p
          ret %v
        }
    ";
    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };
    for fname in ["store_undef", "overwrite_with_undef"] {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = roundtrip_and_verify(&parse_module(undef_store_mir)?)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, fname, &[])?.value.as_signed_int() == Some(0),
                format!("{fname} default mode must return 0 at {lvl:?}"),
            )?;
            let mut strict = stratum_mir::MirInterpreter::new(&m, strict_cfg)?;
            ensure(
                strict.call_by_name(fname, &[]).is_err(),
                format!("{fname} strict mode must trap at {lvl:?}"),
            )?;
        }
        let mut m_dse = roundtrip_and_verify(&parse_module(undef_store_mir)?)?;
        let _ = run_pass(&mut m_dse, PassId::Dse)?;
        verify_module(&m_dse)?;
        ensure(
            interpret(&m_dse, fname, &[])?.value.as_signed_int() == Some(0),
            format!("{fname} default mode must return 0 after DSE"),
        )?;
        let mut strict = stratum_mir::MirInterpreter::new(&m_dse, strict_cfg)?;
        ensure(
            strict.call_by_name(fname, &[]).is_err(),
            format!("{fname} strict mode must trap after DSE"),
        )?;
    }

    // 8. Inlined callees with stack slots must observe fresh slot state on every loop iteration.
    let inline_slot_loop_mir = "
        func internal @helper(%arg: i32) -> i32 {
          slot %s: i32
        bb0(%arg: i32):
          %p = stack_addr %s
          %old = load i32, %p
          store i32 %arg, %p
          ret %old
        }
        func external @main() -> i32 {
        bb0:
          %c2 = const i32 2
          %c0 = const i32 0
          jump bb1(%c2, %c0)
        bb1(%n: i32, %last: i32):
          %c0b = const i32 0
          %cond = cmp.sgt i32 %n, %c0b
          br %cond, bb2, bb3
        bb2:
          %r = call @helper(%n)
          %c1 = const i32 1
          %next = sub i32 %n, %c1
          jump bb1(%next, %r)
        bb3:
          ret %last
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = roundtrip_and_verify(&parse_module(inline_slot_loop_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(0),
            format!("inlined loop helper must return 0 at {lvl:?}"),
        )?;
        let mut strict = stratum_mir::MirInterpreter::new(&m, strict_cfg)?;
        ensure(
            strict.call_by_name("main", &[]).is_err(),
            format!("inlined loop helper must trap under strict uninit mode at {lvl:?}"),
        )?;
    }

    // 22. FMA with finite factors and infinite addend preserves fused semantics (no overflow to NaN).
    let fma_inf_mir = "
        func external @fma64_neg_inf() -> f64 {
        bb0:
          %a = const f64 0x7fefffffffffffff
          %b = const f64 0x4000000000000000
          %c = const f64 0xfff0000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f64
          ret %r
        }
        func external @fma64_pos_inf() -> f64 {
        bb0:
          %a = const f64 0x7fefffffffffffff
          %b = const f64 0xc000000000000000
          %c = const f64 0x7ff0000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f64
          ret %r
        }
        func external @fma32_neg_inf() -> f32 {
        bb0:
          %a = const f32 0x7f7fffff
          %b = const f32 0x40000000
          %c = const f32 0xff800000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f32
          ret %r
        }
        func external @fma32_pos_inf() -> f32 {
        bb0:
          %a = const f32 0x7f7fffff
          %b = const f32 0xc0000000
          %c = const f32 0x7f800000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f32
          ret %r
        }
        func external @fma64_inf_cancel_nan() -> f64 {
        bb0:
          %a = const f64 0x7ff0000000000000
          %b = const f64 0x4000000000000000
          %c = const f64 0xfff0000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f64
          ret %r
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = roundtrip_and_verify(&parse_module(fma_inf_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "fma64_neg_inf", &[])?.value
                == InterpValue::Float64(f64::NEG_INFINITY.to_bits()),
            format!("fma64_neg_inf must return -inf at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "fma64_pos_inf", &[])?.value
                == InterpValue::Float64(f64::INFINITY.to_bits()),
            format!("fma64_pos_inf must return +inf at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "fma32_neg_inf", &[])?.value
                == InterpValue::Float32(f32::NEG_INFINITY.to_bits()),
            format!("fma32_neg_inf must return -inf at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "fma32_pos_inf", &[])?.value
                == InterpValue::Float32(f32::INFINITY.to_bits()),
            format!("fma32_pos_inf must return +inf at {lvl:?}"),
        )?;
        let nan_val = interpret(&m, "fma64_inf_cancel_nan", &[])?.value;
        ensure(
            matches!(nan_val, InterpValue::Float64(bits) if f64::from_bits(bits).is_nan()),
            format!("fma(+inf, 2.0, -inf) must remain NaN at {lvl:?}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 4 MIR optimizer and const-eval regressions: SROA slot pruning, undef inputs in mem2reg/dse, algebraic identities on undef, and underflowing FMA sign"
)]
fn review_batch4_opt_and_const_eval_reproducers() -> TestResult {
    use stratum_mir::MirInterpreter;

    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // 5. SROA only allocates used field slots and prunes replaced aggregate slots (AVR16 fit).
    let sroa_avr_mir = "
        layout little ptr=2/1 int=1 f128=1
        func external @main() -> i16 {
          slot %a: struct \"A\" { \"buf\": [i8; 16000], \"tag\": i16 }
        bb0:
          %p = stack_addr %a
          %t = field_addr %p, struct \"A\" { \"buf\": [i8; 16000], \"tag\": i16 }, 1
          %c = const i16 42
          store i16 %c, %t
          %r = load i16, %t
          ret %r
        }
    ";
    let avr_cfg = InterpConfig {
        layout: DataLayout::avr16(),
        ..InterpConfig::default()
    };
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = roundtrip_and_verify(&parse_module(sroa_avr_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        let mut interp = MirInterpreter::new(&m, avr_cfg)?;
        ensure(
            interp.call_by_name("main", &[])?.value.as_signed_int() == Some(42),
            format!("AVR16 SROA must return 42 without OOM at {lvl:?}"),
        )?;
        if lvl != OptLevel::O0 {
            ensure(
                !m.dump_compact().contains("slot "),
                format!(
                    "dead aggregate slots must be pruned at {lvl:?}:\n{}",
                    m.dump_compact()
                ),
            )?;
        }
    }
    let mut m_sroa_only = parse_module(sroa_avr_mir)?;
    ensure(run_pass(&mut m_sroa_only, PassId::Sroa)?, "sroa should run")?;
    verify_module(&m_sroa_only)?;
    let mut sroa_interp = MirInterpreter::new(&m_sroa_only, avr_cfg)?;
    ensure(
        sroa_interp.call_by_name("main", &[])?.value.as_signed_int() == Some(42),
        "AVR16 SROA-only pass must fit in 16-bit address space",
    )?;

    // 6. Memory promotion and DSE conservatively account for potentially-undef function params and call results.
    let undef_inputs_mir = "
        func internal @helper(%p: ptr) -> i64 {
          slot %s: ptr
        bb0(%p: ptr):
          %addr = stack_addr %s
          store ptr %p, %addr
          %ld = load ptr, %addr
          %res = ptrtoint %ld to i64
          ret %res
        }
        func internal @mk_undef() -> ptr {
        bb0:
          %u = const undef ptr
          ret %u
        }
        func external @via_param() -> i64 {
        bb0:
          %u = const undef ptr
          %r = call @helper(%u)
          ret %r
        }
        func external @via_call() -> i64 {
          slot %s: ptr
        bb0:
          %p = call @mk_undef()
          %addr = stack_addr %s
          store ptr %p, %addr
          %ld = load ptr, %addr
          %res = ptrtoint %ld to i64
          ret %res
        }
    ";
    for fname in ["via_param", "via_call"] {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = roundtrip_and_verify(&parse_module(undef_inputs_mir)?)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, fname, &[])?.value.as_signed_int() == Some(0),
                format!("{fname} must return 0 in default mode at {lvl:?}"),
            )?;
            let mut strict = MirInterpreter::new(&m, strict_cfg)?;
            ensure(
                strict.call_by_name(fname, &[]).is_err(),
                format!("{fname} must trap in strict mode at {lvl:?}"),
            )?;
        }
        for pass in [PassId::Mem2Reg, PassId::Dse] {
            let mut m = parse_module(undef_inputs_mir)?;
            let _ = run_pass(&mut m, pass)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, fname, &[])?.value.as_signed_int() == Some(0),
                format!("{fname} must return 0 after {pass:?}"),
            )?;
        }
    }

    // 7. Algebraic simplifications preserve undef materialization (i32 0 default, trap in strict mode).
    let undef_alg_mir = "
        func external @add_zero() -> i32 {
        bb0:
          %u = const undef i32
          %z = const i32 0
          %r = add i32 %u, %z
          ret %r
        }
        func external @sub_self() -> i32 {
        bb0:
          %u = const undef i32
          %r = sub i32 %u, %u
          ret %r
        }
        func external @mul_zero() -> i32 {
        bb0:
          %u = const undef i32
          %z = const i32 0
          %r = mul i32 %u, %z
          ret %r
        }
        func external @mul_one() -> i32 {
        bb0:
          %u = const undef i32
          %one = const i32 1
          %r = mul i32 %u, %one
          ret %r
        }
        func external @xor_zero() -> i32 {
        bb0:
          %u = const undef i32
          %z = const i32 0
          %r = xor i32 %u, %z
          ret %r
        }
        func external @double_neg() -> i32 {
        bb0:
          %u = const undef i32
          %n1 = neg i32 %u
          %n2 = neg i32 %n1
          ret %n2
        }
        func external @cmp_self() -> i1 {
        bb0:
          %u = const undef i32
          %c = cmp.eq i32 %u, %u
          ret %c
        }
        func external @select_same() -> i32 {
        bb0:
          %cu = const undef i1
          %k = const i32 7
          %r = select i32 %cu, %k, %k
          ret %r
        }
    ";
    for (fname, expected_default) in [
        ("add_zero", 0_i128),
        ("sub_self", 0),
        ("mul_zero", 0),
        ("mul_one", 0),
        ("xor_zero", 0),
        ("double_neg", 0),
        ("cmp_self", -1), // i1 true sign-extended
        ("select_same", 7),
    ] {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = roundtrip_and_verify(&parse_module(undef_alg_mir)?)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, fname, &[])?.value.as_signed_int();
            ensure(
                got == Some(expected_default),
                format!("{fname} default mode at {lvl:?}: got {got:?}, want {expected_default}"),
            )?;
            let mut strict = MirInterpreter::new(&m, strict_cfg)?;
            ensure(
                strict.call_by_name(fname, &[]).is_err(),
                format!("{fname} strict mode must trap at {lvl:?}"),
            )?;
        }
    }

    // 15. Underflowing FMA with zero addend preserves exact negative-zero sign (f32 and f64).
    let fma_underflow_mir = "
        func external @fma32_neg_underflow_pos0() -> i32 {
        bb0:
          %a = const f32 0x80000001
          %b = const f32 0x3f000000
          %c = const f32 0x00000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f32
          %bits = bitcast %r to i32
          ret %bits
        }
        func external @fma32_pos_underflow_neg0() -> i32 {
        bb0:
          %a = const f32 0x00000001
          %b = const f32 0x3f000000
          %c = const f32 0x80000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f32
          %bits = bitcast %r to i32
          ret %bits
        }
        func external @fma32_exact_neg0_plus_pos0() -> i32 {
        bb0:
          %a = const f32 0x80000000
          %b = const f32 0x3f800000
          %c = const f32 0x00000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f32
          %bits = bitcast %r to i32
          ret %bits
        }
        func external @fma64_neg_underflow_pos0() -> i64 {
        bb0:
          %a = const f64 0x8000000000000001
          %b = const f64 0x3fe0000000000000
          %c = const f64 0x0000000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f64
          %bits = bitcast %r to i64
          ret %bits
        }
        func external @fma64_pos_underflow_neg0() -> i64 {
        bb0:
          %a = const f64 0x0000000000000001
          %b = const f64 0x3fe0000000000000
          %c = const f64 0x8000000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f64
          %bits = bitcast %r to i64
          ret %bits
        }
        func external @fma64_exact_neg0_plus_pos0() -> i64 {
        bb0:
          %a = const f64 0x8000000000000000
          %b = const f64 0x3ff0000000000000
          %c = const f64 0x0000000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f64
          %bits = bitcast %r to i64
          ret %bits
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = roundtrip_and_verify(&parse_module(fma_underflow_mir)?)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        for (fname, bits, want) in [
            ("fma32_neg_underflow_pos0", IntBits::I32, 0x8000_0000_u128),
            ("fma32_pos_underflow_neg0", IntBits::I32, 0x0000_0000_u128),
            ("fma32_exact_neg0_plus_pos0", IntBits::I32, 0x0000_0000_u128),
            (
                "fma64_neg_underflow_pos0",
                IntBits::I64,
                0x8000_0000_0000_0000_u128,
            ),
            ("fma64_pos_underflow_neg0", IntBits::I64, 0_u128),
            ("fma64_exact_neg0_plus_pos0", IntBits::I64, 0_u128),
        ] {
            let got = interpret(&m, fname, &[])?.value.as_int();
            ensure(
                got == Some((bits, want)),
                format!("{fname} at {lvl:?}: got {got:?}, want Some(({bits}, 0x{want:x}))"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 5 MIR optimizer and interpreter regressions: DSE alignment chain, mem2reg unreachable uses, strict undef traps across DCE, unresolved globals, and aggregate entry validation"
)]
fn review_batch5_opt_and_interp_reproducers() -> TestResult {
    use stratum_mir::{
        FuncBuilder, InstKind, Linkage, MirFunction, MirInterpreter, MirModule, MirType,
        PassManager, StructField, default_span,
    };

    let strict_cfg = InterpConfig {
        layout: DataLayout::lp64(),
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // #3: Consecutive dead stores preserve alignment traps across DSE.
    let dse_align_mir = "
        layout little ptr=8/8 int=8 f128=16
        func external @main() -> i32 {
          slot %s0: [i8; 8], align 8
        bb0:
          %v0 = stack_addr %s0
          %v1 = const i64 1
          %v2 = elem_addr %v0, i8, %v1
          %v3 = const i32 1
          %v4 = const i32 2
          %v5 = const i32 3
          store i32 %v3, %v2, align 4
          store i32 %v4, %v2, align 4
          store i32 %v5, %v2, align 1
          %v6 = const i32 0
          ret %v6
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = roundtrip_and_verify(&parse_module(dse_align_mir)?)?;
        let mut pm = PassManager::for_level(lvl);
        pm.set_verify_each(true);
        let _ = pm.run(&mut m)?;
        ensure(
            interpret(&m, "main", &[]).is_err(),
            format!(
                "unaligned store trap must be preserved at {lvl:?}:\n{}",
                m.dump_compact()
            ),
        )?;
    }

    // #8: Standalone `mem2reg` (and verify-each) must not leave dangling StackAddr uses in
    //     unreachable blocks.
    let unreach_use_mir = "
        layout little ptr=8/8 int=8 f128=16
        func external @main() -> i32 {
          slot %s0: i32
        bb0:
          %v0 = stack_addr %s0
          %v1 = const i32 42
          store i32 %v1, %v0
          %v2 = load i32, %v0
          ret %v2
        bb1:
          %v3 = load i32, %v0
          ret %v3
        }
    ";
    let mut m_unreach = roundtrip_and_verify(&parse_module(unreach_use_mir)?)?;
    let mut pm_m2r = PassManager::new();
    pm_m2r.add_pass(PassId::Mem2Reg);
    pm_m2r.set_verify_each(true);
    let _ = pm_m2r.run(&mut m_unreach)?;
    ensure(
        interpret(&m_unreach, "main", &[])?.value.as_signed_int() == Some(42),
        "mem2reg with unreachable block use must return 42",
    )?;

    // #9: Strict uninitialized-read traps survive mem2reg + DCE even when the arithmetic
    //     consumer is unused (or folded away via mul 0).
    let uninit_dead_add_mir = "
        layout little ptr=8/8 int=8 f128=16
        func external @dead_add() -> i32 {
          slot %s0: i32
        bb0:
          %v0 = stack_addr %s0
          %v1 = const undef i32
          store i32 %v1, %v0
          %v2 = load i32, %v0
          %v3 = const i32 1
          %v4 = add i32 %v2, %v3
          %v5 = const i32 7
          ret %v5
        }
        func external @mul_zero_chain() -> i32 {
          slot %s0: i32
        bb0:
          %v0 = stack_addr %s0
          %v1 = const undef i32
          store i32 %v1, %v0
          %v2 = load i32, %v0
          %v3 = const i32 1
          %v4 = add i32 %v2, %v3
          %v5 = const i32 0
          %v6 = mul i32 %v4, %v5
          ret %v6
        }
    ";
    for fname in ["dead_add", "mul_zero_chain"] {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = roundtrip_and_verify(&parse_module(uninit_dead_add_mir)?)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let mut strict = MirInterpreter::new(&m, strict_cfg)?;
            ensure(
                strict.call_by_name(fname, &[]).is_err(),
                format!("{fname} must still trap under trap_on_uninit_read at {lvl:?}"),
            )?;
        }
    }

    // #18: Declaration-only external globals trap on read/write unless host-bound.
    let ext_glob_mir = "
        layout little ptr=8/8 int=8 f128=16
        global external @ext_g: i32
        func external @read_g() -> i32 {
        bb0:
          %p = global_addr @ext_g
          %v = load i32, %p
          ret %v
        }
        func external @addr_g() -> i64 {
        bb0:
          %p = global_addr @ext_g
          %a = ptrtoint %p to i64
          ret %a
        }
    ";
    let m_ext = roundtrip_and_verify(&parse_module(ext_glob_mir)?)?;
    ensure(
        interpret(&m_ext, "read_g", &[]).is_err(),
        "reading unresolved external global must trap",
    )?;
    ensure(
        interpret(&m_ext, "addr_g", &[])?
            .value
            .as_signed_int()
            .is_some_and(|a| a != 0),
        "taking address of unresolved global without accessing it remains valid",
    )?;
    let mut interp_ext = MirInterpreter::new(&m_ext, InterpConfig::default())?;
    ensure(
        interp_ext
            .bind_global("ext_g", &InterpValue::i64(1))
            .is_err(),
        "binding external global with mismatched type must fail",
    )?;
    interp_ext.bind_global("ext_g", &InterpValue::i32(123))?;
    ensure(
        interp_ext
            .call_by_name("read_g", &[])?
            .value
            .as_signed_int()
            == Some(123),
        "bound external global must yield bound value",
    )?;

    // #19: Entry argument validation rejects malformed Aggregate and Raw shapes cleanly with
    //      Error::Interp instead of panicking.
    let mut m_val = MirModule::with_data_layout(DataLayout::lp64());
    let i32_ty = m_val.ty_int(IntBits::I32)?;
    let i64_ty = m_val.ty_int(IntBits::I64)?;
    let arr_ty = m_val.intern_type(MirType::Array {
        elem: i32_ty,
        len: 2,
    })?;
    let vec_ty = m_val.intern_type(MirType::Vector {
        elem: i32_ty,
        lanes: 2,
    })?;
    let fname = m_val.intern("x")?;
    let s_ty = m_val.intern_type(MirType::Struct {
        name: None,
        fields: vec![StructField {
            name: Some(fname),
            ty: i32_ty,
            bit_width: None,
        }],
        packed: false,
    })?;
    let u_ty = m_val.intern_type(MirType::Union {
        name: None,
        fields: vec![StructField {
            name: Some(fname),
            ty: i32_ty,
            bit_width: None,
        }],
    })?;
    for (fn_str, pty) in [
        ("take_s", s_ty),
        ("take_a", arr_ty),
        ("take_v", vec_ty),
        ("take_u", u_ty),
    ] {
        let sig = m_val.intern_type(MirType::Func {
            params: vec![pty],
            ret: i32_ty,
            variadic: false,
        })?;
        let sym = m_val.intern(fn_str)?;
        let fid = m_val.add_func(MirFunction::new(
            sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m_val, fid)?;
        let p = *b.entry_params().first().ok_or("missing param")?;
        let out = if pty == vec_ty {
            let zero = b.const_int(IntBits::I32, 0)?;
            b.emit_val(InstKind::VecExtract { vec: p, lane: zero }, i32_ty)?
        } else {
            b.emit_val(InstKind::ExtractValue { agg: p, index: 0 }, i32_ty)?
        };
        b.ret(Some(out))?;
    }
    verify_module(&m_val)?;

    // Reject empty/mismatched Aggregate and wrong-length Raw without panicking.
    for (fn_str, bad_arg) in [
        (
            "take_s",
            InterpValue::Aggregate {
                ty: s_ty,
                elements: Vec::new(),
            },
        ),
        (
            "take_s",
            InterpValue::Aggregate {
                ty: s_ty,
                elements: vec![InterpValue::i64(0)],
            },
        ),
        (
            "take_s",
            InterpValue::Raw {
                ty: s_ty,
                bytes: Vec::new(),
                init: Vec::new(),
                prov: Vec::new(),
            },
        ),
        (
            "take_a",
            InterpValue::Aggregate {
                ty: arr_ty,
                elements: vec![InterpValue::i32(1)],
            },
        ),
        (
            "take_a",
            InterpValue::Raw {
                ty: arr_ty,
                bytes: vec![0; 8],
                init: vec![0xff; 8],
                prov: vec![None; 8],
            },
        ),
        (
            "take_v",
            InterpValue::Aggregate {
                ty: vec_ty,
                elements: vec![InterpValue::i64(0), InterpValue::i64(0)],
            },
        ),
        (
            "take_u",
            InterpValue::Aggregate {
                ty: u_ty,
                elements: vec![InterpValue::i32(1)],
            },
        ),
        (
            "take_u",
            InterpValue::Raw {
                ty: u_ty,
                bytes: vec![0; 2],
                init: vec![0xff; 2],
                prov: vec![None; 2],
            },
        ),
    ] {
        ensure(
            interpret(&m_val, fn_str, &[bad_arg]).is_err(),
            format!("malformed argument to {fn_str} must return Err(Error::Interp)"),
        )?;
    }
    // Valid arguments succeed.
    let _ = i64_ty;
    ensure(
        interpret(
            &m_val,
            "take_s",
            &[InterpValue::Aggregate {
                ty: s_ty,
                elements: vec![InterpValue::i32(99)],
            }],
        )?
        .value
        .as_signed_int()
            == Some(99),
        "valid struct aggregate must succeed",
    )?;
    ensure(
        interpret(
            &m_val,
            "take_u",
            &[InterpValue::Raw {
                ty: u_ty,
                bytes: 77_i32.to_le_bytes().to_vec(),
                init: vec![0xff; 4],
                prov: vec![None; 4],
            }],
        )?
        .value
        .as_signed_int()
            == Some(77),
        "valid union raw value must succeed",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers optimizer and interpreter regressions from second review (#2, #3, #12, #13)"
)]
fn review2_opt_and_interp_regressions() -> TestResult {
    use core::fmt::Write as _;

    struct FixedReturnHandler(InterpValue);
    impl ExternCallHandler for FixedReturnHandler {
        fn call(
            &mut self,
            _module: &MirModule,
            _name: &str,
            _args: &[InterpValue],
            _mem: &mut InterpMemory,
        ) -> stratum_mir::Result<InterpValue> {
            Ok(self.0.clone())
        }
    }

    // #2a: DCE preserves unused `elem_addr` / `field_addr` on `undef ptr` (default mode).
    let elem_undef_src = "
        layout little ptr=8/8 int=8 f128=16
        func external @main() -> i32 {
        bb0:
          %p = const undef ptr
          %i = const i64 0
          %q = elem_addr %p, i32, %i
          %r = const i32 7
          ret %r
        }
    ";
    let m0 = parse_module(elem_undef_src)?;
    verify_module(&m0)?;
    ensure(
        interpret(&m0, "main", &[]).is_err(),
        "O0 default must trap on elem_addr undef ptr",
    )?;
    for level in [OptLevel::O1, OptLevel::O2] {
        let mut opt_m = parse_module(elem_undef_src)?;
        optimize(&mut opt_m, level)?;
        verify_module(&opt_m)?;
        ensure(
            interpret(&opt_m, "main", &[]).is_err(),
            format!("{level:?} default must preserve elem_addr undef trap"),
        )?;
    }

    // #2b: DCE preserves unused integer arithmetic on `undef` under `trap_on_uninit_read`.
    let add_undef_src = "
        layout little ptr=8/8 int=8 f128=16
        func external @main() -> i32 {
        bb0:
          %u = const undef i32
          %one = const i32 1
          %dead = add i32 %u, %one
          %r = const i32 42
          ret %r
        }
    ";
    let strict_cfg = InterpConfig {
        layout: DataLayout::lp64(),
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };
    let m0_add = parse_module(add_undef_src)?;
    verify_module(&m0_add)?;
    ensure(
        stratum_mir::MirInterpreter::new(&m0_add, strict_cfg)?
            .call_by_name("main", &[])
            .is_err(),
        "O0 strict must trap on dead add undef",
    )?;
    for level in [OptLevel::O1, OptLevel::O2] {
        let mut opt_m = parse_module(add_undef_src)?;
        optimize(&mut opt_m, level)?;
        verify_module(&opt_m)?;
        ensure(
            stratum_mir::MirInterpreter::new(&opt_m, strict_cfg)?
                .call_by_name("main", &[])
                .is_err(),
            format!("{level:?} strict must preserve dead add undef trap"),
        )?;
        ensure(
            interpret(&opt_m, "main", &[])?.value.as_signed_int() == Some(42),
            format!("{level:?} default must still return 42"),
        )?;
    }

    // #2c: DCE preserves unused `field_addr` on a `ptr` produced by a call returning `undef ptr`.
    let call_undef_ptr_src = "
        layout little ptr=8/8 int=8 f128=16
        func internal @ret_undef_ptr() -> ptr !attrs(inline=never) {
        bb0:
          %p = const undef ptr
          ret %p
        }
        func external @main() -> i32 {
        bb0:
          %p = call @ret_undef_ptr()
          %f = field_addr %p, struct { i32, i32 }, 1
          %r = const i32 5
          ret %r
        }
    ";
    let mut call_undef_m = parse_module(call_undef_ptr_src)?;
    verify_module(&call_undef_m)?;
    ensure(
        interpret(&call_undef_m, "main", &[]).is_err(),
        "O0 must trap on field_addr of undef ptr returned by call",
    )?;
    optimize(&mut call_undef_m, OptLevel::O2)?;
    verify_module(&call_undef_m)?;
    ensure(
        interpret(&call_undef_m, "main", &[]).is_err(),
        "O2 must preserve field_addr trap on undef ptr returned by call",
    )?;

    // #3: GVN does not commute `fadd` / `fmul`, preserving order-dependent NaN payloads.
    for op in ["fadd", "fmul"] {
        let nan_src = format!(
            "layout little ptr=8/8 int=8 f128=16\n\
             global external @ga: i64 = i64 9221120237041090561\n\
             global external @gb: i64 = i64 9221120237041090562\n\
             func external @main() -> i64 {{\n\
             bb0:\n\
               %pa = global_addr @ga\n\
               %pb = global_addr @gb\n\
               %ia = load i64, %pa\n\
               %ib = load i64, %pb\n\
               %a = bitcast %ia to f64\n\
               %b = bitcast %ib to f64\n\
               %s1 = {op} f64 %a, %b\n\
               %s2 = {op} f64 %b, %a\n\
               %b1 = bitcast %s1 to i64\n\
               %b2 = bitcast %s2 to i64\n\
               %x = xor i64 %b1, %b2\n\
               ret %x\n\
             }}\n"
        );
        let m_nan0 = parse_module(&nan_src)?;
        verify_module(&m_nan0)?;
        let want = interpret(&m_nan0, "main", &[])?.value.as_signed_int();
        ensure(
            want == Some(3),
            format!("{op} NaN payload XOR at O0 expected 3, got {want:?}"),
        )?;
        let mut m_nan2 = parse_module(&nan_src)?;
        optimize(&mut m_nan2, OptLevel::O2)?;
        verify_module(&m_nan2)?;
        let got = interpret(&m_nan2, "main", &[])?.value.as_signed_int();
        ensure(
            got == want,
            format!("{op} NaN payload XOR diverged after O2: got {got:?}, want {want:?}"),
        )?;
    }

    // #12: External call handler return values are validated against MIR signatures on all paths.
    let ext_ret_src = "
        layout little ptr=8/8 int=8 f128=16
        declare external @ext() -> i32
        func external @via_call() -> i32 {
        bb0:
          %v = call @ext()
          ret %v
        }
        func external @via_tail() -> i32 {
        bb0:
          return_call @ext()
        }
        func external @via_invoke() -> i32 {
        bb0:
          invoke @ext() -> bb1 unwind bb2
        bb1(%v: i32):
          ret %v
        bb2(%e: ptr, %s: i32):
          %z = const i32 0
          ret %z
        }
    ";
    let m_ext = parse_module(ext_ret_src)?;
    verify_module(&m_ext)?;
    for entry in ["ext", "via_call", "via_tail", "via_invoke"] {
        let bad = interpret_with_handler(
            &m_ext,
            entry,
            &[],
            InterpConfig::default(),
            FixedReturnHandler(InterpValue::i64(7)),
        );
        ensure(
            bad.is_err(),
            format!("external handler returning i64 for i32 `{entry}` must trap"),
        )?;
        let good = interpret_with_handler(
            &m_ext,
            entry,
            &[],
            InterpConfig::default(),
            FixedReturnHandler(InterpValue::i32(7)),
        )?;
        ensure(
            good.value.as_signed_int() == Some(7),
            format!("external handler returning i32 for `{entry}` should succeed"),
        )?;
    }

    // #13: Module-wide mem2reg computes ignored-return callees once across many functions while
    // preserving strict undef traps for callees whose return values are ignored by callers.
    let mut big_src = String::from("layout little ptr=8/8 int=8 f128=16\n");
    for i in 0..200_u32 {
        writeln!(
            big_src,
            "func external @f{i}(%x: i32) -> i32 {{\n\
               slot %s0: i32\n\
             bb0(%x: i32):\n\
               %p = stack_addr %s0\n\
               %one = const i32 1\n\
               %sum = add i32 %x, %one\n\
               store i32 %sum, %p\n\
               %v = load i32, %p\n\
               ret %v\n\
             }}"
        )?;
    }
    big_src.push_str(
        "func internal @undef_ret() -> i32 {\n\
           slot %s0: i32\n\
         bb0:\n\
           %p = stack_addr %s0\n\
           %u = const undef i32\n\
           store i32 %u, %p\n\
           %v = load i32, %p\n\
           ret %v\n\
         }\n\
         func external @ignore_caller() -> i32 {\n\
         bb0:\n\
           %unused = call @undef_ret()\n\
           %z = const i32 0\n\
           ret %z\n\
         }\n",
    );
    let mut m_big = parse_module(&big_src)?;
    verify_module(&m_big)?;
    let _ = optimize(&mut m_big, OptLevel::O1)?;
    verify_module(&m_big)?;
    ensure(
        interpret(&m_big, "f0", &[InterpValue::i32(41)])?
            .value
            .as_signed_int()
            == Some(42),
        "promoted function f0 mismatch",
    )?;
    ensure(
        stratum_mir::MirInterpreter::new(&m_big, strict_cfg)?
            .call_by_name("ignore_caller", &[])
            .is_err(),
        "callee with ignored return must preserve strict undef load trap after O1",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies batch 6 MIR opt, const-eval, and interpreter review reproducers end-to-end"
)]
fn review_batch6_opt_f128_and_interp_reproducers() -> TestResult {
    struct CountingHandler {
        calls: usize,
    }
    impl ExternCallHandler for CountingHandler {
        fn call(
            &mut self,
            _module: &MirModule,
            _name: &str,
            _args: &[InterpValue],
            _mem: &mut InterpMemory,
        ) -> stratum_mir::Result<InterpValue> {
            self.calls += 1;
            Ok(InterpValue::i32(99))
        }
    }

    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // 1. LICM must not hoist operations that consume `undef` (e.g. `elem_addr` on `const undef ptr`)
    //    out of a loop whose body never executes.
    let licm_undef_src = "\
        layout little ptr=8/8 int=8 f128=16
        global external @flag: i1 = i1 0
        func external @main() -> i32 {
        bb0:
          %faddr = global_addr @flag
          %up = const undef ptr
          %idx = const i64 1
          jump bb_hdr
        bb_hdr:
          %cond = load i1, %faddr, volatile
          br %cond, bb_body, bb_exit
        bb_body:
          %ea = elem_addr %up, i32, %idx
          %dead = ptrtoint %ea to i64
          jump bb_hdr
        bb_exit:
          %z = const i32 0
          ret %z
        }
    ";
    let mut m_licm = parse_module(licm_undef_src)?;
    verify_module(&m_licm)?;
    ensure(
        interpret(&m_licm, "main", &[])?.value.as_signed_int() == Some(0),
        "unoptimized volatile false loop with undef elem_addr must return 0",
    )?;
    let _ = optimize(&mut m_licm, OptLevel::O2)?;
    verify_module(&m_licm)?;
    ensure(
        interpret(&m_licm, "main", &[])?.value.as_signed_int() == Some(0),
        "-O2 LICM must not hoist undef elem_addr into preheader",
    )?;

    // 2. simplify_cfg must preserve traps on `const undef` identical-target branches and empty
    //    switches under `trap_on_uninit_read: true`.
    let simp_undef_src = "\
        func external @br_undef() -> i32 {
        bb0:
          %u = const undef i1
          br %u, bb1, bb1
        bb1:
          %z = const i32 0
          ret %z
        }
        func external @sw_undef() -> i32 {
        bb0:
          %u = const undef i32
          switch %u, default bb1, []
        bb1:
          %z = const i32 0
          ret %z
        }
    ";
    let mut m_simp = parse_module(simp_undef_src)?;
    verify_module(&m_simp)?;
    for name in ["br_undef", "sw_undef"] {
        ensure(
            stratum_mir::MirInterpreter::new(&m_simp, strict_cfg)?
                .call_by_name(name, &[])
                .is_err(),
            format!("{name} must trap before optimization under trap_on_uninit_read"),
        )?;
    }
    let _ = optimize(&mut m_simp, OptLevel::O1)?;
    verify_module(&m_simp)?;
    for name in ["br_undef", "sw_undef"] {
        ensure(
            stratum_mir::MirInterpreter::new(&m_simp, strict_cfg)?
                .call_by_name(name, &[])
                .is_err(),
            format!("{name} must still trap after -O1 under trap_on_uninit_read"),
        )?;
    }

    // 3. Verified `f128` arithmetic (`fadd`, `fsub`, `fmul`, `fdiv`, `frem`, high precision, and
    //    math intrinsics) executes in exact IEEE-754 binary128 without trapping.
    let f128_src = "\
        func external @add_one_one() -> f128 {
        bb0:
          %a = const f128 0x3fff0000000000000000000000000000
          %b = const f128 0x3fff0000000000000000000000000000
          %r = fadd f128 %a, %b
          ret %r
        }
        func external @hi_prec() -> i32 {
        bb0:
          // (2^100 + 1.0) - 2^100 == 1.0 (impossible via f64!)
          %big = const f128 0x40630000000000000000000000000000
          %one = const f128 0x3fff0000000000000000000000000000
          %sum = fadd f128 %big, %one
          %diff = fsub f128 %sum, %big
          %r = fptosi %diff to i32
          ret %r
        }
        func external @mul_div_rem() -> i32 {
        bb0:
          %three = const f128 0x40008000000000000000000000000000
          %two = const f128 0x40000000000000000000000000000000
          %five_half = const f128 0x40016000000000000000000000000000
          %six = fmul f128 %three, %two
          %q = fdiv f128 %six, %two
          %rem = frem f128 %five_half, %two
          %s = fadd f128 %q, %rem
          %r2 = fmul f128 %s, %two
          %out = fptosi %r2 to i32
          ret %out
        }
        func external @sqrt_four() -> i32 {
        bb0:
          %four = const f128 0x40010000000000000000000000000000
          %s = intrinsic @mir.fsqrt(%four) -> f128
          %out = fptosi %s to i32
          ret %out
        }
    ";
    let mut m_f128 = parse_module(f128_src)?;
    verify_module(&m_f128)?;
    ensure(
        interpret(&m_f128, "add_one_one", &[])?.value
            == InterpValue::Float128(0x4000_0000_0000_0000_0000_0000_0000_0000),
        "fadd f128 1.0 + 1.0 must equal 2.0",
    )?;
    ensure(
        interpret(&m_f128, "hi_prec", &[])?.value.as_signed_int() == Some(1),
        "(2^100 + 1.0) - 2^100 in f128 must preserve precision and return 1",
    )?;
    // (3.0 + 1.5) * 2.0 == 9
    ensure(
        interpret(&m_f128, "mul_div_rem", &[])?
            .value
            .as_signed_int()
            == Some(9),
        "f128 fmul/fdiv/frem result mismatch",
    )?;
    ensure(
        interpret(&m_f128, "sqrt_four", &[])?.value.as_signed_int() == Some(2),
        "f128 fsqrt(4.0) must return 2",
    )?;
    let _ = optimize(&mut m_f128, OptLevel::O2)?;
    verify_module(&m_f128)?;
    ensure(
        interpret(&m_f128, "hi_prec", &[])?.value.as_signed_int() == Some(1),
        "f128 constant folding at -O2 must preserve 113-bit precision",
    )?;

    // 4. Direct calls to declaration-only functions must validate argument count and types
    //    (including fixed prefix of variadic functions) before invoking the host handler.
    let ext_sig_src = "\
        declare external @f(i32) -> i32
        declare external @vf(i32, ...) -> i32
    ";
    let m_ext = parse_module(ext_sig_src)?;
    verify_module(&m_ext)?;
    let mut interp = stratum_mir::MirInterpreter::with_handler(
        &m_ext,
        InterpConfig::default(),
        CountingHandler { calls: 0 },
    )?;
    ensure(
        interp.call_by_name("f", &[]).is_err(),
        "call_by_name(\"f\", &[]) must fail argument count validation",
    )?;
    ensure(
        interp.call_by_name("f", &[InterpValue::i64(1)]).is_err(),
        "call_by_name(\"f\", &[i64]) must fail argument type validation",
    )?;
    ensure(
        interp
            .call_by_name("f", &[InterpValue::i32(1), InterpValue::i32(2)])
            .is_err(),
        "extra arg to non-variadic @f must fail validation",
    )?;
    ensure(
        interp.call_by_name("vf", &[]).is_err(),
        "missing fixed arg to variadic @vf must fail validation",
    )?;
    ensure(
        interp.call_by_name("vf", &[InterpValue::i64(1)]).is_err(),
        "wrong type on fixed prefix arg to variadic @vf must fail validation",
    )?;
    ensure(
        interp.handler().calls == 0,
        "host handler must not be invoked when argument validation fails",
    )?;
    ensure(
        interp
            .call_by_name("f", &[InterpValue::i32(7)])?
            .value
            .as_signed_int()
            == Some(99),
        "valid call to @f must succeed",
    )?;
    ensure(
        interp
            .call_by_name("vf", &[InterpValue::i32(7), InterpValue::i64(8)])?
            .value
            .as_signed_int()
            == Some(99),
        "valid variadic call to @vf must succeed",
    )?;
    ensure(
        interp.handler().calls == 2,
        "host handler should have been invoked exactly twice for valid calls",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers review batch 7 const_eval, interpreter, and optimizer regressions"
)]
fn review_batch7_opt_interp_and_const_eval_regressions() -> TestResult {
    // 1. Exact single-rounded f128 FMA (cancellation beyond 113 bits + special cases).
    //    a = 1 + 2^-60, b = 1 - 2^-60, c = -1 => exact a*b + c = -2^-120 (double-rounded gives 0!).
    let fma128_mir = "\
        func external @cancel_exact() -> i1 {
        bb0:
          %a = const f128 0x3fff0000000000000010000000000000
          %b = const f128 0x3ffeffffffffffffffe0000000000000
          %c = const f128 0xbfff0000000000000000000000000000
          %r = intrinsic @mir.fma(%a, %b, %c) -> f128
          %want = const f128 0xbf870000000000000000000000000000
          %eq = cmp.foeq f128 %r, %want
          ret %eq
        }
        func external @fma_specials() -> i32 {
        bb0:
          %inf = const f128 0x7fff0000000000000000000000000000
          %ninf = const f128 0xffff0000000000000000000000000000
          %pz = const f128 0x00000000000000000000000000000000
          %nz = const f128 0x80000000000000000000000000000000
          %one = const f128 0x3fff0000000000000000000000000000
          %huge = const f128 0x41ff0000000000000000000000000000
          %mid = const f128 0x40800000000000000000000000000000
          %qnan = intrinsic @mir.fma(%inf, %pz, %one) -> f128
          %inf_cancel = intrinsic @mir.fma(%inf, %one, %ninf) -> f128
          %inf_ok = intrinsic @mir.fma(%inf, %one, %one) -> f128
          %c_inf = intrinsic @mir.fma(%one, %one, %ninf) -> f128
          %z_nz = intrinsic @mir.fma(%nz, %one, %nz) -> f128
          %z_pz = intrinsic @mir.fma(%nz, %one, %pz) -> f128
          %z_c = intrinsic @mir.fma(%pz, %one, %one) -> f128
          %c_z = intrinsic @mir.fma(%one, %one, %pz) -> f128
          %big_diff = intrinsic @mir.fma(%huge, %one, %one) -> f128
          %neg_diff = intrinsic @mir.fma(%one, %one, %huge) -> f128
          %mid_diff = intrinsic @mir.fma(%mid, %one, %one) -> f128
          %exact_zero = intrinsic @mir.fma(%one, %one, %nz) -> f128
          %c_neg = const f128 0xbfff0000000000000000000000000000
          %cancel_zero = intrinsic @mir.fma(%one, %one, %c_neg) -> f128
          %c_two = const f128 0xc0000000000000000000000000000000
          %ca_gt_pa = intrinsic @mir.fma(%one, %one, %c_two) -> f128
          %ok1 = cmp.funo f128 %qnan, %qnan
          %ok2 = cmp.funo f128 %inf_cancel, %inf_cancel
          %ok3 = cmp.foeq f128 %inf_ok, %inf
          %ok4 = cmp.foeq f128 %c_inf, %ninf
          %ok5 = cmp.foeq f128 %z_nz, %pz
          %ok6 = cmp.foeq f128 %z_pz, %pz
          %ok7 = cmp.foeq f128 %z_c, %one
          %ok8 = cmp.foeq f128 %c_z, %one
          %ok9 = cmp.foeq f128 %big_diff, %huge
          %ok10 = cmp.foeq f128 %neg_diff, %huge
          %ok11 = cmp.foeq f128 %mid_diff, %mid
          %ok12 = cmp.foeq f128 %exact_zero, %one
          %ok13 = cmp.foeq f128 %cancel_zero, %pz
          %ok14 = cmp.foeq f128 %ca_gt_pa, %c_neg
          %a1 = and i1 %ok1, %ok2
          %a2 = and i1 %a1, %ok3
          %a3 = and i1 %a2, %ok4
          %a4 = and i1 %a3, %ok5
          %a5 = and i1 %a4, %ok6
          %a6 = and i1 %a5, %ok7
          %a7 = and i1 %a6, %ok8
          %a8 = and i1 %a7, %ok9
          %a9 = and i1 %a8, %ok10
          %a10 = and i1 %a9, %ok11
          %a11 = and i1 %a10, %ok12
          %a12 = and i1 %a11, %ok13
          %a13 = and i1 %a12, %ok14
          %res = zext %a13 to i32
          ret %res
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O2] {
        let mut m = parse_module(fma128_mir)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "cancel_exact", &[])?.value.as_int() == Some((IntBits::I1, 1)),
            format!("f128 FMA single-rounding cancellation failed at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "fma_specials", &[])?.value.as_signed_int() == Some(1),
            format!("f128 FMA special cases failed at {lvl:?}"),
        )?;
    }

    // 2. fmin/fmax deterministic signed zero (-0.0 < +0.0) for f32 and f64.
    let fmm_mir = "\
        func external @main() -> i32 {
        bb0:
          %pz32 = const f32 0x00000000
          %nz32 = const f32 0x80000000
          %min32a = intrinsic @mir.fmin(%pz32, %nz32) -> f32
          %min32b = intrinsic @mir.fmin(%nz32, %pz32) -> f32
          %max32a = intrinsic @mir.fmax(%pz32, %nz32) -> f32
          %max32b = intrinsic @mir.fmax(%nz32, %pz32) -> f32
          %b1 = bitcast %min32a to i32
          %b2 = bitcast %min32b to i32
          %b3 = bitcast %max32a to i32
          %b4 = bitcast %max32b to i32
          %k_nz = const i32 -2147483648
          %k_pz = const i32 0
          %ok1 = cmp.eq i32 %b1, %k_nz
          %ok2 = cmp.eq i32 %b2, %k_nz
          %ok3 = cmp.eq i32 %b3, %k_pz
          %ok4 = cmp.eq i32 %b4, %k_pz
          %pz64 = const f64 0x0000000000000000
          %nz64 = const f64 0x8000000000000000
          %min64 = intrinsic @mir.fmin(%pz64, %nz64) -> f64
          %max64 = intrinsic @mir.fmax(%nz64, %pz64) -> f64
          %d1 = bitcast %min64 to i64
          %d2 = bitcast %max64 to i64
          %k_nz64 = const i64 -9223372036854775808
          %k_pz64 = const i64 0
          %ok5 = cmp.eq i64 %d1, %k_nz64
          %ok6 = cmp.eq i64 %d2, %k_pz64
          %a1 = and i1 %ok1, %ok2
          %a2 = and i1 %a1, %ok3
          %a3 = and i1 %a2, %ok4
          %a4 = and i1 %a3, %ok5
          %a5 = and i1 %a4, %ok6
          %r = zext %a5 to i32
          ret %r
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O2] {
        let mut m = parse_module(fmm_mir)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(1),
            format!("fmin/fmax signed zero determinism failed at {lvl:?}"),
        )?;
    }

    // 3. Critical #3: mem2reg + BitCast (f32 -> f32 and i32 -> vec<4 x i8>) on undef preserves
    //    default-mode zero and strict-mode trap.
    let bitcast_undef_mir = "\
        func external @f32_id() -> f32 {
          slot %s: f32
        bb0:
          %p = stack_addr %s
          %u = const undef f32
          store f32 %u, %p
          %v = load f32, %p
          %r = bitcast %v to f32
          ret %r
        }
        func external @i32_to_vec() -> i8 {
          slot %s: i32
        bb0:
          %p = stack_addr %s
          %u = const undef i32
          store i32 %u, %p
          %v = load i32, %p
          %vc = bitcast %v to vec<4 x i8>
          %z0 = const i32 0
          %e = vec_extract %vc, %z0
          ret %e
        }
    ";
    let strict_cfg = InterpConfig {
        layout: DataLayout::lp64(),
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = parse_module(bitcast_undef_mir)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "f32_id", &[])?.value == InterpValue::Float32(0),
            format!("f32 bitcast undef must yield 0.0 at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "i32_to_vec", &[])?.value.as_signed_int() == Some(0),
            format!("i32->vec bitcast undef must yield 0 at {lvl:?}"),
        )?;
        let mut strict = stratum_mir::MirInterpreter::new(&m, strict_cfg)?;
        ensure(
            strict.call_by_name("f32_id", &[]).is_err(),
            format!("f32 bitcast undef must trap in strict mode at {lvl:?}"),
        )?;
        ensure(
            strict.call_by_name("i32_to_vec", &[]).is_err(),
            format!("i32->vec bitcast undef must trap in strict mode at {lvl:?}"),
        )?;
    }

    // 4. Critical #4: FieldAddr / ElemAddr on FuncPtr does not trap (sound across LICM & DCE).
    let fn_gep_mir = "\
        func external @target() -> void { bb0: ret }
        func external @loop_gep(%c0: i1) -> i32 {
        bb0(%c0: i1):
          %fn = func_addr @target
          %idx = const i64 0
          jump bb_hdr
        bb_hdr:
          br %c0, bb_body, bb_exit
        bb_body:
          %p1 = elem_addr %fn, i8, %idx
          %p2 = field_addr %fn, struct { i32, i32 }, 1
          %sink = ptrtoint %p1 to i64
          %sink2 = ptrtoint %p2 to i64
          jump bb_hdr
        bb_exit:
          %z = const i32 42
          ret %z
        }
        func external @dce_gep() -> i32 {
        bb0:
          %fn = func_addr @target
          %idx = const i64 0
          %p = elem_addr %fn, i8, %idx
          %z = const i32 42
          ret %z
        }
    ";
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = parse_module(fn_gep_mir)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "loop_gep", &[InterpValue::bool(false)])?
                .value
                .as_signed_int()
                == Some(42),
            format!("loop_gep(false) failed at {lvl:?}"),
        )?;
        ensure(
            interpret(&m, "dce_gep", &[])?.value.as_signed_int() == Some(42),
            format!("dce_gep failed at {lvl:?}"),
        )?;
    }

    // 5. DSE preserves observable stores before trapping NoAlias store, stricter-align overwrite,
    //    and trapping pure/undef instructions.
    {
        let dse_trap_mir = "\
            global external @g: i32 = i32 0
            global external const @ro: i32 = i32 0
            func external @trap_noalias() -> i32 {
            bb0:
              %pg = global_addr @g
              %pro = global_addr @ro
              %c1 = const i32 1
              %c2 = const i32 2
              store i32 %c1, %pg
              store i32 %c1, %pro
              store i32 %c2, %pg
              ret %c2
            }
            func external @trap_order_sym() -> i32 {
            bb0:
              %pg = global_addr @g
              %pro = global_addr @ro
              %c1 = const i32 1
              %c2 = const i32 2
              store i32 %c1, %pro
              store i32 %c1, %pg
              store i32 %c2, %pro
              ret %c2
            }
            func external @trap_div() -> i32 {
            bb0:
              %pg = global_addr @g
              %c1 = const i32 1
              %c2 = const i32 2
              %z = const i32 0
              store i32 %c1, %pg
              %q = sdiv i32 %c1, %z
              store i32 %c2, %pg
              ret %c2
            }
            func external @trap_stricter_align() -> i32 {
              slot %buf: [i8; 16], align 8
            bb0:
              %b = stack_addr %buf
              %one = const i64 1
              %p = elem_addr %b, i8, %one
              %c1 = const i32 1
              %c2 = const i32 2
              store i32 %c1, %p, align 1
              store i32 %c2, %p, align 8
              ret %c2
            }
            func external @trap_undef_between_stores() -> i32 {
            bb0:
              %pg = global_addr @g
              %c1 = const i32 1
              %c2 = const i32 2
              %u = const undef i32
              store i32 %c1, %pg
              %bad = add i32 %u, %u
              store i32 %c2, %pg
              ret %c2
            }
        ";
        let mut m = parse_module(dse_trap_mir)?;
        let changed = run_pass(&mut m, PassId::Dse)?;
        ensure(
            !changed,
            "DSE must not eliminate any store before a potential trap",
        )?;
        verify_module(&m)?;
    }

    // 6. Narrow-pointer (ilp32) negative-offset spill/reload and OOB wraparound rejection, plus
    //    FuncPtr byte corruption, nested StackRestore token invalidation, and va_list ABA trap.
    {
        let ilp32_cfg = InterpConfig {
            layout: DataLayout::ilp32(),
            ..InterpConfig::default()
        };
        let ptr_mir = "\
            layout little ptr=4/4 int=4 f128=16
            func external @neg_off_roundtrip() -> i32 {
              slot %arr: [i32; 4]
              slot %spill: ptr
            bb0:
              %base = stack_addr %arr
              %c99 = const i32 99
              store i32 %c99, %base
              %neg1 = const i64 -1
              %p_neg = elem_addr %base, i32, %neg1
              %sp = stack_addr %spill
              store ptr %p_neg, %sp
              %reloaded = load ptr, %sp
              %pos1 = const i64 1
              %back = elem_addr %reloaded, i32, %pos1
              %val = load i32, %back
              ret %val
            }
            func external @oob_wrap_forged() -> i32 {
              slot %arr: [i32; 2]
              slot %spill: ptr
            bb0:
              %base = stack_addr %arr
              %c7 = const i32 7
              store i32 %c7, %base
              %wrap = const i64 4294967296
              %p_wrap = elem_addr %base, i8, %wrap
              %sp = stack_addr %spill
              store ptr %p_wrap, %sp
              %reloaded = load ptr, %sp
              %val = load i32, %reloaded
              ret %val
            }
        ";
        let m_ptr = parse_module(ptr_mir)?;
        verify_module(&m_ptr)?;
        let mut interp = stratum_mir::MirInterpreter::new(&m_ptr, ilp32_cfg)?;
        ensure(
            interp
                .call_by_name("neg_off_roundtrip", &[])?
                .value
                .as_signed_int()
                == Some(99),
            "ilp32 negative-offset pointer spill/reload must preserve provenance and offset",
        )?;
        ensure(
            interp.call_by_name("oob_wrap_forged", &[]).is_err(),
            "ilp32 2^32 OOB wraparound must NOT forge valid base provenance",
        )?;
    }

    {
        // Corrupted FuncPtr byte must not remain callable.
        let fn_corrupt_mir = "\
            func external @callee() -> i32 { bb0: %z = const i32 5 ret %z }
            func external @main() -> i32 {
              slot %fp: ptr
            bb0:
              %p = stack_addr %fp
              %f = func_addr @callee
              store ptr %f, %p
              %b = load i8, %p
              %one = const i8 1
              %b2 = xor i8 %b, %one
              store i8 %b2, %p
              %bad_f = load ptr, %p
              %r = call_indirect %bad_f : fn() -> i32 ()
              ret %r
            }
            func external @memcpy_shifted() -> i32 {
              slot %fp: ptr
              slot %dst: ptr
            bb0:
              %p = stack_addr %fp
              %d = stack_addr %dst
              %f = func_addr @callee
              store ptr %f, %p
              store ptr %f, %d
              %one = const i64 1
              %p1 = elem_addr %p, i8, %one
              intrinsic @mir.memcpy(%d, %p1, %one)
              %bad_f = load ptr, %d
              %r = call_indirect %bad_f : fn() -> i32 ()
              ret %r
            }
        ";
        let m_fc = parse_module(fn_corrupt_mir)?;
        verify_module(&m_fc)?;
        ensure(
            interpret(&m_fc, "main", &[]).is_err(),
            "corrupted FuncPtr bytes must trap when called",
        )?;
        ensure(
            interpret(&m_fc, "memcpy_shifted", &[]).is_err(),
            "memcpy-shifted FuncPtr with uniform provenance must still trap",
        )?;
    }

    {
        // Nested StackSave / StackRestore invalidates inner saved watermark.
        let stack_tok_mir = "\
            func external @main() -> i32 {
            bb0:
              %t1 = stack_save
              %n = const i64 4
              %a1 = alloca i32, %n
              %t2 = stack_save
              %a2 = alloca i32, %n
              stack_restore %t1
              stack_restore %t2
              %z = const i32 0
              ret %z
            }
        ";
        let m_st = parse_module(stack_tok_mir)?;
        verify_module(&m_st)?;
        ensure(
            interpret(&m_st, "main", &[]).is_err(),
            "restoring inner watermark after outer restore must trap",
        )?;
    }

    {
        // va_list ABA aliasing prevented after va_end + second va_start; invalid config rejected.
        let va_aba_mir = "\
            func external @varfn(%n: i32, ...) -> i32 {
              slot %ap1: ptr
              slot %ap2: ptr
              slot %copy: ptr
            bb0(%n: i32):
              %p1 = stack_addr %ap1
              %p2 = stack_addr %ap2
              %pc = stack_addr %copy
              intrinsic @mir.va_start(%p1)
              %raw = load ptr, %p1
              store ptr %raw, %pc
              intrinsic @mir.va_end(%p1)
              intrinsic @mir.va_start(%p2)
              %x = intrinsic @mir.va_arg<i32>(%pc) -> i32
              intrinsic @mir.va_end(%p2)
              ret %x
            }
        ";
        let m_va = parse_module(va_aba_mir)?;
        verify_module(&m_va)?;
        ensure(
            interpret(&m_va, "varfn", &[InterpValue::i32(1), InterpValue::i32(77)]).is_err(),
            "stale copied va_list handle must not alias a fresh va_start handle",
        )?;
        let bad_cfg = InterpConfig {
            layout: DataLayout {
                pointer_bytes: 4,
                pointer_align: 8,
                ..DataLayout::ilp32()
            },
            ..InterpConfig::default()
        };
        ensure(
            stratum_mir::MirInterpreter::new(&m_va, bad_cfg).is_err(),
            "MirInterpreter::new must reject invalid DataLayout",
        )?;
    }

    {
        // Weak/Common functions must not be inlined; PassManager::for_level(O0) with verify_each verifies.
        let weak_mir = "\
            func weak @w() -> i32 { bb0: %c = const i32 5 ret %c }
            func common @cm() -> i32 { bb0: %c = const i32 6 ret %c }
            func external @main() -> i32 {
            bb0:
              %a = call @w()
              %b = call @cm()
              %s = add i32 %a, %b
              ret %s
            }
        ";
        let mut m_w = parse_module(weak_mir)?;
        ensure(
            !run_pass(&mut m_w, PassId::Inline)?,
            "Weak/Common functions must not be inlined",
        )?;

        let mut bad_m = parse_module("func external @f() -> i32 { bb0: ret }")?;
        let mut pm = PassManager::for_level(OptLevel::O0);
        pm.set_verify_each(true);
        ensure(
            pm.run(&mut bad_m).is_err(),
            "PassManager(O0) with verify_each=true must still verify module",
        )?;
    }

    {
        // mem2reg ignored_callees handles Invoke normal target, indirect calls, and order-independent dead stores.
        let mem2reg_ign_mir = "\
            func internal @callee() -> i32 {
              slot %s: i32
            bb0:
              %p = stack_addr %s
              %u = const undef i32
              store i32 %u, %p
              %v = load i32, %p
              %r = add i32 %v, %v
              ret %r
            }
            func external @caller_dead_slot() -> i32 {
              slot %dead: i32
            bb0:
              %p = stack_addr %dead
              %r = call @callee()
              store i32 %r, %p
              %z = const i32 1
              ret %z
            }
            func external @caller_invoke() -> i32 {
            bb0:
              invoke @callee() -> bb_ok unwind bb_unw
            bb_ok(%ign: i32):
              %z = const i32 2
              ret %z
            bb_unw(%ex: ptr, %sel: i32):
              resume %ex, %sel
            }
            func external @caller_indirect() -> i32 {
            bb0:
              %f = func_addr @callee
              %ign = call_indirect %f : fn() -> i32 ()
              %z = const i32 3
              ret %z
            }
            func internal @void_callee() -> void { bb0: ret }
            func external @caller_invoke_void_and_indirect() -> i32 {
            bb0:
              invoke @void_callee() -> bb1 unwind bb_unw
            bb1:
              %f = func_addr @callee
              invoke_indirect %f : fn() -> i32 () -> bb2 unwind bb_unw
            bb2(%ign: i32):
              %z = const i32 4
              ret %z
            bb_unw(%ex: ptr, %sel: i32):
              resume %ex, %sel
            }
        ";
        let mut m_ign = parse_module(mem2reg_ign_mir)?;
        let _ = run_pass(&mut m_ign, PassId::Mem2Reg)?;
        verify_module(&m_ign)?;
        ensure(
            interpret(&m_ign, "caller_dead_slot", &[])?
                .value
                .as_signed_int()
                == Some(1),
            "caller_dead_slot must return 1",
        )?;
        ensure(
            interpret(&m_ign, "caller_invoke", &[])?
                .value
                .as_signed_int()
                == Some(2),
            "caller_invoke must return 2",
        )?;
        ensure(
            interpret(&m_ign, "caller_indirect", &[])?
                .value
                .as_signed_int()
                == Some(3),
            "caller_indirect must return 3",
        )?;
        ensure(
            interpret(&m_ign, "caller_invoke_void_and_indirect", &[])?
                .value
                .as_signed_int()
                == Some(4),
            "caller_invoke_void_and_indirect must return 4",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-8 interpreter memory/aggregate budgets, undef semantics, alloca overflow, and inline slot bloat (R-1, R-6, R-7, R-8)"
)]
fn review_batch8_opt_interp_and_memory_budget_regressions() -> TestResult {
    // R-1: Huge ZST array load, huge const zero array/union, and huge alloca must trap cleanly
    // with Error::Interp instead of panicking with capacity overflow or OOM abort.
    for (label, mir_src) in [
        (
            "huge ZST array slot load",
            "func external @main() -> i32 {
               slot %s0: [struct {}; 1152921504606846976]
             bb0:
               %p = stack_addr %s0
               %v = load [struct {}; 1152921504606846976], %p
               %z = const i32 0
               ret %z
             }",
        ),
        (
            "huge const zero array",
            "func external @main() -> i32 {
             bb0:
               %v = const zero [i8; 1152921504606846976]
               %z = const i32 0
               ret %z
             }",
        ),
        (
            "huge const zero union",
            "func external @main() -> i32 {
             bb0:
               %v = const zero union { \"a\": [i8; 18446744073709551615] }
               %z = const i32 0
               ret %z
             }",
        ),
        (
            "huge LP64 alloca",
            "func external @main() -> i32 {
             bb0:
               %n = const i64 1152921504606846976
               %p = alloca i8, %n
               %z = const i32 0
               ret %z
             }",
        ),
    ] {
        let m = parse_module(mir_src)?;
        verify_module(&m)?;
        let res = interpret(&m, "main", &[]);
        ensure(
            matches!(res, Err(Error::Interp(_))),
            format!("R-1 `{label}` must trap cleanly with Error::Interp, got: {res:?}"),
        )?;
    }

    // Custom tight InterpConfig budgets trap cleanly.
    {
        let m = parse_module(
            "func external @main() -> i32 {
               slot %s0: [i8; 64]
             bb0:
               %z = const i32 0
               ret %z
             }",
        )?;
        verify_module(&m)?;
        let tight_mem = InterpConfig {
            max_memory_bytes: 32,
            ..InterpConfig::default()
        };
        ensure(
            matches!(
                interpret_with_handler(&m, "main", &[], tight_mem, stratum_mir::NoopExternHandler,),
                Err(Error::Interp(_))
            ),
            "tight max_memory_bytes must trap cleanly",
        )?;
    }

    // R-6: InterpValue::Undef in aggregate, vector, pointer-cmp, pointer-cast, va_arg, and
    // inst_combine vector-mask `select %m, %u, %u`.
    {
        let vec_sel_mir = "\
            func external @main() -> i32 {
            bb0:
              %t = const i1 1
              %m = vec_splat %t, 4
              %u = const undef vec<4 x i32>
              %s = select vec<4 x i32> %m, %u, %u
              %c42 = const i32 42
              %i0 = const i32 0
              %v = vec_insert %s, %c42, %i0
              %r = vec_extract %v, %i0
              ret %r
            }
        ";
        let base = parse_module(vec_sel_mir)?;
        verify_module(&base)?;
        let base_text = base.dump();
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            for strict in [false, true] {
                let cfg = InterpConfig {
                    trap_on_uninit_read: strict,
                    ..InterpConfig::default()
                };
                let got =
                    interpret_with_handler(&m, "main", &[], cfg, stratum_mir::NoopExternHandler)?
                        .value
                        .as_signed_int();
                ensure(
                    got == Some(42),
                    format!("R-6 vector select undef ({lvl:?}, strict={strict}): got {got:?}"),
                )?;
            }
        }

        let undef_ops_mir = "\
            func external @va_sink(%n: i32, ...) -> i32 {
              slot %vl: ptr
            bb0(%n: i32):
              %p = stack_addr %vl
              intrinsic @mir.va_start(%p)
              %a = intrinsic @mir.va_arg<i32>(%p) -> i32
              intrinsic @mir.va_end(%p)
              ret %n
            }
            func external @main() -> i32 {
            bb0:
              %su = const undef struct { i32, i32 }
              %c10 = const i32 10
              %s1 = insert_value %su, %c10, 0
              %e0 = extract_value %s1, 0
              %au = const undef [i32; 2]
              %c20 = const i32 20
              %a1 = insert_value %au, %c20, 1
              %ae = extract_value %a1, 1
              %bfu = const undef struct { \"x\": i32 : 4, \"y\": i32 : 4 }
              %c5 = const i32 5
              %bf1 = insert_value %bfu, %c5, 0
              %bfe = extract_value %bf1, 0
              %vu = const undef vec<4 x i32>
              %c7 = const i32 7
              %va = vec_splat %c7, 4
              %vs = vec_shuffle %va, %vu, [3, 2, 1, 0]
              %i0 = const i32 0
              %v0 = vec_extract %vs, %i0
              %up = const undef ptr
              %np = const null
              %pc = cmp.eq ptr %up, %np
              %pci = zext %pc to i32
              %vp1 = const undef vec<2 x ptr>
              %vp2 = vec_splat %np, 2
              %vpc = cmp.eq vec<2 x ptr> %vp1, %vp2
              %vp0 = vec_extract %vpc, %i0
              %vp0i = zext %vp0 to i32
              %ui = const undef i32
              %vr = call @va_sink(%c5, %ui)
              %t0 = add i32 %e0, %ae
              %t1 = add i32 %t0, %bfe
              %t2 = add i32 %t1, %v0
              %t3 = add i32 %t2, %pci
              %t4 = add i32 %t3, %vp0i
              %res = add i32 %t4, %vr
              ret %res
            }
        ";
        let m_u = parse_module(undef_ops_mir)?;
        verify_module(&m_u)?;
        let got = interpret(&m_u, "main", &[])?.value.as_signed_int();
        ensure(
            got == Some(49),
            format!("R-6 undef aggregate/vec/ptr/va_arg expected 49, got {got:?}"),
        )?;
    }

    // R-7: `alloca` with overflowing element type and count 0 must trap via checked_size_of.
    {
        let ovf_alloca_mir = "\
            func external @main() -> i32 {
            bb0:
              %z0 = const i64 0
              %p = alloca [[i8; 4294967296]; 4294967296], %z0
              %r = const i32 0
              ret %r
            }
        ";
        let m_ovf = parse_module(ovf_alloca_mir)?;
        verify_module(&m_ovf)?;
        ensure(
            matches!(interpret(&m_ovf, "main", &[]), Err(Error::Interp(_))),
            "R-7 alloca with overflowing element type and count 0 must trap",
        )?;
    }

    // R-8: `run_inline` must not clone large non-promotable array slots into caller frames on AVR16.
    {
        let avr_inline_mir = "\
            layout little ptr=2/1 int=1 f128=1
            func internal @use_buf(%x: i16) -> i16 {
              slot %buf: [i8; 16000]
            bb0(%x: i16):
              %p = stack_addr %buf
              %z = const zero [i8; 16000]
              store [i8; 16000] %z, %p
              ret %x
            }
            func external @main() -> i16 {
            bb0:
              %c1 = const i16 1
              %c2 = const i16 2
              %a = call @use_buf(%c1)
              %b = call @use_buf(%c2)
              %s = add i16 %a, %b
              ret %s
            }
        ";
        let base = parse_module(avr_inline_mir)?;
        verify_module(&base)?;
        let base_text = base.dump();
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&base_text)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            let got =
                interpret_with_handler(&m, "main", &[], avr_cfg, stratum_mir::NoopExternHandler)?
                    .value
                    .as_signed_int();
            ensure(
                got == Some(3),
                format!("R-8 AVR16 {lvl:?}: expected 3 without stack OOM, got {got:?}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-1, R-2, R-3, R-28..R-36 MIR optimization and interpreter regressions"
)]
fn review_batch9_opt_and_interp_regressions() -> TestResult {
    use core::fmt::Write as _;

    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // R-1: `run_dse` / `O2` must not eliminate a prior `Store(Undef)` before a same-type
    // non-`Undef` store into a padded struct, non-power-of-two vector, or array thereof.
    {
        for (label, ty_str, size_bytes, pad_off) in [
            ("padded struct", "struct { \"a\": i8, \"b\": i32 }", 8, 1),
            ("vec3 i32", "vec<3 x i32>", 16, 12),
            (
                "array of padded struct",
                "[struct { \"a\": i8, \"b\": i32 }; 2]",
                16,
                1,
            ),
        ] {
            let mir = format!(
                "layout little ptr=8/8 int=8 f128=16\n\
                 func external @main() -> i8 {{\n\
                   slot %s0: {ty_str}\n\
                 bb0:\n\
                   %p = stack_addr %s0\n\
                   %fill = const i8 170\n\
                   %sz = const i64 {size_bytes}\n\
                   intrinsic @mir.memset(%p, %fill, %sz)\n\
                   %u = const undef {ty_str}\n\
                   store {ty_str} %u, %p\n\
                   %z = const zero {ty_str}\n\
                   store {ty_str} %z, %p\n\
                   %off = const i64 {pad_off}\n\
                   %padp = elem_addr %p, i8, %off\n\
                   %b = load i8, %padp\n\
                   ret %b\n\
                 }}\n"
            );
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(&mir)?;
                verify_module(&m)?;
                let mut pm = PassManager::for_level(lvl);
                pm.set_verify_each(true);
                let _ = pm.run(&mut m)?;
                let got = interpret(&m, "main", &[])?.value.as_signed_int();
                ensure(
                    got == Some(0),
                    format!("R-1 {label} {lvl:?} default mode expected 0x00, got {got:?}"),
                )?;
                let strict_res =
                    stratum_mir::MirInterpreter::new(&m, strict_cfg)?.call_by_name("main", &[]);
                ensure(
                    strict_res.is_err(),
                    format!("R-1 {label} {lvl:?} strict mode must trap on padding byte"),
                )?;
            }
        }
    }

    // R-2: Cumulative host memory budget rejects `const zero` and `ConstValue::Aggregate`
    // arrays of large unions/bit-field structs before allocating.
    {
        let huge_zero_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %z = const zero [union { [i8; 67108864] }; 100000]
              %c = const i32 0
              ret %c
            }
        ";
        let m = parse_module(huge_zero_mir)?;
        verify_module(&m)?;
        ensure(
            matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
            "R-2 huge array-of-union const zero must trap on host memory budget",
        )?;

        // Also test `ConstValue::Aggregate` exceeding a small custom `max_memory_bytes`.
        let small_agg_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %a = const agg [union { [i8; 1024] }; 2] { zero union { [i8; 1024] }, zero union { [i8; 1024] } }
              %c = const i32 0
              ret %c
            }
        ";
        let m_agg = parse_module(small_agg_mir)?;
        verify_module(&m_agg)?;
        let tight_cfg = InterpConfig {
            max_memory_bytes: 1500,
            ..InterpConfig::default()
        };
        ensure(
            matches!(
                stratum_mir::MirInterpreter::new(&m_agg, tight_cfg)?.call_by_name("main", &[]),
                Err(Error::Interp(_))
            ),
            "R-2 ConstValue::Aggregate exceeding cumulative max_memory_bytes must trap",
        )?;
    }

    // R-3: Malformed variadic host arguments must be rejected cleanly without panicking.
    {
        let va_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @va_union(%n: i32, ...) -> i32 {
              slot %ap: ptr
              slot %dst: union { \"a\": i32, \"b\": i32 }
            bb0(%n: i32):
              %app = stack_addr %ap
              intrinsic @mir.va_start(%app)
              %u = intrinsic @mir.va_arg<union { \"a\": i32, \"b\": i32 }>(%app) -> union { \"a\": i32, \"b\": i32 }
              %dp = stack_addr %dst
              store union { \"a\": i32, \"b\": i32 } %u, %dp
              intrinsic @mir.va_end(%app)
              ret %n
            }
            func external @va_arr(%n: i32, ...) -> i32 {
              slot %ap: ptr
              slot %dst: [[i8; 32]; 1]
            bb0(%n: i32):
              %app = stack_addr %ap
              intrinsic @mir.va_start(%app)
              %a = intrinsic @mir.va_arg<[[i8; 32]; 1]>(%app) -> [[i8; 32]; 1]
              %dp = stack_addr %dst
              store [[i8; 32]; 1] %a, %dp
              intrinsic @mir.va_end(%app)
              ret %n
            }
        ";
        let mut m = parse_module(va_mir)?;
        verify_module(&m)?;
        let u_ty = {
            let fid = m.find_func("va_union").ok_or("va_union")?;
            m.func(fid).slots.iter().nth(1).ok_or("dst")?.1.ty
        };
        let arr2d_ty = {
            let fid = m.find_func("va_arr").ok_or("va_arr")?;
            m.func(fid).slots.iter().nth(1).ok_or("dst")?.1.ty
        };
        let bad_raw = InterpValue::Raw {
            ty: u_ty,
            bytes: vec![0; 4],
            init: Vec::new(),
            prov: Vec::new(),
        };
        ensure(
            matches!(
                interpret(&m, "va_union", &[InterpValue::i32(1), bad_raw]),
                Err(Error::Interp(_))
            ),
            "R-3 malformed Raw variadic arg must return Err(Error::Interp) without panicking",
        )?;
        let bad_agg = InterpValue::Aggregate {
            ty: arr2d_ty,
            elements: vec![InterpValue::i32(1)],
        };
        ensure(
            matches!(
                interpret(&m, "va_arr", &[InterpValue::i32(1), bad_agg]),
                Err(Error::Interp(_))
            ),
            "R-3 malformed Aggregate variadic arg must return Err(Error::Interp) without panicking",
        )?;
        let _ = &mut m;
    }

    // R-28: `run_tco` / `O2` must bail out when caller uses `stack_save` / `stack_restore`.
    {
        let tco_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @callee(%caller_tok: ptr) -> i32 {
            bb0(%caller_tok: ptr):
              %callee_tok = stack_save
              %eq = cmp.eq ptr %caller_tok, %callee_tok
              %res = zext %eq to i32
              ret %res
            }
            func external @main() -> i32 {
            bb0:
              %t = stack_save
              %r = call @callee(%t)
              ret %r
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(tco_mir)?;
            verify_module(&m)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(0),
                format!("R-28 {lvl:?} caller/callee stack_save tokens must differ, got {got:?}"),
            )?;
        }
    }

    // R-29: `mem2reg` on a function with many parameter/local loads runs in linear time and
    // preserves both normal and strict-undef semantics.
    {
        let mut src = String::from(
            "layout little ptr=8/8 int=8 f128=16\n\
             func external @many_loads(%x: i32) -> i32 {\n\
               slot %s0: i32\n\
             bb0(%x: i32):\n\
               %p = stack_addr %s0\n\
               store i32 %x, %p\n\
               %acc0 = const i32 0\n",
        );
        for i in 0..250_u32 {
            writeln!(
                src,
                "  %v{i} = load i32, %p\n\
                   %acc{} = add i32 %acc{i}, %v{i}",
                i + 1
            )?;
        }
        src.push_str("  ret %acc250\n}\n");
        let mut m = parse_module(&src)?;
        verify_module(&m)?;
        let _ = run_pass(&mut m, PassId::Mem2Reg)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "many_loads", &[InterpValue::i32(2)])?
                .value
                .as_signed_int()
                == Some(500),
            "R-29 mem2reg many_loads expected 500",
        )?;
    }

    // R-30: Zero-length array DAG does not hang exponentially in `const zero`, and
    // `[[i8; 2000000]; 0]` does not trigger false aggregate element budget errors.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let mut prev = m.ty_int(IntBits::I8)?;
        for _ in 0..40 {
            let s = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    stratum_mir::StructField {
                        name: None,
                        ty: prev,
                        bit_width: None,
                    },
                    stratum_mir::StructField {
                        name: None,
                        ty: prev,
                        bit_width: None,
                    },
                ],
                packed: false,
            })?;
            prev = m.intern_type(MirType::Array { elem: s, len: 0 })?;
        }
        let i32_t = m.ty_i32()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_t,
            variadic: false,
        })?;
        let fname = m.intern("main")?;
        let fid = m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let _z = b.emit_val(InstKind::Const(stratum_mir::ConstValue::Zero(prev)), prev)?;
            let c = b.const_int(IntBits::I32, 7)?;
            b.ret(Some(c))?;
        }
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(7),
            "R-30 zero-length array DAG const zero must complete immediately",
        )?;

        let zero_outer_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %z = const zero [[i8; 2000000]; 0]
              %c = const i32 9
              ret %c
            }
        ";
        let m_z = parse_module(zero_outer_mir)?;
        verify_module(&m_z)?;
        ensure(
            interpret(&m_z, "main", &[])?.value.as_signed_int() == Some(9),
            "R-30 const zero [[i8; 2000000]; 0] must not falsely exceed element budget",
        )?;
    }

    // R-31: Function pointer provenance bypasses must trap, while ptrtoint-exposed round-trip works.
    {
        let fn_prov_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @f0() -> i32 {
            bb0:
              %c = const i32 10
              ret %c
            }
            func internal @f1() -> i32 {
            bb0:
              %c = const i32 20
              ret %c
            }
            func external @partial_overwrite() -> i32 {
              slot %fp: ptr
            bb0:
              %p = stack_addr %fp
              %fa = const func_addr @f0
              store ptr %fa, %p
              %b0 = load i8, %p
              store i8 %b0, %p
              %loaded = load ptr, %p
              %r = call_indirect %loaded : fn() -> i32 ()
              ret %r
            }
            func external @elem_addr_jump() -> i32 {
            bb0:
              %fa = const func_addr @f0
              %off = const i64 16
              %bad = elem_addr %fa, i8, %off
              %r = call_indirect %bad : fn() -> i32 ()
              ret %r
            }
            func external @unexposed_inttoptr() -> i32 {
            bb0:
              %raw = const i64 -9223372036854775792
              %p = inttoptr %raw to ptr
              %r = call_indirect %p : fn() -> i32 ()
              ret %r
            }
            func external @exposed_roundtrip() -> i32 {
            bb0:
              %fa = const func_addr @f1
              %i = ptrtoint %fa to i64
              %p = inttoptr %i to ptr
              %r = call_indirect %p : fn() -> i32 ()
              ret %r
            }
        ";
        let m = parse_module(fn_prov_mir)?;
        verify_module(&m)?;
        for bad in ["partial_overwrite", "elem_addr_jump", "unexposed_inttoptr"] {
            ensure(
                matches!(interpret(&m, bad, &[]), Err(Error::Interp(_))),
                format!("R-31 `{bad}` must trap on missing/unexposed function provenance"),
            )?;
        }
        ensure(
            interpret(&m, "exposed_roundtrip", &[])?
                .value
                .as_signed_int()
                == Some(20),
            "R-31 exposed ptrtoint->inttoptr function pointer round-trip must succeed",
        )?;
    }

    // R-32: Per-bit initialization tracking on shared bit-field bytes.
    {
        let bf_init_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @undef_sibling_preserves_init() -> i32 {
            bb0:
              %s0 = const zero struct { \"x\": i32 : 4, \"y\": i32 : 4 }
              %v5 = const i32 5
              %s1 = insert_value %s0, %v5, 0
              %u = const undef i32
              %s2 = insert_value %s1, %u, 1
              %x = extract_value %s2, 0
              ret %x
            }
            func external @init_sibling_does_not_launder_uninit() -> i32 {
            bb0:
              %s0 = const undef struct { \"x\": i32 : 4, \"y\": i32 : 4 }
              %v5 = const i32 5
              %s1 = insert_value %s0, %v5, 0
              %y = extract_value %s1, 1
              ret %y
            }
        ";
        let m = parse_module(bf_init_mir)?;
        verify_module(&m)?;
        let ok = stratum_mir::MirInterpreter::new(&m, strict_cfg)?
            .call_by_name("undef_sibling_preserves_init", &[])?;
        ensure(
            ok.value.as_signed_int() == Some(5),
            "R-32 writing undef to sibling bit-field y must not clobber init bits of x",
        )?;
        let trap = stratum_mir::MirInterpreter::new(&m, strict_cfg)?
            .call_by_name("init_sibling_does_not_launder_uninit", &[]);
        ensure(
            trap.is_err(),
            "R-32 writing x into undef bit-field struct must not launder uninit sibling y",
        )?;
    }

    // R-33: `stack_save` / `stack_restore` tokens advance monotonically (no immediate LIFO ABA).
    {
        let aba_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @leak_tok() -> ptr {
            bb0:
              %t = stack_save
              ret %t
            }
            func external @cross_frame_aba() -> i32 {
            bb0:
              %leaked = call @leak_tok()
              %live = stack_save
              stack_restore %leaked
              %c = const i32 0
              ret %c
            }
            func external @nested_expired_aba() -> i32 {
            bb0:
              %one = const i64 1
              %t1 = stack_save
              %a1 = alloca i8, %one
              %t2 = stack_save
              stack_restore %t1
              %a2 = alloca i8, %one
              %t3 = stack_save
              stack_restore %t2
              %c = const i32 0
              ret %c
            }
        ";
        let m = parse_module(aba_mir)?;
        verify_module(&m)?;
        for bad in ["cross_frame_aba", "nested_expired_aba"] {
            ensure(
                matches!(interpret(&m, bad, &[]), Err(Error::Interp(_))),
                format!("R-33 `{bad}` must trap instead of ABA-aliasing recycled token"),
            )?;
        }
    }

    // R-34: `AtomicRmw` and `AtomicCmpXchg` handle `Undef` operands consistently in default and strict modes.
    {
        let atomic_undef_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @rmw_undef() -> i32 {
              slot %s0: i32
            bb0:
              %p = stack_addr %s0
              %c5 = const i32 5
              store i32 %c5, %p
              %u = const undef i32
              %old = atomic_rmw add seq_cst i32 %p, %u
              ret %old
            }
            func external @cmpxchg_undef() -> i32 {
              slot %s0: i32
            bb0:
              %p = stack_addr %s0
              %z = const i32 0
              store i32 %z, %p
              %u = const undef i32
              %c7 = const i32 7
              %pair = atomic_cmpxchg seq_cst seq_cst i32 %p, %u, %c7
              %ok = extract_value %pair, 1
              %res = zext %ok to i32
              ret %res
            }
        ";
        let m = parse_module(atomic_undef_mir)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "rmw_undef", &[])?.value.as_signed_int() == Some(5),
            "R-34 default mode atomic_rmw add undef should materialize 0 and return old 5",
        )?;
        ensure(
            stratum_mir::MirInterpreter::new(&m, strict_cfg)?
                .call_by_name("rmw_undef", &[])
                .is_err(),
            "R-34 strict mode atomic_rmw add undef must trap",
        )?;
        ensure(
            interpret(&m, "cmpxchg_undef", &[])?.value.as_signed_int() == Some(1),
            "R-34 default mode atomic_cmpxchg with expected=undef against 0 should succeed",
        )?;
        ensure(
            stratum_mir::MirInterpreter::new(&m, strict_cfg)?
                .call_by_name("cmpxchg_undef", &[])
                .is_err(),
            "R-34 strict mode atomic_cmpxchg with expected=undef must trap",
        )?;
    }

    // R-35: `InstKind::ElemAddr` must trap on overflowing element type stride.
    {
        let elem_ovf_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i64 {
              slot %s0: i8
            bb0:
              %p = stack_addr %s0
              %one = const i64 1
              %q = elem_addr %p, [[i8; 4294967296]; 4294967296], %one
              %r = ptrtoint %q to i64
              ret %r
            }
        ";
        let m = parse_module(elem_ovf_mir)?;
        verify_module(&m)?;
        ensure(
            matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
            "R-35 elem_addr with overflowing element type stride must trap",
        )?;
    }

    // R-36: `interp_value_matches_type` rejects unmasked `InterpValue::Int` values at call,
    // bind_global, and external handler boundaries.
    {
        struct UnmaskedHandler;
        impl ExternCallHandler for UnmaskedHandler {
            fn call(
                &mut self,
                _module: &MirModule,
                _name: &str,
                _args: &[InterpValue],
                _mem: &mut InterpMemory,
            ) -> stratum_mir::Result<InterpValue> {
                Ok(InterpValue::Int {
                    bits: IntBits::I8,
                    value: 0x1ff,
                })
            }
        }
        let mask_mir = "\
            layout little ptr=8/8 int=8 f128=16
            global external @g: i8 = i8 0
            declare external @ext() -> i8
            func external @take_i1(%b: i1) -> i32 {
            bb0(%b: i1):
              br %b, bb1, bb2
            bb1:
              %c1 = const i32 1
              ret %c1
            bb2:
              %c0 = const i32 0
              ret %c0
            }
            func external @call_ext() -> i8 {
            bb0:
              %r = call @ext()
              ret %r
            }
        ";
        let m = parse_module(mask_mir)?;
        verify_module(&m)?;
        ensure(
            matches!(
                interpret(
                    &m,
                    "take_i1",
                    &[InterpValue::Int {
                        bits: IntBits::I1,
                        value: 2
                    }]
                ),
                Err(Error::Interp(_))
            ),
            "R-36 unmasked i1 call arg must trap",
        )?;
        let mut interp = stratum_mir::MirInterpreter::new(&m, InterpConfig::default())?;
        ensure(
            matches!(
                interp.bind_global(
                    "g",
                    &InterpValue::Int {
                        bits: IntBits::I8,
                        value: 0x1ff
                    }
                ),
                Err(Error::Interp(_))
            ),
            "R-36 unmasked i8 bind_global value must trap",
        )?;
        ensure(
            matches!(
                interpret_with_handler(
                    &m,
                    "call_ext",
                    &[],
                    InterpConfig::default(),
                    UnmaskedHandler
                ),
                Err(Error::Interp(_))
            ),
            "R-36 unmasked i8 extern handler return must trap",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "targeted regressions for host Raw provenance/bounds, resource budgets, optimizer purity/trapping, narrow/64-bit pointer provenance, and bit-field struct invariants"
)]
fn review_batch10_opt_and_interp_regressions() -> TestResult {
    // R-2: Host-boundary Raw ByteProv::Func validation, out-of-bounds FuncId in call,
    // decode_value_from bounds checks, and encode_value_into Raw length validation.
    {
        struct BadRawHandler {
            raw: InterpValue,
        }
        impl ExternCallHandler for BadRawHandler {
            fn call(
                &mut self,
                _module: &MirModule,
                _name: &str,
                _args: &[InterpValue],
                _mem: &mut InterpMemory,
            ) -> stratum_mir::Result<InterpValue> {
                Ok(self.raw.clone())
            }
        }
        let mir = "\
            layout little ptr=8/8 int=8 f128=16
            global external @gu: union { ptr } = zero union { ptr }
            func external @call_from_raw(%u: union { ptr }) -> i32 {
            bb0(%u: union { ptr }):
              %fp = extract_value %u, 0
              %r = call_indirect %fp : fn() -> i32 ()
              ret %r
            }
            func external @ok() -> i32 {
            bb0:
              %z = const i32 7
              ret %z
            }
        ";
        let m = parse_module(mir)?;
        verify_module(&m)?;
        let union_ty = m
            .types()
            .find_map(|(tid, t)| matches!(t, MirType::Union { .. }).then_some(tid))
            .ok_or("missing union type")?;
        let bad_fid = stratum_mir::FuncId::from_raw(999);
        let mut interp = stratum_mir::MirInterpreter::new(&m, InterpConfig::default())?;
        let forged_addr = interp.memory().func_to_addr(bad_fid);
        let forged_raw = InterpValue::Raw {
            ty: union_ty,
            bytes: forged_addr.to_le_bytes().to_vec(),
            init: vec![0xff; 8],
            prov: vec![Some(stratum_mir::ByteProv::Func(bad_fid)); 8],
        };
        ensure(
            matches!(
                interp.call_by_name("call_from_raw", core::slice::from_ref(&forged_raw)),
                Err(Error::Interp(_))
            ),
            "R-2 forged ByteProv::Func(999) in Raw call arg must trap cleanly",
        )?;
        ensure(
            matches!(interp.bind_global("gu", &forged_raw), Err(Error::Interp(_))),
            "R-2 forged ByteProv::Func(999) in bind_global must trap cleanly",
        )?;
        // Also ensure ExternCallHandler returning forged ByteProv::Func(999) in Raw is rejected.
        let ext_mir = "\
            layout little ptr=8/8 int=8 f128=16
            declare external @ext_u() -> union { ptr }
            func external @call_ext_u() -> i32 {
            bb0:
              %u = call @ext_u()
              %fp = extract_value %u, 0
              %r = call_indirect %fp : fn() -> i32 ()
              ret %r
            }
        ";
        let m_ext = parse_module(ext_mir)?;
        verify_module(&m_ext)?;
        let ext_union_ty = m_ext
            .types()
            .find_map(|(tid, t)| matches!(t, MirType::Union { .. }).then_some(tid))
            .ok_or("missing ext union type")?;
        let forged_ext_raw = InterpValue::Raw {
            ty: ext_union_ty,
            bytes: forged_addr.to_le_bytes().to_vec(),
            init: vec![0xff; 8],
            prov: vec![Some(stratum_mir::ByteProv::Func(bad_fid)); 8],
        };
        ensure(
            matches!(
                interpret_with_handler(
                    &m_ext,
                    "call_ext_u",
                    &[],
                    InterpConfig::default(),
                    BadRawHandler {
                        raw: forged_ext_raw
                    },
                ),
                Err(Error::Interp(_))
            ),
            "R-2 forged ByteProv::Func(999) from ExternCallHandler must trap cleanly",
        )?;
        ensure(
            matches!(interp.call(bad_fid, &[]), Err(Error::Interp(_))),
            "R-2 MirInterpreter::call with out-of-bounds FuncId must return Err",
        )?;
        // Direct InterpMemory::store_value on malformed Raw slice lengths must return Err, not panic.
        let mut mem = InterpMemory::new(DataLayout::lp64(), true);
        let aid = mem.alloc(8, 8, true, true)?;
        let ptr = stratum_mir::PointerVal::from_alloc(aid, 0);
        let bad_len_raw = InterpValue::Raw {
            ty: union_ty,
            bytes: vec![0; 4],
            init: vec![0xff; 8],
            prov: vec![None; 8],
        };
        ensure(
            matches!(
                mem.store_value(&m, ptr, &bad_len_raw),
                Err(Error::Interp(_))
            ),
            "R-2 store_value with mismatched Raw slice lengths must return Err",
        )?;
        // Storing forged ByteProv::Func(999) / Alloc(999) via Raw and loading ptr drops provenance.
        let mut mem2 = InterpMemory::new(DataLayout::lp64(), true);
        let aid2 = mem2.alloc(8, 8, true, true)?;
        let ptr2 = stratum_mir::PointerVal::from_alloc(aid2, 0);
        mem2.store_value(&m, ptr2, &forged_raw)?;
        let ptr_ty = m
            .types()
            .find_map(|(tid, t)| matches!(t, MirType::Ptr).then_some(tid))
            .ok_or("ptr")?;
        let loaded = mem2.load_value(&m, ptr2, ptr_ty)?;
        ensure(
            !matches!(loaded, InterpValue::FuncPtr(_)),
            "R-2 decode_value_from must not decode unknown ByteProv::Func into FuncPtr",
        )?;
        let bad_alloc_raw = InterpValue::Raw {
            ty: union_ty,
            bytes: 0x1000_u64.to_le_bytes().to_vec(),
            init: vec![0xff; 8],
            prov: vec![Some(stratum_mir::ByteProv::Alloc(stratum_mir::AllocId(999))); 8],
        };
        mem2.store_value(&m, ptr2, &bad_alloc_raw)?;
        let loaded_alloc = mem2.load_value(&m, ptr2, ptr_ty)?;
        ensure(
            matches!(loaded_alloc, InterpValue::Ptr(p) if p.alloc.is_none()),
            "R-2 decode_value_from must drop out-of-bounds ByteProv::Alloc provenance",
        )?;
    }

    // R-3: Interpreter resource budgets enforced in InsertValue, CastOp::BitCast, VecSplat, VecShuffle.
    {
        let insert_oom_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %u = const undef [union { [i8; 67108864] }; 1000]
              %big = const zero union { [i8; 67108864] }
              %a1 = insert_value %u, %big, 0
              %z = const i32 0
              ret %z
            }
        ";
        let m = parse_module(insert_oom_mir)?;
        verify_module(&m)?;
        ensure(
            matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
            "R-3 insert_value into oversized undef array must trap on max_memory_bytes",
        )?;

        let bitcast_vec_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @bc() -> i32 {
            bb0:
              %x = const i128 1
              %v = bitcast %x to vec<128 x i1>
              %z = const i32 0
              ret %z
            }
            func external @splat() -> i32 {
            bb0:
              %x = const i64 1
              %v = vec_splat %x, 16
              %z = const i32 0
              ret %z
            }
            func external @shuf() -> i32 {
            bb0:
              %u = const undef vec<16 x i64>
              %v = vec_shuffle %u, %u, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
              %z = const i32 0
              ret %z
            }
        ";
        let mv = parse_module(bitcast_vec_mir)?;
        verify_module(&mv)?;
        let tight_elem_cfg = InterpConfig {
            max_aggregate_elements: 64,
            ..InterpConfig::default()
        };
        let mut iv1 = stratum_mir::MirInterpreter::new(&mv, tight_elem_cfg)?;
        ensure(
            matches!(iv1.call_by_name("bc", &[]), Err(Error::Interp(_))),
            "R-3 bitcast i128 to vec<128 x i1> must enforce max_aggregate_elements",
        )?;
        let tight_mem_cfg = InterpConfig {
            max_memory_bytes: 64,
            ..InterpConfig::default()
        };
        let mut iv2 = stratum_mir::MirInterpreter::new(&mv, tight_mem_cfg)?;
        ensure(
            matches!(iv2.call_by_name("bc", &[]), Err(Error::Interp(_))),
            "R-3 bitcast to vec<128 x i1> must enforce max_memory_bytes",
        )?;
        ensure(
            matches!(iv2.call_by_name("splat", &[]), Err(Error::Interp(_))),
            "R-3 vec_splat must enforce max_memory_bytes",
        )?;
        ensure(
            matches!(iv2.call_by_name("shuf", &[]), Err(Error::Interp(_))),
            "R-3 vec_shuffle must enforce max_memory_bytes",
        )?;
    }

    // R-4: Optimizer LICM and DCE preserve exact trap/no-trap semantics on layout-overflowing
    // elem_addr/field_addr and oversized non-scalar const across -O0/-O1/-O2.
    {
        let licm_mir = "\
            layout little ptr=8/8 int=8 f128=16
            global external @flag: i1 = i1 0
            func external @loop_overflow(%p: ptr) -> i32 {
            bb0(%p: ptr):
              %faddr = global_addr @flag
              %one = const i64 1
              jump bb_hdr
            bb_hdr:
              %c = load i1, %faddr, volatile
              br %c, bb_body, bb_exit
            bb_body:
              %q = elem_addr %p, [[i8; 4294967296]; 4294967296], %one
              %qf = field_addr %p, struct { [i8; 9223372036854775808], i8 }, 1
              %big = const zero [i8; 100000000]
              jump bb_hdr
            bb_exit:
              %z = const i32 42
              ret %z
            }
            func external @dead_trap_elem(%p: ptr) -> i32 {
            bb0(%p: ptr):
              %one = const i64 1
              %q = elem_addr %p, [[i8; 4294967296]; 4294967296], %one
              %z = const i32 1
              ret %z
            }
            func external @dead_trap_field(%p: ptr) -> i32 {
            bb0(%p: ptr):
              %qf = field_addr %p, struct { [i8; 9223372036854775808], i8 }, 1
              %z = const i32 1
              ret %z
            }
            func external @dead_trap_const() -> i32 {
            bb0:
              %big = const zero [i8; 100000000]
              %z = const i32 1
              ret %z
            }
        ";
        let null_ptr = InterpValue::Ptr(stratum_mir::PointerVal::null());
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(licm_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "loop_overflow", core::slice::from_ref(&null_ptr))?
                    .value
                    .as_signed_int()
                    == Some(42),
                format!("R-4 0-trip loop must not trap at {lvl:?}"),
            )?;
            ensure(
                interpret(&m, "dead_trap_elem", core::slice::from_ref(&null_ptr)).is_err(),
                format!("R-4 dead overflowing elem_addr must still trap at {lvl:?}"),
            )?;
            ensure(
                interpret(&m, "dead_trap_field", core::slice::from_ref(&null_ptr)).is_err(),
                format!("R-4 dead overflowing field_addr must still trap at {lvl:?}"),
            )?;
            ensure(
                interpret(&m, "dead_trap_const", &[]).is_err(),
                format!("R-4 dead oversized const zero must still trap at {lvl:?}"),
            )?;
        }
    }

    // R-5: Narrow-pointer (avr16/ilp32) spill/reload matches SSA mem2reg/dse provenance stripping,
    // and LP64 2^64 elem_addr wraparound strips provenance.
    {
        let avr_mir = "\
            layout little ptr=2/1 int=1 f128=1
            func external @main() -> i32 {
              slot %x: i32
              slot %sp: ptr
            bb0:
              %p = stack_addr %x
              %c7 = const i32 7
              store i32 %c7, %p
              %pos = const i64 40000
              %neg = const i64 -40000
              %p1 = elem_addr %p, i8, %pos
              %sp_addr = stack_addr %sp
              store ptr %p1, %sp_addr
              %p2 = load ptr, %sp_addr
              %p3 = elem_addr %p2, i8, %neg
              %v = load i32, %p3
              ret %v
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(avr_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[]).is_err(),
                format!("R-5 avr16 +40000 ptr arithmetic must strip provenance at {lvl:?}"),
            )?;
        }

        let ilp32_mir = "\
            layout little ptr=4/4 int=4 f128=16
            func external @main() -> i32 {
              slot %x: i32
              slot %sp: ptr
            bb0:
              %p = stack_addr %x
              %c7 = const i32 7
              store i32 %c7, %p
              %pos = const i64 4294967296
              %neg = const i64 -4294967296
              %p1 = elem_addr %p, i8, %pos
              %sp_addr = stack_addr %sp
              store ptr %p1, %sp_addr
              %p2 = load ptr, %sp_addr
              %p3 = elem_addr %p2, i8, %neg
              %v = load i32, %p3
              ret %v
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(ilp32_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[]).is_err(),
                format!("R-5 ilp32 +2^32 ptr arithmetic must strip provenance at {lvl:?}"),
            )?;
        }

        let lp64_wrap_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i64 {
              slot %arr: [i64; 2]
            bb0:
              %p = stack_addr %arr
              %c9 = const i64 9
              store i64 %c9, %p
              %big = const i64 0x2000000000000000
              %forged = elem_addr %p, i64, %big
              %v = load i64, %forged
              ret %v
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(lp64_wrap_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[]).is_err(),
                format!("R-5 LP64 2^64 wraparound elem_addr must strip provenance at {lvl:?}"),
            )?;
        }
    }

    // R-6: Bit-field MirType::Struct rejects InterpValue::Aggregate at host boundary.
    {
        let bf_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @roundtrip(%bf: struct { i32 : 4 }) -> i32 {
              slot %s: struct { i32 : 4 }
            bb0(%bf: struct { i32 : 4 }):
              %p = stack_addr %s
              store struct { i32 : 4 } %bf, %p
              %r = load struct { i32 : 4 }, %p
              %f = extract_value %r, 0
              ret %f
            }
        ";
        let m = parse_module(bf_mir)?;
        verify_module(&m)?;
        let bf_ty = m
            .types()
            .find_map(|(tid, t)| matches!(t, MirType::Struct { .. }).then_some(tid))
            .ok_or("missing bf struct type")?;
        let bad_agg = InterpValue::Aggregate {
            ty: bf_ty,
            elements: vec![InterpValue::i32(255)],
        };
        ensure(
            matches!(
                interpret(&m, "roundtrip", core::slice::from_ref(&bad_agg)),
                Err(Error::Interp(_))
            ),
            "R-6 host Aggregate value for bit-field struct must be rejected",
        )?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut mo = parse_module(bf_mir)?;
            let _ = optimize(&mut mo, lvl)?;
            verify_module(&mo)?;
            let mo_bf_ty = mo
                .types()
                .find_map(|(tid, t)| matches!(t, MirType::Struct { .. }).then_some(tid))
                .ok_or("missing bf struct type")?;
            let good_raw = InterpValue::Raw {
                ty: mo_bf_ty,
                bytes: vec![0x05],
                init: vec![0xff],
                prov: vec![None],
            };
            ensure(
                interpret(&mo, "roundtrip", core::slice::from_ref(&good_raw))?
                    .value
                    .as_signed_int()
                    == Some(5),
                format!("R-6 Raw bit-field struct must round-trip at {lvl:?}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers round-4 MIR optimizer and interpreter regressions R-1 through R-6"
)]
fn round4_opt_and_interp_regressions() -> TestResult {
    use stratum_mir::{
        ConstValue, Endian, MirInterpreter, MirTypeId, NoopExternHandler, PointerVal, default_span,
    };
    // R-1: Huge or overflowing non-SROA-able struct stack slots in conditionally called helpers
    // must not be hoisted into caller frames under O2 or standalone inline.
    {
        let huge_cond_mir = "\
            func internal @helper() -> i32 {
              slot %s: struct { i32, [i8; 100000000] }
            bb0:
              %p = stack_addr %s
              %f0 = field_addr %p, struct { i32, [i8; 100000000] }, 0
              %c1 = const i32 7
              store i32 %c1, %f0
              %whole = load struct { i32, [i8; 100000000] }, %p
              %x = extract_value %whole, 0
              ret %x
            }
            func external @main(%flag: i1) -> i32 {
            bb0(%flag: i1):
              br %flag, bb1, bb2
            bb1:
              %r = call @helper()
              ret %r
            bb2:
              %z = const i32 0
              ret %z
            }
        ";
        let m0 = parse_module(huge_cond_mir)?;
        verify_module(&m0)?;
        let helper_fid = m0.find_func("helper").ok_or("missing helper")?;
        let esc = stratum_mir::EscapeAnalysis::compute(m0.func(helper_fid), &m0);
        ensure(
            esc.sroa_candidates.is_empty(),
            "R-1 whole-struct-loaded slot must not be an SROA candidate",
        )?;
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(huge_cond_mir)?;
            let mut pm = PassManager::for_level(lvl);
            pm.set_verify_each(true);
            let _ = pm.run(&mut m)?;
            let got = interpret(&m, "main", &[InterpValue::bool(false)])?
                .value
                .as_signed_int();
            ensure(
                got == Some(0),
                format!("R-1 unexecuted huge helper must return 0 at {lvl:?}, got {got:?}"),
            )?;
        }

        // Recursive caller calling a helper with a 1 MB non-scalar slot must not blow stack at O2.
        let rec_mir = "\
            func internal @base_helper() -> i32 {
              slot %s: struct { i32, [i64; 131072] }
            bb0:
              %p = stack_addr %s
              %f0 = field_addr %p, struct { i32, [i64; 131072] }, 0
              %c = const i32 1
              store i32 %c, %f0
              %whole = load struct { i32, [i64; 131072] }, %p
              %x = extract_value %whole, 0
              ret %x
            }
            func external @rec(%n: i32) -> i32 {
            bb0(%n: i32):
              %z = const i32 0
              %done = cmp.sle i32 %n, %z
              br %done, bb1, bb2
            bb1:
              %b = call @base_helper()
              ret %b
            bb2:
              %one = const i32 1
              %next = sub i32 %n, %one
              %r = call @rec(%next)
              ret %r
            }
        ";
        let mut mr = parse_module(rec_mir)?;
        let _ = optimize(&mut mr, OptLevel::O2)?;
        verify_module(&mr)?;
        let got = interpret(&mr, "rec", &[InterpValue::i32(100)])?
            .value
            .as_signed_int();
        ensure(
            got == Some(1),
            format!("R-1 recursive caller with 1MB helper must succeed at O2, got {got:?}"),
        )?;
    }

    // R-2: Target-neutral MIR (`data_layout == None`) must not delete/hoist layout-overflowing
    // instructions that trap under valid non-LP64 layouts (`max_int_align = 16`).
    {
        let align16_layout = DataLayout {
            endian: Endian::Little,
            pointer_bytes: 8,
            pointer_align: 8,
            max_int_align: 16,
            f128_align: 16,
        };
        let align16_cfg = InterpConfig {
            layout: align16_layout,
            ..InterpConfig::default()
        };
        let cases = [
            (
                "elem_addr overflow at max_int_align=16",
                "\
                func external @main(%p: ptr, %i: i64) -> i32 {
                bb0(%p: ptr, %i: i64):
                  %dead = elem_addr %p, [struct { i8, i128 }; 768614336404564650], %i
                  %z = const i32 0
                  ret %z
                }
                ",
                vec![InterpValue::Ptr(PointerVal::null()), InterpValue::i64(0)],
            ),
            (
                "field_addr overflow at max_int_align=16",
                "\
                func external @main(%p: ptr) -> i32 {
                bb0(%p: ptr):
                  %dead = field_addr %p, struct { [struct { i8, i128 }; 384307168202282325], i8 }, 1
                  %z = const i32 0
                  ret %z
                }
                ",
                vec![InterpValue::Ptr(PointerVal::null())],
            ),
        ];
        for (label, src, args) in cases {
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                ensure(
                    matches!(
                        interpret_with_handler(&m, "main", &args, align16_cfg, NoopExternHandler),
                        Err(Error::Interp(_))
                    ),
                    format!("R-2 `{label}` must still trap at {lvl:?} under max_int_align=16"),
                )?;
            }
        }
    }

    // R-3: Plain non-bitfield structs must reject `InterpValue::Raw` at host boundaries.
    {
        let plain_mir = "\
            global external @G: struct { i1, i32 }
            func external @take(%s: struct { i1, i32 }) -> i32 {
            bb0(%s: struct { i1, i32 }):
              %v = extract_value %s, 1
              ret %v
            }
        ";
        let m = parse_module(plain_mir)?;
        verify_module(&m)?;
        let st_ty = m
            .types()
            .find_map(|(tid, t)| matches!(t, MirType::Struct { .. }).then_some(tid))
            .ok_or("missing plain struct type")?;
        let bad_raw = InterpValue::Raw {
            ty: st_ty,
            bytes: vec![0x02, 0, 0, 0, 42, 0, 0, 0],
            init: vec![0xff; 8],
            prov: vec![None; 8],
        };
        let mut interp = MirInterpreter::new(&m, InterpConfig::default())?;
        ensure(
            matches!(
                interp.call_by_name("take", core::slice::from_ref(&bad_raw)),
                Err(Error::Interp(_))
            ),
            "R-3 plain struct Raw argument must be rejected",
        )?;
        ensure(
            matches!(interp.bind_global("G", &bad_raw), Err(Error::Interp(_))),
            "R-3 plain struct Raw bind_global must be rejected",
        )?;
    }

    // R-4: Out-of-bounds FieldAddr and Raw InsertValue must trap instead of falling back to offset 0.
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let u_ty = m.intern_type(MirType::Union {
            name: None,
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
        })?;
        let ptr_ty = m.ty_ptr()?;
        let sig_oob_fa = m.intern_type(MirType::Func {
            params: vec![ptr_ty],
            ret: ptr_ty,
            variadic: false,
        })?;
        let fn_fa = m.intern("oob_fa")?;
        let fid_fa = m.add_func(MirFunction::new(
            fn_fa,
            sig_oob_fa,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fid_fa)?;
            let bb0 = b.create_block(Some("bb0"))?;
            let p = b.add_block_param(bb0, ptr_ty)?;
            b.switch_to(bb0);
            let bad = b.emit_val(
                InstKind::FieldAddr {
                    base: p,
                    record_ty: u_ty,
                    field: 99,
                },
                ptr_ty,
            )?;
            b.ret(Some(bad))?;
        }
        let sig_oob_ins = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: u_ty,
            variadic: false,
        })?;
        let fn_ins = m.intern("oob_ins")?;
        let fid_ins = m.add_func(MirFunction::new(
            fn_ins,
            sig_oob_ins,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fid_ins)?;
            let bb0 = b.create_block(Some("bb0"))?;
            b.switch_to(bb0);
            let zu = b.const_val(ConstValue::Zero(u_ty))?;
            let c1 = b.const_int(IntBits::I32, 1)?;
            let bad = b.emit_val(
                InstKind::InsertValue {
                    agg: zu,
                    val: c1,
                    index: 99,
                },
                u_ty,
            )?;
            b.ret(Some(bad))?;
        }
        ensure(
            matches!(
                interpret(&m, "oob_fa", &[InterpValue::Ptr(PointerVal::null())]),
                Err(Error::Interp(_))
            ),
            "R-4 out-of-bounds FieldAddr must trap",
        )?;
        ensure(
            matches!(interpret(&m, "oob_ins", &[]), Err(Error::Interp(_))),
            "R-4 out-of-bounds InsertValue on Raw union must trap",
        )?;
    }

    // R-5: Cyclic types, mismatched Aggregate lengths, missing [i8; N] for Bytes, and out-of-bounds
    // arena IDs in unverified MIR must return Err instead of panicking or overflowing the stack.
    {
        // Cyclic type (`[T0; 1]` where `T0` is `MirTypeId(0)`).
        let mut cyc = MirModule::new();
        let cyc_ty = cyc.intern_type(MirType::Array {
            elem: MirTypeId::from_raw(0),
            len: 1,
        })?;
        ensure(
            matches!(
                InterpValue::zero_for_type(&cyc, DataLayout::lp64(), cyc_ty),
                Err(Error::Interp(_))
            ),
            "R-5 cyclic type zero_for_type must return Err without stack overflow",
        )?;
        ensure(
            matches!(
                MirInterpreter::new(&cyc, InterpConfig::default()),
                Err(Error::Interp(_))
            ),
            "R-5 cyclic type MirInterpreter::new must return Err without stack overflow",
        )?;

        // Missing `[i8; 2]` for `ConstValue::Bytes` on empty module.
        let empty_mod = MirModule::new();
        let empty_mem = InterpMemory::new(DataLayout::lp64(), false);
        ensure(
            matches!(
                InterpValue::from_const_value(
                    &empty_mod,
                    &empty_mem,
                    &ConstValue::Bytes(vec![1, 2])
                ),
                Err(Error::Interp(_))
            ),
            "R-5 ConstValue::Bytes without matching [i8; N] must error instead of MirTypeId(0)",
        )?;

        // Mismatched Aggregate element count on Struct store_value.
        let mut sm = MirModule::new();
        let i32_t = sm.ty_i32()?;
        let s_ty = sm.intern_type(MirType::Struct {
            name: None,
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: i32_t,
                bit_width: None,
            }],
            packed: false,
        })?;
        let mut smem = InterpMemory::new(DataLayout::lp64(), false);
        let aid = smem.alloc(8, 4, true, false)?;
        let bad_agg = InterpValue::Aggregate {
            ty: s_ty,
            elements: vec![InterpValue::i32(1), InterpValue::i32(2)],
        };
        ensure(
            matches!(
                smem.store_value(&sm, PointerVal::from_alloc(aid, 0), &bad_agg),
                Err(Error::Interp(_))
            ),
            "R-5 mismatched struct Aggregate length must return Err without panicking",
        )?;
    }

    // R-6: `va_arg` must reject mismatched integer widths instead of silently zero-extending/truncating.
    {
        let va_mir = "\
            func external @read_i64(%n: i32, ...) -> i64 {
              slot %ap: ptr
            bb0(%n: i32):
              %p = stack_addr %ap
              intrinsic @mir.va_start(%p)
              %v = intrinsic @mir.va_arg<i64>(%p) -> i64
              intrinsic @mir.va_end(%p)
              ret %v
            }
            func external @read_i32(%n: i32, ...) -> i32 {
              slot %ap: ptr
            bb0(%n: i32):
              %p = stack_addr %ap
              intrinsic @mir.va_start(%p)
              %v = intrinsic @mir.va_arg<i32>(%p) -> i32
              intrinsic @mir.va_end(%p)
              ret %v
            }
        ";
        let m = parse_module(va_mir)?;
        verify_module(&m)?;
        let i32_ty = m
            .types()
            .find_map(|(id, t)| (*t == MirType::Int(IntBits::I32)).then_some(id))
            .ok_or("missing i32")?;
        ensure(
            matches!(
                interpret(&m, "read_i64", &[InterpValue::i32(1), InterpValue::i32(-1)]),
                Err(Error::Interp(_))
            ),
            "R-6 va_arg<i64> with i32 argument must trap",
        )?;
        ensure(
            matches!(
                interpret(
                    &m,
                    "read_i32",
                    &[InterpValue::i32(1), InterpValue::i64(0x1_0000_0005)]
                ),
                Err(Error::Interp(_))
            ),
            "R-6 va_arg<i32> with i64 argument must trap",
        )?;
        ensure(
            matches!(
                interpret(
                    &m,
                    "read_i64",
                    &[InterpValue::i32(1), InterpValue::Undef(i32_ty)]
                ),
                Err(Error::Interp(_))
            ),
            "R-6 va_arg<i64> with Undef(i32) must trap",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies all round-5 optimizer, verifier, and interpreter safety regressions"
)]
fn round5_opt_and_interp_regressions() -> TestResult {
    use stratum_mir::{
        ConstValue, GlobalVar, MirInterpreter, NoopExternHandler, PointerVal, StructField,
    };

    // R-15: Pure non-scalar intrinsics (`sadd.overflow`, SIMD `clz`) are treated as potential
    // aggregate-budget traps by LICM, DCE, DSE, and Mem2Reg.
    {
        // (a) LICM must not hoist `sadd.overflow` out of a 0-trip loop.
        let licm_mir = "\
            func external @zero_trip(%n: i32) -> i32 {
            bb0(%n: i32):
              %zero = const i32 0
              %one = const i32 1
              jump bb1(%zero)
            bb1(%i: i32):
              %c = cmp.slt i32 %i, %n
              br %c, bb2, bb3
            bb2:
              %ov = intrinsic @mir.sadd.overflow(%one, %one) -> struct { i32, i1 }
              %ni = add i32 %i, %one
              jump bb1(%ni)
            bb3:
              ret %zero
            }
        ";
        let mut m = parse_module(licm_mir)?;
        verify_module(&m)?;
        let tight_cfg = InterpConfig {
            max_aggregate_elements: 1,
            ..InterpConfig::default()
        };
        let before = interpret_with_handler(
            &m,
            "zero_trip",
            &[InterpValue::i32(0)],
            tight_cfg,
            NoopExternHandler,
        )?;
        ensure(before.value.as_signed_int() == Some(0), "R-15 LICM before")?;
        optimize(&mut m, OptLevel::O2)?;
        verify_module(&m)?;
        let after = interpret_with_handler(
            &m,
            "zero_trip",
            &[InterpValue::i32(0)],
            tight_cfg,
            NoopExternHandler,
        )?;
        ensure(
            after.value.as_signed_int() == Some(0),
            format!("R-15 LICM hoisted trapping sadd.overflow:\n{}", m.dump()),
        )?;

        // (b) DCE must not delete a dead trapping `sadd.overflow` or SIMD `clz`.
        let dce_mir = "\
            func external @dead_ov() -> i32 {
            bb0:
              %one = const i32 1
              %seven = const i32 7
              %ov = intrinsic @mir.sadd.overflow(%one, %one) -> struct { i32, i1 }
              ret %seven
            }
            func external @dead_simd(%v: vec<4 x i32>) -> i32 {
            bb0(%v: vec<4 x i32>):
              %nine = const i32 9
              %c = intrinsic @mir.clz(%v) -> vec<4 x i32>
              ret %nine
            }
        ";
        let mut dm = parse_module(dce_mir)?;
        verify_module(&dm)?;
        let before_ov = interpret_with_handler(&dm, "dead_ov", &[], tight_cfg, NoopExternHandler);
        ensure(before_ov.is_err(), "R-15 dead_ov must trap before opt")?;
        optimize(&mut dm, OptLevel::O2)?;
        verify_module(&dm)?;
        let after_ov = interpret_with_handler(&dm, "dead_ov", &[], tight_cfg, NoopExternHandler);
        ensure(
            after_ov.is_err(),
            format!("R-15 DCE silenced sadd.overflow trap:\n{}", dm.dump()),
        )?;
        ensure(
            dm.dump().contains("mir.clz"),
            format!("R-15 DCE deleted non-scalar SIMD clz:\n{}", dm.dump()),
        )?;

        // (c) DSE must not delete a global store preceding a trapping `sadd.overflow`.
        let store_elim_mir = "\
            global external @G: i32 = i32 0
            func external @store_then_ov() -> i32 {
            bb0:
              %zero = const i32 0
              %one = const i32 1
              %v11 = const i32 11
              %v22 = const i32 22
              %p = global_addr @G
              store i32 %v11, %p
              %ov = intrinsic @mir.sadd.overflow(%one, %one) -> struct { i32, i1 }
              store i32 %v22, %p
              ret %zero
            }
        ";
        let mut dsm = parse_module(store_elim_mir)?;
        verify_module(&dsm)?;
        let _ = run_pass(&mut dsm, PassId::Dse)?;
        verify_module(&dsm)?;
        ensure(
            dsm.dump().matches("store i32 ").count() == 2,
            format!(
                "R-15 DSE deleted observable store before sadd.overflow:\n{}",
                dsm.dump()
            ),
        )?;
    }

    // R-16: `inlinable_entry` must not inline cold callees with over-aligned stack slots into a
    // caller's frame (where `build_frame` would exhaust target address space before entering the
    // cold branch).
    {
        let ilp32_mir = "\
            func internal @cold() -> i32 {
              slot %s: i32, align 2147483648
            bb0:
              %p = stack_addr %s
              %v = load i32, %p
              ret %v
            }
            func external @main(%cond: i32) -> i32 {
            bb0(%cond: i32):
              %zero = const i32 0
              %c = cmp.ne i32 %cond, %zero
              br %c, bb1, bb2
            bb1:
              %r = call @cold()
              ret %r
            bb2:
              ret %zero
            }
        ";
        let mut m = parse_module(ilp32_mir)?;
        m.set_data_layout(Some(DataLayout::ilp32()));
        verify_module(&m)?;
        let ilp32_cfg = InterpConfig {
            layout: DataLayout::ilp32(),
            ..InterpConfig::default()
        };
        let before = interpret_with_handler(
            &m,
            "main",
            &[InterpValue::i32(0)],
            ilp32_cfg,
            NoopExternHandler,
        )?;
        ensure(before.value.as_signed_int() == Some(0), "R-16 ilp32 before")?;
        optimize(&mut m, OptLevel::O2)?;
        verify_module(&m)?;
        let after = interpret_with_handler(
            &m,
            "main",
            &[InterpValue::i32(0)],
            ilp32_cfg,
            NoopExternHandler,
        )?;
        ensure(
            after.value.as_signed_int() == Some(0),
            format!("R-16 O2 hoisted over-aligned ILP32 slot:\n{}", m.dump()),
        )?;

        // Also test AVR16 with over-aligned SROA-candidate struct slot (`align 0x8000`).
        let avr_mir = "\
            func internal @cold_sroa() -> i16 {
              slot %s: struct { i16, i16 }, align 32768
            bb0:
              %p = stack_addr %s
              %f = field_addr %p, struct { i16, i16 }, 0
              %v = load i16, %f
              ret %v
            }
            func external @main(%cond: i16) -> i16 {
            bb0(%cond: i16):
              %zero = const i16 0
              %c = cmp.ne i16 %cond, %zero
              br %c, bb1, bb2
            bb1:
              %r = call @cold_sroa()
              ret %r
            bb2:
              ret %zero
            }
        ";
        let mut ma = parse_module(avr_mir)?;
        ma.set_data_layout(Some(DataLayout::avr16()));
        verify_module(&ma)?;
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        optimize(&mut ma, OptLevel::O2)?;
        verify_module(&ma)?;
        let after_avr = interpret_with_handler(
            &ma,
            "main",
            &[InterpValue::int(IntBits::I16, 0)],
            avr_cfg,
            NoopExternHandler,
        )?;
        ensure(
            after_avr.value.as_signed_int() == Some(0),
            format!(
                "R-16 O2 hoisted over-aligned AVR16 SROA slot:\n{}",
                ma.dump()
            ),
        )?;
    }

    // R-17: Zero-width bit-field intrinsics are rejected by verifier and trap on invalid pointers
    // in the interpreter (null, read-only const global, OOB, use-after-free, unresolved external).
    {
        let zbf_load_mir = "\
            func external @bad_load(%p: ptr) -> i32 {
            bb0(%p: ptr):
              %v = intrinsic @mir.bitfield.load<struct { i32 : 0 }, 0>(%p) -> i32
              ret %v
            }
        ";
        let m_load = parse_module(zbf_load_mir)?;
        ensure(
            verify_module(&m_load).is_err(),
            "R-17 verifier must reject bitfield.load on : 0 bit-field",
        )?;
        // Even on unverified MIR, interpreter must trap on null pointer!
        ensure(
            matches!(
                interpret(&m_load, "bad_load", &[InterpValue::Ptr(PointerVal::null())]),
                Err(Error::Interp(_))
            ),
            "R-17 unverified zero-width bitfield.load on null must trap",
        )?;

        let zbf_store_mir = "\
            global external const @RO: struct { i32 : 0, i32 } = zero struct { i32 : 0, i32 }
            global external @UNRES: struct { i32 : 0, i32 }
            func external @bad_store_ro() -> void {
            bb0:
              %zero = const i32 0
              %p = global_addr @RO
              intrinsic @mir.bitfield.store<struct { i32 : 0, i32 }, 0>(%p, %zero)
              ret
            }
            func external @bad_load_unres() -> i32 {
            bb0:
              %p = global_addr @UNRES
              %v = intrinsic @mir.bitfield.load<struct { i32 : 0, i32 }, 0>(%p) -> i32
              ret %v
            }
            func external @bad_store_oob() -> void {
              slot %s: struct { i32 : 0, i32 }
            bb0:
              %zero = const i32 0
              %off = const i64 64
              %p = stack_addr %s
              %oob = elem_addr %p, i8, %off
              intrinsic @mir.bitfield.store<struct { i32 : 0, i32 }, 0>(%oob, %zero)
              ret
            }
            func internal @ret_dangling() -> ptr {
              slot %s: struct { i32 : 0, i32 }
            bb0:
              %p = stack_addr %s
              ret %p
            }
            func external @bad_load_uaf() -> i32 {
            bb0:
              %p = call @ret_dangling()
              %v = intrinsic @mir.bitfield.load<struct { i32 : 0, i32 }, 0>(%p) -> i32
              ret %v
            }
        ";
        let m_store = parse_module(zbf_store_mir)?;
        ensure(
            verify_module(&m_store).is_err(),
            "R-17 verifier must reject bitfield.store on : 0 bit-field",
        )?;
        for entry in [
            "bad_store_ro",
            "bad_load_unres",
            "bad_store_oob",
            "bad_load_uaf",
        ] {
            ensure(
                matches!(interpret(&m_store, entry, &[]), Err(Error::Interp(_))),
                format!("R-17 unverified zero-width bit-field `{entry}` must trap"),
            )?;
        }
    }

    // R-18: Unverified MIR with type-mismatched Array or Vector Aggregate returns `Err(Error::Interp)`
    // instead of panicking in `encode_u128_into` (both LE and BE).
    {
        for layout in [DataLayout::lp64(), DataLayout::lp64_be()] {
            let mut m = MirModule::new();
            let i8_ty = m.ty_int(IntBits::I8)?;
            let inner_arr = m.intern_type(MirType::Array {
                elem: i8_ty,
                len: 32,
            })?;
            let outer_arr = m.intern_type(MirType::Array {
                elem: inner_arr,
                len: 1,
            })?;
            let gname = m.intern("g")?;
            let _ = m.add_global(GlobalVar {
                name: gname,
                ty: outer_arr,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Aggregate {
                    ty: outer_arr,
                    elements: vec![ConstValue::int(IntBits::I32, 0)],
                }),
                span: default_span(),
            })?;
            let cfg = InterpConfig {
                layout,
                ..InterpConfig::default()
            };
            ensure(
                matches!(
                    MirInterpreter::with_handler(&m, cfg, NoopExternHandler),
                    Err(Error::Interp(_))
                ),
                format!("R-18 mismatched Array aggregate must return Err on {layout:?}"),
            )?;

            // Also test mismatched Vector aggregate (`vec<2 x i64>` initialized with `i32` items).
            let mut vm = MirModule::new();
            let i64_ty = vm.ty_int(IntBits::I64)?;
            let vec_ty = vm.intern_type(MirType::Vector {
                elem: i64_ty,
                lanes: 2,
            })?;
            let vg = vm.intern("vg")?;
            let _ = vm.add_global(GlobalVar {
                name: vg,
                ty: vec_ty,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Aggregate {
                    ty: vec_ty,
                    elements: vec![
                        ConstValue::int(IntBits::I32, 1),
                        ConstValue::int(IntBits::I32, 2),
                    ],
                }),
                span: default_span(),
            })?;
            ensure(
                matches!(
                    MirInterpreter::with_handler(&vm, cfg, NoopExternHandler),
                    Err(Error::Interp(_))
                ),
                format!("R-18 mismatched Vector aggregate must return Err on {layout:?}"),
            )?;
        }
    }

    // R-19: Unverified MIR with bit-field width > integer width (or > 128 / u32::MAX) returns
    // `Err(Error::Interp)` in `MirInterpreter::new` without shift-overflow or OOB panic.
    {
        for (is_union, bw) in [(false, 200_u32), (true, u32::MAX)] {
            let mut m = MirModule::new();
            let i32_ty = m.ty_int(IntBits::I32)?;
            let fields = vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(bw),
            }];
            let rec_ty = m.intern_type(if is_union {
                MirType::Union { name: None, fields }
            } else {
                MirType::Struct {
                    name: None,
                    fields,
                    packed: false,
                }
            })?;
            let gname = m.intern("g")?;
            let _ = m.add_global(GlobalVar {
                name: gname,
                ty: rec_ty,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Aggregate {
                    ty: rec_ty,
                    elements: vec![ConstValue::int(IntBits::I32, 1)],
                }),
                span: default_span(),
            })?;
            ensure(
                matches!(
                    MirInterpreter::new(&m, InterpConfig::default()),
                    Err(Error::Interp(_))
                ),
                format!("R-19 invalid bit_width={bw} (union={is_union}) must return Err"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 11 MIR slot-trap preservation, SROA guards, layout overflow, f32 fabs sNaN, and InterpMemory::alloc soundness"
)]
fn review_batch11_opt_layout_const_eval_and_interp_mem_regressions() -> TestResult {
    use stratum_mir::{Endian, NoopExternHandler, PointerVal, StructField};

    // R-3: `prune_unused_slots` (called by `dce`, `mem2reg`, and `sroa`) must preserve
    // deterministic entry-frame allocation traps (layout overflow, memory budget, over-alignment).
    {
        let r3_cases = [
            (
                "overflowing unused slot",
                "\
                func external @main() -> i32 {
                  slot %s0: [i64; 4611686018427387904]
                bb0:
                  %p = stack_addr %s0
                  %r = const i32 42
                  ret %r
                }
                ",
                DataLayout::lp64(),
            ),
            (
                "budget-exceeding unused slot",
                "\
                func external @main() -> i32 {
                  slot %s0: [i8; 67108865]
                bb0:
                  %p = stack_addr %s0
                  %r = const i32 42
                  ret %r
                }
                ",
                DataLayout::lp64(),
            ),
            (
                "over-aligned ILP32 promoted slot",
                "\
                layout little ptr=4/4 int=4 f128=16
                func external @main() -> i32 {
                  slot %s0: i32, align 2147483648
                bb0:
                  %p = stack_addr %s0
                  %c = const i32 42
                  store i32 %c, %p
                  %v = load i32, %p
                  ret %v
                }
                ",
                DataLayout::ilp32(),
            ),
            (
                "over-aligned target-neutral slot run on AVR16",
                "\
                func external @main() -> i32 {
                  slot %s0: i32, align 32768
                bb0:
                  %p = stack_addr %s0
                  %c = const i32 42
                  store i32 %c, %p
                  %v = load i32, %p
                  ret %v
                }
                ",
                DataLayout::avr16(),
            ),
            (
                "two AVR16 slots exceeding frame together",
                "\
                layout little ptr=2/1 int=1 f128=1
                func external @main() -> i16 {
                  slot %a: [i8; 16000]
                  slot %b: [i8; 16000]
                bb0:
                  %pa = stack_addr %a
                  %pb = stack_addr %b
                  %r = const i16 42
                  ret %r
                }
                ",
                DataLayout::avr16(),
            ),
        ];
        for (label, src, layout) in r3_cases {
            let cfg = InterpConfig {
                layout,
                ..InterpConfig::default()
            };
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                verify_module(&m)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                ensure(
                    matches!(
                        interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler),
                        Err(Error::Interp(_))
                    ),
                    format!("R-3 `{label}` must still trap at {lvl:?}:\n{}", m.dump()),
                )?;
            }
            for pass in [PassId::Dce, PassId::Mem2Reg] {
                let mut m = parse_module(src)?;
                let _ = run_pass(&mut m, pass)?;
                verify_module(&m)?;
                ensure(
                    matches!(
                        interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler),
                        Err(Error::Interp(_))
                    ),
                    format!(
                        "R-3 `{label}` must still trap after {pass:?}:\n{}",
                        m.dump()
                    ),
                )?;
            }
        }
    }

    // R-4: `run_sroa` must not decompose struct slots whose entry allocation or FieldAddr traps.
    {
        let r4_cases = [
            (
                "struct with overflowing unused field",
                "\
                func external @main() -> i32 {
                  slot %s0: struct { i32, [i64; 4611686018427387904] }
                bb0:
                  %p = stack_addr %s0
                  %f = field_addr %p, struct { i32, [i64; 4611686018427387904] }, 0
                  %c = const i32 42
                  store i32 %c, %f
                  %v = load i32, %f
                  ret %v
                }
                ",
                DataLayout::lp64(),
            ),
            (
                "struct with i64-overflowing FieldAddr offset",
                "\
                func external @main() -> i32 {
                  slot %s0: struct { [i8; 9223372036854775808], i32 }
                bb0:
                  %p = stack_addr %s0
                  %f = field_addr %p, struct { [i8; 9223372036854775808], i32 }, 1
                  %c = const i32 42
                  store i32 %c, %f
                  %v = load i32, %f
                  ret %v
                }
                ",
                DataLayout::lp64(),
            ),
            (
                "over-aligned ILP32 struct slot",
                "\
                layout little ptr=4/4 int=4 f128=16
                func external @main() -> i32 {
                  slot %s0: struct { i32, i32 }, align 2147483648
                bb0:
                  %p = stack_addr %s0
                  %f = field_addr %p, struct { i32, i32 }, 0
                  %c = const i32 42
                  store i32 %c, %f
                  %v = load i32, %f
                  ret %v
                }
                ",
                DataLayout::ilp32(),
            ),
        ];
        for (label, src, layout) in r4_cases {
            let cfg = InterpConfig {
                layout,
                ..InterpConfig::default()
            };
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                verify_module(&m)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                ensure(
                    matches!(
                        interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler),
                        Err(Error::Interp(_))
                    ),
                    format!("R-4 `{label}` must still trap at {lvl:?}:\n{}", m.dump()),
                )?;
            }
            let mut m = parse_module(src)?;
            let _ = run_pass(&mut m, PassId::Sroa)?;
            verify_module(&m)?;
            ensure(
                matches!(
                    interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler),
                    Err(Error::Interp(_))
                ),
                format!("R-4 `{label}` must still trap after SROA:\n{}", m.dump()),
            )?;
        }
    }

    // R-15: `DataLayout::field_offset` and `bitfield_layout` return `None` on overflow instead
    // of saturating to `u64::MAX` or returning a corrupted `BitFieldLayout`.
    {
        let mut m = MirModule::new();
        let i8_ty = m.ty_int(IntBits::I8)?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        let i64_ty = m.ty_int(IntBits::I64)?;
        let big_arr = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: u64::MAX,
        })?;
        let ovf_struct = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: big_arr,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        let dl = DataLayout::lp64();
        ensure(
            dl.checked_size_of(&m, ovf_struct).is_none(),
            "R-15 overflowing struct size must be None",
        )?;
        ensure(
            dl.field_offset(&m, ovf_struct, 0) == Some(0),
            "R-15 field 0 offset must be Some(0)",
        )?;
        ensure(
            dl.field_offset(&m, ovf_struct, 1).is_none(),
            "R-15 overflowing field 1 offset must be None",
        )?;
        ensure(
            dl.field_offset(&m, ovf_struct, 2).is_none(),
            "R-15 overflowing field 2 offset must be None",
        )?;

        // Packed struct whose bit_cursor overflows u128 before a bit-field must return None.
        let mega_arr = m.intern_type(MirType::Array {
            elem: big_arr,
            len: u64::MAX,
        })?;
        let packed_bf_ovf = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: mega_arr,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(4),
                },
            ],
            packed: true,
        })?;
        ensure(
            dl.bitfield_layout(&m, packed_bf_ovf, 1).is_none(),
            "R-15 overflowing bit-field layout must return None",
        )?;
        ensure(
            dl.field_offset(&m, packed_bf_ovf, 1).is_none(),
            "R-15 overflowing bit-field offset must return None",
        )?;
    }

    // R-16: `Intrinsic::FAbs` on `f32` clears only the sign bit (preserving signaling NaNs and
    // NaN payloads without quieting through `f64`).
    {
        let fabs_mir = "\
            func external @main() -> i32 {
            bb0:
              %snan = const f32 0xff800001
              %a1 = intrinsic @mir.fabs(%snan) -> f32
              %b1 = bitcast %a1 to i32
              %qnan = const f32 0xffc01234
              %a2 = intrinsic @mir.fabs(%qnan) -> f32
              %b2 = bitcast %a2 to i32
              %e1 = const i32 0x7f800001
              %e2 = const i32 0x7fc01234
              %c1 = cmp.eq i32 %b1, %e1
              %c2 = cmp.eq i32 %b2, %e2
              %ok = and i1 %c1, %c2
              %res = zext %ok to i32
              ret %res
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(fabs_mir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(1),
                format!("R-16 f32 fabs must preserve sNaN and NaN payload at {lvl:?}, got {got:?}"),
            )?;
        }
    }

    // R-17: `InterpMemory::alloc` / `checked_alloc` never alias live addresses on overflow,
    // enforce `data_limit` consistently, and satisfy non-power-of-two alignments via LCM.
    {
        let mut mem = InterpMemory::new(DataLayout::lp64(), true);
        ensure(
            mem.alloc(16, 1_u64 << 63, true, true).is_err(),
            "R-17 alloc with align 1<<63 must fail cleanly rather than aliasing",
        )?;
        ensure(
            mem.alloc(16, u64::MAX, true, true).is_err(),
            "R-17 alloc with align u64::MAX must fail cleanly",
        )?;
        let a_odd = mem.alloc(16, 3, true, true)?;
        let addr_odd = mem.ptr_to_addr(PointerVal::from_alloc(a_odd, 0));
        ensure(
            addr_odd.is_multiple_of(3) && addr_odd.is_multiple_of(16),
            format!("R-17 non-pow2 align=3 must be satisfied, got addr {addr_odd:#x}"),
        )?;
        let a_live = mem.alloc(16, 16, true, true)?;
        let addr_live = mem.ptr_to_addr(PointerVal::from_alloc(a_live, 0));
        ensure(
            addr_live != addr_odd,
            "R-17 live allocations must receive distinct addresses",
        )?;
        mem.free(a_odd);
        mem.expose_ptr(PointerVal::from_alloc(a_live, 0));
        ensure(
            mem.addr_to_ptr(addr_live).alloc == Some(a_live),
            "R-17 freeing an earlier allocation must not evict a distinct live allocation",
        )?;

        // Narrow pointer (4-byte ILP32) must also reject allocations exceeding data_limit.
        let mut mem32 = InterpMemory::new(
            DataLayout {
                endian: Endian::Little,
                pointer_bytes: 4,
                pointer_align: 4,
                max_int_align: 4,
                f128_align: 16,
            },
            true,
        );
        ensure(
            mem32.alloc(16, 1_u64 << 31, true, true).is_err(),
            "R-17 ILP32 alloc with align 1<<31 must fail cleanly",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 12 MIR optimizer frame-safety (R-11/R-12/R-13), interpreter budget (R-14), and bind_global rollback (R-15) regressions"
)]
fn review_batch12_opt_frame_and_interp_budget_regressions() -> TestResult {
    use core::fmt::Write as _;
    use stratum_mir::{
        ConstValue, Endian, GlobalId, GlobalVar, MirInterpreter, NoopExternHandler, PointerVal,
        StructField,
    };

    let ptr1_layout = DataLayout {
        endian: Endian::Little,
        pointer_bytes: 1,
        pointer_align: 1,
        max_int_align: 1,
        f128_align: 1,
    };

    // R-11: `prune_unused_slots` must account for module globals, live caller frames, and
    // narrow `pointer_bytes = 1` address space on target-neutral MIR.
    {
        let r11_cases = [
            (
                "LP64 global + unused slot exceeding 64 MiB",
                "\
                layout little ptr=8/8 int=8 f128=16
                global external @g: [i8; 60000000] = zero [i8; 60000000]
                func external @main() -> i32 {
                  slot %s0: [i8; 10000000]
                bb0:
                  %p = stack_addr %s0
                  %r = const i32 42
                  ret %r
                }
                ",
                DataLayout::lp64(),
            ),
            (
                "AVR16 global + unused slot exceeding 16-bit data_limit",
                "\
                layout little ptr=2/1 int=1 f128=1
                global external @g: [i8; 20000] = zero [i8; 20000]
                func external @main() -> i16 {
                  slot %s0: [i8; 10000]
                bb0:
                  %p = stack_addr %s0
                  %r = const i16 42
                  ret %r
                }
                ",
                DataLayout::avr16(),
            ),
            (
                "target-neutral unused 200-byte slot under ptr=1",
                "\
                func external @main() -> i32 {
                  slot %s0: [i8; 200]
                bb0:
                  %p = stack_addr %s0
                  %r = const i32 42
                  ret %r
                }
                ",
                ptr1_layout,
            ),
            (
                "LP64 live caller frame + unused callee slot exceeding 64 MiB",
                "\
                layout little ptr=8/8 int=8 f128=16
                func internal @helper() -> i32 {
                  slot %dead: [i8; 10000000]
                bb0:
                  %p = stack_addr %dead
                  %r = const i32 42
                  ret %r
                }
                func external @main() -> i32 {
                  slot %big: [i8; 60000000]
                bb0:
                  %p = stack_addr %big
                  %z = const i8 1
                  store i8 %z, %p
                  %r = call @helper()
                  %v = load i8, %p
                  %vz = zext %v to i32
                  %sum = add i32 %r, %vz
                  ret %sum
                }
                ",
                DataLayout::lp64(),
            ),
        ];
        for (label, src, layout) in r11_cases {
            let cfg = InterpConfig {
                layout,
                ..InterpConfig::default()
            };
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                verify_module(&m)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                ensure(
                    matches!(
                        interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler),
                        Err(Error::Interp(_))
                    ),
                    format!("R-11 `{label}` must still trap at {lvl:?}"),
                )?;
            }
            for pass in [PassId::Dce, PassId::Mem2Reg] {
                let mut m = parse_module(src)?;
                let _ = run_pass(&mut m, pass)?;
                verify_module(&m)?;
                ensure(
                    matches!(
                        interpret_with_handler(&m, "main", &[], cfg, NoopExternHandler),
                        Err(Error::Interp(_))
                    ),
                    format!("R-11 `{label}` must still trap after {pass:?}"),
                )?;
            }
        }
    }

    // R-12: `run_sroa` must validate the post-SROA frame before splitting compact structs so
    // per-slot virtual address-space overhead cannot introduce entry-time traps.
    {
        let build_compact_struct_mod =
            |n_fields: usize, layout: Option<DataLayout>| -> TestResult<MirModule> {
                let mut m = match layout {
                    Some(dl) => MirModule::with_data_layout(dl),
                    None => MirModule::new(),
                };
                let i8_ty = m.ty_int(IntBits::I8)?;
                let arr1_ty = m.intern_type(MirType::Array {
                    elem: i8_ty,
                    len: 1,
                })?;
                let fields: Vec<StructField> = vec![
                    StructField {
                        name: None,
                        ty: arr1_ty,
                        bit_width: None,
                    };
                    n_fields
                ];
                let struct_ty = m.intern_type(MirType::Struct {
                    name: None,
                    fields,
                    packed: true,
                })?;
                let i32_ty = m.ty_i32()?;
                let sig = m.intern_type(MirType::Func {
                    params: Vec::new(),
                    ret: i32_ty,
                    variadic: false,
                })?;
                let fname = m.intern("main")?;
                let fid = m.add_func(MirFunction::new(
                    fname,
                    sig,
                    Linkage::External,
                    default_span(),
                ))?;
                let mut fb = FuncBuilder::new(&mut m, fid)?;
                let slot = fb.add_slot(Some("s"), struct_ty, None)?;
                let base = fb.stack_addr(slot)?;
                let z = fb.const_int(IntBits::I8, 7)?;
                for idx in 0..n_fields {
                    let fp = fb.field_addr(base, struct_ty, idx)?;
                    fb.store(fp, z, MemFlags::default())?;
                }
                let r = fb.const_int(IntBits::I32, 99)?;
                fb.ret(Some(r))?;
                verify_module(&m)?;
                Ok(m)
            };

        // 7,200 `[i8; 1]` fields fit in 7,200 bytes on AVR16, but splitting them into 7,200
        // individual slots would require 7,200 * 4 = 28,800 > 28,415 bytes.
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = build_compact_struct_mod(7_200, Some(DataLayout::avr16()))?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res = interpret_with_handler(&m, "main", &[], avr_cfg, NoopExternHandler)?;
            ensure(
                res.value.as_signed_int() == Some(99),
                format!("R-12 AVR16 7200-field compact struct must succeed at {lvl:?}"),
            )?;
        }

        // Target-neutral 50 `[i8; 1]` fields interpreted under `pointer_bytes = 1` (95 usable bytes).
        let ptr1_cfg = InterpConfig {
            layout: ptr1_layout,
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = build_compact_struct_mod(50, None)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res = interpret_with_handler(&m, "main", &[], ptr1_cfg, NoopExternHandler)?;
            ensure(
                res.value.as_signed_int() == Some(99),
                format!("R-12 target-neutral 50-field struct must succeed under ptr=1 at {lvl:?}"),
            )?;
        }
    }

    // R-13: `run_inline` must not hoist callee stack slots into directly or mutually recursive
    // callers, nor introduce entry-time traps on narrow layouts / untaken branches.
    {
        let mut callee_slots_txt = String::new();
        let mut callee_body_txt = String::new();
        for i in 0..16 {
            writeln!(callee_slots_txt, "  slot %u{i}: i128")?;
            writeln!(callee_body_txt, "  %p{i} = stack_addr %u{i}")?;
            writeln!(callee_body_txt, "  %v{i} = load i128, %p{i}")?;
            writeln!(callee_body_txt, "  %t{i} = trunc %v{i} to i16")?;
            if i == 0 {
                callee_body_txt.push_str("  %acc0 = add i16 %t0, %t0\n");
            } else {
                writeln!(callee_body_txt, "  %acc{i} = add i16 %acc{}, %t{i}", i - 1)?;
            }
        }
        // Direct recursion + mutual recursion calling base-case `callee()` with 16 uninit-read i128 slots.
        let rec_mir = format!(
            "\
            layout little ptr=2/1 int=1 f128=1
            func internal @callee() -> i16 {{
            {callee_slots_txt}bb0:
            {callee_body_txt}  ret %acc15
            }}
            func internal @caller(%n: i16) -> i16 {{
            bb0(%n: i16):
              %z = const i16 0
              %done = cmp.sle i16 %n, %z
              br %done, bb_base, bb_rec
            bb_base:
              %r = call @callee()
              ret %r
            bb_rec:
              %one = const i16 1
              %next = sub i16 %n, %one
              %sub = call @caller(%next)
              ret %sub
            }}
            func internal @ping(%n: i16) -> i16 {{
            bb0(%n: i16):
              %z = const i16 0
              %done = cmp.sle i16 %n, %z
              br %done, bb_base, bb_rec
            bb_base:
              %r = call @callee()
              ret %r
            bb_rec:
              %one = const i16 1
              %next = sub i16 %n, %one
              %sub = call @pong(%next)
              ret %sub
            }}
            func internal @pong(%n: i16) -> i16 {{
            bb0(%n: i16):
              %r = call @ping(%n)
              ret %r
            }}
            func external @main() -> i16 {{
            bb0:
              %n = const i16 100
              %a = call @caller(%n)
              %b = call @ping(%n)
              %s = add i16 %a, %b
              ret %s
            }}
            "
        );
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&rec_mir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res = interpret_with_handler(&m, "main", &[], avr_cfg, NoopExternHandler)?;
            ensure(
                res.value.as_signed_int() == Some(0),
                format!(
                    "R-13 recursive/mutually-recursive AVR16 inlining must not trap at {lvl:?}"
                ),
            )?;
        }

        // Untaken conditional call on target-neutral MIR interpreted with `pointer_bytes = 1`.
        let untaken_ptr1_mir = "\
            func internal @heavy() -> i32 {
              slot %s0: i128
              slot %s1: i128
              slot %s2: i128
              slot %s3: i128
              slot %s4: i128
              slot %s5: i128
            bb0:
              %p0 = stack_addr %s0
              %v0 = load i128, %p0
              %p1 = stack_addr %s1
              %v1 = load i128, %p1
              %p2 = stack_addr %s2
              %v2 = load i128, %p2
              %p3 = stack_addr %s3
              %v3 = load i128, %p3
              %p4 = stack_addr %s4
              %v4 = load i128, %p4
              %p5 = stack_addr %s5
              %v5 = load i128, %p5
              %s = add i128 %v0, %v1
              %s2v = add i128 %s, %v2
              %s3v = add i128 %s2v, %v3
              %s4v = add i128 %s3v, %v4
              %s5v = add i128 %s4v, %v5
              %t = trunc %s5v to i32
              ret %t
            }
            func external @main(%cond: i1) -> i32 {
            bb0(%cond: i1):
              br %cond, bb_then, bb_else
            bb_then:
              %r = call @heavy()
              ret %r
            bb_else:
              %ok = const i32 7
              ret %ok
            }
        ";
        let ptr1_cfg = InterpConfig {
            layout: ptr1_layout,
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(untaken_ptr1_mir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res = interpret_with_handler(
                &m,
                "main",
                &[InterpValue::bool(false)],
                ptr1_cfg,
                NoopExternHandler,
            )?;
            ensure(
                res.value.as_signed_int() == Some(7),
                format!("R-13 untaken conditional call under ptr=1 must not trap at {lvl:?}"),
            )?;
        }
    }

    // R-14: Host memory & aggregate-element budgets must not be bypassed on unverified MIR in
    // `from_const_value`, `VecSplat`, and `VecShuffle`.
    {
        // (a) `ConstValue::Aggregate` with mismatched `[i8; 1]` and 10,000 × `[i8; 10_000]`.
        let mut m = MirModule::new();
        let i8_ty = m.ty_int(IntBits::I8)?;
        let arr1 = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 1,
        })?;
        let arr10k = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 10_000,
        })?;
        let bad_agg = ConstValue::Aggregate {
            ty: arr1,
            elements: vec![ConstValue::Zero(arr10k); 10_000],
        };
        let mem = InterpMemory::new(DataLayout::lp64(), false);
        ensure(
            InterpValue::from_const_value(&m, &mem, &bad_agg).is_err(),
            "R-14 mismatched ConstValue::Aggregate must trap cleanly",
        )?;

        // (b) Shape-matching nested `[ [i8; 1000]; 1000 ]` exceeding tight budget must trap.
        let inner_1k = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 1_000,
        })?;
        let matrix_1k = m.intern_type(MirType::Array {
            elem: inner_1k,
            len: 1_000,
        })?;
        let nested_agg = ConstValue::Aggregate {
            ty: matrix_1k,
            elements: vec![ConstValue::Zero(inner_1k); 1_000],
        };
        let small_mem = InterpMemory::with_limits(DataLayout::lp64(), false, 4_096, 2_000);
        ensure(
            InterpValue::from_const_value(&m, &small_mem, &nested_agg).is_err(),
            "R-14 nested ConstValue::Aggregate exceeding budget must trap cleanly",
        )?;

        // (c) `ConstValue::Union` with non-union type and OOB field index must trap cleanly.
        let bad_union = ConstValue::Union {
            ty: i8_ty,
            field: 0,
            value: Box::new(ConstValue::int(IntBits::I8, 0)),
        };
        ensure(
            InterpValue::from_const_value(&m, &mem, &bad_union).is_err(),
            "R-14 ConstValue::Union with non-union type must trap cleanly",
        )?;

        // (d) Unverified `VecSplat` with mismatched `res_ty = i32` and oversized `Raw` value.
        let mut m_splat = MirModule::new();
        let i32_ty = m_splat.ty_i32()?;
        let i8_s = m_splat.ty_int(IntBits::I8)?;
        let big_arr = m_splat.intern_type(MirType::Array {
            elem: i8_s,
            len: 1024,
        })?;
        let big_union = m_splat.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: big_arr,
                bit_width: None,
            }],
        })?;
        let sig = m_splat.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fname = m_splat.intern("main")?;
        let fid = m_splat.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut fb = FuncBuilder::new(&mut m_splat, fid)?;
        let raw_val = fb.const_val(ConstValue::Zero(big_union))?;
        let bad_splat = fb.emit_val(
            InstKind::VecSplat {
                val: raw_val,
                lanes: u16::MAX,
            },
            i32_ty,
        )?;
        fb.ret(Some(bad_splat))?;
        ensure(
            interpret(&m_splat, "main", &[]).is_err(),
            "R-14 unverified VecSplat with non-vector result type must trap cleanly",
        )?;

        // (e) Unverified `VecShuffle` with `mask.len()` mismatching `res_ty` lane count.
        let mut m_shuf = MirModule::new();
        let i32_sh = m_shuf.ty_i32()?;
        let v2_ty = m_shuf.intern_type(MirType::Vector {
            elem: i32_sh,
            lanes: 2,
        })?;
        let sig_sh = m_shuf.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_sh,
            variadic: false,
        })?;
        let fname_sh = m_shuf.intern("main")?;
        let fid_sh = m_shuf.add_func(MirFunction::new(
            fname_sh,
            sig_sh,
            Linkage::External,
            default_span(),
        ))?;
        let mut fb = FuncBuilder::new(&mut m_shuf, fid_sh)?;
        let vzero = fb.const_val(ConstValue::Zero(v2_ty))?;
        let _bad_shuf = fb.emit_val(
            InstKind::VecShuffle {
                lhs: vzero,
                rhs: vzero,
                mask: vec![0; 10_000],
            },
            v2_ty,
        )?;
        let zero_ret = fb.const_int(IntBits::I32, 0)?;
        fb.ret(Some(zero_ret))?;
        ensure(
            interpret(&m_shuf, "main", &[]).is_err(),
            "R-14 unverified VecShuffle with mismatched mask length must trap cleanly",
        )?;
    }

    // R-15: `InterpMemory::bind_global` must return `Err` on OOB `GlobalId` (never panic) and
    // must restore `unresolved_globals` if `store_value` fails.
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_i32()?;
        let gname = m.intern("ext_g")?;
        let gid = m.add_global(GlobalVar {
            name: gname,
            ty: i32_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: default_span(),
        })?;
        let mut mem = InterpMemory::new(DataLayout::lp64(), true);
        mem.init_module(&m)?;

        let oob_gid = GlobalId::from_raw(999);
        ensure(
            matches!(
                mem.bind_global(&m, oob_gid, &InterpValue::i32(1)),
                Err(Error::Interp(_))
            ),
            "R-15 bind_global on OOB GlobalId must return Err(Error::Interp), not panic",
        )?;

        // Force `store_value` failure by freeing the global's backing allocation first, then
        // verify `bind_global` fails AND preserves the unresolved-global state.
        let mut m2 = MirModule::new();
        let i32_ty2 = m2.ty_i32()?;
        let gname2 = m2.intern("ext_g2")?;
        let gid2 = m2.add_global(GlobalVar {
            name: gname2,
            ty: i32_ty2,
            linkage: Linkage::External,
            is_const: true,
            thread_local: false,
            align: None,
            init: None,
            span: default_span(),
        })?;
        let mut mem2 = InterpMemory::new(DataLayout::lp64(), true);
        mem2.init_module(&m2)?;
        let aid2 = mem2.global_alloc(gid2)?;
        mem2.free(aid2);
        ensure(
            mem2.bind_global(&m2, gid2, &InterpValue::i32(5)).is_err(),
            "R-15 bind_global on freed global allocation must fail",
        )?;

        // Force `store_value` to fail on a live unresolved global (8-byte write into 4-byte alloc
        // via a mismatched module descriptor), and verify `unresolved_globals` is restored so
        // subsequent loads still trap as unresolved rather than reading uninitialized bytes.
        let mut m_wide = MirModule::new();
        let i64_ty_w = m_wide.ty_i64()?;
        let gname_w = m_wide.intern("ext_g")?;
        let gid_w = m_wide.add_global(GlobalVar {
            name: gname_w,
            ty: i64_ty_w,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: None,
            span: default_span(),
        })?;
        let mut interp = MirInterpreter::new(
            &m,
            InterpConfig {
                trap_on_uninit_read: false,
                ..InterpConfig::default()
            },
        )?;
        let aid = interp.memory().global_alloc(gid)?;
        ensure(
            interp
                .memory_mut()
                .bind_global(&m_wide, gid_w, &InterpValue::i64(7))
                .is_err(),
            "R-15 bind_global failing inside store_value must return Err",
        )?;
        ensure(
            interp
                .memory_mut()
                .load_value(&m, PointerVal::from_alloc(aid, 0), i32_ty)
                .is_err(),
            "R-15 failed store_value in bind_global must restore unresolved_globals guard",
        )?;
        interp
            .memory_mut()
            .bind_global(&m, gid, &InterpValue::i32(123))?;
        ensure(
            interp
                .memory_mut()
                .load_value(&m, PointerVal::from_alloc(aid, 0), i32_ty)?
                .as_signed_int()
                == Some(123),
            "valid bind_global must store value cleanly",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies MIR opt, interpreter budget, and parser/dumper regressions for R-7..R-11"
)]
fn batch2_round3_opt_interp_parse_dump_regressions() -> TestResult<()> {
    // R-7: `CallGraph::compute` must track `InstKind::FuncAddr` and signature-compatible indirect
    // calls (including externally supplied function pointers) across inline, sroa, and mem2reg/dce.
    {
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };

        // 1. O2 inline must not hoist `@leaf`'s slots into `@mid` when `@main` reaches `@mid` via
        //    `func_addr` + indirect call with a large frame on `avr16`.
        let r7_inline = "\
            layout little ptr=2/1 int=1 f128=1
            func internal @leaf() -> ptr {
              slot %p0: ptr
              slot %p1: ptr
              slot %p2: ptr
              slot %p3: ptr
              slot %p4: ptr
            bb0:
              %n = const null
              ret %n
            }
            func internal @mid(%flag: i32) -> ptr {
            bb0(%flag: i32):
              %z = const i32 0
              %c = cmp.ne i32 %flag, %z
              br %c, bb1, bb2
            bb1:
              %r = call @leaf()
              ret %r
            bb2:
              %n = const null
              ret %n
            }
            func external @main() -> ptr {
              slot %big: [i8; 28404]
            bb0:
              %fp = func_addr @mid
              %z = const i32 0
              %r = call_indirect %fp : fn(i32) -> ptr (%z)
              ret %r
            }
        ";
        let m0 = parse_module(r7_inline)?;
        verify_module(&m0)?;
        let res0 = stratum_mir::MirInterpreter::new(&m0, avr_cfg)?.call_by_name("main", &[])?;
        let mut m2 = parse_module(r7_inline)?;
        let _ = optimize(&mut m2, OptLevel::O2)?;
        verify_module(&m2)?;
        let res2 = stratum_mir::MirInterpreter::new(&m2, avr_cfg)?.call_by_name("main", &[])?;
        ensure(
            res0.value == res2.value,
            "R-7 O2 inline through func_addr indirect call must not introduce avr16 trap",
        )?;

        // 2. O1/O2 SROA must not split a packed struct into 4 slots across an indirect call when
        //    `@main`'s frame leaves insufficient avr16 address span.
        let r7_sroa = "\
            layout little ptr=2/1 int=1 f128=1
            func internal @target() -> i8 {
              slot %s: packed struct { i8, i8, i8, i8 }
            bb0:
              %p = stack_addr %s
              %f0 = field_addr %p, packed struct { i8, i8, i8, i8 }, 0
              %f1 = field_addr %p, packed struct { i8, i8, i8, i8 }, 1
              %f2 = field_addr %p, packed struct { i8, i8, i8, i8 }, 2
              %f3 = field_addr %p, packed struct { i8, i8, i8, i8 }, 3
              %c1 = const i8 1
              store i8 %c1, %f0
              store i8 %c1, %f1
              store i8 %c1, %f2
              store i8 %c1, %f3
              %v0 = load i8, %f0
              %v1 = load i8, %f1
              %v2 = load i8, %f2
              %v3 = load i8, %f3
              %a = add i8 %v0, %v1
              %b = add i8 %v2, %v3
              %sum = add i8 %a, %b
              ret %sum
            }
            func external @main() -> i8 {
              slot %big: [i8; 28404]
            bb0:
              %fp = func_addr @target
              %r = call_indirect %fp : fn() -> i8 ()
              ret %r
            }
        ";
        let ms0 = parse_module(r7_sroa)?;
        verify_module(&ms0)?;
        let sroa_o0 = stratum_mir::MirInterpreter::new(&ms0, avr_cfg)?.call_by_name("main", &[])?;
        let mut ms1 = parse_module(r7_sroa)?;
        let _ = optimize(&mut ms1, OptLevel::O1)?;
        verify_module(&ms1)?;
        let sroa_o1 = stratum_mir::MirInterpreter::new(&ms1, avr_cfg)?.call_by_name("main", &[])?;
        ensure(
            sroa_o0.value == sroa_o1.value && sroa_o1.value.as_signed_int() == Some(4),
            "R-7 O1 SROA through func_addr indirect call must not introduce avr16 trap",
        )?;

        // 3. O1 mem2reg/dce must not prune a slot whose entry allocation traps under an indirect
        //    caller on `avr16` (even when the function pointer is passed externally to `@main`).
        let r7_prune = "\
            layout little ptr=2/1 int=1 f128=1
            func internal @target() -> i64 {
              slot %s: i64
            bb0:
              %p = stack_addr %s
              %c = const i64 7
              store i64 %c, %p
              %v = load i64, %p
              ret %v
            }
            func external @main(%fp: ptr) -> i64 {
              slot %big: [i8; 28410]
            bb0(%fp: ptr):
              %r = call_indirect %fp : fn() -> i64 ()
              ret %r
            }
        ";
        let mp0 = parse_module(r7_prune)?;
        verify_module(&mp0)?;
        let target_fid = mp0.find_func("target").ok_or("missing @target")?;
        let fp_arg = [InterpValue::FuncPtr(target_fid)];
        ensure(
            stratum_mir::MirInterpreter::new(&mp0, avr_cfg)?
                .call_by_name("main", &fp_arg)
                .is_err(),
            "R-7 O0 baseline must trap on avr16 address exhaustion",
        )?;
        let mut mp1 = parse_module(r7_prune)?;
        let _ = optimize(&mut mp1, OptLevel::O1)?;
        verify_module(&mp1)?;
        let target_fid1 = mp1.find_func("target").ok_or("missing @target")?;
        ensure(
            stratum_mir::MirInterpreter::new(&mp1, avr_cfg)?
                .call_by_name("main", &[InterpValue::FuncPtr(target_fid1)])
                .is_err(),
            "R-7 O1 must preserve avr16 trap even for externally supplied function pointer",
        )?;
    }

    // R-8: `func_frame_is_proven_safe_with_graph` must account for descendant frames, `fid`'s own
    // `alloca`, and external declaration calls on default `lp64`.
    {
        // 1. O2 inline must not hoist `@leaf`'s 8-byte slot into `@main` when `@main` calls
        //    `@child` with a 67,108,860-byte slot (which would exceed 64 MiB when flag == 0).
        let r8_inline = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @leaf() -> i32 {
              slot %p: ptr
            bb0:
              %z = const i32 0
              ret %z
            }
            func internal @child() -> i32 {
              slot %big: [i8; 67108860]
            bb0:
              %z = const i32 0
              ret %z
            }
            func external @main(%flag: i32) -> i32 {
            bb0(%flag: i32):
              %z = const i32 0
              %c = cmp.ne i32 %flag, %z
              br %c, bb1, bb2
            bb1:
              %l = call @leaf()
              jump bb2
            bb2:
              %r = call @child()
              ret %r
            }
        ";
        let m0 = parse_module(r8_inline)?;
        verify_module(&m0)?;
        let r0 = interpret(&m0, "main", &[InterpValue::i32(0)])?;
        let mut m2 = parse_module(r8_inline)?;
        let _ = optimize(&mut m2, OptLevel::O2)?;
        verify_module(&m2)?;
        let r2 = interpret(&m2, "main", &[InterpValue::i32(0)])?;
        ensure(
            r0.value == r2.value && r2.value.as_signed_int() == Some(0),
            "R-8 O2 inline must not hoist slot into caller whose descendant fills host budget",
        )?;

        // 2. O1 mem2reg/dce must not prune `%s: i64` from `@main` when `@main` calls `@child`
        //    (67,108,860 bytes) OR executes `alloca i8, 67108860`.
        let r8_prune_child = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @child() -> i32 {
              slot %big: [i8; 67108860]
            bb0:
              %z = const i32 0
              ret %z
            }
            func external @main() -> i32 {
              slot %s: i64
            bb0:
              %p = stack_addr %s
              %c = const i64 1
              store i64 %c, %p
              %r = call @child()
              ret %r
            }
        ";
        let mc0 = parse_module(r8_prune_child)?;
        verify_module(&mc0)?;
        ensure(
            interpret(&mc0, "main", &[]).is_err(),
            "R-8 O0 baseline (descendant) must trap on 64 MiB budget",
        )?;
        let mut mc1 = parse_module(r8_prune_child)?;
        let _ = optimize(&mut mc1, OptLevel::O1)?;
        verify_module(&mc1)?;
        ensure(
            interpret(&mc1, "main", &[]).is_err(),
            "R-8 O1 must preserve 64 MiB trap when descendant fills host budget",
        )?;

        let r8_prune_alloca = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %s: i64
            bb0:
              %p = stack_addr %s
              %c = const i64 1
              store i64 %c, %p
              %n = const i64 67108860
              %a = alloca i8, %n
              %z = const i32 0
              ret %z
            }
        ";
        let ma0 = parse_module(r8_prune_alloca)?;
        verify_module(&ma0)?;
        ensure(
            interpret(&ma0, "main", &[]).is_err(),
            "R-8 O0 baseline (alloca) must trap on 64 MiB budget",
        )?;
        let mut ma1 = parse_module(r8_prune_alloca)?;
        let _ = optimize(&mut ma1, OptLevel::O1)?;
        verify_module(&ma1)?;
        ensure(
            interpret(&ma1, "main", &[]).is_err(),
            "R-8 O1 must preserve 64 MiB trap when function executes alloca",
        )?;
    }

    // R-9: Memoized `type_has_no_padding` in `run_dse` handles a 40-level diamond MirType DAG in
    // linear time instead of O(2^40).
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m.ty_int(IntBits::I8)?;
        let z0 = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 0,
        })?;
        let mut cur = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                stratum_mir::StructField {
                    name: None,
                    ty: z0,
                    bit_width: None,
                },
                stratum_mir::StructField {
                    name: None,
                    ty: z0,
                    bit_width: None,
                },
            ],
            packed: true,
        })?;
        for _ in 1..=40 {
            cur = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    stratum_mir::StructField {
                        name: None,
                        ty: cur,
                        bit_width: None,
                    },
                    stratum_mir::StructField {
                        name: None,
                        ty: cur,
                        bit_width: None,
                    },
                ],
                packed: true,
            })?;
        }
        let void_ty = m.ty_void()?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: void_ty,
            variadic: false,
        })?;
        let fname = m.intern("main")?;
        let fid = m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let slot = m.func_mut(fid).add_slot(stratum_mir::StackSlot {
            name: None,
            ty: cur,
            align: None,
            span: default_span(),
        })?;
        let bb0 = m.func_mut(fid).add_block(None, default_span())?;
        m.func_mut(fid).entry = Some(bb0);
        {
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let p = b.stack_addr(slot)?;
            let z = b.const_val(stratum_mir::ConstValue::Zero(cur))?;
            b.store(p, z, MemFlags::default())?;
            b.ret(None)?;
        }
        verify_module(&m)?;
        let _ = optimize(&mut m, OptLevel::O2)?;
        verify_module(&m)?;
    }

    // R-10: Shared `variadic_args` + active `va_lists` cap + cumulative materialized value budget
    // prevent host OOM in `va_start`/`va_copy` loops and deep recursive `const zero union` passing.
    {
        // 1. Repeated `va_start` without `va_end` on a 1 MiB union traps cleanly at active va_list
        //    cap without cloning the 1 MiB union.
        let r10_va_leak = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @sink(%n: i32, ...) -> i32 {
              slot %ap: ptr
            bb0(%n: i32):
              %p = stack_addr %ap
              %z = const i32 0
              jump bb1(%z)
            bb1(%i: i32):
              %c = cmp.slt i32 %i, %n
              br %c, bb2, bb3
            bb2:
              intrinsic @mir.va_start(%p)
              %one = const i32 1
              %next = add i32 %i, %one
              jump bb1(%next)
            bb3:
              ret %z
            }
            func external @main() -> i32 {
              slot %u: union { \"a\": [i8; 1048576] }
            bb0:
              %p = stack_addr %u
              %z = const zero union { \"a\": [i8; 1048576] }
              store union { \"a\": [i8; 1048576] } %z, %p
              %v = load union { \"a\": [i8; 1048576] }, %p
              %n = const i32 10000
              %r = call @sink(%n, %v)
              ret %r
            }
        ";
        let m_leak = parse_module(r10_va_leak)?;
        verify_module(&m_leak)?;
        ensure(
            interpret(&m_leak, "main", &[]).is_err(),
            "R-10 unbounded va_start without va_end must trap cleanly",
        )?;

        // 2. Properly paired `va_start`/`va_end` in a 5000-iteration loop with a 1 MiB union runs
        //    in constant host memory without cloning.
        let r10_va_ok = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @sink(%n: i32, ...) -> i32 {
              slot %ap: ptr
            bb0(%n: i32):
              %p = stack_addr %ap
              %z = const i32 0
              jump bb1(%z)
            bb1(%i: i32):
              %c = cmp.slt i32 %i, %n
              br %c, bb2, bb3
            bb2:
              intrinsic @mir.va_start(%p)
              intrinsic @mir.va_end(%p)
              %one = const i32 1
              %next = add i32 %i, %one
              jump bb1(%next)
            bb3:
              ret %i
            }
            func external @main() -> i32 {
              slot %u: union { \"a\": [i8; 1048576] }
            bb0:
              %p = stack_addr %u
              %z = const zero union { \"a\": [i8; 1048576] }
              store union { \"a\": [i8; 1048576] } %z, %p
              %v = load union { \"a\": [i8; 1048576] }, %p
              %n = const i32 5000
              %r = call @sink(%n, %v)
              ret %r
            }
        ";
        let m_ok = parse_module(r10_va_ok)?;
        verify_module(&m_ok)?;
        ensure(
            interpret(&m_ok, "main", &[])?.value.as_signed_int() == Some(5000),
            "R-10 paired va_start/va_end loop on 1 MiB union must succeed in constant RAM",
        )?;

        // 3. Passing a large `const zero union` across 200 recursive frames shares one buffer.
        let r10_rec_share = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @rec(%n: i32, %u: union { \"a\": [i8; 2097152] }) -> i32 {
            bb0(%n: i32, %u: union { \"a\": [i8; 2097152] }):
              %z = const i32 0
              %done = cmp.sle i32 %n, %z
              br %done, bb1, bb2
            bb1:
              ret %z
            bb2:
              %one = const i32 1
              %next = sub i32 %n, %one
              %r = call @rec(%next, %u)
              %res = add i32 %r, %one
              ret %res
            }
            func external @main() -> i32 {
            bb0:
              %u = const zero union { \"a\": [i8; 2097152] }
              %n = const i32 200
              %r = call @rec(%n, %u)
              ret %r
            }
        ";
        let m_share = parse_module(r10_rec_share)?;
        verify_module(&m_share)?;
        let cfg_share = InterpConfig {
            max_memory_bytes: 4 * 1024 * 1024,
            ..InterpConfig::default()
        };
        ensure(
            stratum_mir::MirInterpreter::new(&m_share, cfg_share)?
                .call_by_name("main", &[])?
                .value
                .as_signed_int()
                == Some(200),
            "R-10 recursive passing of shared union value must stay within 4 MiB budget",
        )?;

        // 4. Materializing distinct fresh `const zero union` values across recursive frames must
        //    enforce the cumulative `max_memory_bytes` budget and trap cleanly.
        let r10_rec_cum = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @rec(%n: i32) -> i32 {
            bb0(%n: i32):
              %u = const zero union { \"a\": [i8; 1048576] }
              %z = const i32 0
              %done = cmp.sle i32 %n, %z
              br %done, bb1, bb2
            bb1:
              ret %z
            bb2:
              %one = const i32 1
              %next = sub i32 %n, %one
              %r = call @rec(%next)
              ret %r
            }
            func external @main() -> i32 {
            bb0:
              %n = const i32 10
              %r = call @rec(%n)
              ret %r
            }
        ";
        let m_cum = parse_module(r10_rec_cum)?;
        verify_module(&m_cum)?;
        let cfg_cum = InterpConfig {
            max_memory_bytes: 4 * 1024 * 1024,
            ..InterpConfig::default()
        };
        ensure(
            stratum_mir::MirInterpreter::new(&m_cum, cfg_cum)?
                .call_by_name("main", &[])
                .is_err(),
            "R-10 cumulative distinct materialized Raw values across frames must trap on budget",
        )?;
    }

    // R-11: Linear-time forward-SSA worklist in `parse_func_body` and O(N log N) `block_dump_order`
    // handle a 2,000-block reversed unreachable SSA dependency chain rapidly.
    {
        use core::fmt::Write as _;
        let n = 2000_usize;
        let mut src =
            String::from("func external @chain() -> i32 {\nbb0:\n  %z = const i32 0\n  ret %z\n");
        for i in 0..n {
            writeln!(src, "bb{}:", i + 1)?;
            if i + 1 < n {
                writeln!(src, "  %v{i} = copy %v{}", i + 1)?;
            } else {
                writeln!(src, "  %v{i} = const i32 1")?;
            }
            writeln!(src, "  ret %v{i}")?;
        }
        src.push_str("}\n");
        let parsed = parse_module(&src)?;
        let dumped = parsed.dump();
        let reparsed = parse_module(&dumped)?;
        ensure(
            reparsed.dump() == dumped,
            "R-11 2000-block forward SSA chain must parse and dump deterministically in linear/log-linear time",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 2 round 4 MIR layout, interpreter provenance/global-init, and optimizer budget regressions (R-10 through R-16)"
)]
fn review_batch2_round4_mir_regressions() -> TestResult {
    // R-10: Deeply nested acyclic struct chain (20,000 levels) must pass `verify_module` and all
    // `DataLayout` queries iteratively without stack overflow.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let mut cur = m.ty_int(IntBits::I32)?;
        for i in 0..20_000_u32 {
            let name = m.intern(&format!("S{i}"))?;
            let fname = m.intern("f")?;
            cur = m.intern_type(MirType::Struct {
                name: Some(name),
                fields: vec![stratum_mir::StructField {
                    name: Some(fname),
                    ty: cur,
                    bit_width: None,
                }],
                packed: false,
            })?;
        }
        verify_module(&m)?;
        let dl = DataLayout::lp64();
        ensure(
            dl.size_of(&m, cur) == 4 && dl.checked_size_of(&m, cur) == Some(4),
            "R-10 20,000-deep struct size_of/checked_size_of",
        )?;
        ensure(
            dl.align_of(&m, cur) == 4,
            "R-10 20,000-deep struct align_of",
        )?;
        ensure(
            dl.field_offset(&m, cur, 0) == Some(0),
            "R-10 20,000-deep struct field_offset",
        )?;
        ensure(
            dl.bitfield_layout(&m, cur, 0).is_none(),
            "R-10 20,000-deep struct bitfield_layout",
        )?;
    }

    // R-11: Decoding pointer bytes as integer/float/bit-field via `load` (including `memcpy`) or
    // `extract_value` on `InterpValue::Raw` exposes provenance so subsequent `inttoptr` succeeds
    // while unexposed forged addresses still trap.
    {
        let r11_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @callee() -> i32 {
            bb0:
              %c = const i32 77
              ret %c
            }
            func external @test_memcpy_data() -> i32 {
              slot %x: i32
              slot %p: ptr
              slot %u: i64
            bb0:
              %px = stack_addr %x
              %v42 = const i32 42
              store i32 %v42, %px
              %pp = stack_addr %p
              store ptr %px, %pp
              %pu = stack_addr %u
              %sz = const i64 8
              intrinsic @mir.memcpy(%pu, %pp, %sz)
              %iv = load i64, %pu
              %q = inttoptr %iv to ptr
              %out = load i32, %q
              ret %out
            }
            func external @test_memcpy_func() -> i32 {
              slot %p: ptr
              slot %u: i64
            bb0:
              %fp = const func_addr @callee
              %pp = stack_addr %p
              store ptr %fp, %pp
              %pu = stack_addr %u
              %sz = const i64 8
              intrinsic @mir.memcpy(%pu, %pp, %sz)
              %iv = load i64, %pu
              %fq = inttoptr %iv to ptr
              %out = call_indirect %fq : fn() -> i32 ()
              ret %out
            }
            func external @test_union_raw_data() -> i32 {
              slot %x: i32
              slot %u: union { \"p\": ptr, \"i\": i64 }
            bb0:
              %px = stack_addr %x
              %v42 = const i32 42
              store i32 %v42, %px
              %pu = stack_addr %u
              store ptr %px, %pu
              %raw = load union { \"p\": ptr, \"i\": i64 }, %pu
              %iv = extract_value %raw, 1
              %q = inttoptr %iv to ptr
              %out = load i32, %q
              ret %out
            }
            func external @test_union_raw_func() -> i32 {
              slot %u: union { \"p\": ptr, \"i\": i64 }
            bb0:
              %fp = const func_addr @callee
              %pu = stack_addr %u
              store ptr %fp, %pu
              %raw = load union { \"p\": ptr, \"i\": i64 }, %pu
              %iv = extract_value %raw, 1
              %fq = inttoptr %iv to ptr
              %out = call_indirect %fq : fn() -> i32 ()
              ret %out
            }
            func external @test_union_raw_bf() -> i32 {
              slot %x: i32
              slot %u: union { \"p\": ptr, \"b\": i64 : 64 }
            bb0:
              %px = stack_addr %x
              %v55 = const i32 55
              store i32 %v55, %px
              %pu = stack_addr %u
              store ptr %px, %pu
              %raw = load union { \"p\": ptr, \"b\": i64 : 64 }, %pu
              %iv = extract_value %raw, 1
              %q = inttoptr %iv to ptr
              %out = load i32, %q
              ret %out
            }
            func external @test_forged_unexposed() -> i32 {
              slot %x: i32
            bb0:
              %px = stack_addr %x
              %v1 = const i32 1
              store i32 %v1, %px
              %bad_addr = const i64 65536
              %q = inttoptr %bad_addr to ptr
              %out = load i32, %q
              ret %out
            }
        ";
        let m = parse_module(r11_mir)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "test_memcpy_data", &[])?
                .value
                .as_signed_int()
                == Some(42),
            "R-11 memcpy + i64 load of data ptr must expose provenance",
        )?;
        ensure(
            interpret(&m, "test_memcpy_func", &[])?
                .value
                .as_signed_int()
                == Some(77),
            "R-11 memcpy + i64 load of func ptr must expose provenance",
        )?;
        ensure(
            interpret(&m, "test_union_raw_data", &[])?
                .value
                .as_signed_int()
                == Some(42),
            "R-11 Raw union extract_value of data ptr as i64 must expose provenance",
        )?;
        ensure(
            interpret(&m, "test_union_raw_func", &[])?
                .value
                .as_signed_int()
                == Some(77),
            "R-11 Raw union extract_value of func ptr as i64 must expose provenance",
        )?;
        ensure(
            interpret(&m, "test_union_raw_bf", &[])?
                .value
                .as_signed_int()
                == Some(55),
            "R-11 Raw union bit-field extract_value of data ptr must expose provenance",
        )?;
        ensure(
            interpret(&m, "test_forged_unexposed", &[]).is_err(),
            "R-11 forged unexposed address must still trap",
        )?;
    }

    // R-12: Multi-MB compound global initializers (e.g. struct with 2,000,000-byte zero array)
    // encode directly into Pass-1 buffers without hitting the aggregate element budget.
    {
        let r12_mir = "\
            layout little ptr=8/8 int=8 f128=16
            global internal @g_target: i32 = i32 100
            global internal @g_big: struct \"Big\" { \"tag\": i32, \"buf\": [i8; 2000000], \"p\": ptr } = agg struct \"Big\" { \"tag\": i32, \"buf\": [i8; 2000000], \"p\": ptr } { i32 7, zero [i8; 2000000], global_addr @g_target + 0 }
            global internal @g_union: union \"BigU\" { \"buf\": [i8; 2000000], \"tag\": i32 } = agg union \"BigU\" { \"buf\": [i8; 2000000], \"tag\": i32 } { #1: i32 9 }
            func external @main() -> i32 {
            bb0:
              %pg = global_addr @g_big
              %ft = field_addr %pg, struct \"Big\" { \"tag\": i32, \"buf\": [i8; 2000000], \"p\": ptr }, 0
              %tag = load i32, %ft
              %fp = field_addr %pg, struct \"Big\" { \"tag\": i32, \"buf\": [i8; 2000000], \"p\": ptr }, 2
              %p = load ptr, %fp
              %pv = load i32, %p
              %pu = global_addr @g_union
              %ut = load i32, %pu
              %s1 = add i32 %tag, %pv
              %s2 = add i32 %s1, %ut
              ret %s2
            }
        ";
        let m = parse_module(r12_mir)?;
        verify_module(&m)?;
        ensure(
            interpret(&m, "main", &[])?.value.as_signed_int() == Some(116),
            "R-12 multi-MB compound global initializers must initialize and run without hitting aggregate element limit",
        )?;
    }

    // R-13: `run_sccp` must not duplicate budget-trapping non-scalar constants into Copy or block
    // params, preserving passing O0 behavior at O1 and O2.
    {
        let r13_copy = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %z = const zero union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }
              %c = copy %z
              %b = extract_value %c, 1
              %r = zext %b to i32
              ret %r
            }
        ";
        let r13_diamond = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main(%cond: i1) -> i32 {
            bb0(%cond: i1):
              br %cond, bb1, bb2
            bb1:
              %z1 = const zero union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }
              jump bb3(%z1)
            bb2:
              %z2 = const zero union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }
              jump bb3(%z2)
            bb3(%p: union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }):
              %b = extract_value %p, 1
              %r = zext %b to i32
              ret %r
            }
        ";
        for (label, src, args) in [
            ("R-13 copy", r13_copy, vec![]),
            ("R-13 diamond", r13_diamond, vec![InterpValue::bool(true)]),
        ] {
            for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                verify_module(&m)?;
                optimize(&mut m, tier)?;
                verify_module(&m)?;
                ensure(
                    interpret(&m, "main", &args)?.value.as_signed_int() == Some(0),
                    format!("{label} failed at {tier:?}"),
                )?;
            }
        }
    }

    // R-14: `run_sroa` must not expand whole-struct `Store(ConstValue::Zero)` into non-scalar
    // per-field `ConstValue::Zero` while the original struct `Const(Zero)` remains live.
    {
        let r14_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %s: struct \"S\" { \"u\": union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }, \"x\": i32 }
            bb0:
              %ps = stack_addr %s
              %z = const zero struct \"S\" { \"u\": union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }, \"x\": i32 }
              store struct \"S\" { \"u\": union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }, \"x\": i32 } %z, %ps
              %fu = field_addr %ps, struct \"S\" { \"u\": union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }, \"x\": i32 }, 0
              %b = load i8, %fu
              %fx = field_addr %ps, struct \"S\" { \"u\": union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }, \"x\": i32 }, 1
              %x = load i32, %fx
              %bi = zext %b to i32
              %sum = add i32 %bi, %x
              ret %sum
            }
        ";
        for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r14_mir)?;
            verify_module(&m)?;
            optimize(&mut m, tier)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(0),
                format!("R-14 SROA non-scalar zero store failed at {tier:?}"),
            )?;
        }
    }

    // R-15: `run_loop_unroll` must not unroll loops whose latch produces non-scalar SSA values,
    // avoiding multiplying peak `live_value_bytes` across iterations at O2.
    {
        let r15_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %u: union \"U\" { \"pad\": [i8; 20000000], \"b\": i8 }
            bb0:
              %pu = stack_addr %u
              %z0 = const i8 0
              %sz = const i64 20000000
              intrinsic @mir.memset(%pu, %z0, %sz)
              %zero = const i32 0
              %one = const i32 1
              %four = const i32 4
              jump bb1(%zero, %zero)
            bb1(%i: i32, %acc: i32):
              %cond = cmp.slt i32 %i, %four
              br %cond, bb2, bb3
            bb2:
              %val = load union \"U\" { \"pad\": [i8; 20000000], \"b\": i8 }, %pu
              %b = extract_value %val, 1
              %bi = zext %b to i32
              %acc2 = add i32 %acc, %bi
              %i2 = add i32 %i, %one
              jump bb1(%i2, %acc2)
            bb3:
              ret %acc
            }
        ";
        for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r15_mir)?;
            verify_module(&m)?;
            optimize(&mut m, tier)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(0),
                format!("R-15 loop unroll non-scalar SSA value failed at {tier:?}"),
            )?;
        }
    }

    // R-16: `run_inline` must not inline callees producing non-scalar SSA values into callers,
    // avoiding extending callee `live_value_bytes` into the caller's frame at O2.
    {
        let r16_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @make_big() -> i32 {
            bb0:
              %u = const agg union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 } { #1: i8 5 }
              %b = extract_value %u, 1
              %r = zext %b to i32
              ret %r
            }
            func external @main() -> i32 {
            bb0:
              %a = call @make_big()
              %z = const zero union \"U\" { \"pad\": [i8; 40000000], \"b\": i8 }
              %b = extract_value %z, 1
              %bi = zext %b to i32
              %sum = add i32 %a, %bi
              ret %sum
            }
        ";
        for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r16_mir)?;
            verify_module(&m)?;
            optimize(&mut m, tier)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(5),
                format!("R-16 inline non-scalar SSA value failed at {tier:?}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 2 round 5 MIR optimizer, interpreter budget, and deep-nesting regressions (R-1 through R-4)"
)]
fn review_batch2_round5_mir_opt_interp_regressions() -> TestResult {
    // R-1: `extract_value` on `MirType::Union` or bit-field `MirType::Struct` exposes pointer
    // provenance and must not be DCE'd when dead or LICM-hoisted out of a 0-trip loop.
    {
        // (1a) Dead union `extract_value`: exposes `%s0`, so subsequent forged `inttoptr` succeeds
        // identically at O0, O1, and O2.
        let dead_union_extract = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %s0: i32
              slot %u: union { ptr, i64 }
            bb0:
              %p = stack_addr %s0
              %v42 = const i32 42
              store i32 %v42, %p
              %up = stack_addr %u
              store ptr %p, %up
              %raw = load union { ptr, i64 }, %up
              %dead_expose = extract_value %raw, 1
              %addr = const i64 65536
              %forged = inttoptr %addr to ptr
              %out = load i32, %forged
              ret %out
            }
        ";
        for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(dead_union_extract)?;
            verify_module(&m)?;
            optimize(&mut m, tier)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(42),
                format!("R-1 dead union extract_value must expose provenance at {tier:?}"),
            )?;
        }

        // (1b) 0-trip loop containing union `extract_value`: must NOT hoist exposure into the
        // preheader, so subsequent unexposed `inttoptr` + `load` traps identically at O0/O1/O2.
        let zero_trip_loop_extract = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main(%n: i32) -> i32 {
              slot %s0: i32
              slot %u: union { ptr, i64 }
            bb0(%n: i32):
              %p = stack_addr %s0
              %v42 = const i32 42
              store i32 %v42, %p
              %up = stack_addr %u
              store ptr %p, %up
              %raw = load union { ptr, i64 }, %up
              %z = const i32 0
              jump bb_hdr(%z)
            bb_hdr(%i: i32):
              %cond = cmp.slt i32 %i, %n
              br %cond, bb_body, bb_exit
            bb_body:
              %exposed = extract_value %raw, 1
              %one = const i32 1
              %next = add i32 %i, %one
              jump bb_hdr(%next)
            bb_exit:
              %addr = const i64 65536
              %forged = inttoptr %addr to ptr
              %out = load i32, %forged
              ret %out
            }
        ";
        for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(zero_trip_loop_extract)?;
            verify_module(&m)?;
            optimize(&mut m, tier)?;
            verify_module(&m)?;
            // 0 trips -> must trap at all optimization levels!
            ensure(
                interpret(&m, "main", &[InterpValue::i32(0)]).is_err(),
                format!("R-1 0-trip loop union extract_value must not hoist exposure at {tier:?}"),
            )?;
            // 1 trip -> exposes provenance and succeeds at all optimization levels!
            ensure(
                interpret(&m, "main", &[InterpValue::i32(1)])?
                    .value
                    .as_signed_int()
                    == Some(42),
                format!("R-1 1-trip loop union extract_value must succeed at {tier:?}"),
            )?;
        }
    }

    // R-2: `run_inline` must not inline callees with non-scalar block parameters into caller
    // loops, avoiding extending `Arc` lifetime across iterations and blowing the 64 MiB budget.
    {
        let r2_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @consume(%u: union \"Big\" { \"pad\": [i8; 40000000], \"b\": i8 }, %k: i32) -> i32 !attrs(inline=always) {
            bb0(%u: union \"Big\" { \"pad\": [i8; 40000000], \"b\": i8 }, %k: i32):
              %z = const i32 0
              jump bb1(%u, %z)
            bb1(%p: union \"Big\" { \"pad\": [i8; 40000000], \"b\": i8 }, %i: i32):
              %c = cmp.slt i32 %i, %k
              br %c, bb2, bb3
            bb2:
              %one = const i32 1
              %ni = add i32 %i, %one
              jump bb1(%p, %ni)
            bb3:
              %b = extract_value %p, 1
              %r = zext %b to i32
              ret %r
            }
            func external @main() -> i32 {
            bb0:
              %z = const i32 0
              %acc0 = const i32 0
              jump bb_loop(%z, %acc0)
            bb_loop(%i: i32, %acc: i32):
              %lim = const i32 3
              %c = cmp.slt i32 %i, %lim
              br %c, bb_body, bb_done
            bb_body:
              %u = const agg union \"Big\" { \"pad\": [i8; 40000000], \"b\": i8 } { #1: i8 7 }
              %one = const i32 1
              %got = call @consume(%u, %one)
              %nacc = add i32 %acc, %got
              %ni = add i32 %i, %one
              jump bb_loop(%ni, %nacc)
            bb_done:
              ret %acc
            }
        ";
        for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r2_mir)?;
            verify_module(&m)?;
            optimize(&mut m, tier)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[])?.value.as_signed_int() == Some(21),
                format!("R-2 callee with non-scalar block parameter failed at {tier:?}"),
            )?;
        }
    }

    // R-3: Top-level scalars must not consume `remaining_bytes`, and `CastOp::BitCast` must not
    // re-materialize already-materialized vector sources.
    {
        // (3a) Live 64 MiB union leaving remaining_value_bytes() == 0, followed by scalar add and
        // dead vector-to-scalar bitcast: must succeed identically at O0, O1, and O2.
        // `%v` has 4 materialized `InterpValue` lanes (`4 * size_of::<InterpValue>()` bytes), so
        // sizing `%big` to `64 MiB - 4 * size_of::<InterpValue>()` leaves exactly 0 remaining bytes.
        let big_len = 64 * 1024 * 1024 - 4 * size_of::<InterpValue>();
        let exact_budget_mir = format!(
            "\
            layout little ptr=8/8 int=8 f128=16
            func external @main(%x: i32) -> i32 {{
            bb0(%x: i32):
              %v = const agg vec<4 x i32> {{ i32 1, i32 2, i32 3, i32 4 }}
              %big = const zero union \"Full\" {{ \"pad\": [i8; {big_len}], \"tag\": i8 }}
              %z = const i32 0
              %y = add i32 %x, %z
              %bc = bitcast %v to i128
              %b = extract_value %big, 1
              ret %y
            }}
        "
        );
        for tier in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&exact_budget_mir)?;
            verify_module(&m)?;
            optimize(&mut m, tier)?;
            verify_module(&m)?;
            ensure(
                interpret(&m, "main", &[InterpValue::i32(99)])?
                    .value
                    .as_signed_int()
                    == Some(99),
                format!("R-3 zero-remaining-bytes scalar add + vec bitcast failed at {tier:?}"),
            )?;
        }

        // (3b) 1-byte union with i128:1 bit-field constant under 8-byte budget must succeed.
        let bf_union_mir = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %u = const agg union { i128 : 1 } { #0: i128 1 }
              %b = extract_value %u, 0
              %r = trunc %b to i32
              ret %r
            }
        ";
        let m_bf = parse_module(bf_union_mir)?;
        verify_module(&m_bf)?;
        let cfg8 = InterpConfig {
            max_memory_bytes: 8,
            ..InterpConfig::default()
        };
        ensure(
            stratum_mir::MirInterpreter::new(&m_bf, cfg8)?
                .call_by_name("main", &[])?
                .value
                .as_signed_int()
                == Some(1),
            "R-3 1-byte union { i128 : 1 } constant must fit within 8-byte budget",
        )?;

        // (3c) Pure scalar arithmetic and bitcast under max_memory_bytes: 0 must succeed.
        let scalar_zero_budget = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main(%x: i32) -> i32 {
            bb0(%x: i32):
              %c = const i32 5
              %s = add i32 %x, %c
              %f = bitcast %s to f32
              %r = bitcast %f to i32
              ret %r
            }
        ";
        let m_sc = parse_module(scalar_zero_budget)?;
        verify_module(&m_sc)?;
        let cfg0 = InterpConfig {
            max_memory_bytes: 0,
            ..InterpConfig::default()
        };
        ensure(
            stratum_mir::MirInterpreter::new(&m_sc, cfg0)?
                .call_by_name("main", &[InterpValue::i32(37)])?
                .value
                .as_signed_int()
                == Some(42),
            "R-3 pure scalar arithmetic must succeed with max_memory_bytes == 0",
        )?;

        // (3d) BitCast of undef vector succeeds as zero in default mode and traps in strict mode.
        let undef_vec_bc = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i64 {
            bb0:
              %u = const undef vec<2 x i32>
              %r = bitcast %u to i64
              ret %r
            }
        ";
        let m_ubc = parse_module(undef_vec_bc)?;
        verify_module(&m_ubc)?;
        ensure(
            interpret(&m_ubc, "main", &[])?.value.as_signed_int() == Some(0),
            "R-3 default bitcast of undef vec<2 x i32> must yield 0",
        )?;
        let strict = InterpConfig {
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        ensure(
            stratum_mir::MirInterpreter::new(&m_ubc, strict)?
                .call_by_name("main", &[])
                .is_err(),
            "R-3 strict bitcast of undef vec<2 x i32> must trap",
        )?;
    }

    // R-4: Deep acyclic structs (20,000 levels) and deep debug hints (4,000 levels) must dump,
    // parse, verify, and execute iteratively in linear time without stack overflow.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m.ty_int(IntBits::I32)?;
        let mut cur = i32_ty;
        for i in 0..4_000_u32 {
            let name = m.intern(&format!("D{i}"))?;
            let fname = m.intern("f")?;
            cur = m.intern_type(MirType::Struct {
                name: Some(name),
                fields: vec![stratum_mir::StructField {
                    name: Some(fname),
                    ty: cur,
                    bit_width: None,
                }],
                packed: false,
            })?;
        }
        let gname = m.intern("deep_g")?;
        let gid = m.add_global(stratum_mir::GlobalVar {
            name: gname,
            ty: cur,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(stratum_mir::ConstValue::Zero(cur)),
            span: default_span(),
        })?;
        let mut hint = stratum_mir::SourceTypeHint::SignedInt(32);
        for _ in 0..4_000 {
            hint = stratum_mir::SourceTypeHint::Pointer(Box::new(hint));
        }
        m.debug_mut().set_global_hint(gid, hint);

        let main_sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let main_name = m.intern("main")?;
        let main_fid = m.add_func(MirFunction::new(
            main_name,
            main_sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, main_fid)?;
        let gp = b.global_addr(gid)?;
        let loaded = b.load(gp, cur, MemFlags::default())?;
        b.store(gp, loaded, MemFlags::default())?;
        let ret_v = b.const_val(stratum_mir::ConstValue::int(IntBits::I32, 42))?;
        b.ret(Some(ret_v))?;

        verify_module(&m)?;
        let dumped = m.dump();
        let reparsed = parse_module(&dumped)?;
        verify_module(&reparsed)?;
        ensure(
            reparsed.dump() == dumped,
            "R-4 4,000-deep struct + SourceTypeHint must dump/parse round-trip losslessly",
        )?;
        ensure(
            interpret(&reparsed, "main", &[])?.value.as_signed_int() == Some(42),
            "R-4 4,000-deep struct load/store must interpret iteratively without stack overflow",
        )?;

        // Also test 20,000-type module executing `@main` in O(T) without quadratic acyclicity blowup.
        let mut m20k = MirModule::with_data_layout(DataLayout::lp64());
        let i32_20k = m20k.ty_int(IntBits::I32)?;
        let mut cur20k = i32_20k;
        for i in 0..20_000_u32 {
            let name = m20k.intern(&format!("T{i}"))?;
            let fname = m20k.intern("f")?;
            cur20k = m20k.intern_type(MirType::Struct {
                name: Some(name),
                fields: vec![stratum_mir::StructField {
                    name: Some(fname),
                    ty: cur20k,
                    bit_width: None,
                }],
                packed: false,
            })?;
        }
        let sig20k = m20k.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_20k,
            variadic: false,
        })?;
        let main_sym_20k = m20k.intern("main")?;
        let fid20k = m20k.add_func(MirFunction::new(
            main_sym_20k,
            sig20k,
            Linkage::External,
            default_span(),
        ))?;
        let mut b2 = FuncBuilder::new(&mut m20k, fid20k)?;
        let v7 = b2.const_val(stratum_mir::ConstValue::int(IntBits::I32, 7))?;
        b2.ret(Some(v7))?;
        let _ = cur20k;
        verify_module(&m20k)?;
        ensure(
            interpret(&m20k, "main", &[])?.value.as_signed_int() == Some(7),
            "R-4 20,000-deep type module must validate and execute in O(T) without stack overflow",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Batch 3 Round 1 MIR opt/interp/raise regressions for R-1 through R-9 and R-11"
)]
fn review_batch3_round1_mir_opt_interp_regressions() -> TestResult {
    use core::hash::{Hash as _, Hasher as _};
    use stratum_mir::{ConstValue, HirMirBridge, MirBridge as _, MirInterpreter, SourceTypeHint};

    // R-1(1): External call argument cloning must respect max_memory_bytes across Call,
    // ReturnCall, and Invoke (passing a 40 MiB union 100x must trap immediately, not OOM).
    {
        let mut params = String::new();
        let mut args = String::new();
        for i in 0..100 {
            if i > 0 {
                params.push_str(", ");
                args.push_str(", ");
            }
            params.push_str("union { [i8; 41943040], i32 }");
            args.push_str("%u");
        }
        for (label, call_site) in [
            ("call", format!("%r = call @sink({args})\n  ret %r")),
            ("return_call", format!("return_call @sink({args})")),
            (
                "invoke",
                format!(
                    "invoke @sink({args}) -> bb1 unwind bb2\nbb1(%r: i32):\n  ret %r\nbb2(%e0: ptr, %e1: i32):\n  ret %e1"
                ),
            ),
        ] {
            let src = format!(
                "\
                layout little ptr=8/8 int=8 f128=16
                declare external @sink({params}) -> i32
                func external @main() -> i32 {{
                bb0:
                  %u = const zero union {{ [i8; 41943040], i32 }}
                  {call_site}
                }}
                "
            );
            let m = parse_module(&src)?;
            verify_module(&m)?;
            let err = interpret(&m, "main", &[]).err().ok_or_else(|| {
                format!("R-1({label}): 100x 40 MiB union extern call must trap on host budget")
            })?;
            ensure(
                err.to_string().contains("host memory budget exceeded"),
                format!("R-1({label}): expected host memory budget error, got: {err}"),
            )?;
        }
    }

    // R-1(2): InterpMemory::load_value must enforce upfront budget and cumulative remaining_bytes
    // across union/bitfield siblings so `[union { [i8; 1024] }; 65536]` traps cleanly without OOM.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m.ty_int(IntBits::I8)?;
        let arr1k = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 1024,
        })?;
        let u1k = m.intern_type(MirType::Union {
            name: None,
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: arr1k,
                bit_width: None,
            }],
        })?;
        let big_arr = m.intern_type(MirType::Array { elem: u1k, len: 64 })?;
        // Backing store is 64 KiB (in-bounds), fitting within `live_bytes <= 64 KiB`.
        // Materializing `[union { [i8; 1024] }; 64]` requires `64 * (1024 + size_of::<InterpValue>())`
        // > 64 KiB of value bytes, so `load_value` must trap with `host memory budget exceeded`.
        let mut mem = InterpMemory::with_limits(DataLayout::lp64(), true, 64 * 1024, 1_048_576);
        let aid = mem.alloc(64 * 1024, 8, true, true)?;
        let ptr = stratum_mir::PointerVal::from_alloc(aid, 0);
        let err = mem
            .load_value(&m, ptr, big_arr)
            .err()
            .ok_or("R-1(2): load_value of union array must exceed remaining host budget")?;
        ensure(
            err.to_string().contains("host memory budget exceeded"),
            format!("R-1(2): expected host memory budget error, got: {err}"),
        )?;
    }

    // R-1(3): VecInsert, eval_select (vector), and eval_interp_cmp (vector) enforce upfront
    // materialized value budget when remaining_value_bytes() is exhausted.
    {
        let elem_sz = size_of::<InterpValue>();
        let exact_big = 64 * 1024 * 1024 - 4 * elem_sz;
        let vec_select_src = format!(
            "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {{
            bb0:
              %z = const i32 0
              %v = vec_splat %z, 4
              %big = const zero union {{ [i8; {exact_big}], i32 }}
              %c = cmp.eq vec<4 x i32> %v, %v
              %r = vec_extract %v, %z
              ret %r
            }}
            "
        );
        let mc = parse_module(&vec_select_src)?;
        verify_module(&mc)?;
        ensure(
            interpret(&mc, "main", &[]).is_err(),
            "R-1(3): vector cmp when remaining_value_bytes == 0 must trap",
        )?;

        let vec_sel_only = format!(
            "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {{
            bb0:
              %z = const i32 0
              %b = const i1 1
              %v = vec_splat %z, 4
              %cv = vec_splat %b, 4
              %big = const zero union {{ [i8; {}], i32 }}
              %s = select vec<4 x i32> %cv, %v, %v
              %r = vec_extract %s, %z
              ret %r
            }}
            ",
            64 * 1024 * 1024 - 8 * elem_sz
        );
        let ms = parse_module(&vec_sel_only)?;
        verify_module(&ms)?;
        ensure(
            interpret(&ms, "main", &[]).is_err(),
            "R-1(3): vector select when remaining_value_bytes == 0 must trap",
        )?;

        let vec_ins_src = format!(
            "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {{
            bb0:
              %z = const i32 0
              %v = vec_splat %z, 4
              %big = const zero union {{ [i8; {exact_big}], i32 }}
              %v2 = vec_insert %v, %z, %z
              %r = vec_extract %v2, %z
              ret %r
            }}
            "
        );
        let mi = parse_module(&vec_ins_src)?;
        verify_module(&mi)?;
        ensure(
            interpret(&mi, "main", &[]).is_err(),
            "R-1(3): vec_insert when remaining_value_bytes == 0 must trap",
        )?;
    }

    // R-2: 30,000-deep ConstValue survives parse, verify, optimize(O1), Clone, PartialEq, Hash,
    // Debug, and Drop without stack overflow; 50,000-deep SourceTypeHint survives Clone,
    // PartialEq, Debug, and Drop without stack overflow.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m.ty_int(IntBits::I32)?;
        let mut cur_ty = i32_ty;
        let mut cur_cv = ConstValue::int(IntBits::I32, 7);
        for _ in 0..30_000 {
            cur_ty = m.intern_type(MirType::Array {
                elem: cur_ty,
                len: 1,
            })?;
            cur_cv = ConstValue::Aggregate {
                ty: cur_ty,
                elements: vec![cur_cv],
            };
        }
        let cloned = cur_cv.clone();
        ensure(
            cur_cv == cloned,
            "R-2 30,000-deep ConstValue Clone/Eq must match",
        )?;
        let mut h1 = std::collections::hash_map::DefaultHasher::new();
        let mut h2 = std::collections::hash_map::DefaultHasher::new();
        cur_cv.hash(&mut h1);
        cloned.hash(&mut h2);
        ensure(
            h1.finish() == h2.finish(),
            "R-2 30,000-deep ConstValue Hash must match",
        )?;
        let dbg_str = format!("{cur_cv:?}");
        ensure(
            dbg_str.contains("Aggregate"),
            "R-2 30,000-deep ConstValue Debug must succeed",
        )?;

        // Verify and optimize the 30,000-deep ConstValue module directly (avoiding O(N^2)
        // nested textual type expansion in `dump()`), plus a 1,000-deep dump/parse round-trip.
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let main_sym = m.intern("main")?;
        let fid = m.add_func(MirFunction::new(
            main_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut fb = FuncBuilder::new(&mut m, fid)?;
        let _ = fb.const_val(cur_cv)?;
        let seven = fb.const_val(ConstValue::int(IntBits::I32, 7))?;
        fb.ret(Some(seven))?;
        verify_module(&m)?;
        let _ = optimize(&mut m, OptLevel::O1)?;
        verify_module(&m)?;

        let mut m_rt = MirModule::with_data_layout(DataLayout::lp64());
        let i32_rt = m_rt.ty_int(IntBits::I32)?;
        let mut cur_rt_ty = i32_rt;
        let mut cur_rt_cv = ConstValue::int(IntBits::I32, 7);
        for _ in 0..500 {
            cur_rt_ty = m_rt.intern_type(MirType::Array {
                elem: cur_rt_ty,
                len: 1,
            })?;
            cur_rt_cv = ConstValue::Aggregate {
                ty: cur_rt_ty,
                elements: vec![cur_rt_cv],
            };
        }
        let sig_rt = m_rt.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_rt,
            variadic: false,
        })?;
        let main_rt = m_rt.intern("main")?;
        let fid_rt = m_rt.add_func(MirFunction::new(
            main_rt,
            sig_rt,
            Linkage::External,
            default_span(),
        ))?;
        let mut fb_rt = FuncBuilder::new(&mut m_rt, fid_rt)?;
        let _ = fb_rt.const_val(cur_rt_cv)?;
        let seven_rt = fb_rt.const_val(ConstValue::int(IntBits::I32, 7))?;
        fb_rt.ret(Some(seven_rt))?;
        let text = m_rt.dump();
        let mut parsed = parse_module(&text)?;
        verify_module(&parsed)?;
        let _ = optimize(&mut parsed, OptLevel::O1)?;
        verify_module(&parsed)?;

        // 50,000-deep SourceTypeHint Clone, PartialEq, Debug, Drop.
        let mut hint = SourceTypeHint::Void;
        for _ in 0..50_000 {
            hint = SourceTypeHint::Pointer(Box::new(hint));
        }
        let hint_clone = hint.clone();
        ensure(
            hint == hint_clone,
            "R-2 50,000-deep SourceTypeHint Clone/Eq must match",
        )?;
        let hint_dbg = format!("{hint:?}");
        ensure(
            hint_dbg.contains("Pointer"),
            "R-2 50,000-deep SourceTypeHint Debug must succeed",
        )?;
    }

    // R-3: Unverified MIR executing binop/unop/cmp/cast/intrinsic on a 30,000-deep nested
    // aggregate must return Err(Error::Interp) cleanly without stack overflow.
    {
        let depth = 30_000;
        let mut ty_text = String::with_capacity(depth * 7 + 4);
        for _ in 0..depth {
            ty_text.push('[');
        }
        ty_text.push_str("i32");
        for _ in 0..depth {
            ty_text.push_str("; 1]");
        }
        for (label, op_line) in [
            ("add", format!("%r = add {ty_text} %a, %a")),
            ("neg", format!("%r = neg {ty_text} %a")),
            ("cmp", format!("%r = cmp.eq {ty_text} %a, %a")),
            ("clz", "%r = intrinsic @mir.clz(%a) -> i32".to_string()),
        ] {
            let src = format!(
                "\
                func external @main() -> i32 {{
                bb0:
                  %a = const zero {ty_text}
                  {op_line}
                  %z = const i32 0
                  ret %z
                }}
                "
            );
            let m = parse_module(&src)?;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                format!(
                    "R-3({label}): 30,000-deep aggregate must return Err(Interp) without stack overflow"
                ),
            )?;
        }
    }

    // R-4: Sibling external call `main -> setup -> host_alloc` (and sequential host calls)
    // persisting memory must not cause O1/O2 inline, SROA, or slot pruning to break trap equivalence.
    {
        struct PersistAllocHandler {
            alloc_bytes: usize,
        }
        impl ExternCallHandler for PersistAllocHandler {
            fn call(
                &mut self,
                _module: &MirModule,
                name: &str,
                _args: &[InterpValue],
                mem: &mut InterpMemory,
            ) -> stratum_mir::Result<InterpValue> {
                if name == "host_alloc" {
                    let _ = mem.alloc(self.alloc_bytes, 1, true, false)?;
                    return Ok(InterpValue::i32(0));
                }
                Err(Error::Interp(format!("unexpected extern `{name}`")))
            }
        }

        // (a) LP64 inline: `setup` leaves 14 bytes of DEFAULT_MAX_MEMORY_BYTES; `leaf` has a
        //     16-byte slot in an untaken branch. O0 succeeds, so O2 must also succeed!
        let r4_inline = "\
            layout little ptr=8/8 int=8 f128=16
            declare external @host_alloc() -> i32
            func internal @setup() -> i32 {
            bb0:
              %r = call @host_alloc()
              ret %r
            }
            func internal @leaf() -> [i8; 16] {
              slot %s: [i8; 16]
            bb0:
              %p = stack_addr %s
              %v = load [i8; 16], %p
              ret %v
            }
            func internal @fid(%flag: i32) -> i32 {
            bb0(%flag: i32):
              %z = const i32 0
              %c = cmp.ne i32 %flag, %z
              br %c, bb1, bb2
            bb1:
              %u = call @leaf()
              jump bb2
            bb2:
              ret %z
            }
            func external @main(%flag: i32) -> i32 {
            bb0(%flag: i32):
              %s = call @setup()
              %r = call @fid(%flag)
              ret %r
            }
        ";
        let alloc_bytes = 64 * 1024 * 1024 - 14;
        let m0 = parse_module(r4_inline)?;
        verify_module(&m0)?;
        let h0 = PersistAllocHandler { alloc_bytes };
        let r0 = interpret_with_handler(
            &m0,
            "main",
            &[InterpValue::i32(0)],
            InterpConfig {
                layout: m0.data_layout().unwrap_or_default(),
                ..InterpConfig::default()
            },
            h0,
        )?;
        let mut m2 = parse_module(r4_inline)?;
        let _ = optimize(&mut m2, OptLevel::O2)?;
        verify_module(&m2)?;
        let h2 = PersistAllocHandler { alloc_bytes };
        let r2 = interpret_with_handler(
            &m2,
            "main",
            &[InterpValue::i32(0)],
            InterpConfig {
                layout: m2.data_layout().unwrap_or_default(),
                ..InterpConfig::default()
            },
            h2,
        )?;
        ensure(
            r0.value == r2.value && r2.value.as_signed_int() == Some(0),
            "R-4(a): O2 inline must not hoist slot when ancestor sibling calls extern host_alloc",
        )?;

        // (b) AVR16 SROA: `setup` consumes virtual address space near 0x6fff; splitting a 4-byte
        //     4-field struct slot into 4 slots would exhaust 16-bit VA space at O1/O2.
        let r4_sroa = "\
            layout little ptr=2/1 int=2 f128=16
            declare external @host_alloc() -> i32
            func internal @setup() -> i32 {
            bb0:
              %r = call @host_alloc()
              ret %r
            }
            func internal @fid() -> i8 {
              slot %s: struct { i8, i8, i8, i8 }
            bb0:
              %p = stack_addr %s
              %z = const zero struct { i8, i8, i8, i8 }
              store struct { i8, i8, i8, i8 } %z, %p
              %f = field_addr %p, struct { i8, i8, i8, i8 }, 0
              %v = load i8, %f
              ret %v
            }
            func external @main() -> i8 {
            bb0:
              %s = call @setup()
              %r = call @fid()
              ret %r
            }
        ";
        // AVR16 data space is 0x0100..=0x6fff (28,416 bytes); 1-byte gap after alloc leaves room
        // for one 4-byte struct slot but NOT four separate slots with gaps.
        let avr_alloc = 0x6fff - 0x0100 - 10;
        let ms0 = parse_module(r4_sroa)?;
        verify_module(&ms0)?;
        let hs0 = PersistAllocHandler {
            alloc_bytes: avr_alloc,
        };
        let rs0 = interpret_with_handler(
            &ms0,
            "main",
            &[],
            InterpConfig {
                layout: ms0.data_layout().unwrap_or_default(),
                ..InterpConfig::default()
            },
            hs0,
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut mopt = parse_module(r4_sroa)?;
            let _ = optimize(&mut mopt, lvl)?;
            verify_module(&mopt)?;
            let hopt = PersistAllocHandler {
                alloc_bytes: avr_alloc,
            };
            let ropt = interpret_with_handler(
                &mopt,
                "main",
                &[],
                InterpConfig {
                    layout: mopt.data_layout().unwrap_or_default(),
                    ..InterpConfig::default()
                },
                hopt,
            )?;
            ensure(
                ropt.value == rs0.value,
                format!(
                    "R-4(b): AVR16 SROA at {lvl:?} must not exhaust VA space after sibling extern call"
                ),
            )?;
        }

        // (c) Sequential host `MirInterpreter::call("setup")` followed by `call("fid")` on
        //     independent external roots: dead slot pruning must preserve O0 trap.
        let r4_seq = "\
            layout little ptr=8/8 int=8 f128=16
            declare external @host_alloc() -> i32
            func external @setup() -> i32 {
            bb0:
              %r = call @host_alloc()
              ret %r
            }
            func external @fid() -> i32 {
              slot %dead: [i8; 32]
            bb0:
              %z = const i32 0
              ret %z
            }
        ";
        let mseq0 = parse_module(r4_seq)?;
        verify_module(&mseq0)?;
        let setup0 = mseq0.find_func("setup").ok_or("setup0")?;
        let fid0 = mseq0.find_func("fid").ok_or("fid0")?;
        let mut interp0 = MirInterpreter::with_handler(
            &mseq0,
            InterpConfig {
                layout: mseq0.data_layout().unwrap_or_default(),
                ..InterpConfig::default()
            },
            PersistAllocHandler { alloc_bytes },
        )?;
        let _ = interp0.call(setup0, &[])?;
        ensure(
            interp0.call(fid0, &[]).is_err(),
            "R-4(c): O0 baseline must trap on 32-byte dead slot after host_alloc",
        )?;
        let mut mseq2 = parse_module(r4_seq)?;
        let _ = optimize(&mut mseq2, OptLevel::O2)?;
        verify_module(&mseq2)?;
        let setup2 = mseq2.find_func("setup").ok_or("setup2")?;
        let fid2 = mseq2.find_func("fid").ok_or("fid2")?;
        let mut interp2 = MirInterpreter::with_handler(
            &mseq2,
            InterpConfig {
                layout: mseq2.data_layout().unwrap_or_default(),
                ..InterpConfig::default()
            },
            PersistAllocHandler { alloc_bytes },
        )?;
        let _ = interp2.call(setup2, &[])?;
        ensure(
            interp2.call(fid2, &[]).is_err(),
            "R-4(c): O2 must not prune dead slot when another function in module calls extern",
        )?;
    }

    // R-5: `run_gvn` must not deduplicate non-scalar instructions that can trap on host budget.
    {
        let r5_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %s1: union { [i8; 40000000], i32 }
              slot %s2: union { [i8; 40000000], i32 }
            bb0:
              %u1 = const zero union { [i8; 40000000], i32 }
              %u2 = const zero union { [i8; 40000000], i32 }
              %p1 = stack_addr %s1
              %p2 = stack_addr %s2
              store union { [i8; 40000000], i32 } %u1, %p1
              store union { [i8; 40000000], i32 } %u2, %p2
              %z = const i32 0
              ret %z
            }
        ";
        let r5_live = "\
            layout little ptr=8/8 int=8 f128=16
            func external @sink(%a: union { [i8; 40000000], i32 }, %b: union { [i8; 40000000], i32 }) -> i32 {
            bb0(%a: union { [i8; 40000000], i32 }, %b: union { [i8; 40000000], i32 }):
              %z = const i32 0
              ret %z
            }
            func external @main() -> i32 {
            bb0:
              %u1 = const zero union { [i8; 40000000], i32 }
              %u2 = const zero union { [i8; 40000000], i32 }
              %r = call @sink(%u1, %u2)
              ret %r
            }
        ";
        for (label, src) in [("slots", r5_src), ("live_vals", r5_live)] {
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                ensure(
                    interpret(&m, "main", &[]).is_err(),
                    format!("R-5({label}): duplicate 40 MB union must trap at {lvl:?}"),
                )?;
            }
        }
    }

    // R-6: `run_dse` must not forward non-scalar loads/stores to eliminate host memory budget traps.
    {
        let r6_load_dup = "\
            layout little ptr=8/8 int=8 f128=16
            global external @g: union { [i8; 40000000], i32 } = zero union { [i8; 40000000], i32 }
            func internal @use2(%a: union { [i8; 40000000], i32 }, %b: union { [i8; 40000000], i32 }) -> i32 {
            bb0(%a: union { [i8; 40000000], i32 }, %b: union { [i8; 40000000], i32 }):
              %z = const i32 0
              ret %z
            }
            func external @main() -> i32 {
            bb0:
              %p = global_addr @g
              %a = load union { [i8; 40000000], i32 }, %p
              %b = load union { [i8; 40000000], i32 }, %p
              %r = call @use2(%a, %b)
              ret %r
            }
        ";
        let r6_store_fwd = "\
            layout little ptr=8/8 int=8 f128=16
            global external @g: union { [i8; 40000000], i32 } = zero union { [i8; 40000000], i32 }
            func internal @use2(%a: union { [i8; 40000000], i32 }, %b: union { [i8; 40000000], i32 }) -> i32 {
            bb0(%a: union { [i8; 40000000], i32 }, %b: union { [i8; 40000000], i32 }):
              %z = const i32 0
              ret %z
            }
            func external @main() -> i32 {
            bb0:
              %p = global_addr @g
              %a = const zero union { [i8; 40000000], i32 }
              store union { [i8; 40000000], i32 } %a, %p
              %b = load union { [i8; 40000000], i32 }, %p
              %r = call @use2(%a, %b)
              ret %r
            }
        ";
        for (label, src) in [("dup_load", r6_load_dup), ("store_to_load", r6_store_fwd)] {
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                ensure(
                    interpret(&m, "main", &[]).is_err(),
                    format!("R-6({label}): 2x 40 MB union load must trap at {lvl:?}"),
                )?;
            }
        }
    }

    // R-7: Integer-to-pointer type punning via union/memcpy recovers exposed data & function
    // provenance, while partial overwrite of pointer bytes still invalidates provenance.
    {
        let r7_ok = "\
            layout little ptr=8/8 int=8 f128=16
            func external @helper() -> i32 {
            bb0:
              %c = const i32 30
              ret %c
            }
            func external @main() -> i32 {
              slot %x: i32
              slot %u: union { i64, ptr }
              slot %fu: union { i64, ptr }
            bb0:
              %px = stack_addr %x
              %c12 = const i32 12
              store i32 %c12, %px
              %addr = ptrtoint %px to i64
              %pu = stack_addr %u
              store i64 %addr, %pu
              %p_pun = load ptr, %pu
              %vx = load i32, %p_pun

              %fn_p = func_addr @helper
              %fn_addr = ptrtoint %fn_p to i64
              %pfu = stack_addr %fu
              store i64 %fn_addr, %pfu
              %fn_pun = load ptr, %pfu
              %vf = call_indirect %fn_pun : fn() -> i32 ()

              %sum = add i32 %vx, %vf
              ret %sum
            }
        ";
        let m7 = parse_module(r7_ok)?;
        verify_module(&m7)?;
        ensure(
            interpret(&m7, "main", &[])?.value.as_signed_int() == Some(42),
            "R-7 int-to-ptr union punning must recover exposed data and function provenance",
        )?;

        // Partial overwrite of a pointer's bytes (mixing Some(Alloc) and None provenance) must still trap.
        let r7_partial = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %x: i32
              slot %slot_p: ptr
            bb0:
              %px = stack_addr %x
              %c1 = const i32 1
              store i32 %c1, %px
              %addr = ptrtoint %px to i64
              %low = trunc %addr to i8
              %sp = stack_addr %slot_p
              store ptr %px, %sp
              store i8 %low, %sp
              %bad_p = load ptr, %sp
              %v = load i32, %bad_p
              ret %v
            }
        ";
        let m7p = parse_module(r7_partial)?;
        verify_module(&m7p)?;
        ensure(
            interpret(&m7p, "main", &[]).is_err(),
            "R-7 partial overwrite of pointer bytes must still invalidate provenance",
        )?;
    }

    // R-8: Overflowing InstKind::SizeOf traps at O0, O1, and O2 (never folds to u64::MAX or gets DCE'd).
    {
        let r8_used = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i128 {
            bb0:
              %s = sizeof [[i8; 4294967296]; 4294967296] as i128
              ret %s
            }
        ";
        let r8_dead = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %s = sizeof [[i8; 4294967296]; 4294967296] as i64
              %z = const i32 0
              ret %z
            }
        ";
        for (label, src) in [("used", r8_used), ("dead", r8_dead)] {
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                ensure(
                    interpret(&m, "main", &[]).is_err(),
                    format!("R-8({label}): overflowing SizeOf must trap at {lvl:?}"),
                )?;
            }
        }
    }

    // R-9: `interp_value_mem_bytes` must charge host `size_of::<InterpValue>()` per element
    // so materializing `[i64; 1000000]` traps on 64 MiB default budget (80 MB > 64 MiB).
    {
        let r9_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %a = const zero [i64; 1000000]
              %z = const i32 0
              ret %z
            }
        ";
        let m9 = parse_module(r9_src)?;
        verify_module(&m9)?;
        let err = interpret(&m9, "main", &[])
            .err()
            .ok_or("R-9: 1,000,000-element aggregate must exceed 64 MiB host budget")?;
        ensure(
            err.to_string().contains("host memory budget exceeded"),
            format!("R-9: expected host memory budget error, got: {err}"),
        )?;
    }

    // R-11: Raising fptoui / fptosi from f128 to i1 emits standard float literals ("1.0"/"-1.0")
    // compatible with unannotated binary f128, so MIR -> HIR -> resolve -> MIR round-trips cleanly.
    {
        let r11_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @test_f128_i1(%x: f128) -> i32 {
            bb0(%x: f128):
              %u = fptoui %x to i1
              %s = fptosi %x to i1
              %ui = zext %u to i32
              %si = zext %s to i32
              %r = add i32 %ui, %si
              ret %r
            }
        ";
        let m11 = parse_module(r11_src)?;
        verify_module(&m11)?;
        let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
        let raised = bridge.raise_to_hir(&m11)?;
        let resolved = stratum_hir::resolve(&raised)?;
        ensure(
            !resolved.has_errors(),
            format!(
                "R-11 raised f128->i1 HIR failed sema: {:?}",
                resolved.diagnostics()
            ),
        )?;
        let relowered = bridge.lower_from_hir(&raised)?;
        verify_module(&relowered)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-1 mem2reg/dse pointer roundtrip provenance and R-2 exposing-load DSE invalidation"
)]
fn review_batch3_round2_opt_provenance_regressions() -> TestResult {
    // R-1a: `mem2reg` and `dse` must not promote/forward a non-null provenance-free pointer
    // stored into a stack slot and reloaded after its target has been exposed (`O0`/`O1`/`O2`).
    {
        let r1_elem_null = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %target: i32
              slot %ps: ptr
            bb0:
              %pt = stack_addr %target
              %v42 = const i32 42
              store i32 %v42, %pt
              %addr = ptrtoint %pt to i64
              %nullp = const null
              %raw = elem_addr %nullp, i8, %addr
              %pss = stack_addr %ps
              store ptr %raw, %pss
              %reloaded = load ptr, %pss
              %out = load i32, %reloaded
              ret %out
            }
        ";
        let r1_inttoptr_select = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
              slot %target: i32
              slot %ps: ptr
            bb0:
              %pt = stack_addr %target
              %v42 = const i32 42
              store i32 %v42, %pt
              %guess = const i64 4096
              %raw = inttoptr %guess to ptr
              %addr = ptrtoint %pt to i64
              %nullp = const null
              %raw2 = elem_addr %nullp, i8, %addr
              %eq = cmp.eq ptr %raw, %raw2
              %picked = select ptr %eq, %raw, %raw2
              %pss = stack_addr %ps
              store ptr %picked, %pss
              %reloaded = load ptr, %pss
              %out = load i32, %reloaded
              ret %out
            }
        ";
        let r1_dse_global = "\
            layout little ptr=8/8 int=8 f128=16
            global internal @holder: ptr = null
            func external @main() -> i32 {
              slot %target: i32
            bb0:
              %pt = stack_addr %target
              %v42 = const i32 42
              store i32 %v42, %pt
              %addr = ptrtoint %pt to i64
              %nullp = const null
              %raw = elem_addr %nullp, i8, %addr
              %h = global_addr @holder
              store ptr %raw, %h
              %reloaded = load ptr, %h
              %out = load i32, %reloaded
              ret %out
            }
        ";
        for (label, src) in [
            ("mem2reg_elem_null", r1_elem_null),
            ("mem2reg_inttoptr_select", r1_inttoptr_select),
            ("dse_global_raw_ptr", r1_dse_global),
        ] {
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(src)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                let res = interpret(&m, "main", &[])?;
                ensure(
                    res.value.as_signed_int() == Some(42),
                    format!("R-1({label}) at {lvl:?}: expected 42, got {:?}", res.value),
                )?;
            }
        }
    }

    // R-1b: Narrow-pointer `GlobalAddr` with out-of-signed-range offset loses provenance on
    // memory roundtrip; `mem2reg` and `dse` must not preserve provenance that `O0` drops.
    {
        let r1_narrow = "\
            layout little ptr=2/1 int=1 f128=1
            global internal @g: i32 = i32 7
            func external @main() -> i32 {
              slot %ps: ptr
            bb0:
              %bad = const global_addr @g + 40000
              %pss = stack_addr %ps
              store ptr %bad, %pss
              %reloaded = load ptr, %pss
              %neg = const i64 -40000
              %back = elem_addr %reloaded, i8, %neg
              %v = load i32, %back
              ret %v
            }
        ";
        let m0 = parse_module(r1_narrow)?;
        let res0 = interpret(&m0, "main", &[]).is_ok();
        ensure(
            !res0,
            "R-1(narrow): O0 baseline must lose provenance and trap",
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r1_narrow)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res_opt = interpret(&m, "main", &[]).is_ok();
            ensure(
                res_opt == res0,
                format!("R-1(narrow) at {lvl:?}: O0 ok={res0} but {lvl:?} ok={res_opt}"),
            )?;
        }
    }

    // R-2: `run_dse` must invalidate cached `MirType::Ptr` loads across non-volatile exposing
    // loads (e.g. `load i64` reading bytes carrying `ByteProv::Alloc`).
    {
        // Measure the exact deterministic address delta between `%other` and `%target` without
        // exposing `%target` inside the test function itself.
        let probe_src = "\
            layout little ptr=8/8 int=8 f128=16
            global internal @holder: ptr = null
            func external @main() -> i64 {
              slot %target: i32
              slot %pun: ptr
              slot %other: i32
            bb0:
              %pt = stack_addr %target
              %po = stack_addr %other
              %it = ptrtoint %pt to i64
              %io = ptrtoint %po to i64
              %delta = sub i64 %io, %it
              ret %delta
            }
        ";
        let probe_m = parse_module(probe_src)?;
        let delta = interpret(&probe_m, "main", &[])?
            .value
            .as_signed_int()
            .ok_or("R-2 probe expected i64")?;

        let r2_src = format!(
            "\
            layout little ptr=8/8 int=8 f128=16
            global internal @holder: ptr = null
            func external @main() -> i32 {{
              slot %target: i32
              slot %pun: ptr
              slot %other: i32
            bb0:
              %pt = stack_addr %target
              %v42 = const i32 42
              store i32 %v42, %pt
              %punp = stack_addr %pun
              store ptr %pt, %punp
              %po = stack_addr %other
              %io = ptrtoint %po to i64
              %d = const i64 {delta}
              %taddr = sub i64 %io, %d
              %nullp = const null
              %raw = elem_addr %nullp, i8, %taddr
              %h = global_addr @holder
              store ptr %raw, %h
              %barrier = ptrtoint %po to i64
              %p1 = load ptr, %h
              %punned = load i64, %punp
              %p2 = load ptr, %h
              %r = load i32, %p2
              %z = trunc %barrier to i32
              %z2 = trunc %punned to i32
              %zero1 = sub i32 %z, %z
              %zero2 = sub i32 %z2, %z2
              %tmp = add i32 %r, %zero1
              %out = add i32 %tmp, %zero2
              ret %out
            }}
        "
        );
        let m0 = parse_module(&r2_src)?;
        let r0 = interpret(&m0, "main", &[])?;
        ensure(
            r0.value.as_signed_int() == Some(42),
            format!("R-2 O0 baseline expected 42, got {:?}", r0.value),
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&r2_src)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res = interpret(&m, "main", &[])?;
            ensure(
                res.value.as_signed_int() == Some(42),
                format!("R-2 at {lvl:?}: expected 42, got {:?}", res.value),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "consolidated batch 3 round 3 MIR opt and interpreter regression suite"
)]
fn review_batch3_round3_opt_interp_regressions() -> TestResult {
    // R-1: `compute_ptr_roundtrip_safe` must account for `Terminator::Invoke` implicit prefix
    // block parameters (callee return value on `normal`, `(exception, selector)` on `unwind`),
    // preventing `mem2reg` and `dse` from forwarding/eliminating pointer-provenance roundtrips
    // across `invoke`.
    {
        // (1a) `invoke` returning a provenance-free raw pointer (`inttoptr` created BEFORE `@target`
        // is exposed) into `bb_norm(%ret: ptr, %dummy: ptr)` with explicit arg `null`. Previously
        // `idx = 0` (`%ret`) was checked against explicit `args[0]` (`null`) and misclassified as
        // roundtrip-safe, letting `mem2reg` promote `%slot` and breaking the exposed-provenance
        // recovery on reload.
        let r1_mem2reg_src = "\
            layout little ptr=8/8 int=8 f128=16
            global @target: i32 = i32 42
            global @anchor: i32 = i32 0
            func internal @make_raw() -> ptr {
            bb0:
              %a = global_addr @anchor
              %ia = ptrtoint %a to i64
              %d = const i64 32
              %taddr = sub i64 %ia, %d
              %raw = inttoptr %taddr to ptr
              ret %raw
            }
            func external @main() -> i32 {
              slot %s: ptr
            bb0:
              %nullp = const null
              invoke @make_raw() -> bb_norm(%nullp) unwind bb_unw(%nullp)
            bb_norm(%ret: ptr, %dummy: ptr):
              %pt = global_addr @target
              %exp = ptrtoint %pt to i64
              %sp = stack_addr %s
              store ptr %ret, %sp
              %reloaded = load ptr, %sp
              %v = load i32, %reloaded
              %z = trunc %exp to i32
              %zero = sub i32 %z, %z
              %out = add i32 %v, %zero
              ret %out
            bb_unw(%exc: ptr, %sel: i32, %u_dummy: ptr):
              %err = const i32 -1
              ret %err
            }
        ";
        let m0 = parse_module(r1_mem2reg_src)?;
        verify_module(&m0)?;
        let r0 = interpret(&m0, "main", &[])?;
        ensure(
            r0.value.as_signed_int() == Some(42),
            format!("R-1(1a) O0 baseline expected 42, got {:?}", r0.value),
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r1_mem2reg_src)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            if lvl == OptLevel::O1 {
                ensure(
                    m.dump().contains("load ptr"),
                    "R-1(1a) O1 mem2reg must not promote invoke return pointer roundtrip slot",
                )?;
            }
            let r = interpret(&m, "main", &[])?;
            ensure(
                r.value.as_signed_int() == Some(42),
                format!("R-1(1a) {lvl:?} expected 42, got {:?}", r.value),
            )?;
        }

        // (1b) Same `invoke` returning provenance-free raw pointer, stored into a global holder
        // (`@holder`) and immediately reloaded so `dse` (not `mem2reg`) inspects
        // `compute_ptr_roundtrip_safe` for store-to-load forwarding.
        let r1_dse_src = "\
            layout little ptr=8/8 int=8 f128=16
            global @target: i32 = i32 77
            global @anchor: i32 = i32 0
            global @holder: ptr = null
            func internal @make_raw() -> ptr {
            bb0:
              %a = global_addr @anchor
              %ia = ptrtoint %a to i64
              %d = const i64 32
              %taddr = sub i64 %ia, %d
              %raw = inttoptr %taddr to ptr
              ret %raw
            }
            func external @main() -> i32 {
            bb0:
              %nullp = const null
              invoke @make_raw() -> bb_norm(%nullp) unwind bb_unw(%nullp)
            bb_norm(%ret: ptr, %dummy: ptr):
              %pt = global_addr @target
              %exp = ptrtoint %pt to i64
              %hp = global_addr @holder
              store ptr %ret, %hp
              %reloaded = load ptr, %hp
              %v = load i32, %reloaded
              %z = trunc %exp to i32
              %zero = sub i32 %z, %z
              %out = add i32 %v, %zero
              ret %out
            bb_unw(%exc: ptr, %sel: i32, %u_dummy: ptr):
              %err = const i32 -1
              ret %err
            }
        ";
        let md0 = parse_module(r1_dse_src)?;
        verify_module(&md0)?;
        let rd0 = interpret(&md0, "main", &[])?;
        ensure(
            rd0.value.as_signed_int() == Some(77),
            format!("R-1(1b) O0 baseline expected 77, got {:?}", rd0.value),
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r1_dse_src)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            if lvl == OptLevel::O1 {
                ensure(
                    m.dump().contains("load ptr"),
                    "R-1(1b) O1 dse must not forward invoke return pointer across store/load",
                )?;
            }
            let r = interpret(&m, "main", &[])?;
            ensure(
                r.value.as_signed_int() == Some(77),
                format!("R-1(1b) {lvl:?} expected 77, got {:?}", r.value),
            )?;
        }

        // (1d) `invoke` unwind edge: implicit `%exc: ptr` (`idx = 0`) carries a provenance-free
        // raw pointer thrown by `@throw_raw` while explicit `unwind` arg 0 is `null`. Must not be
        // misclassified as safe on the unwind landing pad.
        let r1_unwind_src = "\
            layout little ptr=8/8 int=8 f128=16
            global @target: i32 = i32 55
            global @anchor: i32 = i32 0
            func internal @throw_raw() -> void {
            bb0:
              %a = global_addr @anchor
              %ia = ptrtoint %a to i64
              %d = const i64 32
              %taddr = sub i64 %ia, %d
              %raw = inttoptr %taddr to ptr
              %sel = const i32 1
              throw %raw, %sel
            }
            func external @main() -> i32 {
              slot %s: ptr
            bb0:
              %nullp = const null
              invoke @throw_raw() -> bb_norm() unwind bb_unw(%nullp)
            bb_norm:
              %z0 = const i32 0
              ret %z0
            bb_unw(%exc: ptr, %sel: i32, %u_dummy: ptr):
              %pt = global_addr @target
              %exp = ptrtoint %pt to i64
              %sp = stack_addr %s
              store ptr %exc, %sp
              %reloaded = load ptr, %sp
              %v = load i32, %reloaded
              %z = trunc %exp to i32
              %zero = sub i32 %z, %z
              %out = add i32 %v, %zero
              ret %out
            }
        ";
        let mu0 = parse_module(r1_unwind_src)?;
        verify_module(&mu0)?;
        let ru0 = interpret(&mu0, "main", &[])?;
        ensure(
            ru0.value.as_signed_int() == Some(55),
            format!("R-1(1d) O0 baseline expected 55, got {:?}", ru0.value),
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r1_unwind_src)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let r = interpret(&m, "main", &[])?;
            ensure(
                r.value.as_signed_int() == Some(55),
                format!("R-1(1d) {lvl:?} expected 55, got {:?}", r.value),
            )?;
        }

        // (1c) Shifted explicit pointer parameter after an implicit return value: `bb_norm` has
        // `(%ret: i32, %p: ptr, %q: ptr)` where explicit `args[0]` is a provenance-free raw pointer
        // and `args[1]` is `null`. Previously `idx = 1` (`%p`) was checked against `args[1]`
        // (`null`) instead of `args[0]` (`%raw`) and falsely marked safe!
        let r1_shifted_src = "\
            layout little ptr=8/8 int=8 f128=16
            global @target: i32 = i32 99
            global @anchor: i32 = i32 0
            func internal @ret_i32() -> i32 {
            bb0:
              %c = const i32 0
              ret %c
            }
            func external @main() -> i32 {
              slot %s: ptr
            bb0:
              %a = global_addr @anchor
              %ia = ptrtoint %a to i64
              %d = const i64 32
              %taddr = sub i64 %ia, %d
              %raw = inttoptr %taddr to ptr
              %nullp = const null
              invoke @ret_i32() -> bb_norm(%raw, %nullp) unwind bb_unw(%raw)
            bb_norm(%ret: i32, %p: ptr, %q: ptr):
              %pt = global_addr @target
              %exp = ptrtoint %pt to i64
              %sp = stack_addr %s
              store ptr %p, %sp
              %reloaded = load ptr, %sp
              %v = load i32, %reloaded
              %z = trunc %exp to i32
              %zero = sub i32 %z, %z
              %out = add i32 %v, %zero
              ret %out
            bb_unw(%exc: ptr, %sel: i32, %u_p: ptr):
              %err = const i32 -1
              ret %err
            }
        ";
        let ms0 = parse_module(r1_shifted_src)?;
        verify_module(&ms0)?;
        let rs0 = interpret(&ms0, "main", &[])?;
        ensure(
            rs0.value.as_signed_int() == Some(99),
            format!("R-1(1c) O0 baseline expected 99, got {:?}", rs0.value),
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r1_shifted_src)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let r = interpret(&m, "main", &[])?;
            ensure(
                r.value.as_signed_int() == Some(99),
                format!("R-1(1c) {lvl:?} expected 99, got {:?}", r.value),
            )?;
        }
    }

    // R-8: Zero-sized allocations and freed allocation tombstones must be bounded by
    // `max_memory_bytes` via cumulative per-allocation metadata accounting.
    {
        let zero_alloca_loop = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %c0 = const i32 0
              jump bb_loop(%c0)
            bb_loop(%i: i32):
              %n = const i32 1000
              %cmp = cmp.slt i32 %i, %n
              br %cmp, bb_body, bb_exit
            bb_body:
              %z = const i32 0
              %p = alloca i8, %z
              %one = const i32 1
              %next = add i32 %i, %one
              jump bb_loop(%next)
            bb_exit:
              ret %i
            }
        ";
        let mz = parse_module(zero_alloca_loop)?;
        verify_module(&mz)?;
        let cfg = InterpConfig {
            max_memory_bytes: 4096,
            ..InterpConfig::default()
        };
        let err = interpret_with_handler(&mz, "main", &[], cfg, stratum_mir::NoopExternHandler)
            .err()
            .ok_or("R-8 zero-sized alloca loop must trap on max_memory_bytes")?;
        ensure(
            err.to_string().contains("host memory budget exceeded"),
            format!("R-8 expected host memory budget error for zero-sized alloca loop, got: {err}"),
        )?;

        let tombstone_loop = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %c0 = const i32 0
              jump bb_loop(%c0)
            bb_loop(%i: i32):
              %n = const i32 1000
              %cmp = cmp.slt i32 %i, %n
              br %cmp, bb_body, bb_exit
            bb_body:
              %mark = stack_save
              %one = const i32 1
              %p = alloca i8, %one
              stack_restore %mark
              %next = add i32 %i, %one
              jump bb_loop(%next)
            bb_exit:
              ret %i
            }
        ";
        let mt = parse_module(tombstone_loop)?;
        verify_module(&mt)?;
        let cfg_t = InterpConfig {
            max_memory_bytes: 4096,
            ..InterpConfig::default()
        };
        let err_t = interpret_with_handler(&mt, "main", &[], cfg_t, stratum_mir::NoopExternHandler)
            .err()
            .ok_or("R-8 freed tombstone loop must trap on max_memory_bytes")?;
        ensure(
            err_t.to_string().contains("host memory budget exceeded"),
            format!("R-8 expected host memory budget error for tombstone loop, got: {err_t}"),
        )?;
    }

    // R-9: `exec_insert_into_undef` and `exec_insert_value` must validate operand types and actual
    // value footprints before cloning on unverified modules.
    {
        use stratum_mir::{ConstValue, FuncBuilder, MirFunction};

        // (9a) Unverified `insert_value undef([i32; 2]), 0, %big_union` must trap on type mismatch
        // BEFORE cloning `%big_union` (even when remaining value budget is tiny).
        let mut m_undef = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m_undef.ty_int(IntBits::I8)?;
        let i32_ty = m_undef.ty_i32()?;
        let arr_i32_2 = m_undef.intern_type(MirType::Array {
            elem: i32_ty,
            len: 2,
        })?;
        let big_bytes_ty = m_undef.intern_type(MirType::Array {
            elem: i8_ty,
            len: 2048,
        })?;
        let big_union_ty = m_undef.intern_type(MirType::Union {
            name: None,
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: big_bytes_ty,
                bit_width: None,
            }],
        })?;
        let sig = m_undef.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fname = m_undef.intern("main")?;
        let fid = m_undef.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m_undef, fid)?;
        let big_u = b.const_val(ConstValue::Zero(big_union_ty))?;
        let undef_arr = b.const_val(ConstValue::Undef(arr_i32_2))?;
        let _bad = b.emit_val(
            InstKind::InsertValue {
                agg: undef_arr,
                val: big_u,
                index: 0,
            },
            arr_i32_2,
        )?;
        let zero = b.const_int(IntBits::I32, 0)?;
        b.ret(Some(zero))?;
        let cfg = InterpConfig {
            max_memory_bytes: 2500,
            ..InterpConfig::default()
        };
        let err =
            interpret_with_handler(&m_undef, "main", &[], cfg, stratum_mir::NoopExternHandler)
                .err()
                .ok_or("R-9(9a) mismatched insert_value into undef must trap")?;
        ensure(
            err.to_string().contains("does not match"),
            format!("R-9(9a) expected operand type mismatch, got: {err}"),
        )?;

        // (9b) Unverified `insert_value %agg_i32_2, 0, %small_union` into a materialized
        // `Aggregate` must also reject mismatched operand types.
        let mut m_agg = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m_agg.ty_int(IntBits::I8)?;
        let i32_ty = m_agg.ty_i32()?;
        let arr_i32_2 = m_agg.intern_type(MirType::Array {
            elem: i32_ty,
            len: 2,
        })?;
        let small_bytes_ty = m_agg.intern_type(MirType::Array {
            elem: i8_ty,
            len: 64,
        })?;
        let small_union_ty = m_agg.intern_type(MirType::Union {
            name: None,
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: small_bytes_ty,
                bit_width: None,
            }],
        })?;
        let sig = m_agg.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fname = m_agg.intern("main")?;
        let fid = m_agg.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m_agg, fid)?;
        let agg_zero = b.const_val(ConstValue::Zero(arr_i32_2))?;
        let small_u = b.const_val(ConstValue::Zero(small_union_ty))?;
        let _bad = b.emit_val(
            InstKind::InsertValue {
                agg: agg_zero,
                val: small_u,
                index: 0,
            },
            arr_i32_2,
        )?;
        let zero = b.const_int(IntBits::I32, 0)?;
        b.ret(Some(zero))?;
        let err = interpret(&m_agg, "main", &[])
            .err()
            .ok_or("R-9(9b) mismatched insert_value into Aggregate must trap")?;
        ensure(
            err.to_string().contains("does not match"),
            format!("R-9(9b) expected operand type mismatch, got: {err}"),
        )?;

        // (9c) Unverified `insert_value %raw_union, 0, %wrong_i64` into a `Raw` union whose
        // field 0 is `i32` must reject mismatched operand types.
        let mut m_raw = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m_raw.ty_i32()?;
        let i64_ty = m_raw.ty_int(IntBits::I64)?;
        let u_ty = m_raw.intern_type(MirType::Union {
            name: None,
            fields: vec![
                stratum_mir::StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                },
                stratum_mir::StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: None,
                },
            ],
        })?;
        let sig = m_raw.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fname = m_raw.intern("main")?;
        let fid = m_raw.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m_raw, fid)?;
        let raw_u = b.const_val(ConstValue::Zero(u_ty))?;
        let wrong_v = b.const_int(IntBits::I64, 1)?;
        let _bad = b.emit_val(
            InstKind::InsertValue {
                agg: raw_u,
                val: wrong_v,
                index: 0,
            },
            u_ty,
        )?;
        let zero = b.const_int(IntBits::I32, 0)?;
        b.ret(Some(zero))?;
        let err = interpret(&m_raw, "main", &[])
            .err()
            .ok_or("R-9(9c) mismatched insert_value into Raw union must trap")?;
        ensure(
            err.to_string().contains("does not match"),
            format!("R-9(9c) expected operand type mismatch, got: {err}"),
        )?;

        // (9d) Valid matching `Raw` union inserted into `[union; 2]` traps cleanly on
        // `max_memory_bytes` before cloning when remaining value bytes are exhausted.
        let mut m_budget = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m_budget.ty_int(IntBits::I8)?;
        let i32_ty = m_budget.ty_i32()?;
        let bytes_ty = m_budget.intern_type(MirType::Array {
            elem: i8_ty,
            len: 2048,
        })?;
        let u2k_ty = m_budget.intern_type(MirType::Union {
            name: None,
            fields: vec![stratum_mir::StructField {
                name: None,
                ty: bytes_ty,
                bit_width: None,
            }],
        })?;
        let arr_u2 = m_budget.intern_type(MirType::Array {
            elem: u2k_ty,
            len: 2,
        })?;
        let sig = m_budget.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fname = m_budget.intern("main")?;
        let fid = m_budget.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m_budget, fid)?;
        let u2k = b.const_val(ConstValue::Zero(u2k_ty))?;
        let undef_arr = b.const_val(ConstValue::Undef(arr_u2))?;
        let _over = b.emit_val(
            InstKind::InsertValue {
                agg: undef_arr,
                val: u2k,
                index: 0,
            },
            arr_u2,
        )?;
        let zero = b.const_int(IntBits::I32, 0)?;
        b.ret(Some(zero))?;
        let cfg_b = InterpConfig {
            max_memory_bytes: 3000,
            ..InterpConfig::default()
        };
        let err_b = interpret_with_handler(
            &m_budget,
            "main",
            &[],
            cfg_b,
            stratum_mir::NoopExternHandler,
        )
        .err()
        .ok_or("R-9(9d) matching insert_value exceeding max_memory_bytes must trap")?;
        ensure(
            err_b.to_string().contains("host memory budget exceeded"),
            format!("R-9(9d) expected host memory budget error, got: {err_b}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 3 round 4 regressions R-6 through R-11 across MIR interpreter and optimizer"
)]
fn review_batch3_round4_interp_and_opt_regressions() -> TestResult {
    use core::fmt::Write as _;
    use stratum_mir::{ConstValue, GlobalVar, MirInterpreter, StructField};

    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // R-6: AtomicRmw / AtomicCmpXchg trap atomicity (no provenance exposure before trapping on
    // read-only memory or undef operands, and no memory mutation before pair budget checks).
    {
        let atomic_prov_mir = "
            global external @secret: i32 = i32 77
            global external const @ro_ptr: ptr = global_addr @secret
            global external @rw_ptr: ptr = global_addr @secret
            func external @try_rmw_ro() -> i64 {
            bb0:
              %p = global_addr @ro_ptr
              %c1 = const i64 1
              %r = atomic_rmw add seq_cst i64 %p, %c1
              ret %r
            }
            func external @try_rmw_undef() -> i64 {
            bb0:
              %p = global_addr @rw_ptr
              %u = const undef i64
              %r = atomic_rmw add seq_cst i64 %p, %u
              ret %r
            }
            func external @try_cmpxchg_undef() -> struct { i64, i1 } {
            bb0:
              %p = global_addr @rw_ptr
              %u = const undef i64
              %c0 = const i64 0
              %r = atomic_cmpxchg seq_cst seq_cst i64 %p, %u, %c0
              ret %r
            }
            func external @try_read_raw() -> i32 {
            bb0:
              %a = const i64 65536
              %p = inttoptr %a to ptr
              %v = load i32, %p
              ret %v
            }
            func external @expose_secret() -> i64 {
            bb0:
              %p = global_addr @secret
              %a = ptrtoint %p to i64
              ret %a
            }
        ";
        let m = parse_module(atomic_prov_mir)?;
        verify_module(&m)?;

        // (a) Read-only `atomic_rmw` must trap BEFORE exposing `@secret`.
        let mut interp = MirInterpreter::new(&m, strict_cfg)?;
        ensure(
            interp.call_by_name("try_rmw_ro", &[]).is_err(),
            "R-6(a) atomic_rmw on const global must trap",
        )?;
        ensure(
            interp.call_by_name("try_read_raw", &[]).is_err(),
            "R-6(a) failed atomic_rmw on const global must not expose provenance",
        )?;
        // Self-check: once genuinely exposed, address 65536 reads `@secret == 77`.
        let exposed_addr = interp
            .call_by_name("expose_secret", &[])?
            .value
            .as_signed_int();
        ensure(
            exposed_addr == Some(65536),
            format!("R-6(a) expected @secret at 65536, got {exposed_addr:?}"),
        )?;
        ensure(
            interp
                .call_by_name("try_read_raw", &[])?
                .value
                .as_signed_int()
                == Some(77),
            "R-6(a) exposed @secret must read 77",
        )?;

        // (b) `undef` operand in `atomic_rmw` and `atomic_cmpxchg` must trap BEFORE exposing `@secret`.
        for fname in ["try_rmw_undef", "try_cmpxchg_undef"] {
            let mut interp_u = MirInterpreter::new(&m, strict_cfg)?;
            ensure(
                interp_u.call_by_name(fname, &[]).is_err(),
                format!("R-6(b) {fname} with undef operand must trap under strict mode"),
            )?;
            ensure(
                interp_u.call_by_name("try_read_raw", &[]).is_err(),
                format!("R-6(b) failed {fname} must not expose provenance"),
            )?;
        }

        // (c) `atomic_cmpxchg` must enforce `max_aggregate_elements` and `max_memory_bytes`
        // BEFORE mutating target memory.
        let cmpxchg_budget_mir = "
            global external @g: i32 = i32 10
            func external @do_cas() -> struct { i32, i1 } {
            bb0:
              %p = global_addr @g
              %e = const i32 10
              %d = const i32 99
              %r = atomic_cmpxchg seq_cst seq_cst i32 %p, %e, %d
              ret %r
            }
            func external @read_g() -> i32 {
            bb0:
              %p = global_addr @g
              %v = load i32, %p
              ret %v
            }
        ";
        let m_cas = parse_module(cmpxchg_budget_mir)?;
        verify_module(&m_cas)?;

        let cfg_elems = InterpConfig {
            max_aggregate_elements: 1,
            ..InterpConfig::default()
        };
        let mut interp_e = MirInterpreter::new(&m_cas, cfg_elems)?;
        ensure(
            interp_e.call_by_name("do_cas", &[]).is_err(),
            "R-6(c) atomic_cmpxchg must trap when max_aggregate_elements < 2",
        )?;
        ensure(
            interp_e.call_by_name("read_g", &[])?.value.as_signed_int() == Some(10),
            "R-6(c) failed atomic_cmpxchg (elem budget) must not mutate @g",
        )?;

        // Tight host memory budget: allow global `@g` (4 bytes + alloc meta <= 200), disallow the
        // `{ i32, i1 }` pair (`2 * size_of::<InterpValue>()`).
        let base_meta = 4 + size_of::<InterpValue>();
        let cfg_mem = InterpConfig {
            max_memory_bytes: base_meta + 128,
            ..InterpConfig::default()
        };
        // Find a budget where `MirInterpreter::new` + `read_g` succeeds, while `do_cas` traps on
        // value byte budget without mutating `@g`.
        let mut tested_mem_rollback = false;
        for cap in (64..=512).step_by(8) {
            let cfg_try = InterpConfig {
                max_memory_bytes: cap,
                ..cfg_mem
            };
            let Ok(mut it) = MirInterpreter::new(&m_cas, cfg_try) else {
                continue;
            };
            if it.call_by_name("do_cas", &[]).is_err() {
                ensure(
                    it.call_by_name("read_g", &[])?.value.as_signed_int() == Some(10),
                    format!("R-6(c) failed atomic_cmpxchg at cap={cap} must not mutate @g"),
                )?;
                tested_mem_rollback = true;
                break;
            }
        }
        ensure(
            tested_mem_rollback,
            "R-6(c) failed to exercise tight max_memory_bytes rollback for atomic_cmpxchg",
        )?;

        // (d) Unverified `atomic_rmw xchg` on non-scalar type must trap cleanly.
        let mut m_unv = MirModule::new();
        let i8_ty = m_unv.ty_int(IntBits::I8)?;
        let arr_ty = m_unv.intern_type(MirType::Array {
            elem: i8_ty,
            len: 4,
        })?;
        let ptr_ty = m_unv.ty_ptr()?;
        let sig = m_unv.intern_type(MirType::Func {
            params: vec![],
            ret: arr_ty,
            variadic: false,
        })?;
        let main_sym = m_unv.intern("main")?;
        let fid = m_unv.add_func(MirFunction::new(
            main_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let slot = m_unv.func_mut(fid).add_slot(stratum_mir::StackSlot {
            name: None,
            ty: arr_ty,
            align: None,
            span: default_span(),
        })?;
        let mut b = FuncBuilder::new(&mut m_unv, fid)?;
        let sp = b.emit_val(InstKind::StackAddr(slot), ptr_ty)?;
        let z = b.emit_val(InstKind::Const(ConstValue::Zero(arr_ty)), arr_ty)?;
        let res = b.emit_val(
            InstKind::AtomicRmw {
                op: AtomicRmwOp::Xchg,
                ptr: sp,
                val: z,
                ordering: AtomicOrdering::SeqCst,
            },
            arr_ty,
        )?;
        b.ret(Some(res))?;
        ensure(
            interpret(&m_unv, "main", &[]).is_err(),
            "R-6(d) unverified non-scalar atomic_rmw xchg must trap",
        )?;
    }

    // R-7: Vector `ptrtoint` must not leak partial provenance exposure when a later lane traps on
    // `undef`, and deeply nested unverified `vec<1 x ...>` casts must fail cleanly without stack
    // overflow.
    {
        let vec_prov_mir = "
            global external @secret: i32 = i32 88
            func external @try_vec_ptrtoint() -> vec<2 x i64> {
            bb0:
              %uvec = const undef vec<2 x ptr>
              %sp = global_addr @secret
              %idx0 = const i32 0
              %v0 = vec_insert %uvec, %sp, %idx0
              %res = ptrtoint %v0 to vec<2 x i64>
              ret %res
            }
            func external @try_read_raw() -> i32 {
            bb0:
              %a = const i64 65536
              %p = inttoptr %a to ptr
              %v = load i32, %p
              ret %v
            }
            func external @expose_secret() -> i64 {
            bb0:
              %p = global_addr @secret
              %a = ptrtoint %p to i64
              ret %a
            }
        ";
        let m_vp = parse_module(vec_prov_mir)?;
        verify_module(&m_vp)?;
        let mut interp = MirInterpreter::new(&m_vp, strict_cfg)?;
        ensure(
            interp.call_by_name("try_vec_ptrtoint", &[]).is_err(),
            "R-7(a) vector ptrtoint with undef lane 1 must trap under strict mode",
        )?;
        ensure(
            interp.call_by_name("try_read_raw", &[]).is_err(),
            "R-7(a) failed vector ptrtoint must not leak lane 0 provenance exposure",
        )?;
        ensure(
            interp
                .call_by_name("expose_secret", &[])?
                .value
                .as_signed_int()
                == Some(65536)
                && interp
                    .call_by_name("try_read_raw", &[])?
                    .value
                    .as_signed_int()
                    == Some(88),
            "R-7(a) self-check for @secret at 65536 failed",
        )?;

        // (b) 30,000-deep nested unverified `vec<1 x ...>` passed to `ptrtoint` and `inttoptr`.
        for (is_ptr_to_int, fname) in [(true, "deep_p2i"), (false, "deep_i2p")] {
            let mut m_deep = MirModule::new();
            let mut src_ty = if is_ptr_to_int {
                m_deep.ty_ptr()?
            } else {
                m_deep.ty_int(IntBits::I64)?
            };
            let mut dst_ty = if is_ptr_to_int {
                m_deep.ty_int(IntBits::I64)?
            } else {
                m_deep.ty_ptr()?
            };
            for _ in 0..30_000 {
                src_ty = m_deep.intern_type(MirType::Vector {
                    elem: src_ty,
                    lanes: 1,
                })?;
                dst_ty = m_deep.intern_type(MirType::Vector {
                    elem: dst_ty,
                    lanes: 1,
                })?;
            }
            let sig = m_deep.intern_type(MirType::Func {
                params: vec![],
                ret: dst_ty,
                variadic: false,
            })?;
            let fn_sym = m_deep.intern(fname)?;
            let fid = m_deep.add_func(MirFunction::new(
                fn_sym,
                sig,
                Linkage::External,
                default_span(),
            ))?;
            let mut b = FuncBuilder::new(&mut m_deep, fid)?;
            let u = b.emit_val(InstKind::Const(ConstValue::Undef(src_ty)), src_ty)?;
            let c = b.emit_val(
                InstKind::Cast {
                    op: if is_ptr_to_int {
                        CastOp::PtrToInt
                    } else {
                        CastOp::IntToPtr
                    },
                    val: u,
                    to: dst_ty,
                },
                dst_ty,
            )?;
            b.ret(Some(c))?;
            ensure(
                interpret(&m_deep, fname, &[]).is_err(),
                format!(
                    "R-7(b) deeply nested unverified {fname} must trap cleanly without overflow"
                ),
            )?;
        }
    }

    // R-8: Deeply nested verified structs/aggregates must run `encode_const_into`,
    // `from_const_value_with_budget`, `encode_value_into`, and `decode_value_from` in O(D), and
    // `from_const_value` must respect `mem.layout()` (e.g. AVR16).
    {
        let depth = 15_000_usize;
        let mut m = MirModule::new();
        let i32_ty = m.ty_int(IntBits::I32)?;
        let ptr_ty = m.ty_ptr()?;
        let mut cur_ty = i32_ty;
        let mut cur_cv = ConstValue::int(IntBits::I32, 42);
        for _ in 0..depth {
            cur_ty = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: cur_ty,
                    bit_width: None,
                }],
                packed: false,
            })?;
            cur_cv = ConstValue::Aggregate {
                ty: cur_ty,
                elements: vec![cur_cv],
            };
        }
        let gname = m.intern("g_deep")?;
        let gid = m.add_global(GlobalVar {
            name: gname,
            ty: cur_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(cur_cv.clone()),
            span: default_span(),
        })?;
        let sig = m.intern_type(MirType::Func {
            params: vec![],
            ret: i32_ty,
            variadic: false,
        })?;
        let main_sym = m.intern("main")?;
        let fid = m.add_func(MirFunction::new(
            main_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let gp = b.emit_val(InstKind::GlobalAddr(gid), ptr_ty)?;
        let loaded = b.emit_val(
            InstKind::Load {
                ptr: gp,
                ty: cur_ty,
                flags: MemFlags::default(),
            },
            cur_ty,
        )?;
        let mat = b.emit_val(InstKind::Const(cur_cv), cur_ty)?;
        b.emit_void(InstKind::Store {
            ptr: gp,
            val: mat,
            flags: MemFlags::default(),
        })?;
        let _ = loaded;
        let zero = b.const_int(IntBits::I32, 0)?;
        b.ret(Some(zero))?;
        verify_module(&m)?;
        let res = interpret(&m, "main", &[])?;
        ensure(
            res.value.as_signed_int() == Some(0),
            "R-8 deep verified aggregate load/store/const/global-init must return 0 in O(D)",
        )?;

        // AVR16 union const materialization must respect `mem.layout()` (2-byte ptr, not 8-byte LP64).
        let avr_u_mir = "
            layout little ptr=2/1 int=1 f128=1
            func external @main() -> i16 {
              slot %s: union \"U\" { \"p\": ptr }
            bb0:
              %p = stack_addr %s
              %u = const agg union \"U\" { \"p\": ptr } { #0: null }
              store union \"U\" { \"p\": ptr } %u, %p
              %v = load i16, %p
              ret %v
            }
        ";
        let m_avr = parse_module(avr_u_mir)?;
        verify_module(&m_avr)?;
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        let r_avr = MirInterpreter::new(&m_avr, avr_cfg)?.call_by_name("main", &[])?;
        ensure(
            r_avr.value.as_signed_int() == Some(0),
            "R-8 AVR16 union const materialization must use 2-byte pointer layout",
        )?;
    }

    // R-9 & R-10: Deeply nested verified `ConstValue::Aggregate`/`Union` in `O1` (`const_contains_undef`)
    // and deeply nested verified non-packed struct stores in `PassId::Dse` / `O2` (`type_has_no_padding`)
    // must run iteratively in linear time without call-stack overflow.
    {
        let build_deep_opt = || -> TestResult<MirModule> {
            let depth = 25_000_usize;
            let mut m = MirModule::new();
            m.set_data_layout(Some(DataLayout::lp64()));
            let i32_ty = m.ty_int(IntBits::I32)?;
            let ptr_ty = m.ty_ptr()?;
            let mut cur_ty = i32_ty;
            let mut cur_cv = ConstValue::int(IntBits::I32, 7);
            for _ in 0..depth {
                cur_ty = m.intern_type(MirType::Struct {
                    name: None,
                    fields: vec![StructField {
                        name: None,
                        ty: cur_ty,
                        bit_width: None,
                    }],
                    packed: false,
                })?;
                cur_cv = ConstValue::Aggregate {
                    ty: cur_ty,
                    elements: vec![cur_cv],
                };
            }
            let sig = m.intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })?;
            let fn_sym = m.intern("deep_opt")?;
            let fid = m.add_func(MirFunction::new(
                fn_sym,
                sig,
                Linkage::External,
                default_span(),
            ))?;
            let slot = m.func_mut(fid).add_slot(stratum_mir::StackSlot {
                name: None,
                ty: cur_ty,
                align: None,
                span: default_span(),
            })?;
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let sp = b.emit_val(InstKind::StackAddr(slot), ptr_ty)?;
            let c = b.emit_val(InstKind::Const(cur_cv), cur_ty)?;
            b.emit_void(InstKind::Store {
                ptr: sp,
                val: c,
                flags: MemFlags::default(),
            })?;
            let z = b.emit_val(InstKind::Const(ConstValue::Zero(cur_ty)), cur_ty)?;
            b.emit_void(InstKind::Store {
                ptr: sp,
                val: z,
                flags: MemFlags::default(),
            })?;
            let ret0 = b.const_int(IntBits::I32, 0)?;
            b.ret(Some(ret0))?;
            verify_module(&m)?;
            Ok(m)
        };

        let mut m1 = build_deep_opt()?;
        let _ = optimize(&mut m1, OptLevel::O1)?;
        verify_module(&m1)?;

        let mut m_dse = build_deep_opt()?;
        let _ = run_pass(&mut m_dse, PassId::Dse)?;
        verify_module(&m_dse)?;

        let mut m2 = build_deep_opt()?;
        let _ = optimize(&mut m2, OptLevel::O2)?;
        verify_module(&m2)?;

        // Also exercise 25,000-deep `ConstValue::Union` in `const_contains_undef` at O1.
        let mut mu = MirModule::new();
        mu.set_data_layout(Some(DataLayout::lp64()));
        let i32_ty = mu.ty_int(IntBits::I32)?;
        let mut u_ty = i32_ty;
        let mut u_cv = ConstValue::int(IntBits::I32, 3);
        for _ in 0..25_000 {
            u_ty = mu.intern_type(MirType::Union {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: u_ty,
                    bit_width: None,
                }],
            })?;
            u_cv = ConstValue::Union {
                ty: u_ty,
                field: 0,
                value: Box::new(u_cv),
            };
        }
        let u_sig = mu.intern_type(MirType::Func {
            params: vec![],
            ret: i32_ty,
            variadic: false,
        })?;
        let u_sym = mu.intern("deep_union")?;
        let u_fid = mu.add_func(MirFunction::new(
            u_sym,
            u_sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut ub = FuncBuilder::new(&mut mu, u_fid)?;
        let _ = ub.emit_val(InstKind::Const(u_cv), u_ty)?;
        let u_ret = ub.const_int(IntBits::I32, 0)?;
        ub.ret(Some(u_ret))?;
        verify_module(&mu)?;
        let _ = optimize(&mut mu, OptLevel::O1)?;
        verify_module(&mu)?;
    }

    // R-11: `run_sroa` and `run_inline` must preserve O0 vs O1/O2 trap equivalence under
    // `InterpConfig::default()` without multiplying unpromotable stack slots (`ALLOC_META_BYTES`).
    {
        // (a) SROA with 100 `[i8; 1]` non-scalar fields called 10,000 times.
        let mut fields_arr = String::new();
        let mut body_arr = String::new();
        for i in 0..100 {
            if i > 0 {
                fields_arr.push_str(", ");
            }
            write!(fields_arr, "\"f{i}\": [i8; 1]")?;
        }
        let s_arr_ty = format!("struct \"S100A\" {{ {fields_arr} }}");
        for i in 0..100 {
            writeln!(body_arr, "  %fp{i} = field_addr %sp, {s_arr_ty}, {i}")?;
            writeln!(body_arr, "  store [i8; 1] %z, %fp{i}")?;
        }
        let sroa_arr_mir = format!(
            "func internal @work_arr(%flag: i1) -> i32 !attrs(inline=never) {{\n\
               slot %s: {s_arr_ty}\n\
             bb0(%flag: i1):\n\
               br %flag, bb1, bb2\n\
             bb1:\n\
               %sp = stack_addr %s\n\
               %z = const zero [i8; 1]\n\
             {body_arr}\
               jump bb2\n\
             bb2:\n\
               %r = const i32 0\n\
               ret %r\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 10000\n\
               %f = const i1 0\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %cond = cmp.sgt i32 %n, %c0\n\
               br %cond, bb2, bb3\n\
             bb2:\n\
               %w = call @work_arr(%f)\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %ret0 = const i32 0\n\
               ret %ret0\n\
             }}\n"
        );
        // (b) SROA with 100 `ptr` fields storing an entry parameter called 10,000 times.
        let mut fields_ptr = String::new();
        let mut body_ptr = String::new();
        for i in 0..100 {
            if i > 0 {
                fields_ptr.push_str(", ");
            }
            write!(fields_ptr, "\"p{i}\": ptr")?;
        }
        let s_ptr_ty = format!("struct \"S100P\" {{ {fields_ptr} }}");
        for i in 0..100 {
            writeln!(body_ptr, "  %fp{i} = field_addr %sp, {s_ptr_ty}, {i}")?;
            writeln!(body_ptr, "  store ptr %arg, %fp{i}")?;
        }
        let sroa_ptr_mir = format!(
            "func internal @work_ptr(%flag: i1, %arg: ptr) -> i32 !attrs(inline=never) {{\n\
               slot %s: {s_ptr_ty}\n\
             bb0(%flag: i1, %arg: ptr):\n\
               br %flag, bb1, bb2\n\
             bb1:\n\
               %sp = stack_addr %s\n\
             {body_ptr}\
               jump bb2\n\
             bb2:\n\
               %r = const i32 0\n\
               ret %r\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 10000\n\
               %f = const i1 0\n\
               %np = const null\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %cond = cmp.sgt i32 %n, %c0\n\
               br %cond, bb2, bb3\n\
             bb2:\n\
               %w = call @work_ptr(%f, %np)\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %ret0 = const i32 0\n\
               ret %ret0\n\
             }}\n"
        );
        // (c) Inline: 8 cold-branch calls to a callee with 10 uninitialized `i8` slots called
        // 10,000 times with the cold branch untaken.
        let mut cold_slots = String::new();
        let mut cold_body = String::new();
        for i in 0..10 {
            writeln!(cold_slots, "  slot %s{i}: i8")?;
            writeln!(cold_body, "  %p{i} = stack_addr %s{i}")?;
            writeln!(cold_body, "  %v{i} = load i8, %p{i}")?;
        }
        let mut cold_calls = String::new();
        for i in 0..8 {
            writeln!(cold_calls, "  %k{i} = call @cold_uninit()")?;
        }
        let inline_cold_mir = format!(
            "func internal @cold_uninit() -> i32 !attrs(inline=always) {{\n\
             {cold_slots}\
             bb0:\n\
             {cold_body}\
               %z = const i32 0\n\
               ret %z\n\
             }}\n\
             func internal @caller(%flag: i1) -> i32 !attrs(inline=never) {{\n\
             bb0(%flag: i1):\n\
               br %flag, bb1, bb2\n\
             bb1:\n\
             {cold_calls}\
               jump bb2\n\
             bb2:\n\
               %r = const i32 0\n\
               ret %r\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 10000\n\
               %f = const i1 0\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %cond = cmp.sgt i32 %n, %c0\n\
               br %cond, bb2, bb3\n\
             bb2:\n\
               %w = call @caller(%f)\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %ret0 = const i32 0\n\
               ret %ret0\n\
             }}\n"
        );

        for (label, mir_src) in [
            ("R-11(a) SROA non-scalar fields", sroa_arr_mir),
            ("R-11(b) SROA unsafe ptr fields", sroa_ptr_mir),
            ("R-11(c) inline cold uninit slots", inline_cold_mir),
        ] {
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(&mir_src)?;
                verify_module(&m)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                let res = interpret(&m, "main", &[])?;
                ensure(
                    res.value.as_signed_int() == Some(0),
                    format!("{label} must return 0 at {lvl:?} under InterpConfig::default()"),
                )?;
            }
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-1 cold-branch ptr/SROA-ptr inlining and R-2 unwinding/trap call-site post-dominance regressions"
)]
fn review_batch3_round5_inline_ptr_and_unwind_regressions() -> TestResult {
    use core::fmt::Write as _;
    // R-1(a): Cold-branch inlining of a callee with 8 `MirType::Ptr` slots called 90,000 times
    // with `cond = false` must eliminate all cloned ptr slots under O2 and match O0 without
    // hitting `host memory budget exceeded`.
    {
        let mut ptr_slots = String::new();
        let mut ptr_body = String::new();
        for i in 0..8 {
            writeln!(ptr_slots, "  slot %p{i}: ptr")?;
            writeln!(ptr_body, "  %a{i} = stack_addr %p{i}")?;
            writeln!(ptr_body, "  store ptr %nullp, %a{i}")?;
            writeln!(ptr_body, "  %v{i} = load ptr, %a{i}")?;
        }
        let mir_src = format!(
            "func internal @helper_ptrs() -> i32 !attrs(inline=always) {{\n\
             {ptr_slots}\
             bb0:\n\
               %nullp = const null\n\
             {ptr_body}\
               %eq = cmp.eq ptr %v0, %v7\n\
               %r = zext %eq to i32\n\
               ret %r\n\
             }}\n\
             func internal @caller(%cond: i1) -> i32 !attrs(inline=never) {{\n\
             bb0(%cond: i1):\n\
               br %cond, bb1, bb2\n\
             bb1:\n\
               %h = call @helper_ptrs()\n\
               ret %h\n\
             bb2:\n\
               %z = const i32 0\n\
               ret %z\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 90000\n\
               %f = const i1 0\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %gt = cmp.sgt i32 %n, %c0\n\
               br %gt, bb2, bb3\n\
             bb2:\n\
               %w = call @caller(%f)\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %t = const i1 1\n\
               %last = call @caller(%t)\n\
               ret %last\n\
             }}\n"
        );
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&mir_src)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            if lvl == OptLevel::O2 {
                let caller = m
                    .funcs()
                    .find(|(_, f)| m.resolve(f.name).ok() == Some("caller"))
                    .map(|(_, f)| f)
                    .ok_or("missing @caller")?;
                ensure(
                    caller.slots.is_empty(),
                    format!(
                        "R-1(a) O2 must eliminate all inlined ptr slots in @caller, found {}",
                        caller.slots.len()
                    ),
                )?;
            }
            let res = interpret(&m, "main", &[])?;
            ensure(
                res.value.as_signed_int() == Some(1),
                format!("R-1(a) cold ptr slots must return 1 at {lvl:?}"),
            )?;
        }
    }

    // R-1(b): Cold-branch inlining of a callee with 8 SROA structs containing `MirType::Ptr`
    // fields called 90,000 times with `cond = false`.
    {
        let mut s_slots = String::new();
        let mut s_body = String::new();
        for i in 0..8 {
            writeln!(
                s_slots,
                "  slot %s{i}: struct \"P\" {{ \"p\": ptr, \"x\": i32 }}"
            )?;
            writeln!(s_body, "  %sa{i} = stack_addr %s{i}")?;
            writeln!(
                s_body,
                "  %fp{i} = field_addr %sa{i}, struct \"P\" {{ \"p\": ptr, \"x\": i32 }}, 0"
            )?;
            writeln!(s_body, "  store ptr %nullp, %fp{i}")?;
            writeln!(s_body, "  %lp{i} = load ptr, %fp{i}")?;
        }
        let mir_src = format!(
            "func internal @helper_sroa() -> i32 !attrs(inline=always) {{\n\
             {s_slots}\
             bb0:\n\
               %nullp = const null\n\
             {s_body}\
               %eq = cmp.eq ptr %lp0, %lp7\n\
               %r = zext %eq to i32\n\
               ret %r\n\
             }}\n\
             func internal @caller(%cond: i1) -> i32 !attrs(inline=never) {{\n\
             bb0(%cond: i1):\n\
               br %cond, bb1, bb2\n\
             bb1:\n\
               %h = call @helper_sroa()\n\
               ret %h\n\
             bb2:\n\
               %z = const i32 0\n\
               ret %z\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 90000\n\
               %f = const i1 0\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %gt = cmp.sgt i32 %n, %c0\n\
               br %gt, bb2, bb3\n\
             bb2:\n\
               %w = call @caller(%f)\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %t = const i1 1\n\
               %last = call @caller(%t)\n\
               ret %last\n\
             }}\n"
        );
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&mir_src)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            if lvl == OptLevel::O2 {
                let caller = m
                    .funcs()
                    .find(|(_, f)| m.resolve(f.name).ok() == Some("caller"))
                    .map(|(_, f)| f)
                    .ok_or("missing @caller")?;
                ensure(
                    caller.slots.is_empty(),
                    format!(
                        "R-1(b) O2 must eliminate all inlined SROA ptr-field slots in @caller, found {}",
                        caller.slots.len()
                    ),
                )?;
            }
            let res = interpret(&m, "main", &[])?;
            ensure(
                res.value.as_signed_int() == Some(1),
                format!("R-1(b) cold SROA ptr structs must return 1 at {lvl:?}"),
            )?;
        }
    }

    // R-1(c): Soundness check — a `MirType::Ptr` slot storing `undef` and immediately loading it
    // without an intervening defined store must preserve strict uninit trap behavior across O0/O2.
    {
        let mir_src = "\
            func external @main() -> i32 {
              slot %p: ptr
            bb0:
              %a = stack_addr %p
              %u = const undef ptr
              store ptr %u, %a
              %v = load ptr, %a
              %n = const null
              %eq = cmp.eq ptr %v, %n
              %r = zext %eq to i32
              ret %r
            }
        ";
        let strict = InterpConfig {
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O2] {
            let mut m = parse_module(mir_src)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            ensure(
                interpret_with_handler(&m, "main", &[], strict, stratum_mir::NoopExternHandler)
                    .is_err(),
                format!(
                    "R-1(c) load after undef ptr store must still trap under strict mode at {lvl:?}"
                ),
            )?;
        }
    }

    // R-2(a): `call_site_post_dominates_entry` must not hoist non-eliminable stack slots past a
    // potentially unwinding `InstKind::Call` in the same entry block (`entry == target`).
    {
        let mut callee_slots = String::new();
        let mut callee_body = String::new();
        for i in 0..8 {
            writeln!(callee_slots, "  slot %u{i}: i8")?;
            writeln!(callee_body, "  %p{i} = stack_addr %u{i}")?;
            writeln!(callee_body, "  %v{i} = load i8, %p{i}")?;
        }
        let mir_src = format!(
            "func internal @may_throw() -> void !attrs(inline=never) {{\n\
             bb0:\n\
               %np = const null\n\
               %sel = const i32 1\n\
               throw %np, %sel\n\
             }}\n\
             func internal @callee() -> i32 !attrs(inline=always) {{\n\
             {callee_slots}\
             bb0:\n\
             {callee_body}\
               %z = const i32 0\n\
               ret %z\n\
             }}\n\
             func internal @caller() -> i32 !attrs(inline=never) {{\n\
             bb0:\n\
               call @may_throw()\n\
               %r = call @callee()\n\
               ret %r\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 90000\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %gt = cmp.sgt i32 %n, %c0\n\
               br %gt, bb2, bb4\n\
             bb2:\n\
               invoke @caller() -> bb3 unwind bb5\n\
             bb3(%ret: i32):\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb5(%ex: ptr, %sel: i32):\n\
               %c1b = const i32 1\n\
               %nextb = sub i32 %n, %c1b\n\
               jump bb1(%nextb)\n\
             bb4:\n\
               %done = const i32 0\n\
               ret %done\n\
             }}\n"
        );
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&mir_src)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            if lvl == OptLevel::O2 {
                let caller = m
                    .funcs()
                    .find(|(_, f)| m.resolve(f.name).ok() == Some("caller"))
                    .map(|(_, f)| f)
                    .ok_or("missing @caller")?;
                ensure(
                    caller.slots.is_empty(),
                    format!(
                        "R-2(a) O2 must not hoist @callee slots past unwinding call into @caller, found {}",
                        caller.slots.len()
                    ),
                )?;
            }
            let res = interpret(&m, "main", &[])?;
            ensure(
                res.value.as_signed_int() == Some(0),
                format!("R-2(a) unwinding caller loop must return 0 at {lvl:?}"),
            )?;
        }
    }

    // R-2(b): `call_site_post_dominates_entry` must treat `Terminator::Trap` as an exit so
    // non-eliminable stack slots are not hoisted past a conditional trap branch.
    {
        let mir_src = "\
            func internal @callee() -> i32 !attrs(inline=always) {
              slot %u0: i8
            bb0:
              %p0 = stack_addr %u0
              %v0 = load i8, %p0
              %z = const i32 0
              ret %z
            }
            func external @caller(%cond: i1) -> i32 !attrs(inline=never) {
            bb0(%cond: i1):
              br %cond, bb1, bb2
            bb1:
              trap 7
            bb2:
              %r = call @callee()
              ret %r
            }
        ";
        let mut m = parse_module(mir_src)?;
        verify_module(&m)?;
        let _ = optimize(&mut m, OptLevel::O2)?;
        verify_module(&m)?;
        let caller = m
            .funcs()
            .find(|(_, f)| m.resolve(f.name).ok() == Some("caller"))
            .map(|(_, f)| f)
            .ok_or("missing @caller")?;
        ensure(
            caller.slots.is_empty(),
            format!(
                "R-2(b) O2 must not hoist non-eliminable slots past Terminator::Trap, found {}",
                caller.slots.len()
            ),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 3 interpreter safety regressions (R-2, R-14, R-15)"
)]
fn review_batch4_round3_interp_safety_regressions() -> TestResult {
    use stratum_mir::{
        CmpOp, ConstValue, FuncBuilder, InstKind, IntBits, InterpConfig, Linkage, MirFunction,
        MirModule, MirType, NoopExternHandler, StructField, default_span, interpret_with_handler,
    };

    let add_fn0 = |m: &mut MirModule, name: &str, ret: stratum_mir::MirTypeId| {
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret,
            variadic: false,
        })?;
        let fname = m.intern(name)?;
        m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))
    };

    // R-2(a): Ill-typed `ConstValue::Aggregate` on `vec<2 x i32>` carrying a 40 MB `Raw` union
    // must be rejected in `from_const_value_with_budget` before `VecShuffle` can amplify it.
    {
        let mut m = MirModule::new();
        m.set_data_layout(Some(DataLayout::lp64()));
        let i8_ty = m.ty_int(IntBits::I8)?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        let big_arr_ty = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 40_000_000,
        })?;
        let big_union_ty = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: big_arr_ty,
                bit_width: None,
            }],
        })?;
        let vec2_ty = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 2,
        })?;
        let vec_huge_ty = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 65_535,
        })?;
        let fid = add_fn0(&mut m, "bad_vec_agg", i32_ty)?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let ill_vec = b.emit_val(
            InstKind::Const(ConstValue::Aggregate {
                ty: vec2_ty,
                elements: vec![
                    ConstValue::Zero(big_union_ty),
                    ConstValue::int(IntBits::I32, 0),
                ],
            }),
            vec2_ty,
        )?;
        let _shuf = b.emit_val(
            InstKind::VecShuffle {
                lhs: ill_vec,
                rhs: ill_vec,
                mask: vec![0; 65_535],
            },
            vec_huge_ty,
        )?;
        let z = b.const_int(IntBits::I32, 0)?;
        b.ret(Some(z))?;
        ensure(
            matches!(interpret(&m, "bad_vec_agg", &[]), Err(Error::Interp(_))),
            "R-2(a) ill-typed vector aggregate constant must be rejected cleanly",
        )?;
    }

    // R-2(b): Non-scalar vector constants (`Zero`, `Undef`, `Aggregate`), mismatched bitfield
    // struct constant fields, and mismatched union member constants must all fail cleanly.
    {
        let mut m = MirModule::new();
        m.set_data_layout(Some(DataLayout::lp64()));
        let i8_ty = m.ty_int(IntBits::I8)?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        let u_ty = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
        })?;
        let bad_vec_ty = m.intern_type(MirType::Vector {
            elem: u_ty,
            lanes: 2,
        })?;
        let bf_struct_ty = m.intern_type(MirType::Struct {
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
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;

        let bad_consts = [
            (
                "zero_nonscalar_vec",
                ConstValue::Zero(bad_vec_ty),
                bad_vec_ty,
            ),
            (
                "undef_nonscalar_vec",
                ConstValue::Undef(bad_vec_ty),
                bad_vec_ty,
            ),
            (
                "agg_nonscalar_vec",
                ConstValue::Aggregate {
                    ty: bad_vec_ty,
                    elements: vec![ConstValue::Zero(u_ty), ConstValue::Zero(u_ty)],
                },
                bad_vec_ty,
            ),
            (
                "bad_bf_struct",
                ConstValue::Aggregate {
                    ty: bf_struct_ty,
                    elements: vec![
                        ConstValue::int(IntBits::I8, 1),
                        ConstValue::int(IntBits::I64, 99),
                        ConstValue::int(IntBits::I32, 2),
                    ],
                },
                bf_struct_ty,
            ),
            (
                "bad_union_member",
                ConstValue::Union {
                    ty: u_ty,
                    field: 0,
                    value: Box::new(ConstValue::int(IntBits::I64, 7)),
                },
                u_ty,
            ),
        ];

        for (name, cv, cty) in bad_consts {
            let fid = add_fn0(&mut m, name, i32_ty)?;
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let _c = b.emit_val(InstKind::Const(cv), cty)?;
            let z = b.const_int(IntBits::I32, 0)?;
            b.ret(Some(z))?;
            ensure(
                matches!(interpret(&m, name, &[]), Err(Error::Interp(_))),
                format!("R-2(b) `{name}` must return Err(Error::Interp)"),
            )?;
        }
    }

    // R-14: `VecExtract` must reject non-vector aggregates (without cloning large elements)
    // and `Undef` vectors with non-scalar elements.
    {
        let mut m = MirModule::new();
        m.set_data_layout(Some(DataLayout::lp64()));
        let i8_ty = m.ty_int(IntBits::I8)?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        let big_arr_ty = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 20_000_000,
        })?;
        let big_union_ty = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: big_arr_ty,
                bit_width: None,
            }],
        })?;
        let arr1_ty = m.intern_type(MirType::Array {
            elem: big_union_ty,
            len: 1,
        })?;
        let fid = add_fn0(&mut m, "extract_array", i32_ty)?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        let a = b.emit_val(InstKind::Const(ConstValue::Zero(arr1_ty)), arr1_ty)?;
        let zero = b.const_int(IntBits::I32, 0)?;
        let _ex = b.emit_val(InstKind::VecExtract { vec: a, lane: zero }, big_union_ty)?;
        b.ret(Some(zero))?;
        ensure(
            matches!(
                interpret_with_handler(
                    &m,
                    "extract_array",
                    &[],
                    InterpConfig {
                        max_memory_bytes: 25_000_000,
                        ..InterpConfig::default()
                    },
                    NoopExternHandler,
                ),
                Err(Error::Interp(_))
            ),
            "R-14 VecExtract on non-vector Aggregate must return Err(Error::Interp)",
        )?;

        let bad_vec_ty = m.intern_type(MirType::Vector {
            elem: big_union_ty,
            lanes: 2,
        })?;
        let fid2 = add_fn0(&mut m, "extract_bad_undef_vec", i32_ty)?;
        let mut b2 = FuncBuilder::new(&mut m, fid2)?;
        let u = b2.emit_val(InstKind::Const(ConstValue::Undef(bad_vec_ty)), bad_vec_ty)?;
        let zero2 = b2.const_int(IntBits::I32, 0)?;
        let _ex2 = b2.emit_val(
            InstKind::VecExtract {
                vec: u,
                lane: zero2,
            },
            big_union_ty,
        )?;
        b2.ret(Some(zero2))?;
        ensure(
            matches!(
                interpret(&m, "extract_bad_undef_vec", &[]),
                Err(Error::Interp(_))
            ),
            "R-14 VecExtract on non-scalar-element Undef vector must return Err(Error::Interp)",
        )?;
    }

    // R-15: `eval_interp_cmp` for pointer operands must reject signed predicates, enforce budget
    // and result-type validation on pointer vectors, and reject mismatched vector shapes.
    {
        let mut m = MirModule::new();
        m.set_data_layout(Some(DataLayout::lp64()));
        let i1_ty = m.ty_i1()?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        let ptr_ty = m.ty_ptr()?;
        let target_fid = add_fn0(&mut m, "target", i32_ty)?;
        {
            let mut tb = FuncBuilder::new(&mut m, target_fid)?;
            let z = tb.const_int(IntBits::I32, 0)?;
            tb.ret(Some(z))?;
        }

        // Signed pointer comparisons must all trap with Error::Interp.
        for (idx, op) in [CmpOp::SLt, CmpOp::SLe, CmpOp::SGt, CmpOp::SGe]
            .into_iter()
            .enumerate()
        {
            let cname = format!("ptr_signed_cmp_{idx}");
            let fid = add_fn0(&mut m, &cname, i1_ty)?;
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let fptr = b.emit_val(InstKind::Const(ConstValue::FuncAddr(target_fid)), ptr_ty)?;
            let nptr = b.emit_val(InstKind::Const(ConstValue::NullPtr), ptr_ty)?;
            let c = b.emit_val(
                InstKind::Cmp {
                    op,
                    lhs: fptr,
                    rhs: nptr,
                },
                i1_ty,
            )?;
            b.ret(Some(c))?;
            ensure(
                matches!(interpret(&m, &cname, &[]), Err(Error::Interp(_))),
                format!("R-15 signed pointer comparison {op:?} must return Err(Error::Interp)"),
            )?;
        }

        // Pointer vector `vec<65535 x ptr>` compared with scalar `res_ty = i1` under tiny budget
        // must fail cleanly before allocating.
        let huge_pvec_ty = m.intern_type(MirType::Vector {
            elem: ptr_ty,
            lanes: 65_535,
        })?;
        let fid_budget = add_fn0(&mut m, "ptr_vec_scalar_res", i1_ty)?;
        {
            let mut b = FuncBuilder::new(&mut m, fid_budget)?;
            let u = b.emit_val(
                InstKind::Const(ConstValue::Undef(huge_pvec_ty)),
                huge_pvec_ty,
            )?;
            let c = b.emit_val(
                InstKind::Cmp {
                    op: CmpOp::Eq,
                    lhs: u,
                    rhs: u,
                },
                i1_ty,
            )?;
            b.ret(Some(c))?;
        }
        ensure(
            matches!(
                interpret_with_handler(
                    &m,
                    "ptr_vec_scalar_res",
                    &[],
                    InterpConfig {
                        trap_on_uninit_read: false,
                        max_memory_bytes: 1024,
                        max_aggregate_elements: 64,
                        ..InterpConfig::default()
                    },
                    NoopExternHandler,
                ),
                Err(Error::Interp(_))
            ),
            "R-15 pointer vector cmp with scalar res_ty must fail cleanly",
        )?;

        // Pointer vector cmp with mismatched lane counts (`vec<2 x ptr>` vs `vec<4 x ptr>`).
        let pvec2 = m.intern_type(MirType::Vector {
            elem: ptr_ty,
            lanes: 2,
        })?;
        let pvec4 = m.intern_type(MirType::Vector {
            elem: ptr_ty,
            lanes: 4,
        })?;
        let bvec2 = m.intern_type(MirType::Vector {
            elem: i1_ty,
            lanes: 2,
        })?;
        let fid_mm = add_fn0(&mut m, "ptr_vec_mismatch", bvec2)?;
        {
            let mut bld = FuncBuilder::new(&mut m, fid_mm)?;
            let lhs = bld.emit_val(InstKind::Const(ConstValue::Zero(pvec2)), pvec2)?;
            let rhs = bld.emit_val(InstKind::Const(ConstValue::Zero(pvec4)), pvec4)?;
            let cmp = bld.emit_val(
                InstKind::Cmp {
                    op: CmpOp::Eq,
                    lhs,
                    rhs,
                },
                bvec2,
            )?;
            bld.ret(Some(cmp))?;
        }
        ensure(
            matches!(
                interpret(&m, "ptr_vec_mismatch", &[]),
                Err(Error::Interp(_))
            ),
            "R-15 mismatched pointer vector lane counts must return Err(Error::Interp)",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 4 R-5 O(D) nested union aggregate constants and R-6 inst_combine large SIMD vector bounds"
)]
fn review_batch4_round4_r5_r6_regressions() -> TestResult {
    // R-5(1): Deeply nested `ConstValue::Aggregate` of `MirType::Union` (D = 20_000, 2 fields per
    // level) must decode in O(D) time in both `encode_const_into` (global) and
    // `from_const_value_with_budget` (instruction const), without quadratic `verify_const` scans.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m.ty_int(IntBits::I32)?;
        let i64_ty = m.ty_int(IntBits::I64)?;
        let a_sym = m.intern("a")?;
        let b_sym = m.intern("b")?;
        let mut cur_ty = i32_ty;
        let mut cur_cv = stratum_mir::ConstValue::int(IntBits::I32, 77);
        for level in 0..20_000_u32 {
            let uname = m.intern(&format!("U{level}"))?;
            cur_ty = m.intern_type(MirType::Union {
                name: Some(uname),
                fields: vec![
                    stratum_mir::StructField {
                        name: Some(a_sym),
                        ty: cur_ty,
                        bit_width: None,
                    },
                    stratum_mir::StructField {
                        name: Some(b_sym),
                        ty: i64_ty,
                        bit_width: None,
                    },
                ],
            })?;
            cur_cv = stratum_mir::ConstValue::Aggregate {
                ty: cur_ty,
                elements: vec![cur_cv],
            };
        }
        let g_sym = m.intern("deep_union")?;
        let gid = m.add_global(stratum_mir::GlobalVar {
            name: g_sym,
            ty: cur_ty,
            linkage: Linkage::Internal,
            is_const: true,
            align: None,
            thread_local: false,
            init: Some(cur_cv.clone()),
            span: default_span(),
        })?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let main_sym = m.intern("main")?;
        let fid = m.add_func(MirFunction::new(
            main_sym,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let c_val = b.const_val(cur_cv)?;
            let slot = b.add_slot(None, cur_ty, None)?;
            let sp = b.stack_addr(slot)?;
            b.store(sp, c_val, MemFlags::default())?;
            let gp = b.const_val(stratum_mir::ConstValue::GlobalAddr {
                global: gid,
                offset: 0,
            })?;
            let g_lo = b.load(gp, i32_ty, MemFlags::default())?;
            let s_lo = b.load(sp, i32_ty, MemFlags::default())?;
            let sum = b.binary(BinOp::Add, g_lo, s_lo)?;
            b.ret(Some(sum))?;
        }
        verify_module(&m)?;
        let got = interpret(&m, "main", &[])?.value.as_signed_int();
        ensure(
            got == Some(154),
            format!("R-5 deep nested union aggregate expected 154, got {got:?}"),
        )?;
    }

    // R-5(2): Unverified `ConstValue::Aggregate` on `MirType::Union` whose element matches field 1
    // instead of field 0 must be rejected consistently by both `from_const_value` and
    // `encode_const_into` (matching `verify_const`).
    {
        let build_union_module = || -> TestResult<(MirModule, stratum_mir::MirTypeId, stratum_mir::MirTypeId, stratum_mir::ConstValue)> {
            let mut m = MirModule::with_data_layout(DataLayout::lp64());
            let i32_ty = m.ty_int(IntBits::I32)?;
            let i64_ty = m.ty_int(IntBits::I64)?;
            let uname = m.intern("U")?;
            let a_sym = m.intern("a")?;
            let b_sym = m.intern("b")?;
            let u_ty = m.intern_type(MirType::Union {
                name: Some(uname),
                fields: vec![
                    stratum_mir::StructField {
                        name: Some(a_sym),
                        ty: i32_ty,
                        bit_width: None,
                    },
                    stratum_mir::StructField {
                        name: Some(b_sym),
                        ty: i64_ty,
                        bit_width: None,
                    },
                ],
            })?;
            let bad_agg = stratum_mir::ConstValue::Aggregate {
                ty: u_ty,
                elements: vec![stratum_mir::ConstValue::int(IntBits::I64, 99)],
            };
            Ok((m, i32_ty, u_ty, bad_agg))
        };

        // Global path (`encode_const_into`):
        let (mut mg, i32_ty, u_ty, bad_agg) = build_union_module()?;
        let g_sym = mg.intern("g")?;
        let _ = mg.add_global(stratum_mir::GlobalVar {
            name: g_sym,
            ty: u_ty,
            linkage: Linkage::Internal,
            is_const: true,
            align: None,
            thread_local: false,
            init: Some(bad_agg),
            span: default_span(),
        })?;
        let sig_g = mg.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let main_g = mg.intern("main")?;
        let fg = mg.add_func(MirFunction::new(
            main_g,
            sig_g,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut mg, fg)?;
            let z = b.const_int(IntBits::I32, 0)?;
            b.ret(Some(z))?;
        }
        ensure(
            verify_module(&mg).is_err(),
            "R-5 verifier must reject union Aggregate targeting field 1",
        )?;
        ensure(
            matches!(interpret(&mg, "main", &[]), Err(Error::Interp(_))),
            "R-5 encode_const_into must reject union Aggregate targeting field 1",
        )?;

        // Instruction path (`from_const_value_with_budget`):
        let (mut m, i32_ty, _u_ty, bad_agg) = build_union_module()?;
        let sig_i = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let main_i = m.intern("main")?;
        let fi = m.add_func(MirFunction::new(
            main_i,
            sig_i,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fi)?;
            let _ = b.const_val(bad_agg)?;
            let z = b.const_int(IntBits::I32, 0)?;
            b.ret(Some(z))?;
        }
        ensure(
            verify_module(&m).is_err(),
            "R-5 verifier must reject instruction union Aggregate targeting field 1",
        )?;
        ensure(
            matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
            "R-5 from_const_value must reject union Aggregate targeting field 1",
        )?;
    }

    // R-6: `inst_combine` / `optimize(O1|O2)` must not materialize `ConstValue::Aggregate` for
    // wide SIMD vector `cmp eq %v, %v` (preventing multi-GB compile-time memory amplification).
    {
        use core::fmt::Write as _;
        let mut src = String::from(
            "layout little ptr=8/8 int=8 f128=16\n\
             func external @main() -> i32 {\n\
             bb0:\n\
               %z = const i32 0\n\
               %v = vec_splat %z, 65535\n",
        );
        for i in 0..1000_usize {
            writeln!(src, "  %c{i} = cmp.eq vec<65535 x i32> %v, %v")?;
        }
        src.push_str("  ret %z\n}\n");

        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&src)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let fid = m.find_func("main").ok_or("main")?;
            let has_aggregate_const = m.func(fid).insts.iter().any(|(_, inst)| {
                matches!(
                    inst.kind,
                    InstKind::Const(stratum_mir::ConstValue::Aggregate { .. })
                )
            });
            ensure(
                !has_aggregate_const,
                format!("R-6 {lvl:?} must not materialize 65535-lane ConstValue::Aggregate"),
            )?;
        }

        // Also verify `inst_combine` does not fold vector Aggregate constants in Binary/Unary/Cmp/Cast,
        // while preserving scalar `cmp.eq %x, %x -> const i1 1`.
        let vec_fold_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @keep_vec(%x: i32) -> i1 {
            bb0(%x: i32):
              %v = const agg vec<4 x i32> { i32 1, i32 2, i32 3, i32 4 }
              %sum = add vec<4 x i32> %v, %v
              %neg = neg vec<4 x i32> %v
              %vcmp = cmp.eq vec<4 x i32> %v, %v
              %vext = sext %v to vec<4 x i64>
              %scmp = cmp.eq i32 %x, %x
              ret %scmp
            }
        ";
        let mut mv = parse_module(vec_fold_src)?;
        verify_module(&mv)?;
        let _ = run_pass(&mut mv, PassId::InstCombine)?;
        verify_module(&mv)?;
        let fid = mv.find_func("keep_vec").ok_or("keep_vec")?;
        let agg_const_count = mv
            .func(fid)
            .insts
            .iter()
            .filter(|(_, inst)| {
                matches!(
                    inst.kind,
                    InstKind::Const(stratum_mir::ConstValue::Aggregate { .. })
                )
            })
            .count();
        ensure(
            agg_const_count == 1,
            format!(
                "R-6 inst_combine must not materialize extra vector ConstValue::Aggregate constants (got {agg_const_count})"
            ),
        )?;
        let got = interpret(&mv, "keep_vec", &[InterpValue::i32(5)])?.value;
        ensure(
            matches!(
                got,
                InterpValue::Int {
                    bits: IntBits::I1,
                    value: 1
                }
            ),
            format!("R-6 scalar cmp identity must still evaluate to i1 1, got {got:?}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 4 round 5 MIR parser (R-9), interpreter va_list handle isolation (R-10), and optimizer CallGraph scaling (R-11)"
)]
fn review_batch4_round5_mir_regressions() -> TestResult {
    // R-9: Linear-time parsing for multi-argument `call`, `call_indirect` with large signature,
    // and `intrinsic` referencing forward-defined SSA values across unreachable blocks.
    {
        use core::fmt::Write as _;
        let k = 1500_usize;
        let mut sig_params = String::new();
        let mut arg_list = String::new();
        for i in 0..k {
            if i > 0 {
                sig_params.push_str(", ");
                arg_list.push_str(", ");
            }
            sig_params.push_str("i32");
            write!(arg_list, "%v{i}")?;
        }
        let mut src = format!(
            "declare external @sink({sig_params}) -> void\n\
             func external @driver() -> i32 {{\n\
             bb0:\n\
               %z = const i32 42\n\
               ret %z\n\
             bb_sink:\n\
               %fp = func_addr @sink\n\
               call @sink({arg_list})\n\
               call_indirect %fp : fn({sig_params}) -> void({arg_list})\n\
               ret %z\n"
        );
        for i in (0..k).rev() {
            writeln!(src, "bb_def{i}:")?;
            if i == 0 {
                writeln!(src, "  %v0 = const i32 1")?;
            } else {
                writeln!(src, "  %v{i} = copy %v{}", i - 1)?;
            }
            writeln!(src, "  ret %v{i}")?;
        }
        src.push_str("}\n");

        let parsed = parse_module(&src)?;
        let dumped = parsed.dump();
        let reparsed = parse_module(&dumped)?;
        ensure(
            reparsed.dump() == dumped,
            "R-9 multi-arg forward-SSA call/call_indirect module must round-trip deterministically",
        )?;
        ensure(
            interpret(&parsed, "driver", &[])?.value.as_signed_int() == Some(42),
            "R-9 driver must still execute cleanly",
        )?;

        // Unknown SSA value in deferred call args must still produce a parse error.
        let bad_call = "\
            declare external @sink(i32) -> void
            func external @bad() -> void {
            bb0:
              call @sink(%missing_arg)
              ret
            }
        ";
        ensure(
            parse_module(bad_call).is_err(),
            "R-9 unknown SSA value in deferred call args must fail parsing",
        )?;
    }

    // R-10: `va_list` handles must stay strictly inside `1..=(data_base - 1)` so they never
    // overlap data allocations, `stack_save` tokens, or function addresses (no provenance
    // forgery or stack-token collision on `avr16` or `lp64`).
    {
        let avr16_src = "\
            layout little ptr=2/1 int=1 f128=2
            global external @g : i16 = i16 123
            func external @callee() -> i16 {
            bb0:
              %r = const i16 99
              ret %r
            }
            func external @step(%n: i16, ...) -> i16 {
              slot %ap: ptr
            bb0(%n: i16):
              %p = stack_addr %ap
              intrinsic @mir.va_start(%p)
              %raw = load ptr, %p
              %raw_i = ptrtoint %raw to i16
              %g_addr = global_addr @g
              %g_i = ptrtoint %g_addr to i16
              %f_addr = func_addr @callee
              %f_i = ptrtoint %f_addr to i16
              %tok = stack_save
              %tok_i = ptrtoint %tok to i16
              %eq_g = cmp.eq i16 %raw_i, %g_i
              %eq_f = cmp.eq i16 %raw_i, %f_i
              %eq_t = cmp.eq i16 %raw_i, %tok_i
              %lim = const i16 256
              %ge_data = cmp.uge i16 %raw_i, %lim
              %z = const i16 0
              %is_zero = cmp.eq i16 %raw_i, %z
              %b1 = or i1 %eq_g, %eq_f
              %b2 = or i1 %eq_t, %ge_data
              %b3 = or i1 %b1, %b2
              %bad = or i1 %b3, %is_zero
              intrinsic @mir.va_end(%p)
              %bad_i = zext %bad to i16
              ret %bad_i
            }
            func external @main() -> i16 {
            bb0:
              %z = const i16 0
              jump bb1(%z, %z)
            bb1(%i: i16, %acc: i16):
              %lim = const i16 600
              %lt = cmp.slt i16 %i, %lim
              br %lt, bb2, bb3
            bb2:
              %one = const i16 1
              %bad = call @step(%one, %one)
              %acc2 = add i16 %acc, %bad
              %next = add i16 %i, %one
              jump bb1(%next, %acc2)
            bb3:
              ret %acc
            }
        ";
        let m_avr = parse_module(avr16_src)?;
        verify_module(&m_avr)?;
        let res = interpret(&m_avr, "main", &[])?.value.as_signed_int();
        ensure(
            res == Some(0),
            format!(
                "R-10 avr16 600 va_start/va_end handles must stay in 1..=0x00ff and never collide with data/stack_save/func addresses (bad count = {res:?})"
            ),
        )?;

        // Also verify LP64 wraparound stays within `1..=0xffff` without reaching `data_base = 0x10000`.
        let mut lp64_mem = InterpMemory::new(DataLayout::lp64(), false);
        let dummy_m = parse_module("func external @f() -> void { bb0: ret }")?;
        let data_alloc = lp64_mem.checked_alloc(8, 8, true, true)?;
        let data_ptr = stratum_mir::PointerVal::from_alloc(data_alloc, 0);
        let data_addr = lp64_mem.ptr_to_addr(data_ptr);
        lp64_mem.expose_ptr(data_ptr);
        let ap_alloc = lp64_mem.checked_alloc(8, 8, true, true)?;
        let ap_ptr = stratum_mir::PointerVal::from_alloc(ap_alloc, 0);
        for _ in 0..65_600 {
            let h = lp64_mem.va_start(&dummy_m, ap_ptr, Vec::new())?;
            ensure(
                h >= 1 && h < data_addr,
                format!(
                    "R-10 lp64 va_list handle {h:#x} must stay strictly below data_base {data_addr:#x}"
                ),
            )?;
            lp64_mem.va_end(&dummy_m, ap_ptr)?;
        }
    }

    // R-11: Large multi-function module with SROA struct slots, mem2reg slots, dead StackAddr,
    // inlinable callees with stack slots, and indirect calls optimizes cleanly under O1 & O2
    // without quadratic/cubic CallGraph::compute rescans.
    {
        use core::fmt::Write as _;
        let mut src = String::from("layout little ptr=8/8 int=8 f128=16\n");
        let n = 400_usize;
        writeln!(
            src,
            "func internal @leaf_slot(%x: i32) -> i32 {{\n\
               slot %tmp: i32\n\
             bb0(%x: i32):\n\
               %p = stack_addr %tmp\n\
               store i32 %x, %p\n\
               %v = load i32, %p\n\
               %one = const i32 1\n\
               %r = add i32 %v, %one\n\
               ret %r\n\
             }}"
        )?;
        for i in 0..n {
            writeln!(
                src,
                "func internal @f{i}(%x: i32) -> i32 {{\n\
                   slot %s: struct {{ i32, i32 }}\n\
                   slot %dead: i32\n\
                 bb0(%x: i32):\n\
                   %dp = stack_addr %dead\n\
                   %sp = stack_addr %s\n\
                   %f0 = field_addr %sp, struct {{ i32, i32 }}, 0\n\
                   store i32 %x, %f0\n\
                   %v0 = load i32, %f0\n\
                   %r = call @leaf_slot(%v0)\n\
                   ret %r\n\
                 }}"
            )?;
        }
        writeln!(
            src,
            "func external @main() -> i32 {{\n\
             bb0:\n\
               %c = const i32 41\n\
               %r = call @f0(%c)\n\
               ret %r\n\
             }}"
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&src)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got = interpret(&m, "main", &[])?.value.as_signed_int();
            ensure(
                got == Some(42),
                format!("R-11 400-function module at {lvl:?} expected 42, got {got:?}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-6 cold-branch post-SROA frame safety and R-7 ALLOC_META_BYTES trap preservation across O1/O2 and standalone Sroa/Inline"
)]
fn review_batch5_round1_opt_meta_and_sroa_inline_regressions() -> TestResult {
    use core::fmt::Write as _;

    // R-6: Cold-branch inlining of a callee with 25 SROA `S = { i8, i8 }` slots when `avr16`
    // virtual address space fits the 25 unsplit structs but NOT the 50 post-SROA field slots must
    // not hoist uneliminable slots onto the cold path and introduce an O2 metadata-budget trap.
    {
        let mut slots = String::new();
        let mut body = String::new();
        for i in 0..25 {
            writeln!(
                slots,
                "  slot %s{i}: struct \"S\" {{ \"a\": i8, \"b\": i8 }}"
            )?;
            writeln!(body, "  %p{i} = stack_addr %s{i}")?;
            writeln!(
                body,
                "  %a{i} = field_addr %p{i}, struct \"S\" {{ \"a\": i8, \"b\": i8 }}, 0"
            )?;
            writeln!(
                body,
                "  %b{i} = field_addr %p{i}, struct \"S\" {{ \"a\": i8, \"b\": i8 }}, 1"
            )?;
            writeln!(body, "  store i8 %z8, %a{i}")?;
            writeln!(body, "  store i8 %z8, %b{i}")?;
        }
        let avr_mir = format!(
            "layout little ptr=2/1 int=1 f128=1\n\
             global internal @G: [i8; 28304] = zero [i8; 28304]\n\
             func internal @callee() -> i32 !attrs(inline=always) {{\n\
             {slots}\
             bb0:\n\
               %z8 = const i8 0\n\
             {body}\
               %r = const i32 0\n\
               ret %r\n\
             }}\n\
             func internal @caller(%cond: i1) -> i32 !attrs(inline=never) {{\n\
             bb0(%cond: i1):\n\
               br %cond, bb1, bb2\n\
             bb1:\n\
               %c = call @callee()\n\
               ret %c\n\
             bb2:\n\
               %z = const i32 0\n\
               ret %z\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 45000\n\
               %f = const i1 0\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %gt = cmp.sgt i32 %n, %c0\n\
               br %gt, bb2, bb3\n\
             bb2:\n\
               %w = call @caller(%f)\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %ret0 = const i32 0\n\
               ret %ret0\n\
             }}\n"
        );
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&avr_mir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let mut interp = stratum_mir::MirInterpreter::new(&m, avr_cfg)?;
            let res = interp
                .call_by_name("main", &[])
                .map_err(|e| format!("R-6 at {lvl:?}: {e}"))?;
            ensure(
                res.value.as_signed_int() == Some(0),
                format!("R-6 AVR16 cold SROA inline must return 0 at {lvl:?}"),
            )?;
        }
    }

    // R-7(a): Recursive `rec(254)` with 2,750 unused `i8` slots traps deterministically at O0
    // via `ALLOC_META_BYTES` (`255 * 2750 * 96 > 64 MiB`), so O1/O2 must preserve the trap.
    {
        let mut slots = String::new();
        for i in 0..2750 {
            writeln!(slots, "  slot %s{i}: i8")?;
        }
        let rec_trap_mir = format!(
            "layout little ptr=8/8 int=8 f128=16\n\
             func internal @rec(%n: i32) -> i32 !attrs(inline=never) {{\n\
             {slots}\
             bb0(%n: i32):\n\
               %c0 = const i32 0\n\
               %eq = cmp.eq i32 %n, %c0\n\
               br %eq, bb_base, bb_step\n\
             bb_step:\n\
               %c1 = const i32 1\n\
               %m = sub i32 %n, %c1\n\
               %r = call @rec(%m)\n\
               ret %r\n\
             bb_base:\n\
               ret %c0\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %d = const i32 254\n\
               %r = call @rec(%d)\n\
               ret %r\n\
             }}\n"
        );
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&rec_trap_mir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res = interpret(&m, "main", &[]);
            ensure(
                res.is_err(),
                format!("R-7(a) must preserve ALLOC_META_BYTES trap at {lvl:?}, got {res:?}"),
            )?;
        }
    }

    // R-7(b): Standalone `PassId::Sroa` on recursive `rec(254)` with 1,500 promotable `{ i32, i32 }`
    // struct slots must not double slot count into an `ALLOC_META_BYTES` trap.
    {
        let mut slots = String::new();
        let mut body = String::new();
        for i in 0..1500 {
            writeln!(
                slots,
                "  slot %s{i}: struct \"P\" {{ \"a\": i32, \"b\": i32 }}"
            )?;
            writeln!(body, "  %p{i} = stack_addr %s{i}")?;
            writeln!(
                body,
                "  %a{i} = field_addr %p{i}, struct \"P\" {{ \"a\": i32, \"b\": i32 }}, 0"
            )?;
            writeln!(
                body,
                "  %b{i} = field_addr %p{i}, struct \"P\" {{ \"a\": i32, \"b\": i32 }}, 1"
            )?;
            writeln!(body, "  store i32 %c0, %a{i}")?;
            writeln!(body, "  store i32 %c0, %b{i}")?;
        }
        let rec_sroa_mir = format!(
            "layout little ptr=8/8 int=8 f128=16\n\
             func internal @rec(%n: i32, %flag: i1) -> i32 !attrs(inline=never) {{\n\
             {slots}\
             bb0(%n: i32, %flag: i1):\n\
               %c0 = const i32 0\n\
               br %flag, bb_use, bb_chk\n\
             bb_use:\n\
             {body}\
               jump bb_chk\n\
             bb_chk:\n\
               %eq = cmp.eq i32 %n, %c0\n\
               br %eq, bb_base, bb_step\n\
             bb_step:\n\
               %c1 = const i32 1\n\
               %m = sub i32 %n, %c1\n\
               %r = call @rec(%m, %flag)\n\
               ret %r\n\
             bb_base:\n\
               ret %c0\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %d = const i32 254\n\
               %f = const i1 0\n\
               %r = call @rec(%d, %f)\n\
               ret %r\n\
             }}\n"
        );
        let mut m = parse_module(&rec_sroa_mir)?;
        verify_module(&m)?;
        let before = interpret(&m, "main", &[])
            .map_err(|e| format!("R-7(b) before: {e}"))?
            .value
            .as_signed_int();
        ensure(
            before == Some(0),
            format!("R-7(b) baseline expected 0, got {before:?}"),
        )?;
        let _ = run_pass(&mut m, PassId::Sroa)?;
        verify_module(&m)?;
        let after = interpret(&m, "main", &[])
            .map_err(|e| format!("R-7(b) after: {e}"))?
            .value
            .as_signed_int();
        ensure(
            after == Some(0),
            format!("R-7(b) standalone sroa expected 0, got {after:?}"),
        )?;
    }

    // R-7(c): Standalone `PassId::Sroa` on a loop-called non-recursive function with an 8-field
    // promotable struct must immediately eliminate newly split promotable fields rather than
    // multiplying surviving slot allocations into an `ALLOC_META_BYTES` trap.
    {
        let s8_ty = "struct \"S8\" { \"f0\": i32, \"f1\": i32, \"f2\": i32, \"f3\": i32, \"f4\": i32, \"f5\": i32, \"f6\": i32, \"f7\": i32 }";
        let loop_sroa_mir = format!(
            "layout little ptr=8/8 int=8 f128=16\n\
             func internal @work(%flag: i1) -> i32 !attrs(inline=never) {{\n\
               slot %s: {s8_ty}\n\
             bb0(%flag: i1):\n\
               br %flag, bb_use, bb_ret\n\
             bb_use:\n\
               %sp = stack_addr %s\n\
               %z = const i32 0\n\
               %p0 = field_addr %sp, {s8_ty}, 0\n\
               store i32 %z, %p0\n\
               %p1 = field_addr %sp, {s8_ty}, 1\n\
               store i32 %z, %p1\n\
               %p2 = field_addr %sp, {s8_ty}, 2\n\
               store i32 %z, %p2\n\
               %p3 = field_addr %sp, {s8_ty}, 3\n\
               store i32 %z, %p3\n\
               %p4 = field_addr %sp, {s8_ty}, 4\n\
               store i32 %z, %p4\n\
               %p5 = field_addr %sp, {s8_ty}, 5\n\
               store i32 %z, %p5\n\
               %p6 = field_addr %sp, {s8_ty}, 6\n\
               store i32 %z, %p6\n\
               %p7 = field_addr %sp, {s8_ty}, 7\n\
               store i32 %z, %p7\n\
               jump bb_ret\n\
             bb_ret:\n\
               %r = const i32 0\n\
               ret %r\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 95000\n\
               %c0 = const i32 0\n\
               %c1 = const i32 1\n\
               %f = const i1 0\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %gt = cmp.sgt i32 %n, %c0\n\
               br %gt, bb2, bb3\n\
             bb2:\n\
               %w = call @work(%f)\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %ret0 = const i32 0\n\
               ret %ret0\n\
             }}\n"
        );
        let mut m = parse_module(&loop_sroa_mir)?;
        verify_module(&m)?;
        let before = interpret(&m, "main", &[])
            .map_err(|e| format!("R-7(c) before: {e}"))?
            .value
            .as_signed_int();
        ensure(
            before == Some(0),
            format!("R-7(c) baseline expected 0, got {before:?}"),
        )?;
        let _ = run_pass(&mut m, PassId::Sroa)?;
        verify_module(&m)?;
        let after = interpret(&m, "main", &[])
            .map_err(|e| format!("R-7(c) after: {e}"))?
            .value
            .as_signed_int();
        ensure(
            after == Some(0),
            format!("R-7(c) standalone sroa expected 0, got {after:?}"),
        )?;
    }

    // R-7(d): Standalone `PassId::Inline` hoisting a cold-branch callee with 8 eliminable `ptr`
    // slots must immediately eliminate the cloned slots so 90,000 calls with `cond = false` do
    // not trap on `ALLOC_META_BYTES`.
    {
        let mut ptr_slots = String::new();
        let mut ptr_body = String::new();
        for i in 0..8 {
            writeln!(ptr_slots, "  slot %p{i}: ptr")?;
            writeln!(ptr_body, "  %a{i} = stack_addr %p{i}")?;
            writeln!(ptr_body, "  store ptr %nullp, %a{i}")?;
            writeln!(ptr_body, "  %v{i} = load ptr, %a{i}")?;
        }
        let inline_standalone_mir = format!(
            "layout little ptr=8/8 int=8 f128=16\n\
             func internal @helper_ptrs() -> i32 !attrs(inline=always) {{\n\
             {ptr_slots}\
             bb0:\n\
               %nullp = const null\n\
             {ptr_body}\
               %eq = cmp.eq ptr %v0, %v7\n\
               %r = zext %eq to i32\n\
               ret %r\n\
             }}\n\
             func internal @caller(%cond: i1) -> i32 !attrs(inline=never) {{\n\
             bb0(%cond: i1):\n\
               br %cond, bb1, bb2\n\
             bb1:\n\
               %h = call @helper_ptrs()\n\
               ret %h\n\
             bb2:\n\
               %z = const i32 0\n\
               ret %z\n\
             }}\n\
             func external @main() -> i32 {{\n\
             bb0:\n\
               %n0 = const i32 90000\n\
               %f = const i1 0\n\
               jump bb1(%n0)\n\
             bb1(%n: i32):\n\
               %c0 = const i32 0\n\
               %gt = cmp.sgt i32 %n, %c0\n\
               br %gt, bb2, bb3\n\
             bb2:\n\
               %w = call @caller(%f)\n\
               %c1 = const i32 1\n\
               %next = sub i32 %n, %c1\n\
               jump bb1(%next)\n\
             bb3:\n\
               %t = const i1 1\n\
               %last = call @caller(%t)\n\
               ret %last\n\
             }}\n"
        );
        let mut m = parse_module(&inline_standalone_mir)?;
        verify_module(&m)?;
        let before = interpret(&m, "main", &[])
            .map_err(|e| format!("R-7(d) before: {e}"))?
            .value
            .as_signed_int();
        ensure(
            before == Some(1),
            format!("R-7(d) baseline expected 1, got {before:?}"),
        )?;
        let _ = run_pass(&mut m, PassId::Inline)?;
        verify_module(&m)?;
        let caller = m
            .funcs()
            .find(|(_, f)| m.resolve(f.name).ok() == Some("caller"))
            .map(|(_, f)| f)
            .ok_or("missing @caller")?;
        ensure(
            caller.slots.is_empty(),
            format!(
                "R-7(d) standalone PassId::Inline must eliminate cold-branch cloned slots, found {}",
                caller.slots.len()
            ),
        )?;
        let after = interpret(&m, "main", &[])
            .map_err(|e| format!("R-7(d) after: {e}"))?
            .value
            .as_signed_int();
        ensure(
            after == Some(1),
            format!("R-7(d) standalone inline expected 1, got {after:?}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 2 MIR opt and interpreter regressions R-10, R-11, and R-12"
)]
fn review_batch5_round2_opt_and_interp_regressions() -> TestResult {
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicUsize, Ordering};

    // R-10: `PassId::Licm` must not hoist non-scalar `InstKind::Copy` out of a zero-trip inner
    // loop, which would pin the strong count of a 40 MiB union `TrackedValue` across outer-loop
    // backedges and introduce a `"host memory budget exceeded"` trap under `InterpConfig::default`.
    {
        let licm_copy_mir = "\
            layout little ptr=8/8 int=8 f128=16
            global internal @BIG: union \"Big\" { \"a\": [i8; 41943040], \"b\": i32 } = zero union \"Big\" { \"a\": [i8; 41943040], \"b\": i32 }
            func external @main() -> i32 {
            bb0:
              %pg = global_addr @BIG
              %c0 = const i32 0
              %c1 = const i32 1
              %c3 = const i32 3
              %f = const i1 0
              jump bb_outer(%c0)
            bb_outer(%i: i32):
              %lt = cmp.slt i32 %i, %c3
              br %lt, bb_outer_body, bb_exit
            bb_outer_body:
              %big = load union \"Big\" { \"a\": [i8; 41943040], \"b\": i32 }, %pg
              jump bb_inner_pre
            bb_inner_pre:
              jump bb_inner_hdr(%c0)
            bb_inner_hdr(%j: i32):
              br %f, bb_inner_body, bb_outer_latch
            bb_inner_body:
              %cp = copy %big
              %jn = add i32 %j, %c1
              jump bb_inner_hdr(%jn)
            bb_outer_latch:
              %in = add i32 %i, %c1
              jump bb_outer(%in)
            bb_exit:
              ret %c0
            }
        ";
        let mut m = parse_module(licm_copy_mir)?;
        verify_module(&m)?;
        let before = interpret(&m, "main", &[])
            .map_err(|e| format!("R-10 baseline: {e}"))?
            .value
            .as_signed_int();
        ensure(
            before == Some(0),
            format!("R-10 baseline expected 0, got {before:?}"),
        )?;

        let _ = run_pass(&mut m, PassId::Licm)?;
        verify_module(&m)?;
        let main_fn = m
            .funcs()
            .find(|(_, f)| m.resolve(f.name).ok() == Some("main"))
            .map(|(_, f)| f)
            .ok_or("missing @main")?;
        let pre_has_copy = main_fn
            .blocks
            .iter()
            .find(|(_, bb)| bb.name.and_then(|s| m.resolve(s).ok()) == Some("bb_inner_pre"))
            .is_some_and(|(_, bb)| {
                bb.insts
                    .iter()
                    .any(|&iid| matches!(main_fn.inst(iid).kind, InstKind::Copy(_)))
            });
        ensure(
            !pre_has_copy,
            "R-10 PassId::Licm must not hoist non-scalar Copy into bb_inner_pre",
        )?;
        let after = interpret(&m, "main", &[])
            .map_err(|e| format!("R-10 after Licm: {e}"))?
            .value
            .as_signed_int();
        ensure(
            after == Some(0),
            format!("R-10 after Licm expected 0, got {after:?}"),
        )?;
    }

    // R-11(a): Looped `main()` calling `helper()` 10,000 times where `helper()` has 100 unused
    // scalar slots traps at O0 via cumulative `ALLOC_META_BYTES`; O1 and O2 must preserve the trap
    // (both with `inline=never` and with default inline hint).
    {
        let mut slots = String::new();
        for i in 0..100 {
            writeln!(slots, "  slot %s{i}: i32")?;
        }
        for attrs in [" !attrs(inline=never)", ""] {
            let loop_trap_mir = format!(
                "layout little ptr=8/8 int=8 f128=16\n\
                 func internal @helper() -> i32{attrs} {{\n\
                 {slots}\
                 bb0:\n\
                   %z = const i32 0\n\
                   ret %z\n\
                 }}\n\
                 func external @main() -> i32 {{\n\
                 bb0:\n\
                   %n0 = const i32 10000\n\
                   %c0 = const i32 0\n\
                   %c1 = const i32 1\n\
                   jump bb1(%n0)\n\
                 bb1(%n: i32):\n\
                   %gt = cmp.sgt i32 %n, %c0\n\
                   br %gt, bb2, bb3\n\
                 bb2:\n\
                   %w = call @helper()\n\
                   %next = sub i32 %n, %c1\n\
                   jump bb1(%next)\n\
                 bb3:\n\
                   ret %c0\n\
                 }}\n"
            );
            for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
                let mut m = parse_module(&loop_trap_mir)?;
                verify_module(&m)?;
                let _ = optimize(&mut m, lvl)?;
                verify_module(&m)?;
                let res = interpret(&m, "main", &[]);
                ensure(
                    res.is_err(),
                    format!(
                        "R-11(a) attrs={attrs:?} must preserve ALLOC_META_BYTES trap at {lvl:?}, got {res:?}"
                    ),
                )?;
            }
        }
    }

    // R-11(b): `ReturnCall` self-loop at depth 1 with unused slots traps on `ALLOC_META_BYTES`
    // before fuel exhaustion; O1 and O2 must preserve the trap.
    {
        let mut slots = String::new();
        for i in 0..10 {
            writeln!(slots, "  slot %s{i}: i8")?;
        }
        let rc_trap_mir = format!(
            "layout little ptr=8/8 int=8 f128=16\n\
             func external @main(%n: i32) -> i32 {{\n\
             {slots}\
             bb0(%n: i32):\n\
               %c0 = const i32 0\n\
               %gt = cmp.sgt i32 %n, %c0\n\
               br %gt, bb1, bb2\n\
             bb1:\n\
               %c1 = const i32 1\n\
               %m = sub i32 %n, %c1\n\
               return_call @main(%m)\n\
             bb2:\n\
               ret %c0\n\
             }}\n"
        );
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(&rc_trap_mir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res = interpret(
                &m,
                "main",
                &[InterpValue::Int {
                    bits: IntBits::I32,
                    value: 80_000,
                }],
            );
            ensure(
                res.is_err(),
                format!(
                    "R-11(b) ReturnCall loop must preserve ALLOC_META_BYTES trap at {lvl:?}, got {res:?}"
                ),
            )?;
        }
    }

    // R-11(c): Standalone `PassId::Sroa` on an exported entry function with NO intra-module
    // callers and a multi-field promotable struct slot must immediately eliminate newly split
    // field slots so repeated host `MirInterpreter::call` invocations do not newly trap.
    {
        let s8_ty = "struct \"S8\" { \"f0\": i32, \"f1\": i32, \"f2\": i32, \"f3\": i32, \"f4\": i32, \"f5\": i32, \"f6\": i32, \"f7\": i32 }";
        let entry_sroa_mir = format!(
            "layout little ptr=8/8 int=8 f128=16\n\
             func external @entry(%flag: i1) -> i32 {{\n\
               slot %s: {s8_ty}\n\
             bb0(%flag: i1):\n\
               br %flag, bb_use, bb_ret\n\
             bb_use:\n\
               %sp = stack_addr %s\n\
               %z = const i32 0\n\
               %p0 = field_addr %sp, {s8_ty}, 0\n\
               store i32 %z, %p0\n\
               %p1 = field_addr %sp, {s8_ty}, 1\n\
               store i32 %z, %p1\n\
               %p2 = field_addr %sp, {s8_ty}, 2\n\
               store i32 %z, %p2\n\
               %p3 = field_addr %sp, {s8_ty}, 3\n\
               store i32 %z, %p3\n\
               %p4 = field_addr %sp, {s8_ty}, 4\n\
               store i32 %z, %p4\n\
               %p5 = field_addr %sp, {s8_ty}, 5\n\
               store i32 %z, %p5\n\
               %p6 = field_addr %sp, {s8_ty}, 6\n\
               store i32 %z, %p6\n\
               %p7 = field_addr %sp, {s8_ty}, 7\n\
               store i32 %z, %p7\n\
               jump bb_ret\n\
             bb_ret:\n\
               %r = const i32 0\n\
               ret %r\n\
             }}\n"
        );
        let mut m = parse_module(&entry_sroa_mir)?;
        verify_module(&m)?;
        let _ = run_pass(&mut m, PassId::Sroa)?;
        verify_module(&m)?;
        let entry_fn = m
            .funcs()
            .find(|(_, f)| m.resolve(f.name).ok() == Some("entry"))
            .map(|(_, f)| f)
            .ok_or("missing @entry")?;
        ensure(
            entry_fn.slots.is_empty(),
            format!(
                "R-11(c) standalone PassId::Sroa on callerless entry must eliminate split fields, found {} slots",
                entry_fn.slots.len()
            ),
        )?;
        let mut interp = stratum_mir::MirInterpreter::new(&m, InterpConfig::default())?;
        let arg = [InterpValue::Int {
            bits: IntBits::I1,
            value: 0,
        }];
        for _ in 0..1000 {
            let res = interp.call_by_name("entry", &arg)?;
            ensure(
                res.value.as_signed_int() == Some(0),
                "R-11(c) repeated host entry call must return 0",
            )?;
        }
    }

    // R-12: `MirInterpreter::call` must enforce `max_steps` on declaration-only external calls
    // (before invoking the host handler) and `max_call_depth == 0` on all entry calls.
    {
        struct CountingHandler<'a>(&'a AtomicUsize);
        impl ExternCallHandler for CountingHandler<'_> {
            fn call(
                &mut self,
                _module: &MirModule,
                _name: &str,
                _args: &[InterpValue],
                _mem: &mut InterpMemory,
            ) -> stratum_mir::Result<InterpValue> {
                self.0.fetch_add(1, Ordering::Relaxed);
                Ok(InterpValue::Int {
                    bits: IntBits::I32,
                    value: 7,
                })
            }
        }

        let ext_and_def_mir = "\
            declare external @ext() -> i32
            func external @main() -> i32 {
            bb0:
              %c = const i32 42
              ret %c
            }
        ";
        let m = parse_module(ext_and_def_mir)?;
        verify_module(&m)?;

        // (a) `max_steps: 0` on declaration must trap with fuel exhaustion and never invoke handler.
        let calls = AtomicUsize::new(0);
        let cfg_zero_steps = InterpConfig {
            max_steps: 0,
            ..InterpConfig::default()
        };
        let mut interp =
            stratum_mir::MirInterpreter::with_handler(&m, cfg_zero_steps, CountingHandler(&calls))?;
        let err = interp.call_by_name("ext", &[]);
        ensure(
            err.is_err(),
            format!("R-12 expected fuel exhaustion for ext with max_steps=0, got {err:?}"),
        )?;
        ensure(
            calls.load(Ordering::Relaxed) == 0,
            "R-12 host callback must not run when max_steps == 0",
        )?;

        // (b) `max_steps: 1` on declaration invokes handler once and returns `steps == 1`.
        let cfg_one_step = InterpConfig {
            max_steps: 1,
            ..InterpConfig::default()
        };
        let mut interp_ok =
            stratum_mir::MirInterpreter::with_handler(&m, cfg_one_step, CountingHandler(&calls))?;
        let res_ok = interp_ok.call_by_name("ext", &[])?;
        ensure(
            res_ok.value.as_signed_int() == Some(7) && res_ok.steps == 1,
            format!("R-12 expected value=7, steps=1, got {res_ok:?}"),
        )?;
        ensure(
            calls.load(Ordering::Relaxed) == 1,
            "R-12 host callback must run once when max_steps == 1",
        )?;

        // (c) `max_call_depth: 0` must trap on both defined `@main` and declaration `@ext`.
        let cfg_zero_depth = InterpConfig {
            max_call_depth: 0,
            ..InterpConfig::default()
        };
        let mut interp_depth =
            stratum_mir::MirInterpreter::with_handler(&m, cfg_zero_depth, CountingHandler(&calls))?;
        for entry in ["main", "ext"] {
            let err = interp_depth.call_by_name(entry, &[]);
            match err {
                Err(Error::Interp(msg)) if msg.contains("maximum call depth (0) exceeded") => {}
                other => {
                    return Err(format!(
                        "R-12 expected maximum call depth (0) exceeded for {entry}, got {other:?}"
                    )
                    .into());
                }
            }
        }
        ensure(
            calls.load(Ordering::Relaxed) == 1,
            "R-12 host callback must not run when max_call_depth == 0",
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 3 interpreter const_eval/call-depth (R-12, R-13) and TCO budget preservation (R-14)"
)]
fn review_batch5_round3_interp_and_tco_regressions() -> TestResult {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use stratum_mir::{ExternCallHandler, InterpMemory, InterpValue, MirModule, PassId, run_pass};

    struct CountingExt<'a>(&'a AtomicUsize);
    impl ExternCallHandler for CountingExt<'_> {
        fn call(
            &mut self,
            _module: &MirModule,
            _name: &str,
            _args: &[InterpValue],
            _mem: &mut InterpMemory,
        ) -> stratum_mir::Result<InterpValue> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(InterpValue::int(IntBits::I32, 99))
        }
    }

    // R-12: Unverified MIR executing invalid integer casts or arithmetic/cmp on struct aggregates
    // must return `Error::Interp` instead of silently fabricating values.
    for bad_mir in [
        "func external @main() -> i32 {\nbb0:\n  %a = const i8 255\n  %b = trunc %a to i32\n  ret %b\n}",
        "func external @main() -> i8 {\nbb0:\n  %a = const i32 4660\n  %b = sext %a to i8\n  ret %b\n}",
        "func external @main() -> i32 {\nbb0:\n  %s = const zero struct { \"a\": i32, \"b\": i32 }\n  %c = cmp.eq struct { \"a\": i32, \"b\": i32 } %s, %s\n  %z = const i32 0\n  ret %z\n}",
        "func external @main() -> i32 {\nbb0:\n  %s = const zero struct { \"a\": i32, \"b\": i32 }\n  %a = add struct { \"a\": i32, \"b\": i32 } %s, %s\n  %z = const i32 0\n  ret %z\n}",
    ] {
        let m = parse_module(bad_mir)?;
        let res = interpret(&m, "main", &[]);
        ensure(
            matches!(res, Err(Error::Interp(_))),
            format!("R-12 unverified MIR `{bad_mir}` must return Error::Interp, got {res:?}"),
        )?;
    }

    // R-13: `max_call_depth` must be enforced BEFORE invoking declaration-only external functions
    // in both `InstKind::Call` and `Terminator::Invoke`.
    {
        let call_ext_mir = "\
            declare external @ext() -> i32
            func external @main_call() -> i32 {
            bb0:
              %r = call @ext()
              ret %r
            }
            func external @main_invoke() -> i32 {
            bb0:
              invoke @ext() -> bb1 unwind bb2
            bb1(%v: i32):
              ret %v
            bb2(%e: ptr, %sel: i32):
              %z = const i32 0
              ret %z
            }
        ";
        let m = parse_module(call_ext_mir)?;
        verify_module(&m)?;

        let calls = AtomicUsize::new(0);
        let cfg_depth1 = InterpConfig {
            max_call_depth: 1,
            ..InterpConfig::default()
        };
        for entry in ["main_call", "main_invoke"] {
            let mut interp =
                stratum_mir::MirInterpreter::with_handler(&m, cfg_depth1, CountingExt(&calls))?;
            let err = interp.call_by_name(entry, &[]);
            match err {
                Err(Error::Interp(msg)) if msg.contains("maximum call depth (1) exceeded") => {}
                other => {
                    return Err(format!(
                        "R-13 expected max_call_depth (1) trap for {entry}, got {other:?}"
                    )
                    .into());
                }
            }
        }
        ensure(
            calls.load(Ordering::Relaxed) == 0,
            "R-13 extern handler must not execute when max_call_depth is reached",
        )?;

        let cfg_depth2 = InterpConfig {
            max_call_depth: 2,
            ..InterpConfig::default()
        };
        for entry in ["main_call", "main_invoke"] {
            let mut interp =
                stratum_mir::MirInterpreter::with_handler(&m, cfg_depth2, CountingExt(&calls))?;
            let res = interp.call_by_name(entry, &[])?;
            ensure(
                res.value.as_signed_int() == Some(99),
                format!("R-13 expected 99 at max_call_depth=2 for {entry}, got {res:?}"),
            )?;
        }
        ensure(
            calls.load(Ordering::Relaxed) == 2,
            "R-13 extern handler must execute twice at max_call_depth=2",
        )?;
    }

    // R-14: `run_tco` must preserve O0 frame-memory, virtual-address-space, and external-arg
    // budget traps instead of eliminating them via `ReturnCall`.
    {
        // (a) AVR16 address-space exhaustion: two 20,000-byte slots exceed 28 KiB data limit.
        let avr_src = "\
            layout little ptr=2/1 int=1 f128=1
            func internal @callee() -> i32 {
              slot %s2: [i8; 20000]
            bb0:
              %z = const i32 0
              ret %z
            }
            func external @main() -> i32 {
              slot %s1: [i8; 20000]
            bb0:
              %r = call @callee()
              ret %r
            }
        ";
        let avr_cfg = InterpConfig {
            layout: DataLayout::avr16(),
            ..InterpConfig::default()
        };
        let m_o0 = parse_module(avr_src)?;
        verify_module(&m_o0)?;
        let mut m_o2 = parse_module(avr_src)?;
        let _ = optimize(&mut m_o2, OptLevel::O2)?;
        verify_module(&m_o2)?;
        ensure(
            stratum_mir::MirInterpreter::new(&m_o0, avr_cfg)?
                .call_by_name("main", &[])
                .is_err(),
            "R-14 avr16 O0 must trap on 40 KB live frames",
        )?;
        ensure(
            stratum_mir::MirInterpreter::new(&m_o2, avr_cfg)?
                .call_by_name("main", &[])
                .is_err(),
            "R-14 avr16 O2 must preserve O0 address-space trap instead of TCOing",
        )?;

        // (b) LP64 host-memory exhaustion: two 40 MiB slots exceed default 64 MiB budget.
        let lp64_slots_src = "\
            layout little ptr=8/8 int=8 f128=16
            func internal @callee() -> i32 {
              slot %s2: [i8; 41943040]
            bb0:
              %z = const i32 0
              ret %z
            }
            func external @main() -> i32 {
              slot %s1: [i8; 41943040]
            bb0:
              %r = call @callee()
              ret %r
            }
        ";
        let m_lp0 = parse_module(lp64_slots_src)?;
        let mut m_lp2 = parse_module(lp64_slots_src)?;
        let _ = optimize(&mut m_lp2, OptLevel::O2)?;
        verify_module(&m_lp2)?;
        ensure(
            interpret(&m_lp0, "main", &[]).is_err() && interpret(&m_lp2, "main", &[]).is_err(),
            "R-14 lp64 O2 must preserve 80 MiB > 64 MiB frame-memory trap",
        )?;

        // (c) External declaration receiving 40 MiB aggregate arg traps at O0 (`collect_extern_args`
        // clones to 80 MiB) and must also trap at O2 (TCO must skip non-scalar extern args).
        let ext_agg_src = "\
            layout little ptr=8/8 int=8 f128=16
            declare external @ext([i8; 41943040]) -> i32
            func external @main() -> i32 {
            bb0:
              %z = const zero [i8; 41943040]
              %r = call @ext(%z)
              ret %r
            }
        ";
        let m_ext0 = parse_module(ext_agg_src)?;
        let mut m_ext2 = parse_module(ext_agg_src)?;
        let _ = optimize(&mut m_ext2, OptLevel::O2)?;
        verify_module(&m_ext2)?;
        ensure(
            !m_ext2.dump().contains("return_call"),
            format!(
                "R-14 TCO must skip external declaration call with non-scalar arg:\n{}",
                m_ext2.dump()
            ),
        )?;
        let calls = AtomicUsize::new(0);
        ensure(
            stratum_mir::MirInterpreter::with_handler(
                &m_ext0,
                InterpConfig::default(),
                CountingExt(&calls),
            )?
            .call_by_name("main", &[])
            .is_err(),
            "R-14 extern 40 MiB aggregate arg must trap at O0",
        )?;
        ensure(
            stratum_mir::MirInterpreter::with_handler(
                &m_ext2,
                InterpConfig::default(),
                CountingExt(&calls),
            )?
            .call_by_name("main", &[])
            .is_err(),
            "R-14 extern 40 MiB aggregate arg must still trap at O2",
        )?;

        // (d) Positive control: slotless tail recursion still rewrites to `return_call`.
        let tail_rec_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @fact(%n: i32, %acc: i32) -> i32 {
            bb0(%n: i32, %acc: i32):
              %one = const i32 1
              %le = cmp.sle i32 %n, %one
              br %le, bb1, bb2
            bb1:
              ret %acc
            bb2:
              %n1 = sub i32 %n, %one
              %acc1 = mul i32 %n, %acc
              %r = call @fact(%n1, %acc1)
              ret %r
            }
        ";
        let mut m_rec = parse_module(tail_rec_src)?;
        ensure(
            run_pass(&mut m_rec, PassId::Tco)?,
            "R-14 slotless tail recursion must still be TCO'd",
        )?;
        ensure(
            m_rec.dump().contains("return_call"),
            "R-14 TCO must emit return_call for slotless tail recursion",
        )?;
        verify_module(&m_rec)?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 4 MIR SROA slot-pruning and TCO live-value/variadic trap-preservation regressions"
)]
fn review_batch5_round4_sroa_and_tco_regressions() -> TestResult {
    // R-1: `prune_unused_slots_inner_with_graph` must drop freshly split SROA field slots under
    // `SlotPrunePolicy::NewlyCreatedSlots` even when the field's natural alignment exceeds the
    // packed struct's remaining address-space headroom.
    {
        // 16-bit layout with `max_int_align = 8`: `data_base = 0x0100`, `align_floor = 2`,
        // `gap = 2`, `data_limit = 0x6fff`. Global `@pad` (28400 bytes) leaves cursor at `0x6ff2`.
        // `%Packed` has size 9, align 1 (`0x6ff2..0x6ffb <= 0x6fff`), whereas split `i64` field
        // has align 8 (`align_up(0x6ff2, 8) + 8 = 0x7000 > 0x6fff`).
        let packed_16_src = "\
            layout little ptr=2/2 int=8 f128=16
            global internal @pad: [i8; 28400] = zero [i8; 28400]
            func external @main() -> i64 {
              slot %s: packed struct { i8, i64 }
            bb0:
              %p = stack_addr %s
              %pa = field_addr %p, packed struct { i8, i64 }, 0
              %pb = field_addr %p, packed struct { i8, i64 }, 1
              %va = const i8 7
              %vb = const i64 42
              store i8 %va, %pa
              store i64 %vb, %pb
              %la = load i8, %pa
              %lb = load i64, %pb
              %la64 = zext %la to i64
              %sum = add i64 %la64, %lb
              ret %sum
            }
        ";
        let tight_16_layout = DataLayout {
            endian: stratum_mir::Endian::Little,
            pointer_bytes: 2,
            pointer_align: 2,
            max_int_align: 8,
            f128_align: 16,
        };
        let cfg_16 = InterpConfig {
            layout: tight_16_layout,
            ..InterpConfig::default()
        };

        let m_o0 = parse_module(packed_16_src)?;
        verify_module(&m_o0)?;
        let v_o0 = stratum_mir::MirInterpreter::new(&m_o0, cfg_16)?
            .call_by_name("main", &[])?
            .value
            .as_signed_int();
        ensure(
            v_o0 == Some(49),
            format!("R-1 O0 expected 49, got {v_o0:?}"),
        )?;

        let mut m_sroa = parse_module(packed_16_src)?;
        let _ = run_pass(&mut m_sroa, PassId::Sroa)?;
        verify_module(&m_sroa)?;
        let main_fid = m_sroa.find_func("main").ok_or("missing main")?;
        ensure(
            m_sroa.func(main_fid).slots.is_empty(),
            format!(
                "R-1 SROA must prune promoted over-aligned field slots:\n{}",
                m_sroa.dump()
            ),
        )?;
        let v_sroa = stratum_mir::MirInterpreter::new(&m_sroa, cfg_16)?
            .call_by_name("main", &[])?
            .value
            .as_signed_int();
        ensure(
            v_sroa == Some(49),
            format!("R-1 SROA expected 49, got {v_sroa:?}"),
        )?;

        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m_opt = parse_module(packed_16_src)?;
            let _ = optimize(&mut m_opt, lvl)?;
            verify_module(&m_opt)?;
            let v_opt = stratum_mir::MirInterpreter::new(&m_opt, cfg_16)?
                .call_by_name("main", &[])?
                .value
                .as_signed_int();
            ensure(
                v_opt == Some(49),
                format!("R-1 {lvl:?} expected 49, got {v_opt:?}"),
            )?;
        }

        // Target-neutral (`None`) layout variant: `pointer_bytes = 1` in safety checks gives
        // `data_base = 0x10`, `gap = 1`, `data_limit = 0x6f`; `@pad` of 80 bytes lands cursor at
        // `0x61`, where `packed struct { i8, i64 }` fits (`0x61 + 9 = 0x6a <= 0x6f`) while `i64`
        // (align 8 under `worst_case_upper_bound`) fails `slot_alloc_is_proven_safe`
        // (`0x68 + 8 = 0x70 > 0x6f`).
        let packed_neutral_src = "\
            global internal @pad: [i8; 80] = zero [i8; 80]
            func external @main() -> i64 {
              slot %s: packed struct { i8, i64 }
            bb0:
              %p = stack_addr %s
              %pa = field_addr %p, packed struct { i8, i64 }, 0
              %pb = field_addr %p, packed struct { i8, i64 }, 1
              %va = const i8 5
              %vb = const i64 37
              store i8 %va, %pa
              store i64 %vb, %pb
              %la = load i8, %pa
              %lb = load i64, %pb
              %la64 = zext %la to i64
              %sum = add i64 %la64, %lb
              ret %sum
            }
        ";
        let neutral_1b_cfg = InterpConfig {
            layout: DataLayout {
                endian: stratum_mir::Endian::Little,
                pointer_bytes: 1,
                pointer_align: 1,
                max_int_align: 8,
                f128_align: 16,
            },
            ..InterpConfig::default()
        };
        let neutral_baseline = parse_module(packed_neutral_src)?;
        let mut neutral_sroa = parse_module(packed_neutral_src)?;
        let _ = run_pass(&mut neutral_sroa, PassId::Sroa)?;
        verify_module(&neutral_sroa)?;
        let n_main_fid = neutral_sroa.find_func("main").ok_or("missing main")?;
        ensure(
            neutral_sroa.func(n_main_fid).slots.is_empty(),
            format!(
                "R-1 target-neutral SROA must prune promoted field slots:\n{}",
                neutral_sroa.dump()
            ),
        )?;
        let neutral_baseline_val =
            stratum_mir::MirInterpreter::new(&neutral_baseline, neutral_1b_cfg)?
                .call_by_name("main", &[])?
                .value
                .as_signed_int();
        let neutral_sroa_val = stratum_mir::MirInterpreter::new(&neutral_sroa, neutral_1b_cfg)?
            .call_by_name("main", &[])?
            .value
            .as_signed_int();
        ensure(
            neutral_baseline_val == Some(42) && neutral_sroa_val == Some(42),
            format!("R-1 target-neutral O0={neutral_baseline_val:?} SROA={neutral_sroa_val:?}"),
        )?;
    }

    // R-2: `run_tco_with_graph` must bail out when the caller holds live non-scalar SSA values,
    // non-scalar block parameters, or variadic arguments so `ReturnCall` cannot silence `O0`
    // host-memory budget traps by freeing `live_value_bytes` early.
    for (label, src) in [
        (
            "R-2(a) live non-scalar SSA value",
            "\
            layout little ptr=8/8 int=8 f128=16
            func internal @callee() -> i32 {
            bb0:
              %u = const zero union { [i8; 40000000] }
              %r = const i32 7
              ret %r
            }
            func external @main() -> i32 {
            bb0:
              %u = const zero union { [i8; 40000000] }
              %r = call @callee()
              ret %r
            }
            ",
        ),
        (
            "R-2(b) non-scalar block parameter",
            "\
            layout little ptr=8/8 int=8 f128=16
            func internal @callee() -> i32 {
            bb0:
              %u = const zero union { [i8; 40000000] }
              %r = const i32 7
              ret %r
            }
            func internal @pcaller(%arg: union { [i8; 40000000] }) -> i32 {
            bb0(%arg: union { [i8; 40000000] }):
              %r = call @callee()
              ret %r
            }
            func external @main() -> i32 {
            bb0:
              %u = const zero union { [i8; 40000000] }
              %r = call @pcaller(%u)
              ret %r
            }
            ",
        ),
        (
            "R-2(c) variadic caller",
            "\
            layout little ptr=8/8 int=8 f128=16
            func internal @callee() -> i32 {
            bb0:
              %u = const zero union { [i8; 40000000] }
              %r = const i32 7
              ret %r
            }
            func internal @vcaller(%n: i32, ...) -> i32 {
            bb0(%n: i32):
              %r = call @callee()
              ret %r
            }
            func external @main() -> i32 {
            bb0:
              %n = const i32 1
              %u = const zero union { [i8; 40000000] }
              %r = call @vcaller(%n, %u)
              ret %r
            }
            ",
        ),
    ] {
        let baseline = parse_module(src)?;
        let mut with_tco = parse_module(src)?;
        let _ = run_pass(&mut with_tco, PassId::Tco)?;
        verify_module(&with_tco)?;
        let mut with_o2 = parse_module(src)?;
        let _ = optimize(&mut with_o2, OptLevel::O2)?;
        verify_module(&with_o2)?;
        ensure(
            !with_tco.dump().contains("return_call") && !with_o2.dump().contains("return_call"),
            format!(
                "{label}: TCO must not emit return_call:\n{}",
                with_o2.dump()
            ),
        )?;
        ensure(
            interpret(&baseline, "main", &[]).is_err()
                && interpret(&with_tco, "main", &[]).is_err()
                && interpret(&with_o2, "main", &[]).is_err(),
            format!("{label}: O0, Tco, and O2 must all preserve host memory budget trap"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 5 round 5 MIR optimizer budget retention (R-7, R-8), va_end frame ownership (R-9), and unverified ill-typed MIR traps (R-10)"
)]
fn review_batch5_round5_opt_budget_va_and_unverified_interp_regressions() -> TestResult {
    // R-7: Non-scalar `InstKind::Copy` must not be deleted by `dce` or deduplicated by `gvn`
    // because its SSA slot retains `live_value_bytes` across loop backedges.
    {
        let src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %c0 = const i32 0
              %c1 = const i32 1
              %c2 = const i32 2
              jump bb1(%c0)
            bb1(%i: i32):
              %cond = cmp.slt i32 %i, %c2
              br %cond, bb2, bb3
            bb2:
              %big = const zero union { [i8; 40000000] }
              %dup = copy %big
              %next = add i32 %i, %c1
              jump bb1(%next)
            bb3:
              ret %c0
            }
        ";
        let m0 = roundtrip_and_verify(&parse_module(src)?)?;
        let mut m_dce = parse_module(src)?;
        let _ = run_pass(&mut m_dce, PassId::Dce)?;
        verify_module(&m_dce)?;
        let mut m_gvn = parse_module(src)?;
        let _ = run_pass(&mut m_gvn, PassId::Gvn)?;
        verify_module(&m_gvn)?;
        let mut m_o1 = parse_module(src)?;
        let _ = optimize(&mut m_o1, OptLevel::O1)?;
        verify_module(&m_o1)?;
        let mut m_o2 = parse_module(src)?;
        let _ = optimize(&mut m_o2, OptLevel::O2)?;
        verify_module(&m_o2)?;
        for (label, m) in [
            ("O0", &m0),
            ("Dce", &m_dce),
            ("Gvn", &m_gvn),
            ("O1", &m_o1),
            ("O2", &m_o2),
        ] {
            let res = interpret(m, "main", &[]);
            ensure(
                matches!(res, Err(Error::Interp(_))),
                format!("R-7 {label} must preserve host memory budget trap, got {res:?}"),
            )?;
        }
    }

    // R-8: `simplify_cfg` (Steps 3 and 5) and `loop_unroll` must not eliminate non-scalar block
    // parameters that retain `live_value_bytes` across backedges.
    {
        // (1) Unused non-scalar loop-header block parameter (SimplifyCfg Step 5).
        let step5_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %c0 = const i32 0
              %c1 = const i32 1
              %c2 = const i32 2
              %init = const zero union { [i8; 40000000] }
              jump bb1(%c0, %init)
            bb1(%i: i32, %hold: union { [i8; 40000000] }):
              %cond = cmp.slt i32 %i, %c2
              br %cond, bb2, bb3
            bb2:
              %big = const zero union { [i8; 40000000] }
              %next = add i32 %i, %c1
              jump bb1(%next, %big)
            bb3:
              ret %c0
            }
        ";
        // (2) Single-predecessor straight-line `bb2 -> bb_hold(%hold: non-scalar)` inside loop
        //     (SimplifyCfg Step 3).
        let step3_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %c0 = const i32 0
              %c1 = const i32 1
              %c2 = const i32 2
              jump bb1(%c0)
            bb1(%i: i32):
              %cond = cmp.slt i32 %i, %c2
              br %cond, bb2, bb4
            bb2:
              %big = const zero union { [i8; 40000000] }
              jump bb3(%big)
            bb3(%hold: union { [i8; 40000000] }):
              %next = add i32 %i, %c1
              jump bb1(%next)
            bb4:
              ret %c0
            }
        ";
        // (3) Counted inner loop with non-scalar header param nested inside an outer loop
        //     (`run_loop_unroll`).
        let unroll_src = "\
            layout little ptr=8/8 int=8 f128=16
            func external @main() -> i32 {
            bb0:
              %c0 = const i32 0
              %c1 = const i32 1
              %c2 = const i32 2
              jump bb_outer(%c0)
            bb_outer(%o: i32):
              %oc = cmp.slt i32 %o, %c2
              br %oc, bb_pre, bb_exit
            bb_pre:
              %big = const zero union { [i8; 40000000] }
              jump bb_hdr(%c0, %big)
            bb_hdr(%i: i32, %hold: union { [i8; 40000000] }):
              %ic = cmp.slt i32 %i, %c2
              br %ic, bb_latch, bb_after
            bb_latch:
              %inext = add i32 %i, %c1
              jump bb_hdr(%inext, %hold)
            bb_after:
              %onext = add i32 %o, %c1
              jump bb_outer(%onext)
            bb_exit:
              ret %c0
            }
        ";
        for (label, src, pass) in [
            ("R-8 Step 5", step5_src, PassId::SimplifyCfg),
            ("R-8 Step 3", step3_src, PassId::SimplifyCfg),
            ("R-8 LoopUnroll", unroll_src, PassId::LoopUnroll),
        ] {
            let m0 = roundtrip_and_verify(&parse_module(src)?)?;
            let mut m_pass = parse_module(src)?;
            let _ = run_pass(&mut m_pass, pass)?;
            verify_module(&m_pass)?;
            let mut m_o1 = parse_module(src)?;
            let _ = optimize(&mut m_o1, OptLevel::O1)?;
            verify_module(&m_o1)?;
            let mut m_o2 = parse_module(src)?;
            let _ = optimize(&mut m_o2, OptLevel::O2)?;
            verify_module(&m_o2)?;
            for (tier, m) in [("O0", &m0), ("pass", &m_pass), ("O1", &m_o1), ("O2", &m_o2)] {
                let res = interpret(m, "main", &[]);
                ensure(
                    matches!(res, Err(Error::Interp(_))),
                    format!("{label} ({tier}) must preserve host memory budget trap, got {res:?}"),
                )?;
            }
        }
    }

    // R-9: Cross-frame `va_end` must trap (C11 §7.16.1.2) so `Frame::va_lists` cannot leak
    // unboundedly or deactivate recycled handles in narrow pointer layouts.
    {
        let cross_frame_va_end = "\
            func external @close_va(%ap: ptr) -> void {
            bb0(%ap: ptr):
              intrinsic @mir.va_end(%ap)
              ret
            }
            func external @outer(%n: i32, ...) -> i32 {
              slot %ap: ptr
            bb0(%n: i32):
              %p = stack_addr %ap
              intrinsic @mir.va_start(%p)
              call @close_va(%p)
              ret %n
            }
            func external @main() -> i32 {
            bb0:
              %c1 = const i32 1
              %r = call @outer(%c1, %c1)
              ret %r
            }
        ";
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = roundtrip_and_verify(&parse_module(cross_frame_va_end)?)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            for dl in [DataLayout::lp64(), DataLayout::avr16()] {
                let cfg = InterpConfig {
                    layout: dl,
                    ..InterpConfig::default()
                };
                let mut interp = stratum_mir::MirInterpreter::new(&m, cfg)?;
                let res = interp.call_by_name("main", &[]);
                ensure(
                    matches!(res, Err(Error::Interp(_))),
                    format!("R-9 cross-frame va_end must trap at {lvl:?} ({dl:?}), got {res:?}"),
                )?;
            }
        }
    }

    // R-10: Executing unverified ill-typed MIR must return `Err(Error::Interp(_))` rather than
    // silently fabricating values.
    {
        // Text-parsed unverified ill-typed MIR cases.
        for (label, bad_mir) in [
            (
                "select null ptr cond",
                "func external @main() -> i32 {\nbb0:\n  %p = const null\n  %a = const i32 1\n  %b = const i32 2\n  %r = select i32 %p, %a, %b\n  ret %r\n}",
            ),
            (
                "select undef ptr cond",
                "func external @main() -> i32 {\nbb0:\n  %p = const undef ptr\n  %a = const i32 1\n  %b = const i32 2\n  %r = select i32 %p, %a, %b\n  ret %r\n}",
            ),
            (
                "select i32 cond",
                "func external @main() -> i32 {\nbb0:\n  %c = const i32 1\n  %a = const i32 1\n  %b = const i32 2\n  %r = select i32 %c, %a, %b\n  ret %r\n}",
            ),
            (
                "br undef ptr cond",
                "func external @main() -> i32 {\nbb0:\n  %p = const undef ptr\n  br %p, bb1, bb2\nbb1:\n  %c1 = const i32 1\n  ret %c1\nbb2:\n  %c2 = const i32 2\n  ret %c2\n}",
            ),
            (
                "br i32 cond",
                "func external @main() -> i32 {\nbb0:\n  %c = const i32 1\n  br %c, bb1, bb2\nbb1:\n  ret %c\nbb2:\n  ret %c\n}",
            ),
            (
                "bitcast struct agg",
                "func external @main() -> i64 {\nbb0:\n  %s = const agg struct { i32, i32 } { i32 1, i32 2 }\n  %r = bitcast %s to i64\n  ret %r\n}",
            ),
            (
                "bitfield.load zero-width",
                "func external @main() -> i32 {\n  slot %s: struct { i32 : 0, i32 }\nbb0:\n  %p = stack_addr %s\n  %r = intrinsic @mir.bitfield.load<struct { i32 : 0, i32 }, 0>(%p) -> i32\n  ret %r\n}",
            ),
            (
                "bitfield.store zero-width",
                "func external @main() -> i32 {\n  slot %s: struct { i32 : 0, i32 }\nbb0:\n  %p = stack_addr %s\n  %c = const i32 1\n  intrinsic @mir.bitfield.store<struct { i32 : 0, i32 }, 0>(%p, %c)\n  ret %c\n}",
            ),
            (
                "bitfield.store wrong value type",
                "func external @main() -> i32 {\n  slot %s: struct { i32 : 4 }\nbb0:\n  %p = stack_addr %s\n  %n = const null\n  intrinsic @mir.bitfield.store<struct { i32 : 4 }, 0>(%p, %n)\n  %z = const i32 0\n  ret %z\n}",
            ),
            (
                "extract_value zero-width bitfield",
                "func external @main() -> i32 {\nbb0:\n  %s = const zero struct { i32 : 0, i32 }\n  %r = extract_value %s, 0\n  ret %r\n}",
            ),
            (
                "insert_value zero-width bitfield",
                "func external @main() -> i32 {\nbb0:\n  %s = const zero struct { i32 : 0, i32 }\n  %c = const i32 1\n  %u = insert_value %s, %c, 0\n  ret %c\n}",
            ),
            (
                "sizeof non-int result",
                "func external @main() -> ptr {\nbb0:\n  %r = sizeof i32 as ptr\n  ret %r\n}",
            ),
            (
                "alignof void target",
                "func external @main() -> i64 {\nbb0:\n  %r = alignof void as i64\n  ret %r\n}",
            ),
            (
                "jump block param arity mismatch",
                "func external @main() -> i32 {\nbb0:\n  jump bb1\nbb1(%x: i32):\n  ret %x\n}",
            ),
            (
                "jump block param type mismatch",
                "func external @main() -> i32 {\nbb0:\n  %p = const null\n  jump bb1(%p)\nbb1(%x: i32):\n  ret %x\n}",
            ),
            (
                "return type mismatch",
                "func external @main() -> i32 {\nbb0:\n  %p = const null\n  ret %p\n}",
            ),
            (
                "void return value",
                "func external @main() -> void {\nbb0:\n  %c = const i32 1\n  ret %c\n}",
            ),
            (
                "non-void empty return",
                "func external @main() -> i32 {\nbb0:\n  ret\n}",
            ),
        ] {
            let m = parse_module(bad_mir)?;
            let res = interpret(&m, "main", &[]);
            ensure(
                matches!(res, Err(Error::Interp(_))),
                format!("R-10 ({label}) must return Error::Interp, got {res:?}"),
            )?;
        }

        // Programmatically constructed unverified ill-typed MIR cases (non-Func sig,
        // entry.params.len() != fixed_count, and malformed AtomicCmpXchg pair result type).
        {
            // (a) Non-Func `f.sig`.
            let mut m = parse_module(
                "func external @main() -> i32 {\nbb0:\n  %c = const i32 0\n  ret %c\n}",
            )?;
            let i32_ty = m.ty_int(IntBits::I32)?;
            let fid = m.find_func("main").ok_or("missing main")?;
            m.func_mut(fid).sig = i32_ty;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                "R-10 non-Func function signature must trap",
            )?;

            // (b) `entry.params.len() != fixed_count`.
            let mut m =
                parse_module("func external @main(%x: i32) -> i32 {\nbb0(%x: i32):\n  ret %x\n}")?;
            let fid = m.find_func("main").ok_or("missing main")?;
            let entry = m.func(fid).entry.ok_or("missing entry")?;
            m.func_mut(fid).block_mut(entry).params.clear();
            ensure(
                matches!(
                    interpret(&m, "main", &[InterpValue::i32(5)]),
                    Err(Error::Interp(_))
                ),
                "R-10 entry.params.len() != fixed_count must trap",
            )?;

            // (c) `extract_value` on a `Vector` aggregate.
            let mut m = parse_module(
                "func external @main() -> i32 {\nbb0:\n  %c = const i32 7\n  %z = const i32 0\n  %v = vec_splat %c, 2\n  %r = vec_extract %v, %z\n  ret %r\n}",
            )?;
            let fid = m.find_func("main").ok_or("missing main")?;
            let vec_val = m
                .func(fid)
                .insts
                .iter()
                .find_map(|(_, inst)| {
                    matches!(inst.kind, InstKind::VecSplat { .. })
                        .then_some(inst.result)
                        .flatten()
                })
                .ok_or("missing vec_splat result")?;
            let extract_iid = m
                .func(fid)
                .insts
                .iter()
                .find_map(|(iid, inst)| {
                    matches!(inst.kind, InstKind::VecExtract { .. }).then_some(iid)
                })
                .ok_or("missing vec_extract")?;
            m.func_mut(fid).inst_mut(extract_iid).kind = InstKind::ExtractValue {
                agg: vec_val,
                index: 0,
            };
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                "R-10 extract_value on Vector aggregate must trap",
            )?;

            // (c) `AtomicCmpXchg` with non-pair result type (`{ i32, i32 }` instead of `{ i32, i1 }`).
            let mut m = parse_module(
                "func external @main() -> i32 {\n  slot %s: i32\nbb0:\n  %p = stack_addr %s\n  %z = const i32 0\n  store i32 %z, %p\n  %r = atomic_cmpxchg seq_cst seq_cst i32 %p, %z, %z\n  ret %z\n}",
            )?;
            let i32_ty = m.ty_int(IntBits::I32)?;
            let bad_pair = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    stratum_mir::StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: None,
                    },
                    stratum_mir::StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: None,
                    },
                ],
                packed: false,
            })?;
            let fid = m.find_func("main").ok_or("missing main")?;
            let cmpxchg_res = m
                .func(fid)
                .insts
                .iter()
                .find_map(|(_, inst)| {
                    matches!(inst.kind, InstKind::AtomicCmpXchg { .. })
                        .then_some(inst.result)
                        .flatten()
                })
                .ok_or("missing cmpxchg result")?;
            m.func_mut(fid)
                .values
                .get_mut(cmpxchg_res)
                .ok_or("missing cmpxchg value")?
                .ty = bad_pair;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                "R-10 AtomicCmpXchg with non-{T, i1} result type must trap",
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch 6 round 1 MIR regressions for R-7 (mem2reg entry back-edge budget), R-8 (invalid DataLayout), R-9 (unverified interp checks), and R-10 (global init type validation)"
)]
fn review_batch6_round1_opt_and_interp_regressions() -> TestResult {
    use stratum_mir::{ConstValue, NoopExternHandler, PointerVal, StructField};

    // R-7: `mem2reg` must not split `entry` blocks with incoming back-edges into `pre_entry`,
    // which would pin large non-scalar entry parameters in `live_value_bytes` and cause spurious
    // OOM traps at O1/O2 for valid MIR that succeeds at O0.
    {
        // 25 MiB union parameter overwritten on the entry-block loop back-edge + promotable i32
        // stack slot storing a non-undef constant so `mem2reg` actively promotes `%tmp`: O0 peak
        // is ~50 MiB (<= 64 MiB default budget).
        let mir = "\
            func external @loop_big(%u: union \"Big\" { \"a\": [i8; 26214400], \"b\": i32 }, %n: i32) -> i32 {
              slot %tmp: i32
            bb0(%u: union \"Big\" { \"a\": [i8; 26214400], \"b\": i32 }, %n: i32):
              %p = stack_addr %tmp
              %c7 = const i32 7
              store i32 %c7, %p
              %v = load i32, %p
              %c0 = const i32 0
              %done = cmp.sle i32 %n, %c0
              br %done, bb_exit, bb_step
            bb_step:
              %next_u = const zero union \"Big\" { \"a\": [i8; 26214400], \"b\": i32 }
              %c1 = const i32 1
              %next_n = sub i32 %n, %c1
              jump bb0(%next_u, %next_n)
            bb_exit:
              ret %v
            }
            func external @main() -> i32 {
            bb0:
              %u0 = const zero union \"Big\" { \"a\": [i8; 26214400], \"b\": i32 }
              %c3 = const i32 3
              return_call @loop_big(%u0, %c3)
            }
        ";
        for level in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(mir)?;
            verify_module(&m)?;
            let _ = optimize(&mut m, level)?;
            verify_module(&m)?;
            let out = interpret(&m, "main", &[])?;
            ensure(
                out.value.as_signed_int() == Some(7),
                format!(
                    "R-7 entry-block back-edge BigUnion loop at {level:?} expected 7, got {:?}",
                    out.value
                ),
            )?;
        }
        // Also verify standalone `PassId::Mem2Reg` directly promotes `%tmp` in `@loop_big`
        // without splitting `entry` or pinning `%u`.
        {
            let mut m = parse_module(mir)?;
            verify_module(&m)?;
            let changed = run_pass(&mut m, PassId::Mem2Reg)?;
            ensure(changed, "R-7 mem2reg must promote %tmp in @loop_big")?;
            verify_module(&m)?;
            let out = interpret(&m, "main", &[])?;
            ensure(
                out.value.as_signed_int() == Some(7),
                "R-7 standalone mem2reg must preserve non-trapping execution of @loop_big",
            )?;
        }
    }

    // R-8: Public `InterpMemory` APIs and `InterpValue` constructors must reject invalid
    // `DataLayout` (`pointer_bytes > 8` or `pointer_bytes == 0`) with `Err(Error::Interp(_))`
    // rather than panicking or silently diverging.
    {
        let mut m =
            parse_module("func external @f() -> i32 {\nbb0:\n  %z = const i32 0\n  ret %z\n}")?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        for bad_layout in [
            DataLayout {
                pointer_bytes: 16,
                ..DataLayout::lp64()
            },
            DataLayout {
                pointer_bytes: 0,
                ..DataLayout::lp64()
            },
            DataLayout {
                pointer_align: 0,
                ..DataLayout::lp64()
            },
        ] {
            let mut mem = InterpMemory::new(bad_layout, true);
            ensure(
                matches!(mem.init_module(&m), Err(Error::Interp(_))),
                "R-8 init_module must reject invalid DataLayout",
            )?;
            ensure(
                matches!(mem.checked_alloc(8, 8, true, true), Err(Error::Interp(_))),
                "R-8 checked_alloc must reject invalid DataLayout",
            )?;
            ensure(
                matches!(
                    mem.load_value(&m, PointerVal::null(), i32_ty),
                    Err(Error::Interp(_))
                ),
                "R-8 load_value must reject invalid DataLayout",
            )?;
            ensure(
                matches!(
                    mem.store_value(&m, PointerVal::null(), &InterpValue::i32(1)),
                    Err(Error::Interp(_))
                ),
                "R-8 store_value must reject invalid DataLayout",
            )?;
            ensure(
                matches!(
                    mem.va_start(&m, PointerVal::null(), vec![InterpValue::i32(1)]),
                    Err(Error::Interp(_))
                ),
                "R-8 va_start must reject invalid DataLayout",
            )?;
            ensure(
                matches!(mem.va_arg(&m, PointerVal::null()), Err(Error::Interp(_))),
                "R-8 va_arg must reject invalid DataLayout",
            )?;
            ensure(
                matches!(
                    mem.va_copy(&m, PointerVal::null(), PointerVal::null()),
                    Err(Error::Interp(_))
                ),
                "R-8 va_copy must reject invalid DataLayout",
            )?;
            ensure(
                matches!(mem.va_end(&m, PointerVal::null()), Err(Error::Interp(_))),
                "R-8 va_end must reject invalid DataLayout",
            )?;
            ensure(
                matches!(
                    InterpValue::zero_for_type(&m, bad_layout, i32_ty),
                    Err(Error::Interp(_))
                ),
                "R-8 zero_for_type must reject invalid DataLayout",
            )?;
            ensure(
                matches!(
                    InterpValue::from_const_value(
                        &m,
                        &mem,
                        &ConstValue::Int {
                            bits: IntBits::I32,
                            value: 1
                        }
                    ),
                    Err(Error::Interp(_))
                ),
                "R-8 from_const_value must reject invalid DataLayout",
            )?;
        }
    }

    // R-9: Unverified ill-typed or use-before-def MIR must trap in `MirInterpreter` instead of
    // silently succeeding or corrupting SSA/memory state.
    {
        // (a) Use-before-def in Store, AtomicStore, and Copy.
        for (label, mir) in [
            (
                "use-before-def store",
                "func external @main() -> i32 {\n  slot %s: i32\nbb0:\n  %p = stack_addr %s\n  %u = const i32 42\n  store i32 %u, %p\n  ret %u\n}",
            ),
            (
                "use-before-def atomic_store",
                "func external @main() -> i32 {\n  slot %s: i32\nbb0:\n  %p = stack_addr %s\n  %u = const i32 42\n  atomic_store seq_cst i32 %u, %p\n  ret %u\n}",
            ),
            (
                "use-before-def copy",
                "func external @main() -> i32 {\nbb0:\n  %u = const i32 42\n  %c = copy %u\n  ret %u\n}",
            ),
        ] {
            let mut m = parse_module(mir)?;
            let fid = m.find_func("main").ok_or("missing main")?;
            let entry = m.func(fid).entry.ok_or("missing entry")?;
            // Swap the last two instructions in `bb0` so the use executes before `%u` is defined.
            let bb = m.func_mut(fid).block_mut(entry);
            let n = bb.insts.len();
            bb.insts.swap(n - 2, n - 1);
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                format!("R-9 {label} must trap"),
            )?;
        }

        // (b) Copy with mismatched operand/result type.
        {
            let mut m = parse_module(
                "func external @main() -> i32 {\nbb0:\n  %x = const i32 7\n  %y = copy %x\n  ret %x\n}",
            )?;
            let i64_ty = m.ty_int(IntBits::I64)?;
            let fid = m.find_func("main").ok_or("missing main")?;
            let copy_res = m
                .func(fid)
                .insts
                .iter()
                .find_map(|(_, inst)| {
                    matches!(inst.kind, InstKind::Copy(_))
                        .then_some(inst.result)
                        .flatten()
                })
                .ok_or("missing copy result")?;
            m.func_mut(fid)
                .values
                .get_mut(copy_res)
                .ok_or("missing copy value")?
                .ty = i64_ty;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                "R-9 copy with mismatched operand/result type must trap",
            )?;
        }

        // (c) AtomicLoad and AtomicStore on non-scalar aggregate types.
        for (label, mir) in [
            (
                "non-scalar atomic_load",
                "func external @main() -> i32 {\n  slot %s: struct \"P\" { \"a\": i32 }\nbb0:\n  %p = stack_addr %s\n  %z = const zero struct \"P\" { \"a\": i32 }\n  store struct \"P\" { \"a\": i32 } %z, %p\n  %v = atomic_load seq_cst struct \"P\" { \"a\": i32 }, %p\n  %r = const i32 0\n  ret %r\n}",
            ),
            (
                "non-scalar atomic_store",
                "func external @main() -> i32 {\n  slot %s: struct \"P\" { \"a\": i32 }\nbb0:\n  %p = stack_addr %s\n  %z = const zero struct \"P\" { \"a\": i32 }\n  atomic_store seq_cst struct \"P\" { \"a\": i32 } %z, %p\n  %r = const i32 0\n  ret %r\n}",
            ),
        ] {
            let m = parse_module(mir)?;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                format!("R-9 {label} must trap"),
            )?;
        }

        // (d) Mismatched intrinsic result type (`popcnt(i32) -> i64`).
        {
            let m = parse_module(
                "func external @main() -> i32 {\nbb0:\n  %x = const i32 7\n  %p = intrinsic @mir.popcnt(%x) -> i64\n  %r = const i32 0\n  ret %r\n}",
            )?;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                "R-9 intrinsic with mismatched result type must trap",
            )?;
        }

        // (e) `va_arg` with extra argument or mismatched result type.
        for (label, mir) in [
            (
                "va_arg extra arg",
                "func internal @v(%n: i32, ...) -> i32 {\n  slot %ap: ptr\nbb0(%n: i32):\n  %p = stack_addr %ap\n  intrinsic @mir.va_start(%p)\n  %x = intrinsic @mir.va_arg<i32>(%p, %n) -> i32\n  intrinsic @mir.va_end(%p)\n  ret %x\n}\nfunc external @main() -> i32 {\nbb0:\n  %c1 = const i32 1\n  %r = call @v(%c1, %c1)\n  ret %r\n}",
            ),
            (
                "va_arg mismatched result type",
                "func internal @v(%n: i32, ...) -> i32 {\n  slot %ap: ptr\nbb0(%n: i32):\n  %p = stack_addr %ap\n  intrinsic @mir.va_start(%p)\n  %x = intrinsic @mir.va_arg<i32>(%p) -> i64\n  intrinsic @mir.va_end(%p)\n  ret %n\n}\nfunc external @main() -> i32 {\nbb0:\n  %c1 = const i32 1\n  %r = call @v(%c1, %c1)\n  ret %r\n}",
            ),
        ] {
            let m = parse_module(mir)?;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                format!("R-9 {label} must trap"),
            )?;
        }

        // (f) Void intrinsics with extra args, non-void result, or non-i8 memset fill value.
        for (label, mir) in [
            (
                "memset non-i8 fill",
                "func external @main() -> i32 {\n  slot %buf: [i8; 4]\nbb0:\n  %p = stack_addr %buf\n  %fill = const i32 65\n  %len = const i64 4\n  intrinsic @mir.memset(%p, %fill, %len)\n  %r = const i32 0\n  ret %r\n}",
            ),
            (
                "memset extra arg",
                "func external @main() -> i32 {\n  slot %buf: [i8; 4]\nbb0:\n  %p = stack_addr %buf\n  %fill = const i8 65\n  %len = const i64 4\n  intrinsic @mir.memset(%p, %fill, %len, %len)\n  %r = const i32 0\n  ret %r\n}",
            ),
            (
                "memcpy non-void result",
                "func external @main() -> i32 {\n  slot %a: [i8; 4]\n  slot %b: [i8; 4]\nbb0:\n  %pa = stack_addr %a\n  %pb = stack_addr %b\n  %z = const zero [i8; 4]\n  store [i8; 4] %z, %pb\n  %len = const i64 4\n  %bad = intrinsic @mir.memcpy(%pa, %pb, %len) -> i32\n  %r = const i32 0\n  ret %r\n}",
            ),
            (
                "va_start extra arg",
                "func internal @v(%n: i32, ...) -> i32 {\n  slot %ap: ptr\nbb0(%n: i32):\n  %p = stack_addr %ap\n  intrinsic @mir.va_start(%p, %n)\n  ret %n\n}\nfunc external @main() -> i32 {\nbb0:\n  %c1 = const i32 1\n  %r = call @v(%c1, %c1)\n  ret %r\n}",
            ),
        ] {
            let m = parse_module(mir)?;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                format!("R-9 {label} must trap"),
            )?;
        }

        // (g) Explicit non-power-of-two / zero alignments on Load, Store, and Alloca.
        {
            let mut m = parse_module(
                "func external @main() -> i32 {\n  slot %s: i32\nbb0:\n  %p = stack_addr %s\n  %z = const i32 1\n  store i32 %z, %p\n  %v = load i32, %p\n  ret %v\n}",
            )?;
            let fid = m.find_func("main").ok_or("missing main")?;
            let load_iid = m
                .func(fid)
                .insts
                .iter()
                .find_map(|(iid, inst)| matches!(inst.kind, InstKind::Load { .. }).then_some(iid))
                .ok_or("missing load")?;
            if let InstKind::Load { flags, .. } = &mut m.func_mut(fid).inst_mut(load_iid).kind {
                flags.align = Some(0);
            }
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                "R-9 load with align=0 must trap",
            )?;
            if let InstKind::Load { flags, .. } = &mut m.func_mut(fid).inst_mut(load_iid).kind {
                flags.align = Some(3);
            }
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                "R-9 load with non-power-of-two align=3 must trap",
            )?;

            // Alloca align=0.
            let mut ma = parse_module(
                "func external @main() -> i32 {\nbb0:\n  %n = const i64 4\n  %p = alloca i32, %n, align 4\n  %z = const i32 0\n  ret %z\n}",
            )?;
            let afid = ma.find_func("main").ok_or("missing main")?;
            let alloca_iid = ma
                .func(afid)
                .insts
                .iter()
                .find_map(|(iid, inst)| matches!(inst.kind, InstKind::Alloca { .. }).then_some(iid))
                .ok_or("missing alloca")?;
            if let InstKind::Alloca { align, .. } = &mut ma.func_mut(afid).inst_mut(alloca_iid).kind
            {
                *align = Some(0);
            }
            ensure(
                matches!(interpret(&ma, "main", &[]), Err(Error::Interp(_))),
                "R-9 alloca with align=0 must trap",
            )?;
        }

        // (h) Unverified Binary with scalar `res_ty` on vector operands triggers pre-materialization
        // budget check and traps cleanly instead of bypassing budget.
        {
            let mut m = parse_module(
                "func external @main() -> i32 {\nbb0:\n  %v = const zero vec<16 x i32>\n  %r = add vec<16 x i32> %v, %v\n  %z = const i32 0\n  ret %z\n}",
            )?;
            let i32_ty = m.ty_int(IntBits::I32)?;
            let fid = m.find_func("main").ok_or("missing main")?;
            let add_res = m
                .func(fid)
                .insts
                .iter()
                .find_map(|(_, inst)| {
                    matches!(inst.kind, InstKind::Binary { .. })
                        .then_some(inst.result)
                        .flatten()
                })
                .ok_or("missing binary result")?;
            m.func_mut(fid)
                .values
                .get_mut(add_res)
                .ok_or("missing value")?
                .ty = i32_ty;
            let tight_cfg = InterpConfig {
                max_aggregate_elements: 20,
                ..InterpConfig::default()
            };
            ensure(
                matches!(
                    interpret_with_handler(&m, "main", &[], tight_cfg, NoopExternHandler),
                    Err(Error::Interp(_))
                ),
                "R-9 binary with scalar res_ty on vector operands must trap",
            )?;
        }
    }

    // R-10: `InterpMemory::init_module` / `encode_const_into` must validate every global
    // initializer constant node against its expected `MirTypeId`, blocking provenance leakage and
    // mismatched scalar/`bytes`/aggregate/bit-field initializers.
    {
        for (label, mir) in [
            (
                "global_addr into i64 provenance leak",
                "global external @secret: i32 = i32 42\nglobal external @g: i64 = global_addr @secret\nfunc external @main() -> i32 {\nbb0:\n  %p = global_addr @g\n  %q = load ptr, %p\n  %v = load i32, %q\n  ret %v\n}",
            ),
            (
                "bytes into i32",
                "global external @g: i32 = bytes \"a\"\nfunc external @main() -> i32 {\nbb0:\n  %p = global_addr @g\n  %v = load i32, %p\n  ret %v\n}",
            ),
            (
                "short bytes into [i8; 4]",
                "global external @g: [i8; 4] = bytes \"a\"\nfunc external @main() -> i32 {\nbb0:\n  %z = const i32 0\n  ret %z\n}",
            ),
            (
                "f32 into i32",
                "global external @g: i32 = f32 1.0\nfunc external @main() -> i32 {\nbb0:\n  %p = global_addr @g\n  %v = load i32, %p\n  ret %v\n}",
            ),
            (
                "mismatched array element",
                "global external @secret: i32 = i32 42\nglobal external @g: [i64; 1] = agg [i64; 1] { global_addr @secret }\nfunc external @main() -> i32 {\nbb0:\n  %z = const i32 0\n  ret %z\n}",
            ),
            (
                "mismatched struct field",
                "global external @secret: i32 = i32 42\nglobal external @g: struct \"S\" { \"x\": i64 } = agg struct \"S\" { \"x\": i64 } { global_addr @secret }\nfunc external @main() -> i32 {\nbb0:\n  %z = const i32 0\n  ret %z\n}",
            ),
            (
                "mismatched vector lane",
                "global external @g: vec<2 x i32> = agg vec<2 x i32> { f32 1.0, f32 2.0 }\nfunc external @main() -> i32 {\nbb0:\n  %z = const i32 0\n  ret %z\n}",
            ),
        ] {
            let m = parse_module(mir)?;
            ensure(
                matches!(interpret(&m, "main", &[]), Err(Error::Interp(_))),
                format!("R-10 unverified global initializer ({label}) must trap"),
            )?;
        }

        // Also test mismatched struct bit-field constant directly via `MirModule` API.
        {
            let mut m = MirModule::new();
            let i32_ty = m.ty_int(IntBits::I32)?;
            let bf_struct = m.intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: Some(5),
                }],
                packed: false,
            })?;
            let gname = m.intern("g_bf")?;
            let _ = m.add_global(stratum_mir::GlobalVar {
                name: gname,
                ty: bf_struct,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Aggregate {
                    ty: bf_struct,
                    elements: vec![ConstValue::Int {
                        bits: IntBits::I64,
                        value: 1,
                    }],
                }),
                span: default_span(),
            })?;
            let mut mem = InterpMemory::new(DataLayout::lp64(), true);
            ensure(
                matches!(mem.init_module(&m), Err(Error::Interp(_))),
                "R-10 struct bit-field global initializer with wrong int width must trap",
            )?;
        }
    }

    Ok(())
}

#[test]
fn review_batch6_round3_r1_f128_mir_hir_mir_roundtrip() -> TestResult {
    use stratum_mir::{HirMirBridge, MirBridge};
    // R-1: MIR -> HIR -> resolve -> MIR round-tripping with binary f128 arithmetic, constants,
    // comparisons, fpext from f64, and fptoui/fptosi to i1 must succeed and preserve semantics.
    let src = "\
        layout little ptr=8/8 int=8 f128=16
        func external @f128_arith(%a: f128, %b: f64) -> i32 {
        bb0(%a: f128, %b: f64):
          %b128 = fpext %b to f128
          %k = const f128 0x3fff8000000000000000000000000000
          %sum = fadd f128 %a, %b128
          %prod = fmul f128 %sum, %k
          %gt = cmp.fogt f128 %prod, %a
          %inf = const f128 0x7fff0000000000000000000000000000
          %lt_inf = cmp.folt f128 %prod, %inf
          %u = fptoui %prod to i1
          %s = fptosi %prod to i1
          %gti = zext %gt to i32
          %lti = zext %lt_inf to i32
          %ui = zext %u to i32
          %si = zext %s to i32
          %t0 = add i32 %gti, %lti
          %t1 = add i32 %t0, %ui
          %t2 = add i32 %t1, %si
          %p_int = fptosi %prod to i32
          %res = add i32 %t2, %p_int
          ret %res
        }
    ";
    let m = parse_module(src)?;
    verify_module(&m)?;
    let bridge = HirMirBridge::with_data_layout(DataLayout::lp64());
    let raised = bridge.raise_to_hir(&m)?;
    let resolved = stratum_hir::resolve_with_layout(
        &raised,
        Some(DataLayout::lp64().hir_resolve_layout_for(&raised)),
    )?;
    ensure(
        !resolved.has_errors(),
        format!(
            "R-1 raised f128 MIR failed HIR resolution: {:?}",
            resolved.diagnostics()
        ),
    )?;
    let relowered = bridge.lower_from_hir(&raised)?;
    verify_module(&relowered)?;

    // a = 2.0 (0x4000_0000_...), b = 4.0 => (2.0 + 4.0) * 1.5 = 9.0
    // gt = 1, lt_inf = 1, u = 1, s = 0, p_int = 9 => 12
    let f128_2 = InterpValue::Float128(0x4000_0000_0000_0000_0000_0000_0000_0000);
    let args = [f128_2, InterpValue::Float64(4.0_f64.to_bits())];
    let before = interpret(&m, "f128_arith", &args)?.value.as_signed_int();
    let after = interpret(&relowered, "f128_arith", &args)?
        .value
        .as_signed_int();
    ensure(
        before == Some(12) && after == Some(12),
        format!("R-1 f128 round-trip mismatch: before={before:?}, after={after:?}"),
    )?;
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies memory store and SSA insert_value padding/init/provenance clearing across struct, array, vec3, and zero constants"
)]
fn review_batch6_round4_r1_aggregate_padding_clears_bytes_init_and_prov() -> TestResult {
    let mir = "\
        layout little ptr=8/8 int=8 f128=16
        global internal @secret: i32 = i32 77

        func external @secret_addr() -> i64 {
        bb0:
          %p = global_addr @secret
          %a = ptrtoint %p to i64
          ret %a
        }

        func external @baseline_expose_without_overwrite(%addr: i64) -> i32 {
          slot %buf: ptr
        bb0(%addr: i64):
          %bp = stack_addr %buf
          %sp = global_addr @secret
          store ptr %sp, %bp
          %off2 = const i64 2
          %p2 = elem_addr %bp, i8, %off2
          %b2 = load i8, %p2
          %forged = inttoptr %addr to ptr
          %v = load i32, %forged
          %b2i = zext %b2 to i32
          %r = add i32 %v, %b2i
          ret %r
        }

        func external @store_struct_over_ptr_read_pad() -> i8 {
          slot %buf: struct { i8, i32 }
        bb0:
          %bp = stack_addr %buf
          %sp = global_addr @secret
          store ptr %sp, %bp
          %sv = const agg struct { i8, i32 } { i8 1, i32 2 }
          store struct { i8, i32 } %sv, %bp
          %off2 = const i64 2
          %p2 = elem_addr %bp, i8, %off2
          %b2 = load i8, %p2
          ret %b2
        }

        func external @store_struct_over_ptr_forge(%addr: i64) -> i32 {
          slot %buf: struct { i8, i32 }
        bb0(%addr: i64):
          %bp = stack_addr %buf
          %sp = global_addr @secret
          store ptr %sp, %bp
          %sv = const agg struct { i8, i32 } { i8 1, i32 2 }
          store struct { i8, i32 } %sv, %bp
          %off2 = const i64 2
          %p2 = elem_addr %bp, i8, %off2
          %b2 = load i8, %p2
          %forged = inttoptr %addr to ptr
          %v = load i32, %forged
          %b2i = zext %b2 to i32
          %r = add i32 %v, %b2i
          ret %r
        }

        func external @store_zero_struct_over_aa() -> i8 {
          slot %buf: struct { i8, i32 }
        bb0:
          %bp = stack_addr %buf
          %aa = const i64 0xaaaaaaaaaaaaaaaa
          store i64 %aa, %bp
          %zv = const zero struct { i8, i32 }
          store struct { i8, i32 } %zv, %bp
          %off1 = const i64 1
          %p1 = elem_addr %bp, i8, %off1
          %b1 = load i8, %p1
          ret %b1
        }

        func external @store_vec3_over_ptrs_read_pad() -> i8 {
          slot %buf: [ptr; 2]
        bb0:
          %bp = stack_addr %buf
          %sp = global_addr @secret
          %off8 = const i64 8
          %bp1 = elem_addr %bp, i8, %off8
          store ptr %sp, %bp
          store ptr %sp, %bp1
          %v3 = const agg vec<3 x i32> { i32 1, i32 2, i32 3 }
          store vec<3 x i32> %v3, %bp
          %off14 = const i64 14
          %p14 = elem_addr %bp, i8, %off14
          %b14 = load i8, %p14
          ret %b14
        }

        func external @store_vec3_over_ptrs_forge(%addr: i64) -> i32 {
          slot %buf: [ptr; 2]
        bb0(%addr: i64):
          %bp = stack_addr %buf
          %sp = global_addr @secret
          %off8 = const i64 8
          %bp1 = elem_addr %bp, i8, %off8
          store ptr %sp, %bp
          store ptr %sp, %bp1
          %v3 = const agg vec<3 x i32> { i32 1, i32 2, i32 3 }
          store vec<3 x i32> %v3, %bp
          %off14 = const i64 14
          %p14 = elem_addr %bp, i8, %off14
          %b14 = load i8, %p14
          %forged = inttoptr %addr to ptr
          %v = load i32, %forged
          %b14i = zext %b14 to i32
          %r = add i32 %v, %b14i
          ret %r
        }

        func external @store_array_over_ptrs_read_pad() -> i8 {
          slot %buf: [ptr; 2]
        bb0:
          %bp = stack_addr %buf
          %sp = global_addr @secret
          %off8 = const i64 8
          %bp1 = elem_addr %bp, i8, %off8
          store ptr %sp, %bp
          store ptr %sp, %bp1
          %s = const agg struct { i8, i32 } { i8 1, i32 2 }
          %a0 = const undef [struct { i8, i32 }; 2]
          %a1 = insert_value %a0, %s, 0
          %a2 = insert_value %a1, %s, 1
          store [struct { i8, i32 }; 2] %a2, %bp
          %off10 = const i64 10
          %p10 = elem_addr %bp, i8, %off10
          %b10 = load i8, %p10
          ret %b10
        }

        func external @store_array_over_ptrs_forge(%addr: i64) -> i32 {
          slot %buf: [ptr; 2]
        bb0(%addr: i64):
          %bp = stack_addr %buf
          %sp = global_addr @secret
          %off8 = const i64 8
          %bp1 = elem_addr %bp, i8, %off8
          store ptr %sp, %bp
          store ptr %sp, %bp1
          %s = const agg struct { i8, i32 } { i8 1, i32 2 }
          %a0 = const undef [struct { i8, i32 }; 2]
          %a1 = insert_value %a0, %s, 0
          %a2 = insert_value %a1, %s, 1
          store [struct { i8, i32 }; 2] %a2, %bp
          %off10 = const i64 10
          %p10 = elem_addr %bp, i8, %off10
          %b10 = load i8, %p10
          %forged = inttoptr %addr to ptr
          %v = load i32, %forged
          %b10i = zext %b10 to i32
          %r = add i32 %v, %b10i
          ret %r
        }

        func external @ssa_union_struct_read_pad() -> i8 {
        bb0:
          %sp = global_addr @secret
          %u0 = const undef union { ptr, struct { i8, i32 }, [i8; 8] }
          %u1 = insert_value %u0, %sp, 0
          %sv = const agg struct { i8, i32 } { i8 1, i32 2 }
          %u2 = insert_value %u1, %sv, 1
          %arr = extract_value %u2, 2
          %b2 = extract_value %arr, 2
          %z = const i8 0
          %r = add i8 %b2, %z
          ret %r
        }

        func external @ssa_union_struct_forge(%addr: i64) -> i32 {
        bb0(%addr: i64):
          %sp = global_addr @secret
          %u0 = const undef union { ptr, struct { i8, i32 }, [i8; 8] }
          %u1 = insert_value %u0, %sp, 0
          %sv = const agg struct { i8, i32 } { i8 1, i32 2 }
          %u2 = insert_value %u1, %sv, 1
          %arr = extract_value %u2, 2
          %b2 = extract_value %arr, 2
          %forged = inttoptr %addr to ptr
          %v = load i32, %forged
          %b2i = zext %b2 to i32
          %r = add i32 %v, %b2i
          ret %r
        }

        func external @ssa_union_vec3_read_pad() -> i8 {
        bb0:
          %sp = global_addr @secret
          %p0 = const undef [ptr; 2]
          %p1 = insert_value %p0, %sp, 0
          %p2 = insert_value %p1, %sp, 1
          %u0 = const undef union { [ptr; 2], vec<3 x i32>, [i8; 16] }
          %u1 = insert_value %u0, %p2, 0
          %v3 = const agg vec<3 x i32> { i32 1, i32 2, i32 3 }
          %u2 = insert_value %u1, %v3, 1
          %arr = extract_value %u2, 2
          %b14 = extract_value %arr, 14
          %z = const i8 0
          %r = add i8 %b14, %z
          ret %r
        }

        func external @ssa_union_vec3_forge(%addr: i64) -> i32 {
        bb0(%addr: i64):
          %sp = global_addr @secret
          %p0 = const undef [ptr; 2]
          %p1 = insert_value %p0, %sp, 0
          %p2 = insert_value %p1, %sp, 1
          %u0 = const undef union { [ptr; 2], vec<3 x i32>, [i8; 16] }
          %u1 = insert_value %u0, %p2, 0
          %v3 = const agg vec<3 x i32> { i32 1, i32 2, i32 3 }
          %u2 = insert_value %u1, %v3, 1
          %arr = extract_value %u2, 2
          %b14 = extract_value %arr, 14
          %forged = inttoptr %addr to ptr
          %v = load i32, %forged
          %b14i = zext %b14 to i32
          %r = add i32 %v, %b14i
          ret %r
        }

        func external @ssa_union_array_read_pad() -> i8 {
        bb0:
          %sp = global_addr @secret
          %p0 = const undef [ptr; 2]
          %p1 = insert_value %p0, %sp, 0
          %p2 = insert_value %p1, %sp, 1
          %u0 = const undef union { [ptr; 2], [struct { i8, i32 }; 2], [i8; 16] }
          %u1 = insert_value %u0, %p2, 0
          %s = const agg struct { i8, i32 } { i8 1, i32 2 }
          %a0 = const undef [struct { i8, i32 }; 2]
          %a1 = insert_value %a0, %s, 0
          %a2 = insert_value %a1, %s, 1
          %u2 = insert_value %u1, %a2, 1
          %arr = extract_value %u2, 2
          %b10 = extract_value %arr, 10
          %z = const i8 0
          %r = add i8 %b10, %z
          ret %r
        }
    ";
    let m = parse_module(mir)?;
    verify_module(&m)?;

    let InterpValue::Int {
        value: secret_addr, ..
    } = interpret(&m, "secret_addr", &[])?.value
    else {
        return Err("secret_addr must return integer".into());
    };
    let secret_addr_val = InterpValue::int(IntBits::I64, secret_addr);
    // Sanity check: without overwriting the stored pointer, reading byte 2 of the pointer exposes
    // `@secret`'s provenance and allows `inttoptr` to read 77 + non-zero address byte.
    let baseline = interpret(
        &m,
        "baseline_expose_without_overwrite",
        core::slice::from_ref(&secret_addr_val),
    )?;
    ensure(
        baseline.value.as_signed_int().is_some_and(|v| v > 77),
        format!(
            "baseline provenance exposure check failed: got {:?}",
            baseline.value
        ),
    )?;

    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    for fname in [
        "store_struct_over_ptr_read_pad",
        "store_zero_struct_over_aa",
        "store_vec3_over_ptrs_read_pad",
        "store_array_over_ptrs_read_pad",
        "ssa_union_struct_read_pad",
        "ssa_union_vec3_read_pad",
        "ssa_union_array_read_pad",
    ] {
        // Under `trap_on_uninit_read: true`, reading padding bytes must trap.
        let strict_res =
            interpret_with_handler(&m, fname, &[], strict_cfg, stratum_mir::NoopExternHandler);
        ensure(
            strict_res.is_err(),
            format!("R-1 `{fname}` must trap under trap_on_uninit_read, got {strict_res:?}"),
        )?;
        // Under `trap_on_uninit_read: false`, padding bytes must read as 0 (never stale bytes).
        let lax_res = interpret(&m, fname, &[])?;
        ensure(
            lax_res.value.as_signed_int() == Some(0),
            format!(
                "R-1 `{fname}` must clear stale padding bytes to 0, got {:?}",
                lax_res.value
            ),
        )?;
    }

    // Overwriting a stored pointer with a padded aggregate (in memory or SSA `insert_value`) must
    // also clear stale pointer provenance so reading padding bytes never exposes `@secret`.
    for fname in [
        "store_struct_over_ptr_forge",
        "store_vec3_over_ptrs_forge",
        "store_array_over_ptrs_forge",
        "ssa_union_struct_forge",
        "ssa_union_vec3_forge",
    ] {
        let forge_res = interpret(&m, fname, core::slice::from_ref(&secret_addr_val));
        ensure(
            forge_res.is_err(),
            format!("R-1 `{fname}` leaked stale pointer provenance, got {forge_res:?}"),
        )?;
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises R-4 (SROA fixed-point promotability under LP64/avr16) and R-5 (global vs InstKind::Const padding unification)"
)]
fn review_batch8_round1_r4_r5_sroa_fixed_point_and_const_padding() -> TestResult {
    use stratum_mir::{ConstValue, MirInterpreter, NoopExternHandler, StructField};

    // R-4a: Interleaved loads from a rejected struct `s1` (`{ i32, [i32; 2] }`) between each
    // undef-observing load of `s0` (`N = 8000` `i8` fields) and its materializing consumer must
    // prevent `PassId::Sroa` from splitting `s0` into 8000 unpromoted slots under LP64 and avr16.
    {
        let build_r4_rejected_struct_module =
            |layout: DataLayout, n_fields: usize| -> TestResult<MirModule> {
                let mut m = MirModule::with_data_layout(layout);
                let i8_ty = m.ty_int(IntBits::I8)?;
                let i32_ty = m.ty_int(IntBits::I32)?;
                let arr2_ty = m.intern_type(MirType::Array {
                    elem: i32_ty,
                    len: 2,
                })?;
                let s0_fields = vec![
                    StructField {
                        name: None,
                        ty: i8_ty,
                        bit_width: None,
                    };
                    n_fields
                ];
                let s0_ty = m.intern_type(MirType::Struct {
                    name: None,
                    fields: s0_fields,
                    packed: false,
                })?;
                let s1_ty = m.intern_type(MirType::Struct {
                    name: None,
                    fields: vec![
                        StructField {
                            name: None,
                            ty: i32_ty,
                            bit_width: None,
                        },
                        StructField {
                            name: None,
                            ty: arr2_ty,
                            bit_width: None,
                        },
                    ],
                    packed: false,
                })?;
                let sig = m.intern_type(MirType::Func {
                    params: Vec::new(),
                    ret: i32_ty,
                    variadic: false,
                })?;
                let fn_name = m.intern("main")?;
                let fid = m.add_func(MirFunction::new(
                    fn_name,
                    sig,
                    Linkage::External,
                    default_span(),
                ))?;
                {
                    let mut b = FuncBuilder::new(&mut m, fid)?;
                    let s0 = b.add_slot(Some("s0"), s0_ty, None)?;
                    let s1 = b.add_slot(Some("s1"), s1_ty, None)?;
                    let p0 = b.stack_addr(s0)?;
                    let p1 = b.stack_addr(s1)?;
                    let u0 = b.const_val(ConstValue::Undef(s0_ty))?;
                    b.store(p0, u0, MemFlags::default())?;
                    let z1 = b.const_val(ConstValue::Zero(s1_ty))?;
                    b.store(p1, z1, MemFlags::default())?;
                    let f1_0 = b.field_addr(p1, s1_ty, 0)?;
                    // Touch the non-scalar field of `s1` so `s1` is structurally ineligible for SROA.
                    let f1_1 = b.field_addr(p1, s1_ty, 1)?;
                    let _arr = b.load(f1_1, arr2_ty, MemFlags::default())?;
                    let mut acc = b.const_int(IntBits::I32, 0)?;
                    for i in 0..n_fields {
                        let fi = b.field_addr(p0, s0_ty, i)?;
                        let v = b.load(fi, i8_ty, MemFlags::default())?;
                        // Interleaved load from rejected `s1.0` acts as a trapping barrier once `s1`
                        // is excluded from post-SROA `mem2reg`.
                        let bar = b.load(f1_0, i32_ty, MemFlags::default())?;
                        let v32 = b.cast(CastOp::ZExt, v, i32_ty)?;
                        let sum1 = b.binary(BinOp::Add, acc, v32)?;
                        acc = b.binary(BinOp::Add, sum1, bar)?;
                    }
                    b.ret(Some(acc))?;
                }
                verify_module(&m)?;
                Ok(m)
            };

        // LP64: verify clean before and after `PassId::Sroa`, no slot explosion, and repeated calls
        // do not exhaust `ALLOC_META_BYTES`.
        let mut lp64_m = build_r4_rejected_struct_module(DataLayout::lp64(), 8000)?;
        let before = interpret(&lp64_m, "main", &[])?.value.as_signed_int();
        ensure(
            before == Some(0),
            format!("R-4 LP64 before SROA expected 0, got {before:?}"),
        )?;
        let _ = run_pass(&mut lp64_m, PassId::Sroa)?;
        verify_module(&lp64_m)?;
        let lp64_fid = lp64_m
            .funcs()
            .next()
            .map(|(id, _)| id)
            .ok_or("missing main")?;
        ensure(
            lp64_m.func(lp64_fid).slots.len() <= 2,
            format!(
                "R-4 LP64 SROA must not split s0 into unpromoted slots (got {} slots)",
                lp64_m.func(lp64_fid).slots.len()
            ),
        )?;
        let lp64_cfg = InterpConfig {
            layout: DataLayout::lp64(),
            max_steps: 2_000_000,
            max_memory_bytes: 1_048_576,
            ..InterpConfig::default()
        };
        let mut interp = MirInterpreter::new(&lp64_m, lp64_cfg)?;
        for iter in 0..4 {
            let got = interp.call_by_name("main", &[])?.value.as_signed_int();
            ensure(
                got == Some(0),
                format!("R-4 LP64 repeated call {iter} expected 0, got {got:?}"),
            )?;
        }

        // avr16: single call runs cleanly before and after `PassId::Sroa` (no 16-bit address-space
        // exhaustion).
        let avr16 = DataLayout::avr16();
        let mut avr_m = build_r4_rejected_struct_module(avr16, 8000)?;
        let avr_cfg = InterpConfig {
            layout: avr16,
            max_steps: 1_000_000,
            ..InterpConfig::default()
        };
        let before_avr = MirInterpreter::new(&avr_m, avr_cfg)?
            .call_by_name("main", &[])?
            .value
            .as_signed_int();
        ensure(
            before_avr == Some(0),
            format!("R-4 avr16 before SROA expected 0, got {before_avr:?}"),
        )?;
        let _ = run_pass(&mut avr_m, PassId::Sroa)?;
        verify_module(&avr_m)?;
        let avr_fid = avr_m
            .funcs()
            .next()
            .map(|(id, _)| id)
            .ok_or("missing main")?;
        ensure(
            avr_m.func(avr_fid).slots.len() <= 2,
            format!(
                "R-4 avr16 SROA must not split s0 into unpromoted slots (got {} slots)",
                avr_m.func(avr_fid).slots.len()
            ),
        )?;
        let after_avr = MirInterpreter::new(&avr_m, avr_cfg)?
            .call_by_name("main", &[])?
            .value
            .as_signed_int();
        ensure(
            after_avr == Some(0),
            format!("R-4 avr16 after SROA expected 0, got {after_avr:?}"),
        )?;
    }

    // R-4b: Fixed-point recomputation when a structurally eligible struct `s1` is dropped by
    // `unpromotable_count > 1` (two uninitialized loads without materializing sinks) and its load
    // sits between `s0`'s undef-observing loads and their materializing consumers.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m.ty_int(IntBits::I8)?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        let s0_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: None,
                };
                8
            ],
            packed: false,
        })?;
        // Structurally eligible (all scalar fields), but both fields are loaded uninitialized
        // without being stored first (`any_in` lacks them), so `unpromotable_count == 2 > 1`.
        let s1_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fn_name = m.intern("cascade")?;
        let fid = m.add_func(MirFunction::new(
            fn_name,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, fid)?;
            let s0 = b.add_slot(Some("s0"), s0_ty, None)?;
            let s1 = b.add_slot(Some("s1"), s1_ty, None)?;
            let p0 = b.stack_addr(s0)?;
            let p1 = b.stack_addr(s1)?;
            let u0 = b.const_val(ConstValue::Undef(s0_ty))?;
            b.store(p0, u0, MemFlags::default())?;
            let f1_0 = b.field_addr(p1, s1_ty, 0)?;
            let f1_1 = b.field_addr(p1, s1_ty, 1)?;
            let _unused_1 = b.load(f1_1, i32_ty, MemFlags::default())?;
            let mut acc = b.const_int(IntBits::I32, 0)?;
            for i in 0..8 {
                let fi = b.field_addr(p0, s0_ty, i)?;
                let v = b.load(fi, i8_ty, MemFlags::default())?;
                let bar = b.load(f1_0, i32_ty, MemFlags::default())?;
                let v32 = b.cast(CastOp::ZExt, v, i32_ty)?;
                let sum1 = b.binary(BinOp::Add, acc, v32)?;
                acc = b.binary(BinOp::Add, sum1, bar)?;
            }
            b.ret(Some(acc))?;
        }
        verify_module(&m)?;
        let _ = run_pass(&mut m, PassId::Sroa)?;
        verify_module(&m)?;
        ensure(
            m.func(fid).slots.len() == 2,
            format!(
                "R-4b fixed-point recomputation must reject s0 after s1 fails unpromotable_count (got {} slots)",
                m.func(fid).slots.len()
            ),
        )?;
        ensure(
            interpret(&m, "cascade", &[])?.value.as_signed_int() == Some(0),
            "R-4b cascade expected 0",
        )?;
    }

    // R-5: Differential test comparing global (`encode_const_into`) vs `InstKind::Const`
    // (`from_const_value_with_budget` / `materialize_union_member_with_memo` /
    // `zero_for_type_inner`) materialization under `trap_on_uninit_read: true` and `false`.
    {
        let mir = "\
            layout little ptr=8/8 int=8 f128=16

            global const @g_u_agg: union { struct { i8, i32 }, i64 } = agg union { struct { i8, i32 }, i64 } { #0: agg struct { i8, i32 } { i8 1, i32 2 } }
            global const @g_u_zero_s: union { struct { i8, i32 }, i64 } = agg union { struct { i8, i32 }, i64 } { #0: zero struct { i8, i32 } }
            global const @g_u_zero: union { struct { i8, i32 }, i64 } = zero union { struct { i8, i32 }, i64 }
            global const @g_u_tail: union { i8, i64 } = agg union { i8, i64 } { #0: i8 1 }
            global const @g_bf_agg: struct { i8: 4, struct { i8, i32 } } = agg struct { i8: 4, struct { i8, i32 } } { i8 5, agg struct { i8, i32 } { i8 7, i32 9 } }
            global const @g_bf_zero: struct { i8: 4, struct { i8, i32 } } = zero struct { i8: 4, struct { i8, i32 } }
            global const @g_s_zero: struct { i8, i32 } = zero struct { i8, i32 }
            global const @g_s_agg: struct { i8, i32 } = agg struct { i8, i32 } { i8 1, i32 2 }
            global const @g_v3_zero: vec<3 x i32> = zero vec<3 x i32>
            global const @g_v3_agg: vec<3 x i32> = agg vec<3 x i32> { i32 1, i32 2, i32 3 }
            global const @g_arr_zero: [struct { i8, i32 }; 2] = zero [struct { i8, i32 }; 2]

            func external @u_agg_global() -> i64 {
            bb0:
              %p = global_addr @g_u_agg
              %u = load union { struct { i8, i32 }, i64 }, %p
              %x = extract_value %u, 1
              ret %x
            }
            func external @u_agg_const() -> i64 {
            bb0:
              %u = const agg union { struct { i8, i32 }, i64 } { #0: agg struct { i8, i32 } { i8 1, i32 2 } }
              %x = extract_value %u, 1
              ret %x
            }

            func external @u_zero_s_global() -> i64 {
            bb0:
              %p = global_addr @g_u_zero_s
              %u = load union { struct { i8, i32 }, i64 }, %p
              %x = extract_value %u, 1
              ret %x
            }
            func external @u_zero_s_const() -> i64 {
            bb0:
              %u = const agg union { struct { i8, i32 }, i64 } { #0: zero struct { i8, i32 } }
              %x = extract_value %u, 1
              ret %x
            }

            func external @u_zero_global() -> i64 {
            bb0:
              %p = global_addr @g_u_zero
              %u = load union { struct { i8, i32 }, i64 }, %p
              %x = extract_value %u, 1
              ret %x
            }
            func external @u_zero_const() -> i64 {
            bb0:
              %u = const zero union { struct { i8, i32 }, i64 }
              %x = extract_value %u, 1
              ret %x
            }

            func external @u_tail_global() -> i64 {
            bb0:
              %p = global_addr @g_u_tail
              %u = load union { i8, i64 }, %p
              %x = extract_value %u, 1
              ret %x
            }
            func external @u_tail_const() -> i64 {
            bb0:
              %u = const agg union { i8, i64 } { #0: i8 1 }
              %x = extract_value %u, 1
              ret %x
            }

            func external @bf_agg_fields_global() -> i32 {
            bb0:
              %p = global_addr @g_bf_agg
              %v = load struct { i8: 4, struct { i8, i32 } }, %p
              %bf = extract_value %v, 0
              %in = extract_value %v, 1
              %a = extract_value %in, 0
              %b = extract_value %in, 1
              %bf32 = zext %bf to i32
              %a32 = zext %a to i32
              %s1 = add i32 %bf32, %a32
              %s2 = add i32 %s1, %b
              ret %s2
            }
            func external @bf_agg_fields_const() -> i32 {
            bb0:
              %v = const agg struct { i8: 4, struct { i8, i32 } } { i8 5, agg struct { i8, i32 } { i8 7, i32 9 } }
              %bf = extract_value %v, 0
              %in = extract_value %v, 1
              %a = extract_value %in, 0
              %b = extract_value %in, 1
              %bf32 = zext %bf to i32
              %a32 = zext %a to i32
              %s1 = add i32 %bf32, %a32
              %s2 = add i32 %s1, %b
              ret %s2
            }

            func external @bf_agg_outer_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_bf_agg
              %off = const i64 1
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @bf_agg_outer_pad_const() -> i8 {
              slot %s: struct { i8: 4, struct { i8, i32 } }
            bb0:
              %p = stack_addr %s
              %v = const agg struct { i8: 4, struct { i8, i32 } } { i8 5, agg struct { i8, i32 } { i8 7, i32 9 } }
              store struct { i8: 4, struct { i8, i32 } } %v, %p
              %off = const i64 1
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @bf_agg_inner_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_bf_agg
              %off = const i64 5
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @bf_agg_inner_pad_const() -> i8 {
              slot %s: struct { i8: 4, struct { i8, i32 } }
            bb0:
              %p = stack_addr %s
              %v = const agg struct { i8: 4, struct { i8, i32 } } { i8 5, agg struct { i8, i32 } { i8 7, i32 9 } }
              store struct { i8: 4, struct { i8, i32 } } %v, %p
              %off = const i64 5
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @bf_agg_unnamed_bits_global() -> i8 {
            bb0:
              %p = global_addr @g_bf_agg
              %b = load i8, %p
              ret %b
            }
            func external @bf_agg_unnamed_bits_const() -> i8 {
              slot %s: struct { i8: 4, struct { i8, i32 } }
            bb0:
              %p = stack_addr %s
              %v = const agg struct { i8: 4, struct { i8, i32 } } { i8 5, agg struct { i8, i32 } { i8 7, i32 9 } }
              store struct { i8: 4, struct { i8, i32 } } %v, %p
              %b = load i8, %p
              ret %b
            }

            func external @bf_zero_fields_global() -> i32 {
            bb0:
              %p = global_addr @g_bf_zero
              %v = load struct { i8: 4, struct { i8, i32 } }, %p
              %bf = extract_value %v, 0
              %in = extract_value %v, 1
              %a = extract_value %in, 0
              %b = extract_value %in, 1
              %bf32 = zext %bf to i32
              %a32 = zext %a to i32
              %s1 = add i32 %bf32, %a32
              %s2 = add i32 %s1, %b
              ret %s2
            }
            func external @bf_zero_fields_const() -> i32 {
            bb0:
              %v = const zero struct { i8: 4, struct { i8, i32 } }
              %bf = extract_value %v, 0
              %in = extract_value %v, 1
              %a = extract_value %in, 0
              %b = extract_value %in, 1
              %bf32 = zext %bf to i32
              %a32 = zext %a to i32
              %s1 = add i32 %bf32, %a32
              %s2 = add i32 %s1, %b
              ret %s2
            }

            func external @bf_zero_outer_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_bf_zero
              %off = const i64 1
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @bf_zero_outer_pad_const() -> i8 {
              slot %s: struct { i8: 4, struct { i8, i32 } }
            bb0:
              %p = stack_addr %s
              %v = const zero struct { i8: 4, struct { i8, i32 } }
              store struct { i8: 4, struct { i8, i32 } } %v, %p
              %off = const i64 1
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @bf_zero_inner_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_bf_zero
              %off = const i64 5
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @bf_zero_inner_pad_const() -> i8 {
              slot %s: struct { i8: 4, struct { i8, i32 } }
            bb0:
              %p = stack_addr %s
              %v = const zero struct { i8: 4, struct { i8, i32 } }
              store struct { i8: 4, struct { i8, i32 } } %v, %p
              %off = const i64 5
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @s_zero_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_s_zero
              %off = const i64 1
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @s_zero_pad_const() -> i8 {
              slot %s: struct { i8, i32 }
            bb0:
              %p = stack_addr %s
              %v = const zero struct { i8, i32 }
              store struct { i8, i32 } %v, %p
              %off = const i64 1
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @s_agg_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_s_agg
              %off = const i64 2
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @s_agg_pad_const() -> i8 {
              slot %s: struct { i8, i32 }
            bb0:
              %p = stack_addr %s
              %v = const agg struct { i8, i32 } { i8 1, i32 2 }
              store struct { i8, i32 } %v, %p
              %off = const i64 2
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @v3_zero_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_v3_zero
              %off = const i64 12
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @v3_zero_pad_const() -> i8 {
              slot %s: vec<3 x i32>
            bb0:
              %p = stack_addr %s
              %v = const zero vec<3 x i32>
              store vec<3 x i32> %v, %p
              %off = const i64 12
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @v3_agg_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_v3_agg
              %off = const i64 13
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @v3_agg_pad_const() -> i8 {
              slot %s: vec<3 x i32>
            bb0:
              %p = stack_addr %s
              %v = const agg vec<3 x i32> { i32 1, i32 2, i32 3 }
              store vec<3 x i32> %v, %p
              %off = const i64 13
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }

            func external @arr_zero_pad_global() -> i8 {
            bb0:
              %p = global_addr @g_arr_zero
              %off = const i64 9
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @arr_zero_pad_const() -> i8 {
              slot %s: [struct { i8, i32 }; 2]
            bb0:
              %p = stack_addr %s
              %v = const zero [struct { i8, i32 }; 2]
              store [struct { i8, i32 }; 2] %v, %p
              %off = const i64 9
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
        ";
        let m = parse_module(mir)?;
        verify_module(&m)?;

        let strict_cfg = InterpConfig {
            layout: DataLayout::lp64(),
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };

        // Cases that MUST SUCCEED identically in both global and `InstKind::Const` under strict
        // and lax modes.
        for (g_fn, c_fn, expected) in [
            ("u_zero_global", "u_zero_const", 0_i128),
            ("u_tail_global", "u_tail_const", 1_i128),
            ("bf_agg_fields_global", "bf_agg_fields_const", 21_i128),
            ("bf_zero_fields_global", "bf_zero_fields_const", 0_i128),
        ] {
            for fname in [g_fn, c_fn] {
                let strict_got =
                    interpret_with_handler(&m, fname, &[], strict_cfg, NoopExternHandler)?
                        .value
                        .as_signed_int();
                ensure(
                    strict_got == Some(expected),
                    format!("R-5 strict `{fname}` expected {expected}, got {strict_got:?}"),
                )?;
                let lax_got = interpret(&m, fname, &[])?.value.as_signed_int();
                ensure(
                    lax_got == Some(expected),
                    format!("R-5 lax `{fname}` expected {expected}, got {lax_got:?}"),
                )?;
            }
        }

        // Cases that MUST TRAP identically in both global and `InstKind::Const` under strict mode,
        // and return the same deterministic zero-padded value under lax mode.
        for (g_fn, c_fn, lax_expected) in [
            ("u_agg_global", "u_agg_const", 0x0000_0002_0000_0001_i128),
            ("u_zero_s_global", "u_zero_s_const", 0_i128),
            ("bf_agg_outer_pad_global", "bf_agg_outer_pad_const", 0_i128),
            ("bf_agg_inner_pad_global", "bf_agg_inner_pad_const", 0_i128),
            (
                "bf_agg_unnamed_bits_global",
                "bf_agg_unnamed_bits_const",
                5_i128,
            ),
            (
                "bf_zero_outer_pad_global",
                "bf_zero_outer_pad_const",
                0_i128,
            ),
            (
                "bf_zero_inner_pad_global",
                "bf_zero_inner_pad_const",
                0_i128,
            ),
            ("s_zero_pad_global", "s_zero_pad_const", 0_i128),
            ("s_agg_pad_global", "s_agg_pad_const", 0_i128),
            ("v3_zero_pad_global", "v3_zero_pad_const", 0_i128),
            ("v3_agg_pad_global", "v3_agg_pad_const", 0_i128),
            ("arr_zero_pad_global", "arr_zero_pad_const", 0_i128),
        ] {
            for fname in [g_fn, c_fn] {
                let strict_res =
                    interpret_with_handler(&m, fname, &[], strict_cfg, NoopExternHandler);
                ensure(
                    strict_res.is_err(),
                    format!("R-5 strict `{fname}` must trap on uninit padding, got {strict_res:?}"),
                )?;
                let lax_got = interpret(&m, fname, &[])?.value.as_signed_int();
                ensure(
                    lax_got == Some(lax_expected),
                    format!("R-5 lax `{fname}` expected {lax_expected:#x}, got {lax_got:?}"),
                )?;
            }
        }

        // Also verify big-endian bit-field `zero` vs `agg` padding parity under strict mode.
        let be_mir = "\
            layout big ptr=8/8 int=8 f128=16
            global const @g_be_zero: struct { i16: 5, i32 } = zero struct { i16: 5, i32 }
            global const @g_be_agg: struct { i16: 5, i32 } = agg struct { i16: 5, i32 } { i16 11, i32 42 }

            func external @be_zero_field_g() -> i32 {
            bb0:
              %p = global_addr @g_be_zero
              %v = load struct { i16: 5, i32 }, %p
              %a = extract_value %v, 0
              %b = extract_value %v, 1
              %a32 = zext %a to i32
              %r = add i32 %a32, %b
              ret %r
            }
            func external @be_zero_field_c() -> i32 {
            bb0:
              %v = const zero struct { i16: 5, i32 }
              %a = extract_value %v, 0
              %b = extract_value %v, 1
              %a32 = zext %a to i32
              %r = add i32 %a32, %b
              ret %r
            }
            func external @be_zero_pad_g() -> i8 {
            bb0:
              %p = global_addr @g_be_zero
              %off = const i64 2
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @be_zero_pad_c() -> i8 {
              slot %s: struct { i16: 5, i32 }
            bb0:
              %p = stack_addr %s
              %v = const zero struct { i16: 5, i32 }
              store struct { i16: 5, i32 } %v, %p
              %off = const i64 2
              %q = elem_addr %p, i8, %off
              %b = load i8, %q
              ret %b
            }
            func external @be_agg_field_g() -> i32 {
            bb0:
              %p = global_addr @g_be_agg
              %v = load struct { i16: 5, i32 }, %p
              %a = extract_value %v, 0
              %b = extract_value %v, 1
              %a32 = zext %a to i32
              %r = add i32 %a32, %b
              ret %r
            }
            func external @be_agg_field_c() -> i32 {
            bb0:
              %v = const agg struct { i16: 5, i32 } { i16 11, i32 42 }
              %a = extract_value %v, 0
              %b = extract_value %v, 1
              %a32 = zext %a to i32
              %r = add i32 %a32, %b
              ret %r
            }
        ";
        let be_m = parse_module(be_mir)?;
        verify_module(&be_m)?;
        let be_layout = DataLayout::lp64_be();
        let be_strict = InterpConfig {
            layout: be_layout,
            trap_on_uninit_read: true,
            ..InterpConfig::default()
        };
        for (fname, expected) in [
            ("be_zero_field_g", 0_i128),
            ("be_zero_field_c", 0_i128),
            ("be_agg_field_g", 53_i128),
            ("be_agg_field_c", 53_i128),
        ] {
            let got = interpret_with_handler(&be_m, fname, &[], be_strict, NoopExternHandler)?
                .value
                .as_signed_int();
            ensure(
                got == Some(expected),
                format!("R-5 BE strict `{fname}` expected {expected}, got {got:?}"),
            )?;
        }
        for fname in ["be_zero_pad_g", "be_zero_pad_c"] {
            ensure(
                interpret_with_handler(&be_m, fname, &[], be_strict, NoopExternHandler).is_err(),
                format!("R-5 BE strict `{fname}` must trap on padding"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers batch-8 round-2 regressions R-7 (InstCombine fixpoint convergence) and R-8 (unsigned Alloca element counts)"
)]
fn review_batch8_round2_r7_r8_instcombine_fixpoint_and_unsigned_alloca() -> TestResult {
    // R-7: `InstCombine`, `OptLevel::O1`, and `OptLevel::O2` must converge (`changed == false`)
    // on non-scalar `Copy`, non-scalar `Select`, and vector double-`Unary` whose defining
    // instructions are preserved by DCE.
    let r7_cases: &[(&str, &str)] = &[
        (
            "non-scalar copy",
            "
            func external @f_copy(%a: [i8; 8]) -> [i8; 8] {
            bb0(%a: [i8; 8]):
              %c = copy %a
              ret %c
            }
            ",
        ),
        (
            "non-scalar select",
            "
            func external @f_select(%a: [i8; 8], %b: [i8; 8]) -> [i8; 8] {
            bb0(%a: [i8; 8], %b: [i8; 8]):
              %c = const i1 1
              %s = select [i8; 8] %c, %a, %b
              ret %s
            }
            ",
        ),
        (
            "vector double unary",
            "
            func external @f_vec_unary(%x: i32) -> vec<4 x i32> {
            bb0(%x: i32):
              %c1 = const i32 1
              %d = add i32 %x, %c1
              %v = vec_splat %d, 4
              %u1 = neg vec<4 x i32> %v
              %u2 = neg vec<4 x i32> %u1
              ret %u2
            }
            ",
        ),
    ];

    for &(label, mir_src) in r7_cases {
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(mir_src)?;
            verify_module(&m)?;
            let mut iters = 0_usize;
            while optimize(&mut m, lvl)? {
                verify_module(&m)?;
                iters += 1;
                ensure(
                    iters <= 4,
                    format!(
                        "R-7 ({label}, {lvl:?}) optimize failed to converge after {iters} runs"
                    ),
                )?;
            }
            ensure(
                iters >= 1,
                format!("R-7 ({label}, {lvl:?}) expected initial rewrite before converging"),
            )?;
            ensure(
                !optimize(&mut m, lvl)?,
                format!("R-7 ({label}, {lvl:?}) subsequent optimize must return false"),
            )?;
        }

        // Also test standalone `PassId::InstCombine` idempotence.
        let mut m = parse_module(mir_src)?;
        verify_module(&m)?;
        ensure(
            run_pass(&mut m, PassId::InstCombine)?,
            format!("R-7 ({label}) first InstCombine must rewrite uses"),
        )?;
        ensure(
            !run_pass(&mut m, PassId::InstCombine)?,
            format!("R-7 ({label}) second InstCombine must report changed=false"),
        )?;
    }

    // R-8: `InstKind::Alloca` interprets signless integer `count` as unsigned (supporting `i1 1`,
    // `i8 200`, `i16 40000`, and trapping cleanly on oversized `i128` counts).
    let r8_mir = "
        func external @alloca_i1() -> i32 {
        bb0:
          %n = const i1 1
          %p = alloca i32, %n
          %v = const i32 42
          store i32 %v, %p
          %r = load i32, %p
          ret %r
        }
        func external @alloca_i8_200() -> i8 {
        bb0:
          %n = const i8 200
          %p = alloca i8, %n
          %idx = const i64 199
          %q = elem_addr %p, i8, %idx
          %v = const i8 77
          store i8 %v, %q
          %r = load i8, %q
          ret %r
        }
        func external @alloca_i16_40000() -> i8 {
        bb0:
          %n = const i16 40000
          %p = alloca i8, %n
          %idx = const i64 39999
          %q = elem_addr %p, i8, %idx
          %v = const i8 93
          store i8 %v, %q
          %r = load i8, %q
          ret %r
        }
        func external @alloca_i128_huge() -> ptr {
        bb0:
          %n = const i128 340282366920938463463374607431768211455
          %p = alloca i8, %n
          ret %p
        }
    ";
    let m_r8 = parse_module(r8_mir)?;
    verify_module(&m_r8)?;
    ensure(
        interpret(&m_r8, "alloca_i1", &[])?.value.as_signed_int() == Some(42),
        "R-8 alloca i32, i1 1 must allocate 1 element",
    )?;
    ensure(
        interpret(&m_r8, "alloca_i8_200", &[])?
            .value
            .as_signed_int()
            == Some(77),
        "R-8 alloca i8, i8 200 must allocate 200 elements",
    )?;
    ensure(
        interpret(&m_r8, "alloca_i16_40000", &[])?
            .value
            .as_signed_int()
            == Some(93),
        "R-8 alloca i8, i16 40000 must allocate 40000 elements",
    )?;
    ensure(
        interpret(&m_r8, "alloca_i128_huge", &[]).is_err(),
        "R-8 oversized i128 alloca count must trap cleanly",
    )?;

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers R-3 whole-aggregate load / Raw extract_value uninit preservation and R-6 mem2reg undef-trap barrier ordering"
)]
fn review_batch8_round4_r3_r6_uninit_agg_and_mem2reg_undef_barrier() -> TestResult {
    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // R-3: Whole-aggregate load/store round-trip and pure-SSA `Raw` aggregate `extract_value` must
    // preserve per-field uninitialized state as `Undef` instead of trapping eagerly on whole
    // aggregates, while scalar loads and scalar `Raw` extractions still trap under strict mode.
    let r3_mir = "
        func external @partial_struct_copy_ok() -> i32 {
          slot %s: struct { i32, i32 }
          slot %t: struct { i32, i32 }
        bb0:
          %ps = stack_addr %s
          %psa = field_addr %ps, struct { i32, i32 }, 0
          %c42 = const i32 42
          store i32 %c42, %psa
          %sv = load struct { i32, i32 }, %ps
          %pt = stack_addr %t
          store struct { i32, i32 } %sv, %pt
          %pta = field_addr %pt, struct { i32, i32 }, 0
          %r = load i32, %pta
          ret %r
        }

        func external @partial_struct_copy_read_uninit() -> i32 {
          slot %s: struct { i32, i32 }
          slot %t: struct { i32, i32 }
        bb0:
          %ps = stack_addr %s
          %psa = field_addr %ps, struct { i32, i32 }, 0
          %c42 = const i32 42
          store i32 %c42, %psa
          %sv = load struct { i32, i32 }, %ps
          %pt = stack_addr %t
          store struct { i32, i32 } %sv, %pt
          %ptb = field_addr %pt, struct { i32, i32 }, 1
          %r = load i32, %ptb
          ret %r
        }

        func external @ssa_agg_store_load_roundtrip() -> i32 {
          slot %s: struct { i32, i32 }
        bb0:
          %u = const undef struct { i32, i32 }
          %c42 = const i32 42
          %a = insert_value %u, %c42, 0
          %p = stack_addr %s
          store struct { i32, i32 } %a, %p
          %v = load struct { i32, i32 }, %p
          %f0 = extract_value %v, 0
          ret %f0
        }

        func external @ssa_agg_store_load_use_uninit() -> i32 {
          slot %s: struct { i32, i32 }
        bb0:
          %u = const undef struct { i32, i32 }
          %c42 = const i32 42
          %a = insert_value %u, %c42, 0
          %p = stack_addr %s
          store struct { i32, i32 } %a, %p
          %v = load struct { i32, i32 }, %p
          %f1 = extract_value %v, 1
          %c1 = const i32 1
          %r = add i32 %f1, %c1
          ret %r
        }

        func external @raw_bf_extract_nested_struct_ok() -> i32 {
        bb0:
          %inner0 = const undef struct { i32, i32 }
          %c42 = const i32 42
          %inner1 = insert_value %inner0, %c42, 0
          %outer0 = const undef struct { i32 : 4, struct { i32, i32 } }
          %c3 = const i32 3
          %outer1 = insert_value %outer0, %c3, 0
          %outer2 = insert_value %outer1, %inner1, 1
          %ex_inner = extract_value %outer2, 1
          %ex_a = extract_value %ex_inner, 0
          ret %ex_a
        }

        func external @raw_bf_extract_nested_struct_uninit_use() -> i32 {
        bb0:
          %outer0 = const undef struct { i32 : 4, struct { i32, i32 } }
          %c3 = const i32 3
          %outer1 = insert_value %outer0, %c3, 0
          %ex_inner = extract_value %outer1, 1
          %ex_b = extract_value %ex_inner, 1
          %c1 = const i32 1
          %r = add i32 %ex_b, %c1
          ret %r
        }
    ";
    let m_r3 = parse_module(r3_mir)?;
    verify_module(&m_r3)?;
    for fname in [
        "partial_struct_copy_ok",
        "ssa_agg_store_load_roundtrip",
        "raw_bf_extract_nested_struct_ok",
    ] {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r3_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let got =
                interpret_with_handler(&m, fname, &[], strict_cfg, stratum_mir::NoopExternHandler)?
                    .value
                    .as_signed_int();
            ensure(
                got == Some(42),
                format!("R-3 `{fname}` at {lvl:?} expected 42 under strict mode, got {got:?}"),
            )?;
        }
    }
    for fname in [
        "partial_struct_copy_read_uninit",
        "ssa_agg_store_load_use_uninit",
        "raw_bf_extract_nested_struct_uninit_use",
    ] {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r3_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let res =
                interpret_with_handler(&m, fname, &[], strict_cfg, stratum_mir::NoopExternHandler);
            ensure(
                res.is_err(),
                format!("R-3 `{fname}` at {lvl:?} must trap on uninit field read/use, got {res:?}"),
            )?;
        }
    }

    // R-6: `NumericLoadUseSummary::compute` must treat `inst_may_trap_on_undef` instructions
    // (such as `field_addr %up` and `elem_addr %up`) as trap barriers so `mem2reg` does not delay
    // strict uninitialized-read traps past them and break `O0` vs `O1`/`O2` trap ordering.
    let r6_mir = "
        func external @field_addr_barrier(%u: i32, %up: ptr) -> i32 {
          slot %s: i32
        bb0(%u: i32, %up: ptr):
          %p = stack_addr %s
          store i32 %u, %p
          %v = load i32, %p
          %fa = field_addr %up, struct { i32, i32 }, 0
          %c1 = const i32 1
          %r = add i32 %v, %c1
          ret %r
        }

        func external @elem_addr_barrier(%u: i32, %up: ptr) -> i32 {
          slot %s: i32
        bb0(%u: i32, %up: ptr):
          %p = stack_addr %s
          store i32 %u, %p
          %v = load i32, %p
          %c0 = const i64 0
          %ea = elem_addr %up, i32, %c0
          %c1 = const i32 1
          %r = add i32 %v, %c1
          ret %r
        }
    ";
    let m_r6 = parse_module(r6_mir)?;
    verify_module(&m_r6)?;
    let i32_ty = m_r6
        .types()
        .find(|(_, t)| **t == MirType::Int(IntBits::I32))
        .map(|(id, _)| id)
        .ok_or("missing i32")?;
    let ptr_ty = m_r6
        .types()
        .find(|(_, t)| **t == MirType::Ptr)
        .map(|(id, _)| id)
        .ok_or("missing ptr")?;
    let undef_args = [InterpValue::Undef(i32_ty), InterpValue::Undef(ptr_ty)];
    for fname in ["field_addr_barrier", "elem_addr_barrier"] {
        let o0_err = interpret_with_handler(
            &m_r6,
            fname,
            &undef_args,
            strict_cfg,
            stratum_mir::NoopExternHandler,
        )
        .err()
        .ok_or("R-6 O0 must trap")?
        .to_string();
        ensure(
            o0_err.contains("read of uninitialized memory"),
            format!("R-6 `{fname}` O0 expected uninit-read trap, got: {o0_err}"),
        )?;
        for lvl in [OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r6_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let opt_i32_ty = m
                .types()
                .find(|(_, t)| **t == MirType::Int(IntBits::I32))
                .map(|(id, _)| id)
                .ok_or("missing i32")?;
            let opt_ptr_ty = m
                .types()
                .find(|(_, t)| **t == MirType::Ptr)
                .map(|(id, _)| id)
                .ok_or("missing ptr")?;
            let opt_args = [
                InterpValue::Undef(opt_i32_ty),
                InterpValue::Undef(opt_ptr_ty),
            ];
            let opt_err = interpret_with_handler(
                &m,
                fname,
                &opt_args,
                strict_cfg,
                stratum_mir::NoopExternHandler,
            )
            .err()
            .ok_or("R-6 opt must trap")?
            .to_string();
            ensure(
                opt_err.contains("read of uninitialized memory"),
                format!("R-6 `{fname}` {lvl:?} reordered uninit trap past barrier: {opt_err}"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises O0/O1/O2 differential trap preservation across all passes for R-1 raw-record extract_value and R-2 non-scalar aggregate/vector load undef"
)]
fn review_batch8_round5_r1_r2_raw_extract_and_agg_load_undef() -> TestResult {
    let strict_cfg = InterpConfig {
        trap_on_uninit_read: true,
        ..InterpConfig::default()
    };

    // R-1: `extract_value` from a raw record (`MirType::Union` initialized from a padded struct via
    // `const agg union` or `insert_value`, or a bit-field `MirType::Struct` with uninitialized
    // padding/fields) can yield an aggregate containing `InterpValue::Undef` without any `Load` or
    // `ConstValue::Undef`. All passes (`licm`, `dse`, `dce`, `simplify_cfg`, `sccp`,
    // `inst_combine`, `mem2reg`, `sroa`) must treat the extracted value as `may_be_undef`.
    let r1_mir = "
        global external @g_r1: i32 = i32 0

        func external @r1_licm_zero_trip(%n: i32) -> i32 {
        bb0(%n: i32):
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %c0 = const i32 0
          jump bb_hdr(%c0)
        bb_hdr(%i: i32):
          %cond = cmp.slt i32 %i, %n
          br %cond, bb_body, bb_exit
        bb_body:
          %c1_8 = const i8 1
          %t = add i8 %x, %c1_8
          %c1 = const i32 1
          %next = add i32 %i, %c1
          jump bb_hdr(%next)
        bb_exit:
          %ret = const i32 42
          ret %ret
        }

        func external @r1_dse_pending_store() -> i32 {
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %gp = global_addr @g_r1
          %c1 = const i32 1
          store i32 %c1, %gp
          %c1_8 = const i8 1
          %t = add i8 %x, %c1_8
          %c2 = const i32 2
          store i32 %c2, %gp
          %z = const i32 0
          ret %z
        }

        func external @r1_dse_forward_load() -> i32 {
          slot %s: i8
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %sp = stack_addr %s
          store i8 %x, %sp
          %v = load i8, %sp
          %z = const i32 0
          ret %z
        }

        func external @r1_dce_dead_arith() -> i32 {
        bb0:
          %u0 = const zero union { struct { i8, i32 }, struct { i8, i8 } }
          %sv = const agg struct { i8, i32 } { i8 1, i32 2 }
          %u = insert_value %u0, %sv, 0
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %c1 = const i8 1
          %t = add i8 %x, %c1
          %z = const i32 0
          ret %z
        }

        func external @r1_simplify_cfg_br() -> i32 {
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i1 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %c = extract_value %p, 1
          br %c, bb1, bb1
        bb1:
          %z = const i32 0
          ret %z
        }

        func external @r1_simplify_cfg_switch() -> i32 {
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          switch %x, default bb1, []
        bb1:
          %z = const i32 0
          ret %z
        }

        func external @r1_sccp_select() -> i32 {
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i1 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %c = extract_value %p, 1
          %k = const i32 7
          %r = select i32 %c, %k, %k
          ret %r
        }

        func external @r1_inst_combine_mul0() -> i8 {
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %z = const i8 0
          %r = mul i8 %x, %z
          ret %r
        }

        func external @r1_inst_combine_sub_self() -> i8 {
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %r = sub i8 %x, %x
          ret %r
        }

        func external @r1_inst_combine_cmp_self() -> i1 {
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %r = cmp.eq i8 %x, %x
          ret %r
        }

        func external @r1_bf_union_padding_mul0() -> i8 {
        bb0:
          %u = const agg union { struct { i8 : 4, i32 }, struct { i8, i8 } } { agg struct { i8 : 4, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %z = const i8 0
          %r = mul i8 %x, %z
          ret %r
        }

        func external @r1_sroa_field_uninit() -> i32 {
          slot %s: struct { i8, i8 }
        bb0:
          %u = const agg union { struct { i8, i32 }, struct { i8, i8 } } { agg struct { i8, i32 } { i8 1, i32 2 } }
          %p = extract_value %u, 1
          %x = extract_value %p, 1
          %sp = stack_addr %s
          %f0 = field_addr %sp, struct { i8, i8 }, 0
          %c1 = const i8 1
          store i8 %c1, %f0
          %f1 = field_addr %sp, struct { i8, i8 }, 1
          store i8 %x, %f1
          %v = load i8, %f1
          %z = const i32 0
          ret %z
        }
    ";

    // R-1 LICM: 0-trip loop must return 42 cleanly at O0, O1, and O2 (no hoisted trap).
    let zero_arg = [InterpValue::int(IntBits::I32, 0)];
    for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
        let mut m = parse_module(r1_mir)?;
        let _ = optimize(&mut m, lvl)?;
        verify_module(&m)?;
        let got = interpret_with_handler(
            &m,
            "r1_licm_zero_trip",
            &zero_arg,
            strict_cfg,
            stratum_mir::NoopExternHandler,
        )?
        .value
        .as_signed_int();
        ensure(
            got == Some(42),
            format!("R-1 `r1_licm_zero_trip` at {lvl:?} expected 42, got {got:?}"),
        )?;
    }

    // R-1 DSE: first store to `@g_r1` before trapping arithmetic on raw-record undef must survive.
    {
        let mut m = parse_module(r1_mir)?;
        let _ = run_pass(&mut m, PassId::Dse)?;
        verify_module(&m)?;
        let fid = m.find_func("r1_dse_pending_store").ok_or("missing func")?;
        let store_count = m
            .func(fid)
            .blocks
            .iter()
            .flat_map(|(_, bb)| bb.insts.iter())
            .filter(|&&iid| matches!(m.func(fid).inst(iid).kind, InstKind::Store { .. }))
            .count();
        ensure(
            store_count == 2,
            format!("R-1 DSE deleted store before raw-record undef trap (stores={store_count})"),
        )?;
    }

    // R-1 trap-preserving cases across O0/O1/O2.
    let r1_traps: &[(&str, &str)] = &[
        ("r1_dse_pending_store", "use of undef value"),
        ("r1_dse_forward_load", "read of uninitialized memory"),
        ("r1_dce_dead_arith", "use of undef value"),
        ("r1_simplify_cfg_br", "got `undef`"),
        ("r1_simplify_cfg_switch", "got `undef`"),
        ("r1_sccp_select", "use of undef select condition"),
        ("r1_inst_combine_mul0", "use of undef value"),
        ("r1_inst_combine_sub_self", "use of undef value"),
        ("r1_inst_combine_cmp_self", "use of undef value"),
        ("r1_bf_union_padding_mul0", "use of undef value"),
        ("r1_sroa_field_uninit", "read of uninitialized memory"),
    ];
    // Standalone `PassId::Mem2Reg` and `PassId::Dse` must each preserve the uninit-read trap on
    // `r1_dse_forward_load`.
    for pass in [PassId::Mem2Reg, PassId::Dse] {
        let mut m = parse_module(r1_mir)?;
        let _ = run_pass(&mut m, pass)?;
        verify_module(&m)?;
        let err = interpret_with_handler(
            &m,
            "r1_dse_forward_load",
            &[],
            strict_cfg,
            stratum_mir::NoopExternHandler,
        )
        .err()
        .ok_or_else(|| format!("R-1 `r1_dse_forward_load` after {pass:?} must trap"))?
        .to_string();
        ensure(
            err.contains("read of uninitialized memory"),
            format!("R-1 `r1_dse_forward_load` after {pass:?} got `{err}`"),
        )?;
    }
    for &(fname, expected_msg) in r1_traps {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r1_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let err =
                interpret_with_handler(&m, fname, &[], strict_cfg, stratum_mir::NoopExternHandler)
                    .err()
                    .ok_or_else(|| format!("R-1 `{fname}` at {lvl:?} must trap"))?
                    .to_string();
            ensure(
                err.contains(expected_msg),
                format!("R-1 `{fname}` at {lvl:?} expected `{expected_msg}`, got `{err}`"),
            )?;
        }
    }

    // R-2: Non-scalar `InstKind::Load` of partially-initialized structs, arrays, and vectors can
    // decode uninitialized fields/lanes to `InterpValue::Undef` without trapping. `run_sccp`,
    // `run_inst_combine`, and `filter_definitely_initialized_keys` (`mem2reg`/`sroa`) must treat
    // those loaded aggregates and their extracted scalars as `may_be_undef`.
    let r2_mir = "
        func external @r2_inst_combine_struct_mul0() -> i32 {
          slot %s: struct { i32, i32 }
        bb0:
          %sp = stack_addr %s
          %fa = field_addr %sp, struct { i32, i32 }, 0
          %c1 = const i32 1
          store i32 %c1, %fa
          %sv = load struct { i32, i32 }, %sp
          %x = extract_value %sv, 1
          %c0 = const i32 0
          %r = mul i32 %x, %c0
          ret %r
        }

        func external @r2_inst_combine_struct_xor_self() -> i32 {
          slot %s: struct { i32, i32 }
        bb0:
          %sp = stack_addr %s
          %fa = field_addr %sp, struct { i32, i32 }, 0
          %c1 = const i32 1
          store i32 %c1, %fa
          %sv = load struct { i32, i32 }, %sp
          %x = extract_value %sv, 1
          %r = xor i32 %x, %x
          ret %r
        }

        func external @r2_inst_combine_struct_cmp_self() -> i1 {
          slot %s: struct { i32, i32 }
        bb0:
          %sp = stack_addr %s
          %fa = field_addr %sp, struct { i32, i32 }, 0
          %c1 = const i32 1
          store i32 %c1, %fa
          %sv = load struct { i32, i32 }, %sp
          %x = extract_value %sv, 1
          %r = cmp.eq i32 %x, %x
          ret %r
        }

        func external @r2_inst_combine_array_and0() -> i32 {
          slot %a: [i32; 2]
        bb0:
          %ap = stack_addr %a
          %c1 = const i32 1
          store i32 %c1, %ap
          %av = load [i32; 2], %ap
          %x = extract_value %av, 1
          %c0 = const i32 0
          %r = and i32 %x, %c0
          ret %r
        }

        func external @r2_inst_combine_vec_mul0() -> i32 {
          slot %v: vec<2 x i32>
        bb0:
          %vp = stack_addr %v
          %c1 = const i32 1
          store i32 %c1, %vp
          %vv = load vec<2 x i32>, %vp
          %i1 = const i32 1
          %x = vec_extract %vv, %i1
          %c0 = const i32 0
          %r = mul i32 %x, %c0
          ret %r
        }

        func external @r2_sccp_select_cond() -> i32 {
          slot %s: struct { i8, i1 }
        bb0:
          %sp = stack_addr %s
          %fa = field_addr %sp, struct { i8, i1 }, 0
          %c1 = const i8 1
          store i8 %c1, %fa
          %sv = load struct { i8, i1 }, %sp
          %c = extract_value %sv, 1
          %k = const i32 9
          %r = select i32 %c, %k, %k
          ret %r
        }

        func external @r2_mem2reg_slot_uninit() -> i32 {
          slot %s: struct { i32, i32 }
          slot %t: i32
        bb0:
          %sp = stack_addr %s
          %fa = field_addr %sp, struct { i32, i32 }, 0
          %c1 = const i32 1
          store i32 %c1, %fa
          %sv = load struct { i32, i32 }, %sp
          %x = extract_value %sv, 1
          %tp = stack_addr %t
          store i32 %x, %tp
          %v = load i32, %tp
          %z = const i32 0
          ret %z
        }

        func external @r2_sroa_slot_uninit() -> i32 {
          slot %s: struct { i32, i32 }
          slot %dst: struct { i32, i32 }
        bb0:
          %sp = stack_addr %s
          %fa = field_addr %sp, struct { i32, i32 }, 0
          %c1 = const i32 1
          store i32 %c1, %fa
          %sv = load struct { i32, i32 }, %sp
          %x = extract_value %sv, 1
          %dp = stack_addr %dst
          %d0 = field_addr %dp, struct { i32, i32 }, 0
          store i32 %c1, %d0
          %d1 = field_addr %dp, struct { i32, i32 }, 1
          store i32 %x, %d1
          %v = load i32, %d1
          %z = const i32 0
          ret %z
        }
    ";

    let r2_traps: &[(&str, &str)] = &[
        ("r2_inst_combine_struct_mul0", "use of undef value"),
        ("r2_inst_combine_struct_xor_self", "use of undef value"),
        ("r2_inst_combine_struct_cmp_self", "use of undef value"),
        ("r2_inst_combine_array_and0", "use of undef value"),
        ("r2_inst_combine_vec_mul0", "use of undef value"),
        ("r2_sccp_select_cond", "use of undef select condition"),
        ("r2_mem2reg_slot_uninit", "read of uninitialized memory"),
        ("r2_sroa_slot_uninit", "read of uninitialized memory"),
    ];
    for &(fname, expected_msg) in r2_traps {
        for lvl in [OptLevel::O0, OptLevel::O1, OptLevel::O2] {
            let mut m = parse_module(r2_mir)?;
            let _ = optimize(&mut m, lvl)?;
            verify_module(&m)?;
            let err =
                interpret_with_handler(&m, fname, &[], strict_cfg, stratum_mir::NoopExternHandler)
                    .err()
                    .ok_or_else(|| format!("R-2 `{fname}` at {lvl:?} must trap"))?
                    .to_string();
            ensure(
                err.contains(expected_msg),
                format!("R-2 `{fname}` at {lvl:?} expected `{expected_msg}`, got `{err}`"),
            )?;
        }
    }

    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "covers Batch 9 Round 4 R-8, R-9, R-11, R-12, R-13, and R-14 MIR regressions"
)]
fn review_batch9_round4_nonblocking_mir_fixes() -> TestResult {
    use stratum_mir::{ConstValue, PointerVal, StructField};

    // R-8: `InterpMemory::copy_bytes` handles overlapping and cross-allocation copies without
    // temporary heap allocations (tested near `max_memory_bytes`).
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m.ty_int(IntBits::I8)?;
        let mut mem = InterpMemory::with_limits(DataLayout::lp64(), true, 16_384, 64);
        let a1 = mem.checked_alloc(4096, 8, true, false)?;
        let a2 = mem.checked_alloc(4096, 8, true, false)?;
        let p1 = PointerVal::from_alloc(a1, 0);
        let p2 = PointerVal::from_alloc(a2, 0);
        for i in 0..8_u8 {
            mem.store_value(
                &m,
                p1.wrapping_byte_add(i64::from(i)),
                &InterpValue::int(IntBits::I8, u128::from(i + 1)),
            )?;
        }
        // Overlapping forward and backward copy within a1.
        mem.copy_bytes(p1.wrapping_byte_add(2), p1, 6, true)?;
        let got_overlap = mem.load_value(&m, p1.wrapping_byte_add(4), i8_ty)?;
        ensure(
            got_overlap == InterpValue::int(IntBits::I8, 3),
            format!("R-8 overlapping copy expected 3, got {got_overlap:?}"),
        )?;
        // Disjoint cross-allocation copy (both orders a1->a2 and a2->a1).
        mem.copy_bytes(p2, p1, 8, false)?;
        mem.copy_bytes(p1, p2, 8, false)?;
        let got_cross = mem.load_value(&m, p2.wrapping_byte_add(5), i8_ty)?;
        ensure(
            got_cross == InterpValue::int(IntBits::I8, 4),
            format!("R-8 cross-alloc copy expected 4, got {got_cross:?}"),
        )?;
    }

    // R-9: `InterpMemory::va_arg` enforces `max_memory_bytes` before cloning large aggregates.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m.ty_int(IntBits::I8)?;
        let arr_ty = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 600,
        })?;
        // A 600-byte `Raw` aggregate fits within `max_memory_bytes = 1024` during `va_start`,
        // while cloning it in `va_arg` would require `600 + 600 = 1200 > 1024` value bytes.
        let mut mem = InterpMemory::with_limits(DataLayout::lp64(), true, 1024, 64);
        let ap_aid = mem.checked_alloc(8, 8, true, true)?;
        let ap_slot = PointerVal::from_alloc(ap_aid, 0);
        let big_val = InterpValue::Raw {
            ty: arr_ty,
            bytes: vec![0; 600],
            init: vec![0xff; 600],
            prov: vec![None; 600],
        };
        let _h = mem.va_start(&m, ap_slot, vec![big_val])?;
        ensure(
            matches!(mem.va_arg(&m, ap_slot), Err(Error::Interp(_))),
            "R-9 InterpMemory::va_arg must reject cloning over max_memory_bytes",
        )?;
    }

    // R-11: `PassManager::set_verify_each(true)` verifies upfront even when passes are non-empty.
    {
        let mut m = MirModule::new();
        let i32_ty = m.ty_int(IntBits::I32)?;
        let sig = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i32_ty,
            variadic: false,
        })?;
        let fname = m.intern("bad_entry")?;
        let fid = m.add_func(MirFunction::new(
            fname,
            sig,
            Linkage::External,
            default_span(),
        ))?;
        let mut b = FuncBuilder::new(&mut m, fid)?;
        // Missing terminator on entry block -> invalid MIR.
        let _ = b.const_int(IntBits::I32, 1)?;
        let mut pm = PassManager::for_level(OptLevel::O1);
        pm.set_verify_each(true);
        ensure(
            matches!(pm.run(&mut m), Err(Error::Verify(_))),
            "R-11 PassManager::run with verify_each=true must verify upfront before running passes",
        )?;
    }

    // R-12: `run_loop_unroll` unrolls multiple sequential small constant-trip loops in one pass.
    {
        let src = "\
            func external @two_loops() -> i32 {
            bb0:
              %c0 = const i32 0
              %c1 = const i32 1
              %c3 = const i32 3
              %c4 = const i32 4
              jump bb1(%c0, %c0)
            bb1(%i: i32, %acc1: i32):
              %cond1 = cmp.slt i32 %i, %c3
              br %cond1, bb2, bb3(%acc1)
            bb2:
              %acc1_next = add i32 %acc1, %i
              %i_next = add i32 %i, %c1
              jump bb1(%i_next, %acc1_next)
            bb3(%s1: i32):
              jump bb4(%c0, %s1)
            bb4(%j: i32, %acc2: i32):
              %cond2 = cmp.slt i32 %j, %c4
              br %cond2, bb5, bb6(%acc2)
            bb5:
              %acc2_next = add i32 %acc2, %j
              %j_next = add i32 %j, %c1
              jump bb4(%j_next, %acc2_next)
            bb6(%res: i32):
              ret %res
            }
        ";
        let mut m = parse_module(src)?;
        let before = interpret(&m, "two_loops", &[])?.value.as_signed_int();
        let mut pm = PassManager::new();
        pm.add_pass(PassId::LoopUnroll);
        pm.set_verify_each(true);
        ensure(pm.run(&mut m)?, "R-12 LoopUnroll should unroll both loops")?;
        let after = interpret(&m, "two_loops", &[])?.value.as_signed_int();
        ensure(
            before == Some(9) && after == Some(9),
            format!("R-12 two_loops expected 9 before and after, got {before:?} / {after:?}"),
        )?;
        let fid = m.find_func("two_loops").ok_or("missing two_loops")?;
        let cfg = stratum_mir::CfgAnalysis::compute(m.func(fid));
        ensure(
            cfg.natural_loops(m.func(fid)).is_empty(),
            format!(
                "R-12 both loops should be unrolled in a single LoopUnroll pass:\n{}",
                m.dump()
            ),
        )?;
    }

    // R-13: `FpExt` / `FpTrunc` between `f64` and `f128` quiet signaling NaNs.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let f64_ty = m.ty_float(FloatKind::F64)?;
        let f128_ty = m.ty_float(FloatKind::F128)?;
        let i64_ty = m.ty_int(IntBits::I64)?;
        let i128_ty = m.ty_int(IntBits::I128)?;
        let sig1 = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i128_ty,
            variadic: false,
        })?;
        let f1_name = m.intern("widen_snan")?;
        let f1 = m.add_func(MirFunction::new(
            f1_name,
            sig1,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, f1)?;
            let snan = b.const_val(ConstValue::Float64(0x7ff0_0000_0000_0001))?;
            let ext = b.cast(CastOp::FpExt, snan, f128_ty)?;
            let bits = b.cast(CastOp::BitCast, ext, i128_ty)?;
            b.ret(Some(bits))?;
        }
        let sig2 = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: i64_ty,
            variadic: false,
        })?;
        let f2_name = m.intern("narrow_snan")?;
        let f2 = m.add_func(MirFunction::new(
            f2_name,
            sig2,
            Linkage::External,
            default_span(),
        ))?;
        {
            let mut b = FuncBuilder::new(&mut m, f2)?;
            let snan = b.const_val(ConstValue::Float128((0x7fff_u128 << 112) | (1_u128 << 110)))?;
            let tr = b.cast(CastOp::FpTrunc, snan, f64_ty)?;
            let bits = b.cast(CastOp::BitCast, tr, i64_ty)?;
            b.ret(Some(bits))?;
        }
        verify_module(&m)?;
        let w_o0 = interpret(&m, "widen_snan", &[])?.value.as_int();
        let n_o0 = interpret(&m, "narrow_snan", &[])?.value.as_int();
        let _ = optimize(&mut m, OptLevel::O2)?;
        let w_o2 = interpret(&m, "widen_snan", &[])?.value.as_int();
        let n_o2 = interpret(&m, "narrow_snan", &[])?.value.as_int();
        ensure(
            w_o0.is_some_and(|(_, v)| (v & (1_u128 << 111)) != 0) && w_o0 == w_o2,
            format!("R-13 widen_snan must quiet bit 111 at O0 and O2: {w_o0:?} vs {w_o2:?}"),
        )?;
        ensure(
            n_o0.is_some_and(|(_, v)| (v & (1_u128 << 51)) != 0) && n_o0 == n_o2,
            format!("R-13 narrow_snan must quiet bit 51 at O0 and O2: {n_o0:?} vs {n_o2:?}"),
        )?;
    }

    // R-14: `verify_const` preserves specific inner errors inside union field-0 aggregate constants.
    {
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let ptr_ty = m.ty_ptr()?;
        let i32_ty = m.ty_int(IntBits::I32)?;
        let st_ty = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: ptr_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        let u_ty = m.intern_type(MirType::Union {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: st_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                },
            ],
        })?;
        let g_sym = m.intern("bad_u")?;
        let bad_fid = stratum_arena::Id::from_raw(999);
        let _ = m.add_global(stratum_mir::GlobalVar {
            name: g_sym,
            ty: u_ty,
            linkage: Linkage::Internal,
            is_const: true,
            align: None,
            thread_local: false,
            init: Some(ConstValue::Aggregate {
                ty: u_ty,
                elements: vec![ConstValue::Aggregate {
                    ty: st_ty,
                    elements: vec![ConstValue::FuncAddr(bad_fid)],
                }],
            }),
            span: default_span(),
        })?;
        let err = verify_module(&m)
            .err()
            .ok_or("R-14 invalid FuncAddr inside union field-0 struct must fail")?
            .to_string();
        ensure(
            !err.contains("union aggregate constant value must match field 0"),
            format!("R-14 inner error must not be masked by union field-0 message, got: {err}"),
        )?;
    }

    Ok(())
}
