//! End-to-end differential tests (`C -> HIR -> MIR -> LIR (Virtual & Framed) -> Raised MIR`)
//! plus direct MIR/LIR coverage for peephole, regalloc, spills, parallel-copy cycles, atomics,
//! intrinsics, dynamic alloca, memops, traps, and error paths.

use stratum_arena::Interner;
use stratum_c_bridge::CDataModel;
use stratum_c_lexer::Dialect;
use stratum_diagnostics::{FileId, Span};
use stratum_lir::{
    AbiLocation, AddrMode, Allocation, CallArg, CallRet, Error, FloatBinOp, FloatPred, FloatUnOp,
    FrameSlot, FrameSlotRole, FuncRetSpec, IntBinOp, IntPred, IntUnOp, IntWidth, LirBridge as _,
    LirCallee, LirDataItem, LirDebugLocation, LirDebugVar, LirExternHandler, LirFloatKind,
    LirFunction, LirGlobal, LirInstKind, LirInterpConfig, LirInterpMem, LirInterpResult, LirModule,
    LirSection, LirStage, LirSymbolRef, LirTarget, LirTerm, LirType, LirVal, MemSize, MirLirBridge,
    NoopLirExternHandler, PhysReg, RegRole, VReg, allocate_registers, compile_lir, finalize_frames,
    interpret, interpret_with_handler, parse_module, peephole_optimize, verify_module,
};
use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, ConstValue, DataLayout,
    DebugLocation, DebugVar, FloatKind, FuncBuilder, GlobalVar, HirMirBridge, InstKind, IntBits,
    InterpConfig, InterpValue, Intrinsic, Linkage, LowerOptions, MemFlags, MirFunction,
    MirInterpreter, MirModule, MirType, OptLevel, StackSlot, StructField, Terminator, UnOp,
    optimize,
};

fn sp() -> Span {
    Span::new(FileId::from_raw(0), 0, 0)
}

#[expect(clippy::unwrap_used, reason = "test helper")]
fn c_to_mir(src: &str, target: LirTarget, opt: OptLevel) -> MirModule {
    let dl = target.data_layout();
    let dm = if target == LirTarget::X86_64Win64 {
        CDataModel::llp64()
    } else {
        CDataModel::lp64()
    };
    let mut interner = Interner::new();
    let lexed = stratum_c_lexer::lex(src, FileId::from_raw(0), &mut interner).unwrap();
    assert!(!lexed.has_errors(), "lex errors: {:?}", lexed.diagnostics);
    let fin = stratum_c_parser::finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
    assert!(
        fin.diagnostics.is_empty(),
        "finalize errors: {:?}",
        fin.diagnostics
    );
    let parsed = stratum_c_parser::parse_with_dialect(&fin.tokens, interner, Dialect::C23).unwrap();
    assert!(
        !parsed.has_errors(),
        "parse errors: {:?}",
        parsed.diagnostics
    );
    let lowered = stratum_c_bridge::lower_with_data_model(&parsed.ast, dm).unwrap();
    assert!(
        !lowered.has_errors(),
        "hir errors: {:?}",
        lowered.diagnostics
    );
    let resolve_layout = Some(dl.hir_resolve_layout_for(&lowered.hir));
    let sema = stratum_hir::resolve_with_layout(&lowered.hir, resolve_layout).unwrap();
    let bridge = HirMirBridge {
        options: LowerOptions {
            data_layout: Some(dl),
        },
    };
    let mut mir = bridge.lower_resolved(&lowered.hir, &sema).unwrap();
    let _ = optimize(&mut mir, opt).unwrap();
    stratum_mir::verify_module(&mir).unwrap();
    mir
}

#[expect(clippy::unwrap_used, clippy::panic, reason = "test helper")]
fn run_mir_i64(mir: &MirModule, entry: &str, args: &[InterpValue]) -> i64 {
    let cfg = InterpConfig {
        layout: mir.data_layout().unwrap_or_else(DataLayout::lp64),
        ..InterpConfig::default()
    };
    let fid = mir.find_func(entry).unwrap();
    let mut interp = MirInterpreter::new(mir, cfg).unwrap();
    let res = interp.call(fid, args).unwrap();
    match res.value {
        InterpValue::Int { bits, value } => {
            let w = match bits.bits() {
                1..=8 => IntWidth::I8,
                9..=16 => IntWidth::I16,
                17..=32 => IntWidth::I32,
                _ => IntWidth::I64,
            };
            #[expect(
                clippy::cast_possible_truncation,
                reason = "MIR test returns fit in 64 bits"
            )]
            w.sext(value as u64)
        }
        other => panic!("unexpected MIR return value: {other:?}"),
    }
}

#[expect(
    clippy::cast_possible_wrap,
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helper reinterpreting two's-complement scalar return values as signed i64"
)]
fn run_lir_i64(lir: &LirModule, entry: &str, args: &[LirVal]) -> i64 {
    match interpret(lir, entry, args).unwrap() {
        LirInterpResult::Return(vals) => match vals.first().copied().unwrap() {
            LirVal::I8(v) => i64::from(v as i8),
            LirVal::I16(v) => i64::from(v as i16),
            LirVal::I32(v) => i64::from(v as i32),
            LirVal::I64(v) => v as i64,
            other => panic!("unexpected LIR return value: {other:?}"),
        },
        other => panic!("unexpected LIR interp outcome: {other:?}"),
    }
}

/// Runs differential equivalence:
/// `MirInterpreter(orig) == LirInterpreter(virtual) == LirInterpreter(framed) == MirInterpreter(raised)`
#[expect(clippy::unwrap_used, reason = "test helper")]
fn assert_differential_c(src: &str, target: LirTarget, opt: OptLevel, expected: i64) {
    let mir = c_to_mir(src, target, opt);
    let mir_val = run_mir_i64(&mir, "main", &[]);
    assert_eq!(mir_val, expected, "MIR mismatch for target {target}");

    let bridge = MirLirBridge::new(target);
    let lir_virt = bridge.lower_from_mir(&mir).unwrap();
    assert_eq!(lir_virt.stage(), LirStage::Virtual);
    let virt_val = run_lir_i64(&lir_virt, "main", &[]);
    assert_eq!(virt_val, expected, "LIR virtual mismatch for {target}");

    // Round-trip through canonical text to obtain an independent copy for framing!
    let mut lir_framed = parse_module(&lir_virt.dump()).unwrap();
    compile_lir(&mut lir_framed).unwrap();
    assert_eq!(lir_framed.stage(), LirStage::Framed);
    let framed_val = run_lir_i64(&lir_framed, "main", &[]);
    assert_eq!(framed_val, expected, "LIR framed mismatch for {target}");

    let raised = bridge.raise_to_mir(&lir_framed).unwrap();
    stratum_mir::verify_module(&raised).unwrap();
    let raised_val = run_mir_i64(&raised, "main", &[]);
    assert_eq!(raised_val, expected, "Raised MIR mismatch for {target}");
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "tests 9 full C programs across all 5 targets"
)]
fn differential_c_programs_match_across_all_five_targets() {
    let programs: &[(&str, i64)] = &[
        (
            "
            int main(void) {
                int a = -37;
                int b = 5;
                unsigned int u = 100u;
                unsigned int v = 7u;
                int q = a / b;
                int r = a % b;
                unsigned int uq = u / v;
                unsigned int ur = u % v;
                int sh = ((a >> 2) ^ (b << 3)) & 0xff;
                return q + r + (int)uq + (int)ur + sh;
            }
            ",
            (-37 / 5) + (-37 % 5) + (100 / 7) + (100 % 7) + (((-37 >> 2) ^ (5 << 3)) & 0xff),
        ),
        (
            "
            int fact(int n) { return n <= 1 ? 1 : n * fact(n - 1); }
            int fib(int n) { return n <= 1 ? n : fib(n - 1) + fib(n - 2); }
            int main(void) { return fact(6) + fib(10); }
            ",
            720 + 55,
        ),
        (
            "
            int classify(int x) {
                switch (x) {
                    case -2: return 10;
                    case 0: return 20;
                    case 3: return 30;
                    default: return 1;
                }
            }
            int main(void) {
                int acc = 0;
                for (int i = -2; i <= 4; i++) {
                    acc += classify(i);
                }
                return acc;
            }
            ",
            10 + 1 + 20 + 1 + 1 + 30 + 1,
        ),
        (
            "
            const int K = 11;
            int g_arr[4] = {2, 4, 6, 8};
            int g_zero;
            int *g_ptr = &g_arr[2];
            int mul3(int x) { return x * 3; }
            int (*g_fn)(int) = mul3;
            int main(void) {
                g_zero = *g_ptr + K;
                return g_fn(g_zero) + g_arr[1];
            }
            ",
            (6 + 11) * 3 + 4,
        ),
        (
            "
            struct Pair { int a; int b; };
            struct Bits { signed int s : 5; unsigned int u : 6; };
            union U { int i; unsigned char bytes[4]; };
            struct Pair make_pair(int x, int y) {
                struct Pair p;
                p.a = x + 1;
                p.b = y * 2;
                return p;
            }
            int sum_pair(struct Pair p) { return p.a + p.b; }
            int main(void) {
                struct Pair p = make_pair(10, 7);
                struct Bits bf;
                bf.s = -5;
                bf.u = 40u;
                union U u;
                u.i = 0x01020304;
                return sum_pair(p) + bf.s + (int)bf.u + (int)u.bytes[0];
            }
            ",
            (11 + 14) - 5 + 40 + 4,
        ),
        (
            "
            int main(void) {
                double a = 12.5;
                double b = 2.5;
                float f = (float)(a / b) + 1.5f;
                double c = (double)f * 2.0 - 3.0;
                int cmp = (c > 9.5) + (c == 10.0) + (a != b) + (b <= a);
                return (int)c + cmp;
            }
            ",
            10 + 4,
        ),
        (
            "
            int sum10(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j) {
                return a + b*2 + c*3 + d*4 + e*5 + f*6 + g*7 + h*8 + i*9 + j*10;
            }
            double sumf10(double a, double b, double c, double d, double e, double f, double g, double h, double i, double j) {
                return a + b + c + d + e + f + g + h + i + j;
            }
            int main(void) {
                int s = sum10(1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
                double sf = sumf10(1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0);
                return s + (int)sf;
            }
            ",
            385 + 55,
        ),
        (
            "
            int bump(int x) { return x + 1; }
            int main(void) {
                int v0 = bump(0), v1 = bump(1), v2 = bump(2), v3 = bump(3);
                int v4 = bump(4), v5 = bump(5), v6 = bump(6), v7 = bump(7);
                int v8 = bump(8), v9 = bump(9), v10 = bump(10), v11 = bump(11);
                int v12 = bump(12), v13 = bump(13), v14 = bump(14), v15 = bump(15);
                int v16 = bump(16), v17 = bump(17), v18 = bump(18), v19 = bump(19);
                return v0+v1+v2+v3+v4+v5+v6+v7+v8+v9+v10+v11+v12+v13+v14+v15+v16+v17+v18+v19;
            }
            ",
            210,
        ),
        (
            "
            int main(void) {
                int a = 1, b = 2, c = 3;
                for (int i = 0; i < 7; i++) {
                    int t = a;
                    a = b;
                    b = c;
                    c = t + 1;
                }
                return a * 100 + b * 10 + c;
            }
            ",
            4 * 100 + 5 * 10 + 4,
        ),
    ];

    for &target in &[
        LirTarget::X86_64SysV,
        LirTarget::X86_64Win64,
        LirTarget::Aarch64Linux,
        LirTarget::Aarch64Darwin,
        LirTarget::Riscv64Linux,
    ] {
        for &(src, expected) in programs {
            assert_differential_c(src, target, OptLevel::O2, expected);
        }
    }
    if let Some(&(src, expected)) = programs.first() {
        assert_differential_c(src, LirTarget::X86_64SysV, OptLevel::O0, expected);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "constructs a comprehensive MIR module exercising memops, atomics, intrinsics, alloca, select, and tailcalls"
)]
fn mir_bridge_lowers_and_raises_memops_atomics_intrinsics_alloca_select_and_tailcalls() {
    let mut mir = MirModule::with_data_layout(DataLayout::lp64());
    let i1_ty = mir.ty_i1().unwrap();
    let i8_ty = mir.ty_int(IntBits::I8).unwrap();
    let i32_ty = mir.ty_i32().unwrap();
    let i64_ty = mir.ty_i64().unwrap();
    let f64_ty = mir.ty_float(FloatKind::F64).unwrap();
    let ptr_ty = mir.ty_ptr().unwrap();
    let ovf_ty = mir
        .intern_type(MirType::Struct {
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
        })
        .unwrap();
    let buf_arr = mir
        .intern_type(MirType::Array {
            elem: i8_ty,
            len: 16,
        })
        .unwrap();
    let cx_ty = mir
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

    // Helper function for tail call test
    let tail_sig = mir
        .intern_type(MirType::Func {
            params: vec![i64_ty],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let tail_name = mir.intern("tail_callee").unwrap();
    let tail_fid = mir
        .add_func(MirFunction::new(
            tail_name,
            tail_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();
    {
        let f = mir.func_mut(tail_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        let p = f.add_block_param(bb, i64_ty).unwrap();
        let (_, c7) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I64,
                    value: 7,
                }),
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        let (_, sum) = f
            .append_inst(
                bb,
                InstKind::Binary {
                    op: BinOp::Add,
                    lhs: p,
                    rhs: c7.unwrap(),
                },
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        f.set_terminator(bb, Terminator::Return(sum));
    }

    let main_sig = mir
        .intern_type(MirType::Func {
            params: vec![],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let main_name = mir.intern("main").unwrap();
    let main_fid = mir
        .add_func(MirFunction::new(
            main_name,
            main_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();
    {
        let f = mir.func_mut(main_fid);
        let buf_slot = f
            .add_slot(StackSlot {
                name: None,
                ty: buf_arr,
                align: Some(8),
                span: sp(),
            })
            .unwrap();
        let atom_slot = f
            .add_slot(StackSlot {
                name: None,
                ty: i64_ty,
                align: Some(8),
                span: sp(),
            })
            .unwrap();
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);

        // StackSave + dynamic Alloca + MemSet/MemCopy/MemMove + StackRestore
        let (_, saved) = f
            .append_inst(bb, InstKind::StackSave, Some(ptr_ty), sp())
            .unwrap();
        let (_, c16) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I64,
                    value: 16,
                }),
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        let (_, dyn_p) = f
            .append_inst(
                bb,
                InstKind::Alloca {
                    ty: i8_ty,
                    count: c16.unwrap(),
                    align: Some(16),
                },
                Some(ptr_ty),
                sp(),
            )
            .unwrap();
        let (_, c5_i8) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I8,
                    value: 5,
                }),
                Some(i8_ty),
                sp(),
            )
            .unwrap();
        let (_, buf_p) = f
            .append_inst(bb, InstKind::StackAddr(buf_slot), Some(ptr_ty), sp())
            .unwrap();
        f.append_inst(
            bb,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::MemSet { volatile: false },
                args: vec![dyn_p.unwrap(), c5_i8.unwrap(), c16.unwrap()],
            },
            None,
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::MemCopy { volatile: false },
                args: vec![buf_p.unwrap(), dyn_p.unwrap(), c16.unwrap()],
            },
            None,
            sp(),
        )
        .unwrap();
        let (_, c2) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I64,
                    value: 2,
                }),
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        let (_, buf_p2) = f
            .append_inst(
                bb,
                InstKind::ElemAddr {
                    base: buf_p.unwrap(),
                    elem_ty: i8_ty,
                    index: c2.unwrap(),
                },
                Some(ptr_ty),
                sp(),
            )
            .unwrap();
        let (_, c8) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I64,
                    value: 8,
                }),
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        f.append_inst(
            bb,
            InstKind::CallIntrinsic {
                intrinsic: Intrinsic::MemMove { volatile: false },
                args: vec![buf_p2.unwrap(), buf_p.unwrap(), c8.unwrap()],
            },
            None,
            sp(),
        )
        .unwrap();
        f.append_inst(bb, InstKind::StackRestore(saved.unwrap()), None, sp())
            .unwrap();

        // Atomics: store, load, all 11 RMW ops, cmpxchg, fence
        let (_, ap) = f
            .append_inst(bb, InstKind::StackAddr(atom_slot), Some(ptr_ty), sp())
            .unwrap();
        let (_, c10) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I64,
                    value: 10,
                }),
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        f.append_inst(
            bb,
            InstKind::AtomicStore {
                ptr: ap.unwrap(),
                val: c10.unwrap(),
                ordering: AtomicOrdering::Release,
            },
            None,
            sp(),
        )
        .unwrap();
        let (_, aload) = f
            .append_inst(
                bb,
                InstKind::AtomicLoad {
                    ptr: ap.unwrap(),
                    ty: i64_ty,
                    ordering: AtomicOrdering::Acquire,
                },
                Some(i64_ty),
                sp(),
            )
            .unwrap();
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
            let _ = f
                .append_inst(
                    bb,
                    InstKind::AtomicRmw {
                        op,
                        ptr: ap.unwrap(),
                        val: c10.unwrap(),
                        ordering: AtomicOrdering::SeqCst,
                    },
                    Some(i64_ty),
                    sp(),
                )
                .unwrap();
        }
        let _ = f
            .append_inst(
                bb,
                InstKind::AtomicCmpXchg {
                    ptr: ap.unwrap(),
                    expected: c10.unwrap(),
                    desired: c16.unwrap(),
                    success: AtomicOrdering::AcqRel,
                    failure: AtomicOrdering::Acquire,
                    weak: false,
                },
                Some(cx_ty),
                sp(),
            )
            .unwrap();
        f.append_inst(
            bb,
            InstKind::Fence {
                ordering: AtomicOrdering::SeqCst,
            },
            None,
            sp(),
        )
        .unwrap();

        // Bit intrinsics & overflow intrinsics & float intrinsics
        let (_, c32_a) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I32,
                    value: 0x0012_3400,
                }),
                Some(i32_ty),
                sp(),
            )
            .unwrap();
        let (_, c32_b) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Int {
                    bits: IntBits::I32,
                    value: 7,
                }),
                Some(i32_ty),
                sp(),
            )
            .unwrap();
        let mut bit_acc = c32_b.unwrap();
        for intr in [
            Intrinsic::Clz,
            Intrinsic::Ctz,
            Intrinsic::Popcnt,
            Intrinsic::Bswap,
            Intrinsic::BitReverse,
        ] {
            let (_, r) = f
                .append_inst(
                    bb,
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![c32_a.unwrap()],
                    },
                    Some(i32_ty),
                    sp(),
                )
                .unwrap();
            let (_, xored) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: BinOp::Xor,
                        lhs: bit_acc,
                        rhs: r.unwrap(),
                    },
                    Some(i32_ty),
                    sp(),
                )
                .unwrap();
            bit_acc = xored.unwrap();
        }
        for intr in [
            Intrinsic::SAddOverflow,
            Intrinsic::UAddOverflow,
            Intrinsic::SSubOverflow,
            Intrinsic::USubOverflow,
            Intrinsic::SMulOverflow,
            Intrinsic::UMulOverflow,
        ] {
            let (_, ov) = f
                .append_inst(
                    bb,
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![c32_a.unwrap(), c32_b.unwrap()],
                    },
                    Some(ovf_ty),
                    sp(),
                )
                .unwrap();
            let (_, ev) = f
                .append_inst(
                    bb,
                    InstKind::ExtractValue {
                        agg: ov.unwrap(),
                        index: 0,
                    },
                    Some(i32_ty),
                    sp(),
                )
                .unwrap();
            let (_, added) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: BinOp::Add,
                        lhs: bit_acc,
                        rhs: ev.unwrap(),
                    },
                    Some(i32_ty),
                    sp(),
                )
                .unwrap();
            bit_acc = added.unwrap();
        }

        let (_, cf1) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Float64((-9.0_f64).to_bits())),
                Some(f64_ty),
                sp(),
            )
            .unwrap();
        let (_, cf2) = f
            .append_inst(
                bb,
                InstKind::Const(ConstValue::Float64(4.0_f64.to_bits())),
                Some(f64_ty),
                sp(),
            )
            .unwrap();
        let (_, fabs_v) = f
            .append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FAbs,
                    args: vec![cf1.unwrap()],
                },
                Some(f64_ty),
                sp(),
            )
            .unwrap();
        let (_, fsqrt_v) = f
            .append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FSqrt,
                    args: vec![fabs_v.unwrap()],
                },
                Some(f64_ty),
                sp(),
            )
            .unwrap();
        let (_, fmin_v) = f
            .append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FMin,
                    args: vec![fsqrt_v.unwrap(), cf2.unwrap()],
                },
                Some(f64_ty),
                sp(),
            )
            .unwrap();
        let (_, fmax_v) = f
            .append_inst(
                bb,
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::FMax,
                    args: vec![fmin_v.unwrap(), cf2.unwrap()],
                },
                Some(f64_ty),
                sp(),
            )
            .unwrap();
        let (_, f_to_i) = f
            .append_inst(
                bb,
                InstKind::Cast {
                    op: CastOp::FpToSi,
                    val: fmax_v.unwrap(),
                    to: i64_ty,
                },
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        let (_, bit_ext) = f
            .append_inst(
                bb,
                InstKind::Cast {
                    op: CastOp::SExt,
                    val: bit_acc,
                    to: i64_ty,
                },
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        let (_, cond) = f
            .append_inst(
                bb,
                InstKind::Cmp {
                    op: CmpOp::Eq,
                    lhs: aload.unwrap(),
                    rhs: c10.unwrap(),
                },
                Some(i1_ty),
                sp(),
            )
            .unwrap();
        let (_, sel) = f
            .append_inst(
                bb,
                InstKind::Select {
                    cond: cond.unwrap(),
                    then_val: f_to_i.unwrap(),
                    else_val: c16.unwrap(),
                },
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        let (_, tot) = f
            .append_inst(
                bb,
                InstKind::Binary {
                    op: BinOp::Add,
                    lhs: sel.unwrap(),
                    rhs: bit_ext.unwrap(),
                },
                Some(i64_ty),
                sp(),
            )
            .unwrap();
        f.set_terminator(
            bb,
            Terminator::ReturnCall {
                callee: Callee::Direct(tail_fid),
                args: vec![tot.unwrap()],
            },
        );
    }

    stratum_mir::verify_module(&mir).unwrap();
    let expected = run_mir_i64(&mir, "main", &[]);

    for &target in &[
        LirTarget::X86_64SysV,
        LirTarget::X86_64Win64,
        LirTarget::Aarch64Linux,
        LirTarget::Aarch64Darwin,
        LirTarget::Riscv64Linux,
    ] {
        let bridge = MirLirBridge::new(target);
        let mut lir = bridge.lower_from_mir(&mir).unwrap();
        assert_eq!(run_lir_i64(&lir, "main", &[]), expected);
        compile_lir(&mut lir).unwrap();
        assert_eq!(run_lir_i64(&lir, "main", &[]), expected);
        let raised = bridge.raise_to_mir(&lir).unwrap();
        stratum_mir::verify_module(&raised).unwrap();
        assert_eq!(run_mir_i64(&raised, "main", &[]), expected);
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "builds and executes extern-call, trap, fuel, and div-by-zero test functions"
)]
fn interpreter_handles_extern_calls_traps_fuel_depth_and_errors() {
    struct AddExtern;
    impl LirExternHandler for AddExtern {
        fn call(
            &mut self,
            name: &str,
            args: &[LirVal],
            _mem: &mut LirInterpMem,
        ) -> stratum_lir::Result<Vec<LirVal>> {
            if name != "host_add" {
                return Err(Error::Interp(format!("unexpected extern `{name}`")));
            }
            let lhs = match args.first().copied() {
                Some(LirVal::I64(x)) => x,
                _ => 0,
            };
            let rhs = match args.get(1).copied() {
                Some(LirVal::I64(x)) => x,
                _ => 0,
            };
            Ok(vec![LirVal::I64(lhs + rhs)])
        }
    }

    let mut module = LirModule::new(LirTarget::X86_64SysV);
    let ext_n = module.intern("host_add").unwrap();
    let mut ext_f = LirFunction::new(ext_n, Linkage::External, sp());
    let pa = ext_f.add_vreg(LirType::I64, RegRole::General).unwrap();
    let pb = ext_f.add_vreg(LirType::I64, RegRole::General).unwrap();
    ext_f.params = vec![
        CallArg {
            vreg: pa,
            loc: AbiLocation::Reg(PhysReg::gpr(7)),
        },
        CallArg {
            vreg: pb,
            loc: AbiLocation::Reg(PhysReg::gpr(6)),
        },
    ];
    ext_f.returns = vec![FuncRetSpec {
        ty: LirType::I64,
        loc: AbiLocation::Reg(PhysReg::gpr(0)),
    }];
    let ext_fid = module.add_func(ext_f).unwrap();

    let call_n = module.intern("call_ext").unwrap();
    let call_fid = module
        .add_func(LirFunction::new(call_n, Linkage::External, sp()))
        .unwrap();
    {
        let func = module.func_mut(call_fid);
        let lhs = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        let rhs = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        let res = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        func.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let bb = func.add_block(None, sp()).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: lhs,
                value: 19,
            },
            sp(),
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: rhs,
                value: 23,
            },
            sp(),
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(ext_fid),
                args: vec![
                    CallArg {
                        vreg: lhs,
                        loc: AbiLocation::Reg(PhysReg::gpr(7)),
                    },
                    CallArg {
                        vreg: rhs,
                        loc: AbiLocation::Reg(PhysReg::gpr(6)),
                    },
                ],
                rets: vec![CallRet {
                    vreg: res,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: res,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
    }

    let trap_n = module.intern("do_trap").unwrap();
    let trap_fid = module
        .add_func(LirFunction::new(trap_n, Linkage::External, sp()))
        .unwrap();
    {
        let func = module.func_mut(trap_fid);
        let bb = func.add_block(None, sp()).unwrap();
        func.entry = Some(bb);
        func.set_terminator(bb, LirTerm::Trap(99));
    }

    let loop_n = module.intern("inf_loop").unwrap();
    let loop_fid = module
        .add_func(LirFunction::new(loop_n, Linkage::External, sp()))
        .unwrap();
    {
        let func = module.func_mut(loop_fid);
        let bb = func.add_block(None, sp()).unwrap();
        func.entry = Some(bb);
        func.set_terminator(bb, LirTerm::Jump(bb));
    }

    let div0_n = module.intern("div_zero").unwrap();
    let div0_fid = module
        .add_func(LirFunction::new(div0_n, Linkage::External, sp()))
        .unwrap();
    {
        let func = module.func_mut(div0_fid);
        let lhs = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        let rhs = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        let res = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        let bb = func.add_block(None, sp()).unwrap();
        func.entry = Some(bb);
        func.append_inst(bb, LirInstKind::ConstInt { dst: lhs, value: 1 }, sp())
            .unwrap();
        func.append_inst(bb, LirInstKind::ConstInt { dst: rhs, value: 0 }, sp())
            .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::SDiv,
                width: IntWidth::I64,
                dst: res,
                lhs,
                rhs,
            },
            sp(),
        )
        .unwrap();
        func.set_terminator(bb, LirTerm::Return(vec![]));
    }

    let mut handler = AddExtern;
    let res = interpret_with_handler(
        &module,
        "call_ext",
        &[],
        LirInterpConfig::default(),
        &mut handler,
    )
    .unwrap();
    assert_eq!(res, LirInterpResult::Return(vec![LirVal::I64(42)]));
    assert!(interpret(&module, "call_ext", &[]).is_err());

    assert_eq!(
        interpret(&module, "do_trap", &[]).unwrap(),
        LirInterpResult::Trap(99)
    );
    let mut noop = NoopLirExternHandler;
    let oom = interpret_with_handler(
        &module,
        "inf_loop",
        &[],
        LirInterpConfig {
            max_steps: 20,
            max_depth: 16,
        },
        &mut noop,
    )
    .unwrap();
    assert_eq!(oom, LirInterpResult::OutOfFuel);
    assert!(interpret(&module, "div_zero", &[]).is_err());
    assert!(interpret(&module, "no_such_fn", &[]).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercises peephole, regalloc, and frame finalization stage transitions"
)]
fn peephole_and_regalloc_stage_transitions_and_errors() {
    let mut module = LirModule::new(LirTarget::X86_64SysV);
    let fname = module.intern("peep").unwrap();
    let fid = module
        .add_func(LirFunction::new(fname, Linkage::External, sp()))
        .unwrap();
    {
        let func = module.func_mut(fid);
        let slot = func
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 16,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp(),
            })
            .unwrap();
        let p0 = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let p1 = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let val = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        let out = func.add_vreg(LirType::I64, RegRole::General).unwrap();
        func.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        let bb0 = func.add_block(None, sp()).unwrap();
        let bb1 = func.add_block(None, sp()).unwrap();
        let bb2 = func.add_block(None, sp()).unwrap();
        func.entry = Some(bb0);
        func.append_inst(
            bb0,
            LirInstKind::ConstInt {
                dst: val,
                value: 77,
            },
            sp(),
        )
        .unwrap();
        func.append_inst(bb0, LirInstKind::Move { dst: val, src: val }, sp())
            .unwrap();
        func.append_inst(bb0, LirInstKind::ParallelCopy(vec![]), sp())
            .unwrap();
        func.append_inst(bb0, LirInstKind::FrameAddr { dst: p0, slot }, sp())
            .unwrap();
        func.append_inst(
            bb0,
            LirInstKind::PtrAddImm {
                dst: p1,
                base: p0,
                offset: 8,
            },
            sp(),
        )
        .unwrap();
        func.append_inst(
            bb0,
            LirInstKind::Store {
                addr: AddrMode::BaseOffset {
                    base: p1,
                    offset: 0,
                },
                val,
                size: MemSize::B8,
                volatile: false,
            },
            sp(),
        )
        .unwrap();
        func.append_inst(
            bb0,
            LirInstKind::Load {
                dst: out,
                addr: AddrMode::BaseOffset {
                    base: p1,
                    offset: 0,
                },
                size: MemSize::B8,
                volatile: false,
            },
            sp(),
        )
        .unwrap();
        func.set_terminator(bb0, LirTerm::Jump(bb1));
        func.set_terminator(bb1, LirTerm::Jump(bb2));
        func.set_terminator(
            bb2,
            LirTerm::Return(vec![CallRet {
                vreg: out,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
    }

    assert!(peephole_optimize(&mut module).unwrap());
    assert!(finalize_frames(&mut module).is_err());

    allocate_registers(&mut module).unwrap();
    assert_eq!(module.stage(), LirStage::Allocated);
    finalize_frames(&mut module).unwrap();
    assert_eq!(module.stage(), LirStage::Framed);
    verify_module(&module).unwrap();
    assert_eq!(run_lir_i64(&module, "peep", &[]), 77);
    let _ = (
        FloatBinOp::FAdd,
        FloatPred::OEq,
        FloatUnOp::FNeg,
        IntUnOp::Neg,
        LirFloatKind::F32,
        VReg::from_raw(0),
        Error::Unsupported("x"),
        UnOp::Neg,
        BlockTarget::new(stratum_arena::Id::from_raw(0)),
    );
}

#[test]
fn unsupported_mir_constructs_return_clean_errors() {
    let mir32 = MirModule::with_data_layout(DataLayout::ilp32());
    assert!(
        MirLirBridge::new(LirTarget::X86_64SysV)
            .lower_from_mir(&mir32)
            .is_err()
    );

    let mut mir_f128 = MirModule::with_data_layout(DataLayout::lp64());
    let f128_ty = mir_f128.ty_float(FloatKind::F128).unwrap();
    let gname = mir_f128.intern("bigf").unwrap();
    mir_f128
        .add_global(GlobalVar {
            name: gname,
            ty: f128_ty,
            linkage: Linkage::External,
            init: Some(ConstValue::Float128(0)),
            is_const: false,
            thread_local: false,
            align: None,
            span: sp(),
        })
        .unwrap();
    assert!(matches!(
        MirLirBridge::new(LirTarget::X86_64SysV).lower_from_mir(&mir_f128),
        Err(Error::Unsupported(_))
    ));
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::indexing_slicing,
    reason = "covers regalloc parallel-copy cycles, fixed regs, callee/caller-saved eviction, decls, and debug spills"
)]
fn regalloc_covers_cycles_fixed_regs_eviction_and_debug_spills() {
    let mut m = LirModule::new(LirTarget::X86_64SysV);
    let ext_n = m.intern("ext").unwrap();
    let ext_fid = m
        .add_func(LirFunction::new(ext_n, Linkage::External, sp()))
        .unwrap();
    let fn_n = m.intern("regtest").unwrap();
    let fid = m
        .add_func(LirFunction::new(fn_n, Linkage::External, sp()))
        .unwrap();

    let (long_vregs, callee_long_vregs) = {
        let f = m.func_mut(fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);

        // Unused Fixed vreg (hits unused RegRole::Fixed branch).
        let _unused_fixed = f
            .add_vreg(LirType::I64, RegRole::Fixed(PhysReg::gpr(0)))
            .unwrap();

        // 3-way ParallelCopy cycle: [(a,b), (b,c), (c,a)] -> breaks cycle and exercises *s == cycle_dst true & false.
        let a = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let b = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let c = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: a, value: 1 }, sp())
            .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: b, value: 2 }, sp())
            .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: c, value: 3 }, sp())
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ParallelCopy(vec![(a, b), (b, c), (c, a)]),
            sp(),
        )
        .unwrap();

        // Fixed regs:
        // 1) fixed caller-saved free & non-call-crossing -> gets PhysReg::gpr(7)
        // 2) overlapping fixed for same PhysReg::gpr(7) while active -> conflicts & spills
        // 3) fixed caller-saved crossing a call -> spills
        // 4) fixed callee-saved (rbx = gpr(3)) crossing a call -> succeeds
        let fx1 = f
            .add_vreg(LirType::I64, RegRole::Fixed(PhysReg::gpr(7)))
            .unwrap();
        let fx2 = f
            .add_vreg(LirType::I64, RegRole::Fixed(PhysReg::gpr(7)))
            .unwrap();
        let fx_call_bad = f
            .add_vreg(LirType::I64, RegRole::Fixed(PhysReg::gpr(0)))
            .unwrap();
        let fx_call_ok = f
            .add_vreg(LirType::I64, RegRole::Fixed(PhysReg::gpr(3)))
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: fx1,
                value: 10,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: fx2,
                value: 20,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: a,
                lhs: fx1,
                rhs: fx2,
            },
            sp(),
        )
        .unwrap();

        // Long-lived GPRs (14 > 13 allocatable GPRs on X86_64SysV) where v0..v13 stay live until end;
        // v0 is used LAST so its victim_end is strictly greater than short_no_call!
        let mut long_v = Vec::new();
        for i in 0..14_u64 {
            let v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: v,
                    value: i + 1,
                },
                sp(),
            )
            .unwrap();
            long_v.push(v);
        }
        // Short-lived non-call-crossing vreg forces eviction of longest active caller-saved victim!
        let short_nc = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: short_nc,
                value: 99,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: a,
                lhs: a,
                rhs: short_nc,
            },
            sp(),
        )
        .unwrap();

        // Use all 14 long_v regs; long_v[0] is used last so it had strictly largest `end`.
        for &v in long_v.iter().skip(1) {
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I64,
                    dst: a,
                    lhs: a,
                    rhs: v,
                },
                sp(),
            )
            .unwrap();
        }
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: a,
                lhs: a,
                rhs: long_v[0],
            },
            sp(),
        )
        .unwrap();

        // Now force callee-saved victim eviction across a Call!
        // X86_64SysV has 5 callee-saved GPRs (rbx, r12, r13, r14, r15); fx_call_ok takes rbx,
        // leaving 4 callee-saved GPRs for clong[0..4]; clong[0] lives past everything else,
        // and short_c crosses the call with an earlier end -> evicts a callee-saved victim!
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: fx_call_bad,
                value: 30,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: fx_call_ok,
                value: 40,
            },
            sp(),
        )
        .unwrap();
        let mut clong = Vec::new();
        for i in 0..5_u64 {
            let v = f.add_vreg(LirType::I64, RegRole::General).unwrap();
            f.append_inst(
                bb,
                LirInstKind::ConstInt {
                    dst: v,
                    value: i + 100,
                },
                sp(),
            )
            .unwrap();
            clong.push(v);
        }
        let short_c = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: short_c,
                value: 7,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(ext_fid),
                args: vec![],
                rets: vec![],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();
        // Use short_c right after call (shorter interval than clong[0..5])
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: a,
                lhs: a,
                rhs: short_c,
            },
            sp(),
        )
        .unwrap();
        for v in [fx_call_bad, fx_call_ok] {
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I64,
                    dst: a,
                    lhs: a,
                    rhs: v,
                },
                sp(),
            )
            .unwrap();
        }
        for &v in clong.iter().skip(1) {
            f.append_inst(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Add,
                    width: IntWidth::I64,
                    dst: a,
                    lhs: a,
                    rhs: v,
                },
                sp(),
            )
            .unwrap();
        }
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: a,
                lhs: a,
                rhs: clong[0],
            },
            sp(),
        )
        .unwrap();
        // Also use b and c so the parallel-copy cycle stayed live.
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: a,
                lhs: a,
                rhs: b,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: a,
                lhs: a,
                rhs: c,
            },
            sp(),
        )
        .unwrap();

        f.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: a,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
        (long_v, clong)
    };

    // Attach debug bindings to all candidate vregs so at least one spilled vreg gets rewritten
    // VReg -> FrameSlot -> FrameOffset!
    for (idx, v) in long_vregs
        .iter()
        .chain(callee_long_vregs.iter())
        .copied()
        .enumerate()
    {
        let vn = m.intern(&format!("lv{idx}")).unwrap();
        let dv = m
            .debug_mut()
            .add_var(LirDebugVar {
                name: vn,
                func: fid,
                scope: None,
                span: sp(),
            })
            .unwrap();
        m.debug_mut().bind(dv, LirDebugLocation::VReg(v));
    }

    allocate_registers(&mut m).unwrap();
    // Re-running allocate_registers on Allocated stage must fail.
    assert!(allocate_registers(&mut m).is_err());
    // At least one debug binding was rewritten to FrameSlot for a spilled vreg.
    assert!(
        m.debug()
            .bindings()
            .iter()
            .any(|b| matches!(b.location, LirDebugLocation::FrameSlot(_)))
    );
    // At least one vreg was spilled to Stack.
    assert!(
        m.func(fid)
            .vregs
            .iter()
            .any(|(_, d)| matches!(d.assigned, Some(Allocation::Stack(_))))
    );
    finalize_frames(&mut m).unwrap();
    assert!(
        m.debug()
            .bindings()
            .iter()
            .any(|b| matches!(b.location, LirDebugLocation::FrameOffset(_)))
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively exercises interpreter instruction, float, atomic, memory, and error paths"
)]
fn interpreter_covers_all_ops_memory_and_error_paths() {
    struct MemCheckHandler;
    impl LirExternHandler for MemCheckHandler {
        fn call(
            &mut self,
            _name: &str,
            _args: &[LirVal],
            mem: &mut LirInterpMem,
        ) -> stratum_lir::Result<Vec<LirVal>> {
            if !mem.read_bytes(0, 0)?.is_empty()
                || mem.write_bytes(0, &[]).is_err()
                || mem.read_bytes(u64::MAX, 4).is_ok()
                || mem.read_bytes(0x100, 4).is_ok()
                || mem.read_bytes(0xdead_beef, 4).is_ok()
                || mem.write_bytes(u64::MAX, &[1]).is_ok()
                || mem.write_bytes(0x100, &[1]).is_ok()
                || mem.write_bytes(0xdead_beef, &[1]).is_ok()
            {
                return Err(Error::Interp("memory bounds check mismatch".to_string()));
            }
            Ok(vec![LirVal::I64(1)])
        }
    }

    let mut m = LirModule::new(LirTarget::X86_64SysV);
    // Global alignment padding (align 1 size 1 followed by align 8 size 8) + declaration global
    let gb_n = m.intern("g_byte").unwrap();
    m.add_global(LirGlobal {
        name: gb_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 1,
        align: 1,
        items: Some(vec![LirDataItem::Bytes(vec![7])]),
        span: sp(),
    })
    .unwrap();
    let ga_n = m.intern("g_aligned").unwrap();
    m.add_global(LirGlobal {
        name: ga_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 8,
        align: 8,
        items: Some(vec![LirDataItem::Bytes(42_u64.to_le_bytes().to_vec())]),
        span: sp(),
    })
    .unwrap();
    let gd_n = m.intern("g_decl").unwrap();
    m.add_global(LirGlobal {
        name: gd_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 8,
        align: 8,
        items: None,
        span: sp(),
    })
    .unwrap();

    // Extern function for memory checks
    let ext_n = m.intern("ext_mem").unwrap();
    let ext_fid = m
        .add_func(LirFunction::new(ext_n, Linkage::External, sp()))
        .unwrap();
    m.func_mut(ext_fid).returns = vec![FuncRetSpec {
        ty: LirType::I64,
        loc: AbiLocation::Reg(PhysReg::gpr(0)),
    }];

    // Recursive function to hit max_depth
    let rec_n = m.intern("recurse").unwrap();
    let rec_fid = m
        .add_func(LirFunction::new(rec_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(rec_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(rec_fid),
                args: vec![],
                rets: vec![],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
    }

    // Trap callee + caller propagating Trap
    let tr_n = m.intern("trap_callee").unwrap();
    let tr_fid = m
        .add_func(LirFunction::new(tr_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(tr_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Trap(9));
    }
    let ctr_n = m.intern("call_trap").unwrap();
    let ctr_fid = m
        .add_func(LirFunction::new(ctr_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(ctr_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(tr_fid),
                args: vec![],
                rets: vec![],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
    }

    // Unreachable terminator function
    let un_n = m.intern("unreach_fn").unwrap();
    let un_fid = m
        .add_func(LirFunction::new(un_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(un_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Unreachable);
    }

    // Invalid indirect callee address
    let bad_c_n = m.intern("bad_indirect").unwrap();
    let bad_c_fid = m
        .add_func(LirFunction::new(bad_c_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(bad_c_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        let p = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: p,
                value: 0x1234,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(p),
                args: vec![],
                rets: vec![],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
    }

    // Division/remainder by zero functions (UDiv, URem, SRem)
    for (fname, op) in [
        ("udiv0", IntBinOp::UDiv),
        ("urem0", IntBinOp::URem),
        ("srem0", IntBinOp::SRem),
    ] {
        let nm = m.intern(fname).unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp()))
            .unwrap();
        let f = m.func_mut(fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        let a = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let z = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: a, value: 5 }, sp())
            .unwrap();
        f.append_inst(bb, LirInstKind::ConstInt { dst: z, value: 0 }, sp())
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::IntBin {
                op,
                width: IntWidth::I64,
                dst: a,
                lhs: a,
                rhs: z,
            },
            sp(),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
    }

    // Kitchen-sink interpreter ops function
    let all_n = m.intern("all_ops").unwrap();
    let all_fid = m
        .add_func(LirFunction::new(all_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(all_fid);
        let slot = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 16,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Local,
                span: sp(),
            })
            .unwrap();
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);

        let v_i8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_i16 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let v_i32 = f.add_vreg(LirType::I32, RegRole::General).unwrap();
        let v_i64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let v_f32_a = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let v_f32_b = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let v_f32_nan = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let v_f64_a = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let v_f64_b = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let v_f64_nan = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let v_f64_neg = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let v_f64_zero = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let v_f64_inf = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        let v_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v_saved = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v_bad_mark = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v_cond0 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_cond1 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_cmp = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_ext_ret = f.add_vreg(LirType::I64, RegRole::General).unwrap();

        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_i8,
                value: 0x35,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_i16,
                value: 0x1234,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_i32,
                value: 0x1234_5678,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_i64,
                value: 42,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_cond0,
                value: 0,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_cond1,
                value: 1,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_bad_mark,
                value: 0,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: v_f32_a,
                bits: 9.0_f32.to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: v_f32_b,
                bits: 2.0_f32.to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat32 {
                dst: v_f32_nan,
                bits: f32::NAN.to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_f64_a,
                bits: 9.0_f64.to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_f64_b,
                bits: 2.0_f64.to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_f64_nan,
                bits: f64::NAN.to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_f64_neg,
                bits: (-1.0_f64).to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_f64_zero,
                bits: 0.0_f64.to_bits(),
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstFloat64 {
                dst: v_f64_inf,
                bits: f64::INFINITY.to_bits(),
            },
            sp(),
        )
        .unwrap();

        // Call extern handler to exercise LirInterpMem edge paths
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(ext_fid),
                args: vec![],
                rets: vec![CallRet {
                    vreg: v_ext_ret,
                    loc: AbiLocation::Reg(PhysReg::gpr(0)),
                }],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();

        // FuncAddr, Select (true & false), Spill & Reload
        f.append_inst(
            bb,
            LirInstKind::FuncAddr {
                dst: v_ptr,
                func: tr_fid,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Select {
                dst: v_i64,
                cond: v_cond1,
                then_val: v_i64,
                else_val: v_ext_ret,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Select {
                dst: v_i64,
                cond: v_cond0,
                then_val: v_ext_ret,
                else_val: v_i64,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::Spill { slot, src: v_i64 }, sp())
            .unwrap();
        f.append_inst(bb, LirInstKind::Reload { dst: v_i64, slot }, sp())
            .unwrap();

        // StackSave + out-of-range StackRestore (mark < stack_mark AND mark > regions.len())
        f.append_inst(bb, LirInstKind::StackSave { dst: v_saved }, sp())
            .unwrap();
        f.append_inst(bb, LirInstKind::StackRestore { ptr: v_bad_mark }, sp())
            .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_bad_mark,
                value: 999_999,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(bb, LirInstKind::StackRestore { ptr: v_bad_mark }, sp())
            .unwrap();
        f.append_inst(bb, LirInstKind::StackRestore { ptr: v_saved }, sp())
            .unwrap();

        // All IntUnOp across all 4 widths
        for (w, v) in [
            (IntWidth::I8, v_i8),
            (IntWidth::I16, v_i16),
            (IntWidth::I32, v_i32),
            (IntWidth::I64, v_i64),
        ] {
            for op in [
                IntUnOp::Neg,
                IntUnOp::Not,
                IntUnOp::Clz,
                IntUnOp::Ctz,
                IntUnOp::Popcnt,
                IntUnOp::Bswap,
                IntUnOp::BitReverse,
            ] {
                f.append_inst(
                    bb,
                    LirInstKind::IntUnary {
                        op,
                        width: w,
                        dst: v,
                        src: v,
                    },
                    sp(),
                )
                .unwrap();
            }
        }

        // All 10 IntPred
        for pred in [
            IntPred::Eq,
            IntPred::Ne,
            IntPred::ULt,
            IntPred::ULe,
            IntPred::UGt,
            IntPred::UGe,
            IntPred::SLt,
            IntPred::SLe,
            IntPred::SGt,
            IntPred::SGe,
        ] {
            f.append_inst(
                bb,
                LirInstKind::IntCmp {
                    pred,
                    width: IntWidth::I64,
                    dst: v_cmp,
                    lhs: v_i64,
                    rhs: v_ext_ret,
                },
                sp(),
            )
            .unwrap();
        }

        // FloatCast, IntToFloat (all 4), FloatToInt (all 4)
        let f_tmp32 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let f_tmp64 = f.add_vreg(LirType::F64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatCast {
                from: LirFloatKind::F32,
                to: LirFloatKind::F64,
                dst: f_tmp64,
                src: v_f32_a,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::FloatCast {
                from: LirFloatKind::F64,
                to: LirFloatKind::F32,
                dst: f_tmp32,
                src: v_f64_a,
            },
            sp(),
        )
        .unwrap();
        for signed in [true, false] {
            f.append_inst(
                bb,
                LirInstKind::IntToFloat {
                    signed,
                    from: IntWidth::I64,
                    to: LirFloatKind::F32,
                    dst: f_tmp32,
                    src: v_i64,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::IntToFloat {
                    signed,
                    from: IntWidth::I64,
                    to: LirFloatKind::F64,
                    dst: f_tmp64,
                    src: v_i64,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::FloatToInt {
                    signed,
                    from: LirFloatKind::F32,
                    to: IntWidth::I64,
                    dst: v_i64,
                    src: v_f32_a,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::FloatToInt {
                    signed,
                    from: LirFloatKind::F64,
                    to: IntWidth::I64,
                    dst: v_i64,
                    src: v_f64_a,
                },
                sp(),
            )
            .unwrap();
        }

        // All FloatBinOp & FloatUnOp for F32 & F64, plus f64_sqrt special inputs
        for op in [
            FloatBinOp::FAdd,
            FloatBinOp::FSub,
            FloatBinOp::FMul,
            FloatBinOp::FDiv,
            FloatBinOp::FMin,
            FloatBinOp::FMax,
        ] {
            f.append_inst(
                bb,
                LirInstKind::FloatBin {
                    op,
                    kind: LirFloatKind::F32,
                    dst: f_tmp32,
                    lhs: v_f32_a,
                    rhs: v_f32_b,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::FloatBin {
                    op,
                    kind: LirFloatKind::F64,
                    dst: f_tmp64,
                    lhs: v_f64_a,
                    rhs: v_f64_b,
                },
                sp(),
            )
            .unwrap();
        }
        for op in [FloatUnOp::FNeg, FloatUnOp::FAbs, FloatUnOp::FSqrt] {
            f.append_inst(
                bb,
                LirInstKind::FloatUnary {
                    op,
                    kind: LirFloatKind::F32,
                    dst: f_tmp32,
                    src: v_f32_a,
                },
                sp(),
            )
            .unwrap();
            f.append_inst(
                bb,
                LirInstKind::FloatUnary {
                    op,
                    kind: LirFloatKind::F64,
                    dst: f_tmp64,
                    src: v_f64_a,
                },
                sp(),
            )
            .unwrap();
        }
        for special in [v_f64_nan, v_f64_neg, v_f64_zero, v_f64_inf] {
            f.append_inst(
                bb,
                LirInstKind::FloatUnary {
                    op: FloatUnOp::FSqrt,
                    kind: LirFloatKind::F64,
                    dst: f_tmp64,
                    src: special,
                },
                sp(),
            )
            .unwrap();
        }

        // All 14 FloatPred × (F32, F64) × ordered-equal / ordered-lt / ordered-gt / lhs-NaN / rhs-NaN
        for pred in [
            FloatPred::OEq,
            FloatPred::ONe,
            FloatPred::OLt,
            FloatPred::OLe,
            FloatPred::OGt,
            FloatPred::OGe,
            FloatPred::UEq,
            FloatPred::UNe,
            FloatPred::ULt,
            FloatPred::ULe,
            FloatPred::UGt,
            FloatPred::UGe,
            FloatPred::Ord,
            FloatPred::Uno,
        ] {
            for (l, r) in [
                (v_f32_a, v_f32_a),
                (v_f32_b, v_f32_a),
                (v_f32_a, v_f32_b),
                (v_f32_nan, v_f32_a),
                (v_f32_a, v_f32_nan),
            ] {
                f.append_inst(
                    bb,
                    LirInstKind::FloatCmp {
                        pred,
                        kind: LirFloatKind::F32,
                        dst: v_cmp,
                        lhs: l,
                        rhs: r,
                    },
                    sp(),
                )
                .unwrap();
            }
            for (l, r) in [
                (v_f64_a, v_f64_a),
                (v_f64_b, v_f64_a),
                (v_f64_a, v_f64_b),
                (v_f64_nan, v_f64_a),
                (v_f64_a, v_f64_nan),
            ] {
                f.append_inst(
                    bb,
                    LirInstKind::FloatCmp {
                        pred,
                        kind: LirFloatKind::F64,
                        dst: v_cmp,
                        lhs: l,
                        rhs: r,
                    },
                    sp(),
                )
                .unwrap();
            }
        }

        // Atomic RMW on B1, B2, B4 + AtomicCmpXchg both success & failure
        f.append_inst(bb, LirInstKind::FrameAddr { dst: v_ptr, slot }, sp())
            .unwrap();
        for (sz, v) in [
            (MemSize::B1, v_i8),
            (MemSize::B2, v_i16),
            (MemSize::B4, v_i32),
        ] {
            f.append_inst(
                bb,
                LirInstKind::AtomicRmw {
                    op: AtomicRmwOp::Add,
                    dst: v,
                    ptr: v_ptr,
                    val: v,
                    size: sz,
                    ordering: AtomicOrdering::SeqCst,
                },
                sp(),
            )
            .unwrap();
        }
        // CmpXchg failure (slot holds non-0x9999 value) and success
        let v_exp = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let v_des = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let v_old = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_exp,
                value: 0x9999,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::ConstInt {
                dst: v_des,
                value: 0x1111,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: v_old,
                ok_dst: v_cmp,
                ptr: v_ptr,
                expected: v_exp,
                desired: v_des,
                size: MemSize::B8,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: v_old,
                ok_dst: v_cmp,
                ptr: v_ptr,
                expected: v_old,
                desired: v_des,
                size: MemSize::B8,
                success: AtomicOrdering::SeqCst,
                failure: AtomicOrdering::Acquire,
            },
            sp(),
        )
        .unwrap();

        f.returns = vec![FuncRetSpec {
            ty: LirType::I64,
            loc: AbiLocation::Reg(PhysReg::gpr(0)),
        }];
        f.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: v_i64,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            }]),
        );
    }

    let mut handler = MemCheckHandler;
    let res = interpret_with_handler(&m, "all_ops", &[], LirInterpConfig::default(), &mut handler)
        .unwrap();
    assert!(matches!(res, LirInterpResult::Return(_)));

    // Mid-block OutOfFuel (hits instruction-loop fuel check)
    let oom = interpret_with_handler(
        &m,
        "all_ops",
        &[],
        LirInterpConfig {
            max_steps: 2,
            max_depth: 16,
        },
        &mut handler,
    )
    .unwrap();
    assert_eq!(oom, LirInterpResult::OutOfFuel);

    // Recursion depth limit exceeded
    assert!(
        interpret_with_handler(
            &m,
            "recurse",
            &[],
            LirInterpConfig {
                max_steps: 10_000,
                max_depth: 2,
            },
            &mut handler,
        )
        .is_err()
    );

    // Trap propagation through Call
    assert_eq!(
        interpret(&m, "call_trap", &[]).unwrap(),
        LirInterpResult::Trap(9)
    );
    // Unreachable, bad indirect callee, div/rem by zero
    assert!(interpret(&m, "unreach_fn", &[]).is_err());
    assert!(interpret(&m, "bad_indirect", &[]).is_err());
    assert!(interpret(&m, "udiv0", &[]).is_err());
    assert!(interpret(&m, "urem0", &[]).is_err());
    assert!(interpret(&m, "srem0", &[]).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    reason = "exhaustively covers every MIR raising instruction, global initializer, terminator, and error path"
)]
fn raise_lir_covers_all_instructions_globals_and_errors() {
    let bridge = MirLirBridge::new(LirTarget::X86_64SysV);

    // 1. Multi-value return function -> Error::Unsupported
    {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let n = m.intern("two_ret").unwrap();
        let fid = m
            .add_func(LirFunction::new(n, Linkage::External, sp()))
            .unwrap();
        m.func_mut(fid).returns = vec![
            FuncRetSpec {
                ty: LirType::I64,
                loc: AbiLocation::Reg(PhysReg::gpr(0)),
            },
            FuncRetSpec {
                ty: LirType::I64,
                loc: AbiLocation::Reg(PhysReg::gpr(2)),
            },
        ];
        assert!(matches!(
            bridge.raise_to_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }

    // 2. Multi-return Call -> Error::Unsupported
    {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let ext_n = m.intern("ext").unwrap();
        let ext_fid = m
            .add_func(LirFunction::new(ext_n, Linkage::External, sp()))
            .unwrap();
        let fn_n = m.intern("caller").unwrap();
        let fid = m
            .add_func(LirFunction::new(fn_n, Linkage::External, sp()))
            .unwrap();
        let f = m.func_mut(fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        let fptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let r0 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let r1 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FuncAddr {
                dst: fptr,
                func: ext_fid,
            },
            sp(),
        )
        .unwrap();
        f.append_inst(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Indirect(fptr),
                args: vec![],
                rets: vec![
                    CallRet {
                        vreg: r0,
                        loc: AbiLocation::Reg(PhysReg::gpr(0)),
                    },
                    CallRet {
                        vreg: r1,
                        loc: AbiLocation::Reg(PhysReg::gpr(2)),
                    },
                ],
                clobbers: vec![],
            },
            sp(),
        )
        .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        assert!(matches!(
            bridge.raise_to_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }

    // 3. Full kitchen-sink valid LIR module covering all remaining raise_mir paths
    let mut m = LirModule::new(LirTarget::X86_64SysV);

    let ext_f_n = m.intern("ext_decl").unwrap();
    let ext_fid = m
        .add_func(LirFunction::new(ext_f_n, Linkage::External, sp()))
        .unwrap();

    // Globals: declaration, Bytes+Zero (no reloc), Bytes+Zero+Reloc(Global)+Reloc(Func)
    let g_decl_n = m.intern("g_decl").unwrap();
    m.add_global(LirGlobal {
        name: g_decl_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 8,
        align: 8,
        items: None,
        span: sp(),
    })
    .unwrap();
    let g_bz_n = m.intern("g_bz").unwrap();
    let g_bz_id = m
        .add_global(LirGlobal {
            name: g_bz_n,
            linkage: Linkage::External,
            section: LirSection::Data,
            size: 8,
            align: 4,
            items: Some(vec![
                LirDataItem::Bytes(vec![1, 2, 3, 4]),
                LirDataItem::Zero(4),
            ]),
            span: sp(),
        })
        .unwrap();
    let g_mix_n = m.intern("g_mix").unwrap();
    m.add_global(LirGlobal {
        name: g_mix_n,
        linkage: Linkage::External,
        section: LirSection::Data,
        size: 24,
        align: 8,
        items: Some(vec![
            LirDataItem::Bytes(vec![1, 2, 3, 4]),
            LirDataItem::Zero(4),
            LirDataItem::Reloc {
                target: LirSymbolRef::Global(g_bz_id),
                addend: 2,
                width: 8,
            },
            LirDataItem::Reloc {
                target: LirSymbolRef::Func(ext_fid),
                addend: 0,
                width: 8,
            },
        ]),
        span: sp(),
    })
    .unwrap();

    // Indirect tail-call helper + trap helper
    let tc_n = m.intern("tail_ind").unwrap();
    let tc_fid = m
        .add_func(LirFunction::new(tc_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(tc_fid);
        let bb = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb);
        let fp = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        f.append_inst(
            bb,
            LirInstKind::FuncAddr {
                dst: fp,
                func: ext_fid,
            },
            sp(),
        )
        .unwrap();
        f.set_terminator(
            bb,
            LirTerm::TailCall {
                callee: LirCallee::Indirect(fp),
                args: vec![],
            },
        );
    }

    let fn_n = m.intern("raise_all").unwrap();
    let fid = m
        .add_func(LirFunction::new(fn_n, Linkage::External, sp()))
        .unwrap();
    {
        let f = m.func_mut(fid);
        let slot = f
            .frame
            .add_slot(FrameSlot {
                name: None,
                size: 8,
                align: 8,
                fp_offset: None,
                role: FrameSlotRole::Spill,
                span: sp(),
            })
            .unwrap();
        let bb0 = f.add_block(None, sp()).unwrap();
        let bb1 = f.add_block(None, sp()).unwrap();
        f.entry = Some(bb0);

        let v_i8 = f.add_vreg(LirType::I8, RegRole::General).unwrap();
        let v_i16 = f.add_vreg(LirType::I16, RegRole::General).unwrap();
        let v_i64 = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let v_i64_b = f.add_vreg(LirType::I64, RegRole::General).unwrap();
        let v_ptr = f.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let v_f32 = f.add_vreg(LirType::F32, RegRole::General).unwrap();
        let v_f64 = f.add_vreg(LirType::F64, RegRole::General).unwrap();

        let insts = vec![
            LirInstKind::ConstInt {
                dst: v_i8,
                value: 1,
            },
            LirInstKind::ConstInt {
                dst: v_i16,
                value: 2,
            },
            LirInstKind::ConstInt {
                dst: v_i64,
                value: 3,
            },
            LirInstKind::ConstInt {
                dst: v_i64_b,
                value: 4,
            },
            // Ptr ConstInt 0 (NullPtr) and non-zero (IntToPtr)
            LirInstKind::ConstInt {
                dst: v_ptr,
                value: 0,
            },
            LirInstKind::ConstInt {
                dst: v_ptr,
                value: 0x1000,
            },
            LirInstKind::ConstFloat32 {
                dst: v_f32,
                bits: 1.5_f32.to_bits(),
            },
            LirInstKind::ConstFloat64 {
                dst: v_f64,
                bits: 2.5_f64.to_bits(),
            },
            LirInstKind::FuncAddr {
                dst: v_ptr,
                func: ext_fid,
            },
            LirInstKind::ParallelCopy(vec![(v_i64, v_i64_b), (v_i64_b, v_i64)]),
            // IntBin with Ptr operands (hits as_int_val & store_from_int Ptr branches)
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I64,
                dst: v_ptr,
                lhs: v_ptr,
                rhs: v_i64,
            },
            LirInstKind::IntUnary {
                op: IntUnOp::Not,
                width: IntWidth::I16,
                dst: v_i16,
                src: v_i16,
            },
            LirInstKind::FloatBin {
                op: FloatBinOp::FSub,
                kind: LirFloatKind::F64,
                dst: v_f64,
                lhs: v_f64,
                rhs: v_f64,
            },
            LirInstKind::FloatBin {
                op: FloatBinOp::FMul,
                kind: LirFloatKind::F64,
                dst: v_f64,
                lhs: v_f64,
                rhs: v_f64,
            },
            LirInstKind::FloatBin {
                op: FloatBinOp::FDiv,
                kind: LirFloatKind::F64,
                dst: v_f64,
                lhs: v_f64,
                rhs: v_f64,
            },
            LirInstKind::FloatUnary {
                op: FloatUnOp::FNeg,
                kind: LirFloatKind::F64,
                dst: v_f64,
                src: v_f64,
            },
            LirInstKind::FloatCast {
                from: LirFloatKind::F32,
                to: LirFloatKind::F64,
                dst: v_f64,
                src: v_f32,
            },
            LirInstKind::FloatCast {
                from: LirFloatKind::F64,
                to: LirFloatKind::F32,
                dst: v_f32,
                src: v_f64,
            },
            LirInstKind::IntToFloat {
                signed: true,
                from: IntWidth::I64,
                to: LirFloatKind::F64,
                dst: v_f64,
                src: v_i64,
            },
            LirInstKind::IntToFloat {
                signed: false,
                from: IntWidth::I64,
                to: LirFloatKind::F64,
                dst: v_f64,
                src: v_i64,
            },
            LirInstKind::FloatToInt {
                signed: false,
                from: LirFloatKind::F64,
                to: IntWidth::I64,
                dst: v_i64,
                src: v_f64,
            },
            // All BitCast pairs: Ptr->I64, I64->Ptr, F64->I64, I64->I64
            LirInstKind::BitCast {
                dst: v_i64,
                src: v_ptr,
            },
            LirInstKind::BitCast {
                dst: v_ptr,
                src: v_i64,
            },
            LirInstKind::BitCast {
                dst: v_i64,
                src: v_f64,
            },
            LirInstKind::BitCast {
                dst: v_i64,
                src: v_i64_b,
            },
            LirInstKind::Spill { slot, src: v_i64 },
            LirInstKind::Reload { dst: v_i64, slot },
        ];
        for k in insts {
            f.append_inst(bb0, k, sp()).unwrap();
        }
        for pred in [
            IntPred::SGt,
            IntPred::SGe,
            IntPred::ULe,
            IntPred::UGt,
            IntPred::UGe,
        ] {
            f.append_inst(
                bb0,
                LirInstKind::IntCmp {
                    pred,
                    width: IntWidth::I64,
                    dst: v_i8,
                    lhs: v_i64,
                    rhs: v_i64_b,
                },
                sp(),
            )
            .unwrap();
        }
        for pred in [
            FloatPred::OEq,
            FloatPred::ONe,
            FloatPred::OLt,
            FloatPred::OLe,
            FloatPred::OGt,
            FloatPred::OGe,
            FloatPred::UEq,
            FloatPred::UNe,
            FloatPred::ULt,
            FloatPred::ULe,
            FloatPred::UGt,
            FloatPred::UGe,
            FloatPred::Ord,
            FloatPred::Uno,
        ] {
            f.append_inst(
                bb0,
                LirInstKind::FloatCmp {
                    pred,
                    kind: LirFloatKind::F64,
                    dst: v_i8,
                    lhs: v_f64,
                    rhs: v_f64,
                },
                sp(),
            )
            .unwrap();
        }
        f.set_terminator(bb0, LirTerm::Jump(bb1));
        f.set_terminator(bb1, LirTerm::Trap(5));
    }

    let raised = bridge.raise_to_mir(&m).unwrap();
    stratum_mir::verify_module(&raised).unwrap();
}

#[test]
#[expect(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::indexing_slicing,
    reason = "comprehensive direct-MIR lowering coverage test across all MIR constructs and unsupported-feature errors"
)]
fn lower_mir_covers_all_mir_constructs_and_unsupported_errors() {
    let bridge = MirLirBridge::new(LirTarget::Aarch64Darwin);

    // 1. DataLayout compatibility: None (accepted), big-endian (rejected), ILP32 (rejected).
    {
        let m_none = MirModule::new();
        assert!(bridge.lower_from_mir(&m_none).is_ok());

        let m_be = MirModule::with_data_layout(DataLayout::lp64_be());
        assert!(matches!(
            bridge.lower_from_mir(&m_be),
            Err(Error::Bridge(_))
        ));

        let m_ilp32 = MirModule::with_data_layout(DataLayout::ilp32());
        assert!(matches!(
            bridge.lower_from_mir(&m_ilp32),
            Err(Error::Bridge(_))
        ));
    }

    // 2. Unsupported MIR constructs (each verified MIR, cleanly rejected by LIR lowering).
    {
        // f128 global constant
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let f128_ty = m.ty_float(FloatKind::F128).unwrap();
        let gname = m.intern("gf128").unwrap();
        m.add_global(GlobalVar {
            name: gname,
            ty: f128_ty,
            linkage: Linkage::External,
            is_const: true,
            thread_local: false,
            align: None,
            init: Some(ConstValue::Float128(0)),
            span: sp(),
        })
        .unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // SIMD vector global constant
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m.ty_i32().unwrap();
        let vec_ty = m
            .intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 4,
            })
            .unwrap();
        let gname = m.intern("gvec").unwrap();
        m.add_global(GlobalVar {
            name: gname,
            ty: vec_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::Aggregate {
                ty: vec_ty,
                elements: vec![ConstValue::int(IntBits::I32, 1); 4],
            }),
            span: sp(),
        })
        .unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // Relocation inside bit-field struct constant
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i8_ty = m.ty_int(IntBits::I8).unwrap();
        let ptr_ty = m.ty_ptr().unwrap();
        let g0_name = m.intern("gtarget").unwrap();
        let g0 = m
            .add_global(GlobalVar {
                name: g0_name,
                ty: i8_ty,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Zero(i8_ty)),
                span: sp(),
            })
            .unwrap();
        let bf_reloc_ty = m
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
                        ty: ptr_ty,
                        bit_width: None,
                    },
                ],
                packed: false,
            })
            .unwrap();
        let g1_name = m.intern("gbfreloc").unwrap();
        m.add_global(GlobalVar {
            name: g1_name,
            ty: bf_reloc_ty,
            linkage: Linkage::External,
            is_const: false,
            thread_local: false,
            align: None,
            init: Some(ConstValue::Aggregate {
                ty: bf_reloc_ty,
                elements: vec![
                    ConstValue::int(IntBits::I8, 1),
                    ConstValue::GlobalAddr {
                        global: g0,
                        offset: 0,
                    },
                ],
            }),
            span: sp(),
        })
        .unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // i128 parameter
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i128_ty = m.ty_int(IntBits::I128).unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![i128_ty],
                ret: i128_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_i128").unwrap();
        m.add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // f128 parameter
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let f128_ty = m.ty_float(FloatKind::F128).unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![f128_ty],
                ret: f128_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_f128").unwrap();
        m.add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // SIMD vector parameter
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m.ty_i32().unwrap();
        let vec_ty = m
            .intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 4,
            })
            .unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![vec_ty],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_vec").unwrap();
        m.add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // SIMD vector instruction (VecSplat)
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let i32_ty = m.ty_i32().unwrap();
        let vec_ty = m
            .intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 4,
            })
            .unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![i32_ty],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_splat").unwrap();
        let fid = m
            .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let x = b.entry_params()[0];
        let _ = b
            .emit_val(InstKind::VecSplat { val: x, lanes: 4 }, vec_ty)
            .unwrap();
        b.terminate(Terminator::Return(Some(x))).unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // BinOp::FRem
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let f64_ty = m.ty_float(FloatKind::F64).unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![f64_ty, f64_ty],
                ret: f64_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_frem").unwrap();
        let fid = m
            .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let r = b.binary(BinOp::FRem, ps[0], ps[1]).unwrap();
        b.terminate(Terminator::Return(Some(r))).unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // Intrinsic::VaStart
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let ptr_ty = m.ty_ptr().unwrap();
        let void_ty = m.ty_void().unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![ptr_ty],
                ret: void_ty,
                variadic: true,
            })
            .unwrap();
        let name = m.intern("f_va").unwrap();
        let fid = m
            .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let p = b.entry_params()[0];
        b.emit_void(InstKind::CallIntrinsic {
            intrinsic: Intrinsic::VaStart,
            args: vec![p],
        })
        .unwrap();
        b.terminate(Terminator::Return(None)).unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // Intrinsic::Fma
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let f64_ty = m.ty_float(FloatKind::F64).unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![f64_ty, f64_ty, f64_ty],
                ret: f64_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_fma").unwrap();
        let fid = m
            .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let r = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Fma,
                    args: vec![ps[0], ps[1], ps[2]],
                },
                f64_ty,
            )
            .unwrap();
        b.terminate(Terminator::Return(Some(r))).unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // 64-bit SMulOverflow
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
                ret: pair_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_smul64").unwrap();
        let fid = m
            .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        let r = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::SMulOverflow,
                    args: vec![ps[0], ps[1]],
                },
                pair_ty,
            )
            .unwrap();
        b.terminate(Terminator::Return(Some(r))).unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }
    {
        // Terminator::Throw (exception unwinding)
        let mut m = MirModule::with_data_layout(DataLayout::lp64());
        let ptr_ty = m.ty_ptr().unwrap();
        let i32_ty = m.ty_i32().unwrap();
        let void_ty = m.ty_void().unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![ptr_ty, i32_ty],
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f_throw").unwrap();
        let fid = m
            .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let ps = b.entry_params();
        b.terminate(Terminator::Throw {
            exception: ps[0],
            selector: ps[1],
        })
        .unwrap();
        assert!(matches!(
            bridge.lower_from_mir(&m),
            Err(Error::Unsupported(_))
        ));
    }

    // 3. Single rich verified MIR module exercising all remaining lowering paths.
    let mut m = MirModule::with_data_layout(DataLayout::lp64());
    let void_ty = m.ty_void().unwrap();
    let ptr_ty = m.ty_ptr().unwrap();
    let i1_ty = m.ty_i1().unwrap();
    let i5_bits = IntBits::new(5).unwrap();
    let i5_ty = m.ty_int(i5_bits).unwrap();
    let i8_ty = m.ty_int(IntBits::I8).unwrap();
    let i16_ty = m.ty_int(IntBits::I16).unwrap();
    let i32_ty = m.ty_i32().unwrap();
    let i64_ty = m.ty_i64().unwrap();
    let f32_ty = m.ty_float(FloatKind::F32).unwrap();
    let f64_ty = m.ty_float(FloatKind::F64).unwrap();

    let arr0_i8_ty = m
        .intern_type(MirType::Array {
            elem: i8_ty,
            len: 0,
        })
        .unwrap();
    let arr4_i8_ty = m
        .intern_type(MirType::Array {
            elem: i8_ty,
            len: 4,
        })
        .unwrap();
    let arr13_i8_ty = m
        .intern_type(MirType::Array {
            elem: i8_ty,
            len: 13,
        })
        .unwrap();
    let arr2_i32_ty = m
        .intern_type(MirType::Array {
            elem: i32_ty,
            len: 2,
        })
        .unwrap();
    let union_ty = m
        .intern_type(MirType::Union {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: None,
                },
            ],
        })
        .unwrap();
    let pad_struct_ty = m
        .intern_type(MirType::Struct {
            name: None,
            fields: vec![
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
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })
        .unwrap();
    let inner_struct_ty = m
        .intern_type(MirType::Struct {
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
        })
        .unwrap();
    let coalesce_struct_ty = m
        .intern_type(MirType::Struct {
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
                StructField {
                    name: None,
                    ty: arr4_i8_ty,
                    bit_width: None,
                },
            ],
            packed: false,
        })
        .unwrap();
    let bf_global_struct_ty = m
        .intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: Some(0),
                },
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: Some(5),
                },
                StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: Some(64),
                },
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
        })
        .unwrap();
    let outer_struct_ty = m
        .intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: inner_struct_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: i64_ty,
                    bit_width: Some(64),
                },
                StructField {
                    name: None,
                    ty: i8_ty,
                    bit_width: Some(5),
                },
            ],
            packed: false,
        })
        .unwrap();
    let mat_const_ty = m
        .intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: arr13_i8_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: ptr_ty,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: ptr_ty,
                    bit_width: None,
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

    // Globals exercising every section classification, flatten_const arm, and coalescing arm.
    let add_g = |m: &mut MirModule,
                 name: &str,
                 ty,
                 is_const: bool,
                 thread_local: bool,
                 align: Option<u32>,
                 init: Option<ConstValue>| {
        let sym = m.intern(name).unwrap();
        m.add_global(GlobalVar {
            name: sym,
            ty,
            linkage: Linkage::External,
            is_const,
            thread_local,
            align,
            init,
            span: sp(),
        })
        .unwrap()
    };
    let g_base = add_g(&mut m, "g_decl", i32_ty, false, false, Some(16), None);
    let _ = add_g(&mut m, "g_tl_decl", i32_ty, false, true, None, None);
    let _ = add_g(
        &mut m,
        "g_tl_init",
        i32_ty,
        false,
        true,
        None,
        Some(ConstValue::int(IntBits::I32, 7)),
    );
    let _ = add_g(
        &mut m,
        "g_tl_zero_bytes",
        arr4_i8_ty,
        false,
        true,
        None,
        Some(ConstValue::Bytes(vec![0, 0, 0, 0])),
    );
    let _ = add_g(
        &mut m,
        "g_const_zero",
        i32_ty,
        true,
        false,
        None,
        Some(ConstValue::Zero(i32_ty)),
    );
    let _ = add_g(
        &mut m,
        "g_f32",
        f32_ty,
        true,
        false,
        None,
        Some(ConstValue::Float32(1.5_f32.to_bits())),
    );
    let _ = add_g(
        &mut m,
        "g_f64",
        f64_ty,
        true,
        false,
        None,
        Some(ConstValue::Float64(2.5_f64.to_bits())),
    );
    let _ = add_g(
        &mut m,
        "g_null",
        ptr_ty,
        false,
        false,
        None,
        Some(ConstValue::NullPtr),
    );
    let _ = add_g(
        &mut m,
        "g_bytes_exact",
        arr4_i8_ty,
        false,
        false,
        None,
        Some(ConstValue::Bytes(vec![1, 2, 3, 4])),
    );
    let _ = add_g(
        &mut m,
        "g_bytes_empty",
        arr0_i8_ty,
        false,
        false,
        None,
        Some(ConstValue::Bytes(vec![])),
    );
    let _ = add_g(
        &mut m,
        "g_zero_zero",
        arr0_i8_ty,
        false,
        false,
        None,
        Some(ConstValue::Zero(arr0_i8_ty)),
    );
    let _ = add_g(
        &mut m,
        "g_coalesce",
        coalesce_struct_ty,
        false,
        false,
        None,
        Some(ConstValue::Aggregate {
            ty: coalesce_struct_ty,
            elements: vec![
                ConstValue::Zero(i32_ty),
                ConstValue::Zero(i32_ty),
                ConstValue::Bytes(vec![0, 0, 0, 0]),
            ],
        }),
    );
    let _ = add_g(
        &mut m,
        "g_union_small",
        union_ty,
        false,
        false,
        None,
        Some(ConstValue::Union {
            ty: union_ty,
            field: 0,
            value: Box::new(ConstValue::int(IntBits::I8, 9)),
        }),
    );
    let _ = add_g(
        &mut m,
        "g_union_full",
        union_ty,
        false,
        false,
        None,
        Some(ConstValue::Union {
            ty: union_ty,
            field: 1,
            value: Box::new(ConstValue::int(IntBits::I64, 99)),
        }),
    );
    let _ = add_g(
        &mut m,
        "g_pad_struct",
        pad_struct_ty,
        false,
        false,
        None,
        Some(ConstValue::Aggregate {
            ty: pad_struct_ty,
            elements: vec![
                ConstValue::int(IntBits::I8, 1),
                ConstValue::int(IntBits::I32, 2),
                ConstValue::int(IntBits::I8, 3),
            ],
        }),
    );
    let _ = add_g(
        &mut m,
        "g_nopad_struct",
        inner_struct_ty,
        false,
        false,
        None,
        Some(ConstValue::Aggregate {
            ty: inner_struct_ty,
            elements: vec![
                ConstValue::int(IntBits::I32, 4),
                ConstValue::int(IntBits::I32, 5),
            ],
        }),
    );
    let _ = add_g(
        &mut m,
        "g_bf_struct",
        bf_global_struct_ty,
        false,
        false,
        None,
        Some(ConstValue::Aggregate {
            ty: bf_global_struct_ty,
            elements: vec![
                ConstValue::Zero(i8_ty),
                ConstValue::int(IntBits::I8, 3),
                ConstValue::int(IntBits::I64, 7),
                ConstValue::int(IntBits::I32, 9),
                ConstValue::Zero(i32_ty),
            ],
        }),
    );

    // Function 1: external declaration taking i16 and returning void.
    let decl_sig = m
        .intern_type(MirType::Func {
            params: vec![i16_ty],
            ret: void_ty,
            variadic: false,
        })
        .unwrap();
    let decl_name = m.intern("ext_i16_void").unwrap();
    let _ = m
        .add_func(MirFunction::new(
            decl_name,
            decl_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();

    // Function 2: defined void function returning Return(None).
    let void_sig = m
        .intern_type(MirType::Func {
            params: vec![],
            ret: void_ty,
            variadic: false,
        })
        .unwrap();
    let void_name = m.intern("void_fn").unwrap();
    let void_fid = m
        .add_func(MirFunction::new(
            void_name,
            void_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, void_fid).unwrap();
        b.terminate(Terminator::Return(None)).unwrap();
    }

    // Function 3 & 4: sret callee + sret tail-caller forwarding sret_ptr.
    let sret_sig = m
        .intern_type(MirType::Func {
            params: vec![inner_struct_ty],
            ret: inner_struct_ty,
            variadic: false,
        })
        .unwrap();
    let sret_callee_name = m.intern("sret_callee").unwrap();
    let sret_callee_fid = m
        .add_func(MirFunction::new(
            sret_callee_name,
            sret_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, sret_callee_fid).unwrap();
        let p = b.entry_params()[0];
        b.terminate(Terminator::Return(Some(p))).unwrap();
    }
    let sret_tail_name = m.intern("sret_tail").unwrap();
    let sret_tail_fid = m
        .add_func(MirFunction::new(
            sret_tail_name,
            sret_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();
    {
        let mut b = FuncBuilder::new(&mut m, sret_tail_fid).unwrap();
        let p = b.entry_params()[0];
        b.terminate(Terminator::ReturnCall {
            callee: Callee::Direct(sret_callee_fid),
            args: vec![p],
        })
        .unwrap();
    }

    // Function 5: mega function exercising all scalar, sub-width, float, cast, const,
    // aggregate, bit-field, intrinsic, CFG, trampoline, self-edge, Trap, and debug paths.
    let mega_sig = m
        .intern_type(MirType::Func {
            params: vec![
                i5_ty,
                i5_ty,
                ptr_ty,
                ptr_ty,
                f32_ty,
                f32_ty,
                f64_ty,
                f64_ty,
                i1_ty,
                outer_struct_ty,
                arr2_i32_ty,
            ],
            ret: i64_ty,
            variadic: false,
        })
        .unwrap();
    let mega_name = m.intern("mega").unwrap();
    let mega_fid = m
        .add_func(MirFunction::new(
            mega_name,
            mega_sig,
            Linkage::External,
            sp(),
        ))
        .unwrap();
    let agg_param_for_dbg;
    {
        let mut b = FuncBuilder::new(&mut m, mega_fid).unwrap();
        let ps = b.entry_params();
        let (a5, b5, pa, pb, f32a, f32b, f64a, f64b, cond, outer_in, arr_in) = (
            ps[0], ps[1], ps[2], ps[3], ps[4], ps[5], ps[6], ps[7], ps[8], ps[9], ps[10],
        );
        agg_param_for_dbg = outer_in;

        // Sub-width i5 binary & unary & load
        let _ = b.binary(BinOp::Shl, a5, b5).unwrap();
        let _ = b.binary(BinOp::LShr, a5, b5).unwrap();
        let _ = b.binary(BinOp::Or, a5, b5).unwrap();
        let _ = b.binary(BinOp::SDiv, a5, b5).unwrap();
        let _ = b.binary(BinOp::Add, a5, b5).unwrap();
        let _ = b.unary(UnOp::Neg, a5).unwrap();
        let _ = b.unary(UnOp::Not, a5).unwrap();
        let i5_slot = b.add_slot(None, i5_ty, None).unwrap();
        let i5_ptr = b.stack_addr(i5_slot).unwrap();
        b.store(
            i5_ptr,
            a5,
            MemFlags {
                volatile: false,
                align: None,
            },
        )
        .unwrap();
        let _ = b
            .load(
                i5_ptr,
                i5_ty,
                MemFlags {
                    volatile: false,
                    align: None,
                },
            )
            .unwrap();

        // Full-width i64 Not + Rotl/Rotr
        let c64 = b.const_int(IntBits::I64, 42).unwrap();
        let _ = b.unary(UnOp::Not, c64).unwrap();
        let c32_a = b.const_int(IntBits::I32, 0x1234_5678).unwrap();
        let c32_b = b.const_int(IntBits::I32, 5).unwrap();
        let _ = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Rotl,
                    args: vec![c32_a, c32_b],
                },
                i32_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Rotr,
                    args: vec![c32_a, c32_b],
                },
                i32_ty,
            )
            .unwrap();

        // Casts: Trunc (fw>tw & fw==tw), ZExt/SExt (tw>fw & tw==fw), FpTrunc/FpExt,
        // SiToFp/UiToFp, FpToSi/FpToUi (subwidth & full), PtrToInt (i64 & i32), IntToPtr,
        // BitCast (same LirType & distinct LirType).
        let c8 = b.const_int(IntBits::I8, 7).unwrap();
        let _ = b.cast(CastOp::Trunc, c32_a, i5_ty).unwrap();
        let _ = b.cast(CastOp::Trunc, c8, i5_ty).unwrap();
        let _ = b.cast(CastOp::ZExt, a5, i8_ty).unwrap();
        let _ = b.cast(CastOp::ZExt, a5, i32_ty).unwrap();
        let _ = b.cast(CastOp::SExt, a5, i8_ty).unwrap();
        let _ = b.cast(CastOp::SExt, a5, i32_ty).unwrap();
        let _ = b.cast(CastOp::FpExt, f32a, f64_ty).unwrap();
        let _ = b.cast(CastOp::FpTrunc, f64a, f32_ty).unwrap();
        let _ = b.cast(CastOp::SiToFp, a5, f64_ty).unwrap();
        let _ = b.cast(CastOp::UiToFp, a5, f32_ty).unwrap();
        let _ = b.cast(CastOp::FpToSi, f64a, i5_ty).unwrap();
        let _ = b.cast(CastOp::FpToUi, f32a, i64_ty).unwrap();
        let _ = b.cast(CastOp::PtrToInt, pa, i64_ty).unwrap();
        let _ = b.cast(CastOp::PtrToInt, pa, i32_ty).unwrap();
        let _ = b.cast(CastOp::IntToPtr, c32_a, ptr_ty).unwrap();
        let _ = b.cast(CastOp::BitCast, c32_a, i32_ty).unwrap();
        let _ = b.cast(CastOp::BitCast, c32_a, f32_ty).unwrap();

        // Float binary & unary on f32 and f64
        for op in [BinOp::FAdd, BinOp::FSub, BinOp::FMul, BinOp::FDiv] {
            let _ = b.binary(op, f32a, f32b).unwrap();
            let _ = b.binary(op, f64a, f64b).unwrap();
        }
        let _ = b.unary(UnOp::FNeg, f32a).unwrap();
        let _ = b.unary(UnOp::FNeg, f64a).unwrap();

        // Comparisons: ptr, int (remaining preds), all 14 float preds on f32 and f64
        let _ = b.cmp(CmpOp::Eq, pa, pb).unwrap();
        for op in [
            CmpOp::SGt,
            CmpOp::SGe,
            CmpOp::ULt,
            CmpOp::ULe,
            CmpOp::UGt,
            CmpOp::UGe,
        ] {
            let _ = b.cmp(op, c64, c64).unwrap();
        }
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
        ] {
            let _ = b.cmp(op, f32a, f32b).unwrap();
            let _ = b.cmp(op, f64a, f64b).unwrap();
        }

        // Scalar InstKind::Const variants + aggregate Const materialization
        let _ = b
            .emit_val(
                InstKind::Const(ConstValue::Float32(3.5_f32.to_bits())),
                f32_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(InstKind::Const(ConstValue::NullPtr), ptr_ty)
            .unwrap();
        let _ = b
            .emit_val(InstKind::Const(ConstValue::FuncAddr(void_fid)), ptr_ty)
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::Const(ConstValue::GlobalAddr {
                    global: g_base,
                    offset: 0,
                }),
                ptr_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::Const(ConstValue::GlobalAddr {
                    global: g_base,
                    offset: 4,
                }),
                ptr_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(InstKind::Const(ConstValue::Zero(f32_ty)), f32_ty)
            .unwrap();
        let _ = b
            .emit_val(InstKind::Const(ConstValue::Zero(f64_ty)), f64_ty)
            .unwrap();
        let _ = b
            .emit_val(InstKind::Const(ConstValue::Undef(i64_ty)), i64_ty)
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::Const(ConstValue::Aggregate {
                    ty: mat_const_ty,
                    elements: vec![
                        ConstValue::Zero(i32_ty),
                        ConstValue::Bytes((1_u8..=13).collect()),
                        ConstValue::GlobalAddr {
                            global: g_base,
                            offset: 0,
                        },
                        ConstValue::GlobalAddr {
                            global: g_base,
                            offset: 4,
                        },
                        ConstValue::FuncAddr(void_fid),
                    ],
                }),
                mat_const_ty,
            )
            .unwrap();

        // SizeOf, AlignOf, FuncAddr, Copy (scalar & aggregate), Select (aggregate)
        let _ = b
            .emit_val(
                InstKind::SizeOf {
                    ty: outer_struct_ty,
                    result_ty: i64_ty,
                },
                i64_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::AlignOf {
                    ty: outer_struct_ty,
                    result_ty: i64_ty,
                },
                i64_ty,
            )
            .unwrap();
        let _ = b.func_addr(void_fid).unwrap();
        let c64_copy = b.emit_val(InstKind::Copy(c64), i64_ty).unwrap();
        let outer_copy = b
            .emit_val(InstKind::Copy(outer_in), outer_struct_ty)
            .unwrap();
        let outer_sel = b.select(cond, outer_in, outer_copy).unwrap();

        // ExtractValue & InsertValue: nested agg, 64-bit bitfield, sub-64 bitfield, array, scalar
        let inner_ext = b
            .emit_val(
                InstKind::ExtractValue {
                    agg: outer_sel,
                    index: 0,
                },
                inner_struct_ty,
            )
            .unwrap();
        let bf64_val = b
            .emit_val(
                InstKind::ExtractValue {
                    agg: outer_sel,
                    index: 1,
                },
                i64_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::ExtractValue {
                    agg: outer_sel,
                    index: 2,
                },
                i8_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::ExtractValue {
                    agg: arr_in,
                    index: 1,
                },
                i32_ty,
            )
            .unwrap();
        let inner_upd = b
            .emit_val(
                InstKind::InsertValue {
                    agg: inner_ext,
                    val: c32_a,
                    index: 0,
                },
                inner_struct_ty,
            )
            .unwrap();
        let outer_upd1 = b
            .emit_val(
                InstKind::InsertValue {
                    agg: outer_sel,
                    val: inner_upd,
                    index: 0,
                },
                outer_struct_ty,
            )
            .unwrap();
        let _ = b
            .emit_val(
                InstKind::InsertValue {
                    agg: outer_upd1,
                    val: bf64_val,
                    index: 1,
                },
                outer_struct_ty,
            )
            .unwrap();

        // CFG: non-entry scalar & aggregate block params, trampoline edges, self-arg edges, Trap.
        let bb_loop = b.create_block(Some("loop")).unwrap();
        let p_sc = b.add_block_param(bb_loop, i64_ty).unwrap();
        let p_agg = b.add_block_param(bb_loop, inner_struct_ty).unwrap();
        let bb_exit = b.create_block(Some("exit")).unwrap();
        let bb_trap = b.create_block(Some("trap")).unwrap();

        b.terminate(Terminator::Branch {
            cond,
            then_target: BlockTarget {
                block: bb_loop,
                args: vec![c64_copy, inner_upd],
            },
            else_target: BlockTarget {
                block: bb_trap,
                args: vec![],
            },
        })
        .unwrap();

        b.switch_to(bb_loop);
        b.terminate(Terminator::Branch {
            cond,
            then_target: BlockTarget {
                block: bb_loop,
                args: vec![p_sc, p_agg],
            },
            else_target: BlockTarget {
                block: bb_exit,
                args: vec![],
            },
        })
        .unwrap();

        b.switch_to(bb_exit);
        b.terminate(Terminator::Return(Some(p_sc))).unwrap();

        b.switch_to(bb_trap);
        b.terminate(Terminator::Trap { code: 9 }).unwrap();
    }

    // Debug binding pointing to an aggregate ValueId.
    let vname = m.intern("outer_dbg").unwrap();
    let dvid = m
        .debug_mut()
        .add_var(DebugVar {
            name: vname,
            func: mega_fid,
            scope: None,
            type_hint: None,
            span: sp(),
        })
        .unwrap();
    m.debug_mut()
        .bind(dvid, DebugLocation::Value(agg_param_for_dbg));

    stratum_mir::verify_module(&m).unwrap();
    let lir = bridge.lower_from_mir(&m).unwrap();
    verify_module(&lir).unwrap();
}

#[test]
#[expect(
    clippy::panic,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    clippy::many_single_char_names,
    reason = "differential MIR vs LIR parity test across sub-width integer intrinsics"
)]
fn subwidth_intrinsics_match_mir_interpreter_across_all_widths() {
    let bridge = MirLirBridge::new(LirTarget::X86_64SysV);
    let dl = DataLayout::lp64();

    let interp_mir_u64 = |m: &MirModule, name: &str, args: &[InterpValue]| -> u64 {
        let cfg = InterpConfig {
            layout: dl,
            ..InterpConfig::default()
        };
        let fid = m.find_func(name).unwrap();
        let mut interp = MirInterpreter::new(m, cfg).unwrap();
        match interp.call(fid, args).unwrap().value {
            InterpValue::Int { value, .. } => value as u64,
            other => panic!("unexpected MIR result: {other:?}"),
        }
    };

    let lower_and_run_lir = |m: &MirModule, name: &str, args: &[LirVal]| -> u64 {
        let lir = bridge.lower_from_mir(m).unwrap();
        verify_module(&lir).unwrap();
        match interpret(&lir, name, args).unwrap() {
            LirInterpResult::Return(vals) => match vals.first().copied().unwrap() {
                LirVal::I64(v) => v,
                other => panic!("unexpected LIR return value: {other:?}"),
            },
            other => panic!("unexpected LIR outcome: {other:?}"),
        }
    };

    // 1. Unary bit intrinsics (`Clz`, `Ctz`, `Popcnt`, `BitReverse`) on i1, i12, i24, i48, i63.
    for &(bits_u8, samples) in &[
        (1_u8, &[0_u64, 1][..]),
        (12, &[0, 1, 0x10, 0x800, 0xabc, 0xfff]),
        (24, &[0, 1, 0x12_3456, 0x80_0000, 0xff_ffff]),
        (48, &[0, 1, 0x1234_5678_9abc, 0xffff_ffff_ffff]),
        (63, &[0, 1, 0x4000_0000_0000_0000, 0x7fff_ffff_ffff_ffff]),
    ] {
        let bits = IntBits::new(bits_u8).unwrap();
        let width = match bits_u8 {
            1..=8 => IntWidth::I8,
            9..=16 => IntWidth::I16,
            17..=32 => IntWidth::I32,
            _ => IntWidth::I64,
        };
        let dirty_hi = (!((1_u64 << bits_u8) - 1)) & width.mask();
        for intr in [
            Intrinsic::Clz,
            Intrinsic::Ctz,
            Intrinsic::Popcnt,
            Intrinsic::BitReverse,
        ] {
            let mut m = MirModule::with_data_layout(dl);
            let ity = m.ty_int(bits).unwrap();
            let i64_ty = m.ty_i64().unwrap();
            let sig = m
                .intern_type(MirType::Func {
                    params: vec![ity],
                    ret: i64_ty,
                    variadic: false,
                })
                .unwrap();
            let name = m.intern("f").unwrap();
            let fid = m
                .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
                .unwrap();
            let mut b = FuncBuilder::new(&mut m, fid).unwrap();
            let x = b.entry_params()[0];
            let r = b
                .emit_val(
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![x],
                    },
                    ity,
                )
                .unwrap();
            let z = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: r,
                        to: i64_ty,
                    },
                    i64_ty,
                )
                .unwrap();
            b.terminate(Terminator::Return(Some(z))).unwrap();
            stratum_mir::verify_module(&m).unwrap();

            for &v in samples {
                let mir_out = interp_mir_u64(&m, "f", &[InterpValue::int(bits, u128::from(v))]);
                let lir_clean =
                    lower_and_run_lir(&m, "f", &[LirVal::from_bits(width.to_lir_type(), v)]);
                let lir_dirty = lower_and_run_lir(
                    &m,
                    "f",
                    &[LirVal::from_bits(width.to_lir_type(), v | dirty_hi)],
                );
                assert_eq!(lir_clean, mir_out, "{intr:?} i{bits_u8}({v:#x}) clean");
                assert_eq!(lir_dirty, mir_out, "{intr:?} i{bits_u8}({v:#x}) dirty");
            }
        }
    }

    // 2. `Bswap` on sub-width byte-multiple integers (i24, i48).
    for &(bits_u8, width, samples) in &[
        (
            24_u8,
            IntWidth::I32,
            &[0_u64, 0x12_3456, 0xab_cdef, 0xff_0001][..],
        ),
        (
            48,
            IntWidth::I64,
            &[0, 0x1234_5678_9abc, 0x0011_2233_4455, 0xffff_0000_cafe],
        ),
    ] {
        let bits = IntBits::new(bits_u8).unwrap();
        let dirty_hi = (!((1_u64 << bits_u8) - 1)) & width.mask();
        let mut m = MirModule::with_data_layout(dl);
        let ity = m.ty_int(bits).unwrap();
        let i64_ty = m.ty_i64().unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![ity],
                ret: i64_ty,
                variadic: false,
            })
            .unwrap();
        let name = m.intern("f").unwrap();
        let fid = m
            .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let x = b.entry_params()[0];
        let r = b
            .emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::Bswap,
                    args: vec![x],
                },
                ity,
            )
            .unwrap();
        let z = b
            .emit_val(
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: r,
                    to: i64_ty,
                },
                i64_ty,
            )
            .unwrap();
        b.terminate(Terminator::Return(Some(z))).unwrap();
        stratum_mir::verify_module(&m).unwrap();

        for &v in samples {
            let mir_out = interp_mir_u64(&m, "f", &[InterpValue::int(bits, u128::from(v))]);
            let lir_clean =
                lower_and_run_lir(&m, "f", &[LirVal::from_bits(width.to_lir_type(), v)]);
            let lir_dirty = lower_and_run_lir(
                &m,
                "f",
                &[LirVal::from_bits(width.to_lir_type(), v | dirty_hi)],
            );
            assert_eq!(lir_clean, mir_out, "Bswap i{bits_u8}({v:#x}) clean");
            assert_eq!(lir_dirty, mir_out, "Bswap i{bits_u8}({v:#x}) dirty");
        }
    }

    // 3. `Rotl` / `Rotr` on sub-width integers (i1, i12, i24, i63), including amt == 0 & amt >= w.
    for &(bits_u8, width, pairs) in &[
        (1_u8, IntWidth::I8, &[(0_u64, 0_u64), (1, 0), (1, 1)][..]),
        (
            12,
            IntWidth::I16,
            &[
                (0xabc, 0),
                (0xabc, 4),
                (0xabc, 12),
                (0xabc, 17),
                (0x001, 11),
            ],
        ),
        (
            24,
            IntWidth::I32,
            &[(0x12_3456, 0), (0x12_3456, 8), (0x12_3456, 29)],
        ),
        (
            63,
            IntWidth::I64,
            &[
                (0x5555_5555_5555_5555, 0),
                (0x5555_5555_5555_5555, 1),
                (0x1234_5678_9abc_def0 & ((1 << 63) - 1), 67),
            ],
        ),
    ] {
        let bits = IntBits::new(bits_u8).unwrap();
        let dirty_hi = (!((1_u64 << bits_u8) - 1)) & width.mask();
        for intr in [Intrinsic::Rotl, Intrinsic::Rotr] {
            let mut m = MirModule::with_data_layout(dl);
            let ity = m.ty_int(bits).unwrap();
            let i64_ty = m.ty_i64().unwrap();
            let sig = m
                .intern_type(MirType::Func {
                    params: vec![ity, ity],
                    ret: i64_ty,
                    variadic: false,
                })
                .unwrap();
            let name = m.intern("f").unwrap();
            let fid = m
                .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
                .unwrap();
            let mut b = FuncBuilder::new(&mut m, fid).unwrap();
            let ps = b.entry_params();
            let r = b
                .emit_val(
                    InstKind::CallIntrinsic {
                        intrinsic: intr,
                        args: vec![ps[0], ps[1]],
                    },
                    ity,
                )
                .unwrap();
            let z = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: r,
                        to: i64_ty,
                    },
                    i64_ty,
                )
                .unwrap();
            b.terminate(Terminator::Return(Some(z))).unwrap();
            stratum_mir::verify_module(&m).unwrap();

            for &(v, rot) in pairs {
                let mir_out = interp_mir_u64(
                    &m,
                    "f",
                    &[
                        InterpValue::int(bits, u128::from(v)),
                        InterpValue::int(bits, u128::from(rot)),
                    ],
                );
                let lir_out = lower_and_run_lir(
                    &m,
                    "f",
                    &[
                        LirVal::from_bits(width.to_lir_type(), v | dirty_hi),
                        LirVal::from_bits(width.to_lir_type(), rot | dirty_hi),
                    ],
                );
                assert_eq!(lir_out, mir_out, "{intr:?} i{bits_u8}({v:#x}, {rot})");
            }
        }
    }

    // 4. All 6 `*Overflow` intrinsics on i1, i7, i12, i24, i48, i63 (packing `(ovf << 63) | val`
    //    for <= 63 bits so both wrapped result and overflow flag are checked against MirInterpreter).
    for &(bits_u8, width, cases) in &[
        (
            1_u8,
            IntWidth::I8,
            &[(0_u64, 0_u64), (0, 1), (1, 0), (1, 1)][..],
        ),
        (
            7,
            IntWidth::I8,
            &[
                (0, 0),
                (63, 1),
                (63, 63),
                (64, 64), // -64 op -64
                (64, 1),  // -64 op 1
                (63, 64), // 63 op -64
                (127, 1),
                (127, 127),
                (10, 20),
            ],
        ),
        (
            12,
            IntWidth::I16,
            &[
                (0x7ff, 1),
                (0x800, 0x800),
                (0xfff, 1),
                (0x040, 0x040),
                (0x7ff, 2),
                (0xfff, 0xfff),
                (5, 7),
            ],
        ),
        (
            24,
            IntWidth::I32,
            &[
                (0x7f_ffff, 1),
                (0x80_0000, 0xff_ffff),
                (0xff_ffff, 0xff_ffff),
                (1000, 2000),
            ],
        ),
        (
            48,
            IntWidth::I64,
            &[
                (0x7fff_ffff_ffff, 1),
                (0x8000_0000_0000, 0xffff_ffff_ffff), // -2^47 op -1
                (0x8000_0000_0000, 1),                // -2^47 op 1
                (0xffff_ffff_ffff, 0xffff_ffff_ffff), // -1 op -1 (signed ok, unsigned ovf)
                (0x0100_0000_0000, 0x0100_0000_0000), // 2^40 * 2^40 (overflows 64-bit too)
                (12345, 67890),
            ],
        ),
        (
            63,
            IntWidth::I64,
            &[
                (0x3fff_ffff_ffff_ffff, 1),
                (0x4000_0000_0000_0000, 0x4000_0000_0000_0000), // -2^62 op -2^62 (low 64 = 0, hi != 0)
                (0x4000_0000_0000_0000, 1),
                (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
                (0x7fff_ffff_ffff_ffff, 1),
                (42, 99),
            ],
        ),
    ] {
        let bits = IntBits::new(bits_u8).unwrap();
        let dirty_hi = (!((1_u64 << bits_u8) - 1)) & width.mask();
        for intr in [
            Intrinsic::SAddOverflow,
            Intrinsic::UAddOverflow,
            Intrinsic::SSubOverflow,
            Intrinsic::USubOverflow,
            Intrinsic::SMulOverflow,
            Intrinsic::UMulOverflow,
        ] {
            let mut m = MirModule::with_data_layout(dl);
            let ity = m.ty_int(bits).unwrap();
            let i1_ty = m.ty_i1().unwrap();
            let i64_ty = m.ty_i64().unwrap();
            let pair_ty = m
                .intern_type(MirType::Struct {
                    name: None,
                    fields: vec![
                        StructField {
                            name: None,
                            ty: ity,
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
                    params: vec![ity, ity],
                    ret: i64_ty,
                    variadic: false,
                })
                .unwrap();
            let name = m.intern("f").unwrap();
            let fid = m
                .add_func(MirFunction::new(name, sig, Linkage::External, sp()))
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
            let v_part = b
                .emit_val(
                    InstKind::ExtractValue {
                        agg: pair,
                        index: 0,
                    },
                    ity,
                )
                .unwrap();
            let o_part = b
                .emit_val(
                    InstKind::ExtractValue {
                        agg: pair,
                        index: 1,
                    },
                    i1_ty,
                )
                .unwrap();
            let v64 = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: v_part,
                        to: i64_ty,
                    },
                    i64_ty,
                )
                .unwrap();
            let o64 = b
                .emit_val(
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: o_part,
                        to: i64_ty,
                    },
                    i64_ty,
                )
                .unwrap();
            let sh63 = b.const_int(IntBits::I64, 63).unwrap();
            let o_hi = b
                .emit_val(
                    InstKind::Binary {
                        op: BinOp::Shl,
                        lhs: o64,
                        rhs: sh63,
                    },
                    i64_ty,
                )
                .unwrap();
            let packed = b
                .emit_val(
                    InstKind::Binary {
                        op: BinOp::Or,
                        lhs: v64,
                        rhs: o_hi,
                    },
                    i64_ty,
                )
                .unwrap();
            b.terminate(Terminator::Return(Some(packed))).unwrap();
            stratum_mir::verify_module(&m).unwrap();

            for &(a, b_val) in cases {
                let mir_out = interp_mir_u64(
                    &m,
                    "f",
                    &[
                        InterpValue::int(bits, u128::from(a)),
                        InterpValue::int(bits, u128::from(b_val)),
                    ],
                );
                let lir_out = lower_and_run_lir(
                    &m,
                    "f",
                    &[
                        LirVal::from_bits(width.to_lir_type(), a | dirty_hi),
                        LirVal::from_bits(width.to_lir_type(), b_val | dirty_hi),
                    ],
                );
                assert_eq!(
                    lir_out, mir_out,
                    "{intr:?} i{bits_u8}({a:#x}, {b_val:#x}): lir={lir_out:#x} mir={mir_out:#x}"
                );
            }
        }
    }
}

#[test]
#[expect(
    clippy::panic,
    clippy::too_many_lines,
    reason = "differential regression verifying raise_to_mir matches LirInterpreter on Ptr ConstInt and SwitchTable on 8/16/32-bit targets"
)]
fn raise_to_mir_ptr_const_int_and_switch_table_match_lir_interp_on_narrow_targets() {
    for (target, raw_const, case_key, expected_addr) in [
        // 8-bit pointer target: non-zero after masking and zero after masking.
        (LirTarget::Mcs48Elf, 0x0142_u64, 0x0242_i64, 0x42_u64),
        (LirTarget::Mcs48Elf, 0x0100_u64, 0x0200_i64, 0x00_u64),
        // 16-bit pointer targets: non-zero after masking and zero after masking.
        (
            LirTarget::H8300Elf,
            0x0001_0042_u64,
            0x0002_0042_i64,
            0x42_u64,
        ),
        (
            LirTarget::Msp430Elf,
            0x0001_0000_u64,
            0x0002_0000_i64,
            0x00_u64,
        ),
        // 32-bit pointer targets: non-zero after masking and zero after masking.
        (
            LirTarget::Cr16Elf,
            0x1_0000_0042_u64,
            0x2_0000_0042_i64,
            0x42_u64,
        ),
        (
            LirTarget::X86Linux,
            0x1_0000_0000_u64,
            0x2_0000_0000_i64,
            0x00_u64,
        ),
    ] {
        let mut lir = LirModule::new(target);
        let name = lir.intern("ptr_const_switch").unwrap();
        let mut func = LirFunction::new(name, Linkage::External, sp());
        let ret_reg = target.gpr_ret_regs().first().copied().unwrap();
        func.returns.push(FuncRetSpec {
            ty: LirType::Ptr,
            loc: AbiLocation::Reg(ret_reg),
        });
        let ptr_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let miss_v = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let entry = func.add_block(None, sp()).unwrap();
        let hit_bb = func.add_block(None, sp()).unwrap();
        let miss_bb = func.add_block(None, sp()).unwrap();
        func.entry = Some(entry);
        func.append_inst(
            entry,
            LirInstKind::ConstInt {
                dst: ptr_v,
                value: raw_const,
            },
            sp(),
        )
        .unwrap();
        func.set_terminator(
            entry,
            LirTerm::SwitchTable {
                scrutinee: ptr_v,
                default_bb: miss_bb,
                cases: vec![(case_key, hit_bb)],
            },
        );
        func.set_terminator(
            hit_bb,
            LirTerm::Return(vec![CallRet {
                vreg: ptr_v,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        func.append_inst(
            miss_bb,
            LirInstKind::ConstInt {
                dst: miss_v,
                value: 0x99,
            },
            sp(),
        )
        .unwrap();
        func.set_terminator(
            miss_bb,
            LirTerm::Return(vec![CallRet {
                vreg: miss_v,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        lir.add_func(func).unwrap();

        let lir_addr = match interpret(&lir, "ptr_const_switch", &[]).unwrap() {
            LirInterpResult::Return(vals) => match vals.as_slice() {
                [LirVal::Ptr(a)] => *a,
                other => panic!("expected Ptr return from LIR on {target}, got {other:?}"),
            },
            other => panic!("unexpected LIR outcome on {target}: {other:?}"),
        };
        assert_eq!(lir_addr, expected_addr, "LIR mismatch on {target}");

        let bridge = MirLirBridge::new(target);
        let raised = bridge.raise_to_mir(&lir).unwrap();
        stratum_mir::verify_module(&raised).unwrap();

        // When raw_const masks to 0 at pointer width, raised MIR must emit NullPtr.
        if expected_addr == 0 {
            let fid = raised.find_func("ptr_const_switch").unwrap();
            let has_null_const = raised
                .func(fid)
                .insts
                .iter()
                .any(|(_, inst)| matches!(inst.kind, InstKind::Const(ConstValue::NullPtr)));
            assert!(
                has_null_const,
                "masked-to-zero Ptr ConstInt on {target} must raise to ConstValue::NullPtr"
            );
        }

        let cfg = InterpConfig {
            layout: target.data_layout(),
            ..InterpConfig::default()
        };
        let fid = raised.find_func("ptr_const_switch").unwrap();
        let mut interp = MirInterpreter::new(&raised, cfg).unwrap();
        let mir_addr = match interp.call(fid, &[]).unwrap().value {
            InterpValue::Ptr(p) => {
                assert_eq!(p.alloc, None);
                p.offset.cast_unsigned()
            }
            other => panic!("expected Ptr return from raised MIR on {target}, got {other:?}"),
        };
        assert_eq!(
            mir_addr, lir_addr,
            "raised MIR pointer mismatch vs LirInterpreter on {target} (raw={raw_const:#x}, key={case_key:#x})"
        );
    }
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "builds a multi-function LIR module testing direct discarded-return and indirect void call raising"
)]
fn raise_lir_direct_call_discarding_non_void_return_verifies_and_runs() {
    let target = LirTarget::X86_64SysV;
    let mut lir = LirModule::new(target);

    // Non-void global side-effecting helper: increments global counter and returns i32.
    let gname = lir.intern("g_cnt").unwrap();
    let gid = lir
        .add_global(LirGlobal {
            name: gname,
            size: 4,
            align: 4,
            section: LirSection::Data,
            linkage: Linkage::Internal,
            items: Some(vec![LirDataItem::Bytes(10_i32.to_le_bytes().to_vec())]),
            span: sp(),
        })
        .unwrap();

    let hname = lir.intern("bump").unwrap();
    let mut hf = LirFunction::new(hname, Linkage::Internal, sp());
    let hret = target.gpr_ret_regs().first().copied().unwrap();
    hf.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: AbiLocation::Reg(hret),
    }];
    let hbb = hf.add_block(None, sp()).unwrap();
    hf.entry = Some(hbb);
    let cur = hf.add_vreg(LirType::I32, RegRole::General).unwrap();
    let five = hf.add_vreg(LirType::I32, RegRole::General).unwrap();
    let next = hf.add_vreg(LirType::I32, RegRole::General).unwrap();
    hf.append_inst(
        hbb,
        LirInstKind::Load {
            dst: cur,
            addr: AddrMode::GlobalOffset {
                global: gid,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    hf.append_inst(
        hbb,
        LirInstKind::ConstInt {
            dst: five,
            value: 5,
        },
        sp(),
    )
    .unwrap();
    hf.append_inst(
        hbb,
        LirInstKind::IntBin {
            op: IntBinOp::Add,
            width: IntWidth::I32,
            dst: next,
            lhs: cur,
            rhs: five,
        },
        sp(),
    )
    .unwrap();
    hf.append_inst(
        hbb,
        LirInstKind::Store {
            addr: AddrMode::GlobalOffset {
                global: gid,
                offset: 0,
            },
            val: next,
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    hf.set_terminator(
        hbb,
        LirTerm::Return(vec![CallRet {
            vreg: next,
            loc: AbiLocation::Reg(hret),
        }]),
    );
    let hfid = lir.add_func(hf).unwrap();

    // Also add a void helper invoked via an indirect call with `rets: vec![]` to exercise
    // both direct non-void discarded-return and indirect void call raising to MIR.
    let vname = lir.intern("void_bump").unwrap();
    let mut vf = LirFunction::new(vname, Linkage::Internal, sp());
    let vbb = vf.add_block(None, sp()).unwrap();
    vf.entry = Some(vbb);
    let vcur = vf.add_vreg(LirType::I32, RegRole::General).unwrap();
    let vone = vf.add_vreg(LirType::I32, RegRole::General).unwrap();
    let vnext = vf.add_vreg(LirType::I32, RegRole::General).unwrap();
    vf.append_inst(
        vbb,
        LirInstKind::Load {
            dst: vcur,
            addr: AddrMode::GlobalOffset {
                global: gid,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    vf.append_inst(
        vbb,
        LirInstKind::ConstInt {
            dst: vone,
            value: 1,
        },
        sp(),
    )
    .unwrap();
    vf.append_inst(
        vbb,
        LirInstKind::IntBin {
            op: IntBinOp::Add,
            width: IntWidth::I32,
            dst: vnext,
            lhs: vcur,
            rhs: vone,
        },
        sp(),
    )
    .unwrap();
    vf.append_inst(
        vbb,
        LirInstKind::Store {
            addr: AddrMode::GlobalOffset {
                global: gid,
                offset: 0,
            },
            val: vnext,
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    vf.set_terminator(vbb, LirTerm::Return(vec![]));
    let vfid = lir.add_func(vf).unwrap();

    // `main` invokes `bump()` directly while discarding its i32 return (`rets: vec![]`),
    // then invokes `void_bump()` indirectly with `rets: vec![]`, then reads back `g_cnt` (16).
    let mname = lir.intern("main").unwrap();
    let mut mf = LirFunction::new(mname, Linkage::External, sp());
    mf.returns = vec![FuncRetSpec {
        ty: LirType::I32,
        loc: AbiLocation::Reg(hret),
    }];
    let mbb = mf.add_block(None, sp()).unwrap();
    mf.entry = Some(mbb);
    mf.append_inst(
        mbb,
        LirInstKind::Call {
            callee: LirCallee::Direct(hfid),
            args: vec![],
            rets: vec![],
            clobbers: target.caller_saved_clobbers(),
        },
        sp(),
    )
    .unwrap();
    let fp = mf.add_vreg(LirType::Ptr, RegRole::General).unwrap();
    mf.append_inst(
        mbb,
        LirInstKind::FuncAddr {
            dst: fp,
            func: vfid,
        },
        sp(),
    )
    .unwrap();
    mf.append_inst(
        mbb,
        LirInstKind::Call {
            callee: LirCallee::Indirect(fp),
            args: vec![],
            rets: vec![],
            clobbers: target.caller_saved_clobbers(),
        },
        sp(),
    )
    .unwrap();
    let loaded = mf.add_vreg(LirType::I32, RegRole::General).unwrap();
    mf.append_inst(
        mbb,
        LirInstKind::Load {
            dst: loaded,
            addr: AddrMode::GlobalOffset {
                global: gid,
                offset: 0,
            },
            size: MemSize::B4,
            volatile: false,
        },
        sp(),
    )
    .unwrap();
    mf.set_terminator(
        mbb,
        LirTerm::Return(vec![CallRet {
            vreg: loaded,
            loc: AbiLocation::Reg(hret),
        }]),
    );
    let _ = lir.add_func(mf).unwrap();

    verify_module(&lir).unwrap();
    assert_eq!(
        interpret(&lir, "main", &[]).unwrap(),
        LirInterpResult::Return(vec![LirVal::I32(16)])
    );

    let bridge = MirLirBridge::new(target);
    let raised = bridge.raise_to_mir(&lir).unwrap();
    stratum_mir::verify_module(&raised).unwrap();

    let cfg = InterpConfig {
        layout: target.data_layout(),
        ..InterpConfig::default()
    };
    let main_id = raised.find_func("main").unwrap();
    let mut interp = MirInterpreter::new(&raised, cfg).unwrap();
    assert_eq!(
        interp.call(main_id, &[]).unwrap().value,
        InterpValue::i32(16)
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "verifies ConstValue::Aggregate on padded, exact-size, and bit-field unions on LE and BE targets"
)]
fn lower_mir_const_aggregate_on_union_and_bitfield_union() {
    for target in [LirTarget::X86_64SysV, LirTarget::S390xLinux] {
        let dl = target.data_layout();
        let mut m = MirModule::with_data_layout(dl);
        let i8_ty = m.ty_int(IntBits::I8).unwrap();
        let i32_ty = m.ty_i32().unwrap();
        let i64_ty = m.ty_i64().unwrap();
        let ptr_ty = m.ty_ptr().unwrap();

        // 1. Union whose first field is narrower than the union (needs zero padding).
        let u_pad = m
            .intern_type(MirType::Union {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i8_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: i64_ty,
                        bit_width: None,
                    },
                ],
            })
            .unwrap();
        // 2. Union whose first field fills the entire union (no trailing zero padding).
        let u_exact = m
            .intern_type(MirType::Union {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i64_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: i8_ty,
                        bit_width: None,
                    },
                ],
            })
            .unwrap();
        // 3. Union whose first field is a bit-field.
        let u_bf = m
            .intern_type(MirType::Union {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: Some(5),
                    },
                    StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: None,
                    },
                ],
            })
            .unwrap();

        let sym_pad = m.intern("g_u_pad").unwrap();
        let g_pad = m
            .add_global(GlobalVar {
                name: sym_pad,
                ty: u_pad,
                linkage: Linkage::External,
                is_const: true,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Aggregate {
                    ty: u_pad,
                    elements: vec![ConstValue::int(IntBits::I8, 0x5A)],
                }),
                span: sp(),
            })
            .unwrap();

        let sym_exact = m.intern("g_u_exact").unwrap();
        let g_exact = m
            .add_global(GlobalVar {
                name: sym_exact,
                ty: u_exact,
                linkage: Linkage::External,
                is_const: true,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Aggregate {
                    ty: u_exact,
                    elements: vec![ConstValue::int(IntBits::I64, 0x1122_3344_5566_7788)],
                }),
                span: sp(),
            })
            .unwrap();

        let sym_bf = m.intern("g_u_bf").unwrap();
        let g_bf = m
            .add_global(GlobalVar {
                name: sym_bf,
                ty: u_bf,
                linkage: Linkage::External,
                is_const: true,
                thread_local: false,
                align: None,
                init: Some(ConstValue::Aggregate {
                    ty: u_bf,
                    elements: vec![ConstValue::int(IntBits::I32, 0x1D)],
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
        let fname = m.intern("read_unions").unwrap();
        let fid = m
            .add_func(MirFunction::new(fname, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let p_pad = b.emit_val(InstKind::GlobalAddr(g_pad), ptr_ty).unwrap();
        let v_pad = b
            .emit_val(
                InstKind::Load {
                    ptr: p_pad,
                    ty: i64_ty,
                    flags: MemFlags::default(),
                },
                i64_ty,
            )
            .unwrap();
        let p_exact = b.emit_val(InstKind::GlobalAddr(g_exact), ptr_ty).unwrap();
        let v_exact = b
            .emit_val(
                InstKind::Load {
                    ptr: p_exact,
                    ty: i64_ty,
                    flags: MemFlags::default(),
                },
                i64_ty,
            )
            .unwrap();
        let p_bf = b.emit_val(InstKind::GlobalAddr(g_bf), ptr_ty).unwrap();
        let v_bf8 = b
            .emit_val(
                InstKind::Load {
                    ptr: p_bf,
                    ty: i8_ty,
                    flags: MemFlags::default(),
                },
                i8_ty,
            )
            .unwrap();
        let v_bf = b
            .emit_val(
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: v_bf8,
                    to: i64_ty,
                },
                i64_ty,
            )
            .unwrap();
        let s1 = b
            .emit_val(
                InstKind::Binary {
                    op: BinOp::Xor,
                    lhs: v_pad,
                    rhs: v_exact,
                },
                i64_ty,
            )
            .unwrap();
        let s2 = b
            .emit_val(
                InstKind::Binary {
                    op: BinOp::Xor,
                    lhs: s1,
                    rhs: v_bf,
                },
                i64_ty,
            )
            .unwrap();
        b.terminate(Terminator::Return(Some(s2))).unwrap();

        stratum_mir::verify_module(&m).unwrap();
        let mut minterp = MirInterpreter::new(
            &m,
            InterpConfig {
                layout: dl,
                ..InterpConfig::default()
            },
        )
        .unwrap();
        let mir_val = match minterp.call(fid, &[]).unwrap().value {
            InterpValue::Int { value, .. } => u64::try_from(value).ok(),
            _ => None,
        }
        .unwrap();

        let lir = MirLirBridge::new(target).lower_from_mir(&m).unwrap();
        verify_module(&lir).unwrap();
        assert_eq!(
            interpret(&lir, "read_unions", &[]).unwrap(),
            LirInterpResult::Return(vec![LirVal::I64(mir_val)]),
            "union ConstValue::Aggregate mismatch on {target}"
        );
    }
}

#[test]
fn subwidth_shifts_mask_dirty_upper_bits_of_shift_amount() {
    let target = LirTarget::X86_64SysV;
    let dl = target.data_layout();
    let i5 = IntBits::new(5).unwrap();

    for (name, op) in [
        ("shl_i5", BinOp::Shl),
        ("lshr_i5", BinOp::LShr),
        ("ashr_i5", BinOp::AShr),
    ] {
        let mut m = MirModule::with_data_layout(dl);
        let i5_ty = m.ty_int(i5).unwrap();
        let sig = m
            .intern_type(MirType::Func {
                params: vec![i5_ty, i5_ty],
                ret: i5_ty,
                variadic: false,
            })
            .unwrap();
        let fname = m.intern(name).unwrap();
        let fid = m
            .add_func(MirFunction::new(fname, sig, Linkage::External, sp()))
            .unwrap();
        let mut b = FuncBuilder::new(&mut m, fid).unwrap();
        let x = *b.entry_params().first().unwrap();
        let amt = *b.entry_params().get(1).unwrap();
        let res = b
            .emit_val(
                InstKind::Binary {
                    op,
                    lhs: x,
                    rhs: amt,
                },
                i5_ty,
            )
            .unwrap();
        b.terminate(Terminator::Return(Some(res))).unwrap();
        stratum_mir::verify_module(&m).unwrap();

        let lir = MirLirBridge::new(target).lower_from_mir(&m).unwrap();
        verify_module(&lir).unwrap();

        let mut minterp = MirInterpreter::new(
            &m,
            InterpConfig {
                layout: dl,
                ..InterpConfig::default()
            },
        )
        .unwrap();

        // For 5-bit `amt = 1`, passing dirty 8-bit `0xE1` (top 3 bits set: 0xE0 | 1):
        // `0xE1 % 5 == 0` (wrong) vs `(0xE1 & 0x1F) % 5 == 1` (correct).
        for x_val in [0x01_u8, 0x15, 0x1A, 0x1F] {
            for amt_val in 0_u8..5 {
                let mir_out = match minterp
                    .call(
                        fid,
                        &[
                            InterpValue::int(i5, u128::from(x_val)),
                            InterpValue::int(i5, u128::from(amt_val)),
                        ],
                    )
                    .unwrap()
                    .value
                {
                    InterpValue::Int { value, .. } => u8::try_from(value).ok(),
                    _ => None,
                }
                .unwrap();

                let dirty_x = x_val | 0xE0;
                let dirty_amt = amt_val | 0xE0;
                assert_eq!(
                    interpret(&lir, name, &[LirVal::I8(dirty_x), LirVal::I8(dirty_amt)]).unwrap(),
                    LirInterpResult::Return(vec![LirVal::I8(mir_out)]),
                    "{name} mismatch for x={x_val:#x} (dirty {dirty_x:#x}), amt={amt_val} (dirty {dirty_amt:#x})"
                );
            }
        }
    }
}

/// R-4 regression: raising verified `bswap.i8` to MIR lowers to identity (instead of invalid
/// `Intrinsic::Bswap` on `i8`), passes `stratum_mir::verify_module`, and matches `LirInterpreter`
/// under `MirInterpreter`.
#[test]
fn raise_to_mir_bswap_i8_preserves_identity_and_verifies() {
    let target = LirTarget::X86_64SysV;
    let bridge = MirLirBridge::new(target);

    let mut lir = LirModule::new(target);
    let fname = lir.intern("bswap_byte").unwrap();
    let mut f = LirFunction::new(fname, Linkage::External, sp());
    let arg_reg = *target.gpr_arg_regs().first().unwrap();
    let ret_reg = *target.gpr_ret_regs().first().unwrap();
    let p = f.add_vreg(LirType::I8, RegRole::Arg(0)).unwrap();
    let d = f.add_vreg(LirType::I8, RegRole::General).unwrap();
    f.params.push(CallArg {
        vreg: p,
        loc: AbiLocation::Reg(arg_reg),
    });
    f.returns.push(FuncRetSpec {
        ty: LirType::I8,
        loc: AbiLocation::Reg(ret_reg),
    });
    let bb = f.add_block(None, sp()).unwrap();
    f.entry = Some(bb);
    f.append_inst(
        bb,
        LirInstKind::IntUnary {
            op: IntUnOp::Bswap,
            width: IntWidth::I8,
            dst: d,
            src: p,
        },
        sp(),
    )
    .unwrap();
    f.set_terminator(
        bb,
        LirTerm::Return(vec![CallRet {
            vreg: d,
            loc: AbiLocation::Reg(ret_reg),
        }]),
    );
    lir.add_func(f).unwrap();
    verify_module(&lir).unwrap();

    // `raise_to_mir` invokes `stratum_mir::verify_module` internally.
    let mir = bridge.raise_to_mir(&lir).unwrap();
    let mir_fid = mir
        .funcs()
        .find(|(_, func)| mir.resolve(func.name).ok() == Some("bswap_byte"))
        .map(|(fid, _)| fid)
        .unwrap();

    let mut minterp = MirInterpreter::new(
        &mir,
        InterpConfig {
            layout: target.data_layout(),
            ..InterpConfig::default()
        },
    )
    .unwrap();

    for byte in [0x00_u8, 0x01, 0x5A, 0xA5, 0xFF] {
        assert_eq!(
            interpret(&lir, "bswap_byte", &[LirVal::I8(byte)]).unwrap(),
            LirInterpResult::Return(vec![LirVal::I8(byte)])
        );
        let mir_val = match minterp
            .call(mir_fid, &[InterpValue::int(IntBits::I8, u128::from(byte))])
            .unwrap()
            .value
        {
            InterpValue::Int { value, .. } => u8::try_from(value).ok(),
            _ => None,
        };
        assert_eq!(
            mir_val,
            Some(byte),
            "raised MIR bswap.i8 mismatch for {byte:#x}"
        );
    }
}
